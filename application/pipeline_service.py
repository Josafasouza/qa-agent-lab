from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import time
import uuid

from application.dtos import HitlDecisionRequest, StartPipelineRequest
from domain.entities import HitlDecisionRecord, PipelineCheckpoint
from domain.enums import HitlDecisionAction, PipelineStatus
from domain.exceptions import (
    InvalidStateTransitionError,
    ResourceNotFoundError,
    ValidationError,
)
from domain.ports import (
    AtomicStanGeneratorPort,
    AuditLoggerPort,
    ChannelSimulatorPort,
    CheckpointStorePort,
    DataSanitizerPort,
    KnowledgeRetrieverPort,
    RequirementInterpreterPort,
    TelemetryPort,
)
from domain.services import (
    assert_role_can_decide_hitl,
    build_iso8583_message,
    requires_hitl_gate,
)


class QaPipelineOrchestrator:
    """Four-stage multi-agent QA orchestrator with persistent HITL checkpoints and RBAC."""

    def __init__(
        self,
        *,
        sanitizer: DataSanitizerPort,
        retriever: KnowledgeRetrieverPort,
        interpreter: RequirementInterpreterPort,
        stan_generator: AtomicStanGeneratorPort,
        checkpoint_store: CheckpointStorePort,
        channel_simulator: ChannelSimulatorPort,
        audit_logger: AuditLoggerPort,
        telemetry: TelemetryPort,
        max_amount_cents: int,
    ) -> None:
        if max_amount_cents <= 0:
            raise ValidationError("max_amount_cents must be strictly positive.")
        self._sanitizer = sanitizer
        self._retriever = retriever
        self._interpreter = interpreter
        self._stan_generator = stan_generator
        self._checkpoint_store = checkpoint_store
        self._channel_simulator = channel_simulator
        self._audit_logger = audit_logger
        self._telemetry = telemetry
        self._max_amount_cents = max_amount_cents
        self._prompt_cache_keys: set[str] = set()

    def start_run(self, request: StartPipelineRequest) -> PipelineCheckpoint:
        now_iso = datetime.now(timezone.utc).isoformat()
        thread_id = f"qa-{uuid.uuid4().hex[:12]}"
        stage_history: list[str] = []

        t0 = time.perf_counter()
        sanitization = self._sanitizer.sanitize(request.requirement_text)
        self._telemetry.observe_step_duration(step="security_sanitize", duration_seconds=time.perf_counter() - t0)
        stage_history.append("SECURITY_SANITIZED")

        for finding in sanitization.findings:
            self._telemetry.record_security_event(
                event_type=f"REDACTED_{finding.entity_type}",
                engine=finding.engine,
            )

        if sanitization.prompt_injection_detected:
            for rule in sanitization.injection_rules_triggered:
                self._telemetry.record_security_event(
                    event_type=f"INJECTION_{rule}",
                    engine=sanitization.engine_used,
                )
            stage_history.append("BLOCKED_PROMPT_INJECTION")
            blocked_checkpoint = PipelineCheckpoint(
                thread_id=thread_id,
                status=PipelineStatus.BLOCKED_SECURITY,
                raw_requirement_sanitized=sanitization.sanitized_text,
                channel_override=request.channel,
                environment=request.environment,
                autonomy_level=request.autonomy_level,
                failure_scenario=request.failure_scenario,
                sanitization=sanitization,
                hitl_required=False,
                hitl_reason="Execução bloqueada pela camada de defesa contra Prompt Injection.",
                stage_history=stage_history,
                created_at=now_iso,
                updated_at=now_iso,
            )
            self._checkpoint_store.save(blocked_checkpoint)
            self._audit_logger.append(
                event_type="SECURITY_PROMPT_INJECTION_BLOCKED",
                actor_id=request.actor_id,
                actor_role=request.actor_role.value,
                thread_id=thread_id,
                payload={
                    "rules_triggered": sanitization.injection_rules_triggered,
                    "environment": request.environment.value,
                    "autonomy_level": request.autonomy_level.value,
                },
            )
            self._telemetry.record_pipeline_run(
                channel=request.channel.value if request.channel else "BLOCKED",
                environment=request.environment,
                autonomy_level=request.autonomy_level,
                status=PipelineStatus.BLOCKED_SECURITY,
            )
            return blocked_checkpoint

        t_rag = time.perf_counter()
        chunks = self._retriever.search(sanitization.sanitized_text, top_k=4)
        self._telemetry.observe_step_duration(step="rag_retrieve", duration_seconds=time.perf_counter() - t_rag)
        stage_history.append("RAG_CONTEXT_RETRIEVED")

        t_interp = time.perf_counter()
        interpreted = self._interpreter.interpret(
            sanitization.sanitized_text,
            chunks,
            channel_hint=request.channel,
        )
        self._telemetry.observe_step_duration(step="interpret_requirement", duration_seconds=time.perf_counter() - t_interp)
        stage_history.append("REQUIREMENT_INTERPRETED")

        cache_fingerprint = hashlib.sha256(
            f"{interpreted.channel.value}:{sanitization.sanitized_text.strip().lower()}".encode("utf-8")
        ).hexdigest()
        cache_hit = cache_fingerprint in self._prompt_cache_keys
        self._prompt_cache_keys.add(cache_fingerprint)
        est_cost = 0.0 if interpreted.interpreter_mode == "local_rule_based" else (interpreted.estimated_tokens * 0.0000004)
        self._telemetry.record_finops_usage(
            mode=interpreted.interpreter_mode,
            tokens=interpreted.estimated_tokens,
            cache_hit=cache_hit,
            estimated_cost_usd=est_cost * (0.25 if cache_hit else 1.0),
        )

        t_iso = time.perf_counter()
        stan = self._stan_generator.next_stan(interpreted.terminal_id)
        iso_message = build_iso8583_message(
            mti=interpreted.mti,
            channel=interpreted.channel,
            amount_cents=interpreted.amount_cents,
            stan=stan,
            terminal_id=interpreted.terminal_id,
            max_amount_cents=self._max_amount_cents,
            bin_prefix=interpreted.suggested_bin,
            seed=thread_id,
        )
        self._telemetry.observe_step_duration(step="build_iso8583_mass", duration_seconds=time.perf_counter() - t_iso)
        self._telemetry.record_iso_payload(channel=interpreted.channel, mti=iso_message.mti)
        stage_history.append("ISO8583_MASS_GENERATED")

        self._audit_logger.append(
            event_type="ISO_PAYLOAD_GENERATED",
            actor_id=request.actor_id,
            actor_role=request.actor_role.value,
            thread_id=thread_id,
            payload={
                "channel": interpreted.channel.value,
                "mti": iso_message.mti.value,
                "bitmap": iso_message.primary_bitmap_hex,
                "de02_pan_masked": iso_message.de02_pan_masked,
                "de04_amount_cents": iso_message.de04_amount_cents,
                "de11_stan": iso_message.de11_stan,
                "de41_terminal_id": iso_message.de41_terminal_id,
                "de49_currency_code": iso_message.de49_currency_code,
                "redactions_count": len(sanitization.findings),
            },
        )

        hitl_needed, hitl_reason = requires_hitl_gate(request.autonomy_level, request.environment)

        if hitl_needed:
            stage_history.append("PAUSED_HITL_GATE")
            paused = PipelineCheckpoint(
                thread_id=thread_id,
                status=PipelineStatus.AWAITING_HITL,
                raw_requirement_sanitized=sanitization.sanitized_text,
                channel_override=request.channel,
                environment=request.environment,
                autonomy_level=request.autonomy_level,
                failure_scenario=request.failure_scenario,
                sanitization=sanitization,
                interpreted=interpreted,
                iso_payload=iso_message,
                hitl_required=True,
                hitl_reason=hitl_reason,
                stage_history=stage_history,
                created_at=now_iso,
                updated_at=datetime.now(timezone.utc).isoformat(),
            )
            self._checkpoint_store.save(paused)
            self._audit_logger.append(
                event_type="PIPELINE_AWAITING_HITL",
                actor_id=request.actor_id,
                actor_role=request.actor_role.value,
                thread_id=thread_id,
                payload={
                    "reason": hitl_reason,
                    "environment": request.environment.value,
                    "autonomy_level": request.autonomy_level.value,
                },
            )
            self._telemetry.record_pipeline_run(
                channel=interpreted.channel.value,
                environment=request.environment,
                autonomy_level=request.autonomy_level,
                status=PipelineStatus.AWAITING_HITL,
            )
            return paused

        t_exec = time.perf_counter()
        exec_result = self._channel_simulator.execute(
            message=iso_message,
            channel=interpreted.channel,
            failure_scenario=request.failure_scenario,
        )
        self._telemetry.observe_step_duration(step="channel_execute_triage", duration_seconds=time.perf_counter() - t_exec)
        self._telemetry.record_channel_execution(
            channel=interpreted.channel,
            de39=exec_result.de39_response_code,
            triage=exec_result.triage,
        )
        stage_history.append("AUTO_EXECUTED_SANDBOX")
        stage_history.append(f"TRIAGED_{exec_result.triage.value}")

        completed = PipelineCheckpoint(
            thread_id=thread_id,
            status=PipelineStatus.COMPLETED,
            raw_requirement_sanitized=sanitization.sanitized_text,
            channel_override=request.channel,
            environment=request.environment,
            autonomy_level=request.autonomy_level,
            failure_scenario=request.failure_scenario,
            sanitization=sanitization,
            interpreted=interpreted,
            iso_payload=iso_message,
            hitl_required=False,
            hitl_reason=hitl_reason,
            execution_result=exec_result,
            stage_history=stage_history,
            created_at=now_iso,
            updated_at=datetime.now(timezone.utc).isoformat(),
        )
        self._checkpoint_store.save(completed)
        self._audit_logger.append(
            event_type="CHANNEL_EXECUTED_AUTO",
            actor_id=request.actor_id,
            actor_role=request.actor_role.value,
            thread_id=thread_id,
            payload={
                "channel": interpreted.channel.value,
                "de11_stan": iso_message.de11_stan,
                "de39": exec_result.de39_response_code,
                "triage": exec_result.triage.value,
            },
        )
        self._telemetry.record_pipeline_run(
            channel=interpreted.channel.value,
            environment=request.environment,
            autonomy_level=request.autonomy_level,
            status=PipelineStatus.COMPLETED,
        )
        return completed

    def decide_hitl(self, thread_id: str, request: HitlDecisionRequest) -> PipelineCheckpoint:
        assert_role_can_decide_hitl(request.reviewer_role)

        checkpoint = self._checkpoint_store.get(thread_id)
        if checkpoint is None:
            raise ResourceNotFoundError(f"Pipeline checkpoint '{thread_id}' not found.")
        if checkpoint.status != PipelineStatus.AWAITING_HITL:
            raise InvalidStateTransitionError(
                f"Checkpoint '{thread_id}' is in status '{checkpoint.status.value}' and cannot receive HITL decisions."
            )
        if checkpoint.interpreted is None or checkpoint.iso_payload is None:
            raise InvalidStateTransitionError(
                f"Checkpoint '{thread_id}' lacks interpreted requirement or ISO payload."
            )

        decided_at = datetime.now(timezone.utc).isoformat()
        decision_record = HitlDecisionRecord(
            decision=request.decision,
            reviewer_id=request.reviewer_id,
            reviewer_role=request.reviewer_role,
            comment=request.comment,
            decided_at=decided_at,
        )
        self._telemetry.record_hitl_decision(decision=request.decision, role=request.reviewer_role)

        if request.decision == HitlDecisionAction.REJECT:
            updated = checkpoint.model_copy(
                update={
                    "status": PipelineStatus.REJECTED,
                    "hitl_decision": decision_record,
                    "stage_history": [*checkpoint.stage_history, "HITL_REJECTED"],
                    "updated_at": decided_at,
                }
            )
            self._checkpoint_store.save(updated)
            self._audit_logger.append(
                event_type="HITL_REJECTED",
                actor_id=request.reviewer_id,
                actor_role=request.reviewer_role.value,
                thread_id=thread_id,
                payload={"comment": request.comment},
            )
            self._telemetry.record_pipeline_run(
                channel=checkpoint.interpreted.channel.value,
                environment=checkpoint.environment,
                autonomy_level=checkpoint.autonomy_level,
                status=PipelineStatus.REJECTED,
            )
            return updated

        t_exec = time.perf_counter()
        exec_result = self._channel_simulator.execute(
            message=checkpoint.iso_payload,
            channel=checkpoint.interpreted.channel,
            failure_scenario=checkpoint.failure_scenario,
        )
        self._telemetry.observe_step_duration(step="channel_execute_triage", duration_seconds=time.perf_counter() - t_exec)
        self._telemetry.record_channel_execution(
            channel=checkpoint.interpreted.channel,
            de39=exec_result.de39_response_code,
            triage=exec_result.triage,
        )

        updated = checkpoint.model_copy(
            update={
                "status": PipelineStatus.COMPLETED,
                "hitl_decision": decision_record,
                "execution_result": exec_result,
                "stage_history": [
                    *checkpoint.stage_history,
                    "HITL_APPROVED",
                    f"TRIAGED_{exec_result.triage.value}",
                ],
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
        )
        self._checkpoint_store.save(updated)
        self._audit_logger.append(
            event_type="HITL_APPROVED_AND_EXECUTED",
            actor_id=request.reviewer_id,
            actor_role=request.reviewer_role.value,
            thread_id=thread_id,
            payload={
                "comment": request.comment,
                "de02_pan_masked": checkpoint.iso_payload.de02_pan_masked,
                "de11_stan": checkpoint.iso_payload.de11_stan,
                "de39": exec_result.de39_response_code,
                "triage": exec_result.triage.value,
            },
        )
        self._telemetry.record_pipeline_run(
            channel=checkpoint.interpreted.channel.value,
            environment=checkpoint.environment,
            autonomy_level=checkpoint.autonomy_level,
            status=PipelineStatus.COMPLETED,
        )
        return updated

    def get_run(self, thread_id: str) -> PipelineCheckpoint:
        checkpoint = self._checkpoint_store.get(thread_id)
        if checkpoint is None:
            raise ResourceNotFoundError(f"Pipeline checkpoint '{thread_id}' not found.")
        return checkpoint

    def list_runs(self, limit: int = 50) -> list[PipelineCheckpoint]:
        return self._checkpoint_store.list_recent(limit=limit)
