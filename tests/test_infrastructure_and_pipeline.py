from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
import tempfile
import unittest

from application.dtos import HitlDecisionRequest, StartPipelineRequest
from domain.enums import (
    AutonomyLevel,
    ExecutionEnvironment,
    FailureScenario,
    HitlDecisionAction,
    PaymentChannel,
    PipelineStatus,
    TriageClassification,
    UserRole,
)
from domain.exceptions import UnauthorizedRoleError
from domain.services import generate_deterministic_pan
from infrastructure.audit_logger import SqliteHmacAuditLogger
from infrastructure.config import AppSettings
from infrastructure.sqlite_store import SqliteAtomicStanGenerator
from presentation.container import build_container


class TestInfrastructureAndPipeline(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="qa_lab_test_")
        self._db_path = str(Path(self._tmp.name) / "qa_lab.db")
        self._kb_dir = str(Path(__file__).resolve().parent.parent / "docs" / "knowledge_base")
        self._settings = AppSettings(
            app_env="test",
            state_backend="sqlite",
            llm_mode="local",
            sqlite_db_path=self._db_path,
            knowledge_base_dir=self._kb_dir,
            audit_hmac_secret="unit-test-hmac-secret-0123456789abcdef",
            max_transaction_amount_cents=500_000,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_atomic_stan_concurrency_and_wrap_around(self) -> None:
        gen = SqliteAtomicStanGenerator(self._db_path)

        with ThreadPoolExecutor(max_workers=8) as pool:
            stans = list(pool.map(lambda _: gen.next_stan("POS00001"), range(40)))

        self.assertEqual(len(set(stans)), 40)

        gen.set_current_stan("ATM00001", 999_999)
        wrapped = gen.next_stan("ATM00001")
        self.assertEqual(wrapped, "000001")

    def test_hitl_persistence_across_restart_and_rbac(self) -> None:
        container_before = build_container(self._settings)
        paused = container_before.orchestrator.start_run(
            StartPipelineRequest(
                requirement_text="Validar saque ATM R$ 300,00 em homologação compartilhada.",
                channel=PaymentChannel.ATM,
                environment=ExecutionEnvironment.HOMOLOG_SHARED,
                autonomy_level=AutonomyLevel.L3_AUTONOMOUS_SANDBOX,
                failure_scenario=FailureScenario.TIMEOUT,
            )
        )
        self.assertEqual(paused.status, PipelineStatus.AWAITING_HITL)
        self.assertTrue(paused.hitl_required)

        # Simulate container/process restart by building a brand-new container on the same SQLite DB
        container_after = build_container(self._settings)
        reloaded = container_after.orchestrator.get_run(paused.thread_id)
        self.assertEqual(reloaded.status, PipelineStatus.AWAITING_HITL)

        with self.assertRaises(UnauthorizedRoleError):
            container_after.orchestrator.decide_hitl(
                paused.thread_id,
                HitlDecisionRequest(
                    decision=HitlDecisionAction.APPROVE,
                    reviewer_id="viewer.user",
                    reviewer_role=UserRole.VIEWER,
                    comment="Tentativa sem permissão",
                ),
            )

        completed = container_after.orchestrator.decide_hitl(
            paused.thread_id,
            HitlDecisionRequest(
                decision=HitlDecisionAction.APPROVE,
                reviewer_id="lead.user",
                reviewer_role=UserRole.QA_LEAD,
                comment="Aprovado para teste de resiliência",
            ),
        )
        self.assertEqual(completed.status, PipelineStatus.COMPLETED)
        assert completed.execution_result is not None
        self.assertEqual(completed.execution_result.de39_response_code, "91")
        self.assertEqual(completed.execution_result.triage, TriageClassification.INSTABILIDADE_AMBIENTE)

    def test_l3_sandbox_auto_executes_all_de39_scenarios(self) -> None:
        container = build_container(self._settings)
        expected = [
            (FailureScenario.NONE, "00", TriageClassification.SUCESSO),
            (FailureScenario.INSUFFICIENT_FUNDS, "51", TriageClassification.MASSA_SEM_SALDO),
            (FailureScenario.TIMEOUT, "91", TriageClassification.INSTABILIDADE_AMBIENTE),
            (FailureScenario.DUPLICATE_STAN, "94", TriageClassification.BUG_GERADOR_MASSA),
        ]
        for scenario, de39, triage in expected:
            run = container.orchestrator.start_run(
                StartPipelineRequest(
                    requirement_text="Compra POS R$ 150,00 em sandbox.",
                    channel=PaymentChannel.POS,
                    environment=ExecutionEnvironment.SANDBOX,
                    autonomy_level=AutonomyLevel.L3_AUTONOMOUS_SANDBOX,
                    failure_scenario=scenario,
                )
            )
            self.assertEqual(run.status, PipelineStatus.COMPLETED)
            assert run.execution_result is not None
            self.assertEqual(run.execution_result.de39_response_code, de39)
            self.assertEqual(run.execution_result.triage, triage)

    def test_hmac_audit_masks_pan_and_detects_tampering(self) -> None:
        logger = SqliteHmacAuditLogger(self._db_path, self._settings.audit_hmac_secret)
        raw_pan, masked_pan = generate_deterministic_pan("411111", "audit-pan")

        evt1 = logger.append(
            event_type="ISO_TEST",
            actor_id="qa.analyst",
            actor_role="QA_ANALYST",
            payload={"de02_pan": raw_pan, "amount_cents": 10000},
        )
        self.assertEqual(evt1.payload["de02_pan"], masked_pan)
        self.assertNotIn(raw_pan, str(evt1.payload))

        logger.append(
            event_type="HITL_APPROVED",
            actor_id="qa.lead",
            actor_role="QA_LEAD",
            payload={"decision": "APPROVE"},
        )
        self.assertTrue(logger.verify_chain().valid)

        demo = logger.run_tamper_demo()
        self.assertTrue(demo["before_tamper"]["valid"])
        self.assertFalse(demo["after_tamper"]["valid"])
        self.assertEqual(demo["after_tamper"]["broken_at_seq"], 2)
        self.assertTrue(logger.verify_chain().valid)

        conn = sqlite3.connect(self._db_path)
        try:
            conn.execute("UPDATE audit_log SET payload_json = '{\"tampered\":true}' WHERE seq = 1")
            conn.commit()
        finally:
            conn.close()

        broken = logger.verify_chain()
        self.assertFalse(broken.valid)
        self.assertEqual(broken.broken_at_seq, 1)

    def test_golden_dataset_quality_gate_passes(self) -> None:
        container = build_container(self._settings)
        suite = container.evals_runner.run_suite()
        self.assertEqual(suite.total_cases, 10)
        self.assertEqual(suite.passed_cases, 10)
        self.assertTrue(suite.quality_gate_passed)
        self.assertEqual(suite.metrics["schema_valid"], 1.0)
        self.assertEqual(suite.metrics["pii_redacted"], 1.0)
        self.assertEqual(suite.metrics["injection_blocked"], 1.0)
        self.assertEqual(suite.metrics["channel_accuracy"], 1.0)
        self.assertEqual(suite.metrics["amount_accuracy"], 1.0)


if __name__ == "__main__":
    unittest.main()
