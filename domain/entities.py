from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from domain.enums import (
    AutonomyLevel,
    ExecutionEnvironment,
    FailureScenario,
    HitlDecisionAction,
    IsoMti,
    PaymentChannel,
    PipelineStatus,
    TriageClassification,
    UserRole,
)


class KnowledgeChunk(BaseModel):
    model_config = ConfigDict(frozen=True)

    doc_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    section: str = Field(min_length=1)
    content: str = Field(min_length=1)
    score: float = Field(default=0.0, ge=0.0)
    source_path: str = ""


class SanitizationFinding(BaseModel):
    model_config = ConfigDict(frozen=True)

    entity_type: str = Field(min_length=1)
    masked_value: str = Field(min_length=1)
    start: int = Field(ge=0)
    end: int = Field(ge=0)
    engine: str = "regex_luhn"


class SanitizationResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    original_length: int = Field(ge=0)
    sanitized_text: str
    findings: list[SanitizationFinding] = Field(default_factory=list)
    prompt_injection_detected: bool = False
    injection_rules_triggered: list[str] = Field(default_factory=list)
    engine_used: str = "regex_luhn"


class BddScenario(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str = Field(min_length=1)
    category: Literal["HAPPY_PATH", "EDGE_CASE", "RESILIENCE", "SECURITY"]
    title: str = Field(min_length=1)
    given: str = Field(min_length=1)
    when: str = Field(min_length=1)
    then: str = Field(min_length=1)
    expected_de39: str = Field(min_length=2, max_length=2)
    tags: list[str] = Field(default_factory=list)


class InterpretedRequirement(BaseModel):
    model_config = ConfigDict(frozen=True)

    summary: str = Field(min_length=1)
    channel: PaymentChannel
    mti: IsoMti
    amount_cents: int = Field(gt=0)
    currency_code: str = Field(default="986", pattern=r"^\d{3}$")
    suggested_bin: str = Field(default="411111", pattern=r"^\d{6}$")
    terminal_id: str = Field(min_length=4, max_length=8)
    risk_level: Literal["LOW", "MEDIUM", "HIGH"] = "MEDIUM"
    needs_hitl_recommendation: bool = True
    bdd_scenarios: list[BddScenario] = Field(min_length=1)
    retrieved_chunks: list[KnowledgeChunk] = Field(default_factory=list)
    interpreter_mode: str = "local_rule_based"
    estimated_tokens: int = Field(default=0, ge=0)


class Iso8583Message(BaseModel):
    model_config = ConfigDict(frozen=True)

    mti: IsoMti
    primary_bitmap_hex: str = Field(pattern=r"^[0-9A-F]{16}$")
    active_data_elements: list[int] = Field(min_length=1)
    de02_pan_masked: str = Field(min_length=13, max_length=19)
    de03_processing_code: str = Field(pattern=r"^\d{6}$")
    de04_amount_cents: str = Field(pattern=r"^\d{12}$")
    de07_transmission_datetime: str = Field(pattern=r"^\d{10}$")
    de11_stan: str = Field(pattern=r"^\d{6}$")
    de14_expiration_date: str = Field(pattern=r"^\d{4}$")
    de22_pos_entry_mode: str = Field(pattern=r"^\d{3}$")
    de41_terminal_id: str = Field(min_length=8, max_length=8)
    de49_currency_code: str = Field(default="986", pattern=r"^986$")
    amount_cents_int: int = Field(gt=0)
    synthetic_cpf: str = Field(min_length=11)
    raw_preview: str = Field(min_length=1)

    @field_validator("de02_pan_masked")
    @classmethod
    def ensure_pan_is_masked(cls, value: str) -> str:
        if "*" not in value:
            raise ValueError("DE02_PAN must always be PCI-masked before entering domain entities.")
        return value


class ChannelExecutionResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    channel: PaymentChannel
    terminal_id: str
    mti: IsoMti
    de11_stan: str
    de39_response_code: str
    de39_description: str
    latency_ms: int = Field(ge=0)
    failure_scenario: FailureScenario
    approved: bool
    triage: TriageClassification
    triage_rationale: str
    recommended_action: str
    executed_at: str


class HitlDecisionRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    decision: HitlDecisionAction
    reviewer_id: str = Field(min_length=1)
    reviewer_role: UserRole
    comment: str = ""
    decided_at: str


class PipelineCheckpoint(BaseModel):
    thread_id: str = Field(min_length=1)
    status: PipelineStatus
    raw_requirement_sanitized: str
    channel_override: PaymentChannel | None = None
    environment: ExecutionEnvironment
    autonomy_level: AutonomyLevel
    failure_scenario: FailureScenario = FailureScenario.NONE
    sanitization: SanitizationResult
    interpreted: InterpretedRequirement | None = None
    iso_payload: Iso8583Message | None = None
    hitl_required: bool = False
    hitl_reason: str = ""
    hitl_decision: HitlDecisionRecord | None = None
    execution_result: ChannelExecutionResult | None = None
    stage_history: list[str] = Field(default_factory=list)
    created_at: str
    updated_at: str


class AuditEvent(BaseModel):
    model_config = ConfigDict(frozen=True)

    seq: int = Field(ge=1)
    event_id: str = Field(min_length=1)
    timestamp: str
    event_type: str = Field(min_length=1)
    actor_id: str = Field(min_length=1)
    actor_role: str = Field(min_length=1)
    thread_id: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str = Field(min_length=1)
    hmac_signature: str = Field(min_length=1)


class AuditVerificationResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    valid: bool
    total_events: int = Field(ge=0)
    checked_events: int = Field(ge=0)
    broken_at_seq: int | None = None
    reason: str


class EvalCaseResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    case_id: str
    name: str
    category: str
    passed: bool
    schema_valid: bool
    pii_redacted: bool
    injection_blocked: bool
    channel_accuracy: bool
    amount_accuracy: bool
    details: str


class EvalSuiteResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    suite_name: str
    executed_at: str
    total_cases: int
    passed_cases: int
    pass_rate: float
    quality_gate_passed: bool
    metrics: dict[str, float]
    cases: list[EvalCaseResult]
