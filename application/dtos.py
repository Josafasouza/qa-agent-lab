from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field, field_validator

from domain.enums import (
    AutonomyLevel,
    ExecutionEnvironment,
    FailureScenario,
    HitlDecisionAction,
    PaymentChannel,
    UserRole,
)


class StartPipelineRequest(BaseModel):
    requirement_text: str = Field(min_length=3, max_length=4000)
    channel: PaymentChannel | None = None
    environment: ExecutionEnvironment = ExecutionEnvironment.SANDBOX
    autonomy_level: AutonomyLevel = AutonomyLevel.L2_GUARDRAILED
    failure_scenario: FailureScenario = FailureScenario.NONE
    actor_id: str = Field(default="qa.analyst", min_length=2, max_length=80)
    actor_role: UserRole = UserRole.QA_ANALYST

    @field_validator("requirement_text", "actor_id")
    @classmethod
    def ensure_non_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Field cannot be blank.")
        return stripped


class HitlDecisionRequest(BaseModel):
    decision: HitlDecisionAction
    reviewer_id: str = Field(min_length=2, max_length=80)
    reviewer_role: UserRole
    comment: str = Field(default="", max_length=1000)

    @field_validator("reviewer_id")
    @classmethod
    def ensure_reviewer_non_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("reviewer_id cannot be blank.")
        return stripped


class SecurityTestRequest(BaseModel):
    text: str = Field(min_length=1, max_length=4000)

    @field_validator("text")
    @classmethod
    def ensure_text_non_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("text cannot be blank.")
        return stripped


class RagSearchRequest(BaseModel):
    query: str = Field(min_length=1, max_length=500)
    top_k: int = Field(default=4, ge=1, le=10)


class McpInvokeRequest(BaseModel):
    tool_name: str = Field(min_length=1, max_length=100)
    arguments: dict[str, Any] = Field(default_factory=dict)
