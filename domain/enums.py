from __future__ import annotations

from enum import Enum


class PaymentChannel(str, Enum):
    ATM = "ATM"
    POS = "POS"
    PDV = "PDV"


class ExecutionEnvironment(str, Enum):
    SANDBOX = "SANDBOX"
    HOMOLOG_SHARED = "HOMOLOG_SHARED"


class AutonomyLevel(str, Enum):
    L1_ASSISTED = "L1_ASSISTED"
    L2_GUARDRAILED = "L2_GUARDRAILED"
    L3_AUTONOMOUS_SANDBOX = "L3_AUTONOMOUS_SANDBOX"


class PipelineStatus(str, Enum):
    PENDING = "PENDING"
    AWAITING_HITL = "AWAITING_HITL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    COMPLETED = "COMPLETED"
    BLOCKED_SECURITY = "BLOCKED_SECURITY"
    FAILED = "FAILED"


class HitlDecisionAction(str, Enum):
    APPROVE = "APPROVE"
    REJECT = "REJECT"


class UserRole(str, Enum):
    QA_LEAD = "QA_LEAD"
    QA_ANALYST = "QA_ANALYST"
    VIEWER = "VIEWER"


class FailureScenario(str, Enum):
    NONE = "NONE"
    INSUFFICIENT_FUNDS = "INSUFFICIENT_FUNDS"
    TIMEOUT = "TIMEOUT"
    DUPLICATE_STAN = "DUPLICATE_STAN"


class TriageClassification(str, Enum):
    SUCESSO = "SUCESSO"
    MASSA_SEM_SALDO = "MASSA_SEM_SALDO"
    INSTABILIDADE_AMBIENTE = "INSTABILIDADE_AMBIENTE"
    BUG_GERADOR_MASSA = "BUG_GERADOR_MASSA"


class IsoMti(str, Enum):
    AUTH_REQUEST = "0100"
    FINANCIAL_REQUEST = "0200"
    REVERSAL_REQUEST = "0400"
