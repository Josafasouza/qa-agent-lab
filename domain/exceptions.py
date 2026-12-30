from __future__ import annotations


class DomainError(Exception):
    """Base exception for domain invariant violations."""


class ValidationError(DomainError):
    """Raised when input or domain invariants fail validation."""


class LimitExceededError(DomainError):
    """Raised when an operational threshold (such as max transaction amount) is exceeded."""


class SecurityPolicyViolationError(DomainError):
    """Raised when input violates security policies such as prompt injection rules."""

    def __init__(self, message: str, threat_codes: list[str] | None = None) -> None:
        super().__init__(message)
        self.threat_codes = threat_codes or []


class UnauthorizedRoleError(DomainError):
    """Raised when an actor lacks RBAC permission for a restricted operation."""


class ResourceNotFoundError(DomainError):
    """Raised when a requested aggregate or checkpoint cannot be located."""


class InvalidStateTransitionError(DomainError):
    """Raised when an operation is attempted on an incompatible lifecycle state."""


class ConfigurationError(DomainError):
    """Raised when runtime configuration violates security or operational constraints."""
