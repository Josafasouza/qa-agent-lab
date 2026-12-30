from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path

from domain.exceptions import ConfigurationError

_FORBIDDEN_PROD_SECRET_MARKERS: tuple[str, ...] = (
    "change-me",
    "changeme",
    "example",
    "dev-secret",
    "dev_secret",
    "default",
    "placeholder",
    "insecure",
    "test-secret",
    "replace-with",
)

_DEFAULT_DEV_SECRET = "qa-agent-lab-local-dev-secret-not-for-prod-0000"


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _parse_int(raw: str | None, default: int, name: str) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError as exc:
        raise ConfigurationError(f"Environment variable {name} must be an integer.") from exc


@dataclass(frozen=True)
class AppSettings:
    app_env: str = "development"
    state_backend: str = "sqlite"
    llm_mode: str = "local"
    enable_presidio: bool = False
    enable_langgraph: bool = False
    audit_hmac_secret: str = _DEFAULT_DEV_SECRET
    max_transaction_amount_cents: int = 500_000
    allowed_origins: tuple[str, ...] = (
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    )
    rate_limit_per_min: int = 120
    sqlite_db_path: str = "data/qa_agent_lab.db"
    redis_url: str = "redis://localhost:6379/0"
    knowledge_base_dir: str = "docs/knowledge_base"
    llm_base_url: str = "https://api.openai.com/v1"
    llm_api_key: str = ""
    llm_model: str = "gpt-4o-mini"
    llm_timeout_seconds: int = 30

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        if self.app_env not in ("development", "test", "production"):
            raise ConfigurationError(
                f"APP_ENV must be 'development', 'test', or 'production'; got '{self.app_env}'."
            )
        if self.state_backend not in ("sqlite", "redis"):
            raise ConfigurationError(
                f"STATE_BACKEND must be 'sqlite' or 'redis'; got '{self.state_backend}'."
            )
        if self.llm_mode not in ("local", "openai", "azure", "litellm", "ollama"):
            raise ConfigurationError(
                f"Unsupported LLM_MODE '{self.llm_mode}'."
            )
        if self.max_transaction_amount_cents <= 0:
            raise ConfigurationError("MAX_TRANSACTION_AMOUNT_CENTS must be positive.")
        if self.rate_limit_per_min <= 0:
            raise ConfigurationError("RATE_LIMIT_PER_MIN must be positive.")
        if not self.audit_hmac_secret or not self.audit_hmac_secret.strip():
            raise ConfigurationError("AUDIT_HMAC_SECRET cannot be empty.")

        if self.app_env == "production":
            secret = self.audit_hmac_secret.strip()
            secret_lower = secret.lower()
            if len(secret) < 32:
                raise ConfigurationError(
                    "APP_ENV=production requires AUDIT_HMAC_SECRET with at least 32 characters."
                )
            if any(marker in secret_lower for marker in _FORBIDDEN_PROD_SECRET_MARKERS):
                raise ConfigurationError(
                    "APP_ENV=production rejects example or placeholder AUDIT_HMAC_SECRET values."
                )

    @classmethod
    def from_env(cls) -> AppSettings:
        project_root = Path(__file__).resolve().parent.parent
        raw_origins = os.getenv(
            "ALLOWED_ORIGINS",
            "http://localhost:8000,http://127.0.0.1:8000",
        )
        origins = tuple(item.strip() for item in raw_origins.split(",") if item.strip())
        if not origins:
            origins = ("http://localhost:8000",)

        default_kb = str(project_root / "docs" / "knowledge_base")
        default_db = str(project_root / "data" / "qa_agent_lab.db")

        return cls(
            app_env=os.getenv("APP_ENV", "development").strip().lower(),
            state_backend=os.getenv("STATE_BACKEND", "sqlite").strip().lower(),
            llm_mode=os.getenv("LLM_MODE", "local").strip().lower(),
            enable_presidio=_parse_bool(os.getenv("ENABLE_PRESIDIO"), default=False),
            enable_langgraph=_parse_bool(os.getenv("ENABLE_LANGGRAPH"), default=False),
            audit_hmac_secret=os.getenv("AUDIT_HMAC_SECRET", _DEFAULT_DEV_SECRET),
            max_transaction_amount_cents=_parse_int(
                os.getenv("MAX_TRANSACTION_AMOUNT_CENTS"),
                500_000,
                "MAX_TRANSACTION_AMOUNT_CENTS",
            ),
            allowed_origins=origins,
            rate_limit_per_min=_parse_int(
                os.getenv("RATE_LIMIT_PER_MIN"),
                120,
                "RATE_LIMIT_PER_MIN",
            ),
            sqlite_db_path=os.getenv("SQLITE_DB_PATH", default_db).strip(),
            redis_url=os.getenv("REDIS_URL", "redis://localhost:6379/0").strip(),
            knowledge_base_dir=os.getenv("KNOWLEDGE_BASE_DIR", default_kb).strip(),
            llm_base_url=os.getenv("LLM_BASE_URL", "https://api.openai.com/v1").strip(),
            llm_api_key=os.getenv("LLM_API_KEY", "").strip(),
            llm_model=os.getenv("LLM_MODEL", "gpt-4o-mini").strip(),
            llm_timeout_seconds=_parse_int(
                os.getenv("LLM_TIMEOUT_SECONDS"),
                30,
                "LLM_TIMEOUT_SECONDS",
            ),
        )
