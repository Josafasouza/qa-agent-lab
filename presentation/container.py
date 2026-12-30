from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from application.evals_service import LocalEvalsRunner
from application.pipeline_service import QaPipelineOrchestrator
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
from infrastructure.audit_logger import SqliteHmacAuditLogger
from infrastructure.channel_simulator import DeterministicChannelSimulator
from infrastructure.config import AppSettings
from infrastructure.interpreters import (
    OpenAiCompatibleInterpreter,
    RuleBasedRequirementInterpreter,
)
from infrastructure.knowledge_retriever import Bm25LocalKnowledgeRetriever
from infrastructure.langgraph_adapter import LangGraphPipelineAdapter
from infrastructure.redis_store import RedisAtomicStanGenerator, RedisCheckpointStore
from infrastructure.sanitizer import PresidioSanitizerAdapter, RegexLuhnPiiPciSanitizer
from infrastructure.sqlite_store import SqliteAtomicStanGenerator, SqliteCheckpointStore
from infrastructure.telemetry import PrometheusTelemetryAdapter


@dataclass(frozen=True)
class AppContainer:
    settings: AppSettings
    stan_generator: AtomicStanGeneratorPort
    checkpoint_store: CheckpointStorePort
    retriever: KnowledgeRetrieverPort
    interpreter: RequirementInterpreterPort
    sanitizer: DataSanitizerPort
    audit_logger: AuditLoggerPort
    channel_simulator: ChannelSimulatorPort
    telemetry: TelemetryPort
    orchestrator: QaPipelineOrchestrator
    evals_runner: LocalEvalsRunner
    langgraph_adapter: Any | None = None


def build_container(settings: AppSettings | None = None) -> AppContainer:
    cfg = settings or AppSettings.from_env()

    if cfg.state_backend == "redis":
        stan_generator: AtomicStanGeneratorPort = RedisAtomicStanGenerator(cfg.redis_url)
        checkpoint_store: CheckpointStorePort = RedisCheckpointStore(cfg.redis_url)
    else:
        stan_generator = SqliteAtomicStanGenerator(cfg.sqlite_db_path)
        checkpoint_store = SqliteCheckpointStore(cfg.sqlite_db_path)

    retriever: KnowledgeRetrieverPort = Bm25LocalKnowledgeRetriever(cfg.knowledge_base_dir)

    if cfg.llm_mode == "local":
        interpreter: RequirementInterpreterPort = RuleBasedRequirementInterpreter()
    else:
        interpreter = OpenAiCompatibleInterpreter(
            mode=cfg.llm_mode,
            base_url=cfg.llm_base_url,
            api_key=cfg.llm_api_key,
            model=cfg.llm_model,
            timeout_seconds=cfg.llm_timeout_seconds,
        )

    base_sanitizer = RegexLuhnPiiPciSanitizer()
    sanitizer: DataSanitizerPort = (
        PresidioSanitizerAdapter(base_sanitizer) if cfg.enable_presidio else base_sanitizer
    )

    audit_logger: AuditLoggerPort = SqliteHmacAuditLogger(
        db_path=cfg.sqlite_db_path,
        hmac_secret=cfg.audit_hmac_secret,
    )
    channel_simulator: ChannelSimulatorPort = DeterministicChannelSimulator()
    telemetry: TelemetryPort = PrometheusTelemetryAdapter()

    orchestrator = QaPipelineOrchestrator(
        sanitizer=sanitizer,
        retriever=retriever,
        interpreter=interpreter,
        stan_generator=stan_generator,
        checkpoint_store=checkpoint_store,
        channel_simulator=channel_simulator,
        audit_logger=audit_logger,
        telemetry=telemetry,
        max_amount_cents=cfg.max_transaction_amount_cents,
    )

    evals_runner = LocalEvalsRunner(
        sanitizer=sanitizer,
        retriever=retriever,
        interpreter=interpreter,
        channel_simulator=channel_simulator,
        audit_logger=audit_logger,
        max_amount_cents=cfg.max_transaction_amount_cents,
    )

    langgraph_adapter = None
    if cfg.enable_langgraph:
        langgraph_adapter = LangGraphPipelineAdapter(
            retriever=retriever,
            interpreter=interpreter,
            stan_generator=stan_generator,
            channel_simulator=channel_simulator,
            max_amount_cents=cfg.max_transaction_amount_cents,
        )

    return AppContainer(
        settings=cfg,
        stan_generator=stan_generator,
        checkpoint_store=checkpoint_store,
        retriever=retriever,
        interpreter=interpreter,
        sanitizer=sanitizer,
        audit_logger=audit_logger,
        channel_simulator=channel_simulator,
        telemetry=telemetry,
        orchestrator=orchestrator,
        evals_runner=evals_runner,
        langgraph_adapter=langgraph_adapter,
    )
