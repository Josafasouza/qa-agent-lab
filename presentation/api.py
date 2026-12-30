from __future__ import annotations

from collections import defaultdict, deque
from pathlib import Path
import threading
import time
from typing import Any

from fastapi import FastAPI, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from application.dtos import (
    HitlDecisionRequest,
    McpInvokeRequest,
    RagSearchRequest,
    SecurityTestRequest,
    StartPipelineRequest,
)
from domain.exceptions import (
    ConfigurationError,
    InvalidStateTransitionError,
    LimitExceededError,
    ResourceNotFoundError,
    SecurityPolicyViolationError,
    UnauthorizedRoleError,
    ValidationError,
)
from infrastructure.config import AppSettings
from infrastructure.mcp_server import (
    generate_iso8583_test_payload,
    list_mcp_tool_specs,
    validate_luhn_and_cpf,
)
from presentation.container import AppContainer, build_container

_STATIC_DIR = Path(__file__).resolve().parent / "static"


class _SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: Any) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        return response


class _RateLimiterMiddleware(BaseHTTPMiddleware):
    _EXEMPT_PATHS = frozenset({"/api/health", "/api/ready", "/metrics"})

    def __init__(self, app: Any, max_requests_per_min: int) -> None:
        super().__init__(app)
        self._limit = max_requests_per_min
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        if request.url.path in self._EXEMPT_PATHS:
            return await call_next(request)

        client_ip = request.client.host if request.client else "unknown"
        now = time.monotonic()
        cutoff = now - 60.0

        with self._lock:
            bucket = self._buckets[client_ip]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self._limit:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded. Retry in 60 seconds."},
                    headers={"Retry-After": "60"},
                )
            bucket.append(now)

        return await call_next(request)


def create_app(settings: AppSettings | None = None) -> FastAPI:
    container: AppContainer = build_container(settings)
    cfg = container.settings

    app = FastAPI(
        title="QA Agent Lab — Console de Treinamento (ATM / POS / PDV)",
        version="1.0.0",
        description="Esteira agêntica de QA para meios de pagamento em Clean Architecture.",
        docs_url="/docs",
        redoc_url=None,
        contact={
            "name": "Josafá de Pinho Souza",
            "url": "https://github.com/Josafasouza/qa-agent-lab",
        },
        license_info={
            "name": "MIT License",
            "url": "https://opensource.org/licenses/MIT",
        },
    )
    app.state.container = container

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(cfg.allowed_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-Actor-Id", "X-Actor-Role"],
    )
    app.add_middleware(_RateLimiterMiddleware, max_requests_per_min=cfg.rate_limit_per_min)
    app.add_middleware(_SecurityHeadersMiddleware)

    @app.exception_handler(ValidationError)
    async def handle_validation_error(_: Request, exc: ValidationError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @app.exception_handler(LimitExceededError)
    async def handle_limit_error(_: Request, exc: LimitExceededError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"detail": str(exc)})

    @app.exception_handler(UnauthorizedRoleError)
    async def handle_rbac_error(_: Request, exc: UnauthorizedRoleError) -> JSONResponse:
        return JSONResponse(status_code=403, content={"detail": str(exc)})

    @app.exception_handler(SecurityPolicyViolationError)
    async def handle_security_error(_: Request, exc: SecurityPolicyViolationError) -> JSONResponse:
        return JSONResponse(
            status_code=403,
            content={"detail": str(exc), "threat_codes": exc.threat_codes},
        )

    @app.exception_handler(ResourceNotFoundError)
    async def handle_not_found(_: Request, exc: ResourceNotFoundError) -> JSONResponse:
        return JSONResponse(status_code=404, content={"detail": str(exc)})

    @app.exception_handler(InvalidStateTransitionError)
    async def handle_invalid_state(_: Request, exc: InvalidStateTransitionError) -> JSONResponse:
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @app.exception_handler(ConfigurationError)
    async def handle_config_error(_: Request, exc: ConfigurationError) -> JSONResponse:
        return JSONResponse(status_code=503, content={"detail": str(exc)})

    @app.exception_handler(Exception)
    async def handle_unexpected_error(_: Request, __: Exception) -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content={"detail": "Erro interno inesperado ao processar a requisição."},
        )

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def serve_console() -> HTMLResponse:
        index_path = _STATIC_DIR / "index.html"
        if not index_path.exists():
            return HTMLResponse("<h1>QA Agent Lab UI não encontrada</h1>", status_code=404)
        return HTMLResponse(index_path.read_text(encoding="utf-8"))

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "qa-agent-lab",
            "author": "Josafá de Pinho Souza",
            "copyright": "Copyright © 2026 Josafá de Pinho Souza",
            "license": "MIT",
            "app_env": cfg.app_env,
            "state_backend": cfg.state_backend,
            "llm_mode": cfg.llm_mode,
            "presidio_enabled": cfg.enable_presidio,
            "langgraph_enabled": cfg.enable_langgraph,
            "max_transaction_amount_cents": cfg.max_transaction_amount_cents,
            "knowledge_chunks": container.retriever.document_count(),
        }

    @app.get("/api/ready")
    def ready() -> JSONResponse:
        store_ok = container.checkpoint_store.health_check()
        audit_check = container.audit_logger.verify_chain()
        kb_ok = container.retriever.document_count() > 0
        is_ready = store_ok and audit_check.valid and kb_ok
        payload = {
            "ready": is_ready,
            "checks": {
                "checkpoint_store": store_ok,
                "audit_hmac_chain": audit_check.valid,
                "knowledge_base_loaded": kb_ok,
                "knowledge_chunks": container.retriever.document_count(),
            },
        }
        return JSONResponse(status_code=200 if is_ready else 503, content=payload)

    @app.post("/api/runs")
    def start_run(request: StartPipelineRequest) -> dict[str, Any]:
        checkpoint = container.orchestrator.start_run(request)
        return checkpoint.model_dump()

    @app.get("/api/runs")
    def list_runs(limit: int = Query(default=30, ge=1, le=200)) -> dict[str, Any]:
        runs = container.orchestrator.list_runs(limit=limit)
        return {"items": [run.model_dump() for run in runs], "count": len(runs)}

    @app.get("/api/runs/{thread_id}")
    def get_run(thread_id: str) -> dict[str, Any]:
        checkpoint = container.orchestrator.get_run(thread_id)
        return checkpoint.model_dump()

    @app.post("/api/runs/{thread_id}/hitl")
    def decide_hitl(thread_id: str, request: HitlDecisionRequest) -> dict[str, Any]:
        checkpoint = container.orchestrator.decide_hitl(thread_id, request)
        return checkpoint.model_dump()

    @app.get("/api/rag/search")
    def rag_search_get(
        q: str = Query(..., min_length=1, max_length=500),
        top_k: int = Query(default=4, ge=1, le=10),
    ) -> dict[str, Any]:
        chunks = container.retriever.search(q, top_k=top_k)
        return {
            "query": q,
            "total_indexed_chunks": container.retriever.document_count(),
            "results": [chunk.model_dump() for chunk in chunks],
        }

    @app.post("/api/rag/search")
    def rag_search_post(request: RagSearchRequest) -> dict[str, Any]:
        chunks = container.retriever.search(request.query, top_k=request.top_k)
        return {
            "query": request.query,
            "total_indexed_chunks": container.retriever.document_count(),
            "results": [chunk.model_dump() for chunk in chunks],
        }

    @app.post("/api/security/test")
    def security_test(request: SecurityTestRequest) -> dict[str, Any]:
        result = container.sanitizer.sanitize(request.text)
        for finding in result.findings:
            container.telemetry.record_security_event(
                event_type=f"TEST_{finding.entity_type}",
                engine=finding.engine,
            )
        for rule in result.injection_rules_triggered:
            container.telemetry.record_security_event(
                event_type=f"TEST_INJECTION_{rule}",
                engine=result.engine_used,
            )
        return result.model_dump()

    @app.get("/api/audit")
    def list_audit(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
        events = container.audit_logger.list_events(limit=limit)
        return {"items": [evt.model_dump() for evt in events], "count": len(events)}

    @app.get("/api/audit/verify")
    def verify_audit() -> dict[str, Any]:
        return container.audit_logger.verify_chain().model_dump()

    @app.post("/api/audit/tamper-demo")
    def audit_tamper_demo() -> dict[str, Any]:
        return container.audit_logger.run_tamper_demo()

    @app.post("/api/evals/run")
    def run_evals() -> dict[str, Any]:
        return container.evals_runner.run_suite().model_dump()

    @app.get("/api/mcp/tools")
    def mcp_tools() -> dict[str, Any]:
        return {
            "server": "qa-agent-lab-payments",
            "transport_options": ["stdio", "fastmcp"],
            "tools": list_mcp_tool_specs(),
        }

    @app.post("/api/mcp/tools/invoke")
    def invoke_mcp_tool(request: McpInvokeRequest) -> dict[str, Any]:
        if request.tool_name == "generate_iso8583_test_payload":
            args = request.arguments
            return {
                "tool": request.tool_name,
                "result": generate_iso8583_test_payload(
                    channel=str(args.get("channel", "POS")),
                    mti=str(args.get("mti", "0200")),
                    amount_cents=int(args.get("amount_cents", 15000)),
                    terminal_id=str(args.get("terminal_id", "POS00001")),
                    bin_prefix=str(args.get("bin_prefix", "411111")),
                    seed=str(args.get("seed", "mcp-ui")),
                    stan_generator=container.stan_generator,
                    max_amount_cents=cfg.max_transaction_amount_cents,
                ),
            }
        if request.tool_name == "validate_luhn_and_cpf":
            args = request.arguments
            return {
                "tool": request.tool_name,
                "result": validate_luhn_and_cpf(
                    card_number=args.get("card_number"),
                    cpf=args.get("cpf"),
                    cnpj=args.get("cnpj"),
                ),
            }
        raise ValidationError(f"Unknown MCP tool: {request.tool_name}")

    @app.get("/metrics")
    def metrics() -> Response:
        payload, content_type = container.telemetry.render_metrics()
        return Response(content=payload, media_type=content_type)

    return app


app = create_app()
