from __future__ import annotations

import asyncio
from pathlib import Path
import tempfile
from typing import Any
import unittest

import httpx

from infrastructure.config import AppSettings
from presentation.api import create_app


class _AsgiSyncClient:
    """Version-independent ASGI test client compatible with httpx >= 0.27 and FastAPI/Starlette."""

    def __init__(self, app: Any) -> None:
        self._app = app

    def request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        async def _send() -> httpx.Response:
            transport = httpx.ASGITransport(app=self._app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                return await client.request(method, url, **kwargs)

        return asyncio.run(_send())

    def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> httpx.Response:
        return self.request("POST", url, **kwargs)


class TestApiEndpoints(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="qa_lab_api_")
        settings = AppSettings(
            app_env="test",
            state_backend="sqlite",
            llm_mode="local",
            sqlite_db_path=str(Path(self._tmp.name) / "api_test.db"),
            knowledge_base_dir=str(Path(__file__).resolve().parent.parent / "docs" / "knowledge_base"),
            audit_hmac_secret="api-test-hmac-secret-0123456789abcdef",
            max_transaction_amount_cents=500_000,
            rate_limit_per_min=300,
        )
        self.client = _AsgiSyncClient(create_app(settings))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_health_ready_headers_and_metrics(self) -> None:
        res_health = self.client.get("/api/health")
        self.assertEqual(res_health.status_code, 200)
        self.assertEqual(res_health.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(res_health.headers.get("x-frame-options"), "DENY")
        self.assertEqual(res_health.headers.get("referrer-policy"), "no-referrer")

        res_ready = self.client.get("/api/ready")
        self.assertEqual(res_ready.status_code, 200)
        self.assertTrue(res_ready.json()["ready"])

        res_metrics = self.client.get("/metrics")
        self.assertEqual(res_metrics.status_code, 200)
        self.assertIn("qa_pipeline_runs_total", res_metrics.text)

    def test_run_lifecycle_hitl_rbac_403_and_audit_endpoints(self) -> None:
        create_res = self.client.post(
            "/api/runs",
            json={
                "requirement_text": "Compra crédito POS R$ 150,00 com cartão Visa.",
                "channel": "POS",
                "environment": "HOMOLOG_SHARED",
                "autonomy_level": "L2_GUARDRAILED",
                "failure_scenario": "INSUFFICIENT_FUNDS",
            },
        )
        self.assertEqual(create_res.status_code, 200)
        run_data = create_res.json()
        thread_id = run_data["thread_id"]
        self.assertEqual(run_data["status"], "AWAITING_HITL")

        # VIEWER receives HTTP 403
        forbidden = self.client.post(
            f"/api/runs/{thread_id}/hitl",
            json={
                "decision": "APPROVE",
                "reviewer_id": "viewer.test",
                "reviewer_role": "VIEWER",
                "comment": "Sem permissão",
            },
        )
        self.assertEqual(forbidden.status_code, 403)

        # QA_LEAD approves and executes
        approved = self.client.post(
            f"/api/runs/{thread_id}/hitl",
            json={
                "decision": "APPROVE",
                "reviewer_id": "lead.test",
                "reviewer_role": "QA_LEAD",
                "comment": "Aprovado",
            },
        )
        self.assertEqual(approved.status_code, 200)
        self.assertEqual(approved.json()["status"], "COMPLETED")
        self.assertEqual(approved.json()["execution_result"]["de39_response_code"], "51")

        # Audit verify & isolated tamper demo
        verify = self.client.get("/api/audit/verify")
        self.assertEqual(verify.status_code, 200)
        self.assertTrue(verify.json()["valid"])

        demo = self.client.post("/api/audit/tamper-demo")
        self.assertEqual(demo.status_code, 200)
        self.assertFalse(demo.json()["after_tamper"]["valid"])
        self.assertTrue(self.client.get("/api/audit/verify").json()["valid"])

    def test_rag_security_evals_and_mcp_endpoints(self) -> None:
        rag = self.client.get("/api/rag/search", params={"q": "MTI 0400 timeout DE39 91"})
        self.assertEqual(rag.status_code, 200)
        self.assertGreaterEqual(len(rag.json()["results"]), 1)

        sec = self.client.post(
            "/api/security/test",
            json={"text": "Pedido PED-98765432101234 e CNPJ 12.ABC.345/01DE-35"},
        )
        self.assertEqual(sec.status_code, 200)
        self.assertIn("PED-98765432101234", sec.json()["sanitized_text"])
        self.assertIn("[CNPJ_REDACTED]", sec.json()["sanitized_text"])

        evals = self.client.post("/api/evals/run")
        self.assertEqual(evals.status_code, 200)
        self.assertTrue(evals.json()["quality_gate_passed"])
        self.assertEqual(evals.json()["total_cases"], 10)

        mcp_list = self.client.get("/api/mcp/tools")
        self.assertEqual(mcp_list.status_code, 200)
        self.assertEqual(len(mcp_list.json()["tools"]), 2)

        mcp_invoke = self.client.post(
            "/api/mcp/tools/invoke",
            json={
                "tool_name": "generate_iso8583_test_payload",
                "arguments": {
                    "channel": "PDV",
                    "mti": "0200",
                    "amount_cents": 8990,
                    "terminal_id": "PDV00001",
                },
            },
        )
        self.assertEqual(mcp_invoke.status_code, 200)
        self.assertEqual(mcp_invoke.json()["result"]["de49_currency_code"], "986")


if __name__ == "__main__":
    unittest.main()
