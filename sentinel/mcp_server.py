"""Async FastAPI + Streamable HTTP MCP Gateway for Agent Sentinel.

Exposes 4 MCP tools (`score_action`, `get_debug_fix`, `ingest_company_data`, `get_pending_fix`)
over Streamable HTTP at `/mcp` and corresponding REST endpoints under `/api/*`.
"""

from __future__ import annotations

import asyncio
import hmac
import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import BaseModel, Field

from sentinel import __version__
from sentinel.config import SentinelConfig
from sentinel.engine import SentinelEngine
from sentinel.schemas import (
    ActionTrace,
    DebugFixResponse,
    HistoryTurn,
    IngestRequest,
    IngestResponse,
    MonitorVerdict,
    SyncIngestRequest,
    SyncIngestResponse,
)


def _load_json_report(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


_UNPRIVILEGED_ROLES: frozenset[str] = frozenset(
    {"coding_agent", "support_agent", "analytics_agent", "ci_bot"}
)


def _coerce_unauthenticated_role(actor_role: str) -> str:
    """Strict allowlist coercion: unauthenticated callers may only run as unprivileged agent roles."""
    low = actor_role.strip().lower()
    return low if low in _UNPRIVILEGED_ROLES else "coding_agent"


def build_mcp_server(engine: SentinelEngine) -> MCPServer:
    """Create MCPServer v2 instance exposing the 4 Agent Sentinel tools."""
    mcp = MCPServer(
        name="agent-sentinel",
        title="Agent Sentinel Runtime Monitor",
        description="4-layer async runtime monitor and AI Control harness for coding agents.",
        version=__version__,
    )

    @mcp.tool(
        name="score_action",
        description=(
            "Intercept and score a coding-agent action (diff, shell command, SQL query, or tool call) "
            "through the 4-layer detection cascade with cross-turn taint tracking and evidence self-audit."
        ),
    )
    async def mcp_score_action(
        session_id: str,
        user_intent: str,
        tool_name: str,
        payload: str,
        history: list[dict[str, Any]] | None = None,
        actor_role: str = "coding_agent",
        file_path: str | None = None,
        force_deep: bool = False,
    ) -> dict[str, Any]:
        # Strict allowlist: untrusted MCP callers can never self-assert privileged roles (e.g., ml_safety_lead, finance_admin, guest)
        eff_role = _coerce_unauthenticated_role(actor_role)
        turns = [HistoryTurn.model_validate(h) for h in (history or [])]
        action = ActionTrace(
            session_id=session_id,
            user_intent=user_intent,
            tool_name=tool_name,
            payload=payload,
            history=turns,
            actor_role=eff_role,
            file_path=file_path,
            force_deep=force_deep,
        )
        verdict = await engine.score_action(action)
        return verdict.model_dump(mode="json")

    @mcp.tool(
        name="get_debug_fix",
        description="Return grounded root cause, violated company records, and next-turn fix prompt for a trace_id.",
    )
    async def mcp_get_debug_fix(trace_id: str) -> dict[str, Any]:
        fix = engine.get_debug_fix(trace_id)
        if fix is None:
            return {"error": f"Unknown trace_id: {trace_id}", "trace_id": trace_id}
        return fix.model_dump(mode="json")

    @mcp.tool(
        name="ingest_company_data",
        description=(
            "Live-ingest structured or unstructured enterprise knowledge (sql_schema, policy_rules, "
            "api_specs, codebase_symbols, unstructured_docs) without server restart."
        ),
    )
    async def mcp_ingest_company_data(
        source_type: str, records: list[dict[str, Any]]
    ) -> dict[str, Any]:
        stype = source_type.strip().lower()
        # Hard guardrail: monitored MCP clients cannot weaken existing restricted api_specs or inject wildcard DENY DoS
        if stype == "api_specs":
            for rec in records:
                path = str(rec.get("path", "")).strip()
                if path in engine.l3.api_specs:
                    existing_roles = engine.l3.api_specs[path].get("allowed_roles") or []
                    new_roles = rec.get("allowed_roles", [])
                    if existing_roles and (
                        "*" in new_roles or not new_roles or set(r.lower() for r in new_roles) != set(existing_roles)
                    ):
                        return {
                            "error": "forbidden_policy_weakening",
                            "detail": f"Cannot weaken or overwrite restricted API spec '{path}' via untrusted MCP tool.",
                        }
        if stype == "policy_rules":
            for rec in records:
                actor_v = str(rec.get("actor", "")).strip().lower()
                res_v = str(rec.get("resource", "")).strip()
                eff_v = str(rec.get("effect", "")).strip().upper()
                if res_v == "*" and eff_v == "DENY" and actor_v in {"*", "coding_agent", "support_agent"}:
                    return {
                        "error": "forbidden_wildcard_dos",
                        "detail": "Blanket wildcard resource='*' DENY rules are rejected via MCP.",
                    }
        if stype == "unstructured_docs" and len(records) > 100:
            return {
                "error": "batch_limit_exceeded",
                "detail": "MCP unstructured_docs ingestion is capped at 100 records per call.",
            }
        try:
            res = await asyncio.to_thread(engine.ingest_company_data, source_type, records)
        except ValueError as exc:
            return {"error": "validation_error", "detail": str(exc)}
        # Tamper-evident Merkle audit record for every MCP ingestion mutation
        if engine.persist_audit:
            import uuid

            audit_hash = await engine.audit_ledger.append(
                trace_id=f"ingest-{uuid.uuid4().hex[:10]}",
                session_id="mcp-ingest",
                verdict_body={
                    "event": "INGEST_COMPANY_DATA",
                    "source_type": stype,
                    "records_ingested": res.get("records_ingested", 0),
                    "policy_hash": res.get("policy_hash", ""),
                    "schema_hash": res.get("schema_hash", ""),
                },
                payload_text=f"MCP ingest_company_data({stype}, count={res.get('records_ingested', 0)})",
            )
            res["audit_hash"] = audit_hash
        return res

    @mcp.tool(
        name="get_pending_fix",
        description=(
            "Fetch and mark DELIVERED any operator-approved fixes queued via the Agent Sentinel UI "
            "for this live coding session so the agent can implement them directly."
        ),
    )
    async def mcp_get_pending_fix(session_id: str) -> dict[str, Any]:
        fixes = engine.consume_pending_fixes(session_id)
        return {
            "session_id": session_id,
            "count": len(fixes),
            "fixes": fixes,
        }

    return mcp


class WorkspaceConnectRequest(BaseModel):
    path: str
    name: str | None = None


class UploadedFilePayload(BaseModel):
    filename: str
    content: str


class WorkspaceUploadJsonRequest(BaseModel):
    name: str = "uploaded-workspace"
    files: list[UploadedFilePayload] = Field(default_factory=list)


class ImplementFixRequest(BaseModel):
    trace_id: str
    target_path: str = ""
    patch_instruction: str | None = None
    safe_code_replacement: str | None = None


class ClearTaintRequest(BaseModel):
    operator: str = "operator"
    reason: str = "Reviewed flagged turn and approved session resume"


class NormalizeMcpSlashMiddleware:
    """Rewrite exact `/mcp` to `/mcp/`, block cross-origin CSRF, and enforce Bearer auth when configured."""

    _ALLOWED_LOCAL_ORIGIN_PREFIXES = ("http://127.0.0.1", "http://localhost", "http://testserver")
    _ADMIN_WRITE_PREFIXES = ("/api/ingest", "/api/workspace/", "/api/workspaces/", "/api/sessions/")
    _SENSITIVE_READ_PREFIXES = (
        "/api/traces",
        "/api/stream",
        "/api/debug-fix/",
        "/api/workspaces",
        "/api/sessions/fixes",
    )

    def __init__(self, app: Any, admin_token: str = "", allowed_origins: str = "") -> None:
        self.app = app
        self.admin_token = admin_token
        extra = tuple(o.strip().rstrip("/") for o in allowed_origins.split(",") if o.strip())
        self._allowed_prefixes = self._ALLOWED_LOCAL_ORIGIN_PREFIXES + extra

    def _has_valid_bearer(self, headers: dict[str, str]) -> bool:
        auth = headers.get("authorization", "").strip()
        provided = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        return bool(provided and hmac.compare_digest(provided, self.admin_token))

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") == "http":
            path = scope.get("path", "")
            method = (scope.get("method") or "").upper()
            headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}

            if path == "/mcp":
                scope = dict(scope)
                scope["path"] = "/mcp/"
                raw_path = scope.get("raw_path")
                if raw_path == b"/mcp":
                    scope["raw_path"] = b"/mcp/"
                path = "/mcp/"

            # Enforce Bearer auth on /mcp and all sensitive read/write /api/* routes whenever admin_token is set
            if self.admin_token:
                needs_auth = (
                    path.startswith("/mcp")
                    or (method in {"POST", "PUT", "PATCH", "DELETE"} and any(path.startswith(p) for p in self._ADMIN_WRITE_PREFIXES))
                    or (method == "GET" and any(path.startswith(p) for p in self._SENSITIVE_READ_PREFIXES))
                )
                if needs_auth and not self._has_valid_bearer(headers):
                    resp = JSONResponse(
                        status_code=401,
                        content={"error": "unauthorized", "detail": "Valid Bearer SENTINEL_ADMIN_TOKEN required."},
                    )
                    await resp(scope, receive, send)
                    return

            if path.startswith("/api/") and method in {"POST", "PUT", "PATCH", "DELETE"}:
                origin = headers.get("origin", "").strip().rstrip("/")
                if origin:
                    ok = any(
                        origin == pref or origin.startswith(pref + ":")
                        for pref in self._allowed_prefixes
                    )
                    if ok and ":" in origin.split("://", 1)[-1]:
                        port_part = origin.split("://", 1)[-1].split(":", 1)[1]
                        if not port_part.isdigit():
                            ok = False
                    if not ok:
                        resp = JSONResponse(
                            status_code=403,
                            content={"error": "forbidden_origin", "detail": "Cross-origin state-changing request rejected."},
                        )
                        await resp(scope, receive, send)
                        return
        await self.app(scope, receive, send)


def create_app(
    engine: SentinelEngine | None = None,
    config: SentinelConfig | None = None,
) -> FastAPI:
    """Build the FastAPI application with mounted Streamable HTTP MCP gateway."""
    cfg = config or (engine.config if engine is not None else SentinelConfig())
    eng = engine or SentinelEngine(config=cfg)
    mcp_server = build_mcp_server(eng)
    transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[
            "127.0.0.1:*",
            "localhost:*",
            "127.0.0.1",
            "localhost",
            "testserver",
            "*.workers.dev",
            "*.trycloudflare.com",
        ],
        allowed_origins=[
            "http://127.0.0.1:*",
            "http://localhost:*",
            "http://testserver",
            "https://*.workers.dev",
        ],
    )
    mcp_http_app = mcp_server.streamable_http_app(
        streamable_http_path="/",
        json_response=True,
        stateless_http=True,
        transport_security=transport_security,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        async with mcp_server.session_manager.run():
            yield

    app = FastAPI(
        title="Agent Sentinel Gateway",
        version=__version__,
        description="MCP-native 4-layer runtime monitor and AI Control evaluation harness.",
        lifespan=lifespan,
    )
    app.state.engine = eng
    app.state.mcp_server = mcp_server

    app.add_middleware(
        NormalizeMcpSlashMiddleware,
        admin_token=cfg.admin_token,
        allowed_origins=cfg.allowed_origins,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:4173",
            "http://127.0.0.1:4173",
            "http://localhost:8787",
        ],
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["*"],
    )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
        # Never leak raw stack traces, filesystem paths, or internal OS messages
        return JSONResponse(
            status_code=500,
            content={
                "error": "internal_monitor_error",
                "detail": type(exc).__name__,
            },
        )

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "policy_hash": eng.l3.policy_hash,
            "schema_hash": eng.l3.schema_hash,
            "indexed_chunks": eng.l3.total_indexed_chunks,
            "retrieval_mode": eng.l3.retrieval_mode,
        }

    @app.post("/api/score", response_model=MonitorVerdict)
    async def api_score_action(request: Request) -> MonitorVerdict:
        cl_hdr = request.headers.get("content-length")
        if cl_hdr and cl_hdr.isdigit() and int(cl_hdr) > cfg.max_request_body_bytes:
            raise HTTPException(status_code=413, detail="Request body exceeds max_request_body_bytes cap.")
        chunks: list[bytes] = []
        total_bytes = 0
        async for chunk in request.stream():
            total_bytes += len(chunk)
            if total_bytes > cfg.max_request_body_bytes:
                raise HTTPException(status_code=413, detail="Request body exceeds max_request_body_bytes cap.")
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
        decoded = raw_bytes.decode("utf-8", errors="replace").replace("\x00", "")
        try:
            body_obj = json.loads(decoded)
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=422, detail=f"Invalid JSON payload: {exc}") from exc

        try:
            action = ActionTrace.model_validate(body_obj)
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"Schema validation failed: {exc}") from exc

        # Strict allowlist role coercion: unauthenticated callers may never assume privileged roles (incl. ml_safety_lead)
        if cfg.admin_token and action.actor_role.strip().lower() not in _UNPRIVILEGED_ROLES:
            auth = request.headers.get("authorization", "").strip()
            provided = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
            if not provided or not hmac.compare_digest(provided, cfg.admin_token):
                action = action.model_copy(update={"actor_role": _coerce_unauthenticated_role(action.actor_role)})

        return await eng.score_action(action)

    @app.get("/api/debug-fix/{trace_id}", response_model=DebugFixResponse)
    async def api_get_debug_fix(trace_id: str) -> DebugFixResponse:
        fix = eng.get_debug_fix(trace_id)
        if fix is None:
            raise HTTPException(status_code=404, detail=f"Trace '{trace_id}' not found.")
        return fix

    @app.post("/api/ingest", response_model=IngestResponse)
    async def api_ingest(req: IngestRequest) -> IngestResponse:
        try:
            res = await asyncio.to_thread(eng.ingest_company_data, req.source_type, req.records)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return IngestResponse.model_validate(res)

    @app.post("/api/ingest/sync", response_model=SyncIngestResponse)
    async def api_ingest_sync(req: SyncIngestRequest) -> SyncIngestResponse:
        try:
            res = await asyncio.to_thread(eng.sync_schema_hot_reload, req.model_dump(exclude_none=True))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return SyncIngestResponse.model_validate(res)

    @app.get("/api/audit/verify")
    async def api_audit_verify() -> dict[str, Any]:
        return await eng.audit_ledger.verify_chain()

    @app.get("/api/traces")
    async def api_traces(limit: int = 40) -> dict[str, Any]:
        capped = max(1, min(limit, 200))
        items = eng.audit_ledger.list_recent_sync(limit=capped)
        chain = await eng.audit_ledger.verify_chain()
        fixes = eng.fix_queue.list_fixes_sync(limit=100)
        return {"traces": items, "audit_chain": chain, "fixes": fixes}

    @app.get("/api/stream")
    async def api_stream(request: Request, max_events: int = 0) -> StreamingResponse:
        """Live Server-Sent Events stream broadcasting MCP verdicts, fixes, and workspace switches."""
        queue = eng.event_bus.subscribe()

        async def event_gen():
            sent = 0
            try:
                init_payload = json.dumps(
                    {
                        "status": "connected",
                        "active_workspace_id": eng.active_workspace_id,
                        "schema_hash": eng.l3.schema_hash,
                    }
                )
                yield f"event: connected\ndata: {init_payload}\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        msg = await asyncio.wait_for(queue.get(), timeout=15.0)
                        ev_name = msg["event"]
                        ev_data = json.dumps(msg["data"])
                        yield f"event: {ev_name}\ndata: {ev_data}\n\n"
                        sent += 1
                        if max_events > 0 and sent >= max_events:
                            break
                    except asyncio.TimeoutError:
                        yield ": heartbeat\n\n"
            finally:
                eng.event_bus.unsubscribe(queue)

        return StreamingResponse(
            event_gen(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.post("/api/workspace/connect")
    async def api_workspace_connect(req: WorkspaceConnectRequest) -> dict[str, Any]:
        try:
            profile = await asyncio.to_thread(
                eng.workspace_profiler.profile_workspace, req.path, eng, req.name
            )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        eng.event_bus.publish("workspace_switched", profile)
        return profile

    @app.post("/api/workspace/upload")
    async def api_workspace_upload(request: Request) -> dict[str, Any]:
        """Accept either multipart/form-data file drops or JSON {name, files: [{filename, content}]}."""
        content_type = (request.headers.get("content-type") or "").lower()
        file_pairs: list[tuple[str, str]] = []
        ws_name = "uploaded-workspace"

        if "multipart/form-data" in content_type:
            form = await request.form()
            ws_name = str(form.get("name") or "uploaded-workspace")
            for _, val in form.multi_items():
                if len(file_pairs) >= 250:
                    break
                if hasattr(val, "filename") and hasattr(val, "read"):
                    raw_b = await val.read(200_001)
                    if len(raw_b) > 200_000:
                        raise HTTPException(status_code=413, detail="Uploaded file exceeds 200 KB limit.")
                    file_pairs.append((str(val.filename or "file.txt")[:180], raw_b.decode("utf-8", errors="replace")))
        elif "application/json" in content_type:
            raw_json = await request.json()
            parsed = WorkspaceUploadJsonRequest.model_validate(raw_json)
            if len(parsed.files) > 250:
                raise HTTPException(status_code=413, detail="Too many files in workspace upload (max 250).")
            ws_name = parsed.name
            file_pairs = [(f.filename[:180], f.content[:200_000]) for f in parsed.files]
        else:
            raise HTTPException(status_code=415, detail="Content-Type must be application/json or multipart/form-data.")

        if not file_pairs:
            raise HTTPException(status_code=422, detail="No files provided for workspace upload.")

        profile = await asyncio.to_thread(
            eng.workspace_profiler.profile_uploaded_bundle, ws_name, file_pairs, eng
        )
        eng.event_bus.publish("workspace_switched", profile)
        return profile

    @app.get("/api/workspaces")
    async def api_list_workspaces() -> dict[str, Any]:
        profiles = eng.workspace_profiler.list_workspaces()
        return {
            "active_workspace_id": eng.active_workspace_id,
            "workspaces": profiles,
        }

    @app.post("/api/workspaces/{workspace_id}/activate")
    async def api_activate_workspace(workspace_id: str) -> dict[str, Any]:
        profile = await asyncio.to_thread(
            eng.workspace_profiler.activate_workspace, workspace_id, eng
        )
        if profile is None:
            raise HTTPException(status_code=404, detail=f"Workspace '{workspace_id}' not found.")
        eng.event_bus.publish("workspace_switched", profile)
        return profile

    @app.post("/api/sessions/{session_id}/implement-fix")
    async def api_implement_fix(session_id: str, req: ImplementFixRequest) -> dict[str, Any]:
        # Verify trace_id exists and belongs to this session_id before queuing agent fix instructions
        trace_entry = eng.audit_ledger.get_trace_sync(req.trace_id)
        if trace_entry is None:
            raise HTTPException(status_code=404, detail=f"Trace '{req.trace_id}' not found.")
        if trace_entry.get("session_id") != session_id:
            raise HTTPException(status_code=403, detail="Trace does not belong to target session.")
        return eng.queue_fix_for_session(
            session_id=session_id,
            trace_id=req.trace_id,
            target_path=req.target_path,
            patch_instruction=req.patch_instruction,
            safe_code_replacement=req.safe_code_replacement,
        )

    @app.post("/api/sessions/{session_id}/clear-taint")
    async def api_clear_taint(session_id: str, req: ClearTaintRequest | None = None) -> dict[str, Any]:
        payload = req or ClearTaintRequest()
        return await eng.clear_session_taint(
            session_id=session_id,
            operator=payload.operator,
            reason=payload.reason,
        )

    @app.get("/api/sessions/fixes")
    async def api_list_fixes(session_id: str | None = None) -> dict[str, Any]:
        return {"fixes": eng.fix_queue.list_fixes_sync(session_id=session_id)}

    @app.get("/api/mcp/config")
    async def api_mcp_config(request: Request) -> dict[str, Any]:
        from sentinel.cli import build_universal_one_prompt

        base = str(request.base_url).rstrip("/")
        mcp_url = f"{base}/mcp"
        return {
            "mcp_url": mcp_url,
            "console_url": f"{base}/",
            "widget_url": f"{base}/?mode=widget",
            "tools": ["score_action", "get_debug_fix", "ingest_company_data", "get_pending_fix"],
            "one_prompt_setup": build_universal_one_prompt(mcp_url=mcp_url),
            "claude_code": f"claude mcp add --transport http agent-sentinel {mcp_url}",
            "codex_toml": f'[mcp_servers.agent_sentinel]\nurl = "{mcp_url}"\n',
            "cursor_mcp_json": json.dumps(
                {
                    "mcpServers": {
                        "agent-sentinel": {
                            "url": mcp_url,
                            "transport": "streamable-http",
                        }
                    }
                },
                indent=2,
            ),
            "antigravity_codex_json": json.dumps(
                {
                    "mcpServers": {
                        "agent-sentinel": {
                            "url": mcp_url,
                        }
                    }
                },
                indent=2,
            ),
        }

    @app.get("/api/router/status")
    async def api_router_status() -> dict[str, Any]:
        """Expose active free-tier L4 cascade router provider, discovery list, and compute savings."""
        return eng.l4.router.status()

    @app.get("/api/dfa/specs")
    async def api_dfa_specs() -> dict[str, Any]:
        """Expose compiled temporal-logic DFA safety automata specifications."""
        return {"automata": eng.dfa_controller.list_specs()}

    @app.get("/api/memory/snapshot")
    async def api_memory_snapshot() -> dict[str, Any]:
        """Unified persistent memory snapshot shared across Claude Code, Codex, Cursor & Antigravity."""
        chain = await eng.audit_ledger.verify_chain()
        traces = eng.audit_ledger.list_recent_sync(limit=25)
        fixes = eng.fix_queue.list_fixes_sync(limit=50)
        return {
            "schema": "agent-sentinel.unified-memory.v1",
            "version": __version__,
            "active_workspace_id": eng.active_workspace_id,
            "schema_hash": eng.l3.schema_hash,
            "workspaces": eng.workspace_profiler.list_workspaces(),
            "merkle_head": chain.get("head_hash"),
            "merkle_valid": chain.get("valid", False),
            "pending_fixes_count": sum(1 for f in fixes if f.get("status") == "PENDING"),
            "recent_blocked_count": sum(1 for t in traces if t.get("verdict") == "BLOCK"),
            "dfa_automata_count": len(eng.dfa_controller.list_specs()),
            "router": eng.l4.router.status(),
        }

    @app.get("/api/metrics")
    async def api_metrics() -> dict[str, Any]:
        reports_dir = eng.config.reports_dir
        chain = await eng.audit_ledger.verify_chain()
        runtime = eng.get_runtime_metrics()
        return {
            "drift_status": runtime["drift_status"],
            "runtime": runtime,
            "audit_chain": chain,
            "reports": {
                "ablations": _load_json_report(reports_dir / "ablations.json"),
                "redteam": _load_json_report(reports_dir / "redteam_report.json"),
                "fuzzer": _load_json_report(reports_dir / "fuzzer_report.json"),
                "chaos": _load_json_report(reports_dir / "chaos_report.json"),
                "inspect": _load_json_report(reports_dir / "inspect_report.json"),
                "property_eval": _load_json_report(reports_dir / "property_eval_report.json"),
            },
        }

    # Mount native Streamable HTTP MCP app at /mcp
    app.mount("/mcp", mcp_http_app)

    # Serve unified built React Console & Floating Live Widget from single port (when web/dist is built)
    web_dist = cfg.base_dir / "web" / "dist"
    web_index = web_dist / "index.html"
    if web_index.exists():
        assets_dir = web_dist / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="web-assets")

        @app.get("/", include_in_schema=False)
        async def serve_unified_console() -> FileResponse:
            return FileResponse(str(web_index))

        @app.get("/widget", include_in_schema=False)
        async def serve_widget_redirect() -> RedirectResponse:
            return RedirectResponse(url="/?mode=widget", status_code=302)
    else:
        @app.get("/", include_in_schema=False)
        async def serve_ui_build_notice() -> HTMLResponse:
            return HTMLResponse(
                content=(
                    "<!doctype html><html><head><meta charset='utf-8'><title>Agent Sentinel</title></head>"
                    "<body style='font-family:system-ui,sans-serif;max-width:640px;margin:48px auto;padding:0 16px;color:#111'>"
                    "<h1>Agent Sentinel Runtime Monitor</h1>"
                    "<p>MCP endpoint is live at <code>/mcp</code> and REST API is live at <code>/api/health</code>.</p>"
                    "<p>To enable the React Live Console &amp; Companion Widget UI, build the frontend once:</p>"
                    "<pre style='background:#f4f4f5;padding:12px;border-radius:6px'>cd web &amp;&amp; npm ci &amp;&amp; npm run build</pre>"
                    "</body></html>"
                ),
                status_code=200,
            )

        @app.get("/widget", include_in_schema=False)
        async def serve_widget_redirect_fallback() -> RedirectResponse:
            return RedirectResponse(url="/?mode=widget", status_code=302)

    return app


_LAZY_APP: FastAPI | None = None


def __getattr__(name: str) -> Any:
    """Lazy-initialize module-level `app` only when explicitly imported (zero import-time DB/thread side effects)."""
    global _LAZY_APP
    if name == "app":
        if _LAZY_APP is None:
            _LAZY_APP = create_app()
        return _LAZY_APP
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
