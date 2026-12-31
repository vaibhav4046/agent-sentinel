"""Tests for Unified CLI (`agent-sentinel`), Multi-App MCP Auto-Installer & Single-Port UI/Widget."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from sentinel.cli import build_universal_one_prompt, install_mcp_clients
from sentinel.config import SentinelConfig
from sentinel.engine import SentinelEngine
from sentinel.mcp_server import create_app


def test_install_mcp_clients_configures_all_four_ai_apps_cleanly(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    fake_repo = tmp_path / "my-repo"
    fake_home.mkdir()
    fake_repo.mkdir()

    # Seed existing user config to prove merge NEVER wipes existing MCP servers
    agy_cfg = fake_home / ".gemini" / "config" / "mcp_config.json"
    agy_cfg.parent.mkdir(parents=True)
    agy_cfg.write_text(json.dumps({"mcpServers": {"existing-tool": {"command": "echo"}}}), encoding="utf-8")

    codex_cfg = fake_home / ".codex" / "config.toml"
    codex_cfg.parent.mkdir(parents=True)
    codex_cfg.write_text('model = "o4-mini"\n', encoding="utf-8")

    res = install_mcp_clients(
        clients=["all"],
        mcp_url="http://127.0.0.1:8000/mcp",
        home_dir=fake_home,
        workspace_rule_dir=fake_repo,
        dry_run=False,
    )
    assert set(res["clients"]) == {"antigravity", "claude", "codex", "cursor"}

    # 1. Antigravity preserved existing server AND added agent-sentinel
    agy_loaded = json.loads(agy_cfg.read_text(encoding="utf-8"))
    assert "existing-tool" in agy_loaded["mcpServers"]
    assert agy_loaded["mcpServers"]["agent-sentinel"]["url"] == "http://127.0.0.1:8000/mcp"

    # 2. Claude Code (~/.claude.json)
    claude_loaded = json.loads((fake_home / ".claude.json").read_text(encoding="utf-8"))
    assert claude_loaded["mcpServers"]["agent-sentinel"]["url"] == "http://127.0.0.1:8000/mcp"

    # 3. Cursor (~/.cursor/mcp.json)
    cursor_loaded = json.loads((fake_home / ".cursor" / "mcp.json").read_text(encoding="utf-8"))
    assert cursor_loaded["mcpServers"]["agent-sentinel"]["transport"] == "streamable-http"

    # 4. Codex CLI (~/.codex/config.toml) preserved existing model AND appended [mcp_servers.agent_sentinel]
    codex_txt = codex_cfg.read_text(encoding="utf-8")
    assert 'model = "o4-mini"' in codex_txt
    assert "[mcp_servers.agent_sentinel]" in codex_txt
    assert 'url = "http://127.0.0.1:8000/mcp"' in codex_txt

    # Re-running install must be idempotent (no duplicate TOML headers)
    install_mcp_clients(clients=["codex"], mcp_url="http://127.0.0.1:8000/mcp", home_dir=fake_home)
    assert codex_cfg.read_text(encoding="utf-8").count("[mcp_servers.agent_sentinel]") == 1

    # 5. Workspace rule written cleanly
    rule_md = fake_repo / ".agents" / "rules" / "agent-sentinel.md"
    assert rule_md.exists()
    assert "score_action" in rule_md.read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_unified_single_port_console_widget_and_one_prompt_config(tmp_path: Path) -> None:
    cfg = SentinelConfig(
        audit_db_path=tmp_path / "audit.db",
        taint_db_path=tmp_path / "taint.db",
        workspaces_db_path=tmp_path / "ws.db",
        reports_dir=tmp_path / "reports",
        corpus_dir=tmp_path / "corpus",
        enable_dense_embeddings=False,
    )
    app = create_app(engine=SentinelEngine(config=cfg), config=cfg)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000", follow_redirects=False) as client:
            # 1. Unified single-port root serves built React console directly when web/dist exists
            if (cfg.base_dir / "web" / "dist" / "index.html").exists():
                r_ui = await client.get("/")
                assert r_ui.status_code == 200
                assert "text/html" in r_ui.headers.get("content-type", "")

                r_wid = await client.get("/widget")
                assert r_wid.status_code == 302
                assert r_wid.headers["location"] == "/?mode=widget"

            # 2. /api/mcp/config returns 1-prompt universal setup + Codex TOML + widget URL
            r_cfg = await client.get("/api/mcp/config")
            assert r_cfg.status_code == 200
            body = r_cfg.json()
            assert "agent-sentinel install --all" in body["one_prompt_setup"]
            assert "[mcp_servers.agent_sentinel]" in body["codex_toml"]
            assert body["widget_url"].endswith("/?mode=widget")

    prompt_txt = build_universal_one_prompt()
    assert "Antigravity" in prompt_txt and "Claude Code" in prompt_txt and "Codex" in prompt_txt
