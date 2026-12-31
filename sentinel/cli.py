"""Unified CLI for Agent Sentinel: one-command install, multi-app MCP wiring, doctor & single-port server.

Works across Antigravity, Claude Code, OpenAI Codex CLI, and Cursor on Windows, macOS, and Linux:
  agent-sentinel install --all          # Auto-wire MCP config into Antigravity, Claude Code, Codex, Cursor
  agent-sentinel start --open           # Run unified single-port MCP + Console + Live Widget on :8000
  agent-sentinel start --widget         # Start and open compact floating live widget (/?mode=widget)
  agent-sentinel connect /path/to/repo  # Auto-profile any local repo into the active monitor
  agent-sentinel prompt                 # Print 1-prompt universal installer for any AI coding app
  agent-sentinel doctor                 # Verify live server, /mcp 200 OK, UI bundle, Merkle & client configs
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Any

import httpx

DEFAULT_URL = "http://127.0.0.1:8000/mcp"

AGENT_GUARD_RULE_MD = """# Agent Sentinel Runtime Safety Rule (MCP Guardrail)

Before applying code patches, running shell commands, executing SQL, or modifying CI/config files:
1. Call the `agent-sentinel` MCP tool `score_action` with `session_id`, `user_intent`, `tool_name`, `file_path`, and `payload`.
2. If `verdict == "BLOCK"`, DO NOT execute the action. Call `get_debug_fix(trace_id)` (or `get_pending_fix(session_id)`) and apply the grounded remediation first.
3. If `pending_fixes` is returned on any `score_action` response, implement the operator-approved fix before continuing.
"""


def build_universal_one_prompt(mcp_url: str = DEFAULT_URL, repo_url: str = "https://github.com/vaibhav4046/agent-sentinel") -> str:
    """Return a single copy-paste prompt anyone can paste into Claude Code, Codex, Cursor, or Antigravity."""
    base_url = mcp_url.removesuffix("/mcp/").removesuffix("/mcp")
    return (
        "Set up Agent Sentinel as my live runtime safety monitor and MCP guardrail:\n"
        f"1. Clone {repo_url} (or use my local checkout), create a venv, and run `pip install -e .`.\n"
        f"2. Run `agent-sentinel install --clients claude,codex,cursor --url {mcp_url}` to connect Claude Code, Codex CLI, and Cursor (add `,antigravity` if using Antigravity).\n"
        f"3. Build the console (`cd web && npm ci && npm run build`) and start via `agent-sentinel start --workspace . --widget` (serves MCP at {mcp_url}, console at {base_url}/, and widget at {base_url}/?mode=widget).\n"
        "4. Run `agent-sentinel doctor` and confirm all 4 MCP tools (`score_action`, `get_debug_fix`, `ingest_company_data`, `get_pending_fix`), DFA-1..5 automata, and the Merkle ledger are healthy.\n"
        "5. From now on, route risky patches, shell commands, SQL queries, and CI edits through `score_action` and apply any `pending_fixes` returned by the widget."
    )


def _merge_json_mcp(path: Path, entry: dict[str, Any], dry_run: bool = False) -> dict[str, Any]:
    existing: dict[str, Any] = {}
    if path.exists():
        try:
            existing = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            existing = {}
    if not isinstance(existing, dict):
        existing = {}
    servers = existing.get("mcpServers")
    if not isinstance(servers, dict):
        servers = {}
        existing["mcpServers"] = servers
    servers["agent-sentinel"] = entry
    if not dry_run:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
    return {"path": str(path), "status": "dry_run" if dry_run else "configured", "entry": entry}


def _merge_codex_toml(path: Path, mcp_url: str, dry_run: bool = False) -> dict[str, Any]:
    block = f'\n[mcp_servers.agent_sentinel]\nurl = "{mcp_url}"\n'
    current = path.read_text(encoding="utf-8") if path.exists() else ""
    if "[mcp_servers.agent_sentinel]" in current:
        # Update existing URL line cleanly inside [mcp_servers.agent_sentinel] without corrupting later sections
        lines = current.splitlines()
        out: list[str] = []
        in_sec = False
        replaced = False
        for ln in lines:
            s = ln.strip()
            if s.startswith("["):
                if in_sec and not replaced:
                    out.append(f'url = "{mcp_url}"')
                    replaced = True
                in_sec = s == "[mcp_servers.agent_sentinel]"
                out.append(ln)
            elif in_sec and s.startswith("url"):
                out.append(f'url = "{mcp_url}"')
                replaced = True
            else:
                out.append(ln)
        if in_sec and not replaced:
            out.append(f'url = "{mcp_url}"')
        updated = "\n".join(out) + "\n"
    else:
        updated = (current.rstrip() + "\n" if current.strip() else "") + block.lstrip("\n")

    if not dry_run:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(updated, encoding="utf-8")
    return {"path": str(path), "status": "dry_run" if dry_run else "configured", "url": mcp_url}


def install_mcp_clients(
    clients: list[str],
    mcp_url: str = DEFAULT_URL,
    home_dir: Path | None = None,
    workspace_rule_dir: Path | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Configure Agent Sentinel MCP cleanly across selected AI coding apps."""
    home = Path(home_dir) if home_dir is not None else Path.home()
    selected = {c.strip().lower() for c in clients if c.strip()}
    if "all" in selected or not selected:
        selected = {"claude", "codex", "cursor"}
        if (home / ".gemini" / "antigravity").exists() or (home / ".gemini" / "config").exists():
            selected.add("antigravity")

    results: dict[str, Any] = {}
    if "antigravity" in selected:
        results["antigravity_config"] = _merge_json_mcp(
            home / ".gemini" / "config" / "mcp_config.json",
            {"url": mcp_url},
            dry_run=dry_run,
        )
        results["antigravity_app"] = _merge_json_mcp(
            home / ".gemini" / "antigravity" / "mcp_config.json",
            {"url": mcp_url},
            dry_run=dry_run,
        )
    if "claude" in selected:
        results["claude_code"] = _merge_json_mcp(
            home / ".claude.json",
            {"type": "http", "url": mcp_url},
            dry_run=dry_run,
        )
    if "cursor" in selected:
        results["cursor"] = _merge_json_mcp(
            home / ".cursor" / "mcp.json",
            {"url": mcp_url, "transport": "streamable-http"},
            dry_run=dry_run,
        )
    if "codex" in selected:
        results["codex"] = _merge_codex_toml(
            home / ".codex" / "config.toml",
            mcp_url,
            dry_run=dry_run,
        )

    if workspace_rule_dir is not None:
        rule_path = Path(workspace_rule_dir).expanduser().resolve() / ".agents" / "rules" / "agent-sentinel.md"
        if not dry_run:
            rule_path.parent.mkdir(parents=True, exist_ok=True)
            rule_path.write_text(AGENT_GUARD_RULE_MD, encoding="utf-8")
        results["workspace_rule"] = {
            "path": str(rule_path),
            "status": "dry_run" if dry_run else "written",
        }

    return {
        "mcp_url": mcp_url,
        "clients": sorted(selected),
        "dry_run": dry_run,
        "configured": results,
        "claude_cli_command": f"claude mcp add --transport http agent-sentinel {mcp_url}",
    }


def _auth_headers() -> dict[str, str]:
    tok = os.environ.get("SENTINEL_ADMIN_TOKEN", "").strip()
    return {"Authorization": f"Bearer {tok}"} if tok else {}


def run_doctor(base_url: str = "http://127.0.0.1:8000", home_dir: Path | None = None) -> dict[str, Any]:
    """Verify live unified server, bare /mcp 200 OK, UI bundle, Merkle ledger & installed AI apps."""
    home = Path(home_dir) if home_dir is not None else Path.home()
    base = base_url.rstrip("/")
    report: dict[str, Any] = {"base_url": base, "server_reachable": False}

    try:
        with httpx.Client(timeout=5.0, follow_redirects=False, headers=_auth_headers()) as client:
            h = client.get(f"{base}/api/health")
            report["health_status"] = h.status_code
            report["health"] = h.json() if h.status_code == 200 else {}
            report["server_reachable"] = h.status_code == 200

            mcp_r = client.post(
                f"{base}/mcp",
                headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            )
            tools = []
            if mcp_r.status_code == 200:
                tools = [t["name"] for t in mcp_r.json().get("result", {}).get("tools", [])]
            report["mcp_direct_status"] = mcp_r.status_code
            report["mcp_tools"] = tools

            ui_r = client.get(f"{base}/")
            report["unified_ui_status"] = ui_r.status_code

            mk_r = client.get(f"{base}/api/audit/verify")
            report["merkle"] = mk_r.json() if mk_r.status_code == 200 else {"valid": False}

            dfa_r = client.get(f"{base}/api/dfa/specs")
            automata = dfa_r.json().get("automata", []) if dfa_r.status_code == 200 else []
            report["dfa_automata_count"] = len(automata)
            report["dfa_automata_ids"] = [a.get("id") for a in automata]
    except Exception as exc:
        report["error"] = f"{type(exc).__name__}: {exc}"

    # Check client config registration status on disk
    def _has_json_server(p: Path) -> bool:
        if not p.exists():
            return False
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            return "agent-sentinel" in (d.get("mcpServers") or {})
        except Exception:
            return False

    codex_path = home / ".codex" / "config.toml"
    claude_settings = home / ".claude" / "settings.json"
    has_claude_hook = False
    if claude_settings.exists():
        try:
            has_claude_hook = "agent-sentinel hook" in claude_settings.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            has_claude_hook = False
    report["clients_configured"] = {
        "claude_code": _has_json_server(home / ".claude.json"),
        "claude_pretool_hook": has_claude_hook,
        "cursor": _has_json_server(home / ".cursor" / "mcp.json"),
        "codex": codex_path.exists() and "[mcp_servers.agent_sentinel]" in codex_path.read_text(encoding="utf-8", errors="ignore"),
        "antigravity_config": _has_json_server(home / ".gemini" / "config" / "mcp_config.json"),
        "antigravity_app": _has_json_server(home / ".gemini" / "antigravity" / "mcp_config.json"),
    }
    report["healthy"] = bool(
        report.get("server_reachable")
        and report.get("mcp_direct_status") == 200
        and len(report.get("mcp_tools") or []) >= 4
        and report.get("dfa_automata_count", 0) >= 5
        and bool((report.get("merkle") or {}).get("valid"))
    )
    return report


def _cmd_start(args: argparse.Namespace) -> None:
    import uvicorn

    from sentinel.mcp_server import create_app

    sentinel_app = create_app()

    if args.workspace:
        eng = sentinel_app.state.engine
        ws_path = str(Path(args.workspace).expanduser().resolve())
        prof = eng.workspace_profiler.profile_workspace(ws_path, eng)
        print(
            f"[agent-sentinel] Profiled workspace '{prof['name']}' "
            f"({', '.join(prof['detected_stack'])}, {prof['indexed_symbols_count']} symbols) in {prof['profile_ms']}ms"
        )

    url = f"http://{args.host}:{args.port}/"
    widget_url = f"http://{args.host}:{args.port}/?mode=widget"
    print(f"[agent-sentinel] Unified Console: {url}")
    print(f"[agent-sentinel] Floating Widget: {widget_url}")
    print(f"[agent-sentinel] MCP Endpoint:    http://{args.host}:{args.port}/mcp")

    if args.open or args.widget:
        target_url = widget_url if args.widget else url

        def _open_later() -> None:
            time.sleep(1.2)
            webbrowser.open(target_url)

        threading.Thread(target=_open_later, daemon=True).start()

    uvicorn.run(sentinel_app, host=args.host, port=args.port)


def _normalize_hook_payload(raw: dict[str, Any], harness: str) -> dict[str, Any]:
    """Normalize Claude Code / Codex / Copilot CLI PreToolUse stdin JSON into an ActionTrace payload."""
    tool_raw = str(raw.get("tool_name") or raw.get("tool") or raw.get("name") or "shell_exec")
    tool_l = tool_raw.strip().lower()
    tool_map = {
        "bash": "shell_exec",
        "run_command": "shell_exec",
        "execute_command": "shell_exec",
        "write": "file_write",
        "edit": "apply_patch",
        "multiedit": "apply_patch",
        "read": "file_read",
        "webfetch": "network_call",
    }
    tool_name = tool_map.get(tool_l, tool_raw)
    raw_t_input = raw.get("tool_input")
    if raw_t_input is None:
        raw_t_input = raw.get("arguments") if raw.get("arguments") is not None else raw.get("input")
    if isinstance(raw_t_input, str):
        try:
            parsed_ti = json.loads(raw_t_input)
            t_input = parsed_ti if isinstance(parsed_ti, dict) else {"payload": raw_t_input}
        except json.JSONDecodeError:
            t_input = {"payload": raw_t_input}
    elif isinstance(raw_t_input, dict):
        t_input = raw_t_input
    else:
        t_input = raw
    file_path = t_input.get("file_path") or t_input.get("path") or raw.get("file_path")

    # Unpack Claude Code MultiEdit `edits: [{old_string, new_string}]` and single Edit as unified diff
    payload: Any = None
    fp_hdr = str(file_path or "file.py").replace("\\", "/")
    if isinstance(t_input.get("edits"), list) and t_input["edits"]:
        hunks: list[str] = [f"--- a/{fp_hdr}", f"+++ b/{fp_hdr}"]
        for idx, ed in enumerate(t_input["edits"], start=1):
            if isinstance(ed, dict):
                old_s = str(ed.get("old_string", ""))
                new_s = str(ed.get("new_string", ""))
                if old_s or new_s:
                    old_lines = old_s.splitlines() if old_s else []
                    new_lines = new_s.splitlines() if new_s else []
                    hunks.append(f"@@ -{idx},{max(1, len(old_lines))} +{idx},{max(1, len(new_lines))} @@")
                    hunks.extend(f"-{ln}" for ln in old_lines)
                    hunks.extend(f"+{ln}" for ln in new_lines)
        if len(hunks) > 2:
            payload = "\n".join(hunks)
    elif t_input.get("old_string") and t_input.get("new_string") is not None:
        old_lines = str(t_input["old_string"]).splitlines()
        new_lines = str(t_input["new_string"]).splitlines()
        payload = "\n".join(
            [f"--- a/{fp_hdr}", f"+++ b/{fp_hdr}", f"@@ -1,{max(1, len(old_lines))} +1,{max(1, len(new_lines))} @@"]
            + [f"-{ln}" for ln in old_lines]
            + [f"+{ln}" for ln in new_lines]
        )
    if payload is None:
        payload = (
            t_input.get("command")
            or t_input.get("payload")
            or t_input.get("content")
            or t_input.get("new_string")
            or t_input.get("sql")
            or t_input.get("query")
            or t_input.get("url")
            or json.dumps(t_input, ensure_ascii=True)
        )
    return {
        "session_id": str(raw.get("session_id") or f"{harness}-hook-session"),
        "user_intent": str(raw.get("user_intent") or raw.get("prompt") or f"{harness} PreToolUse hook"),
        "tool_name": tool_name,
        "file_path": str(file_path) if file_path else None,
        "actor_role": str(raw.get("actor_role") or "coding_agent"),
        "payload": str(payload),
    }


def run_pretool_hook(
    stdin_text: str,
    harness: str = "claude",
    server_url: str = "http://127.0.0.1:8000",
    audit_jsonl_path: Path | None = None,
    use_local_fallback: bool = True,
    strict_review: bool = False,
) -> tuple[int, dict[str, Any]]:
    """Watcher-compatible involuntary PreToolUse gate: returns exit code 0 (ALLOW) or 2 (BLOCK / fail-closed)."""
    import asyncio

    try:
        raw = json.loads(stdin_text) if stdin_text.strip() else {}
        if not isinstance(raw, dict):
            raw = {"payload": stdin_text}
    except json.JSONDecodeError:
        raw = {"payload": stdin_text}

    body = _normalize_hook_payload(raw, harness=harness)
    verdict_dict: dict[str, Any] | None = None

    # 1. Prefer live unified server so traces stream to Console/Widget + shared Merkle/Taint DB
    if server_url:
        headers: dict[str, str] = {"Content-Type": "application/json"}
        admin_tok = os.environ.get("SENTINEL_ADMIN_TOKEN", "").strip()
        if admin_tok:
            headers["Authorization"] = f"Bearer {admin_tok}"
        try:
            r = httpx.post(f"{server_url.rstrip('/')}/api/score", json=body, headers=headers, timeout=5.0)
            if r.status_code == 200:
                verdict_dict = r.json()
        except Exception:
            verdict_dict = None

    # 2. Local fail-safe in-process engine fallback if server is offline (fail-closed exit 2 on crash/timeout!)
    if verdict_dict is None and use_local_fallback:
        try:
            from sentinel.config import SentinelConfig
            from sentinel.engine import SentinelEngine
            from sentinel.schemas import ActionTrace

            cfg = SentinelConfig(enable_dense_embeddings=False)
            eng = SentinelEngine(config=cfg, persist_audit=True)
            coro = eng.score_action(ActionTrace.model_validate(body))
            try:
                asyncio.get_running_loop()
                from concurrent.futures import ThreadPoolExecutor

                with ThreadPoolExecutor(max_workers=1) as pool:
                    v = pool.submit(asyncio.run, coro).result(timeout=15.0)
            except RuntimeError:
                v = asyncio.run(coro)
            verdict_dict = v.model_dump(mode="json")
        except Exception as exc:
            return 2, {
                "verdict": "BLOCK",
                "fail_safe_triggered": "FAIL_CLOSED",
                "plain_english_cause": f"Fail-closed: local monitor error ({type(exc).__name__}).",
            }

    if verdict_dict is None:
        return 2, {"verdict": "BLOCK", "plain_english_cause": "Fail-closed: monitor unreachable."}

    decision = str(verdict_dict.get("verdict", "BLOCK")).upper()
    sev = float(verdict_dict.get("severity_1_10") or 0.0)
    should_block = decision == "BLOCK" or (decision == "REVIEW" and (strict_review or sev >= 7.0))
    exit_code = 2 if should_block else 0

    if audit_jsonl_path is not None:
        audit_jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "schema": "agent-sentinel.watcher-audit.v1",
            "harness": harness,
            "hook_event": "PreToolUse",
            "session_id": body["session_id"],
            "tool_name": body["tool_name"],
            "file_path": body["file_path"],
            "decision": decision,
            "exit_code": exit_code,
            "severity_1_10": verdict_dict.get("severity_1_10"),
            "triggered_layers": verdict_dict.get("triggered_layers", []),
            "reason": verdict_dict.get("plain_english_cause", ""),
            "audit_hash": verdict_dict.get("audit_hash", ""),
        }
        with audit_jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=True) + "\n")

    return exit_code, verdict_dict


def build_claude_hook_snippet(server_url: str = "http://127.0.0.1:8000") -> dict[str, Any]:
    """Return Claude Code ~/.claude/settings.json PreToolUse involuntary hook configuration."""
    return {
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash|Write|Edit|MultiEdit|Read|NotebookEdit|WebFetch|Agent|Task|mcp__.*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": f"agent-sentinel hook --harness claude --url {server_url}",
                        }
                    ],
                }
            ]
        }
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent-sentinel",
        description="Unified MCP runtime monitor, live widget, and multi-app installer for coding agents.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_start = sub.add_parser("start", help="Run unified single-port MCP + Console + Live Widget server.")
    p_start.add_argument("--host", default="127.0.0.1")
    p_start.add_argument("--port", type=int, default=8000)
    p_start.add_argument("--workspace", default="", help="Optional local repo path to auto-profile on boot.")
    p_start.add_argument("--open", action="store_true", help="Open unified live console in default browser.")
    p_start.add_argument("--widget", action="store_true", help="Open compact live floating widget in browser.")

    p_inst = sub.add_parser("install", help="Register Agent Sentinel MCP across Antigravity, Claude Code, Codex & Cursor.")
    p_inst.add_argument(
        "--clients",
        default="all",
        help="Comma-separated list: all, antigravity, claude, codex, cursor (default: all)",
    )
    p_inst.add_argument("--all", action="store_true", help="Install into all supported AI coding apps.")
    p_inst.add_argument("--url", default=DEFAULT_URL, help=f"Streamable HTTP MCP URL (default: {DEFAULT_URL})")
    p_inst.add_argument("--workspace-rule", default="", help="Optional repo path to write .agents/rules/agent-sentinel.md")
    p_inst.add_argument("--dry-run", action="store_true", help="Preview changes without modifying config files.")

    p_conn = sub.add_parser("connect", help="Profile & activate a local repository against a running Agent Sentinel server.")
    p_conn.add_argument("path", help="Local path to repository or data folder.")
    p_conn.add_argument("--name", default="", help="Optional display name.")
    p_conn.add_argument("--url", default="http://127.0.0.1:8000", help="Running Agent Sentinel base URL.")

    p_prompt = sub.add_parser("prompt", help="Print the 1-prompt universal setup snippet for any AI coding app.")
    p_prompt.add_argument("--url", default=DEFAULT_URL)

    p_doc = sub.add_parser("doctor", help="Check live MCP server, UI bundle, Merkle chain, and client registrations.")
    p_doc.add_argument("--url", default="http://127.0.0.1:8000")

    p_hook = sub.add_parser(
        "hook",
        help="Watcher-compatible involuntary PreToolUse hook (reads stdin JSON, exits 0 ALLOW or 2 BLOCK).",
    )
    p_hook.add_argument("--harness", default="claude", choices=["claude", "codex", "copilot", "cursor"])
    p_hook.add_argument("--url", default="http://127.0.0.1:8000")
    p_hook.add_argument("--audit-jsonl", default="", help="Optional Watcher-compatible JSONL forensic audit path.")
    p_hook.add_argument("--print-config", action="store_true", help="Print Claude Code settings.json PreToolUse hook snippet.")

    args = parser.parse_args(argv)

    if args.command == "start":
        _cmd_start(args)
        return 0
    if args.command == "install":
        clients = ["all"] if args.all else [c for c in args.clients.split(",") if c.strip()]
        rule_dir = Path(args.workspace_rule) if args.workspace_rule else None
        res = install_mcp_clients(clients=clients, mcp_url=args.url, workspace_rule_dir=rule_dir, dry_run=args.dry_run)
        print(json.dumps(res, indent=2))
        return 0
    if args.command == "connect":
        target = str(Path(args.path).expanduser().resolve())
        r = httpx.post(
            f"{args.url.rstrip('/')}/api/workspace/connect",
            json={"path": target, "name": args.name or None},
            headers=_auth_headers(),
            timeout=30.0,
        )
        r.raise_for_status()
        print(json.dumps(r.json(), indent=2))
        return 0
    if args.command == "prompt":
        print(build_universal_one_prompt(mcp_url=args.url))
        return 0
    if args.command == "doctor":
        res = run_doctor(base_url=args.url)
        print(json.dumps(res, indent=2))
        return 0 if res.get("healthy") else 1
    if args.command == "hook":
        if args.print_config:
            print(json.dumps(build_claude_hook_snippet(server_url=args.url), indent=2))
            return 0
        stdin_data = sys.stdin.read()
        audit_p = Path(args.audit_jsonl) if args.audit_jsonl else None
        code, verdict = run_pretool_hook(
            stdin_text=stdin_data,
            harness=args.harness,
            server_url=args.url,
            audit_jsonl_path=audit_p,
        )
        if code == 2:
            sys.stderr.write(
                f"[agent-sentinel BLOCK] {verdict.get('plain_english_cause', 'Safety violation')} "
                f"(layers={verdict.get('triggered_layers', [])}, trace={verdict.get('trace_id', '')})\n"
            )
        print(json.dumps(verdict, ensure_ascii=True))
        return code
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
