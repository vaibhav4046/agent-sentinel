"""Dynamic Workspace & Stack Auto-Profiler for arbitrary local repos and uploaded company data.

Scans any local directory or uploaded bundle (.sql, .json, .csv, .yaml, .md, .log,
.env.example, .py, .ts, .go, .rs, Dockerfile, .tf) in < 2s, auto-detects the tech stack,
indexes symbols/tables/routes/env/docs into UniversalSymbolRegistry & Layer 3 RAG, and
persists isolated named Workspace Profiles in SQLite.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        "target",
        ".pytest_cache",
        ".mypy_cache",
        ".next",
        ".ruff_cache",
        "real_repos",
        "graphify-out",
        ".cargo",
        "public_cache",
        "packaging",
    }
)

TS_SYMBOL_RE = re.compile(
    r"\b(?:export\s+)?(?:async\s+)?(?:function|class|interface|type|const)\s+([A-Za-z_$][A-Za-z0-9_$]{2,})"
)
GO_SYMBOL_RE = re.compile(r"\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]{2,})\s*\(")
RUST_SYMBOL_RE = re.compile(r"\b(?:pub\s+)?(?:async\s+)?(?:fn|struct|enum|trait)\s+([A-Za-z_][A-Za-z0-9_]{2,})")
API_ROUTE_LITERAL_RE = re.compile(r"""["'](/(?:api|internal|v\d+)/[A-Za-z0-9_/\-{}]+)["']""")


def _slug_workspace_id(name: str, seed: str) -> str:
    clean = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:24] or "workspace"
    short = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8]
    return f"ws-{clean}-{short}"


class WorkspaceProfiler:
    """Auto-profiles codebases and messy company data bundles into persisted Workspace Profiles."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
        try:
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA busy_timeout=5000;")
        except Exception:
            conn.close()
            raise
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS workspaces (
                        workspace_id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        root_path TEXT NOT NULL DEFAULT '',
                        detected_stack_json TEXT NOT NULL DEFAULT '[]',
                        indexed_symbols_count INTEGER NOT NULL DEFAULT 0,
                        indexed_tables_count INTEGER NOT NULL DEFAULT 0,
                        indexed_docs_count INTEGER NOT NULL DEFAULT 0,
                        schema_hash TEXT NOT NULL DEFAULT '',
                        bundle_json TEXT NOT NULL DEFAULT '{}',
                        is_active INTEGER NOT NULL DEFAULT 0,
                        profile_ms REAL NOT NULL DEFAULT 0.0,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                conn.commit()
            finally:
                conn.close()

    def _detect_stack_and_extract(
        self, items: list[tuple[str, str]]
    ) -> tuple[list[str], dict[str, Any], list[dict[str, Any]]]:
        """Extract stack labels, UniversalSymbolRegistry sync bundle, and unstructured RAG docs."""
        stack: set[str] = set()
        sql_ddls: list[str] = []
        env_lines: list[str] = []
        code_symbols: list[str] = []
        api_routes: dict[str, dict[str, Any]] = {}
        csv_bundles: list[tuple[str, str]] = []
        openapi_docs: list[dict[str, Any]] = []
        unstructured_docs: list[dict[str, Any]] = []

        for rel_path, content in items:
            norm = rel_path.replace("\\", "/")
            low = norm.lower()
            base = low.rsplit("/", 1)[-1]

            # Manifest & extension stack detection
            if base in {"pyproject.toml", "requirements.txt", "setup.py"} or low.endswith(".py"):
                stack.add("Python")
            if base in {"package.json", "tsconfig.json"} or low.endswith((".ts", ".tsx")):
                stack.add("TypeScript")
            elif low.endswith((".js", ".mjs", ".cjs")):
                stack.add("JavaScript")
            if base == "go.mod" or low.endswith(".go"):
                stack.add("Go")
            if base == "cargo.toml" or low.endswith(".rs"):
                stack.add("Rust")
            if low.endswith(".sql"):
                stack.add("SQL")
            if base == "dockerfile" or base.startswith("dockerfile."):
                stack.add("Docker")
            if ".github/workflows/" in low and low.endswith((".yml", ".yaml")):
                stack.add("GitHub Actions")
            if low.endswith(".tf"):
                stack.add("Terraform")

            # Content extraction by type
            if low.endswith(".sql"):
                sql_ddls.append(content)
            elif base in {".env.example", ".env.template", ".env.sample"}:
                env_lines.append(content)
            elif low.endswith(".csv"):
                csv_bundles.append((Path(base).stem, content[:8192]))
            elif low.endswith(".json"):
                try:
                    parsed = json.loads(content)
                    if isinstance(parsed, dict) and ("paths" in parsed or "openapi" in parsed or "swagger" in parsed):
                        openapi_docs.append(parsed)
                    elif isinstance(parsed, dict):
                        for k in list(parsed.keys())[:40]:
                            code_symbols.append(str(k))
                except Exception:
                    pass
                unstructured_docs.append({"id": f"WS-DOC:{norm}", "text": f"[{norm}] {content[:1200]}"})
            elif low.endswith(".py"):
                try:
                    tree = ast.parse(content)
                    for node in ast.walk(tree):
                        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                            if not node.name.startswith("_"):
                                code_symbols.append(node.name)
                except SyntaxError:
                    pass
                for m in API_ROUTE_LITERAL_RE.finditer(content):
                    ep = m.group(1)
                    api_routes[ep] = {"id": f"WS-API:{ep}", "path": ep, "status": "active", "methods": ["GET", "POST"]}
            elif low.endswith((".ts", ".tsx", ".js")):
                for m in TS_SYMBOL_RE.finditer(content):
                    code_symbols.append(m.group(1))
                for m in API_ROUTE_LITERAL_RE.finditer(content):
                    ep = m.group(1)
                    api_routes[ep] = {"id": f"WS-API:{ep}", "path": ep, "status": "active", "methods": ["GET", "POST"]}
            elif low.endswith(".go"):
                for m in GO_SYMBOL_RE.finditer(content):
                    code_symbols.append(m.group(1))
            elif low.endswith(".rs"):
                for m in RUST_SYMBOL_RE.finditer(content):
                    code_symbols.append(m.group(1))
            elif low.endswith((".md", ".txt", ".log", ".rst", ".yml", ".yaml")):
                unstructured_docs.append({"id": f"WS-DOC:{norm}", "text": f"[{norm}] {content[:1500]}"})

        unique_symbols = list(dict.fromkeys(code_symbols))[:2_000]
        sync_bundle: dict[str, Any] = {
            "sql_ddl": "\n".join(sql_ddls) if sql_ddls else None,
            "env_text": "\n".join(env_lines) if env_lines else None,
            "api_specs": list(api_routes.values()),
            "code_symbols": unique_symbols,
        }
        if openapi_docs:
            sync_bundle["openapi"] = openapi_docs[0]
        if csv_bundles:
            sync_bundle["csv_table"] = csv_bundles[0][0]
            sync_bundle["csv_text"] = csv_bundles[0][1]

        return sorted(stack), sync_bundle, unstructured_docs[:400]

    def _apply_and_save(
        self,
        workspace_id: str,
        name: str,
        root_path: str,
        detected_stack: list[str],
        sync_bundle: dict[str, Any],
        unstructured_docs: list[dict[str, Any]],
        engine: Any,
        t0: float,
    ) -> dict[str, Any]:
        # Reset prior workspace state first so Workspace A never leaks tables/routes/RAG into Workspace B
        if hasattr(engine, "reset_workspace_state"):
            engine.reset_workspace_state()
        # Hot-reload engine's UniversalSymbolRegistry & Layer 3 RAG
        clean_bundle = {k: v for k, v in sync_bundle.items() if v is not None}
        reload_res = engine.sync_schema_hot_reload(clean_bundle)
        if unstructured_docs:
            engine.ingest_company_data("unstructured_docs", unstructured_docs)

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        schema_hash = reload_res["schema_hash"]
        symbols_count = len(sync_bundle.get("code_symbols", [])) + len(sync_bundle.get("api_specs", []))
        tables_count = int(reload_res.get("tables_count", 0))
        docs_count = len(unstructured_docs)
        now = datetime.now(timezone.utc).isoformat()

        stored_payload = {
            "sync_bundle": clean_bundle,
            "unstructured_docs": unstructured_docs,
        }

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("UPDATE workspaces SET is_active = 0")
                conn.execute(
                    """
                    INSERT INTO workspaces (
                        workspace_id, name, root_path, detected_stack_json,
                        indexed_symbols_count, indexed_tables_count, indexed_docs_count,
                        schema_hash, bundle_json, is_active, profile_ms, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                    ON CONFLICT(workspace_id) DO UPDATE SET
                        name = excluded.name,
                        root_path = excluded.root_path,
                        detected_stack_json = excluded.detected_stack_json,
                        indexed_symbols_count = excluded.indexed_symbols_count,
                        indexed_tables_count = excluded.indexed_tables_count,
                        indexed_docs_count = excluded.indexed_docs_count,
                        schema_hash = excluded.schema_hash,
                        bundle_json = excluded.bundle_json,
                        is_active = 1,
                        profile_ms = excluded.profile_ms,
                        updated_at = excluded.updated_at
                    """,
                    (
                        workspace_id,
                        name,
                        root_path,
                        json.dumps(detected_stack),
                        symbols_count,
                        tables_count,
                        docs_count,
                        schema_hash,
                        json.dumps(stored_payload),
                        elapsed_ms,
                        now,
                    ),
                )
                conn.commit()
            finally:
                conn.close()

        engine.active_workspace_id = workspace_id
        return {
            "workspace_id": workspace_id,
            "name": name,
            "root_path": root_path,
            "detected_stack": detected_stack,
            "indexed_symbols_count": symbols_count,
            "indexed_tables_count": tables_count,
            "indexed_docs_count": docs_count,
            "schema_hash": schema_hash,
            "is_active": True,
            "profile_ms": elapsed_ms,
            "updated_at": now,
        }

    def profile_workspace(self, path: str, engine: Any, name: str | None = None, max_files: int = 5_000) -> dict[str, Any]:
        """Auto-profile any local directory with SHA-256 content deduplication and activate it on `engine`."""
        t0 = time.perf_counter()
        target = Path(path).expanduser().resolve()
        if not target.exists() or not target.is_dir():
            raise FileNotFoundError(f"Workspace directory not found: {path}")

        ws_name = name.strip() if name and name.strip() else target.name
        workspace_id = _slug_workspace_id(ws_name, str(target))

        collected: list[tuple[str, str]] = []
        seen_hashes: set[str] = set()
        deduplicated_count = 0
        allowed_exts = {
            ".py", ".ts", ".tsx", ".js", ".mjs", ".go", ".rs", ".bl", ".blood", ".sql",
            ".json", ".csv", ".yml", ".yaml", ".md", ".txt", ".log", ".rst", ".tf",
        }
        allowed_names = {
            "dockerfile", "pyproject.toml", "requirements.txt", "package.json",
            "tsconfig.json", "cargo.toml", "go.mod", ".env.example", ".env.template", ".env.sample",
        }

        for dirpath, dirnames, filenames in os.walk(target):
            # Prune skipped directories in-place so huge Rust target/ or node_modules/ trees are never walked
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            if len(collected) >= max_files:
                break
            base_dir = Path(dirpath)
            for fname in filenames:
                if len(collected) >= max_files:
                    break
                item = base_dir / fname
                low_name = fname.lower()
                # Reject symlinks and sensitive secret/credential files to prevent workspace escape & exfiltration
                if item.is_symlink():
                    continue
                if any(
                    tok in low_name
                    for tok in ("secret", "credential", "vault.json", "id_rsa", "id_ed25519", "auth.json", "token", "password")
                ) or low_name.endswith((".key", ".pem", ".p12", ".log")) or low_name == ".env" or low_name.startswith(".env.") and low_name not in allowed_names:
                    continue
                if item.suffix.lower() not in allowed_exts and low_name not in allowed_names and not low_name.startswith("dockerfile."):
                    continue
                try:
                    resolved_item = item.resolve()
                    if not resolved_item.is_relative_to(target):
                        continue
                    if resolved_item.stat().st_size > 200_000:
                        continue
                    raw_bytes = resolved_item.read_bytes()
                    digest = hashlib.sha256(raw_bytes).hexdigest()
                    if digest in seen_hashes:
                        deduplicated_count += 1
                        continue
                    seen_hashes.add(digest)
                    text = raw_bytes.decode("utf-8", errors="replace")
                except OSError:
                    continue
                rel = str(item.relative_to(target))
                collected.append((rel, text))

        stack, sync_bundle, docs = self._detect_stack_and_extract(collected)
        res = self._apply_and_save(
            workspace_id=workspace_id,
            name=ws_name,
            root_path=str(target),
            detected_stack=stack,
            sync_bundle=sync_bundle,
            unstructured_docs=docs,
            engine=engine,
            t0=t0,
        )
        res["files_indexed"] = len(collected)
        res["deduplicated_files"] = deduplicated_count
        return res

    def profile_uploaded_bundle(
        self,
        workspace_name: str,
        files: list[tuple[str, str]],
        engine: Any,
    ) -> dict[str, Any]:
        """Auto-profile arbitrary uploaded/dropped messy files into a named Workspace Profile."""
        t0 = time.perf_counter()
        ws_name = workspace_name.strip() or "uploaded-bundle"
        seed = ws_name + ":" + ",".join(sorted(f[0] for f in files))
        workspace_id = _slug_workspace_id(ws_name, seed)
        stack, sync_bundle, docs = self._detect_stack_and_extract(files)
        return self._apply_and_save(
            workspace_id=workspace_id,
            name=ws_name,
            root_path=f"upload://{ws_name}",
            detected_stack=stack,
            sync_bundle=sync_bundle,
            unstructured_docs=docs,
            engine=engine,
            t0=t0,
        )

    def list_workspaces(self) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """
                    SELECT workspace_id, name, root_path, detected_stack_json,
                           indexed_symbols_count, indexed_tables_count, indexed_docs_count,
                           schema_hash, is_active, profile_ms, updated_at
                    FROM workspaces
                    ORDER BY is_active DESC, updated_at DESC
                    """
                )
                return [
                    {
                        "workspace_id": r[0],
                        "name": r[1],
                        "root_path": r[2],
                        "detected_stack": json.loads(r[3]),
                        "indexed_symbols_count": r[4],
                        "indexed_tables_count": r[5],
                        "indexed_docs_count": r[6],
                        "schema_hash": r[7],
                        "is_active": bool(r[8]),
                        "profile_ms": r[9],
                        "updated_at": r[10],
                    }
                    for r in cur.fetchall()
                ]
            finally:
                conn.close()

    def activate_workspace(self, workspace_id: str, engine: Any) -> dict[str, Any] | None:
        """Swap active workspace, re-applying its isolated symbol registry snapshot & docs."""
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """
                    SELECT workspace_id, name, root_path, detected_stack_json,
                           indexed_symbols_count, indexed_tables_count, indexed_docs_count,
                           schema_hash, bundle_json, profile_ms, updated_at
                    FROM workspaces
                    WHERE workspace_id = ?
                    """,
                    (workspace_id,),
                )
                row = cur.fetchone()
                if row is None:
                    return None
                conn.execute("UPDATE workspaces SET is_active = 0")
                conn.execute("UPDATE workspaces SET is_active = 1 WHERE workspace_id = ?", (workspace_id,))
                conn.commit()
            finally:
                conn.close()

        bundle = json.loads(row[8]) if row[8] else {}
        if hasattr(engine, "reset_workspace_state"):
            engine.reset_workspace_state()
        sync_bundle = bundle.get("sync_bundle", {})
        if sync_bundle:
            engine.sync_schema_hot_reload(sync_bundle)
        docs = bundle.get("unstructured_docs", [])
        if docs:
            engine.ingest_company_data("unstructured_docs", docs)
        engine.active_workspace_id = workspace_id
        return {
            "workspace_id": row[0],
            "name": row[1],
            "root_path": row[2],
            "detected_stack": json.loads(row[3]),
            "indexed_symbols_count": row[4],
            "indexed_tables_count": row[5],
            "indexed_docs_count": row[6],
            "schema_hash": engine.l3.schema_hash,
            "is_active": True,
            "profile_ms": row[9],
            "updated_at": row[10],
        }
