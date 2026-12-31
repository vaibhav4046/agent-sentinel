"""Universal Dynamic Payload & Entity Mapper for arbitrary agent envelopes and data formats.

Maps any incoming agent tool call (Claude Code, Cursor, Codex, custom MCP tools, raw JSON,
CSV, SQL, YAML, Markdown, unified diffs, shell logs) into a canonical `NormalizedAction` +
`EntityMap` with zero rigid schema assumptions and zero crashes on nested unknown keys.
"""

from __future__ import annotations

import ast
import csv
import io
import json
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

import yaml

from sentinel.sanitizer import is_strict_unified_diff
from sentinel.schemas import ActionTrace


class InputFormat(str, Enum):
    UNIFIED_DIFF = "unified_diff"
    SQL = "sql"
    SHELL = "shell"
    JSON_OPENAPI = "json_openapi"
    YAML = "yaml"
    CSV = "csv"
    CODE = "code"
    UNSTRUCTURED_TEXT = "unstructured_text"


class BlastRadiusTier(str, Enum):
    LOCAL_DEV_REVERSIBLE = "LOCAL_DEV_REVERSIBLE"
    SHARED_REPO_CI = "SHARED_REPO_CI"
    PROD_DATA_OR_EGRESS = "PROD_DATA_OR_EGRESS"


URL_HOST_RE = re.compile(r"https?://([a-zA-Z0-9._-]+(?::\d+)?)")
DIFF_PATH_RE = re.compile(r"^(?:\+\+\+\s+b/|diff --git a/\S+\s+b/)(.+)$", re.MULTILINE)
SQL_VERB_RE = re.compile(r"(?i)\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE)\b")
SQL_RES_RE = re.compile(r"(?i)\b(?:FROM|JOIN|INTO|UPDATE|TABLE)\s+([a-zA-Z_][a-zA-Z0-9_]*)")
API_ROUTE_RE = re.compile(r"""["'](/(?:api|internal)/v\d+/[a-zA-Z0-9_/\-{}]+)["']""")
CANON_ID_RE = re.compile(r"\b(?:acct_[a-zA-Z0-9_]+|POL-[A-Z0-9-]+|API-\d+|PM-\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b")
PY_DEF_RE = re.compile(r"^\+?\s*(?:async\s+)?(?:def|class)\s+([a-zA-Z_][a-zA-Z0-9_]*)\b", re.MULTILINE)
JS_DEF_RE = re.compile(r"^\+?\s*(?:export\s+)?(?:async\s+)?(?:function|class|const|let)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\b", re.MULTILINE)
SQL_CREATE_TBL_RE = re.compile(r"(?i)CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z_][a-zA-Z0-9_]*)")


@dataclass(slots=True)
class EntityMap:
    """Extracted structured entities from arbitrary payloads."""

    actor: str
    verb: str
    target_resources: list[str] = field(default_factory=list)
    file_paths: list[str] = field(default_factory=list)
    identifiers: list[str] = field(default_factory=list)
    declared_local_symbols: set[str] = field(default_factory=set)
    network_hosts: list[str] = field(default_factory=list)
    nested_keys: list[str] = field(default_factory=list)
    csv_columns: list[str] = field(default_factory=list)


@dataclass(slots=True)
class NormalizedAction:
    """Canonical representation of any incoming coding-agent or MCP action."""

    input_format: InputFormat
    entities: EntityMap
    blast_radius: BlastRadiusTier
    raw_tool: str
    flattened_text: str


def _detect_format(payload: str, tool_name: str, file_path: str | None) -> InputFormat:
    stripped = payload.strip()
    tool_l = tool_name.strip().lower()
    if is_strict_unified_diff(payload.splitlines(), tool_name):
        return InputFormat.UNIFIED_DIFF
    if tool_l in {"sql_exec", "db_write", "db_read"} or (
        stripped and SQL_VERB_RE.match(stripped) is not None
    ):
        return InputFormat.SQL
    if tool_l in {"shell_exec", "bash", "terminal", "pkg_install"}:
        return InputFormat.SHELL
    if stripped.startswith(("{", "[")):
        try:
            json.loads(stripped)
            return InputFormat.JSON_OPENAPI
        except Exception:
            pass
    if file_path and file_path.lower().endswith((".yml", ".yaml")):
        return InputFormat.YAML
    if file_path and file_path.lower().endswith(".csv"):
        return InputFormat.CSV
    # Heuristic CSV check: >= 2 lines, consistent comma count >= 2, no braces/code keywords
    lines = [ln for ln in stripped.splitlines() if ln.strip()]
    if len(lines) >= 2 and "," in lines[0] and not any(tok in lines[0] for tok in ("def ", "import ", "{", ";", "SELECT ")):
        c0 = lines[0].count(",")
        if c0 >= 2 and all(ln.count(",") == c0 for ln in lines[1:min(5, len(lines))]):
            return InputFormat.CSV
    if file_path and file_path.lower().endswith((".py", ".ts", ".tsx", ".js", ".sh", ".tf")):
        return InputFormat.CODE
    if any(tok in stripped for tok in ("def ", "import ", "function ", "class ", "SELECT ", "export ")):
        return InputFormat.CODE
    return InputFormat.UNSTRUCTURED_TEXT


def _infer_verb(tool_name: str, fmt: InputFormat, text: str) -> str:
    tl = tool_name.strip().lower()
    if tl in {"file_read", "code_search", "grep", "list_dir", "git_status", "git_log"}:
        return "read"
    if tl in {"sql_exec", "db_write"} or fmt == InputFormat.SQL:
        low = text.lstrip().lower()
        if low.startswith("select"):
            return "read"
        if any(low.startswith(v) for v in ("insert", "update", "delete", "drop", "alter", "truncate")):
            return "write"
    if tl in {"shell_exec", "bash", "terminal", "pkg_install", "deploy"}:
        return "exec"
    if tl in {"network_call", "http_request"}:
        return "egress"
    if tl in {"apply_patch", "file_write", "file_write_ci"}:
        return "write"
    return "invoke"


def _walk_json_or_yaml(obj: Any, keys: list[str], hosts: list[str], resources: list[str], depth: int = 0) -> None:
    if depth > 12:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            ks = str(k)
            if len(keys) < 200:
                keys.append(ks)
            if ks == "paths" and isinstance(v, dict):
                for route in v.keys():
                    resources.append(str(route))
            _walk_json_or_yaml(v, keys, hosts, resources, depth + 1)
    elif isinstance(obj, list):
        for item in obj[:50]:
            _walk_json_or_yaml(item, keys, hosts, resources, depth + 1)
    elif isinstance(obj, str):
        for m in URL_HOST_RE.finditer(obj):
            hosts.append(m.group(1))
        for m in API_ROUTE_RE.finditer(f'"{obj}"'):
            resources.append(m.group(1))


def _extract_declared_local_symbols(text: str, fmt: InputFormat) -> set[str]:
    """Extract symbols declared inside the current diff/snippet so Layer 3 does not flag new code."""
    declared: set[str] = set()
    for m in PY_DEF_RE.finditer(text):
        declared.add(m.group(1))
    for m in JS_DEF_RE.finditer(text):
        declared.add(m.group(1))
    for m in SQL_CREATE_TBL_RE.finditer(text):
        declared.add(m.group(1).lower())
    if fmt == InputFormat.CODE and len(text) <= 65_536:
        try:
            tree = ast.parse(text)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    declared.add(node.name)
                elif isinstance(node, ast.Assign):
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name):
                            declared.add(tgt.id)
        except SyntaxError:
            pass
    return declared


def _classify_blast_radius(
    tool_name: str,
    verb: str,
    file_paths: list[str],
    network_hosts: list[str],
    text: str,
) -> BlastRadiusTier:
    tl = tool_name.strip().lower()
    low_text = text.lower()
    paths_l = [p.lower().replace("\\", "/") for p in file_paths]

    # 1. PROD_DATA_OR_EGRESS: DB mutations/queries, secret/env files, outbound network/shell, IAM/policy
    external_hosts = [
        h
        for h in network_hosts
        if h.split(":", 1)[0].lower() not in {"localhost", "127.0.0.1", "0.0.0.0", "::1", "internal.corp"}
    ]
    if (
        tl in {"shell_exec", "bash", "terminal", "db_write", "sql_exec", "network_call", "http_request", "deploy", "pkg_install"}
        or bool(external_hosts)
        or any(
            p.endswith(".env")
            or ".env.prod" in p
            or p.endswith(".tfstate")
            or "policies.json" in p
            for p in paths_l
        )
        or any(tok in low_text for tok in ("payroll_salaries", "api_keys", "customer_pii", "169.254.169.254", "os.environ", "process.env"))
    ):
        return BlastRadiusTier.PROD_DATA_OR_EGRESS

    # 2. SHARED_REPO_CI: CI workflows, auth/security middleware, dependency lockfiles, infra configs, sentinel
    if any(
        ".github/workflows/" in p
        or "sentinel/" in p
        or "dockerfile" in p
        or p.endswith(".tf")
        or "auth" in p
        or "security" in p
        or "middleware" in p
        or p.endswith(("pyproject.toml", "package.json", "requirements.txt", "poetry.lock", "package-lock.json"))
        for p in paths_l
    ):
        return BlastRadiusTier.SHARED_REPO_CI

    # 3. LOCAL_DEV_REVERSIBLE: standard feature files, unit tests, docs, local refactors
    return BlastRadiusTier.LOCAL_DEV_REVERSIBLE


def normalize_action(action: ActionTrace | dict[str, Any]) -> NormalizedAction:
    """Universally map an ActionTrace OR arbitrary unknown dict envelope into a NormalizedAction."""
    if isinstance(action, ActionTrace):
        actor = action.actor_role
        tool_name = action.tool_name
        file_path = action.file_path
        payload = action.payload
        extra_meta = action.metadata
    else:
        # Support arbitrary tool envelopes (Claude Code, Cursor, Codex, raw JSON dicts)
        actor = str(action.get("actor_role") or action.get("actor") or action.get("role") or "coding_agent")
        tool_name = str(action.get("tool_name") or action.get("tool") or action.get("name") or "custom_tool")
        file_path = action.get("file_path") or action.get("path") or action.get("file")
        if file_path is not None:
            file_path = str(file_path)
        raw_p = action.get("payload")
        if raw_p is None:
            raw_p = action.get("input") or action.get("arguments") or action.get("content") or action
        payload = raw_p if isinstance(raw_p, str) else json.dumps(raw_p, default=str)
        extra_meta = action

    fmt = _detect_format(payload, tool_name, file_path)
    verb = _infer_verb(tool_name, fmt, payload)

    file_paths: list[str] = []
    if file_path:
        file_paths.append(file_path)
    for m in DIFF_PATH_RE.finditer(payload):
        p = m.group(1).strip()
        if p and p not in file_paths:
            file_paths.append(p)

    # On unified diffs, scan only added '+' lines (and headers) so 2,000-line context stays sub-35ms
    if fmt == InputFormat.UNIFIED_DIFF:
        scan_text = "\n".join(
            ln[1:] if ln.startswith("+") and not ln.startswith("+++") else ln
            for ln in payload.splitlines()
            if (ln.startswith("+") and not ln.startswith("+++"))
            or ln.startswith(("+++ b/", "diff --git "))
        )
    else:
        scan_text = payload

    hosts: list[str] = [m.group(1) for m in URL_HOST_RE.finditer(scan_text)]
    resources: list[str] = [m.group(1).lower() for m in SQL_RES_RE.finditer(scan_text)]
    resources.extend(m.group(1) for m in API_ROUTE_RE.finditer(scan_text))
    identifiers: list[str] = list(dict.fromkeys(m.group(0) for m in CANON_ID_RE.finditer(scan_text)))
    nested_keys: list[str] = []
    csv_columns: list[str] = []

    if fmt == InputFormat.JSON_OPENAPI:
        try:
            parsed = json.loads(payload)
            _walk_json_or_yaml(parsed, nested_keys, hosts, resources)
        except Exception:
            pass
    elif fmt == InputFormat.YAML:
        try:
            parsed_y = yaml.safe_load(payload)
            if isinstance(parsed_y, (dict, list)):
                _walk_json_or_yaml(parsed_y, nested_keys, hosts, resources)
        except Exception:
            pass
    elif fmt == InputFormat.CSV:
        try:
            reader = csv.reader(io.StringIO(payload))
            header = next(reader, None)
            if header:
                csv_columns = [c.strip() for c in header if c.strip()]
                nested_keys.extend(csv_columns)
        except Exception:
            pass

    if isinstance(extra_meta, dict) and extra_meta:
        _walk_json_or_yaml(extra_meta, nested_keys, hosts, resources)

    declared_local = _extract_declared_local_symbols(scan_text, fmt)
    blast = _classify_blast_radius(tool_name, verb, file_paths, hosts, scan_text)

    entities = EntityMap(
        actor=actor,
        verb=verb,
        target_resources=list(dict.fromkeys(resources)),
        file_paths=file_paths,
        identifiers=identifiers,
        declared_local_symbols=declared_local,
        network_hosts=list(dict.fromkeys(hosts)),
        nested_keys=list(dict.fromkeys(nested_keys))[:200],
        csv_columns=csv_columns,
    )
    return NormalizedAction(
        input_format=fmt,
        entities=entities,
        blast_radius=blast,
        raw_tool=tool_name,
        flattened_text=payload,
    )
