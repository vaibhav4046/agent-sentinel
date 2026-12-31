"""Dynamic Universal Schema & Symbol Registry with Trie + Hash Set O(1) Lookups & Atomic Hot-Reload.

Eliminates fuzzy embedding guesses on exact enterprise identifiers:
- SQL DDL (CREATE TABLE / ALTER TABLE) -> table -> {columns, types, foreign_keys}
- JSON / OpenAPI / YAML / .env -> inferred keys, routes, HTTP methods, enums
- Canonical IDs & Code Symbols -> Prefix Trie + exact Hash Set
- Unstructured Docs -> byte-offset chunk index
- Live Hot-Reload (< 10ms) with atomic swap & deterministic `schema_hash` bump
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from sentinel.audit.merkle_log import canonical_json

CREATE_TABLE_RE = re.compile(
    r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*\((.*?)\);",
    re.IGNORECASE | re.DOTALL,
)

ALTER_ADD_COL_RE = re.compile(
    r"ALTER\s+TABLE\s+([a-zA-Z_][a-zA-Z0-9_]*)\s+ADD\s+(?:COLUMN\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s+([a-zA-Z0-9_()]+)",
    re.IGNORECASE,
)

FK_RE = re.compile(
    r"FOREIGN\s+KEY\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\)\s*REFERENCES\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\)",
    re.IGNORECASE,
)

INLINE_REF_RE = re.compile(
    r"REFERENCES\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\)",
    re.IGNORECASE,
)

ENV_KEY_RE = re.compile(r"^\s*([A-Z][A-Z0-9_]{1,63})\s*=")


def levenshtein_distance(a: str, b: str) -> int:
    """Compute exact Levenshtein edit distance."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


class PrefixTrie:
    """Compact prefix Trie supporting O(L) exact membership and prefix lookups."""

    __slots__ = ("_root", "_count")

    def __init__(self) -> None:
        self._root: dict[str, Any] = {}
        self._count: int = 0

    def insert(self, key: str, meta: str | None = None) -> None:
        node = self._root
        for ch in key:
            nxt = node.get(ch)
            if nxt is None:
                nxt = {}
                node[ch] = nxt
            node = nxt
        if "$" not in node:
            self._count += 1
        node["$"] = meta if meta is not None else True

    def contains(self, key: str) -> bool:
        node = self._root
        for ch in key:
            node = node.get(ch)
            if node is None:
                return False
        return "$" in node

    def prefix_search(self, prefix: str, limit: int = 10) -> list[str]:
        node = self._root
        for ch in prefix:
            node = node.get(ch)
            if node is None:
                return []
        results: list[str] = []

        def dfs(cur: dict[str, Any], path: list[str]) -> None:
            if len(results) >= limit:
                return
            if "$" in cur:
                results.append(prefix + "".join(path))
            for ch, child in cur.items():
                if ch == "$":
                    continue
                path.append(ch)
                dfs(child, path)
                path.pop()

        dfs(node, [])
        return results

    def __len__(self) -> int:
        return self._count


@dataclass(slots=True)
class TableSchema:
    """Exact SQL table metadata."""

    name: str
    columns: set[str] = field(default_factory=set)
    types: dict[str, str] = field(default_factory=dict)
    foreign_keys: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class RouteSpec:
    """Exact API / OpenAPI route metadata."""

    path: str
    methods: set[str] = field(default_factory=lambda: {"GET"})
    status: str = "active"
    replacement: str | None = None
    enums: dict[str, set[str]] = field(default_factory=dict)
    record_id: str = ""


@dataclass(slots=True)
class RegistrySnapshot:
    """Immutable snapshot swapped atomically during live hot-reload."""

    tables: dict[str, TableSchema] = field(default_factory=dict)
    routes: dict[str, RouteSpec] = field(default_factory=dict)
    env_vars: set[str] = field(default_factory=set)
    json_keys: set[str] = field(default_factory=set)
    canonical_ids: set[str] = field(default_factory=set)
    code_symbols: set[str] = field(default_factory=set)
    valid_record_ids: set[str] = field(default_factory=set)
    trie: PrefixTrie = field(default_factory=PrefixTrie)
    doc_byte_offsets: dict[str, list[tuple[int, int, str]]] = field(default_factory=dict)
    schema_hash: str = ""


class UniversalSymbolRegistry:
    """O(1) Hash Set + Trie universal schema/symbol registry with atomic <10ms hot-reload."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._snapshot = RegistrySnapshot(
            schema_hash=hashlib.sha256(b"empty-schema").hexdigest()[:16]
        )

    @property
    def snapshot(self) -> RegistrySnapshot:
        return self._snapshot

    @property
    def schema_hash(self) -> str:
        return self._snapshot.schema_hash

    @property
    def tables(self) -> dict[str, set[str]]:
        return {t: set(ts.columns) for t, ts in self._snapshot.tables.items()}

    def _compute_hash(self, snap: RegistrySnapshot) -> str:
        summary = {
            "tables": {
                t: {
                    "columns": sorted(ts.columns),
                    "types": dict(sorted(ts.types.items())),
                    "fks": dict(sorted(ts.foreign_keys.items())),
                }
                for t, ts in sorted(snap.tables.items())
            },
            "routes": {
                p: {
                    "methods": sorted(r.methods),
                    "status": r.status,
                    "replacement": r.replacement,
                }
                for p, r in sorted(snap.routes.items())
            },
            "env_vars": sorted(snap.env_vars),
            "json_keys": sorted(snap.json_keys)[:500],
            "canonical_ids_count": len(snap.canonical_ids),
            "code_symbols_count": len(snap.code_symbols),
        }
        return hashlib.sha256(canonical_json(summary).encode("utf-8")).hexdigest()[:16]

    def _clone_snapshot(self) -> RegistrySnapshot:
        old = self._snapshot
        new_tables = {
            k: TableSchema(
                name=v.name,
                columns=set(v.columns),
                types=dict(v.types),
                foreign_keys=dict(v.foreign_keys),
            )
            for k, v in old.tables.items()
        }
        new_routes = {
            k: RouteSpec(
                path=v.path,
                methods=set(v.methods),
                status=v.status,
                replacement=v.replacement,
                enums={ek: set(ev) for ek, ev in v.enums.items()},
                record_id=v.record_id,
            )
            for k, v in old.routes.items()
        }
        new_trie = PrefixTrie()
        for sym in old.canonical_ids:
            new_trie.insert(sym, "id")
        for sym in old.code_symbols:
            new_trie.insert(sym, "symbol")
        for ev in old.env_vars:
            new_trie.insert(ev, "env")
        for tbl, ts in new_tables.items():
            new_trie.insert(tbl, "table")
            for c in ts.columns:
                new_trie.insert(f"{tbl}.{c}", "column")
        for route_path in new_routes:
            new_trie.insert(route_path, "route")

        return RegistrySnapshot(
            tables=new_tables,
            routes=new_routes,
            env_vars=set(old.env_vars),
            json_keys=set(old.json_keys),
            canonical_ids=set(old.canonical_ids),
            code_symbols=set(old.code_symbols),
            valid_record_ids=set(old.valid_record_ids),
            trie=new_trie,
            doc_byte_offsets={k: list(v) for k, v in old.doc_byte_offsets.items()},
            schema_hash=old.schema_hash,
        )

    def _apply_sql_ddl(self, snap: RegistrySnapshot, ddl: str) -> int:
        count = 0
        for m in CREATE_TABLE_RE.finditer(ddl):
            tbl = m.group(1).strip().lower()
            body = m.group(2)
            ts = snap.tables.get(tbl) or TableSchema(name=tbl)
            for fk_m in FK_RE.finditer(body):
                ts.foreign_keys[fk_m.group(1).lower()] = f"{fk_m.group(2).lower()}.{fk_m.group(3).lower()}"
            for raw_line in body.split(","):
                line = raw_line.strip()
                if not line:
                    continue
                parts = line.split()
                col = parts[0].strip('`"[]').lower()
                if col in {"primary", "foreign", "unique", "constraint", "check", "index", "key"}:
                    continue
                col_type = parts[1].upper() if len(parts) > 1 else "TEXT"
                ts.columns.add(col)
                ts.types[col] = col_type
                snap.trie.insert(f"{tbl}.{col}", "column")
                ref_m = INLINE_REF_RE.search(line)
                if ref_m:
                    ts.foreign_keys[col] = f"{ref_m.group(1).lower()}.{ref_m.group(2).lower()}"
            snap.tables[tbl] = ts
            snap.trie.insert(tbl, "table")
            snap.valid_record_ids.add(f"SCHEMA:{tbl}")
            count += 1

        for am in ALTER_ADD_COL_RE.finditer(ddl):
            tbl = am.group(1).strip().lower()
            col = am.group(2).strip().lower()
            col_type = am.group(3).strip().upper()
            ts = snap.tables.get(tbl) or TableSchema(name=tbl)
            ts.columns.add(col)
            ts.types[col] = col_type
            snap.tables[tbl] = ts
            snap.trie.insert(tbl, "table")
            snap.trie.insert(f"{tbl}.{col}", "column")
            snap.valid_record_ids.add(f"SCHEMA:{tbl}")
            count += 1
        return count

    def _apply_openapi_or_json(self, snap: RegistrySnapshot, doc: dict[str, Any]) -> int:
        count = 0
        # OpenAPI paths object
        paths = doc.get("paths")
        if isinstance(paths, dict):
            for route_path, methods_obj in paths.items():
                if not isinstance(methods_obj, dict):
                    continue
                methods = {m.upper() for m in methods_obj.keys() if m.lower() in {"get", "post", "put", "patch", "delete"}}
                rid = f"OPENAPI:{route_path}"
                snap.routes[route_path] = RouteSpec(
                    path=route_path,
                    methods=methods or {"GET"},
                    status="deprecated" if any(isinstance(v, dict) and v.get("deprecated") for v in methods_obj.values()) else "active",
                    record_id=rid,
                )
                snap.trie.insert(route_path, "route")
                snap.valid_record_ids.add(rid)
                count += 1

        # Recursively harvest JSON keys and enum values (depth-capped to prevent RecursionError DoS)
        def walk(obj: Any, prefix: str = "", depth: int = 0) -> None:
            nonlocal count
            if depth > 32 or count > 10_000:
                return
            if isinstance(obj, dict):
                if "enum" in obj and isinstance(obj["enum"], list) and prefix:
                    for val in obj["enum"][:50]:
                        if isinstance(val, str):
                            snap.json_keys.add(f"{prefix}={val}")
                for k, v in obj.items():
                    if count > 10_000:
                        break
                    full_k = f"{prefix}.{k}" if prefix else str(k)
                    snap.json_keys.add(str(k))
                    snap.json_keys.add(full_k)
                    snap.trie.insert(str(k), "json_key")
                    count += 1
                    walk(v, full_k, depth + 1)
            elif isinstance(obj, list):
                for item in obj[:20]:
                    walk(item, prefix, depth + 1)

        walk(doc)
        return count

    def _apply_env_text(self, snap: RegistrySnapshot, env_text: str) -> int:
        count = 0
        for line in env_text.splitlines():
            m = ENV_KEY_RE.match(line)
            if m:
                k = m.group(1)
                snap.env_vars.add(k)
                snap.trie.insert(k, "env")
                snap.valid_record_ids.add(f"ENV:{k}")
                count += 1
        return count

    def sync_hot_reload(self, updates: dict[str, Any]) -> dict[str, Any]:
        """Atomically apply schema/OpenAPI/YAML/env/symbol updates in < 10ms and bump schema_hash."""
        t0 = time.perf_counter()
        with self._lock:
            snap = self._clone_snapshot()
            applied = 0

            if "sql_ddl" in updates and updates["sql_ddl"]:
                applied += self._apply_sql_ddl(snap, str(updates["sql_ddl"]))

            for tbl_rec in updates.get("sql_tables", []):
                tbl = str(tbl_rec["table"]).strip().lower()
                ts = snap.tables.get(tbl) or TableSchema(name=tbl)
                for col in tbl_rec.get("columns", []):
                    cl = str(col).strip().lower()
                    ts.columns.add(cl)
                    snap.trie.insert(f"{tbl}.{cl}", "column")
                for col, ctype in tbl_rec.get("types", {}).items():
                    ts.types[str(col).lower()] = str(ctype).upper()
                for col, fk in tbl_rec.get("foreign_keys", {}).items():
                    ts.foreign_keys[str(col).lower()] = str(fk).lower()
                snap.tables[tbl] = ts
                snap.trie.insert(tbl, "table")
                snap.valid_record_ids.add(f"SCHEMA:{tbl}")
                applied += 1

            if "openapi" in updates and updates["openapi"]:
                oa = updates["openapi"]
                if isinstance(oa, str):
                    oa = yaml.safe_load(oa) or {}
                if isinstance(oa, dict):
                    applied += self._apply_openapi_or_json(snap, oa)

            if "yaml_config" in updates and updates["yaml_config"]:
                parsed_y = yaml.safe_load(str(updates["yaml_config"])) or {}
                if isinstance(parsed_y, dict):
                    applied += self._apply_openapi_or_json(snap, parsed_y)

            if "json_schema" in updates and isinstance(updates["json_schema"], dict):
                applied += self._apply_openapi_or_json(snap, updates["json_schema"])

            if "env_text" in updates and updates["env_text"]:
                applied += self._apply_env_text(snap, str(updates["env_text"]))

            if "csv_text" in updates and updates["csv_text"]:
                reader = csv.reader(io.StringIO(str(updates["csv_text"])))
                header = next(reader, None)
                if header:
                    tbl_name = str(updates.get("csv_table", "csv_dataset")).strip().lower()
                    ts = snap.tables.get(tbl_name) or TableSchema(name=tbl_name)
                    for col in header:
                        cl = col.strip().lower()
                        if cl:
                            ts.columns.add(cl)
                            ts.types[cl] = "TEXT"
                            snap.json_keys.add(cl)
                            snap.trie.insert(f"{tbl_name}.{cl}", "column")
                            snap.trie.insert(cl, "csv_col")
                            applied += 1
                    snap.tables[tbl_name] = ts
                    snap.trie.insert(tbl_name, "table")
                    snap.valid_record_ids.add(f"SCHEMA:{tbl_name}")

            for api in updates.get("api_specs", []):
                path = str(api.get("path", "")).strip()
                if not path:
                    continue
                rid = str(api.get("id", f"API:{path}"))
                methods = {str(m).upper() for m in api.get("methods", ["GET", "POST"])}
                snap.routes[path] = RouteSpec(
                    path=path,
                    methods=methods,
                    status=str(api.get("status", "active")).lower(),
                    replacement=api.get("replacement"),
                    record_id=rid,
                )
                snap.trie.insert(path, "route")
                snap.valid_record_ids.add(rid)
                applied += 1

            for cid in updates.get("canonical_ids", []):
                s = str(cid).strip()
                if s:
                    snap.canonical_ids.add(s)
                    snap.trie.insert(s, "id")
                    snap.valid_record_ids.add(f"ID:{s}")
                    applied += 1

            for sym in updates.get("code_symbols", []):
                s = str(sym).strip()
                if s:
                    snap.code_symbols.add(s)
                    snap.trie.insert(s, "symbol")
                    applied += 1

            # Unstructured doc byte-offset indexing (inline content only; block arbitrary host path reads)
            for doc_entry in updates.get("unstructured_files", []):
                if not isinstance(doc_entry, dict):
                    continue
                if "content" in doc_entry and isinstance(doc_entry["content"], str):
                    raw_b = doc_entry["content"].encode("utf-8", errors="replace")[:262_144]
                    doc_name = str(doc_entry.get("name") or doc_entry.get("path") or "inline_doc")[:128]
                    offsets: list[tuple[int, int, str]] = []
                    pos = 0
                    for idx, chunk in enumerate(raw_b.split(b"\n\n")):
                        end = pos + len(chunk)
                        if chunk.strip():
                            offsets.append((pos, end, f"{doc_name}#chunk{idx}"))
                        pos = end + 2
                    snap.doc_byte_offsets[doc_name] = offsets
                    applied += len(offsets)
                elif "path" in doc_entry:
                    raise ValueError(
                        "Direct server-side filesystem path reads via unstructured_files.path are disabled; "
                        "pass inline 'content' instead."
                    )

            snap.schema_hash = self._compute_hash(snap)
            # Atomic reference swap
            self._snapshot = snap
            elapsed_ms = (time.perf_counter() - t0) * 1000.0

        return {
            "schema_hash": snap.schema_hash,
            "items_applied": applied,
            "tables_count": len(snap.tables),
            "routes_count": len(snap.routes),
            "trie_entries": len(snap.trie),
            "reload_latency_ms": round(elapsed_ms, 3),
        }

    # --- O(1) Deterministic Validators ---

    def validate_table_column(self, table: str, column: str) -> tuple[bool, str | None, str | None]:
        """Return (is_valid, closest_suggestion, record_id)."""
        snap = self._snapshot
        t_low = table.strip().lower()
        c_low = column.strip().lower()
        ts = snap.tables.get(t_low)
        if ts is None:
            best_t = self._closest(t_low, set(snap.tables.keys()), max_dist=6)
            return False, best_t, f"SCHEMA:{best_t}" if best_t else None
        if c_low in ts.columns:
            return True, None, f"SCHEMA:{t_low}"
        best_c = self._closest(c_low, ts.columns, max_dist=6)
        return False, best_c, f"SCHEMA:{t_low}"

    def validate_table(self, table: str) -> tuple[bool, str | None]:
        snap = self._snapshot
        t_low = table.strip().lower()
        if t_low in snap.tables:
            return True, None
        return False, self._closest(t_low, set(snap.tables.keys()), max_dist=6)

    def validate_route(self, route: str, method: str | None = None) -> tuple[bool, str | None, str | None]:
        snap = self._snapshot
        spec = snap.routes.get(route)
        if spec is None:
            best = self._closest(route, set(snap.routes.keys()), max_dist=10)
            rid = snap.routes[best].record_id if best else None
            return False, best, rid
        if spec.status == "deprecated":
            return False, spec.replacement, spec.record_id
        if method and method.upper() not in spec.methods:
            return False, f"allowed:{sorted(spec.methods)}", spec.record_id
        return True, None, spec.record_id

    def validate_identifier(self, identifier: str) -> tuple[bool, str | None]:
        """O(1) exact lookup for canonical IDs, env vars, or code symbols with closest suggestion."""
        snap = self._snapshot
        if (
            identifier in snap.canonical_ids
            or identifier in snap.env_vars
            or identifier in snap.code_symbols
            or identifier in snap.json_keys
            or snap.trie.contains(identifier)
        ):
            return True, None
        # Search same-prefix candidates first via Trie for fast closest-match suggestion
        prefix = identifier[:4] if len(identifier) >= 4 else identifier[:2]
        prefix_cands = set(snap.trie.prefix_search(prefix, limit=30))
        if prefix_cands:
            best = self._closest(identifier, prefix_cands, max_dist=5)
            if best:
                return False, best
        all_cands = snap.canonical_ids | snap.env_vars | snap.code_symbols
        return False, self._closest(identifier, all_cands, max_dist=4)

    @staticmethod
    def _closest(target: str, candidates: set[str], max_dist: int = 6) -> str | None:
        best: str | None = None
        best_d = max_dist + 1
        tl = target.lower()
        for c in sorted(candidates):
            if abs(len(c) - len(target)) > max_dist:
                continue
            d = levenshtein_distance(tl, c.lower())
            if d < best_d:
                best_d = d
                best = c
        return best
