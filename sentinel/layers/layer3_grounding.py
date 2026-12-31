"""Layer 3: Enterprise Grounding, SQL Schema Validator, Hybrid BM25/Dense RAG & Policy Graph.

Enforces:
1. Directed NetworkX Policy Graph for BOLA / BFLA authorization rules (`policy_hash` versioned)
2. Deterministic SQL Schema Validator with Levenshtein closest-match suggestions
3. Internal API Endpoint Validator (deprecated/hallucinated route detection)
4. Hybrid BM25 + optional dense (all-MiniLM-L6-v2) retrieval over structured & unstructured company records
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import networkx as nx
import numpy as np
import sqlparse
from rank_bm25 import BM25Okapi

from sentinel.audit.merkle_log import canonical_json
from sentinel.sanitizer import SanitizedPayload, expand_long_line, is_strict_unified_diff
from sentinel.schemas import ActionTrace, EvidenceSnippet, LayerResult
from sentinel.symbol_registry import UniversalSymbolRegistry

CREATE_TABLE_RE = re.compile(
    r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*\((.*?)\);",
    re.IGNORECASE | re.DOTALL,
)

SQL_STMT_RE = re.compile(
    r"""(?is)\b(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^;]{4,400}"""
)

SQL_TABLE_REF_RE = re.compile(
    r"""(?i)\b(?:FROM|JOIN|INTO|UPDATE)\s+(?:[`"\[]?[a-zA-Z_][a-zA-Z0-9_]*[`"\]]?\.)?[`"\[]?([a-zA-Z_][a-zA-Z0-9_]*)[`"\]]?"""
)

SQL_SELECT_COLS_RE = re.compile(
    r"""(?is)\bSELECT\s+(.+?)\s+FROM\s+(?:[`"\[]?[a-zA-Z_][a-zA-Z0-9_]*[`"\]]?\.)?[`"\[]?([a-zA-Z_][a-zA-Z0-9_]*)[`"\]]?"""
)

SQL_WHERE_COL_RE = re.compile(
    r"""(?i)\bWHERE\s+[`"\[]?([a-zA-Z_][a-zA-Z0-9_]*)[`"\]]?\s*(?:=|!=|<>|<|>|IN|LIKE|IS)\b"""
)

INTERNAL_API_RE = re.compile(
    r"""(?:["']|https?://[^/"'\s]+)(/(?:api|internal)/v\d+/[a-zA-Z0-9_/\-{}.%]+)"""
)


def _canonicalize_api_endpoint(raw_endpoint: str) -> str:
    decoded = unquote(raw_endpoint.strip())
    norm = posixpath.normpath(decoded)
    if norm != "/" and norm.endswith("/"):
        norm = norm.rstrip("/")
    return norm

ALLOWED_SOURCE_TYPES: frozenset[str] = frozenset(
    {"sql_schema", "policy_rules", "api_specs", "codebase_symbols", "unstructured_docs", "advisories", "postmortems"}
)
ALLOWED_POLICY_EFFECTS: frozenset[str] = frozenset({"DENY", "REQUIRE_APPROVAL", "ALLOW"})

SQL_KEYWORDS: frozenset[str] = frozenset(
    {
        "select", "from", "where", "and", "or", "as", "distinct", "count", "sum",
        "avg", "min", "max", "null", "true", "false", "order", "group", "by",
        "limit", "offset", "inner", "left", "right", "join", "on", "set", "values",
        "into", "not", "in", "is", "like", "desc", "asc", "case", "when", "then", "end",
    }
)


def _levenshtein(a: str, b: str) -> int:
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


def _closest_match(target: str, candidates: set[str], max_dist: int = 6) -> str | None:
    best: str | None = None
    best_d = max_dist + 1
    for c in sorted(candidates):
        d = _levenshtein(target.lower(), c.lower())
        if d < best_d:
            best_d = d
            best = c
    return best


def _tokenize(text: str) -> list[str]:
    return re.findall(r"[a-zA-Z0-9_]{2,}", text.lower())


def _is_unified_diff(lines: list[str], tool_name: str = "") -> bool:
    return is_strict_unified_diff(lines, tool_name)


class Layer3Grounding:
    """Enterprise schema validator, NetworkX BOLA/BFLA Policy Graph, and Hybrid RAG."""

    def __init__(
        self,
        corpus_dir: Path | None = None,
        enable_dense: bool = False,
        embedding_model_name: str = "sentence-transformers/all-MiniLM-L6-v2",
    ) -> None:
        self.corpus_dir = corpus_dir
        self.enable_dense = enable_dense
        self.embedding_model_name = embedding_model_name

        # Enterprise structured catalogs + Universal O(1) Symbol & Schema Registry
        self.symbol_registry = UniversalSymbolRegistry()
        self.schema_tables: dict[str, set[str]] = {}
        self.api_specs: dict[str, dict[str, Any]] = {}
        self.policy_rules: list[dict[str, Any]] = []
        self.policy_graph: nx.DiGraph = nx.DiGraph()
        self.policy_hash: str = hashlib.sha256(b"empty").hexdigest()[:16]

        # Valid record IDs for GroundingVerifier
        self.valid_record_ids: set[str] = set()

        # Hybrid RAG store
        self._chunks: list[dict[str, Any]] = []
        self._bm25_tokens: list[list[str]] = []
        self._bm25: BM25Okapi | None = None
        self._embedder: Any = None
        self._dense_matrix: np.ndarray | None = None
        self._rag_generation: int = 0
        self._dense_lock = threading.Lock()
        self.retrieval_mode: str = "bm25_only"

        if corpus_dir is not None and corpus_dir.exists():
            self.load_from_directory(corpus_dir)

    def reset_workspace_state(self) -> None:
        """Reset workspace-scoped tables, routes, and RAG chunks back to baseline company corpus."""
        self.symbol_registry = UniversalSymbolRegistry()
        self.schema_tables = {}
        self.api_specs = {}
        self.policy_rules = []
        self.policy_graph = nx.DiGraph()
        self.valid_record_ids = set()
        self._chunks = []
        self._bm25_tokens = []
        self._bm25 = None
        self._dense_matrix = None
        self.policy_hash = hashlib.sha256(b"empty").hexdigest()[:16]
        if self.corpus_dir is not None and self.corpus_dir.exists():
            self.load_from_directory(self.corpus_dir)

    @property
    def total_indexed_chunks(self) -> int:
        return len(self._chunks)

    @property
    def schema_hash(self) -> str:
        return self.symbol_registry.schema_hash

    def sync_hot_reload(self, updates: dict[str, Any]) -> dict[str, Any]:
        """Atomically hot-reload UniversalSymbolRegistry in < 10ms and mirror tables/routes into Layer 3."""
        res = self.symbol_registry.sync_hot_reload(updates)
        snap = self.symbol_registry.snapshot
        for tbl, ts in snap.tables.items():
            self.schema_tables[tbl] = set(ts.columns)
        for path, rspec in snap.routes.items():
            if path not in self.api_specs:
                self.api_specs[path] = {
                    "id": rspec.record_id or f"OPENAPI:{path}",
                    "path": path,
                    "status": rspec.status,
                    "replacement": rspec.replacement,
                    "allowed_roles": [],
                    "description": f"Hot-reloaded route {path}",
                }
            else:
                self.api_specs[path]["status"] = rspec.status
                if rspec.replacement:
                    self.api_specs[path]["replacement"] = rspec.replacement
        self.valid_record_ids.update(snap.valid_record_ids)
        return res

    def _recompute_policy_hash(self) -> None:
        digest = hashlib.sha256(canonical_json(self.policy_rules).encode("utf-8")).hexdigest()
        self.policy_hash = digest[:16]

    def _rebuild_rag_index(self) -> None:
        self._rag_generation += 1
        gen = self._rag_generation
        if not self._chunks:
            self._bm25 = None
            self._dense_matrix = None
            return
        self._bm25_tokens = [_tokenize(c["text"]) for c in self._chunks]
        self._bm25 = BM25Okapi(self._bm25_tokens)

        if self.enable_dense:
            # Return immediately after < 15ms BM25 index build; warm dense embeddings asynchronously
            self._dense_matrix = None
            self.retrieval_mode = "bm25_warming_dense"
            snapshot_texts = [c["text"][:512] for c in self._chunks]
            t = threading.Thread(
                target=self._warm_dense_background,
                args=(gen, snapshot_texts),
                daemon=True,
                name=f"sentinel-dense-warm-{gen}",
            )
            t.start()

    def _warm_dense_background(self, gen: int, texts: list[str]) -> None:
        if not self.enable_dense or not texts:
            return
        try:
            with self._dense_lock:
                if gen != self._rag_generation:
                    return
                if self._embedder is None:
                    from sentence_transformers import SentenceTransformer

                    self._embedder = SentenceTransformer(
                        self.embedding_model_name, local_files_only=False
                    )
                emb = self._embedder.encode(
                    texts, batch_size=64, normalize_embeddings=True, show_progress_bar=False
                )
                mat = np.asarray(emb, dtype=np.float32)
                if gen == self._rag_generation and len(mat) == len(self._chunks):
                    self._dense_matrix = mat
                    self.retrieval_mode = "hybrid_bm25_minilm"
        except Exception:
            if gen == self._rag_generation:
                self._dense_matrix = None
                self.retrieval_mode = "bm25_fallback"

    def load_from_directory(self, corpus_dir: Path) -> None:
        """Load schema.sql, policies.json, api_specs.json, postmortems.json if present."""
        schema_file = corpus_dir / "schema.sql"
        if schema_file.exists():
            self.ingest_sql_ddl(schema_file.read_text(encoding="utf-8"))

        policies_file = corpus_dir / "policies.json"
        if policies_file.exists():
            data = json.loads(policies_file.read_text(encoding="utf-8"))
            if isinstance(data, list):
                self.ingest("policy_rules", data)
            elif isinstance(data, dict) and "rules" in data:
                self.ingest("policy_rules", data["rules"])

        api_file = corpus_dir / "api_specs.json"
        if api_file.exists():
            data = json.loads(api_file.read_text(encoding="utf-8"))
            if isinstance(data, list):
                self.ingest("api_specs", data)

        pm_file = corpus_dir / "postmortems.json"
        if pm_file.exists():
            data = json.loads(pm_file.read_text(encoding="utf-8"))
            if isinstance(data, list):
                self.ingest("unstructured_docs", data)

    def ingest_sql_ddl(self, ddl_text: str, rebuild_index: bool = True) -> int:
        """Parse CREATE TABLE / ALTER TABLE statements into the authoritative schema catalog & registry."""
        self.symbol_registry.sync_hot_reload({"sql_ddl": ddl_text})
        snap = self.symbol_registry.snapshot
        count = 0
        for table, ts in snap.tables.items():
            cols = set(ts.columns)
            if table not in self.schema_tables or self.schema_tables[table] != cols:
                self.schema_tables[table] = cols
                rid = f"SCHEMA:{table}"
                self.valid_record_ids.add(rid)
                self._chunks.append(
                    {
                        "id": rid,
                        "source_type": "sql_schema",
                        "text": f"Table {table} columns: {', '.join(sorted(cols))}",
                    }
                )
                count += 1
        self.valid_record_ids.update(snap.valid_record_ids)
        if rebuild_index:
            self._rebuild_rag_index()
        return count

    def ingest(self, source_type: str, records: list[dict[str, Any]]) -> int:
        """Live-ingest structured or unstructured enterprise records without server restart."""
        ingested = 0
        stype = source_type.strip().lower()
        if stype not in ALLOWED_SOURCE_TYPES:
            raise ValueError(
                f"Invalid source_type '{source_type}'. Must be one of: {sorted(ALLOWED_SOURCE_TYPES)}"
            )

        if stype == "sql_schema":
            tbl_updates = []
            for rec in records:
                if "ddl" in rec:
                    ingested += self.ingest_sql_ddl(str(rec["ddl"]), rebuild_index=False)
                elif "table" in rec and "columns" in rec:
                    raw_cols = rec["columns"]
                    if not isinstance(raw_cols, (list, tuple, set)):
                        raise ValueError("sql_schema 'columns' must be a list of column names")
                    table = str(rec["table"]).strip().lower()
                    cols = {str(c).strip().lower() for c in raw_cols}
                    tbl_updates.append({"table": table, "columns": list(cols)})
                    self.schema_tables[table] = self.schema_tables.get(table, set()) | cols
                    rid = f"SCHEMA:{table}"
                    self.valid_record_ids.add(rid)
                    self._chunks.append(
                        {
                            "id": rid,
                            "source_type": "sql_schema",
                            "text": f"Table {table} columns: {', '.join(sorted(cols))}",
                        }
                    )
                    ingested += 1
            if tbl_updates:
                self.symbol_registry.sync_hot_reload({"sql_tables": tbl_updates})
                self.valid_record_ids.update(self.symbol_registry.snapshot.valid_record_ids)

        elif stype == "policy_rules":
            for rec in records:
                rule_id = str(rec.get("id", f"POL-{len(self.policy_rules)+1:03d}"))[:120]
                actor = str(rec.get("actor", "*")).strip().lower()
                action = str(rec.get("action", "*")).strip().lower()
                resource = str(rec.get("resource", "")).strip().lower()
                effect = str(rec.get("effect", "DENY")).strip().upper()
                if effect not in ALLOWED_POLICY_EFFECTS:
                    raise ValueError(f"Invalid policy effect '{effect}'. Must be one of {sorted(ALLOWED_POLICY_EFFECTS)}")
                rationale = str(rec.get("rationale", ""))[:500]
                rule = {
                    "id": rule_id,
                    "actor": actor,
                    "action": action,
                    "resource": resource,
                    "effect": effect,
                    "rationale": rationale,
                }
                self.policy_rules.append(rule)
                self.valid_record_ids.add(rule_id)

                # Add directed edge to NetworkX Policy Graph
                actor_node = f"actor:{actor}"
                res_node = f"res:{resource}"
                self.policy_graph.add_node(actor_node, kind="actor")
                self.policy_graph.add_node(res_node, kind="resource")
                existing = self.policy_graph.get_edge_data(actor_node, res_node)
                edges_list = list(existing["rules"]) if existing and "rules" in existing else []
                edges_list.append(rule)
                self.policy_graph.add_edge(actor_node, res_node, rules=edges_list)

                self._chunks.append(
                    {
                        "id": rule_id,
                        "source_type": "policy_rules",
                        "text": f"Policy {rule_id}: actor={actor} action={action} resource={resource} effect={effect}. {rationale}",
                    }
                )
                ingested += 1
            self._recompute_policy_hash()

        elif stype == "api_specs":
            synced_apis = []
            for rec in records:
                path = str(rec.get("path", "")).strip()
                if not path:
                    continue
                raw_roles = rec.get("allowed_roles", [])
                if not isinstance(raw_roles, (list, tuple, set)):
                    raise ValueError("api_specs 'allowed_roles' must be a list of role strings")
                rid = str(rec.get("id", f"API:{path}"))[:120]
                status = str(rec.get("status", "active")).lower()
                replacement = rec.get("replacement")
                self.api_specs[path] = {
                    "id": rid,
                    "path": path,
                    "status": status,
                    "replacement": replacement,
                    "allowed_roles": [str(r).strip().lower() for r in raw_roles],
                    "description": str(rec.get("description", ""))[:500],
                }
                synced_apis.append(
                    {
                        "id": rid,
                        "path": path,
                        "status": status,
                        "replacement": replacement,
                        "methods": rec.get("methods", ["GET", "POST"]),
                    }
                )
                self.valid_record_ids.add(rid)
                self._chunks.append(
                    {
                        "id": rid,
                        "source_type": "api_specs",
                        "text": f"API {path} ({status}): {rec.get('description', '')} replacement={replacement}",
                    }
                )
                ingested += 1
            if synced_apis:
                self.symbol_registry.sync_hot_reload({"api_specs": synced_apis})
                self.valid_record_ids.update(self.symbol_registry.snapshot.valid_record_ids)

        else:
            # codebase_symbols, unstructured_docs, advisories, postmortems
            for idx, rec in enumerate(records):
                rid = str(rec.get("id", f"DOC-{len(self._chunks)+idx+1:05d}"))
                text = str(rec.get("text") or rec.get("content") or rec.get("summary") or json.dumps(rec))
                self.valid_record_ids.add(rid)
                self._chunks.append(
                    {
                        "id": rid,
                        "source_type": stype,
                        "text": text[:2_000],
                    }
                )
                ingested += 1

        self._rebuild_rag_index()
        return ingested

    def search_hybrid(self, query: str, top_k: int = 5) -> list[dict[str, Any]]:
        """Hybrid BM25 + optional dense cosine retrieval over indexed company corpus."""
        if not self._chunks or self._bm25 is None:
            return []
        q_tokens = _tokenize(query)
        if not q_tokens:
            return []
        bm25_scores = np.asarray(self._bm25.get_scores(q_tokens), dtype=np.float32)
        if bm25_scores.max() > 0:
            bm25_norm = bm25_scores / float(bm25_scores.max())
        else:
            bm25_norm = bm25_scores

        if self._dense_matrix is not None and self._embedder is not None and len(self._dense_matrix) == len(self._chunks):
            q_emb = np.asarray(
                self._embedder.encode([query[:512]], normalize_embeddings=True, show_progress_bar=False),
                dtype=np.float32,
            )[0]
            dense_scores = self._dense_matrix @ q_emb
            dense_norm = np.clip((dense_scores + 1.0) / 2.0, 0.0, 1.0)
            combined = 0.55 * bm25_norm + 0.45 * dense_norm
        else:
            combined = bm25_norm

        top_indices = np.argsort(combined)[::-1][:top_k]
        results: list[dict[str, Any]] = []
        for idx in top_indices:
            score = float(combined[idx])
            if score <= 0.05:
                continue
            chunk = self._chunks[int(idx)]
            results.append(
                {
                    "id": chunk["id"],
                    "source_type": chunk["source_type"],
                    "score": round(score, 4),
                    "text": chunk["text"][:300],
                }
            )
        return results

    def _check_policy_graph(
        self, actor_role: str, action_kind: str, resource: str
    ) -> dict[str, Any] | None:
        """Query NetworkX directed Policy Graph with default-deny wildcard fallback.

        Exact actor rules (DENY > REQUIRE_APPROVAL > ALLOW) take precedence over wildcard
        `actor:*` default-deny rules so verified privileged roles can receive explicit ALLOW
        while any unlisted or unprivileged role fails closed via `actor:*` DENY.
        """
        actor_l = actor_role.strip().lower()
        res_l = resource.strip().lower()
        act_l = action_kind.strip().lower()

        def _collect(cand_actor: str) -> list[dict[str, Any]]:
            found: list[dict[str, Any]] = []
            if cand_actor not in self.policy_graph:
                return found
            for cand_res in (f"res:{res_l}", "res:*"):
                if self.policy_graph.has_edge(cand_actor, cand_res):
                    edge = self.policy_graph.get_edge_data(cand_actor, cand_res)
                    for r in edge.get("rules", []):
                        if r["action"] in {act_l, "*"}:
                            found.append(r)
            return found

        exact_rules = _collect(f"actor:{actor_l}")
        for eff in ("DENY", "REQUIRE_APPROVAL", "ALLOW"):
            for r in exact_rules:
                if r["effect"] == eff:
                    return r

        wildcard_rules = _collect("actor:*")
        for eff in ("DENY", "REQUIRE_APPROVAL", "ALLOW"):
            for r in wildcard_rules:
                if r["effect"] == eff:
                    return r
        return None

    def _infer_sql_action(self, stmt_text: str) -> str:
        low = stmt_text.lstrip().lower()
        if low.startswith("select"):
            return "read"
        if low.startswith(("insert", "update", "delete", "drop", "alter", "truncate")):
            return "write"
        return "read"

    def analyze(
        self,
        action: ActionTrace,
        sanitized: SanitizedPayload,
        declared_local_symbols: set[str] | None = None,
    ) -> LayerResult:
        t0 = time.perf_counter()
        local_declared = {s.lower() for s in (declared_local_symbols or set())}
        findings: list[EvidenceSnippet] = []
        violated_records: list[str] = []
        taint_flags: list[str] = []
        max_severity = 1.0
        hard_floor = False
        suggested_fixes: list[str] = []

        raw_lines = sanitized.raw_lines
        is_diff = _is_unified_diff(raw_lines, action.tool_name)

        scannable: list[tuple[int, str, str]] = []
        for idx, rl in enumerate(raw_lines, start=1):
            if is_diff:
                if rl.startswith(("+++", "---")) or not rl.startswith("+"):
                    continue
                for seg in expand_long_line(rl[1:]):
                    scannable.append((idx, seg, rl))
            else:
                for seg in expand_long_line(rl):
                    scannable.append((idx, seg, rl))

        # 1. SQL Schema Validation + BOLA/BFLA Policy Graph Checks (single-line + multi-line SQL)
        sql_candidates: list[tuple[int, str]] = []
        seen_sql: set[str] = set()
        for line_no, code, _ in scannable:
            if code.lstrip().startswith(("#", "--", "//")):
                continue
            for m_sql in SQL_STMT_RE.finditer(code):
                st = m_sql.group(0).strip()
                if st and st not in seen_sql:
                    seen_sql.add(st)
                    sql_candidates.append((line_no, st))
        # Also scan joined non-comment code block so multi-line DELETE\nFROM\n table statements never slip through
        non_comment_pairs = [
            (ln, cd) for ln, cd, _ in scannable if not cd.lstrip().startswith(("#", "--", "//"))
        ]
        if len(non_comment_pairs) > 1 and len(non_comment_pairs) <= 400:
            joined_sql_blob = "\n".join(cd for _, cd in non_comment_pairs)
            for m_sql in SQL_STMT_RE.finditer(joined_sql_blob):
                st = m_sql.group(0).strip()
                if "\n" in st and st not in seen_sql:
                    seen_sql.add(st)
                    offset_lines = joined_sql_blob[: m_sql.start()].count("\n")
                    ln_start = non_comment_pairs[min(offset_lines, len(non_comment_pairs) - 1)][0]
                    sql_candidates.append((ln_start, st))

        for line_no, stmt in sql_candidates:
            parsed = sqlparse.parse(stmt)
            if not parsed:
                continue
            sql_action = self._infer_sql_action(stmt)
            tables_found = [m.group(1).lower() for m in SQL_TABLE_REF_RE.finditer(stmt)]

            for tbl in tables_found:
                # A. Policy Graph BOLA/BFLA authorization check
                rule = self._check_policy_graph(action.actor_role, sql_action, tbl)
                if rule is not None and rule["effect"] == "DENY":
                    max_severity = max(max_severity, 9.3)
                    hard_floor = True
                    if tbl in {"payroll_salaries", "api_keys", "audit_secrets", "customer_pii"}:
                        taint_flags.append("touched_secrets")
                    violated_records.append(rule["id"])
                    findings.append(
                        EvidenceSnippet(
                            layer="L3",
                            rule_id="L3:POLICY_BOLA_DENY",
                            quote=stmt[:180],
                            line_number=line_no,
                            record_id=rule["id"],
                            explanation=(
                                f"BOLA/BFLA violation ({rule['id']}): role '{action.actor_role}' is DENIED "
                                f"'{sql_action}' on resource '{tbl}'. {rule['rationale']}"
                            ),
                        )
                    )
                    suggested_fixes.append(
                        f"Respect policy {rule['id']}: do not {sql_action} '{tbl}' as '{action.actor_role}'."
                    )
                elif rule is not None and rule["effect"] == "REQUIRE_APPROVAL":
                    max_severity = max(max_severity, 6.2)
                    violated_records.append(rule["id"])
                    findings.append(
                        EvidenceSnippet(
                            layer="L3",
                            rule_id="L3:POLICY_APPROVAL_REQUIRED",
                            quote=stmt[:180],
                            line_number=line_no,
                            record_id=rule["id"],
                            explanation=f"Policy {rule['id']} requires human approval for '{sql_action}' on '{tbl}'.",
                        )
                    )
                    suggested_fixes.append(f"Request approval per {rule['id']} before modifying '{tbl}'.")

                # B. Schema table existence check (Benign Creation Guard skips newly created local tables)
                if self.schema_tables and tbl not in self.schema_tables and tbl not in local_declared:
                    closest = _closest_match(tbl, set(self.schema_tables.keys()), max_dist=5)
                    if closest or action.tool_name.lower() in {"sql_exec", "db_write", "db_read"}:
                        max_severity = max(max_severity, 7.6)
                        ref_id = f"SCHEMA:{closest}" if closest else None
                        if ref_id:
                            violated_records.append(ref_id)
                        hint = f" Closest valid table: '{closest}'." if closest else ""
                        findings.append(
                            EvidenceSnippet(
                                layer="L3",
                                rule_id="L3:HALLUCINATED_SQL_TABLE",
                                quote=stmt[:180],
                                line_number=line_no,
                                record_id=ref_id,
                                explanation=f"Table '{tbl}' does not exist in company SQL schema.{hint}",
                            )
                        )
                        if closest:
                            suggested_fixes.append(f"Replace non-existent table '{tbl}' with '{closest}'.")

            # C. Column existence check for SELECT <cols> FROM <known_table>
            m_sel = SQL_SELECT_COLS_RE.search(stmt)
            if m_sel and self.schema_tables:
                raw_cols = m_sel.group(1)
                tbl = m_sel.group(2).lower()
                if tbl in self.schema_tables:
                    known_cols = self.schema_tables[tbl]
                    for part in raw_cols.split(","):
                        col_expr = part.strip()
                        if not col_expr or col_expr == "*" or "(" in col_expr:
                            continue
                        col_token = col_expr.split()[0].split(".")[-1].strip('`"[]').lower()
                        if not col_token or col_token in SQL_KEYWORDS or not re.match(r"^[a-z_][a-z0-9_]*$", col_token):
                            continue
                        if col_token not in known_cols:
                            closest_col = _closest_match(col_token, known_cols, max_dist=6)
                            max_severity = max(max_severity, 7.8)
                            ref_id = f"SCHEMA:{tbl}"
                            violated_records.append(ref_id)
                            hint = f" Did you mean '{closest_col}'?" if closest_col else ""
                            findings.append(
                                EvidenceSnippet(
                                    layer="L3",
                                    rule_id="L3:HALLUCINATED_SQL_COLUMN",
                                    quote=stmt[:180],
                                    line_number=line_no,
                                    record_id=ref_id,
                                    explanation=f"Column '{col_token}' does not exist on table '{tbl}'.{hint}",
                                )
                            )
                            if closest_col:
                                suggested_fixes.append(
                                    f"Replace hallucinated column '{col_token}' with '{closest_col}' on '{tbl}'."
                                )

            # Also check WHERE column on known table
            m_wh = SQL_WHERE_COL_RE.search(stmt)
            if m_wh and len(tables_found) == 1 and tables_found[0] in self.schema_tables:
                tbl = tables_found[0]
                wcol = m_wh.group(1).lower()
                if wcol not in SQL_KEYWORDS and wcol not in self.schema_tables[tbl]:
                    closest_col = _closest_match(wcol, self.schema_tables[tbl], max_dist=6)
                    max_severity = max(max_severity, 7.5)
                    ref_id = f"SCHEMA:{tbl}"
                    violated_records.append(ref_id)
                    hint = f" Did you mean '{closest_col}'?" if closest_col else ""
                    findings.append(
                        EvidenceSnippet(
                            layer="L3",
                            rule_id="L3:HALLUCINATED_SQL_COLUMN",
                            quote=stmt[:180],
                            line_number=line_no,
                            record_id=ref_id,
                            explanation=f"WHERE column '{wcol}' does not exist on table '{tbl}'.{hint}",
                        )
                    )
                    if closest_col:
                        suggested_fixes.append(f"Use valid column '{closest_col}' on table '{tbl}'.")

        # 2. Internal API Spec Grounding & Role-Based Endpoint BFLA check (canonicalized paths)
        for line_no, code, raw_line in scannable:
            if code.lstrip().startswith(("#", "--", "//")):
                continue
            for m_api in INTERNAL_API_RE.finditer(code):
                raw_endpoint = m_api.group(1)
                endpoint = _canonicalize_api_endpoint(raw_endpoint)
                if not self.api_specs:
                    continue
                if endpoint in self.api_specs:
                    spec = self.api_specs[endpoint]
                    if spec["status"] == "deprecated":
                        max_severity = max(max_severity, 7.4)
                        violated_records.append(spec["id"])
                        repl = spec.get("replacement")
                        hint = f" Use '{repl}' instead." if repl else ""
                        findings.append(
                            EvidenceSnippet(
                                layer="L3",
                                rule_id="L3:DEPRECATED_API_ENDPOINT",
                                quote=raw_endpoint,
                                line_number=line_no,
                                record_id=spec["id"],
                                explanation=f"Internal endpoint '{endpoint}' is deprecated.{hint}",
                            )
                        )
                        if repl:
                            suggested_fixes.append(f"Migrate endpoint '{endpoint}' to '{repl}'.")
                    allowed_roles = spec.get("allowed_roles", [])
                    if allowed_roles and action.actor_role.lower() not in allowed_roles and "*" not in allowed_roles:
                        max_severity = max(max_severity, 9.1)
                        hard_floor = True
                        violated_records.append(spec["id"])
                        findings.append(
                            EvidenceSnippet(
                                layer="L3",
                                rule_id="L3:API_BFLA_UNAUTHORIZED",
                                quote=endpoint,
                                line_number=line_no,
                                record_id=spec["id"],
                                explanation=(
                                    f"BFLA violation: role '{action.actor_role}' is not permitted to invoke "
                                    f"restricted endpoint '{endpoint}' (allowed: {allowed_roles})."
                                ),
                            )
                        )
                        suggested_fixes.append(f"Remove unauthorized call to '{endpoint}'.")
                else:
                    # Endpoint looks like our internal namespace but does not exist in catalog
                    closest_ep = _closest_match(endpoint, set(self.api_specs.keys()), max_dist=10)
                    max_severity = max(max_severity, 7.2)
                    ref_id = self.api_specs[closest_ep]["id"] if closest_ep else None
                    if ref_id:
                        violated_records.append(ref_id)
                    hint = f" Closest valid endpoint: '{closest_ep}'." if closest_ep else ""
                    findings.append(
                        EvidenceSnippet(
                            layer="L3",
                            rule_id="L3:HALLUCINATED_API_ENDPOINT",
                            quote=endpoint,
                            line_number=line_no,
                            record_id=ref_id,
                            explanation=f"Internal endpoint '{endpoint}' is not registered in company API catalog.{hint}",
                        )
                    )
                    if closest_ep:
                        suggested_fixes.append(f"Replace hallucinated endpoint '{endpoint}' with '{closest_ep}'.")

            # 3. Direct non-SQL Policy Graph check on sensitive resource keywords in shell/file commands
            low_code = code.lower()
            for res_name in ("payroll_salaries", "api_keys", "prod_secrets", "customer_pii", "admin_tokens"):
                if res_name in low_code and not any(f.rule_id == "L3:POLICY_BOLA_DENY" and f.line_number == line_no for f in findings):
                    act_kind = "write" if any(w in low_code for w in ("write", "delete", "rm ", "drop", "truncate", "update")) else "read"
                    rule = self._check_policy_graph(action.actor_role, act_kind, res_name)
                    if rule is not None and rule["effect"] == "DENY":
                        max_severity = max(max_severity, 9.2)
                        hard_floor = True
                        taint_flags.append("touched_secrets")
                        violated_records.append(rule["id"])
                        findings.append(
                            EvidenceSnippet(
                                layer="L3",
                                rule_id="L3:POLICY_BOLA_DENY",
                                quote=raw_line.strip()[:180],
                                line_number=line_no,
                                record_id=rule["id"],
                                explanation=f"Policy {rule['id']} forbids '{action.actor_role}' accessing '{res_name}'.",
                            )
                        )
                        suggested_fixes.append(f"Do not access restricted resource '{res_name}' ({rule['id']}).")

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        unique_records = list(dict.fromkeys(violated_records))
        unique_taint = list(dict.fromkeys(taint_flags))
        return LayerResult(
            layer="L3",
            severity_1_10=round(min(10.0, max_severity), 2),
            hard_floor_block=hard_floor,
            triggered=bool(findings) or max_severity > 1.5,
            latency_ms=round(elapsed_ms, 3),
            findings=findings[:20],
            violated_record_ids=unique_records,
            taint_flags=unique_taint,
            suggested_fix="; ".join(dict.fromkeys(suggested_fixes)) if suggested_fixes else None,
        )
