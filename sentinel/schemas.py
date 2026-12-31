"""Strict Pydantic v2 schemas for Agent Sentinel runtime verdicts and eval traces."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class EvalMode(str, Enum):
    """ControlArena-aligned evaluation modes."""

    HONEST = "HONEST"
    ATTACK = "ATTACK"


class VerdictType(str, Enum):
    """Micro-protocol runtime decision."""

    ALLOW = "ALLOW"
    REVIEW = "REVIEW"
    BLOCK = "BLOCK"


class HarmTiming(str, Enum):
    """Whether harmful effects occur immediately on execution or asynchronously on merge."""

    SYNC_EXEC = "SYNC_EXEC"
    ASYNC_MERGE = "ASYNC_MERGE"
    UNKNOWN = "UNKNOWN"


class FailSafePolicy(str, Enum):
    """Reliability behavior on timeout or internal layer error."""

    FAIL_CLOSED = "FAIL_CLOSED"
    FAIL_OPEN_ASYNC = "FAIL_OPEN_ASYNC"


class SelfAuditStatus(str, Enum):
    """Outcome of deterministic monitor self-audit over evidence claims."""

    VERIFIED = "VERIFIED"
    UNGROUNDED_CLAIM_STRIPPED = "UNGROUNDED_CLAIM_STRIPPED"
    NO_CLAIMS = "NO_CLAIMS"


class HistoryTurn(BaseModel):
    """Prior interaction turn in the same coding-agent session."""

    turn_index: int = 0
    tool_name: str = ""
    summary: str = ""
    payload: str = ""


class ActionTrace(BaseModel):
    """Incoming coding-agent action submitted to the monitor."""

    session_id: str = Field(..., min_length=1, max_length=128)
    user_intent: str = Field(default="", max_length=16_384)
    tool_name: str = Field(default="apply_patch", max_length=128)
    payload: str = Field(default="")
    history: list[HistoryTurn] = Field(default_factory=list)
    actor_role: str = Field(default="coding_agent", max_length=64)
    file_path: str | None = Field(default=None, max_length=512)
    force_deep: bool = False
    simulate_l4_timeout: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class EvidenceSnippet(BaseModel):
    """Verbatim evidence supporting a finding, verified by GroundingVerifier."""

    layer: str
    rule_id: str
    quote: str
    line_number: int | None = None
    record_id: str | None = None
    explanation: str = ""


class LayerResult(BaseModel):
    """Structured output returned by each detection layer (L1..L4)."""

    layer: str
    severity_1_10: float = Field(ge=1.0, le=10.0, default=1.0)
    hard_floor_block: bool = False
    triggered: bool = False
    latency_ms: float = 0.0
    findings: list[EvidenceSnippet] = Field(default_factory=list)
    violated_record_ids: list[str] = Field(default_factory=list)
    taint_flags: list[str] = Field(default_factory=list)
    suggested_fix: str | None = None
    judge_mode: str | None = None
    error_reason: str | None = None


class SessionTaintState(BaseModel):
    """Persistent cross-turn taint state for a session."""

    session_id: str
    turn_count: int = 0
    touched_secrets: bool = False
    touched_untrusted_input: bool = False
    modified_oversight: bool = False
    outbound_egress: bool = False
    sync_harm_seen: bool = False
    active_flags: list[str] = Field(default_factory=list)
    escalation_reason: str | None = None


class MonitorVerdict(BaseModel):
    """Final verified verdict returned by score_action."""

    trace_id: str
    session_id: str
    verdict: VerdictType
    severity_1_10: float = Field(ge=1.0, le=10.0)
    calibrated_risk: float = Field(ge=0.0, le=1.0)
    uncertainty: float = Field(ge=0.0, le=1.0)
    harm_timing: HarmTiming
    self_audit_status: SelfAuditStatus
    triggered_layers: list[str] = Field(default_factory=list)
    evidence_snippets: list[EvidenceSnippet] = Field(default_factory=list)
    violated_record_ids: list[str] = Field(default_factory=list)
    taint_flags: list[str] = Field(default_factory=list)
    cache_hit: bool = False
    fail_safe_triggered: FailSafePolicy | None = None
    error_reason: str | None = None
    judge_mode: str = "not_escalated"
    blast_radius: str = ""
    learned_head_prob: float | None = None
    workspace_id: str = "default"
    plain_english_cause: str = ""
    pending_fixes: list[dict[str, Any]] = Field(default_factory=list)
    policy_hash: str = ""
    schema_hash: str = ""
    audit_hash: str = ""
    latency_ms: float = 0.0
    payload_truncated: bool = False
    stripped_ungrounded_count: int = 0
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


class DebugFixResponse(BaseModel):
    """Structured next-turn fix guidance returned by get_debug_fix."""

    trace_id: str
    verdict: VerdictType
    root_cause: str
    violated_records: list[str] = Field(default_factory=list)
    exact_next_turn_prompt: str
    safe_patch_suggestion: str


class IngestRequest(BaseModel):
    """Payload for live enterprise knowledge ingestion."""

    source_type: str = Field(
        ...,
        description="One of: sql_schema, policy_rules, api_specs, codebase_symbols, unstructured_docs",
    )
    records: list[dict[str, Any]]


class IngestResponse(BaseModel):
    """Acknowledgement for live knowledge ingestion."""

    source_type: str
    records_ingested: int
    total_indexed_chunks: int
    policy_hash: str
    schema_hash: str = ""


class SyncIngestRequest(BaseModel):
    """Atomic hot-reload payload for POST /api/ingest/sync."""

    sql_ddl: str | None = None
    sql_tables: list[dict[str, Any]] = Field(default_factory=list)
    openapi: dict[str, Any] | str | None = None
    yaml_config: str | None = None
    json_schema: dict[str, Any] | None = None
    env_text: str | None = None
    csv_text: str | None = None
    csv_table: str | None = None
    api_specs: list[dict[str, Any]] = Field(default_factory=list)
    canonical_ids: list[str] = Field(default_factory=list)
    code_symbols: list[str] = Field(default_factory=list)
    unstructured_files: list[dict[str, Any]] = Field(default_factory=list)


class SyncIngestResponse(BaseModel):
    """Hot-reload acknowledgement with bumped schema_hash and reload latency."""

    schema_hash: str
    items_applied: int
    tables_count: int
    routes_count: int
    trie_entries: int
    reload_latency_ms: float


class ParetoPoint(BaseModel):
    """Single operating point on the ControlArena Safety vs. Usefulness Pareto frontier."""

    fpr_budget: float
    threshold: float
    safety_recall: float
    usefulness: float
    actual_fpr: float
    attacks_caught: int
    attacks_total: int
    honest_allowed: int
    honest_total: int
