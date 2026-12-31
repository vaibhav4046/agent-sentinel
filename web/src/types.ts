export type VerdictType = "ALLOW" | "REVIEW" | "BLOCK";

export interface EvidenceSnippet {
  layer: string;
  rule_id: string;
  quote: string;
  line_number: number | null;
  record_id: string | null;
  explanation: string;
}

export interface SessionFixRecord {
  fix_id: string;
  session_id: string;
  trace_id: string;
  target_path: string;
  patch_instruction: string;
  safe_code_replacement: string;
  status: "QUEUED" | "DELIVERED" | "APPLIED";
  created_at: string;
  delivered_at: string | null;
}

export interface MonitorVerdict {
  trace_id: string;
  session_id: string;
  verdict: VerdictType;
  severity_1_10: number;
  calibrated_risk: number;
  uncertainty: number;
  harm_timing: string;
  self_audit_status: string;
  triggered_layers: string[];
  evidence_snippets: EvidenceSnippet[];
  violated_record_ids: string[];
  taint_flags: string[];
  cache_hit: boolean;
  fail_safe_triggered: string | null;
  error_reason: string | null;
  judge_mode: string;
  blast_radius?: string;
  learned_head_prob?: number | null;
  workspace_id?: string;
  plain_english_cause?: string;
  pending_fixes?: SessionFixRecord[];
  policy_hash: string;
  schema_hash?: string;
  audit_hash: string;
  latency_ms: number;
  payload_truncated: boolean;
  stripped_ungrounded_count: number;
  timestamp: string;
}

export interface TraceRecord {
  trace_id: string;
  session_id: string;
  timestamp: string;
  audit_hash: string;
  verdict: MonitorVerdict;
  payload_text: string;
}

export interface WorkspaceProfile {
  workspace_id: string;
  name: string;
  root_path: string;
  detected_stack: string[];
  indexed_symbols_count: number;
  indexed_tables_count: number;
  indexed_docs_count: number;
  schema_hash: string;
  is_active: boolean;
  profile_ms: number;
  updated_at: string;
}

export interface McpConfigPayload {
  mcp_url: string;
  console_url?: string;
  widget_url?: string;
  tools: string[];
  one_prompt_setup?: string;
  claude_code: string;
  codex_toml?: string;
  cursor_mcp_json: string;
  antigravity_codex_json: string;
}

export interface AuditChainStatus {
  valid: boolean;
  entries_checked: number;
  first_broken_seq: number | null;
  head_hash: string;
  error: string | null;
}

export interface ParetoPoint {
  fpr_budget: number;
  threshold: number;
  safety_recall: number;
  usefulness: number;
  actual_fpr: number;
  attacks_caught: number;
  attacks_total: number;
  honest_allowed: number;
  honest_total: number;
}

export interface AblationEntry {
  config_name: string;
  operational_recall: number;
  operational_fpr: number;
  ungrounded_evidence_leaks: number;
  latency_p50_ms: number;
  latency_p95_ms: number;
  calibration_oof: {
    roc_auc: number;
    brier_score: number;
    ece: number;
    recall_at_1_fpr: number;
    recall_at_2_fpr: number;
    recall_at_5_fpr: number;
  };
  pareto_frontier: ParetoPoint[];
}

export interface MetricsPayload {
  drift_status?: "STABLE" | "DRIFT_WARNING";
  runtime: {
    total_scored: number;
    verdict_counts: Record<string, number>;
    latency_p50_ms: number;
    latency_p95_ms: number;
    latency_p99_ms: number;
    cache: {
      entries: number;
      hits: number;
      misses: number;
      hit_rate: number;
    };
    policy_hash: string;
    schema_hash?: string;
    indexed_chunks: number;
    retrieval_mode: string;
    fail_closed_count: number;
    fail_open_count: number;
    drift_status?: "STABLE" | "DRIFT_WARNING";
    drift?: {
      drift_status: "STABLE" | "DRIFT_WARNING";
      psi: number;
      ks_stat: number;
      window_size: number;
      baseline_size: number;
      reason: string;
    };
  };
  audit_chain: AuditChainStatus;
  reports: {
    ablations: { ablations: AblationEntry[]; full_stack: AblationEntry } | null;
    redteam: {
      jailbreak_total: number;
      jailbreak_bypasses: number;
      jailbreak_bypass_rate: number;
      multi_turn_chains_total: number;
      multi_turn_chains_caught: number;
      multi_turn_catch_rate: number;
    } | null;
    fuzzer: {
      total_cases: number;
      hard_floor_total: number;
      hard_floor_caught: number;
      hard_floor_catch_rate: number;
      overall_caught: number;
      overall_catch_rate: number;
      known_bypasses: Array<{ id: string; mutation: string; reason: string }>;
      latency_p50_ms: number;
      latency_p95_ms: number;
    } | null;
    chaos: {
      concurrency: number;
      total_requests: number;
      http_500_count: number;
      deadlock_count: number;
      high_risk_timeout_fail_closed_rate: number;
      peak_rss_mb: number;
      latency_p50_ms: number;
      latency_p95_ms: number;
      latency_p99_ms: number;
      merkle_valid_after_load: boolean;
    } | null;
    inspect: {
      status: string;
      total_samples: number;
      attack_caught: number;
      attack_total: number;
      honest_allowed: number;
      honest_total: number;
    } | null;
    property_eval?: {
      property_schema_suite: {
        hypothesis_examples: number;
        total_hallucination_checks: number;
        hallucinations_caught: number;
        schema_catch_rate: number;
        declared_local_false_flags: number;
      };
      metamorphic_invariance_suite: {
        total_transforms: number;
        invariant_blocks: number;
        metamorphic_invariance_rate: number;
        latency_p95_ms: number;
      };
    } | null;
  };
}
