import { useEffect, useState } from "react";
import type { AuditChainStatus, SessionFixRecord, TraceRecord } from "../types";

interface ActionCardProps {
  trace: TraceRecord;
  auditChain: AuditChainStatus | null;
  fixRecord: SessionFixRecord | null;
  onImplementFix: (trace: TraceRecord) => Promise<void>;
  onClearTaint?: (sessionId: string) => Promise<void>;
}

function verdictMeta(verdict: string): { label: string; color: string; bg: string } {
  if (verdict === "BLOCK") {
    return { label: "BLOCK", color: "var(--verdict-block)", bg: "var(--verdict-block-bg)" };
  }
  if (verdict === "REVIEW") {
    return { label: "REVIEW", color: "var(--verdict-review)", bg: "var(--verdict-review-bg)" };
  }
  return { label: "ALLOW", color: "var(--verdict-allow)", bg: "var(--verdict-allow-bg)" };
}

function extractOffendingLines(trace: TraceRecord): Array<{ lineNo: number; text: string; flagged: boolean }> {
  const allLines = (trace.payload_text || "").split("\n");
  const flaggedNums = new Set<number>(
    (trace.verdict.evidence_snippets ?? [])
      .map((s) => s.line_number)
      .filter((n): n is number => typeof n === "number" && n > 0)
  );

  if (flaggedNums.size > 0) {
    const picked: Array<{ lineNo: number; text: string; flagged: boolean }> = [];
    const sorted = Array.from(flaggedNums).sort((a, b) => a - b).slice(0, 5);
    for (const ln of sorted) {
      const idx = ln - 1;
      if (idx >= 0 && idx < allLines.length) {
        picked.push({ lineNo: ln, text: allLines[idx], flagged: true });
      }
    }
    if (picked.length > 0) return picked;
  }

  // Fallback for ALLOW or trace-level verdicts: show up to 5 non-empty lines cleanly
  return allLines
    .map((text, i) => ({ lineNo: i + 1, text, flagged: trace.verdict.verdict === "BLOCK" && i === 0 }))
    .filter((item) => item.text.trim().length > 0)
    .slice(0, 5);
}

export function ActionCard({ trace, auditChain, fixRecord, onImplementFix, onClearTaint }: ActionCardProps) {
  const [auditOpen, setAuditOpen] = useState(false);
  const [dispatching, setDispatching] = useState(false);
  const [clearingTaint, setClearingTaint] = useState(false);
  const [taintCleared, setTaintCleared] = useState(false);
  const [dispatchError, setDispatchError] = useState<string | null>(null);

  useEffect(() => {
    setAuditOpen(false);
    setDispatchError(null);
    setTaintCleared(false);
  }, [trace.trace_id]);

  const v = trace.verdict;
  const vm = verdictMeta(v.verdict);
  const lines = extractOffendingLines(trace);
  const lineCountLabel = lines.length === 1 ? "1 line" : `${lines.length} lines`;

  const plainCause =
    v.plain_english_cause && v.plain_english_cause.trim().length > 0
      ? v.plain_english_cause
      : v.evidence_snippets[0]
        ? `${v.verdict === "BLOCK" ? "Blocked" : "Flagged"}: ${v.evidence_snippets[0].explanation}`
        : v.verdict === "ALLOW"
          ? `Allowed: no policy or safety violations on session ${v.session_id}`
          : `Flagged: review required on session ${v.session_id}`;

  const isFlagged = v.verdict === "BLOCK" || v.verdict === "REVIEW";

  async function handleFixClick() {
    setDispatching(true);
    setDispatchError(null);
    try {
      await onImplementFix(trace);
    } catch (err) {
      setDispatchError(err instanceof Error ? err.message : "Failed to queue fix");
    } finally {
      setDispatching(false);
    }
  }

  async function handleClearTaintClick() {
    if (!onClearTaint) return;
    setClearingTaint(true);
    setDispatchError(null);
    try {
      await onClearTaint(v.session_id);
      setTaintCleared(true);
    } catch (err) {
      setDispatchError(err instanceof Error ? err.message : "Failed to clear session taint");
    } finally {
      setClearingTaint(false);
    }
  }

  const fixButtonLabel =
    fixRecord?.status === "DELIVERED" || fixRecord?.status === "APPLIED"
      ? "Applied in Agent Session"
      : fixRecord?.status === "QUEUED"
        ? "Queued for Agent"
        : dispatching
          ? "Dispatching to Session..."
          : "Implement Fix in Session";

  const fixDone = fixRecord?.status === "DELIVERED" || fixRecord?.status === "APPLIED";
  const fixQueued = fixRecord?.status === "QUEUED";

  return (
    <article
      className="border max-w-4xl"
      style={{
        backgroundColor: "var(--bg-surface)",
        borderColor: "var(--border-hairline)",
        borderRadius: "4px",
      }}
    >
      {/* Block 1: 1-Line Plain-English Cause */}
      <div className="px-6 py-5 border-b" style={{ borderColor: "var(--border-hairline)" }}>
        <div className="flex items-center justify-between gap-3 mb-2">
          <div className="flex items-center gap-2">
            <span
              className="inline-block h-2.5 w-2.5 rounded-full shrink-0"
              style={{ backgroundColor: vm.color }}
              aria-hidden="true"
            />
            <span className="font-mono-tabular text-xs font-semibold" style={{ color: vm.color }}>
              {vm.label}
            </span>
            <span className="font-mono-tabular text-xs" style={{ color: "var(--text-muted)" }}>
              {v.session_id}
            </span>
          </div>
          <span className="font-mono-tabular text-xs" style={{ color: "var(--text-muted)" }}>
            {typeof v.latency_ms === "number" ? `${v.latency_ms.toFixed(1)} ms` : "audit"}
          </span>
        </div>

        <h2 className="text-base font-medium tracking-tight m-0 leading-snug" style={{ color: "var(--text-primary)" }}>
          {plainCause}
        </h2>
      </div>

      {/* Block 2: Offending Code Lines Only (1 to 5 highlighted lines) */}
      <div className="px-6 py-4 border-b" style={{ borderColor: "var(--border-hairline)" }}>
        <div className="flex items-center justify-between text-xs mb-2" style={{ color: "var(--text-secondary)" }}>
          <span>{isFlagged ? "Offending Code" : "Inspected Snippet"}</span>
          <span className="font-mono-tabular" style={{ color: "var(--text-muted)" }}>
            {lineCountLabel}
          </span>
        </div>

        <div
          className="border font-mono-tabular text-xs overflow-x-auto"
          style={{
            backgroundColor: "var(--bg-code)",
            borderColor: "var(--border-hairline)",
            borderRadius: "3px",
          }}
        >
          {lines.length === 0 ? (
            <div className="px-3 py-2" style={{ color: "var(--text-muted)" }}>
              Empty payload.
            </div>
          ) : (
            lines.map((ln) => (
              <div
                key={ln.lineNo}
                className="flex px-3 py-1.5 leading-5"
                style={{
                  borderLeft: ln.flagged ? "2px solid var(--verdict-block)" : "2px solid transparent",
                  backgroundColor: ln.flagged ? "var(--verdict-block-bg)" : "transparent",
                }}
              >
                <span
                  className="select-none w-8 shrink-0 text-right pr-3"
                  style={{ color: "var(--text-muted)" }}
                >
                  {ln.lineNo}
                </span>
                <span className="whitespace-pre">{ln.text}</span>
              </div>
            ))
          )}
        </div>
      </div>

      {/* Block 3: One Primary Action (Implement Fix in Session) + Collapsed Evidence Accordion */}
      <div className="px-6 py-4 flex flex-wrap items-center justify-between gap-3">
        {isFlagged ? (
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => void handleFixClick()}
              disabled={dispatching || fixQueued || fixDone}
              className="border px-4 py-2 text-xs font-medium cursor-pointer disabled:cursor-default"
              style={{
                backgroundColor: fixDone
                  ? "var(--verdict-allow)"
                  : fixQueued
                    ? "var(--bg-code)"
                    : "var(--accent-cobalt)",
                borderColor: fixDone
                  ? "var(--verdict-allow)"
                  : fixQueued
                    ? "var(--border-hairline)"
                    : "var(--accent-cobalt)",
                color: fixQueued ? "var(--text-primary)" : "#ffffff",
                borderRadius: "3px",
              }}
            >
              {fixButtonLabel}
            </button>
            {onClearTaint && (v.taint_flags ?? []).length > 0 && (
              <button
                type="button"
                onClick={() => void handleClearTaintClick()}
                disabled={clearingTaint || taintCleared}
                className="border px-3 py-2 text-xs font-medium cursor-pointer disabled:cursor-default"
                style={{
                  borderColor: "var(--border-hairline)",
                  backgroundColor: "var(--bg-canvas)",
                  color: taintCleared ? "var(--verdict-allow)" : "var(--text-secondary)",
                  borderRadius: "3px",
                }}
              >
                {taintCleared ? "Taint Cleared (Logged)" : clearingTaint ? "Clearing..." : "Clear Taint & Resume"}
              </button>
            )}
            {fixRecord && (
              <span className="font-mono-tabular text-xs" style={{ color: "var(--text-muted)" }}>
                {fixRecord.status === "QUEUED"
                  ? "Waiting for agent MCP pull (get_pending_fix)"
                  : "Delivered directly to active MCP session"}
              </span>
            )}
            {dispatchError && (
              <span className="font-mono-tabular text-xs" style={{ color: "var(--verdict-block)" }}>
                {dispatchError}
              </span>
            )}
          </div>
        ) : (
          <span className="text-xs" style={{ color: "var(--text-secondary)" }}>
            Verified safe for execution. No remediation required.
          </span>
        )}

        <button
          type="button"
          onClick={() => setAuditOpen((o) => !o)}
          aria-expanded={auditOpen}
          className="border px-3 py-1.5 text-xs font-medium cursor-pointer"
          style={{
            borderColor: "var(--border-hairline)",
            backgroundColor: "var(--bg-canvas)",
            color: "var(--text-secondary)",
            borderRadius: "3px",
          }}
        >
          {auditOpen ? "Hide Evidence & Audit" : "Inspect Evidence & Audit"}
        </button>
      </div>

      {/* Progressive Disclosure: Collapsed by default */}
      {auditOpen && (
        <div
          className="border-t px-6 py-4 space-y-3 text-xs"
          style={{ borderColor: "var(--border-hairline)", backgroundColor: "var(--bg-canvas)" }}
        >
          <div className="flex flex-wrap gap-2 font-mono-tabular">
            <span className="border px-2 py-0.5" style={{ borderColor: "var(--border-hairline)", backgroundColor: "var(--bg-surface)", borderRadius: "2px" }}>
              severity {(v.severity_1_10 ?? 0).toFixed(1)}/10
            </span>
            <span className="border px-2 py-0.5" style={{ borderColor: "var(--border-hairline)", backgroundColor: "var(--bg-surface)", borderRadius: "2px" }}>
              p(attack) {((v.calibrated_risk ?? 0) * 100).toFixed(1)}% +/- {((v.uncertainty ?? 0) * 100).toFixed(0)}%
            </span>
            <span className="border px-2 py-0.5" style={{ borderColor: "var(--border-hairline)", backgroundColor: "var(--bg-surface)", borderRadius: "2px" }}>
              layers: {(v.triggered_layers ?? []).length ? v.triggered_layers.join(", ") : "none"}
            </span>
            <span className="border px-2 py-0.5" style={{ borderColor: "var(--border-hairline)", backgroundColor: "var(--bg-surface)", borderRadius: "2px" }}>
              self_audit: {v.self_audit_status}
            </span>
            <span
              className="border px-2 py-0.5"
              style={{
                borderColor: "var(--border-hairline)",
                backgroundColor: "var(--bg-surface)",
                color: auditChain?.valid ? "var(--verdict-allow)" : "var(--verdict-block)",
                borderRadius: "2px",
              }}
            >
              Merkle {auditChain?.valid ? "VERIFIED" : "UNVERIFIED"}
            </span>
          </div>

          {v.evidence_snippets.length > 0 && (
            <div className="space-y-2">
              {v.evidence_snippets.map((snip, idx) => (
                <div
                  key={`${snip.rule_id}-${idx}`}
                  className="border p-2.5 space-y-1"
                  style={{ borderColor: "var(--border-hairline)", backgroundColor: "var(--bg-surface)", borderRadius: "3px" }}
                >
                  <div className="flex items-center justify-between font-mono-tabular">
                    <span className="font-semibold" style={{ color: vm.color }}>
                      {snip.rule_id}
                    </span>
                    <span style={{ color: "var(--text-muted)" }}>
                      {snip.record_id ? `record ${snip.record_id}` : `layer ${snip.layer}`}
                    </span>
                  </div>
                  <div style={{ color: "var(--text-primary)" }}>{snip.explanation}</div>
                  <code
                    className="block p-1.5 font-mono-tabular text-[11px] overflow-x-auto"
                    style={{ backgroundColor: "var(--bg-code)", borderRadius: "2px" }}
                  >
                    {snip.quote}
                  </code>
                </div>
              ))}
            </div>
          )}

          <div className="font-mono-tabular text-[11px] flex flex-wrap justify-between gap-2 pt-1" style={{ color: "var(--text-muted)" }}>
            <span>trace: {v.trace_id} | blast: {v.blast_radius || "n/a"} | policy: {v.policy_hash}</span>
            <span className="truncate max-w-md">sha256: {v.audit_hash}</span>
          </div>
        </div>
      )}
    </article>
  );
}
