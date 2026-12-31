import { useState } from "react";
import type { AuditChainStatus, SessionFixRecord, TraceRecord, WorkspaceProfile } from "../types";

interface LiveMiniWidgetProps {
  traces: TraceRecord[];
  fixes: SessionFixRecord[];
  activeWorkspace: WorkspaceProfile | null;
  sseConnected: boolean;
  auditChain: AuditChainStatus | null;
  p95LatencyMs: number | null;
  onImplementFix: (trace: TraceRecord) => Promise<void>;
  onClearTaint: (sessionId: string) => Promise<void>;
  onOpenConnect: () => void;
}

function dotColor(verdict: string): string {
  if (verdict === "BLOCK") return "var(--verdict-block)";
  if (verdict === "REVIEW") return "var(--verdict-review)";
  return "var(--verdict-allow)";
}

export function LiveMiniWidget({
  traces,
  fixes,
  activeWorkspace,
  sseConnected,
  auditChain,
  p95LatencyMs,
  onImplementFix,
  onClearTaint,
  onOpenConnect,
}: LiveMiniWidgetProps) {
  const [busyId, setBusyId] = useState<string | null>(null);
  const [clearedSessions, setClearedSessions] = useState<Record<string, boolean>>({});

  async function handleFix(tr: TraceRecord) {
    setBusyId(tr.trace_id);
    try {
      await onImplementFix(tr);
    } finally {
      setBusyId(null);
    }
  }

  async function handleClear(sessionId: string) {
    setBusyId(`clr-${sessionId}`);
    try {
      await onClearTaint(sessionId);
      setClearedSessions((prev) => ({ ...prev, [sessionId]: true }));
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div
      className="h-screen flex flex-col overflow-hidden"
      style={{ backgroundColor: "var(--bg-canvas)", color: "var(--text-primary)" }}
    >
      {/* Compact Header */}
      <header
        className="h-11 shrink-0 border-b px-3 flex items-center justify-between gap-2"
        style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-hairline)" }}
      >
        <div className="flex items-center gap-2 min-w-0">
          <span
            className="inline-block h-2 w-2 rounded-full shrink-0"
            style={{ backgroundColor: sseConnected ? "var(--verdict-allow)" : "var(--verdict-review)" }}
          />
          <span className="text-xs font-semibold tracking-tight truncate">
            {activeWorkspace ? activeWorkspace.name : "Agent Sentinel"}
          </span>
        </div>
        <div className="flex items-center gap-1.5 shrink-0">
          <button
            type="button"
            onClick={onOpenConnect}
            className="border px-2 py-0.5 text-[11px] font-medium cursor-pointer"
            style={{
              borderColor: "var(--border-hairline)",
              backgroundColor: "var(--bg-canvas)",
              color: "var(--text-primary)",
              borderRadius: "3px",
            }}
          >
            MCP
          </button>
          <a
            href="/"
            target="_blank"
            rel="noreferrer"
            className="border px-2 py-0.5 text-[11px] font-medium no-underline"
            style={{
              borderColor: "var(--border-hairline)",
              backgroundColor: "var(--bg-canvas)",
              color: "var(--text-secondary)",
              borderRadius: "3px",
            }}
          >
            Full
          </a>
        </div>
      </header>

      {/* Live Operations Stream */}
      <main className="flex-1 min-h-0 overflow-y-auto p-2.5 space-y-2">
        {traces.length === 0 ? (
          <div
            className="border p-3 text-xs space-y-1.5"
            style={{
              backgroundColor: "var(--bg-surface)",
              borderColor: "var(--border-hairline)",
              borderRadius: "4px",
            }}
          >
            <div className="font-medium">Watching all MCP AI apps</div>
            <div style={{ color: "var(--text-muted)" }}>
              Claude Code, Codex CLI, Cursor, and MCP client actions stream here in real time.
            </div>
          </div>
        ) : (
          traces.slice(0, 25).map((tr) => {
            const v = tr.verdict;
            const flagged = v.verdict === "BLOCK" || v.verdict === "REVIEW";
            const fx = fixes.find((f) => f.trace_id === tr.trace_id);
            const isCleared = Boolean(clearedSessions[v.session_id]);
            return (
              <div
                key={tr.trace_id}
                className="border p-2.5 space-y-1.5 text-xs"
                style={{
                  backgroundColor: "var(--bg-surface)",
                  borderColor: "var(--border-hairline)",
                  borderLeft: flagged ? `2px solid ${dotColor(v.verdict)}` : undefined,
                  borderRadius: "3px",
                }}
              >
                <div className="flex items-center justify-between gap-2 font-mono-tabular text-[11px]">
                  <span className="flex items-center gap-1.5 min-w-0">
                    <span
                      className="inline-block h-2 w-2 rounded-full shrink-0"
                      style={{ backgroundColor: dotColor(v.verdict) }}
                    />
                    <span className="font-semibold" style={{ color: dotColor(v.verdict) }}>
                      {v.verdict}
                    </span>
                    <span className="truncate" style={{ color: "var(--text-muted)" }}>
                      {v.session_id}
                    </span>
                  </span>
                  <span style={{ color: "var(--text-muted)" }}>
                    {typeof v.latency_ms === "number" ? `${v.latency_ms.toFixed(0)}ms` : "audit"}
                  </span>
                </div>

                <div className="leading-snug" style={{ color: "var(--text-primary)" }}>
                  {v.plain_english_cause || `Evaluated ${v.session_id}`}
                </div>

                {flagged && (
                  <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                    <button
                      type="button"
                      disabled={Boolean(fx) || busyId === tr.trace_id}
                      onClick={() => void handleFix(tr)}
                      className="border px-2 py-1 text-[11px] font-medium cursor-pointer disabled:cursor-default"
                      style={{
                        backgroundColor: fx ? "var(--bg-code)" : "var(--accent-cobalt)",
                        borderColor: fx ? "var(--border-hairline)" : "var(--accent-cobalt)",
                        color: fx ? "var(--text-secondary)" : "#ffffff",
                        borderRadius: "3px",
                      }}
                    >
                      {fx ? (fx.status === "QUEUED" ? "Queued" : "Applied") : "Implement Fix"}
                    </button>
                    {(v.taint_flags ?? []).length > 0 && (
                      <button
                        type="button"
                        disabled={isCleared || busyId === `clr-${v.session_id}`}
                        onClick={() => void handleClear(v.session_id)}
                        className="border px-2 py-1 text-[11px] font-medium cursor-pointer disabled:cursor-default"
                        style={{
                          borderColor: "var(--border-hairline)",
                          backgroundColor: "var(--bg-canvas)",
                          color: isCleared ? "var(--verdict-allow)" : "var(--text-secondary)",
                          borderRadius: "3px",
                        }}
                      >
                        {isCleared ? "Taint Cleared" : "Clear Taint"}
                      </button>
                    )}
                  </div>
                )}
              </div>
            );
          })
        )}
      </main>

      {/* Compact Docked Footer */}
      <footer
        className="h-8 shrink-0 border-t px-3 flex items-center justify-between font-mono-tabular text-[11px]"
        style={{
          backgroundColor: "var(--bg-surface)",
          borderColor: "var(--border-hairline)",
          color: "var(--text-muted)",
        }}
      >
        <span style={{ color: auditChain?.valid ? "var(--verdict-allow)" : "var(--verdict-review)" }}>
          Merkle {auditChain?.valid ? "VERIFIED" : "SYNC"}
        </span>
        <span>
          p95 {p95LatencyMs !== null ? `${p95LatencyMs.toFixed(1)}ms` : "--"} · {traces.length} ops
        </span>
      </footer>
    </div>
  );
}
