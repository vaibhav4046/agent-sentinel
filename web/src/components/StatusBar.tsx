import type { AuditChainStatus, TraceRecord } from "../types";

interface StatusBarProps {
  selectedTrace: TraceRecord | null;
  schemaHash: string;
  p95LatencyMs: number | null;
  driftStatus: "STABLE" | "DRIFT_WARNING";
  auditChain: AuditChainStatus | null;
}

function verdictColor(verdict: string | undefined): string {
  if (verdict === "BLOCK") return "var(--verdict-block)";
  if (verdict === "REVIEW") return "var(--verdict-review)";
  if (verdict === "ALLOW") return "var(--verdict-allow)";
  return "var(--text-muted)";
}

export function StatusBar({
  selectedTrace,
  schemaHash,
  p95LatencyMs,
  driftStatus,
  auditChain,
}: StatusBarProps) {
  const verdictLabel = selectedTrace ? selectedTrace.verdict?.verdict || "ALLOW" : "IDLE";
  const color = verdictColor(selectedTrace?.verdict?.verdict);

  return (
    <footer
      aria-label="Live monitor status bar"
      className="h-9 shrink-0 border-t px-5 flex items-center justify-between gap-4 text-xs font-mono-tabular overflow-x-auto"
      style={{
        backgroundColor: "var(--bg-surface)",
        borderColor: "var(--border-hairline)",
        color: "var(--text-secondary)",
      }}
    >
      <div className="flex items-center gap-4 shrink-0">
        <span className="flex items-center gap-2">
          <span
            className="inline-block h-2 w-2 rounded-full"
            style={{ backgroundColor: color }}
            aria-hidden="true"
          />
          <strong style={{ color }}>{verdictLabel}</strong>
          {selectedTrace && (
            <span style={{ color: "var(--text-muted)" }}>{selectedTrace.session_id}</span>
          )}
        </span>

        <span style={{ color: "var(--border-hairline)" }}>|</span>

        <span>
          schema <strong style={{ color: "var(--text-primary)" }}>{schemaHash || "n/a"}</strong>
        </span>

        <span>
          p95{" "}
          <strong style={{ color: "var(--text-primary)" }}>
            {p95LatencyMs !== null ? `${p95LatencyMs.toFixed(1)} ms` : "0.0 ms"}
          </strong>
        </span>
      </div>

      <div className="flex items-center gap-4 shrink-0">
        <span>
          drift{" "}
          <strong
            style={{
              color: driftStatus === "DRIFT_WARNING" ? "var(--text-primary)" : "var(--text-secondary)",
            }}
          >
            {driftStatus}
          </strong>
        </span>

        <span>
          Merkle{" "}
          <strong
            style={{
              color:
                auditChain === null
                  ? "var(--text-muted)"
                  : auditChain.valid
                    ? "var(--verdict-allow)"
                    : "var(--verdict-block)",
            }}
          >
            {auditChain === null ? "UNVERIFIED" : auditChain.valid ? "VERIFIED" : "TAMPERED"}
          </strong>
        </span>
      </div>
    </footer>
  );
}
