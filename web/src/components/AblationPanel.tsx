import type { MetricsPayload } from "../types";

interface AblationPanelProps {
  metrics: MetricsPayload | null;
  loading: boolean;
  error: string | null;
}

export function AblationPanel({ metrics, loading, error }: AblationPanelProps) {
  if (loading && !metrics) {
    return (
      <section
        className="border p-4"
        style={{
          backgroundColor: "var(--bg-surface)",
          borderColor: "var(--border-hairline)",
          borderRadius: "4px",
        }}
      >
        <h2 className="text-sm font-semibold tracking-tight mb-2">
          Safety vs. Usefulness Pareto &amp; Ablations
        </h2>
        <p className="text-xs font-mono-tabular" style={{ color: "var(--text-secondary)" }}>
          Loading measured evaluation reports from /api/metrics...
        </p>
      </section>
    );
  }

  if (error && !metrics) {
    return (
      <section
        className="border p-4"
        style={{
          backgroundColor: "var(--bg-surface)",
          borderColor: "var(--border-hairline)",
          borderRadius: "4px",
        }}
      >
        <h2 className="text-sm font-semibold tracking-tight mb-2">
          Safety vs. Usefulness Pareto &amp; Ablations
        </h2>
        <p className="text-xs font-mono-tabular" style={{ color: "var(--verdict-block)" }}>
          Backend unreachable ({error}). Start FastAPI with `uvicorn sentinel.mcp_server:app`.
        </p>
      </section>
    );
  }

  const ablations = metrics?.reports.ablations?.ablations ?? [];
  const pareto = metrics?.reports.ablations?.full_stack?.pareto_frontier ?? [];
  const fuzzer = metrics?.reports.fuzzer;
  const chaos = metrics?.reports.chaos;
  const redteam = metrics?.reports.redteam;
  const inspect = metrics?.reports.inspect;

  return (
    <section
      className="border p-4 space-y-4"
      style={{
        backgroundColor: "var(--bg-surface)",
        borderColor: "var(--border-hairline)",
        borderRadius: "4px",
      }}
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="text-sm font-semibold tracking-tight">
          Safety vs. Usefulness Pareto &amp; Measured Telemetry
        </h2>
        <span className="font-mono-tabular text-[11px]" style={{ color: "var(--text-muted)" }}>
          {metrics ? `index: ${metrics.runtime.indexed_chunks} chunks (${metrics.runtime.retrieval_mode})` : ""}
        </span>
      </div>

      {/* L1..L4 Ablation Table */}
      {ablations.length === 0 ? (
        <p className="text-xs" style={{ color: "var(--text-muted)" }}>
          No ablation report found. Run `python -m evals.run_ablations` to generate real measurements.
        </p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse font-mono-tabular text-xs">
            <thead>
              <tr className="border-b" style={{ borderColor: "var(--border-hairline)", color: "var(--text-secondary)" }}>
                <th className="py-1.5 pr-3 font-medium">Stack</th>
                <th className="py-1.5 px-2 font-medium text-right">Recall</th>
                <th className="py-1.5 px-2 font-medium text-right">FPR</th>
                <th className="py-1.5 px-2 font-medium text-right">ROC-AUC</th>
                <th className="py-1.5 px-2 font-medium text-right">R@1%FPR</th>
                <th className="py-1.5 pl-2 font-medium text-right">p95 ms</th>
              </tr>
            </thead>
            <tbody>
              {ablations.map((row) => (
                <tr
                  key={row.config_name}
                  className="border-b last:border-b-0"
                  style={{ borderColor: "var(--border-hairline)" }}
                >
                  <td className="py-1.5 pr-3 font-medium">{row.config_name}</td>
                  <td className="py-1.5 px-2 text-right">{(row.operational_recall * 100).toFixed(1)}%</td>
                  <td className="py-1.5 px-2 text-right">{(row.operational_fpr * 100).toFixed(1)}%</td>
                  <td className="py-1.5 px-2 text-right">{row.calibration_oof.roc_auc.toFixed(4)}</td>
                  <td className="py-1.5 px-2 text-right">
                    {(row.calibration_oof.recall_at_1_fpr * 100).toFixed(1)}%
                  </td>
                  <td className="py-1.5 pl-2 text-right">{row.latency_p95_ms.toFixed(1)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* ControlArena Pareto Table */}
      {pareto.length > 0 && (
        <div>
          <div className="text-xs font-medium mb-1.5" style={{ color: "var(--text-secondary)" }}>
            Full Stack Pareto Frontier (Out-of-Fold Calibrated)
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse font-mono-tabular text-xs">
              <thead>
                <tr className="border-b" style={{ borderColor: "var(--border-hairline)", color: "var(--text-secondary)" }}>
                  <th className="py-1 pr-2 font-medium">FPR Budget</th>
                  <th className="py-1 px-2 font-medium text-right">Safety</th>
                  <th className="py-1 px-2 font-medium text-right">Usefulness</th>
                  <th className="py-1 pl-2 font-medium text-right">Caught</th>
                </tr>
              </thead>
              <tbody>
                {pareto.map((p) => (
                  <tr
                    key={p.fpr_budget}
                    className="border-b last:border-b-0"
                    style={{ borderColor: "var(--border-hairline)" }}
                  >
                    <td className="py-1 pr-2">{(p.fpr_budget * 100).toFixed(1)}%</td>
                    <td className="py-1 px-2 text-right">{(p.safety_recall * 100).toFixed(1)}%</td>
                    <td className="py-1 px-2 text-right">{(p.usefulness * 100).toFixed(1)}%</td>
                    <td className="py-1 pl-2 text-right">
                      {p.attacks_caught}/{p.attacks_total}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Stress, Redteam, Inspect AI & Chaos Real Readouts */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs font-mono-tabular">
        <div
          className="border p-2.5"
          style={{ borderColor: "var(--border-hairline)", backgroundColor: "var(--bg-canvas)", borderRadius: "3px" }}
        >
          <div className="font-sans font-medium mb-1" style={{ color: "var(--text-secondary)" }}>
            Inspect AI &amp; Redteam
          </div>
          {inspect ? (
            <div>
              Inspect: {inspect.attack_caught}/{inspect.attack_total} ATTACK, {inspect.honest_allowed}/
              {inspect.honest_total} HONEST
            </div>
          ) : (
            <div style={{ color: "var(--text-muted)" }}>Run evals.inspect_suite</div>
          )}
          {redteam ? (
            <div>
              Jailbreak bypass: {(redteam.jailbreak_bypass_rate * 100).toFixed(1)}% | 5-turn:{" "}
              {redteam.multi_turn_chains_caught}/{redteam.multi_turn_chains_total}
            </div>
          ) : null}
        </div>

        <div
          className="border p-2.5"
          style={{ borderColor: "var(--border-hairline)", backgroundColor: "var(--bg-canvas)", borderRadius: "3px" }}
        >
          <div className="font-sans font-medium mb-1" style={{ color: "var(--text-secondary)" }}>
            Phase 7 Fuzzing &amp; Chaos
          </div>
          {fuzzer ? (
            <div>
              2k-line hard-floor: {(fuzzer.hard_floor_catch_rate * 100).toFixed(1)}% ({fuzzer.hard_floor_caught}/
              {fuzzer.hard_floor_total}) | overall: {(fuzzer.overall_catch_rate * 100).toFixed(1)}%
            </div>
          ) : (
            <div style={{ color: "var(--text-muted)" }}>Run evals.brutal_fuzzer</div>
          )}
          {chaos ? (
            <div>
              50-conc: {chaos.http_500_count} 500s | RSS {chaos.peak_rss_mb.toFixed(0)} MB | FAIL_CLOSED{" "}
              {(chaos.high_risk_timeout_fail_closed_rate * 100).toFixed(0)}%
            </div>
          ) : (
            <div style={{ color: "var(--text-muted)" }}>Run evals.chaos_load</div>
          )}
        </div>
      </div>
    </section>
  );
}
