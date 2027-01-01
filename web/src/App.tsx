import { useCallback, useEffect, useMemo, useState } from "react";
import { AblationPanel } from "./components/AblationPanel";
import { ActionCard } from "./components/ActionCard";
import { ConnectAgentModal } from "./components/ConnectAgentModal";
import { ConnectWorkspaceModal } from "./components/ConnectWorkspaceModal";
import { LiveMiniWidget } from "./components/LiveMiniWidget";
import { SettingsDrawer, type ThemePref } from "./components/SettingsDrawer";
import { ShowcaseLanding } from "./components/ShowcaseLanding";
import { StatusBar } from "./components/StatusBar";
import type {
  AuditChainStatus,
  MetricsPayload,
  SessionFixRecord,
  TraceRecord,
  WorkspaceProfile,
} from "./types";

function normalizeTraceRecord(raw: TraceRecord): TraceRecord {
  const rv = (raw.verdict ?? {}) as unknown as Record<string, unknown>;
  const eventName = typeof rv.event === "string" ? rv.event : "";
  const reason = typeof rv.reason === "string" ? rv.reason : raw.payload_text || eventName;
  const verdict = {
    trace_id: typeof rv.trace_id === "string" ? rv.trace_id : raw.trace_id,
    session_id: typeof rv.session_id === "string" ? rv.session_id : raw.session_id,
    verdict: (rv.verdict === "BLOCK" || rv.verdict === "REVIEW" || rv.verdict === "ALLOW" ? rv.verdict : "ALLOW") as TraceRecord["verdict"]["verdict"],
    severity_1_10: typeof rv.severity_1_10 === "number" ? rv.severity_1_10 : 1.0,
    calibrated_risk: typeof rv.calibrated_risk === "number" ? rv.calibrated_risk : 0.0,
    uncertainty: typeof rv.uncertainty === "number" ? rv.uncertainty : 0.0,
    harm_timing: typeof rv.harm_timing === "string" ? rv.harm_timing : "UNKNOWN",
    self_audit_status: typeof rv.self_audit_status === "string" ? rv.self_audit_status : "NO_CLAIMS",
    triggered_layers: Array.isArray(rv.triggered_layers) ? (rv.triggered_layers as string[]) : [],
    evidence_snippets: Array.isArray(rv.evidence_snippets) ? (rv.evidence_snippets as TraceRecord["verdict"]["evidence_snippets"]) : [],
    violated_record_ids: Array.isArray(rv.violated_record_ids) ? (rv.violated_record_ids as string[]) : [],
    taint_flags: Array.isArray(rv.taint_flags) ? (rv.taint_flags as string[]) : [],
    cache_hit: Boolean(rv.cache_hit),
    fail_safe_triggered: typeof rv.fail_safe_triggered === "string" ? rv.fail_safe_triggered : null,
    error_reason: typeof rv.error_reason === "string" ? rv.error_reason : null,
    judge_mode: typeof rv.judge_mode === "string" ? rv.judge_mode : eventName ? "audit_event" : "not_escalated",
    blast_radius: typeof rv.blast_radius === "string" ? rv.blast_radius : undefined,
    learned_head_prob: typeof rv.learned_head_prob === "number" ? rv.learned_head_prob : null,
    workspace_id: typeof rv.workspace_id === "string" ? rv.workspace_id : undefined,
    plain_english_cause:
      typeof rv.plain_english_cause === "string" && rv.plain_english_cause.trim().length > 0
        ? rv.plain_english_cause
        : eventName
          ? `${eventName}: ${reason.slice(0, 140)}`
          : undefined,
    pending_fixes: Array.isArray(rv.pending_fixes) ? (rv.pending_fixes as SessionFixRecord[]) : [],
    policy_hash: typeof rv.policy_hash === "string" ? rv.policy_hash : "",
    schema_hash: typeof rv.schema_hash === "string" ? rv.schema_hash : undefined,
    audit_hash: typeof rv.audit_hash === "string" ? rv.audit_hash : raw.audit_hash,
    latency_ms: typeof rv.latency_ms === "number" ? rv.latency_ms : 0.0,
    payload_truncated: Boolean(rv.payload_truncated),
    stripped_ungrounded_count: typeof rv.stripped_ungrounded_count === "number" ? rv.stripped_ungrounded_count : 0,
    timestamp: typeof rv.timestamp === "string" ? rv.timestamp : raw.timestamp,
  };
  return { ...raw, verdict };
}

function formatRelativeTime(iso: string): string {
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return "";
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 10) return "now";
  if (diffSec < 60) return `${diffSec}s ago`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  return `${Math.floor(diffSec / 3600)}h ago`;
}

export function App() {
  const [themePref, setThemePref] = useState<ThemePref>(() => {
    try {
      const saved = window.localStorage.getItem("sentinel_theme_pref");
      if (saved === "light" || saved === "dark" || saved === "system") return saved;
    } catch {
      /* ignore storage errors */
    }
    return "system";
  });
  const [view, setView] = useState<"feed" | "benchmarks" | "showcase">(() => {
    const mode = new URLSearchParams(window.location.search).get("mode");
    return mode === "showcase" ? "showcase" : "feed";
  });
  const [workspaceModalOpen, setWorkspaceModalOpen] = useState(false);
  const [agentModalOpen, setAgentModalOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);

  const [sseConnected, setSseConnected] = useState(false);
  const [traces, setTraces] = useState<TraceRecord[]>([]);
  const [fixes, setFixes] = useState<SessionFixRecord[]>([]);
  const [selectedTraceId, setSelectedTraceId] = useState<string | null>(null);
  const [auditChain, setAuditChain] = useState<AuditChainStatus | null>(null);
  const [metrics, setMetrics] = useState<MetricsPayload | null>(null);
  const [workspaces, setWorkspaces] = useState<WorkspaceProfile[]>([]);
  const [activeWorkspaceId, setActiveWorkspaceId] = useState<string>("default");

  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  useEffect(() => {
    try {
      window.localStorage.setItem("sentinel_theme_pref", themePref);
    } catch {
      /* ignore storage errors */
    }
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const apply = () => {
      const useDark = themePref === "dark" || (themePref === "system" && mq.matches);
      document.documentElement.classList.toggle("dark", useDark);
    };
    apply();
    mq.addEventListener("change", apply);
    return () => mq.removeEventListener("change", apply);
  }, [themePref]);

  const fetchInitial = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const [trRes, metRes, wsRes] = await Promise.all([
        fetch("/api/traces?limit=60"),
        fetch("/api/metrics"),
        fetch("/api/workspaces"),
      ]);
      if (!trRes.ok) throw new Error(`/api/traces HTTP ${trRes.status}`);
      if (!metRes.ok) throw new Error(`/api/metrics HTTP ${metRes.status}`);

      const trJson = (await trRes.json()) as {
        traces: TraceRecord[];
        audit_chain: AuditChainStatus;
        fixes?: SessionFixRecord[];
      };
      const metJson = (await metRes.json()) as MetricsPayload;
      const normTraces = (trJson.traces ?? []).map(normalizeTraceRecord);
      setTraces(normTraces);
      setFixes(trJson.fixes ?? []);
      setAuditChain(trJson.audit_chain);
      setMetrics(metJson);
      setSelectedTraceId((prev) => prev ?? normTraces[0]?.trace_id ?? null);

      if (wsRes.ok) {
        const wsJson = (await wsRes.json()) as {
          active_workspace_id: string;
          workspaces: WorkspaceProfile[];
        };
        setWorkspaces(wsJson.workspaces);
        setActiveWorkspaceId(wsJson.active_workspace_id);
      }
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : "Backend unreachable");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void fetchInitial();
  }, [fetchInitial]);

  // Real-time SSE live event stream (zero manual refresh needed)
  useEffect(() => {
    const es = new EventSource("/api/stream");
    es.addEventListener("connected", () => {
      setSseConnected(true);
    });
    es.addEventListener("verdict", (ev) => {
      try {
        const rec = normalizeTraceRecord(JSON.parse((ev as MessageEvent).data) as TraceRecord);
        setTraces((prev) => {
          if (prev.some((t) => t.trace_id === rec.trace_id)) return prev;
          return [rec, ...prev].slice(0, 80);
        });
        setSelectedTraceId(rec.trace_id);
        void fetch("/api/metrics")
          .then((r) => (r.ok ? r.json() : null))
          .then((m) => {
            if (m) {
              setMetrics(m as MetricsPayload);
              setAuditChain((m as MetricsPayload).audit_chain);
            }
          });
      } catch {
        // Ignore malformed frame
      }
    });
    es.addEventListener("fix_queued", (ev) => {
      try {
        const fx = JSON.parse((ev as MessageEvent).data) as SessionFixRecord;
        setFixes((prev) => [fx, ...prev.filter((x) => x.fix_id !== fx.fix_id)]);
      } catch {
        // Ignore
      }
    });
    es.addEventListener("fix_delivered", (ev) => {
      try {
        const fx = JSON.parse((ev as MessageEvent).data) as SessionFixRecord;
        setFixes((prev) => [fx, ...prev.filter((x) => x.fix_id !== fx.fix_id)]);
      } catch {
        // Ignore
      }
    });
    es.addEventListener("workspace_switched", (ev) => {
      try {
        const ws = JSON.parse((ev as MessageEvent).data) as WorkspaceProfile;
        setActiveWorkspaceId(ws.workspace_id);
        setWorkspaces((prev) => [
          ws,
          ...prev
            .filter((x) => x.workspace_id !== ws.workspace_id)
            .map((x) => ({ ...x, is_active: false })),
        ]);
      } catch {
        // Ignore
      }
    });
    es.onerror = () => {
      setSseConnected(false);
    };
    return () => {
      es.close();
    };
  }, []);

  async function handleWorkspaceSelect(workspaceId: string) {
    if (workspaceId === "__connect__") {
      setWorkspaceModalOpen(true);
      return;
    }
    if (!workspaceId || workspaceId === "default") return;
    const res = await fetch(`/api/workspaces/${encodeURIComponent(workspaceId)}/activate`, {
      method: "POST",
    });
    if (res.ok) {
      await fetchInitial();
    }
  }

  async function handleImplementFix(trace: TraceRecord) {
    const res = await fetch(
      `/api/sessions/${encodeURIComponent(trace.session_id)}/implement-fix`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ trace_id: trace.trace_id }),
      }
    );
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const fx = (await res.json()) as SessionFixRecord;
    setFixes((prev) => [fx, ...prev.filter((x) => x.fix_id !== fx.fix_id)]);
  }

  async function handleClearTaint(sessionId: string) {
    const res = await fetch(
      `/api/sessions/${encodeURIComponent(sessionId)}/clear-taint`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          operator: "ui-operator",
          reason: "Reviewed flagged action and approved session resume",
        }),
      }
    );
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    await fetchInitial();
  }

  const activeWorkspace = workspaces.find((w) => w.workspace_id === activeWorkspaceId) ?? workspaces[0] ?? null;
  const selectedTrace = traces.find((t) => t.trace_id === selectedTraceId) ?? traces[0] ?? null;

  const groupedByWorkspace = useMemo(() => {
    const map = new Map<string, TraceRecord[]>();
    for (const tr of traces) {
      const wsKey = tr.verdict.workspace_id || "default";
      const list = map.get(wsKey) ?? [];
      list.push(tr);
      map.set(wsKey, list);
    }
    return Array.from(map.entries());
  }, [traces]);

  const workspaceNameMap = useMemo(() => {
    const m = new Map<string, string>();
    m.set("default", "Default Corpus");
    for (const w of workspaces) {
      m.set(w.workspace_id, w.name);
    }
    return m;
  }, [workspaces]);

  const selectedFixRecord = selectedTrace
    ? fixes.find((f) => f.trace_id === selectedTrace.trace_id) ?? null
    : null;

  const driftStatus = metrics?.drift_status ?? metrics?.runtime.drift_status ?? "STABLE";
  const schemaHash = activeWorkspace?.schema_hash || metrics?.runtime.schema_hash || "n/a";
  const isWidgetMode =
    typeof window !== "undefined" &&
    (new URLSearchParams(window.location.search).get("mode") === "widget" ||
      window.location.pathname === "/widget");

  if (isWidgetMode) {
    return (
      <>
        <LiveMiniWidget
          traces={traces}
          fixes={fixes}
          activeWorkspace={activeWorkspace}
          sseConnected={sseConnected}
          auditChain={auditChain}
          p95LatencyMs={metrics ? metrics.runtime.latency_p95_ms : null}
          onImplementFix={handleImplementFix}
          onClearTaint={handleClearTaint}
          onOpenConnect={() => setAgentModalOpen(true)}
        />
        <ConnectAgentModal open={agentModalOpen} onClose={() => setAgentModalOpen(false)} />
      </>
    );
  }

  return (
    <div className="h-screen flex flex-col overflow-hidden">
      {/* Single-Row Clean Top Bar */}
      <header
        className="min-h-13 shrink-0 border-b px-3 sm:px-5 py-2 flex flex-wrap items-center justify-between gap-x-3 gap-y-2"
        style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-hairline)" }}
      >
        {/* Left: Brand + Workspace Switcher + Detected Stack */}
        <div className="flex items-center gap-2 sm:gap-3 min-w-0 flex-wrap">
          <h1 className="text-sm font-semibold tracking-tight m-0 shrink-0">Agent Sentinel</h1>

          <span className="hidden sm:inline" style={{ color: "var(--border-hairline)" }}>/</span>

          <select
            aria-label="Active workspace"
            value={activeWorkspace ? activeWorkspace.workspace_id : "default"}
            onChange={(e) => void handleWorkspaceSelect(e.target.value)}
            className="border px-2 py-1 text-xs font-mono-tabular max-w-44 cursor-pointer"
            style={{
              borderColor: "var(--border-hairline)",
              backgroundColor: "var(--bg-canvas)",
              color: "var(--text-primary)",
              borderRadius: "3px",
            }}
          >
            {workspaces.length === 0 && <option value="default">Default Corpus</option>}
            {workspaces.map((ws) => (
              <option key={ws.workspace_id} value={ws.workspace_id}>
                {ws.name}
              </option>
            ))}
            <option value="__connect__">+ Connect Repo / Drop Data...</option>
          </select>

          {activeWorkspace && activeWorkspace.detected_stack.length > 0 && (
            <span
              className="hidden xl:inline font-mono-tabular text-[11px] truncate"
              style={{ color: "var(--text-muted)" }}
            >
              {activeWorkspace.detected_stack.slice(0, 4).join(" · ")}
            </span>
          )}

          <button
            type="button"
            onClick={() => setWorkspaceModalOpen(true)}
            className="hidden sm:inline-flex border px-2.5 py-1 text-xs font-medium cursor-pointer shrink-0"
            style={{
              borderColor: "var(--border-hairline)",
              backgroundColor: "var(--bg-canvas)",
              color: "var(--text-primary)",
              borderRadius: "3px",
            }}
          >
            + Connect Repo
          </button>
        </div>

        {/* Center: View Switcher (Live Feed | Showcase | Benchmarks) */}
        <nav aria-label="Primary view" className="flex items-center gap-0.5 sm:gap-1 shrink-0 order-3 sm:order-none w-full sm:w-auto justify-start sm:justify-center">
          {(
            [
              ["feed", "Live Feed"],
              ["showcase", "Overview"],
              ["benchmarks", "Benchmarks"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setView(id)}
              className="px-3 py-1.5 text-xs font-medium cursor-pointer border"
              style={{
                borderColor: view === id ? "var(--border-hairline)" : "transparent",
                backgroundColor: view === id ? "var(--bg-code)" : "transparent",
                color: view === id ? "var(--text-primary)" : "var(--text-secondary)",
                borderRadius: "3px",
              }}
            >
              {label}
            </button>
          ))}
        </nav>

        {/* Right: MCP Live Status + Connect Agent + Theme Toggle */}
        <div className="flex items-center gap-1.5 sm:gap-2.5 shrink-0">
          <div className="hidden md:flex items-center gap-1.5 text-xs font-mono-tabular" style={{ color: "var(--text-secondary)" }}>
            <span
              className="inline-block h-2 w-2 rounded-full"
              style={{ backgroundColor: sseConnected ? "var(--verdict-allow)" : "var(--text-muted)" }}
              aria-hidden="true"
            />
            <span>{sseConnected ? "MCP Live" : "Connecting"}</span>
          </div>

          <button
            type="button"
            onClick={() =>
              window.open("/?mode=widget", "agent-sentinel-widget", "width=420,height=640,noopener")
            }
            className="hidden md:inline-flex border px-2.5 py-1 text-xs font-medium cursor-pointer"
            style={{
              borderColor: "var(--border-hairline)",
              backgroundColor: "var(--bg-canvas)",
              color: "var(--text-primary)",
              borderRadius: "3px",
            }}
          >
            Widget
          </button>

          <button
            type="button"
            onClick={() => setAgentModalOpen(true)}
            className="border px-2.5 py-1 text-xs font-medium cursor-pointer"
            style={{
              borderColor: "var(--accent-cobalt)",
              color: "var(--accent-cobalt)",
              backgroundColor: "var(--bg-surface)",
              borderRadius: "3px",
            }}
          >
            Connect Agent
          </button>

          <button
            type="button"
            onClick={() => setSettingsOpen(true)}
            className="border px-2.5 py-1 text-xs cursor-pointer"
            style={{
              borderColor: "var(--border-hairline)",
              backgroundColor: "var(--bg-canvas)",
              color: "var(--text-primary)",
              borderRadius: "3px",
            }}
          >
            Settings
          </button>
        </div>
      </header>

      {/* Main Content Area (flex-1 min-h-0 so bottom StatusBar never overlaps) */}
      <main className="flex-1 min-h-0 overflow-hidden">
        {view === "feed" ? (
          <div className="h-full grid grid-cols-1 lg:grid-cols-12">
            {/* Left Rail: Compact Session & Workspace List */}
            <aside
              aria-label="Live sessions"
              className="lg:col-span-3 border-r flex flex-col min-h-0"
              style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-hairline)" }}
            >
              <div
                className="px-4 py-2.5 border-b flex items-center justify-between text-xs"
                style={{ borderColor: "var(--border-hairline)" }}
              >
                <span className="font-medium" style={{ color: "var(--text-secondary)" }}>
                  Live Traces ({traces.length})
                </span>
                <button
                  type="button"
                  onClick={() => void fetchInitial()}
                  disabled={loading}
                  className="text-[11px] underline cursor-pointer disabled:opacity-50"
                  style={{ color: "var(--text-muted)", background: "transparent", border: "none", padding: 0 }}
                >
                  {loading ? "Syncing..." : "Refresh"}
                </button>
              </div>

              <div className="flex-1 overflow-y-auto">
                {loading && traces.length === 0 ? (
                  <div className="p-4 text-xs font-mono-tabular" style={{ color: "var(--text-muted)" }}>
                    Listening on /api/stream...
                  </div>
                ) : loadError && traces.length === 0 ? (
                  <div className="p-4 text-xs font-mono-tabular" style={{ color: "var(--verdict-block)" }}>
                    {loadError}
                  </div>
                ) : traces.length === 0 ? (
                  <div className="p-4 text-xs space-y-2" style={{ color: "var(--text-muted)" }}>
                    <p className="m-0">No live MCP tool calls recorded yet.</p>
                  </div>
                ) : (
                  groupedByWorkspace.map(([wsId, items]) => (
                    <div key={wsId}>
                      <div
                        className="px-4 py-1.5 text-[11px] font-mono-tabular border-b"
                        style={{
                          backgroundColor: "var(--bg-canvas)",
                          borderColor: "var(--border-hairline)",
                          color: "var(--text-muted)",
                        }}
                      >
                        {workspaceNameMap.get(wsId) ?? wsId}
                      </div>
                      <div className="divide-y" style={{ borderColor: "var(--border-hairline)" }}>
                        {items.map((tr) => {
                          const active = selectedTrace?.trace_id === tr.trace_id;
                          const v = tr.verdict.verdict;
                          const dot =
                            v === "BLOCK"
                              ? "var(--verdict-block)"
                              : v === "REVIEW"
                                ? "var(--verdict-review)"
                                : "var(--verdict-allow)";
                          return (
                            <button
                              key={tr.trace_id}
                              type="button"
                              onClick={() => setSelectedTraceId(tr.trace_id)}
                              className="w-full text-left px-4 py-2.5 flex items-center justify-between gap-2 text-xs cursor-pointer"
                              style={{
                                backgroundColor: active ? "var(--bg-code)" : "transparent",
                                borderColor: "var(--border-hairline)",
                              }}
                            >
                              <span className="flex items-center gap-2 min-w-0">
                                <span
                                  className="inline-block h-2 w-2 rounded-full shrink-0"
                                  style={{ backgroundColor: dot }}
                                  aria-hidden="true"
                                />
                                <span className="font-mono-tabular truncate" style={{ color: "var(--text-primary)" }}>
                                  {tr.session_id}
                                </span>
                              </span>
                              <span className="font-mono-tabular text-[11px] shrink-0" style={{ color: "var(--text-muted)" }}>
                                {formatRelativeTime(tr.timestamp)}
                              </span>
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  ))
                )}
              </div>
            </aside>

            {/* Main Action Stage */}
            <section className="lg:col-span-9 overflow-y-auto p-6">
              {selectedTrace ? (
                <ActionCard
                  trace={selectedTrace}
                  auditChain={auditChain}
                  fixRecord={selectedFixRecord}
                  onImplementFix={handleImplementFix}
                  onClearTaint={handleClearTaint}
                />
              ) : (
                <div
                  className="max-w-xl border p-6 space-y-4"
                  style={{
                    backgroundColor: "var(--bg-surface)",
                    borderColor: "var(--border-hairline)",
                    borderRadius: "4px",
                  }}
                >
                  <h2 className="text-base font-medium tracking-tight m-0">
                    Waiting for live coding-agent actions
                  </h2>
                  <p className="text-xs leading-relaxed m-0" style={{ color: "var(--text-secondary)" }}>
                    Connect Claude Code, Codex CLI, Cursor, or any MCP Streamable HTTP client, or point Agent Sentinel at a
                    local repository to index its real SQL schemas, symbols, and docs automatically.
                  </p>
                  <div className="flex flex-wrap items-center gap-2.5 pt-1">
                    <button
                      type="button"
                      onClick={() => setAgentModalOpen(true)}
                      className="border px-3.5 py-2 text-xs font-medium cursor-pointer"
                      style={{
                        backgroundColor: "var(--accent-cobalt)",
                        borderColor: "var(--accent-cobalt)",
                        color: "#ffffff",
                        borderRadius: "3px",
                      }}
                    >
                      Connect Coding Agent
                    </button>
                    <button
                      type="button"
                      onClick={() => setWorkspaceModalOpen(true)}
                      className="border px-3.5 py-2 text-xs font-medium cursor-pointer"
                      style={{
                        borderColor: "var(--border-hairline)",
                        backgroundColor: "var(--bg-canvas)",
                        color: "var(--text-primary)",
                        borderRadius: "3px",
                      }}
                    >
                      Connect Local Repo
                    </button>
                  </div>
                </div>
              )}
            </section>
          </div>
        ) : view === "showcase" ? (
          <ShowcaseLanding
            onOpenFeed={() => setView("feed")}
            onOpenConnect={() => setAgentModalOpen(true)}
          />
        ) : (
          <div className="h-full overflow-y-auto p-6">
            <div className="max-w-5xl mx-auto">
              <AblationPanel metrics={metrics} loading={loading} error={loadError} />
            </div>
          </div>
        )}
      </main>

      {/* Docked Non-Overlapping 36px Bottom Status Bar (synced with selectedTrace) */}
      <StatusBar
        selectedTrace={selectedTrace}
        schemaHash={schemaHash}
        p95LatencyMs={metrics ? metrics.runtime.latency_p95_ms : null}
        driftStatus={driftStatus}
        auditChain={auditChain}
      />

      <ConnectWorkspaceModal
        open={workspaceModalOpen}
        onClose={() => setWorkspaceModalOpen(false)}
        onConnected={() => void fetchInitial()}
      />
      <ConnectAgentModal open={agentModalOpen} onClose={() => setAgentModalOpen(false)} />
      <SettingsDrawer
        open={settingsOpen}
        onClose={() => setSettingsOpen(false)}
        themePref={themePref}
        onThemeChange={setThemePref}
        onOpenWorkspace={() => setWorkspaceModalOpen(true)}
        onOpenConnectAgent={() => setAgentModalOpen(true)}
      />
    </div>
  );
}

export default App;
