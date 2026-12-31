import { useEffect, useState } from "react";

export type ThemePref = "system" | "light" | "dark";

interface MemorySnapshot {
  schema: string;
  version: string;
  active_workspace_id: string;
  schema_hash: string;
  merkle_head: string | null;
  merkle_valid: boolean;
  pending_fixes_count: number;
  recent_blocked_count: number;
  dfa_automata_count: number;
  router?: { active_provider?: string; active_model?: string };
}

interface SettingsDrawerProps {
  open: boolean;
  onClose: () => void;
  themePref: ThemePref;
  onThemeChange: (next: ThemePref) => void;
  onOpenWorkspace: () => void;
  onOpenConnectAgent: () => void;
}

export function SettingsDrawer({
  open,
  onClose,
  themePref,
  onThemeChange,
  onOpenWorkspace,
  onOpenConnectAgent,
}: SettingsDrawerProps) {
  const [memory, setMemory] = useState<MemorySnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    fetch("/api/memory/snapshot")
      .then(async (r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return (await r.json()) as MemorySnapshot;
      })
      .then((data) => {
        if (!cancelled) setMemory(data);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : "Snapshot unavailable");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      style={{ backgroundColor: "rgba(0,0,0,0.35)" }}
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Settings and advanced controls"
    >
      <div
        className="w-full max-w-sm h-full border-l flex flex-col"
        style={{ backgroundColor: "var(--bg-surface)", borderColor: "var(--border-hairline)" }}
        onClick={(e) => e.stopPropagation()}
      >
        <div
          className="px-5 py-4 border-b flex items-center justify-between"
          style={{ borderColor: "var(--border-hairline)" }}
        >
          <h2 className="m-0 text-sm font-semibold" style={{ color: "var(--text-primary)" }}>
            Settings
          </h2>
          <button
            type="button"
            onClick={onClose}
            className="border px-2.5 py-1 text-xs cursor-pointer"
            style={{
              borderColor: "var(--border-hairline)",
              backgroundColor: "var(--bg-canvas)",
              color: "var(--text-primary)",
              borderRadius: "3px",
            }}
          >
            Close
          </button>
        </div>

        <div className="p-5 space-y-6 overflow-y-auto flex-1 text-xs">
          {/* Theme */}
          <section className="space-y-2">
            <div className="font-medium" style={{ color: "var(--text-primary)" }}>
              Appearance
            </div>
            <div className="grid grid-cols-3 gap-2">
              {(["system", "light", "dark"] as ThemePref[]).map((opt) => (
                <button
                  key={opt}
                  type="button"
                  onClick={() => onThemeChange(opt)}
                  className="border py-2 text-xs capitalize cursor-pointer font-medium"
                  style={{
                    borderColor: themePref === opt ? "var(--accent-cobalt)" : "var(--border-hairline)",
                    backgroundColor: themePref === opt ? "var(--bg-code)" : "var(--bg-canvas)",
                    color: themePref === opt ? "var(--accent-cobalt)" : "var(--text-secondary)",
                    borderRadius: "3px",
                  }}
                >
                  {opt}
                </button>
              ))}
            </div>
          </section>

          {/* Connections */}
          <section className="space-y-2">
            <div className="font-medium" style={{ color: "var(--text-primary)" }}>
              Connections
            </div>
            <div className="space-y-2">
              <button
                type="button"
                onClick={() => {
                  onClose();
                  onOpenWorkspace();
                }}
                className="w-full border px-3 py-2 text-left cursor-pointer"
                style={{
                  borderColor: "var(--border-hairline)",
                  backgroundColor: "var(--bg-canvas)",
                  color: "var(--text-primary)",
                  borderRadius: "3px",
                }}
              >
                Connect or deduplicate local repository
              </button>
              <button
                type="button"
                onClick={() => {
                  onClose();
                  onOpenConnectAgent();
                }}
                className="w-full border px-3 py-2 text-left cursor-pointer"
                style={{
                  borderColor: "var(--border-hairline)",
                  backgroundColor: "var(--bg-canvas)",
                  color: "var(--text-primary)",
                  borderRadius: "3px",
                }}
              >
                Wire Claude Code, Codex, Cursor, or Antigravity
              </button>
            </div>
          </section>

          {/* Persistent Unified Memory */}
          <section className="space-y-2">
            <div className="font-medium" style={{ color: "var(--text-primary)" }}>
              Unified Memory Sync
            </div>
            {loading ? (
              <p className="m-0 font-mono-tabular" style={{ color: "var(--text-muted)" }}>
                Loading /api/memory/snapshot...
              </p>
            ) : error ? (
              <p className="m-0 font-mono-tabular" style={{ color: "var(--verdict-block)" }}>
                Live API offline ({error}). Memory sync works when `agent-sentinel start` is running.
              </p>
            ) : memory ? (
              <dl
                className="m-0 border divide-y font-mono-tabular"
                style={{ borderColor: "var(--border-hairline)", borderRadius: "3px" }}
              >
                <div className="px-3 py-2 flex justify-between gap-2">
                  <dt style={{ color: "var(--text-muted)" }}>Version</dt>
                  <dd className="m-0" style={{ color: "var(--text-primary)" }}>
                    {memory.version}
                  </dd>
                </div>
                <div className="px-3 py-2 flex justify-between gap-2">
                  <dt style={{ color: "var(--text-muted)" }}>Schema Hash</dt>
                  <dd className="m-0" style={{ color: "var(--text-primary)" }}>
                    {memory.schema_hash ? memory.schema_hash.slice(0, 10) : "none"}
                  </dd>
                </div>
                <div className="px-3 py-2 flex justify-between gap-2">
                  <dt style={{ color: "var(--text-muted)" }}>DFA Automata</dt>
                  <dd className="m-0" style={{ color: "var(--text-primary)" }}>
                    {memory.dfa_automata_count} active
                  </dd>
                </div>
                <div className="px-3 py-2 flex justify-between gap-2">
                  <dt style={{ color: "var(--text-muted)" }}>Pending Fixes</dt>
                  <dd className="m-0" style={{ color: "var(--text-primary)" }}>
                    {memory.pending_fixes_count}
                  </dd>
                </div>
                <div className="px-3 py-2 flex justify-between gap-2">
                  <dt style={{ color: "var(--text-muted)" }}>Merkle Chain</dt>
                  <dd
                    className="m-0"
                    style={{ color: memory.merkle_valid ? "var(--verdict-allow)" : "var(--verdict-block)" }}
                  >
                    {memory.merkle_valid ? "VERIFIED" : "CHECK"}
                  </dd>
                </div>
                <div className="px-3 py-2 flex justify-between gap-2">
                  <dt style={{ color: "var(--text-muted)" }}>L4 Router</dt>
                  <dd className="m-0 truncate" style={{ color: "var(--text-primary)" }}>
                    {memory.router?.active_provider ?? "heuristic"}
                  </dd>
                </div>
              </dl>
            ) : null}
          </section>
        </div>
      </div>
    </div>
  );
}
