import { useEffect, useState } from "react";
import type { McpConfigPayload } from "../types";

interface ConnectAgentModalProps {
  open: boolean;
  onClose: () => void;
}

type AgentTab = "prompt" | "claude" | "codex" | "cursor" | "antigravity";

export function ConnectAgentModal({ open, onClose }: ConnectAgentModalProps) {
  const [tab, setTab] = useState<AgentTab>("prompt");
  const [cfg, setCfg] = useState<McpConfigPayload | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    fetch("/api/mcp/config")
      .then(async (r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return (await r.json()) as McpConfigPayload;
      })
      .then(setCfg)
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load MCP config"));
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  const snippet = !cfg
    ? ""
    : tab === "prompt"
      ? cfg.one_prompt_setup || ""
      : tab === "claude"
        ? cfg.claude_code
        : tab === "codex"
          ? cfg.codex_toml || ""
          : tab === "cursor"
            ? cfg.cursor_mcp_json
            : cfg.antigravity_codex_json;

  async function handleCopy() {
    if (!snippet) return;
    try {
      await navigator.clipboard.writeText(snippet);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  }

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Connect Coding Agent via MCP"
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      style={{ backgroundColor: "rgba(9, 9, 11, 0.55)" }}
    >
      <div
        className="w-full max-w-2xl border p-5 space-y-4"
        style={{
          backgroundColor: "var(--bg-surface)",
          borderColor: "var(--border-hairline)",
          borderRadius: "4px",
        }}
      >
        <div className="flex items-center justify-between border-b pb-3" style={{ borderColor: "var(--border-hairline)" }}>
          <div>
            <h2 className="text-sm font-semibold tracking-tight m-0">Connect Any AI Coding App (MCP Streamable HTTP)</h2>
            <p className="text-xs mt-0.5 m-0" style={{ color: "var(--text-muted)" }}>
              Paste the 1-Prompt Setup into Claude Code, Codex CLI, Cursor, or another MCP client — or copy a snippet.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="border px-2 py-0.5 text-xs cursor-pointer"
            style={{ borderColor: "var(--border-hairline)", backgroundColor: "var(--bg-canvas)", borderRadius: "3px" }}
          >
            Close
          </button>
        </div>

        <div className="flex flex-wrap gap-1.5 text-xs">
          {(
            [
              ["prompt", "1-Prompt Setup (Any App)"],
              ["claude", "Claude Code"],
              ["codex", "Codex CLI"],
              ["cursor", "Cursor"],
              ["antigravity", "Antigravity"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => {
                setTab(id);
                setCopied(false);
              }}
              className="border px-2.5 py-1.5 font-medium cursor-pointer"
              style={{
                borderColor: tab === id ? "var(--accent-cobalt)" : "var(--border-hairline)",
                color: tab === id ? "var(--accent-cobalt)" : "var(--text-secondary)",
                backgroundColor: "var(--bg-canvas)",
                borderRadius: "3px",
              }}
            >
              {label}
            </button>
          ))}
        </div>

        {error && <div className="text-xs font-mono-tabular" style={{ color: "var(--verdict-block)" }}>{error}</div>}

        {cfg ? (
          <div className="space-y-2.5">
            <pre
              className="border p-3 font-mono-tabular text-xs overflow-x-auto whitespace-pre-wrap m-0"
              style={{
                backgroundColor: "var(--bg-code)",
                borderColor: "var(--border-hairline)",
                borderRadius: "3px",
              }}
            >
              {snippet}
            </pre>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono-tabular text-[11px]" style={{ color: "var(--text-muted)" }}>
                mcp: {cfg.mcp_url} · cli: agent-sentinel install --clients claude,codex,cursor
              </span>
              <button
                type="button"
                onClick={() => void handleCopy()}
                className="border px-3.5 py-1.5 text-xs font-medium cursor-pointer"
                style={{
                  backgroundColor: "var(--accent-cobalt)",
                  borderColor: "var(--accent-cobalt)",
                  color: "#ffffff",
                  borderRadius: "3px",
                }}
              >
                {copied ? "Copied" : tab === "prompt" ? "Copy 1-Prompt Setup" : "Copy Snippet"}
              </button>
            </div>
          </div>
        ) : !error ? (
          <div className="text-xs font-mono-tabular" style={{ color: "var(--text-muted)" }}>
            Loading MCP configuration...
          </div>
        ) : null}
      </div>
    </div>
  );
}
