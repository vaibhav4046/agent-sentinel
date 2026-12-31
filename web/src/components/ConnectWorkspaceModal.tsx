import { useEffect, useState } from "react";
import type { WorkspaceProfile } from "../types";

interface ConnectWorkspaceModalProps {
  open: boolean;
  onClose: () => void;
  onConnected: (profile: WorkspaceProfile) => void;
}

export function ConnectWorkspaceModal({ open, onClose, onConnected }: ConnectWorkspaceModalProps) {
  const [tab, setTab] = useState<"repo" | "upload">("repo");
  const [repoPath, setRepoPath] = useState("");
  const [workspaceName, setWorkspaceName] = useState("");
  const [selectedFiles, setSelectedFiles] = useState<File[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  async function handleConnectRepo(e: React.FormEvent) {
    e.preventDefault();
    if (!repoPath.trim()) {
      setError("Enter a local repository directory path.");
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      const res = await fetch("/api/workspace/connect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          path: repoPath.trim(),
          name: workspaceName.trim() || null,
        }),
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        throw new Error(body.detail || `HTTP ${res.status}`);
      }
      const profile = (await res.json()) as WorkspaceProfile;
      onConnected(profile);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to profile workspace");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleUploadFiles(e: React.FormEvent) {
    e.preventDefault();
    if (selectedFiles.length === 0) {
      setError("Select one or more .sql, .json, .csv, .yaml, .md, .log, or source files.");
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      const form = new FormData();
      form.append("name", workspaceName.trim() || "uploaded-data");
      for (const f of selectedFiles) {
        form.append("files", f, f.name);
      }
      const res = await fetch("/api/workspace/upload", {
        method: "POST",
        body: form,
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        throw new Error(body.detail || `HTTP ${res.status}`);
      }
      const profile = (await res.json()) as WorkspaceProfile;
      onConnected(profile);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload failed");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Connect Workspace or Drop Company Data"
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      style={{ backgroundColor: "rgba(9, 9, 11, 0.55)" }}
    >
      <div
        className="w-full max-w-lg border p-5 space-y-4"
        style={{
          backgroundColor: "var(--bg-surface)",
          borderColor: "var(--border-hairline)",
          borderRadius: "4px",
        }}
      >
        <div className="flex items-center justify-between border-b pb-3" style={{ borderColor: "var(--border-hairline)" }}>
          <h2 className="text-sm font-semibold tracking-tight m-0">Connect Workspace or Drop Data</h2>
          <button
            type="button"
            onClick={onClose}
            className="border px-2 py-0.5 text-xs cursor-pointer"
            style={{ borderColor: "var(--border-hairline)", backgroundColor: "var(--bg-canvas)", borderRadius: "3px" }}
          >
            Close
          </button>
        </div>

        <div className="flex gap-2 text-xs">
          <button
            type="button"
            onClick={() => {
              setTab("repo");
              setError(null);
            }}
            className="border px-3 py-1.5 font-medium cursor-pointer"
            style={{
              borderColor: tab === "repo" ? "var(--accent-cobalt)" : "var(--border-hairline)",
              color: tab === "repo" ? "var(--accent-cobalt)" : "var(--text-secondary)",
              backgroundColor: "var(--bg-canvas)",
              borderRadius: "3px",
            }}
          >
            Local Repo Path
          </button>
          <button
            type="button"
            onClick={() => {
              setTab("upload");
              setError(null);
            }}
            className="border px-3 py-1.5 font-medium cursor-pointer"
            style={{
              borderColor: tab === "upload" ? "var(--accent-cobalt)" : "var(--border-hairline)",
              color: tab === "upload" ? "var(--accent-cobalt)" : "var(--text-secondary)",
              backgroundColor: "var(--bg-canvas)",
              borderRadius: "3px",
            }}
          >
            Drop Messy Files
          </button>
        </div>

        {tab === "repo" ? (
          <form onSubmit={handleConnectRepo} className="space-y-3 text-xs">
            <label className="block">
              <span className="block mb-1" style={{ color: "var(--text-secondary)" }}>
                Local Directory Path (auto-detects stack, SQL, symbols, and docs)
              </span>
              <input
                type="text"
                value={repoPath}
                onChange={(e) => setRepoPath(e.target.value)}
                placeholder="/path/to/your-repo"
                className="w-full border px-2.5 py-2 font-mono-tabular"
                style={{
                  borderColor: "var(--border-hairline)",
                  backgroundColor: "var(--bg-canvas)",
                  color: "var(--text-primary)",
                  borderRadius: "3px",
                }}
              />
            </label>
            <label className="block">
              <span className="block mb-1" style={{ color: "var(--text-secondary)" }}>
                Workspace Label (optional)
              </span>
              <input
                type="text"
                value={workspaceName}
                onChange={(e) => setWorkspaceName(e.target.value)}
                placeholder="payments-service"
                className="w-full border px-2.5 py-2 font-mono-tabular"
                style={{
                  borderColor: "var(--border-hairline)",
                  backgroundColor: "var(--bg-canvas)",
                  color: "var(--text-primary)",
                  borderRadius: "3px",
                }}
              />
            </label>
            {error && <div className="font-mono-tabular" style={{ color: "var(--verdict-block)" }}>{error}</div>}
            <div className="flex justify-end gap-2 pt-1">
              <button
                type="submit"
                disabled={submitting}
                className="border px-4 py-2 font-medium cursor-pointer disabled:opacity-50"
                style={{
                  backgroundColor: "var(--accent-cobalt)",
                  borderColor: "var(--accent-cobalt)",
                  color: "#ffffff",
                  borderRadius: "3px",
                }}
              >
                {submitting ? "Profiling Repo..." : "Profile & Activate"}
              </button>
            </div>
          </form>
        ) : (
          <form onSubmit={handleUploadFiles} className="space-y-3 text-xs">
            <label className="block">
              <span className="block mb-1" style={{ color: "var(--text-secondary)" }}>
                Workspace Label
              </span>
              <input
                type="text"
                value={workspaceName}
                onChange={(e) => setWorkspaceName(e.target.value)}
                placeholder="company-runbooks"
                className="w-full border px-2.5 py-2 font-mono-tabular"
                style={{
                  borderColor: "var(--border-hairline)",
                  backgroundColor: "var(--bg-canvas)",
                  color: "var(--text-primary)",
                  borderRadius: "3px",
                }}
              />
            </label>
            <label className="block">
              <span className="block mb-1" style={{ color: "var(--text-secondary)" }}>
                Select Files (.sql, .json, .csv, .yaml, .md, .log, .env.example, .py, .ts)
              </span>
              <input
                type="file"
                multiple
                onChange={(e) => setSelectedFiles(Array.from(e.target.files ?? []))}
                className="w-full border p-2 font-mono-tabular"
                style={{
                  borderColor: "var(--border-hairline)",
                  backgroundColor: "var(--bg-canvas)",
                  color: "var(--text-primary)",
                  borderRadius: "3px",
                }}
              />
            </label>
            {selectedFiles.length > 0 && (
              <div className="font-mono-tabular text-[11px]" style={{ color: "var(--text-muted)" }}>
                {selectedFiles.length} file(s) selected: {selectedFiles.map((f) => f.name).join(", ")}
              </div>
            )}
            {error && <div className="font-mono-tabular" style={{ color: "var(--verdict-block)" }}>{error}</div>}
            <div className="flex justify-end gap-2 pt-1">
              <button
                type="submit"
                disabled={submitting}
                className="border px-4 py-2 font-medium cursor-pointer disabled:opacity-50"
                style={{
                  backgroundColor: "var(--accent-cobalt)",
                  borderColor: "var(--accent-cobalt)",
                  color: "#ffffff",
                  borderRadius: "3px",
                }}
              >
                {submitting ? "Indexing Files..." : "Upload & Activate"}
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
