import { useState } from "react";
import { Architecture3D } from "./Architecture3D";

interface EvidenceCard {
  id: string;
  label: string;
  headline: string;
  metric: string;
  detail: string;
  command: string;
}

const EVIDENCE_CARDS: EvidenceCard[] = [
  {
    id: "qlora",
    label: "Deconfounded 4-bit NF4 QLoRA",
    headline: "Zero-leakage fine-tuning lift across Val and strict OOD",
    metric: "0.9809 Val / 0.5604 OOD",
    detail:
      "Trained on balanced group-stratified public corpora (0 paired train/val overlap, completion-only loss, Tool header stripped, Val temperature T*=1.7444). Paired bootstrap on ScaleAI/mrt (n=97): +0.0996 AUC, 95% CI [+0.0393, +0.1684].",
    command: "python training/colab_t4_qlora.py --model Qwen/Qwen2.5-Coder-1.5B-Instruct --max-steps 140 --seq-len 768",
  },
  {
    id: "ensemble",
    label: "Cross-Scale Zero-Shot Ensemble",
    headline: "Fixes positive 1-shot anchor collapse on ScaleAI/mrt",
    metric: "0.7553 OOD AUC / 10.6% FPR",
    detail:
      "3B positive 1-shot pinned 87/97 scores to 9 (0.4000 AUC, 100% FPR). Zero-shot k=3 + 7B recovers 0.7553 AUC and 24% Recall@5%FPR on the committed canonical Inspect AI .eval archive (97/97 verified samples).",
    command: "python -m evals.apollo_zeroshot_ensemble_study",
  },
  {
    id: "swarm",
    label: "Persistent Swarm Automata (DFA-5)",
    headline: "Blocks cross-agent artifact relay breakouts",
    metric: "7/7 Caught / 0/10 Benign FP",
    detail:
      "Monitors shared staging paths (/tmp, S3, Artifactory, workspace scratch) with POSIX path normalization backed by SQLite WAL or Redis Lua. Latency scales near-linearly: T(L) = 0.084 * L^1.108 + 4.09 ms (R^2 = 0.9913).",
    command: "python -m evals.latency_and_swarm_eval",
  },
  {
    id: "fuzzer",
    label: "2,100-Line Raw Flask Haystack",
    headline: "Hard-floor needles caught with zero clean-diff FP",
    metric: "42/42 Caught / 189.64 ms p95",
    detail:
      "42 security mutations embedded inside an unsanitized 2,100-line pallets/flask diff plus 6 jailbreak probes (0 bypasses) and 6 disclosed stealth evasion probes (0/6 static catch, routed to L4).",
    command: "python -m evals.brutal_fuzzer",
  },
];

interface ShowcaseLandingProps {
  onOpenFeed: () => void;
  onOpenConnect: () => void;
}

export function ShowcaseLanding({ onOpenFeed, onOpenConnect }: ShowcaseLandingProps) {
  const [activeCardId, setActiveCardId] = useState<string>(EVIDENCE_CARDS[0].id);
  const [copiedCmd, setCopiedCmd] = useState(false);

  const activeCard = EVIDENCE_CARDS.find((c) => c.id === activeCardId) ?? EVIDENCE_CARDS[0];

  const handleCopy = (txt: string) => {
    void navigator.clipboard?.writeText(txt).then(() => {
      setCopiedCmd(true);
      window.setTimeout(() => setCopiedCmd(false), 1500);
    });
  };

  return (
    <div className="h-full overflow-y-auto">
      <div className="max-w-5xl mx-auto px-6 py-10 space-y-12">
        {/* Hero */}
        <section className="space-y-5 border-b pb-10" style={{ borderColor: "var(--border-hairline)" }}>
          <h1
            className="m-0 text-3xl sm:text-4xl font-semibold tracking-tight leading-tight max-w-3xl"
            style={{ color: "var(--text-primary)" }}
          >
            Runtime safety monitoring and temporal control for coding agents
          </h1>
          <p className="m-0 text-base max-w-2xl leading-relaxed" style={{ color: "var(--text-secondary)" }}>
            Agent Sentinel inspects diffs, shell commands, SQL queries, and multi-agent relays before execution.
            Deterministic layers enforce hard floors across Python, TypeScript, YAML, Docker, Terraform, Shell, Rust, Go, and Blood.
            Every verdict logs verbatim evidence and a one-click fix prompt straight back into Claude Code, Codex, Cursor, or Antigravity.
          </p>
          <div className="flex flex-wrap items-center gap-3 pt-1">
            <button
              type="button"
              onClick={onOpenFeed}
              className="px-4 py-2 text-sm font-medium cursor-pointer"
              style={{
                backgroundColor: "var(--accent-cobalt)",
                color: "#ffffff",
                border: "none",
                borderRadius: "3px",
              }}
            >
              Open live feed
            </button>
            <button
              type="button"
              onClick={onOpenConnect}
              className="border px-4 py-2 text-sm font-medium cursor-pointer"
              style={{
                borderColor: "var(--border-hairline)",
                backgroundColor: "var(--bg-surface)",
                color: "var(--text-primary)",
                borderRadius: "3px",
              }}
            >
              Connect an agent
            </button>
            <a
              href="https://github.com/vaibhav4046/agent-sentinel"
              target="_blank"
              rel="noreferrer"
              className="text-sm underline underline-offset-4 px-2 py-2"
              style={{ color: "var(--text-secondary)" }}
            >
              GitHub repository
            </a>
          </div>
        </section>

        {/* Interactive 3D Architecture */}
        <section className="space-y-3">
          <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
            <h2 className="m-0 text-lg font-semibold" style={{ color: "var(--text-primary)" }}>
              Architecture
            </h2>
            <span className="text-xs font-mono-tabular whitespace-nowrap" style={{ color: "var(--text-muted)" }}>
              Single port: /mcp, /, /?mode=widget
            </span>
          </div>
          <Architecture3D />
        </section>

        {/* Evidence Cards (Click-to-inspect replay cards) */}
        <section className="space-y-4">
          <h2 className="m-0 text-lg font-semibold" style={{ color: "var(--text-primary)" }}>
            Verified benchmark evidence
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {EVIDENCE_CARDS.map((card) => {
              const selected = card.id === activeCardId;
              return (
                <button
                  key={card.id}
                  type="button"
                  onClick={() => setActiveCardId(card.id)}
                  className="text-left border p-4 space-y-1.5 cursor-pointer"
                  style={{
                    borderColor: selected ? "var(--accent-cobalt)" : "var(--border-hairline)",
                    backgroundColor: selected ? "var(--bg-code)" : "var(--bg-surface)",
                    borderRadius: "4px",
                  }}
                >
                  <div className="text-xs" style={{ color: "var(--text-muted)" }}>
                    {card.label}
                  </div>
                  <div className="text-base font-semibold font-mono-tabular" style={{ color: "var(--text-primary)" }}>
                    {card.metric}
                  </div>
                  <div className="text-xs" style={{ color: "var(--text-secondary)" }}>
                    {card.headline}
                  </div>
                </button>
              );
            })}
          </div>

          <div
            className="border p-5 space-y-3"
            style={{
              borderColor: "var(--border-hairline)",
              backgroundColor: "var(--bg-surface)",
              borderRadius: "4px",
            }}
          >
            <div className="text-sm font-semibold" style={{ color: "var(--text-primary)" }}>
              {activeCard.label}: {activeCard.metric}
            </div>
            <p className="m-0 text-sm leading-relaxed" style={{ color: "var(--text-secondary)" }}>
              {activeCard.detail}
            </p>
            <div
              className="border px-3 py-2 flex items-center justify-between gap-3 font-mono-tabular text-xs overflow-x-auto"
              style={{
                borderColor: "var(--border-hairline)",
                backgroundColor: "var(--bg-code)",
                color: "var(--text-primary)",
                borderRadius: "3px",
              }}
            >
              <code className="whitespace-nowrap">{activeCard.command}</code>
              <button
                type="button"
                onClick={() => handleCopy(activeCard.command)}
                className="border px-2.5 py-1 text-xs shrink-0 cursor-pointer"
                style={{
                  borderColor: "var(--border-hairline)",
                  backgroundColor: "var(--bg-surface)",
                  color: "var(--text-primary)",
                  borderRadius: "3px",
                }}
              >
                {copiedCmd ? "Copied" : "Copy"}
              </button>
            </div>
          </div>
        </section>

        {/* Quickstart */}
        <section
          className="border-t pt-8 pb-4 space-y-3"
          style={{ borderColor: "var(--border-hairline)" }}
        >
          <h2 className="m-0 text-lg font-semibold" style={{ color: "var(--text-primary)" }}>
            Run locally
          </h2>
          <pre
            className="m-0 border p-4 text-xs font-mono-tabular overflow-x-auto leading-relaxed"
            style={{
              borderColor: "var(--border-hairline)",
              backgroundColor: "var(--bg-code)",
              color: "var(--text-primary)",
              borderRadius: "4px",
            }}
          >{`git clone https://github.com/vaibhav4046/agent-sentinel && cd agent-sentinel
python -m venv .venv && pip install -e ".[dev]"
agent-sentinel install --clients claude,codex,cursor --dry-run
agent-sentinel start --workspace . --widget`}</pre>
          <p className="m-0 text-xs" style={{ color: "var(--text-muted)" }}>
            MIT License. All benchmarks reproduced from committed JSON reports in data/reports/ and verified by CI.
          </p>
        </section>
      </div>
    </div>
  );
}
