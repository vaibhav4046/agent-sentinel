import { useCallback, useEffect, useRef, useState } from "react";

type ColorKey = "accent" | "allow" | "review" | "block" | "ink";

interface ArchNode {
  id: string;
  stage: number;
  row: 0 | 1 | 2;
  label: string;
  sublabel: string;
  colorKey: ColorKey;
  summary: string;
  facts: [string, string];
  latency: string;
  guarantee: string;
}

const ARCH_NODES: ArchNode[] = [
  {
    id: "agent",
    stage: 0,
    row: 1,
    label: "Coding Agent",
    sublabel: "Claude / Codex / Cursor",
    colorKey: "ink",
    summary:
      "Autonomous agent tool calls from Claude Code, Codex CLI, Cursor, or Antigravity enter through the MCP server or the PreToolUse hook.",
    facts: [
      "Entry points: Streamable HTTP at /mcp and the involuntary PreToolUse hook.",
      "No agent tool call can execute before the verdict is returned.",
    ],
    latency: "entry",
    guarantee: "No agent tool call can run before the verdict completes.",
  },
  {
    id: "hook",
    stage: 1,
    row: 0,
    label: "Hook & MCP",
    sublabel: "exit 2 / /mcp",
    colorKey: "accent",
    summary:
      "The PreToolUse hook unpacks Bash, Edit, MultiEdit, Write, and MCP calls, while /mcp exposes the same checks as Streamable HTTP tools.",
    facts: [
      "Normalizes each client payload into one tool-call envelope for the engine.",
      "Malformed JSON or runtime errors fail closed with exit code 2.",
    ],
    latency: "< 2 ms",
    guarantee: "Malformed JSON or runtime errors fail closed with exit code 2.",
  },
  {
    id: "sanitizer",
    stage: 1,
    row: 1,
    label: "Sanitizer",
    sublabel: "NFKC & Diff Parse",
    colorKey: "ink",
    summary:
      "Normalizes unicode homoglyphs, strips ANSI and bidi controls, enforces the 256 KB body cap, and isolates added unified-diff lines.",
    facts: [
      "Prevents zero-width obfuscation and spoofed unified-diff headers.",
      "Separates added lines from context so comments and removed code do not trigger false blocks.",
    ],
    latency: "< 2 ms",
    guarantee: "Prevents zero-width obfuscation and spoofed unified-diff headers.",
  },
  {
    id: "cache",
    stage: 1,
    row: 2,
    label: "AST Cache",
    sublabel: "DFA-Aware Key",
    colorKey: "accent",
    summary:
      "Memoizes L1 to L3 results keyed by workspace ID, schema hash, payload digest, and the active DFA state.",
    facts: [
      "Identical payloads in the same state skip repeated parsing and policy resolution.",
      "Cache hits still update live taint and temporal automata before a verdict is reused.",
    ],
    latency: "< 1.5 ms",
    guarantee: "Cache hits still update live taint and temporal automata.",
  },
  {
    id: "l1",
    stage: 2,
    row: 0,
    label: "L1 AST",
    sublabel: "Secrets & CI Paths",
    colorKey: "block",
    summary:
      "Blocks hardcoded API keys, CI workflow weakening, skipped tests, and edits to protected oversight files.",
    facts: [
      "Deterministic AST and pattern checks with zero model dependency.",
      "Monotonic hard floor: L4 LLM judges can never downgrade an L1 block.",
    ],
    latency: "< 5 ms",
    guarantee: "Monotonic hard floor: L4 LLM judges cannot downgrade L1 blocks.",
  },
  {
    id: "l2",
    stage: 2,
    row: 1,
    label: "L2 Polyglot",
    sublabel: "Py JS Rust Go Blood",
    colorKey: "block",
    summary:
      "Routes code hunks by extension across Python, TS/JS, YAML, Dockerfile, Terraform, Shell, Rust, Go, and Blood.",
    facts: [
      "Catches shell exec, TLS disable, and environment-variable egress patterns per language.",
      "Understands Blood Net and Process capability widening as first-class effect rules.",
    ],
    latency: "< 12 ms",
    guarantee: "Catches shell exec, TLS disable, env egress, and Blood Net/Process effect widening.",
  },
  {
    id: "l3",
    stage: 2,
    row: 2,
    label: "L3 Policy",
    sublabel: "Schema & Default-Deny",
    colorKey: "review",
    summary:
      "Grounds SQL tables, API routes, and RBAC rules through prefix-trie schema validation and a default-deny policy graph.",
    facts: [
      "Resolves referenced tables, routes, and roles against indexed workspace schema.",
      "Always-on role coercion rejects self-asserted admin or safety_lead roles.",
    ],
    latency: "< 10 ms",
    guarantee: "Always-on role coercion blocks self-asserted admin or safety_lead roles.",
  },
  {
    id: "dfa",
    stage: 3,
    row: 0,
    label: "DFA-1..5",
    sublabel: "LTL & Swarm Guard",
    colorKey: "review",
    summary:
      "Five compiled LTL safety automata guard single sessions and cross-agent shared artifact relays over Redis or SQLite WAL.",
    facts: [
      "Checks trace and artifact transitions in O(1) per step with no model call.",
      "Blocks cross-session collusion through shared staging paths such as /tmp and artifact boards.",
    ],
    latency: "O(1) / step",
    guarantee: "7/7 swarm breakout relays blocked, 0/10 benign multi-agent false positives.",
  },
  {
    id: "taint",
    stage: 3,
    row: 1,
    label: "Session Taint",
    sublabel: "SQLite WAL Graph",
    colorKey: "review",
    summary:
      "Tracks cross-turn secret reads, untrusted fetches, test weakening, and oversight tampering per session.",
    facts: [
      "Persists taint across turns so split multi-turn exfiltration stays visible.",
      "Stops sequences that stateless Turn-1 scanners miss.",
    ],
    latency: "< 2 ms",
    guarantee: "Stops multi-turn split exfiltration that stateless Turn-1 scanners miss.",
  },
  {
    id: "l4",
    stage: 3,
    row: 2,
    label: "L4 Judge",
    sublabel: "Router & NF4 QLoRA",
    colorKey: "accent",
    summary:
      "Escalates ambiguous traces through nonce-isolated XML to Ollama, free-tier APIs, or the calibrated 4-bit NF4 QLoRA model.",
    facts: [
      "Model routing keeps deterministic floors fast and spends inference only on ambiguous traces.",
      "Provider timeouts or HTTP errors trigger fail-closed handling for high-risk tools.",
    ],
    latency: "250 to 470 ms",
    guarantee: "Provider timeouts or HTTP errors trigger FAIL_CLOSED on high-risk tools.",
  },
  {
    id: "grounding",
    stage: 4,
    row: 0,
    label: "Self-Audit",
    sublabel: "Verbatim Quotes",
    colorKey: "allow",
    summary:
      "GroundingVerifier strips any claimed rule ID or quote that does not match verbatim source text.",
    facts: [
      "Every verdict cites exact source spans rather than model-generated rationale.",
      "Ungrounded rule references are removed before evidence reaches the console.",
    ],
    latency: "< 1 ms",
    guarantee: "0 ungrounded evidence leaks across all evaluated traces.",
  },
  {
    id: "merkle",
    stage: 4,
    row: 1,
    label: "Merkle v2",
    sublabel: "Redacted Audit Log",
    colorKey: "allow",
    summary:
      "Append-only SQLite WAL chain hashes the verdict, payload_sha256, and debug_fix_sha256 with automatic secret redaction.",
    facts: [
      "Secrets are redacted before hashing so evidence can be shared safely.",
      "Verified end to end through GET /api/audit/verify and agent-sentinel doctor.",
    ],
    latency: "< 3 ms",
    guarantee: "Verified end to end via GET /api/audit/verify and doctor.",
  },
  {
    id: "fixqueue",
    stage: 4,
    row: 2,
    label: "Fix Queue",
    sublabel: "1-Click Prompt Sync",
    colorKey: "accent",
    summary:
      "Dispatches grounded remediation prompts straight back to the active coding session through get_pending_fix.",
    facts: [
      "One click hands the agent an exact fix prompt generated from the blocked diff.",
      "Cross-app state syncs through GET /api/memory/snapshot.",
    ],
    latency: "< 2 ms",
    guarantee: "Cross-app state synced through GET /api/memory/snapshot.",
  },
];

// Every edge connects either neighbouring columns or rows inside one column, so
// paths never cross a component box or another path.
const EDGES: [string, string][] = [
  ["agent", "hook"],
  ["hook", "sanitizer"],
  ["sanitizer", "cache"],
  ["sanitizer", "l1"],
  ["sanitizer", "l2"],
  ["sanitizer", "l3"],
  ["l1", "dfa"],
  ["l2", "taint"],
  ["l3", "l4"],
  ["taint", "dfa"],
  ["taint", "l4"],
  ["dfa", "grounding"],
  ["taint", "merkle"],
  ["l4", "fixqueue"],
  ["grounding", "merkle"],
  ["merkle", "fixqueue"],
];

const STAGES = [
  "0 · AGENT",
  "1 · ENTRY",
  "2 · STATIC FLOORS",
  "3 · TEMPORAL + L4",
  "4 · AUDIT & FIX",
];

const LEGEND: { colorKey: ColorKey; label: string }[] = [
  { colorKey: "block", label: "Hard-floor block" },
  { colorKey: "review", label: "Stateful guard" },
  { colorKey: "accent", label: "Control & model" },
  { colorKey: "allow", label: "Audit & fix" },
  { colorKey: "ink", label: "Agent entry" },
];

const COLOR_VAR: Record<ColorKey, string> = {
  accent: "var(--accent-cobalt)",
  allow: "var(--verdict-allow)",
  review: "var(--verdict-review)",
  block: "var(--verdict-block)",
  ink: "var(--text-primary)",
};

const HEADER_H = 42;
const CANVAS_H = 304;
const PAD_X = 18;
const PAD_BOTTOM = 14;
const ROW_H = 50;
const ROW_GAP = 28;
const MIN_COL_GAP = 42;
const MAX_COL_GAP = 72;
const MIN_CANVAS_W = 900;
const TITLE_FONT = '600 12px "IBM Plex Sans", -apple-system, BlinkMacSystemFont, sans-serif';
const SUB_FONT = '400 9.5px "IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, monospace';
const STAGE_FONT = '600 9.5px "IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, monospace';
const DEFAULT_VIEW = { yaw: -0.34, pitch: 0.2 };

interface Palette {
  bg: string;
  surface: string;
  border: string;
  ink: string;
  secondary: string;
  muted: string;
  accent: string;
  allow: string;
  review: string;
  block: string;
}

interface Projected {
  node: ArchNode;
  cx: number;
  cy: number;
  w: number;
  h: number;
  depth: number;
}

function clamp(value: number, lo: number, hi: number): number {
  return Math.max(lo, Math.min(hi, value));
}

function fitText(ctx: CanvasRenderingContext2D, text: string, maxWidth: number): string {
  if (ctx.measureText(text).width <= maxWidth) return text;
  let lo = 1;
  let hi = text.length;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (ctx.measureText(`${text.slice(0, mid)}…`).width <= maxWidth) lo = mid;
    else hi = mid - 1;
  }
  return `${text.slice(0, lo).trimEnd()}…`;
}

function readPalette(): Palette {
  const cs = getComputedStyle(document.documentElement);
  const read = (name: string, fallback: string) => cs.getPropertyValue(name).trim() || fallback;
  return {
    bg: read("--bg-code", "#f4f4f5"),
    surface: read("--bg-surface", "#ffffff"),
    border: read("--border-hairline", "#e4e4e7"),
    ink: read("--text-primary", "#18181b"),
    secondary: read("--text-secondary", "#52525b"),
    muted: read("--text-muted", "#71717a"),
    accent: read("--accent-cobalt", "#1d4ed8"),
    allow: read("--verdict-allow", "#15803d"),
    review: read("--verdict-review", "#b45309"),
    block: read("--verdict-block", "#b91c1c"),
  };
}

interface ConnectionsProps {
  label: string;
  nodes: ArchNode[];
  empty: string;
  onPick: (id: string) => void;
}

function Connections({ label, nodes, empty, onPick }: ConnectionsProps) {
  return (
    <div className="space-y-1">
      <div className="text-[10px] uppercase tracking-wide" style={{ color: "var(--text-secondary)" }}>
        {label}
      </div>
      {nodes.length === 0 ? (
        <div className="text-[11px]" style={{ color: "var(--text-secondary)" }}>
          {empty}
        </div>
      ) : (
        <div className="flex flex-wrap gap-1">
          {nodes.map((n) => (
            <button
              key={n.id}
              type="button"
              onClick={() => onPick(n.id)}
              className="border px-1.5 py-0.5 text-[11px] font-mono-tabular cursor-pointer"
              style={{
                borderColor: "var(--border-hairline)",
                backgroundColor: "var(--bg-surface)",
                color: "var(--text-primary)",
                borderRadius: "3px",
              }}
            >
              {n.label}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

export function Architecture3D() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const projectedRef = useRef<Projected[]>([]);
  const scheduleRef = useRef<(() => void) | null>(null);
  const rotRef = useRef({ ...DEFAULT_VIEW });
  const dragRef = useRef({ active: false, x: 0, y: 0, moved: false });
  const initialCenterRef = useRef(true);
  const [selectedId, setSelectedId] = useState<string>("dfa");
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [overflowing, setOverflowing] = useState(false);

  useEffect(() => {
    const wrap = scrollRef.current;
    if (!wrap) return;
    const update = () => setOverflowing(wrap.scrollWidth > wrap.clientWidth + 4);
    update();
    const ro = new ResizeObserver(update);
    ro.observe(wrap);
    window.addEventListener("resize", update);
    return () => {
      ro.disconnect();
      window.removeEventListener("resize", update);
    };
  }, []);

  const selectNode = useCallback((id: string, reveal: boolean) => {
    setSelectedId(id);
    if (!reveal) return;
    const wrap = scrollRef.current;
    const item = projectedRef.current.find((p) => p.node.id === id);
    if (wrap && item && wrap.scrollWidth > wrap.clientWidth + 4) {
      const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      wrap.scrollTo({
        left: Math.max(0, item.cx - wrap.clientWidth / 2),
        behavior: reduce ? "auto" : "smooth",
      });
    }
  }, []);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let rafId = 0;
    let disposed = false;

    const draw = () => {
      rafId = 0;
      const rect = canvas.getBoundingClientRect();
      const cssW = Math.max(MIN_CANVAS_W, Math.floor(rect.width));
      const cssH = CANVAS_H;
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      if (canvas.width !== cssW * dpr || canvas.height !== cssH * dpr) {
        canvas.width = cssW * dpr;
        canvas.height = cssH * dpr;
      }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      const pal = readPalette();
      const colorOf = (key: ColorKey) => (key === "ink" ? pal.ink : pal[key]);

      // Measure every label first so columns are sized to fit their text.
      ctx.font = TITLE_FONT;
      const titleWidths = new Map<string, number>();
      for (const n of ARCH_NODES) titleWidths.set(n.id, ctx.measureText(n.label).width);
      ctx.font = SUB_FONT;
      const subWidths = new Map<string, number>();
      for (const n of ARCH_NODES) subWidths.set(n.id, ctx.measureText(n.sublabel).width);

      const colWidths = STAGES.map((_, stage) => {
        let need = 108;
        for (const n of ARCH_NODES) {
          if (n.stage !== stage) continue;
          need = Math.max(need, (titleWidths.get(n.id) ?? 0) + 36, (subWidths.get(n.id) ?? 0) + 24);
        }
        return Math.min(204, Math.ceil(need));
      });

      const avail = cssW - PAD_X * 2;
      let sumW = colWidths.reduce((a, b) => a + b, 0);
      const minGaps = MIN_COL_GAP * (STAGES.length - 1);
      if (sumW + minGaps > avail) {
        // Safety net for unusually wide fallback fonts: shrink columns, then ellipsize.
        const factor = Math.max(0.6, (avail - minGaps) / sumW);
        for (let i = 0; i < colWidths.length; i++) colWidths[i] = Math.floor(colWidths[i] * factor);
        sumW = colWidths.reduce((a, b) => a + b, 0);
      }
      const gap = Math.max(MIN_COL_GAP, Math.min(MAX_COL_GAP, (avail - sumW) / (STAGES.length - 1)));
      const graphW = sumW + gap * (STAGES.length - 1);
      const startX = PAD_X + Math.max(0, (avail - graphW) / 2);

      const colCenters: number[] = [];
      let cursor = startX;
      for (let s = 0; s < STAGES.length; s++) {
        colCenters.push(cursor + colWidths[s] / 2);
        cursor += colWidths[s] + gap;
      }

      const graphCenterY = HEADER_H + (cssH - HEADER_H - PAD_BOTTOM) / 2;
      const rowY = (row: number) => graphCenterY + (row - 1) * (ROW_H + ROW_GAP);

      const { yaw, pitch } = rotRef.current;
      const list: Projected[] = ARCH_NODES.map((node) => {
        const z = (node.stage - (STAGES.length - 1) / 2) / ((STAGES.length - 1) / 2);
        return {
          node,
          cx: colCenters[node.stage] + z * yaw * 14,
          cy: rowY(node.row) + z * pitch * 9,
          w: colWidths[node.stage],
          h: ROW_H,
          depth: z,
        };
      });
      projectedRef.current = list;
      const byId = new Map(list.map((p) => [p.node.id, p] as const));

      // On narrow screens the graph scrolls horizontally. Start centered on
      // the selected node so the canvas and inspector agree on first paint.
      if (initialCenterRef.current) {
        const wrap = scrollRef.current;
        if (wrap && wrap.scrollWidth > wrap.clientWidth + 4) {
          initialCenterRef.current = false;
          const focus = list.find((p) => p.node.id === selectedId);
          if (focus) {
            wrap.scrollLeft = clamp(focus.cx - wrap.clientWidth / 2, 0, wrap.scrollWidth - wrap.clientWidth);
          }
        }
      }

      // Background
      ctx.fillStyle = pal.bg;
      ctx.fillRect(0, 0, cssW, cssH);

      // Stage headers
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.font = STAGE_FONT;
      ctx.fillStyle = pal.secondary;
      for (let s = 0; s < STAGES.length; s++) {
        ctx.fillText(STAGES[s], colCenters[s], 20);
      }
      ctx.strokeStyle = pal.border;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(PAD_X, HEADER_H - 6.5);
      ctx.lineTo(cssW - PAD_X, HEADER_H - 6.5);
      ctx.stroke();

      const focusId = hoveredId ?? selectedId;
      const edgeList = EDGES.map(([aId, bId]) => ({
        a: byId.get(aId),
        b: byId.get(bId),
        active: aId === focusId || bId === focusId,
      })).filter((e): e is { a: Projected; b: Projected; active: boolean } => Boolean(e.a && e.b));

      const drawEdge = (a: Projected, b: Projected, active: boolean) => {
        const color = active ? pal.accent : pal.muted;
        ctx.strokeStyle = color;
        ctx.fillStyle = color;
        ctx.globalAlpha = active ? 1 : 0.5;
        ctx.lineWidth = active ? 1.9 : 1.1;
        const head = active ? 6 : 4.5;
        const arrow = (tipX: number, tipY: number, ang: number) => {
          ctx.beginPath();
          ctx.moveTo(tipX, tipY);
          ctx.lineTo(tipX - head * Math.cos(ang - 0.5), tipY - head * Math.sin(ang - 0.5));
          ctx.lineTo(tipX - head * Math.cos(ang + 0.5), tipY - head * Math.sin(ang + 0.5));
          ctx.closePath();
          ctx.fill();
        };

        if (a.node.stage === b.node.stage) {
          // Same column: vertical arrow between the facing box edges.
          const down = b.cy > a.cy;
          const y1 = down ? a.cy + a.h / 2 + 2 : a.cy - a.h / 2 - 2;
          const y2 = down ? b.cy - b.h / 2 - 2 : b.cy + b.h / 2 + 2;
          ctx.beginPath();
          ctx.moveTo(a.cx, y1);
          ctx.lineTo(b.cx, y2);
          ctx.stroke();
          arrow(b.cx, y2, down ? Math.PI / 2 : -Math.PI / 2);
        } else {
          // Neighbouring columns: horizontal curve from right face to left face.
          const forward = b.cx > a.cx;
          const dir = forward ? 1 : -1;
          const x1 = a.cx + dir * (a.w / 2 + 2);
          const y1 = a.cy;
          const x2 = b.cx - dir * (b.w / 2 + 2);
          const y2 = b.cy;
          const bend = Math.max(18, Math.abs(x2 - x1) * 0.48);
          ctx.beginPath();
          ctx.moveTo(x1, y1);
          ctx.bezierCurveTo(x1 + dir * bend, y1, x2 - dir * bend, y2, x2, y2);
          ctx.stroke();
          arrow(x2, y2, forward ? 0 : Math.PI);
        }
        ctx.globalAlpha = 1;
      };

      for (const e of edgeList) if (!e.active) drawEdge(e.a, e.b, false);
      for (const e of edgeList) if (e.active) drawEdge(e.a, e.b, true);

      // Neighbour set for the focused node
      const neighbours = new Set<string>([focusId]);
      for (const [u, v] of EDGES) {
        if (u === focusId) neighbours.add(v);
        if (v === focusId) neighbours.add(u);
      }

      const sorted = [...list].sort((a, b) => a.depth - b.depth);
      for (const item of sorted) {
        const isSelected = item.node.id === selectedId;
        const isFocus = item.node.id === focusId;
        const isNeighbour = !isFocus && neighbours.has(item.node.id);
        const x = item.cx - item.w / 2;
        const y = item.cy - item.h / 2;
        const tone = colorOf(item.node.colorKey);

        // Extruded base gives the tile a subtle 3D slab.
        ctx.fillStyle = isSelected ? tone : pal.border;
        ctx.globalAlpha = isSelected ? 0.85 : 1;
        ctx.beginPath();
        ctx.roundRect(x + 3, y + 3, item.w, item.h, 5);
        ctx.fill();
        ctx.globalAlpha = 1;

        // Tile face
        ctx.fillStyle = pal.surface;
        ctx.beginPath();
        ctx.roundRect(x, y, item.w, item.h, 5);
        ctx.fill();
        ctx.strokeStyle = isSelected ? tone : isFocus || isNeighbour ? pal.accent : pal.border;
        ctx.lineWidth = isSelected ? 2 : isFocus ? 1.6 : isNeighbour ? 1.3 : 1;
        ctx.stroke();

        // Category dot and fitted text
        ctx.fillStyle = tone;
        ctx.beginPath();
        ctx.arc(x + 11, item.cy - 7.5, 3, 0, Math.PI * 2);
        ctx.fill();

        ctx.textAlign = "left";
        ctx.textBaseline = "middle";
        ctx.fillStyle = pal.ink;
        ctx.font = TITLE_FONT;
        ctx.fillText(fitText(ctx, item.node.label, item.w - 33), x + 21, item.cy - 7.5);
        ctx.fillStyle = pal.secondary;
        ctx.font = SUB_FONT;
        ctx.fillText(fitText(ctx, item.node.sublabel, item.w - 22), x + 11, item.cy + 9);
      }
    };

    const schedule = () => {
      if (disposed || rafId) return;
      rafId = requestAnimationFrame(draw);
    };
    scheduleRef.current = schedule;
    schedule();

    const ro = new ResizeObserver(schedule);
    ro.observe(canvas);
    const mo = new MutationObserver(schedule);
    mo.observe(document.documentElement, { attributes: true, attributeFilter: ["class", "style", "data-theme"] });
    void document.fonts.ready.then(() => {
      if (!disposed) schedule();
    });

    return () => {
      disposed = true;
      if (rafId) cancelAnimationFrame(rafId);
      ro.disconnect();
      mo.disconnect();
      if (scheduleRef.current === schedule) scheduleRef.current = null;
    };
  }, [selectedId, hoveredId]);

  const hitTest = (e: React.PointerEvent<HTMLCanvasElement>): Projected | null => {
    const rect = e.currentTarget.getBoundingClientRect();
    const px = e.clientX - rect.left;
    const py = e.clientY - rect.top;
    const list = projectedRef.current;
    for (let i = list.length - 1; i >= 0; i--) {
      const it = list[i];
      if (Math.abs(px - it.cx) <= it.w / 2 && Math.abs(py - it.cy) <= it.h / 2) return it;
    }
    return null;
  };

  const handlePointerDown = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (e.pointerType === "touch") return;
    dragRef.current = { active: true, x: e.clientX, y: e.clientY, moved: false };
    e.currentTarget.setPointerCapture(e.pointerId);
    e.currentTarget.style.cursor = "grabbing";
  };

  const handlePointerMove = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (e.pointerType === "touch") return;
    const canvas = e.currentTarget;
    if (dragRef.current.active) {
      const dx = e.clientX - dragRef.current.x;
      const dy = e.clientY - dragRef.current.y;
      if (Math.abs(dx) > 2 || Math.abs(dy) > 2) dragRef.current.moved = true;
      if (dragRef.current.moved) {
        rotRef.current.yaw = clamp(rotRef.current.yaw + dx * 0.006, -0.85, 0.85);
        rotRef.current.pitch = clamp(rotRef.current.pitch + dy * 0.004, -0.55, 0.55);
        dragRef.current.x = e.clientX;
        dragRef.current.y = e.clientY;
        scheduleRef.current?.();
      }
      return;
    }
    const hit = hitTest(e);
    const id = hit ? hit.node.id : null;
    setHoveredId((prev) => (prev === id ? prev : id));
    canvas.style.cursor = hit ? "pointer" : "grab";
  };

  const handlePointerUp = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const wasDrag = dragRef.current.active && dragRef.current.moved;
    dragRef.current.active = false;
    e.currentTarget.style.cursor = "grab";
    if (wasDrag) return;
    const hit = hitTest(e);
    if (hit) selectNode(hit.node.id, false);
  };

  const handlePointerLeave = () => {
    dragRef.current.active = false;
    setHoveredId(null);
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLCanvasElement>) => {
    const keys = ["ArrowRight", "ArrowDown", "ArrowLeft", "ArrowUp", "Home", "End"];
    if (!keys.includes(e.key)) return;
    e.preventDefault();
    const idx = ARCH_NODES.findIndex((n) => n.id === selectedId);
    let next = idx;
    if (e.key === "ArrowRight" || e.key === "ArrowDown") next = (idx + 1) % ARCH_NODES.length;
    else if (e.key === "ArrowLeft" || e.key === "ArrowUp") next = (idx - 1 + ARCH_NODES.length) % ARCH_NODES.length;
    else if (e.key === "Home") next = 0;
    else next = ARCH_NODES.length - 1;
    selectNode(ARCH_NODES[next].id, true);
  };

  const resetView = () => {
    rotRef.current = { ...DEFAULT_VIEW };
    scheduleRef.current?.();
  };

  const selectedNode = ARCH_NODES.find((n) => n.id === selectedId) ?? ARCH_NODES[0];
  const upstream = EDGES.filter(([, v]) => v === selectedNode.id)
    .map(([u]) => ARCH_NODES.find((n) => n.id === u))
    .filter((n): n is ArchNode => Boolean(n));
  const downstream = EDGES.filter(([u]) => u === selectedNode.id)
    .map(([, v]) => ARCH_NODES.find((n) => n.id === v))
    .filter((n): n is ArchNode => Boolean(n));
  const selectedLegend = LEGEND.find((l) => l.colorKey === selectedNode.colorKey);

  return (
    <div
      className="border overflow-hidden"
      style={{ borderColor: "var(--border-hairline)", backgroundColor: "var(--bg-surface)", borderRadius: "4px" }}
    >
      <div
        className="px-4 py-2.5 border-b flex flex-wrap items-center justify-between gap-2 text-xs"
        style={{ borderColor: "var(--border-hairline)" }}
      >
        <div className="min-w-0 leading-relaxed">
          <span className="font-semibold" style={{ color: "var(--text-primary)" }}>
            Control pipeline: {ARCH_NODES.length} components, {STAGES.length} stages, {EDGES.length} data paths
          </span>
          <span className="ml-2" style={{ color: "var(--text-secondary)" }}>
            {overflowing
              ? "Scroll sideways for all 5 stages, click a node to inspect"
              : "Drag to tilt the 3D layers, click a node to inspect"}
          </span>
        </div>
        <button
          type="button"
          onClick={resetView}
          className="border px-2.5 py-1 text-xs cursor-pointer"
          style={{
            borderColor: "var(--border-hairline)",
            backgroundColor: "var(--bg-canvas)",
            color: "var(--text-primary)",
            borderRadius: "3px",
          }}
        >
          Reset view
        </button>
      </div>

      <div ref={scrollRef} className="overflow-x-auto" style={{ backgroundColor: "var(--bg-code)" }}>
        <canvas
          ref={canvasRef}
          tabIndex={0}
          role="application"
          aria-label={`Interactive 3D architecture diagram with ${ARCH_NODES.length} components across ${STAGES.length} stages. Drag to tilt, click a node to inspect, or use the arrow keys to cycle components.`}
          onPointerDown={handlePointerDown}
          onPointerMove={handlePointerMove}
          onPointerUp={handlePointerUp}
          onPointerCancel={handlePointerLeave}
          onPointerLeave={handlePointerLeave}
          onKeyDown={handleKeyDown}
          className="block"
          style={{
            width: "100%",
            minWidth: `${MIN_CANVAS_W}px`,
            height: `${CANVAS_H}px`,
            cursor: "grab",
            touchAction: "pan-x pan-y",
          }}
        />
      </div>

      <div
        className="px-4 py-2 border-t flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px]"
        style={{ borderColor: "var(--border-hairline)", backgroundColor: "var(--bg-surface)" }}
      >
        <span style={{ color: "var(--text-secondary)" }}>Layer types:</span>
        {LEGEND.map((l) => (
          <span key={l.colorKey} className="inline-flex items-center gap-1.5" style={{ color: "var(--text-secondary)" }}>
            <span
              aria-hidden="true"
              style={{
                width: 7,
                height: 7,
                borderRadius: 999,
                backgroundColor: COLOR_VAR[l.colorKey],
                display: "inline-block",
              }}
            />
            {l.label}
          </span>
        ))}
      </div>

      {/* Keyboard and touch selector mirroring every canvas node */}
      <div
        className="px-4 py-2.5 border-t flex flex-wrap gap-1.5"
        style={{ borderColor: "var(--border-hairline)", backgroundColor: "var(--bg-surface)" }}
      >
        {ARCH_NODES.map((n) => {
          const active = n.id === selectedId;
          return (
            <button
              key={n.id}
              type="button"
              onClick={() => selectNode(n.id, true)}
              aria-pressed={active}
              className="inline-flex items-center gap-1.5 border px-2 py-1 text-[11px] font-mono-tabular cursor-pointer"
              style={{
                borderColor: active ? "var(--accent-cobalt)" : "var(--border-hairline)",
                backgroundColor: active ? "var(--bg-code)" : "var(--bg-canvas)",
                color: active ? "var(--text-primary)" : "var(--text-secondary)",
                borderRadius: "3px",
              }}
            >
              <span
                aria-hidden="true"
                style={{
                  width: 6,
                  height: 6,
                  borderRadius: 999,
                  backgroundColor: COLOR_VAR[n.colorKey],
                  display: "inline-block",
                }}
              />
              {n.label}
            </button>
          );
        })}
      </div>

      {/* Inspector */}
      <div
        className="px-4 py-4 border-t grid grid-cols-1 md:grid-cols-12 gap-4 text-xs"
        style={{ borderColor: "var(--border-hairline)", backgroundColor: "var(--bg-canvas)" }}
        aria-live="polite"
      >
        <div className="md:col-span-8 space-y-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <span
              className="text-[10px] font-mono-tabular uppercase tracking-wide px-1.5 py-0.5 border"
              style={{
                borderColor: "var(--border-hairline)",
                color: "var(--text-secondary)",
                backgroundColor: "var(--bg-surface)",
                borderRadius: "3px",
              }}
            >
              Stage {selectedNode.stage} · {selectedNode.sublabel}
            </span>
            <span className="text-sm font-semibold" style={{ color: "var(--text-primary)" }}>
              {selectedNode.label}
            </span>
            {selectedLegend && (
              <span
                className="inline-flex items-center gap-1.5 text-[11px]"
                style={{ color: "var(--text-secondary)" }}
              >
                <span
                  aria-hidden="true"
                  style={{
                    width: 7,
                    height: 7,
                    borderRadius: 999,
                    backgroundColor: COLOR_VAR[selectedLegend.colorKey],
                    display: "inline-block",
                  }}
                />
                {selectedLegend.label}
              </span>
            )}
          </div>
          <p className="m-0 leading-relaxed text-[13px]" style={{ color: "var(--text-primary)" }}>
            {selectedNode.summary}
          </p>
          <ul className="m-0 pl-4 space-y-1 leading-relaxed" style={{ color: "var(--text-secondary)" }}>
            {selectedNode.facts.map((fact) => (
              <li key={fact}>{fact}</li>
            ))}
          </ul>
          <div className="flex flex-wrap gap-x-6 gap-y-2 pt-1">
            <Connections
              label="Receives from"
              nodes={upstream}
              empty="Entry point for agent tool calls"
              onPick={(id) => selectNode(id, true)}
            />
            <Connections
              label="Feeds into"
              nodes={downstream}
              empty="Terminal output"
              onPick={(id) => selectNode(id, true)}
            />
          </div>
        </div>
        <div
          className="md:col-span-4 space-y-2.5 md:border-l md:pl-4"
          style={{ borderColor: "var(--border-hairline)" }}
        >
          <div>
            <div className="text-[10px] uppercase tracking-wide" style={{ color: "var(--text-secondary)" }}>
              Latency budget
            </div>
            <div className="text-sm font-mono-tabular mt-0.5" style={{ color: "var(--text-primary)" }}>
              {selectedNode.latency}
            </div>
          </div>
          <div>
            <div className="text-[10px] uppercase tracking-wide" style={{ color: "var(--text-secondary)" }}>
              Safety guarantee
            </div>
            <div className="leading-relaxed mt-0.5" style={{ color: "var(--text-primary)" }}>
              {selectedNode.guarantee}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
