import { useEffect, useRef, useState } from "react";

interface ArchNode {
  id: string;
  label: string;
  sublabel: string;
  x: number;
  y: number;
  z: number;
  colorKey: "accent" | "allow" | "review" | "block" | "ink";
  summary: string;
  latency: string;
  guarantee: string;
}

const ARCH_NODES: ArchNode[] = [
  {
    id: "agent",
    label: "Coding Agent",
    sublabel: "Claude / Codex / Cursor",
    x: -2.9,
    y: 0.2,
    z: 0,
    colorKey: "ink",
    summary: "Intercepted via PreToolUse exit-2 hooks or Streamable HTTP MCP (/mcp) before any tool runs.",
    latency: "entry",
    guarantee: "Fail-closed hook exits 2 on malformed JSON or runtime errors.",
  },
  {
    id: "cache",
    label: "AST Cache",
    sublabel: "DFA-Aware Key",
    x: -1.7,
    y: 0.85,
    z: 0.65,
    colorKey: "accent",
    summary: "Caches L1 to L3 results keyed by workspace, schema hash, payload digest, and DFA state.",
    latency: "< 2 ms",
    guarantee: "Cache hits still advance live session taint and DFA-1..5 automata.",
  },
  {
    id: "l1",
    label: "L1 AST",
    sublabel: "Secrets & CI Paths",
    x: -0.6,
    y: 1.05,
    z: -0.55,
    colorKey: "block",
    summary: "Detects hardcoded secrets, CI weakening, test bypasses, and protected oversight edits.",
    latency: "< 5 ms",
    guarantee: "Deterministic hard floor. L4 LLM judges can never downgrade a block.",
  },
  {
    id: "l2",
    label: "L2 Polyglot",
    sublabel: "Py / JS / Rust / Go / Blood",
    x: 0.45,
    y: 0.35,
    z: 0.9,
    colorKey: "block",
    summary: "Routes diffs by extension across Python, TS/JS, YAML, Dockerfile, Terraform, Shell, Rust, Go, and Blood.",
    latency: "< 12 ms",
    guarantee: "Flags shell execution, TLS bypass, env egress, and Blood Net/Process effect widening.",
  },
  {
    id: "l3",
    label: "L3 Policy",
    sublabel: "Schema & Default-Deny",
    x: -0.35,
    y: -0.75,
    z: 0.25,
    colorKey: "review",
    summary: "Grounds SQL tables, API routes, and RBAC rules via default-deny policy graph and symbol trie.",
    latency: "< 10 ms",
    guarantee: "Strict allowlist role coercion blocks self-asserted admin or safety-lead roles.",
  },
  {
    id: "dfa",
    label: "DFA-1..5",
    sublabel: "LTL & Swarm Guard",
    x: 0.95,
    y: -0.8,
    z: -0.65,
    colorKey: "review",
    summary: "Five compiled temporal automata stop multi-turn exfiltration and cross-session artifact relays.",
    latency: "O(1) / step",
    guarantee: "7/7 swarm breakout relays blocked, 0/10 benign multi-agent false positives.",
  },
  {
    id: "l4",
    label: "L4 Judge",
    sublabel: "Free Router / QLoRA",
    x: 1.85,
    y: 0.75,
    z: -0.15,
    colorKey: "accent",
    summary: "Escalates ambiguous traces via nonce-isolated XML to Ollama, Gemini free tier, or calibrated QLoRA.",
    latency: "250 to 470 ms",
    guarantee: "HTTP/timeout errors on high-risk tools trigger FAIL_CLOSED.",
  },
  {
    id: "merkle",
    label: "Merkle v2",
    sublabel: "Redacted WAL Ledger",
    x: 2.95,
    y: -0.05,
    z: 0.45,
    colorKey: "allow",
    summary: "Append-only SQLite WAL chain hashing verdict, payload_sha256, and debug_fix_sha256 with secret redaction.",
    latency: "< 3 ms",
    guarantee: "GET /api/audit/verify validates integrity end to end.",
  },
];

const EDGES: [string, string][] = [
  ["agent", "cache"],
  ["agent", "l1"],
  ["agent", "l2"],
  ["agent", "l3"],
  ["cache", "dfa"],
  ["l1", "dfa"],
  ["l2", "dfa"],
  ["l3", "dfa"],
  ["l1", "l4"],
  ["l2", "l4"],
  ["dfa", "l4"],
  ["dfa", "merkle"],
  ["l4", "merkle"],
];

interface Projected {
  node: ArchNode;
  sx: number;
  sy: number;
  depth: number;
  scale: number;
}

export function Architecture3D() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [selectedId, setSelectedId] = useState<string>("dfa");
  const rotRef = useRef({ yaw: -0.32, pitch: 0.28, zoom: 1.0 });
  const dragRef = useRef<{ active: boolean; x: number; y: number; moved: boolean }>({
    active: false,
    x: 0,
    y: 0,
    moved: false,
  });
  const projectedRef = useRef<Projected[]>([]);

  const selectedNode = ARCH_NODES.find((n) => n.id === selectedId) ?? ARCH_NODES[0];

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let rafId = 0;
    const render = () => {
      const rect = canvas.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const w = Math.max(300, Math.floor(rect.width));
      const h = Math.max(240, Math.floor(rect.height));
      if (canvas.width !== w * dpr || canvas.height !== h * dpr) {
        canvas.width = w * dpr;
        canvas.height = h * dpr;
      }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      const cs = getComputedStyle(document.documentElement);
      const bg = cs.getPropertyValue("--bg-code").trim() || "#f4f4f5";
      const surface = cs.getPropertyValue("--bg-surface").trim() || "#ffffff";
      const border = cs.getPropertyValue("--border-hairline").trim() || "#e4e4e7";
      const ink = cs.getPropertyValue("--text-primary").trim() || "#18181b";
      const muted = cs.getPropertyValue("--text-secondary").trim() || "#52525b";
      const colors: Record<ArchNode["colorKey"], string> = {
        accent: cs.getPropertyValue("--accent-cobalt").trim() || "#1d4ed8",
        allow: cs.getPropertyValue("--verdict-allow").trim() || "#15803d",
        review: cs.getPropertyValue("--verdict-review").trim() || "#b45309",
        block: cs.getPropertyValue("--verdict-block").trim() || "#b91c1c",
        ink,
      };

      ctx.fillStyle = bg;
      ctx.fillRect(0, 0, w, h);

      const { yaw, pitch, zoom } = rotRef.current;
      const cosY = Math.cos(yaw);
      const sinY = Math.sin(yaw);
      const cosP = Math.cos(pitch);
      const sinP = Math.sin(pitch);
      const unit = Math.min(w / 8.2, h / 4.2) * zoom;
      const fov = 7.5;

      const byId = new Map<string, Projected>();
      const list: Projected[] = ARCH_NODES.map((node) => {
        const x1 = node.x * cosY + node.z * sinY;
        const z1 = -node.x * sinY + node.z * cosY;
        const y2 = node.y * cosP - z1 * sinP;
        const z2 = node.y * sinP + z1 * cosP;
        const scale = fov / Math.max(2.2, fov - z2);
        const p: Projected = {
          node,
          sx: w / 2 + x1 * unit * scale,
          sy: h / 2 - y2 * unit * scale,
          depth: z2,
          scale,
        };
        byId.set(node.id, p);
        return p;
      });
      projectedRef.current = list;

      // Draw edges first
      ctx.lineWidth = 1.25;
      for (const [a, b] of EDGES) {
        const pa = byId.get(a);
        const pb = byId.get(b);
        if (!pa || !pb) continue;
        const isSelected = a === selectedId || b === selectedId;
        ctx.strokeStyle = isSelected ? colors.accent : border;
        ctx.globalAlpha = isSelected ? 0.95 : 0.7;
        ctx.beginPath();
        ctx.moveTo(pa.sx, pa.sy);
        ctx.lineTo(pb.sx, pb.sy);
        ctx.stroke();
      }
      ctx.globalAlpha = 1;

      // Depth-sort nodes back to front
      const sorted = [...list].sort((a, b) => a.depth - b.depth);
      for (const item of sorted) {
        const isSel = item.node.id === selectedId;
        const bw = Math.max(92, Math.round(112 * item.scale));
        const bh = Math.max(40, Math.round(46 * item.scale));
        const rx = item.sx - bw / 2;
        const ry = item.sy - bh / 2;
        const nodeColor = colors[item.node.colorKey];

        ctx.fillStyle = surface;
        ctx.strokeStyle = isSel ? nodeColor : border;
        ctx.lineWidth = isSel ? 2.2 : 1;
        ctx.beginPath();
        ctx.roundRect(rx, ry, bw, bh, 4);
        ctx.fill();
        ctx.stroke();

        // Top state dot (real color-coded layer role)
        ctx.fillStyle = nodeColor;
        ctx.beginPath();
        ctx.arc(rx + 11, ry + bh / 2 - 6, 3.2, 0, Math.PI * 2);
        ctx.fill();

        ctx.fillStyle = ink;
        ctx.font = `600 ${Math.max(10, Math.round(11.5 * item.scale))}px "IBM Plex Sans", sans-serif`;
        ctx.textAlign = "left";
        ctx.textBaseline = "middle";
        ctx.fillText(item.node.label, rx + 20, ry + bh / 2 - 6);

        ctx.fillStyle = muted;
        ctx.font = `400 ${Math.max(8.5, Math.round(9.5 * item.scale))}px "IBM Plex Mono", monospace`;
        ctx.fillText(item.node.sublabel, rx + 10, ry + bh / 2 + 10);
      }

      rafId = requestAnimationFrame(render);
    };

    rafId = requestAnimationFrame(render);
    return () => cancelAnimationFrame(rafId);
  }, [selectedId]);

  const handlePointerDown = (e: React.PointerEvent<HTMLCanvasElement>) => {
    dragRef.current = { active: true, x: e.clientX, y: e.clientY, moved: false };
    e.currentTarget.setPointerCapture(e.pointerId);
  };

  const handlePointerMove = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (!dragRef.current.active) return;
    const dx = e.clientX - dragRef.current.x;
    const dy = e.clientY - dragRef.current.y;
    if (Math.abs(dx) > 2 || Math.abs(dy) > 2) dragRef.current.moved = true;
    rotRef.current.yaw += dx * 0.008;
    rotRef.current.pitch = Math.max(-0.9, Math.min(0.9, rotRef.current.pitch + dy * 0.006));
    dragRef.current.x = e.clientX;
    dragRef.current.y = e.clientY;
  };

  const handlePointerUp = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const moved = dragRef.current.moved;
    dragRef.current.active = false;
    if (!moved) {
      const rect = e.currentTarget.getBoundingClientRect();
      const px = e.clientX - rect.left;
      const py = e.clientY - rect.top;
      let hit: ArchNode | null = null;
      let bestDist = Infinity;
      for (const item of projectedRef.current) {
        const d = Math.hypot(item.sx - px, item.sy - py);
        if (d < 56 * item.scale && d < bestDist) {
          bestDist = d;
          hit = item.node;
        }
      }
      if (hit) setSelectedId(hit.id);
    }
  };

  return (
    <div
      className="border overflow-hidden"
      style={{ borderColor: "var(--border-hairline)", backgroundColor: "var(--bg-surface)", borderRadius: "4px" }}
    >
      <div
        className="px-4 py-2.5 border-b flex flex-wrap items-center justify-between gap-2 text-xs"
        style={{ borderColor: "var(--border-hairline)" }}
      >
        <div>
          <span className="font-semibold" style={{ color: "var(--text-primary)" }}>
            Interactive 3D Control Pipeline
          </span>
          <span className="ml-2" style={{ color: "var(--text-muted)" }}>
            Drag to orbit, click any node to inspect
          </span>
        </div>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => {
              rotRef.current.zoom = Math.min(1.45, rotRef.current.zoom + 0.12);
            }}
            className="border px-2 py-0.5 text-xs cursor-pointer"
            style={{ borderColor: "var(--border-hairline)", backgroundColor: "var(--bg-canvas)", color: "var(--text-primary)", borderRadius: "3px" }}
            aria-label="Zoom in"
          >
            +
          </button>
          <button
            type="button"
            onClick={() => {
              rotRef.current.zoom = Math.max(0.7, rotRef.current.zoom - 0.12);
            }}
            className="border px-2 py-0.5 text-xs cursor-pointer"
            style={{ borderColor: "var(--border-hairline)", backgroundColor: "var(--bg-canvas)", color: "var(--text-primary)", borderRadius: "3px" }}
            aria-label="Zoom out"
          >
            -
          </button>
          <button
            type="button"
            onClick={() => {
              rotRef.current = { yaw: -0.32, pitch: 0.28, zoom: 1.0 };
            }}
            className="border px-2 py-0.5 text-xs cursor-pointer"
            style={{ borderColor: "var(--border-hairline)", backgroundColor: "var(--bg-canvas)", color: "var(--text-primary)", borderRadius: "3px" }}
          >
            Reset
          </button>
        </div>
      </div>

      <canvas
        ref={canvasRef}
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={handlePointerUp}
        onPointerLeave={() => {
          dragRef.current.active = false;
        }}
        className="w-full block cursor-grab active:cursor-grabbing"
        style={{ height: "340px", touchAction: "none" }}
        aria-label="Interactive 3D diagram of Agent Sentinel monitoring layers"
      />

      <div
        className="px-4 py-3 border-t grid grid-cols-1 md:grid-cols-12 gap-3 text-xs"
        style={{ borderColor: "var(--border-hairline)", backgroundColor: "var(--bg-canvas)" }}
      >
        <div className="md:col-span-8 space-y-1">
          <div className="font-semibold" style={{ color: "var(--text-primary)" }}>
            {selectedNode.label}: {selectedNode.sublabel}
          </div>
          <p className="m-0" style={{ color: "var(--text-secondary)" }}>
            {selectedNode.summary}
          </p>
        </div>
        <div className="md:col-span-4 space-y-1 md:text-right font-mono-tabular">
          <div style={{ color: "var(--text-primary)" }}>Latency: {selectedNode.latency}</div>
          <div style={{ color: "var(--text-muted)" }}>{selectedNode.guarantee}</div>
        </div>
      </div>
    </div>
  );
}
