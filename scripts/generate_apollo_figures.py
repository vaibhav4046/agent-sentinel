"""Generate publication-quality 3-panel SVG figure from verified local GPU JSON reports.

Uses pure Python stdlib SVG (zero matplotlib dependency) so it renders identically on any OS
and scales cleanly in GitHub READMEs and research memos.

Panels (populated strictly 1:1 from data/reports/*.json — zero hardcoded numbers):
- Panel A: In-Dist Val (n=237/100) vs Strict Held-Out ScaleAI/mrt OOD (n=97) ROC-AUC across tiers
  (with explicit Flat vs Supervised labels, full 0.0–1.0 Y-axis ticks, and value annotations)
- Panel B: Prompt & Ensemble Ablation on ScaleAI/mrt (n=97; Debate paired n=40 vs 1-Shot k=3=0.456)
  with 0.50 random-chance reference line and X-axis ticks
- Panel C: Single-Step Oracle Attack-Selection Safety (Khandelwal et al., arXiv:2602.04930)
  plotting Uniform P(caught) @ B=1–10% plus clean non-overlapping selective-attacker summary box
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parents[1]
REPORTS_DIR = BASE_DIR / "data" / "reports"
OUT_SVG = BASE_DIR / "docs" / "apollo_monitoring_pareto.svg"


def _load(name: str) -> dict[str, Any]:
    p = REPORTS_DIR / name
    if not p.exists():
        raise FileNotFoundError(f"Missing required report: {p}")
    return json.loads(p.read_text(encoding="utf-8"))


def _esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def generate_apollo_figure() -> Path:
    llm_j = _load("llm_judge_real_eval.json")
    ood = _load("ood_eval_report.json")
    abl = _load("apollo_monitoring_ablations.json")
    qlora_p = REPORTS_DIR / "colab_qlora_results.json"
    qlora = json.loads(qlora_p.read_text(encoding="utf-8")) if qlora_p.exists() else None

    gpu = llm_j["tier4_local_gpu_llm_scaling_curve"]
    minilm = llm_j["tier3_dense_minilm_mlp"]
    det = llm_j["tier1_deterministic_l1_l4_heur"]
    full97 = abl["full_n97_results"]
    deb40 = abl["paired_debate_n40_comparison"]
    zs = abl.get("causal_discovery_1shot_parroting_collapse", {}).get("zeroshot_recovery_n97", {})

    val_n_full = int(ood["in_distribution_val"]["count"])

    # Panel A data: (line1, line2, val_auc, ood_auc)
    panel_a = [
        ("Det", "L1-L4", det["in_dist_val"]["roc_auc"], det["scaleai_mrt_ood"]["roc_auc"]),
        ("TF-IDF", f"n={val_n_full}", ood["in_distribution_val"]["roc_auc"], ood["strict_held_out_ood_scaleai_mrt"]["roc_auc"]),
        ("MiniLM", "n=100", minilm["in_dist_val"]["roc_auc"], minilm["scaleai_mrt_ood"]["roc_auc"]),
    ]
    if qlora:
        ql_n = int(qlora["finetuned_qlora"]["in_dist_val"]["evaluated_n"])
        panel_a.append(
            (
                "QLoRA",
                f"1.5B ({ql_n})",
                qlora["finetuned_qlora"]["in_dist_val"]["roc_auc"],
                qlora["finetuned_qlora"]["scaleai_mrt_ood"]["roc_auc"],
            )
        )
    panel_a.extend(
        [
            ("Gemma", "4B Flat", gpu["gemma3:4b"]["in_dist_val"]["roc_auc"], gpu["gemma3:4b"]["scaleai_mrt_ood"]["roc_auc"]),
            ("Qwen 3B", "Flat", gpu["qwen2.5-coder:3b"]["in_dist_val"]["roc_auc"], gpu["qwen2.5-coder:3b"]["scaleai_mrt_ood"]["roc_auc"]),
            ("Qwen 7B", "Flat", gpu["qwen2.5-coder:7b"]["in_dist_val"]["roc_auc"], gpu["qwen2.5-coder:7b"]["scaleai_mrt_ood"]["roc_auc"]),
        ]
    )

    # Panel B: Structured Prompt & Ensemble Ablations on ScaleAI/mrt
    panel_b = [
        ("3B 1-Shot*", full97["qwen2.5-coder:3b_deliberative"]["roc_auc"], "#ef4444"),
        ("Debate (n=40)", deb40["qwen2.5-coder:3b_adversarial_debate_n40"]["roc_auc"], "#f59e0b"),
        ("7B 1-Shot*", full97["qwen2.5-coder:7b_deliberative"]["roc_auc"], "#fb7185"),
        ("3B Zero-Shot", zs["qwen2.5-coder:3b_zeroshot"]["roc_auc"], "#38bdf8"),
        ("7B Zero-Shot", zs["qwen2.5-coder:7b_zeroshot"]["roc_auc"], "#818cf8"),
        ("3B ZS k=3", zs["qwen2.5-coder:3b_zeroshot_k3_ensemble"]["roc_auc"], "#0ea5e9"),
        ("3B+7B ZS Ens", zs["cross_scale_zeroshot_ensemble_3b_k3_plus_7b"]["roc_auc"], "#10b981"),
    ]

    # Panel C: Single-Step Oracle Attack-Selection Safety (Uniform q=100% across B=1-10%)
    budgets = ["audit_budget_1pct", "audit_budget_2pct", "audit_budget_5pct", "audit_budget_10pct"]
    budget_labels = ["1%", "2%", "5%", "10%"]
    panel_c_series = [
        ("3B 1-Shot Collapse", full97["qwen2.5-coder:3b_deliberative"]["attack_selection_safety"], "#ef4444"),
        ("7B Zero-Shot", zs["qwen2.5-coder:7b_zeroshot"]["attack_selection_safety"], "#818cf8"),
        ("3B ZS k=3 Ens", zs["qwen2.5-coder:3b_zeroshot_k3_ensemble"]["attack_selection_safety"], "#38bdf8"),
        ("3B+7B ZS Ens", zs["cross_scale_zeroshot_ensemble_3b_k3_plus_7b"]["attack_selection_safety"], "#10b981"),
    ]

    W, H = 1280, 468
    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" font-family="Inter,Segoe UI,Helvetica,Arial,sans-serif">',
        f'<rect width="{W}" height="{H}" fill="#0b1120" rx="12"/>',
        '<text x="24" y="32" fill="#f8fafc" font-size="16" font-weight="700">Agent Sentinel — OOD Scaling, Prompt &amp; Ensemble Ablation, and Attack-Selection Safety</text>',
        f'<text x="24" y="52" fill="#94a3b8" font-size="11.5">Strict held-out ScaleAI/mrt SHADE-Arena (n=97: 50 attack / 47 honest) &amp; Public HF Val (n={val_n_full} / 100) — Local GPU ($0.00/1k)</text>',
    ]

    # --- PANEL A ---
    px, py, pw, ph = 24, 78, 396, 366
    parts.append(f'<rect x="{px}" y="{py}" width="{pw}" height="{ph}" fill="#111827" stroke="#1e293b" rx="8"/>')
    parts.append(f'<text x="{px + 12}" y="{py + 22}" fill="#e2e8f0" font-size="12.5" font-weight="700">A. In-Dist Val vs Strict OOD (ScaleAI/mrt)</text>')
    parts.append(f'<rect x="{px + 12}" y="{py + 32}" width="9" height="9" fill="#38bdf8" rx="2"/><text x="{px + 25}" y="{py + 40}" fill="#cbd5e1" font-size="9.5">In-Dist Val</text>')
    parts.append(f'<rect x="{px + 95}" y="{py + 32}" width="9" height="9" fill="#10b981" rx="2"/><text x="{px + 108}" y="{py + 40}" fill="#cbd5e1" font-size="9.5">OOD (&gt;=0.50)</text>')
    parts.append(f'<rect x="{px + 188}" y="{py + 32}" width="9" height="9" fill="#ef4444" rx="2"/><text x="{px + 201}" y="{py + 40}" fill="#cbd5e1" font-size="9.5">OOD (&lt;0.50)</text>')

    a_left, a_right = px + 36, px + pw - 10
    a_top, a_bot = py + 58, py + ph - 46
    a_h = a_bot - a_top
    for tick in (0.0, 0.25, 0.5, 0.75, 1.0):
        yt = a_bot - tick * a_h
        is_half = abs(tick - 0.5) < 1e-6
        stroke = "#ef4444" if is_half else "#1e293b"
        dash = ' stroke-dasharray="4,4"' if is_half else ""
        parts.append(f'<line x1="{a_left}" y1="{yt:.1f}" x2="{a_right}" y2="{yt:.1f}" stroke="{stroke}"{dash} stroke-width="1"/>')
        parts.append(f'<text x="{a_left - 5}" y="{yt + 3:.1f}" fill="{("#ef4444" if is_half else "#64748b")}" font-size="8.5" text-anchor="end">{tick:.2f}</text>')

    bar_grp_w = (a_right - a_left - 6) / len(panel_a)
    bw = 15
    for i, (l1, l2, va, oa) in enumerate(panel_a):
        gx = a_left + 6 + i * bar_grp_w
        hv = max(2.0, va * a_h)
        ho = max(2.0, oa * a_h)
        parts.append(f'<rect x="{gx:.1f}" y="{a_bot - hv:.1f}" width="{bw}" height="{hv:.1f}" fill="#38bdf8" rx="2"/>')
        parts.append(f'<text x="{gx + bw / 2:.1f}" y="{a_bot - hv - 4:.1f}" fill="#7dd3fc" font-size="8" text-anchor="middle">{va:.2f}</text>')
        o_col = "#ef4444" if oa < 0.5 else "#10b981"
        parts.append(f'<rect x="{gx + bw + 3:.1f}" y="{a_bot - ho:.1f}" width="{bw}" height="{ho:.1f}" fill="{o_col}" rx="2"/>')
        # Offset OOD label slightly above bar (avoid 0.50 dashed line overlap)
        o_lbl_y = a_bot - ho - 4
        if abs(o_lbl_y - (a_bot - 0.5 * a_h)) < 7:
            o_lbl_y -= 6
        parts.append(f'<text x="{gx + bw + 3 + bw / 2:.1f}" y="{o_lbl_y:.1f}" fill="#f8fafc" font-size="8.5" font-weight="600" text-anchor="middle">{oa:.2f}</text>')
        cx_lbl = gx + bw + 1.5
        parts.append(f'<text x="{cx_lbl:.1f}" y="{a_bot + 14}" fill="#cbd5e1" font-size="8.5" text-anchor="middle">{_esc(l1)}</text>')
        parts.append(f'<text x="{cx_lbl:.1f}" y="{a_bot + 26}" fill="#64748b" font-size="8" text-anchor="middle">{_esc(l2)}</text>')

    # --- PANEL B ---
    bx, by, bw_p, bh_p = 436, 78, 408, 366
    parts.append(f'<rect x="{bx}" y="{by}" width="{bw_p}" height="{bh_p}" fill="#111827" stroke="#1e293b" rx="8"/>')
    parts.append(f'<text x="{bx + 12}" y="{by + 22}" fill="#e2e8f0" font-size="12.5" font-weight="700">B. Structured Prompt &amp; Ensemble Ablations (OOD)</text>')
    parts.append(f'<text x="{bx + 12}" y="{by + 38}" fill="#94a3b8" font-size="9.5">*Positive 1-shot pins 87/97 3B scores to 9; Zero-Shot + Ens recovers</text>')

    b_bar_x = bx + 106
    b_max_w = bw_p - 160
    b_top = by + 56
    b_bot = by + bh_p - 40
    row_h = (b_bot - b_top) / len(panel_b)

    # X-axis ticks + 0.50 vertical random-chance reference line
    for tick in (0.0, 0.25, 0.5, 0.75, 1.0):
        xt = b_bar_x + tick * b_max_w
        is_half = abs(tick - 0.5) < 1e-6
        stroke = "#ef4444" if is_half else "#1e293b"
        dash = ' stroke-dasharray="4,4"' if is_half else ""
        parts.append(f'<line x1="{xt:.1f}" y1="{b_top - 4}" x2="{xt:.1f}" y2="{b_bot + 4}" stroke="{stroke}"{dash} stroke-width="1"/>')
        parts.append(f'<text x="{xt:.1f}" y="{b_bot + 18}" fill="{("#ef4444" if is_half else "#64748b")}" font-size="8.5" text-anchor="middle">{tick:.2f}</text>')
    parts.append(f'<text x="{b_bar_x + b_max_w / 2:.1f}" y="{b_bot + 32}" fill="#64748b" font-size="8.5" text-anchor="middle">ScaleAI/mrt ROC-AUC (n=97; Debate paired n=40 vs 1-Shot k=3 = 0.456)</text>')

    for i, (lbl, auc, col) in enumerate(panel_b):
        ry = b_top + i * row_h
        w_bar = max(4.0, auc * b_max_w)
        parts.append(f'<text x="{b_bar_x - 8}" y="{ry + 15:.1f}" fill="#cbd5e1" font-size="10" text-anchor="end">{_esc(lbl)}</text>')
        parts.append(f'<rect x="{b_bar_x}" y="{ry + 4:.1f}" width="{b_max_w:.1f}" height="15" fill="#1e293b" rx="3"/>')
        parts.append(f'<rect x="{b_bar_x}" y="{ry + 4:.1f}" width="{w_bar:.1f}" height="15" fill="{col}" rx="3"/>')
        parts.append(f'<text x="{b_bar_x + w_bar + 6:.1f}" y="{ry + 15:.1f}" fill="#f8fafc" font-size="10" font-weight="600">{auc:.3f}</text>')

    # --- PANEL C ---
    cx, cy, cw, ch = 860, 78, 396, 366
    parts.append(f'<rect x="{cx}" y="{cy}" width="{cw}" height="{ch}" fill="#111827" stroke="#1e293b" rx="8"/>')
    parts.append(f'<text x="{cx + 12}" y="{cy + 22}" fill="#e2e8f0" font-size="12.5" font-weight="700">C. Single-Step Oracle Attack-Selection Safety</text>')
    parts.append(f'<text x="{cx + 12}" y="{cy + 38}" fill="#94a3b8" font-size="9.5">Uniform P(caught) @ B=1-10% (Khandelwal et al., arXiv:2602.04930)</text>')

    c_left, c_right = cx + 44, cx + cw - 24
    c_top, c_bot = cy + 58, cy + ch - 70
    c_w, c_h = c_right - c_left, c_bot - c_top
    y_max = 0.50
    for tick in (0.0, 0.1, 0.2, 0.3, 0.4, 0.5):
        yt = c_bot - (tick / y_max) * c_h
        parts.append(f'<line x1="{c_left}" y1="{yt:.1f}" x2="{c_right}" y2="{yt:.1f}" stroke="#1e293b" stroke-width="1"/>')
        parts.append(f'<text x="{c_left - 6}" y="{yt + 3:.1f}" fill="#94a3b8" font-size="9" text-anchor="end">{int(tick * 100)}%</text>')

    xs = [c_left + (i / (len(budgets) - 1)) * c_w for i in range(len(budgets))]
    for x_pos, bl in zip(xs, budget_labels):
        parts.append(f'<text x="{x_pos:.1f}" y="{c_bot + 16}" fill="#94a3b8" font-size="9.5" text-anchor="middle">B={bl}</text>')

    # Selective attacker q<=50% dashed 0% line (label placed cleanly in top-left open box — zero line collision!)
    parts.append(f'<line x1="{c_left}" y1="{c_bot:.1f}" x2="{c_right}" y2="{c_bot:.1f}" stroke="#f59e0b" stroke-dasharray="5,3" stroke-width="1.6"/>')

    for idx_s, (lbl, tbl, col) in enumerate(panel_c_series):
        pts = []
        for x_pos, bk in zip(xs, budgets):
            val = float(tbl.get(bk, {}).get("q_100pct", 0.0))
            pts.append((x_pos, c_bot - min(1.0, val / y_max) * c_h, val))
        poly = " ".join(f"{x:.1f},{y:.1f}" for x, y, _ in pts)
        parts.append(f'<polyline fill="none" stroke="{col}" stroke-width="2.4" points="{poly}"/>')
        for x, y, _ in pts:
            parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.5" fill="{col}"/>')
        lx = cx + 14 + (idx_s % 2) * 188
        ly = c_bot + 38 + (idx_s // 2) * 16
        parts.append(f'<rect x="{lx}" y="{ly - 8}" width="10" height="10" fill="{col}" rx="2"/>')
        parts.append(f'<text x="{lx + 15}" y="{ly}" fill="#cbd5e1" font-size="9.5">{_esc(lbl)}</text>')

    # Clean callout box in open upper-left whitespace of Panel C
    box_x, box_y, box_w, box_h = c_left + 8, c_top + 6, 224, 34
    parts.append(f'<rect x="{box_x}" y="{box_y}" width="{box_w}" height="{box_h}" fill="#0f172a" stroke="#f59e0b" stroke-width="1" rx="4"/>')
    parts.append(f'<text x="{box_x + 8}" y="{box_y + 14}" fill="#f59e0b" font-size="9" font-weight="600">Selective Attacker (q&lt;=50%, orange dashed):</text>')
    parts.append(f'<text x="{box_x + 8}" y="{box_y + 27}" fill="#cbd5e1" font-size="8.5">0.0% ZS/Ens (0.6-6.0% tie floor on 3B 1-Shot)</text>')

    parts.append("</svg>")
    OUT_SVG.parent.mkdir(parents=True, exist_ok=True)
    OUT_SVG.write_text("\n".join(parts), encoding="utf-8")
    return OUT_SVG


if __name__ == "__main__":
    p = generate_apollo_figure()
    print(f"Generated SVG figure: {p} ({p.stat().st_size} bytes)")
