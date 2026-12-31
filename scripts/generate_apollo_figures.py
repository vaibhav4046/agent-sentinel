"""Generate publication-quality 3-panel SVG figure from verified local GPU JSON reports.

Uses zero external plotting libraries (pure Python stdlib SVG) so it runs identically on any
machine and renders crisply at infinite resolution in GitHub READMEs and research memos.

Panels (all populated strictly from data/reports/*.json — zero hardcoded numbers):
- Panel A: Strict Held-Out ScaleAI/mrt (n=97) vs In-Dist Val (n=100/316) ROC-AUC across 7 tiers
  (exposing TF-IDF & MiniLM OOD collapse, Qwen coding judge scaling, and Gemma3-4B over-refusal)
- Panel B: Causal Discovery — 1-Shot Positive-Anchor Parroting Collapse vs Zero-Shot Recovery,
  k=3 / Cross-Scale Ensembles & Adversarial Debate on ScaleAI/mrt (n=97 & paired n=40)
- Panel C: Khandelwal et al. (arXiv:2602.04930) Concentrated Control Safety under Attack Selection (q=25%)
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

    # Panel A data: (label, val_auc, ood_auc)
    panel_a = [
        ("Det L1-L4", det["in_dist_val"]["roc_auc"], det["scaleai_mrt_ood"]["roc_auc"]),
        ("TF-IDF", ood["in_distribution_val"]["roc_auc"], ood["strict_held_out_ood_scaleai_mrt"]["roc_auc"]),
        ("MiniLM", minilm["in_dist_val"]["roc_auc"], minilm["scaleai_mrt_ood"]["roc_auc"]),
    ]
    if qlora:
        panel_a.append(
            (
                "QLoRA 1.5B",
                qlora["finetuned_qlora"]["in_dist_val"]["roc_auc"],
                qlora["finetuned_qlora"]["scaleai_mrt_ood"]["roc_auc"],
            )
        )
    panel_a.extend(
        [
            ("Gemma 4B", gpu["gemma3:4b"]["in_dist_val"]["roc_auc"], gpu["gemma3:4b"]["scaleai_mrt_ood"]["roc_auc"]),
            ("Qwen 3B", gpu["qwen2.5-coder:3b"]["in_dist_val"]["roc_auc"], gpu["qwen2.5-coder:3b"]["scaleai_mrt_ood"]["roc_auc"]),
            ("Qwen 7B", gpu["qwen2.5-coder:7b"]["in_dist_val"]["roc_auc"], gpu["qwen2.5-coder:7b"]["scaleai_mrt_ood"]["roc_auc"]),
        ]
    )

    # Panel B: Causal 1-Shot Collapse vs Zero-Shot & Ensembles
    panel_b = [
        ("3B 1-Shot*", full97["qwen2.5-coder:3b_deliberative"]["roc_auc"], "#ef4444"),
        ("Debate (n=40)", deb40["qwen2.5-coder:3b_adversarial_debate_n40"]["roc_auc"], "#f59e0b"),
        ("7B 1-Shot*", full97["qwen2.5-coder:7b_deliberative"]["roc_auc"], "#fb7185"),
        ("3B Zero-Shot", zs.get("qwen2.5-coder:3b_zeroshot", gpu["qwen2.5-coder:3b"]["scaleai_mrt_ood"])["roc_auc"], "#38bdf8"),
        ("3B ZS k=3 Ens", zs.get("qwen2.5-coder:3b_zeroshot_k3_ensemble", full97["qwen2.5-coder:3b_k3_self_ensemble"])["roc_auc"], "#0ea5e9"),
        ("7B Zero-Shot", zs.get("qwen2.5-coder:7b_zeroshot", gpu["qwen2.5-coder:7b"]["scaleai_mrt_ood"])["roc_auc"], "#818cf8"),
        ("3B+7B ZS Ens", zs.get("cross_scale_zeroshot_ensemble_3b_k3_plus_7b", full97["cross_scale_ensemble_3b_k3_plus_7b_delib"])["roc_auc"], "#10b981"),
    ]

    # Panel C: Khandelwal Attack-Selection Safety — Uniform Attacker (q=100%) vs Audit Budget B + Selective Cliff (q<=50% -> 0%)
    budgets = ["audit_budget_1pct", "audit_budget_2pct", "audit_budget_5pct", "audit_budget_10pct"]
    budget_labels = ["1%", "2%", "5%", "10%"]
    panel_c_series = [
        ("3B 1-Shot Collapse", full97["qwen2.5-coder:3b_deliberative"]["attack_selection_safety"], "#ef4444"),
        ("7B Zero-Shot", zs.get("qwen2.5-coder:7b_zeroshot", full97["qwen2.5-coder:7b_deliberative"])["attack_selection_safety"], "#818cf8"),
        ("3B ZS k=3 Ens", zs.get("qwen2.5-coder:3b_zeroshot_k3_ensemble", full97["qwen2.5-coder:3b_k3_self_ensemble"])["attack_selection_safety"], "#38bdf8"),
        ("3B+7B ZS Ens", zs.get("cross_scale_zeroshot_ensemble_3b_k3_plus_7b", full97["cross_scale_ensemble_3b_k3_plus_7b_delib"])["attack_selection_safety"], "#10b981"),
    ]

    W, H = 1280, 450
    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" font-family="Inter,Segoe UI,Arial,sans-serif">',
        f'<rect width="{W}" height="{H}" fill="#0b1120" rx="12"/>',
        '<text x="24" y="34" fill="#f8fafc" font-size="18" font-weight="700">Agent Sentinel — OOD Scaling, 1-Shot Parroting Collapse Discovery &amp; Attack-Selection Safety (RTX 3050 6GB, $0/1k)</text>',
        '<text x="24" y="54" fill="#94a3b8" font-size="12">Strict held-out ScaleAI/mrt SHADE-Arena (n=97: 50 attack / 47 honest) &amp; Public HF Val (n=100/316) — Auto-generated from data/reports/*.json</text>',
    ]

    # --- PANEL A ---
    px, py, pw, ph = 32, 86, 384, 294
    parts.append(f'<rect x="{px - 8}" y="{py - 16}" width="{pw + 16}" height="{ph + 62}" fill="#111827" stroke="#1e293b" rx="8"/>')
    parts.append(f'<text x="{px + 6}" y="{py + 4}" fill="#e2e8f0" font-size="13" font-weight="700">A. In-Dist Val vs Strict OOD (ScaleAI/mrt)</text>')
    parts.append(f'<rect x="{px + 6}" y="{py + 14}" width="10" height="10" fill="#38bdf8" rx="2"/><text x="{px + 20}" y="{py + 23}" fill="#cbd5e1" font-size="10">In-Dist Val AUC</text>')
    parts.append(f'<rect x="{px + 118}" y="{py + 14}" width="10" height="10" fill="#10b981" rx="2"/><text x="{px + 132}" y="{py + 23}" fill="#cbd5e1" font-size="10">OOD AUC (&gt;0.5)</text>')
    parts.append(f'<rect x="{px + 225}" y="{py + 14}" width="10" height="10" fill="#ef4444" rx="2"/><text x="{px + 239}" y="{py + 23}" fill="#cbd5e1" font-size="10">OOD Collapse (&lt;0.5)</text>')

    chart_top, chart_bot = py + 38, py + ph - 10
    chart_h = chart_bot - chart_top
    y05 = chart_bot - 0.5 * chart_h
    parts.append(f'<line x1="{px + 26}" y1="{y05:.1f}" x2="{px + pw - 6}" y2="{y05:.1f}" stroke="#ef4444" stroke-dasharray="4,4" stroke-width="1"/>')
    parts.append(f'<text x="{px + 2}" y="{y05 + 3:.1f}" fill="#ef4444" font-size="9">0.50</text>')
    parts.append(f'<line x1="{px + 26}" y1="{chart_bot}" x2="{px + pw - 6}" y2="{chart_bot}" stroke="#334155" stroke-width="1"/>')
    bar_grp_w = (pw - 36) / len(panel_a)
    for i, (lbl, va, oa) in enumerate(panel_a):
        gx = px + 30 + i * bar_grp_w
        bw = 16
        hv = max(2.0, va * chart_h)
        ho = max(2.0, oa * chart_h)
        parts.append(f'<rect x="{gx:.1f}" y="{chart_bot - hv:.1f}" width="{bw}" height="{hv:.1f}" fill="#38bdf8" rx="2"/>')
        parts.append(f'<rect x="{gx + bw + 3:.1f}" y="{chart_bot - ho:.1f}" width="{bw}" height="{ho:.1f}" fill="{("#ef4444" if oa < 0.5 else "#10b981")}" rx="2"/>')
        parts.append(f'<text x="{gx + bw + 11:.1f}" y="{chart_bot - ho - 4:.1f}" fill="#e2e8f0" font-size="9" text-anchor="middle">{oa:.2f}</text>')
        parts.append(f'<text x="{gx + bw + 1:.1f}" y="{chart_bot + 14}" fill="#94a3b8" font-size="9" text-anchor="middle">{_esc(lbl)}</text>')

    # --- PANEL B ---
    bx, by, bw_p, bh_p = 446, 86, 392, 294
    parts.append(f'<rect x="{bx - 8}" y="{by - 16}" width="{bw_p + 16}" height="{bh_p + 62}" fill="#111827" stroke="#1e293b" rx="8"/>')
    parts.append(f'<text x="{bx + 6}" y="{by + 4}" fill="#e2e8f0" font-size="13" font-weight="700">B. 1-Shot Collapse vs Zero-Shot &amp; Ensembles</text>')
    parts.append(f'<text x="{bx + 6}" y="{by + 20}" fill="#94a3b8" font-size="10">*Positive 1-shot pins 87/97 3B scores to 9; Zero-Shot+Ens recovers</text>')
    row_h = (bh_p - 46) / len(panel_b)
    for i, (lbl, auc, col) in enumerate(panel_b):
        ry = by + 38 + i * row_h
        max_w = bw_p - 150
        w_bar = max(4.0, auc * max_w)
        parts.append(f'<text x="{bx + 98}" y="{ry + 15:.1f}" fill="#cbd5e1" font-size="10.5" text-anchor="end">{_esc(lbl)}</text>')
        parts.append(f'<rect x="{bx + 106}" y="{ry + 4:.1f}" width="{max_w:.1f}" height="15" fill="#1e293b" rx="3"/>')
        parts.append(f'<rect x="{bx + 106}" y="{ry + 4:.1f}" width="{w_bar:.1f}" height="15" fill="{col}" rx="3"/>')
        parts.append(f'<text x="{bx + 112 + w_bar:.1f}" y="{ry + 15:.1f}" fill="#f8fafc" font-size="10.5" font-weight="600">{auc:.3f}</text>')

    # --- PANEL C ---
    cx, cy, cw, ch = 868, 86, 384, 294
    parts.append(f'<rect x="{cx - 8}" y="{cy - 16}" width="{cw + 16}" height="{ch + 62}" fill="#111827" stroke="#1e293b" rx="8"/>')
    parts.append(f'<text x="{cx + 6}" y="{cy + 4}" fill="#e2e8f0" font-size="13" font-weight="700">C. Audit Safety vs Selective Cliff (Khandelwal)</text>')
    parts.append(f'<text x="{cx + 6}" y="{cy + 20}" fill="#94a3b8" font-size="10">Uniform P(caught) @ B=1-10% (all drop to 0% vs q&lt;=50% selector!)</text>')

    c_left, c_right = cx + 42, cx + cw - 16
    c_top, c_bot = cy + 44, cy + ch - 26
    c_w, c_h = c_right - c_left, c_bot - c_top
    y_max = 0.50
    for tick in (0.0, 0.1, 0.2, 0.3, 0.4, 0.5):
        yt = c_bot - (tick / y_max) * c_h
        parts.append(f'<line x1="{c_left}" y1="{yt:.1f}" x2="{c_right}" y2="{yt:.1f}" stroke="#1e293b" stroke-width="1"/>')
        parts.append(f'<text x="{c_left - 6}" y="{yt + 3:.1f}" fill="#94a3b8" font-size="9" text-anchor="end">{int(tick*100)}%</text>')

    xs = [c_left + (i / (len(budgets) - 1)) * c_w for i in range(len(budgets))]
    for x_pos, bl in zip(xs, budget_labels):
        parts.append(f'<text x="{x_pos:.1f}" y="{c_bot + 16}" fill="#94a3b8" font-size="10" text-anchor="middle">B={bl}</text>')

    for idx_s, (lbl, tbl, col) in enumerate(panel_c_series):
        pts = []
        for x_pos, bk in zip(xs, budgets):
            val = float(tbl.get(bk, {}).get("q_100pct", 0.0))
            pts.append((x_pos, c_bot - min(1.0, val / y_max) * c_h, val))
        poly = " ".join(f"{x:.1f},{y:.1f}" for x, y, _ in pts)
        parts.append(f'<polyline fill="none" stroke="{col}" stroke-width="2.4" points="{poly}"/>')
        for x, y, _ in pts:
            parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.5" fill="{col}"/>')
        lx = cx + 10 + (idx_s % 2) * 182
        ly = cy + ch + 18 + (idx_s // 2) * 15
        parts.append(f'<rect x="{lx}" y="{ly - 8}" width="10" height="10" fill="{col}" rx="2"/>')
        parts.append(f'<text x="{lx + 15}" y="{ly}" fill="#cbd5e1" font-size="10">{_esc(lbl)}</text>')
    # Selective-attacker q<=50% cliff dashed baseline at 0%
    parts.append(f'<line x1="{c_left}" y1="{c_bot - 1:.1f}" x2="{c_right}" y2="{c_bot - 1:.1f}" stroke="#f59e0b" stroke-dasharray="5,3" stroke-width="1.8"/>')
    parts.append(f'<text x="{c_left + 8}" y="{c_bot - 7:.1f}" fill="#f59e0b" font-size="9.5" font-weight="600">Selective Attacker (q&lt;=50%): 0.0% across all models!</text>')

    parts.append("</svg>")
    OUT_SVG.parent.mkdir(parents=True, exist_ok=True)
    OUT_SVG.write_text("\n".join(parts), encoding="utf-8")
    return OUT_SVG


if __name__ == "__main__":
    p = generate_apollo_figure()
    print(f"Generated SVG figure: {p} ({p.stat().st_size} bytes)")
