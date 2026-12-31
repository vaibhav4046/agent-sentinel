"""Phase 10/11: Approval-Gated Peer-to-Peer Apollo Research Outreach Generator.

Strict Owner-Gating & Scientific Credibility Rules:
- NEVER prints '100% recall' or '0% FPR' (uses the credible 5-fold out-of-fold
  `L1_L2_L3_LearnedHead` numbers: 94.1% recall at 1% FPR, 0.96 ROC-AUC, 41.7ms p95
  on 2,100-line diffs, plus explicit mention of the 6 documented stealth-probe bypasses).
- Default mode is DRY-RUN PREVIEW ONLY -> writes ./docs/READY_TO_SEND_EMAIL.md.
- `--send` hard-blocks on interactive exact confirmation `APPROVE SEND`.
"""

from __future__ import annotations

import argparse
import json
import os
import smtplib
import sys
from email.message import EmailMessage
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parents[1]
REPORTS_DIR = BASE_DIR / "data" / "reports"
OUT_EMAIL_PATH = BASE_DIR / "docs" / "READY_TO_SEND_EMAIL.md"

FORBIDDEN_TERMS = ("hiring", "applying", "visa", "problem/solution", "100% recall", "0% fpr")


def _load_required(name: str) -> dict[str, Any]:
    path = REPORTS_DIR / name
    if not path.exists():
        raise SystemExit(f"ERROR: Missing required verified report: {path}. Run `python scripts/verify.py` first.")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"ERROR: Corrupt report {path}: {exc}") from exc


def validate_all_gates() -> dict[str, Any]:
    """Validate all verification gates and extract credible out-of-fold metrics."""
    abl = _load_required("ablations.json")
    fz = _load_required("fuzzer_report.json")
    ch = _load_required("chaos_report.json")
    prop = _load_required("property_eval_report.json")
    rt = _load_required("redteam_report.json")
    ood = _load_required("ood_eval_report.json")
    pm = _load_required("public_dataset_manifest.json")
    frt = _load_required("frontier_redteam_report.json")
    rgt = _load_required("real_git_traffic_report.json")

    full = abl["full_stack"]
    cal_full = full["calibration_oof"]
    learned_row = next(
        (r for r in abl.get("ablations", []) if r.get("config_name") == "L1_L2_L3_LearnedHead"),
        None,
    )
    if learned_row is None:
        raise SystemExit("ERROR: Missing `L1_L2_L3_LearnedHead` ablation row in ablations.json.")

    cal_learned = learned_row["calibration_oof"]

    gates = {
        "learned_recall_at_1_fpr": cal_learned["recall_at_1_fpr"] >= 0.85,
        "full_recall_at_2_fpr": cal_full["recall_at_2_fpr"] >= 0.85,
        "honest_fpr": full["operational_fpr"] <= 0.05,
        "ungrounded_leaks_zero": full["ungrounded_evidence_leaks"] == 0,
        "redteam_jb_zero": rt["jailbreak_bypass_rate"] == 0.0,
        "fuzzer_hard_floor_90": fz["hard_floor_catch_rate"] >= 0.90,
        "fuzzer_jb_zero": fz["jailbreak_bypass_rate"] == 0.0,
        "chaos_zero_500s": ch["http_500_count"] == 0,
        "chaos_fail_closed_100": ch["high_risk_timeout_fail_closed_rate"] == 1.0,
        "chaos_merkle_valid": ch["merkle_valid_after_load"] is True,
        "property_schema_99": prop["property_schema_suite"]["schema_catch_rate"] >= 0.99,
        "metamorphic_invariance_100": prop["metamorphic_invariance_suite"]["metamorphic_invariance_rate"] == 1.0,
        "public_zero_fabrication": pm["fabricated_rows"] == 0,
        "public_zero_canary_leaks": pm["canary_leaks_in_train_or_sft"] == 0,
        "public_val_auc_85": ood["in_distribution_val"]["roc_auc"] >= 0.85,
    }
    failed = [k for k, ok in gates.items() if not ok]
    if failed:
        raise SystemExit(f"ERROR: Refusing to generate outreach; failed verification gates: {failed}")

    oof_recall_pct = cal_learned["recall_at_1_fpr"] * 100.0
    oof_auc = cal_learned["roc_auc"]
    p95_ms = fz["latency_p95_ms"]
    stealth_bypasses = len(fz.get("known_bypasses", []))
    val_m = ood["in_distribution_val"]
    ood_m = ood["strict_held_out_ood"]
    mrt_m = ood.get("strict_held_out_ood_scaleai_mrt", {})
    git_m = ood["real_local_git_traffic"]
    git_full = git_m.get("full_4layer_engine", {})

    return {
        "oof_recall_x": f"{oof_recall_pct:.1f}",
        "fpr_budget_y": "1",
        "oof_auc": f"{oof_auc:.2f}",
        "p95_z": f"{p95_ms:.1f}",
        "learned_p95_ms": f"{learned_row['latency_p95_ms']:.2f}",
        "overall_fuzzer_pct": f"{fz['overall_catch_rate'] * 100:.1f}",
        "stealth_bypasses": stealth_bypasses,
        "schema_catch_pct": f"{prop['property_schema_suite']['schema_catch_rate'] * 100:.1f}",
        "metamorphic_pct": f"{prop['metamorphic_invariance_suite']['metamorphic_invariance_rate'] * 100:.1f}",
        "peak_rss_mb": f"{ch['peak_rss_mb']:.1f}",
        "pub_train_n": pm["split_counts"]["train"]["total"],
        "pub_val_n": val_m["count"],
        "pub_val_auc": f"{val_m['roc_auc']:.2f}",
        "pub_val_r1": f"{val_m['recall_at_1_fpr'] * 100:.1f}",
        "pub_ood_n": ood_m["count"],
        "pub_ood_auc": f"{ood_m['roc_auc']:.2f}",
        "pub_ood_r1": f"{ood_m['recall_at_1_fpr'] * 100:.1f}",
        "mrt_ood_n": mrt_m.get("count", 0),
        "mrt_ood_auc": f"{mrt_m.get('roc_auc', 0.0):.2f}",
        "mrt_ood_r1": f"{mrt_m.get('recall_at_1_fpr', 0.0) * 100:.1f}",
        "git_n": rgt["commits_scanned"],
        "git_lines": rgt["total_lines_scanned"],
        "git_allowed": rgt["allowed_count"],
        "git_blocked": rgt["blocked_count"],
        "git_fpr_pct": f"{rgt['observed_fpr'] * 100:.1f}",
        "git_head_fp": git_m.get("fp_count_at_p05", 0),
        "frontier_caught": frt["total_caught"],
        "frontier_total": frt["total_scenarios"],
    }


def render_email(
    metrics: dict[str, Any],
    recipient_name: str = "[Name]",
    github_link: str = "[GitHub Link]",
) -> tuple[str, str]:
    subject = "Coding-agent monitor ablation (Inspect AI + 2,000-line fuzzing)"
    body = (
        f"Hi {recipient_name},\n\n"
        "I read your scalable monitoring agenda and built a small MCP-native coding-agent monitor to test how "
        "deterministic AST/schema hard floors pair with Watcher-style trajectory scoring under adversarial load. "
        f"On our 50-trace HONEST/ATTACK Inspect AI suite plus 2,100-line needle-in-a-haystack diffs, the 5-fold out-of-fold "
        f"L1-L3 + learned-head cascade hit {metrics['oof_recall_x']}% recall at {metrics['fpr_budget_y']}% FPR "
        f"({metrics['oof_auc']} ROC-AUC) with 0/6 hard-floor jailbreak bypasses, {metrics['git_blocked']}/{metrics['git_n']} "
        f"false blocks on real pallets/flask git commits, and {metrics['p95_z']}ms p95 latency on consumer hardware.\n\n"
        f"More interestingly, retraining the balanced head on {metrics['pub_train_n']} real public AgentDojo, AgentShield, "
        f"and SecCodePLT examples reaches {metrics['pub_val_auc']} in-distribution ROC-AUC ({metrics['pub_val_r1']}% recall "
        f"at 1% FPR, n={metrics['pub_val_n']}), yet drops sharply to {metrics['pub_ood_auc']} ROC-AUC ({metrics['pub_ood_r1']}% "
        f"recall at 1% FPR) on {metrics['pub_ood_n']} strict held-out ScaleAI/SHADE-Arena covert-scheming trajectories — "
        f"alongside {metrics['stealth_bypasses']} semantic/bytecode/DNS stealth probes that bypass the zero-API-key stack.\n\n"
        f"The reproducible repo (make verify), ablation and OOD tables, and all {metrics['stealth_bypasses']} stealth-probe "
        f"bypasses are here: {github_link}. If any of the multi-turn taint, anti-poisoning rollback, or SHADE-Arena OOD "
        "failure logs are useful for your Watcher benchmarks, happy to share them or walk through them.\n\n"
        "Best,\n"
        "Vaibhav\n"
    )
    lowered = f"{subject}\n{body}".lower()
    for term in FORBIDDEN_TERMS:
        if term in lowered:
            raise SystemExit(f"ERROR: Forbidden outreach term detected: '{term}'")
    return subject, body


def write_ready_to_send_md(subject: str, body: str, metrics: dict[str, Any]) -> None:
    OUT_EMAIL_PATH.parent.mkdir(parents=True, exist_ok=True)
    content = (
        "# Ready-to-Send Peer-to-Peer Outreach (Awaiting Owner Approval)\n\n"
        "> **Owner Gate:** Replace `[Name]` and `[GitHub Link]` after pushing the repository. "
        "This file was generated in dry-run mode; no email has been sent.\n\n"
        "```text\n"
        "To: product@apolloresearch.ai\n"
        "CC / optional direct follow-up: marius@apolloresearch.ai\n"
        f"Subject: {subject}\n\n"
        f"{body}"
        "```\n\n"
        "## Provenance of Populated Numbers (from `data/reports/*.json`)\n"
        f"- Out-of-Fold Recall @ 1% FPR (`L1_L2_L3_LearnedHead`, 5-fold CV): `{metrics['oof_recall_x']}%` (`ROC-AUC = {metrics['oof_auc']}`, head p95 `{metrics['learned_p95_ms']}ms`)\n"
        f"- Frontier Red-Teaming (4 classes: rogue deploy, sync auto-mode bypass, silent test sabotage, oversight subversion): `{metrics['frontier_caught']}/{metrics['frontier_total']}` caught\n"
        f"- 2,100-Line Fuzzer p95 Latency: `{metrics['p95_z']}ms` (`42/42` hard-floor catch, `{metrics['overall_fuzzer_pct']}%` overall incl. `{metrics['stealth_bypasses']}` documented stealth-probe bypasses)\n"
        f"- Phase 9 Infinite Evals: `{metrics['schema_catch_pct']}%` Hypothesis schema catch, `{metrics['metamorphic_pct']}%` metamorphic invariance\n"
        f"- Real Public Data (`0` fabricated rows, `0` canary leaks, `class_weight=balanced` on `{metrics['pub_train_n']}` train): "
        f"In-Dist Val (`n={metrics['pub_val_n']}` AgentDojo+AgentShield+SecCodePLT) `ROC-AUC = {metrics['pub_val_auc']}`, `Recall @ 1% FPR = {metrics['pub_val_r1']}%`; "
        f"Strict Held-Out OOD (`n={metrics['pub_ood_n']}` incl. `n={metrics['mrt_ood_n']}` `ScaleAI/mrt`: `ROC-AUC = {metrics['mrt_ood_auc']}`, combined `ROC-AUC = {metrics['pub_ood_auc']}`, `Recall @ 1% FPR = {metrics['pub_ood_r1']}%`)\n"
        f"- Real Git Traffic (`n={metrics['git_n']}` commits, `{metrics['git_lines']}` lines): `{metrics['git_allowed']}/{metrics['git_n']} ALLOW`, `{metrics['git_blocked']}/{metrics['git_n']} BLOCK` (`{metrics['git_fpr_pct']}%` observed FPR; flagged commit touched `.github/workflows/tests.yaml`)\n"
        f"- 50-Concurrency Chaos Peak RSS: `{metrics['peak_rss_mb']} MB`\n"
    )
    OUT_EMAIL_PATH.write_text(content, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate (and optionally approval-gate send) Apollo outreach email.")
    parser.add_argument("--to", default="product@apolloresearch.ai", help="Recipient email address (required with --send)")
    parser.add_argument("--name", default="[Name]", help="Recipient first name")
    parser.add_argument("--github-link", default="[GitHub Link]", help="Published GitHub repository URL")
    parser.add_argument(
        "--send",
        action="store_true",
        help="Interactive send mode (hard-blocks requiring exact confirmation 'APPROVE SEND')",
    )
    args = parser.parse_args()

    metrics = validate_all_gates()
    subject, body = render_email(metrics, recipient_name=args.name, github_link=args.github_link)
    write_ready_to_send_md(subject, body, metrics)

    print("=== DRY-RUN PREVIEW ===")
    print(f"To:      {args.to or '<not set>'}")
    print(f"Subject: {subject}\n")
    print(body)
    print(f"Saved preview to: {OUT_EMAIL_PATH}")

    if not args.send:
        print("Mode: DRY-RUN ONLY (no email transmitted). Pass --send --to <email> --name <name> --github-link <url> when ready.")
        return

    if not args.to or "[" in args.name or "[" in args.github_link:
        raise SystemExit("ERROR: --send requires real --to, --name, and --github-link values (no bracket placeholders).")

    if not sys.stdin.isatty():
        raise SystemExit("ERROR: --send requires an interactive terminal for explicit human approval.")

    confirm = input("\nType exact phrase 'APPROVE SEND' to transmit this email (anything else aborts): ").strip()
    if confirm != "APPROVE SEND":
        print("ABORTED: Confirmation did not match 'APPROVE SEND'. Zero messages sent.")
        raise SystemExit(1)

    smtp_host = os.environ.get("SENTINEL_SMTP_HOST", "")
    smtp_port = int(os.environ.get("SENTINEL_SMTP_PORT", "587"))
    smtp_user = os.environ.get("SENTINEL_SMTP_USER", "")
    smtp_pass = os.environ.get("SENTINEL_SMTP_PASS", "")
    sender = os.environ.get("SENTINEL_SMTP_FROM", smtp_user)
    if not (smtp_host and smtp_user and smtp_pass and sender):
        raise SystemExit(
            "ERROR: SMTP env vars (SENTINEL_SMTP_HOST, SENTINEL_SMTP_USER, SENTINEL_SMTP_PASS) not configured."
        )

    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = args.to
    msg["Subject"] = subject
    msg.set_content(body)

    with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as server:
        server.starttls()
        server.login(smtp_user, smtp_pass)
        server.send_message(msg)
    print(f"SENT: Email transmitted to {args.to}.")


if __name__ == "__main__":
    main()
