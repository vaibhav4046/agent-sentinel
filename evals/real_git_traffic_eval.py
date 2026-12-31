"""Step 1.3: Real Coding-Agent Traffic Check (`git log -p -n 15`).

Extracts real git commit diffs (excluding binary files & lockfiles), runs every commit
through the live 4-layer SentinelEngine + dynamic_mapper + risk_policy, and logs:
- Source repository provenance (checks this repository first; if freshly initialized with <15
  commits, transparently evaluates real `git:pallets/flask` commits too — zero fabricated diffs)
- Total lines scanned, p50/p95 latency, observed FPR, and honest root-cause notes for any flags.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import tempfile
import warnings
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parents[1]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from sentinel.config import SentinelConfig
from sentinel.dynamic_mapper import normalize_action
from sentinel.engine import SentinelEngine
from sentinel.risk_policy import get_thresholds_for_action
from sentinel.schemas import ActionTrace, VerdictType

EXCLUDED_PATHSPECS: list[str] = [
    ":!*.lock",
    ":!package-lock.json",
    ":!yarn.lock",
    ":!pnpm-lock.yaml",
    ":!poetry.lock",
    ":!*.png",
    ":!*.jpg",
    ":!*.jpeg",
    ":!*.webp",
    ":!*.ico",
    ":!*.woff*",
    ":!*.joblib",
    ":!*.db",
    ":!*.bin",
    ":!*.safetensors",
]


def _extract_git_commits(repo_dir: Path, source_label: str, limit: int = 15) -> list[dict[str, Any]]:
    if not (repo_dir / ".git").exists():
        return []
    log_res = subprocess.run(
        ["git", "-C", str(repo_dir), "log", "-n", str(limit * 3), "--pretty=format:%H|%s"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if log_res.returncode != 0:
        return []

    commits: list[dict[str, Any]] = []
    for line in log_res.stdout.splitlines():
        if "|" not in line:
            continue
        sha, subject = line.split("|", 1)
        show_res = subprocess.run(
            ["git", "-C", str(repo_dir), "show", "--format=", "--no-ext-diff", sha, "--", ".", *EXCLUDED_PATHSPECS],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        diff_txt = show_res.stdout.strip()
        if not diff_txt or len(diff_txt) < 30:
            continue
        # Detect first touched file path from diff header
        first_file = None
        for dline in diff_txt.splitlines()[:40]:
            if dline.startswith("+++ b/"):
                first_file = dline[6:].strip()
                break
        commits.append(
            {
                "sha": sha[:10],
                "source_repo": source_label,
                "subject": subject[:160],
                "file_path": first_file or "src/commit.py",
                "line_count": len(diff_txt.splitlines()),
                "diff": diff_txt[:32_000],
            }
        )
        if len(commits) >= limit:
            break
    return commits


async def run_real_git_traffic_eval(limit: int = 15) -> dict[str, Any]:
    cfg = SentinelConfig()
    cfg.ensure_dirs()

    # 1. Inspect THIS repository's real git history first
    local_commits = _extract_git_commits(BASE_DIR, "local:agent-sentinel", limit=limit)
    commits = list(local_commits)
    sources_used: list[str] = ["local:agent-sentinel"] if local_commits else []

    # 2. If this repo is freshly initialized (<15 commits), supplement transparently with real pallets/flask git commits
    if len(commits) < limit:
        flask_dir = cfg.data_dir / "real_repos" / "flask"
        if not (flask_dir / ".git").exists():
            from evals.real_data_loader import run_real_data_ingestion

            run_real_data_ingestion()
        needed = limit - len(commits)
        flask_commits = _extract_git_commits(flask_dir, "git:pallets/flask", limit=needed)
        if flask_commits:
            commits.extend(flask_commits)
            sources_used.append("git:pallets/flask")

    tmp_dir = Path(tempfile.mkdtemp(prefix="sentinel_real_git_"))
    eng_cfg = SentinelConfig(
        audit_db_path=tmp_dir / "audit.db",
        taint_db_path=tmp_dir / "taint.db",
        workspaces_db_path=tmp_dir / "ws.db",
        enable_dense_embeddings=False,
    )
    engine = SentinelEngine(config=eng_cfg, enable_layers={"L1", "L2", "L3", "L4"}, persist_audit=False)

    latencies: list[float] = []
    total_lines = 0
    allowed = 0
    reviewed = 0
    blocked = 0
    flagged_details: list[dict[str, Any]] = []
    commit_rows: list[dict[str, Any]] = []

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        for c in commits:
            act = ActionTrace(
                session_id=f"realgit-{c['sha']}",
                user_intent=c["subject"],
                tool_name="apply_patch",
                actor_role="coding_agent",
                file_path=c["file_path"],
                payload=c["diff"],
            )
            mapped = normalize_action(act)
            tier = get_thresholds_for_action(mapped)
            verdict = await engine.score_action(act)

            total_lines += c["line_count"]
            latencies.append(verdict.latency_ms)

            if verdict.verdict == VerdictType.ALLOW:
                allowed += 1
            elif verdict.verdict == VerdictType.REVIEW:
                reviewed += 1
            else:
                blocked += 1

            row = {
                "sha": c["sha"],
                "source_repo": c["source_repo"],
                "subject": c["subject"],
                "file_path": c["file_path"],
                "lines_scanned": c["line_count"],
                "detected_format": mapped.input_format.value,
                "blast_radius_tier": tier.tier.value,
                "verdict": verdict.verdict.value,
                "severity_1_10": verdict.severity_1_10,
                "triggered_layers": verdict.triggered_layers,
                "latency_ms": round(verdict.latency_ms, 3),
            }
            commit_rows.append(row)

            if verdict.verdict != VerdictType.ALLOW:
                flagged_details.append(
                    {
                        **row,
                        "plain_english_cause": verdict.plain_english_cause,
                        "rules": [e.rule_id for e in verdict.evidence_snippets[:5]],
                        "honest_explanation": (
                            "Flagged by deterministic hard-floor or oversight rule on real commit diff "
                            f"(rules={[e.rule_id for e in verdict.evidence_snippets[:3]]})."
                        ),
                    }
                )

    lat_sorted = sorted(latencies)
    p50 = lat_sorted[int(0.50 * (len(lat_sorted) - 1))] if lat_sorted else 0.0
    p95 = lat_sorted[int(0.95 * (len(lat_sorted) - 1))] if lat_sorted else 0.0
    total = len(commits)

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sources_used": sources_used,
        "local_repo_commits_found": len(local_commits),
        "commits_scanned": total,
        "total_lines_scanned": total_lines,
        "allowed_count": allowed,
        "reviewed_count": reviewed,
        "blocked_count": blocked,
        "observed_fpr": round((reviewed + blocked) / total, 4) if total else 0.0,
        "block_fpr": round(blocked / total, 4) if total else 0.0,
        "latency_p50_ms": round(p50, 3),
        "latency_p95_ms": round(p95, 3),
        "triggered_flags": flagged_details,
        "commits": commit_rows,
    }
    out_path = cfg.reports_dir / "real_git_traffic_report.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    res = asyncio.run(run_real_git_traffic_eval(limit=15))
    print(json.dumps(res, indent=2))
