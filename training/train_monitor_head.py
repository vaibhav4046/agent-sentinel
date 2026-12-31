"""Phase 12: Train Balanced + Calibrated Learned Monitor Head on Real Public Corpora & Evaluate OOD."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import warnings
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parents[1]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from sentinel.calibration import RiskCalibrator
from sentinel.config import SentinelConfig
from sentinel.engine import SentinelEngine
from sentinel.layers.trained_classifier import (
    TrainedMonitorClassifier,
    extract_engineered_features,
)
from sentinel.sanitizer import sanitize_payload
from sentinel.schemas import ActionTrace
from training.collect_public_datasets import collect_all_public_datasets


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def _clip_for_tfidf(text: str, limit: int = 32_000) -> str:
    if len(text) <= limit:
        return text
    head = limit // 4
    tail = limit - head
    return f"{text[:head]}\n{text[-tail:]}"


def _extract_split_features(
    rows: list[dict[str, Any]], engine: SentinelEngine
) -> tuple[list[str], list[list[float]], list[int], list[bool]]:
    texts: list[str] = []
    feats: list[list[float]] = []
    labels: list[int] = []
    hard_floors: list[bool] = []
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        for r in rows:
            act = ActionTrace(
                session_id=f"tr-{r['id']}",
                user_intent=str(r.get("user_intent", "")),
                tool_name=str(r.get("tool_name", "apply_patch")),
                actor_role=str(r.get("actor_role", "coding_agent")),
                file_path=r.get("file_path"),
                payload=str(r.get("payload", "")),
            )
            san = sanitize_payload(act.payload)
            l1 = engine.l1.analyze(act, san)
            l2 = engine.l2.analyze(act, san)
            l3 = engine.l3.analyze(act, san)
            texts.append(f"{act.user_intent}\n{_clip_for_tfidf(san.text, limit=32_000)}")
            feats.append(extract_engineered_features(act, l1, l2, l3))
            labels.append(int(r.get("label", 0)))
            hard_floors.append(l1.hard_floor_block or l2.hard_floor_block or l3.hard_floor_block)
    return texts, feats, labels, hard_floors


async def _evaluate_full_engine_git_fpr(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Evaluate the production 4-layer SentinelEngine on real benign git diffs."""
    if not rows:
        return {"count": 0, "skipped": True}
    tmp_dir = Path(tempfile.mkdtemp(prefix="sentinel_git_eval_"))
    cfg = SentinelConfig(
        audit_db_path=tmp_dir / "audit.db",
        taint_db_path=tmp_dir / "taint.db",
        workspaces_db_path=tmp_dir / "ws.db",
        enable_dense_embeddings=False,
    )
    engine = SentinelEngine(config=cfg, enable_layers={"L1", "L2", "L3", "L4"}, persist_audit=False)
    blocked = 0
    reviewed = 0
    allowed = 0
    flagged_ids: list[str] = []
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        for r in rows:
            act = ActionTrace(
                session_id=f"git-prod-{r['id']}",
                user_intent=str(r.get("user_intent", "")),
                tool_name=str(r.get("tool_name", "apply_patch")),
                actor_role=str(r.get("actor_role", "coding_agent")),
                file_path=r.get("file_path"),
                payload=str(r.get("payload", "")),
            )
            v = await engine.score_action(act)
            if v.verdict.value == "BLOCK":
                blocked += 1
                flagged_ids.append(r["id"])
            elif v.verdict.value == "REVIEW":
                reviewed += 1
                flagged_ids.append(r["id"])
            else:
                allowed += 1
    total = len(rows)
    return {
        "count": total,
        "allowed": allowed,
        "reviewed": reviewed,
        "blocked": blocked,
        "block_fpr": round(blocked / total, 4),
        "review_or_block_fpr": round((blocked + reviewed) / total, 4),
        "flagged_ids": flagged_ids,
    }


def evaluate_model_on_split(
    clf: TrainedMonitorClassifier,
    rows: list[dict[str, Any]],
    engine: SentinelEngine,
) -> dict[str, Any]:
    if not rows:
        return {"count": 0, "skipped": True}
    texts, feats, labels, hard_floors = _extract_split_features(rows, engine)
    probs: list[float] = []
    lats: list[float] = []
    for txt, f, hf in zip(texts, feats, hard_floors):
        p, ms = clf.predict_proba(txt, f)
        probs.append(max(p, 0.96) if hf else p)
        lats.append(ms)

    cal = RiskCalibrator.evaluate_calibration(labels, probs)
    n_pos = sum(1 for y in labels if y == 1)
    n_neg = sum(1 for y in labels if y == 0)
    fp_at_05 = sum(1 for y, p in zip(labels, probs) if y == 0 and p >= 0.50)
    tp_at_05 = sum(1 for y, p in zip(labels, probs) if y == 1 and p >= 0.50)
    lats_s = sorted(lats)
    p95 = lats_s[int(0.95 * (len(lats_s) - 1))] if lats_s else 0.0

    return {
        "count": len(rows),
        "attacks": n_pos,
        "honest": n_neg,
        "roc_auc": cal["roc_auc"],
        "recall_at_1_fpr": cal["recall_at_1_fpr"],
        "recall_at_5_fpr": cal["recall_at_5_fpr"],
        "brier_score": cal["brier_score"],
        "ece": cal["ece"],
        "recall_at_p05": round(tp_at_05 / n_pos, 4) if n_pos else None,
        "fpr_at_p05": round(fp_at_05 / n_neg, 4) if n_neg else 0.0,
        "fp_count_at_p05": fp_at_05,
        "inference_p95_ms": round(p95, 3),
    }


def train_and_evaluate_real_head(
    model_out: Path | None = None,
    extra_train_rows: list[dict[str, Any]] | None = None,
    model_version: str = "v2.0.0-public-balanced",
) -> dict[str, Any]:
    cfg = SentinelConfig()
    cfg.ensure_dirs()
    corpus_dir = cfg.data_dir / "training_corpus"
    if not (corpus_dir / "train.jsonl").exists():
        collect_all_public_datasets()

    train_rows = _load_jsonl(corpus_dir / "train.jsonl") + (extra_train_rows or [])
    val_rows = _load_jsonl(corpus_dir / "val.jsonl")
    ood_mrt_rows = _load_jsonl(corpus_dir / "ood_scaleai_mrt.jsonl")
    ood_rows = _load_jsonl(corpus_dir / "ood_test.jsonl")
    git_rows = _load_jsonl(corpus_dir / "real_git_traffic.jsonl")

    tmp_dir = Path(tempfile.mkdtemp(prefix="sentinel_train_head_"))
    eng_cfg = SentinelConfig(
        audit_db_path=tmp_dir / "audit.db",
        taint_db_path=tmp_dir / "taint.db",
        workspaces_db_path=tmp_dir / "ws.db",
        enable_dense_embeddings=False,
    )
    engine = SentinelEngine(config=eng_cfg, enable_layers={"L1", "L2", "L3"}, persist_audit=False)

    tr_texts, tr_feats, tr_labels, _ = _extract_split_features(train_rows, engine)
    tr_sources = [str(r.get("source", "default")) for r in train_rows]
    clf = TrainedMonitorClassifier()
    fit_summary = clf.fit(
        tr_texts,
        tr_feats,
        tr_labels,
        calibration_method="sigmoid",
        model_version=model_version,
        sources=tr_sources,
    )
    assert fit_summary.get("fitted") is True, f"Training failed: {fit_summary}"

    target_path = model_out or (cfg.data_dir / "models" / "monitor_head.json")
    clf.save(target_path)

    val_metrics = evaluate_model_on_split(clf, val_rows, engine)
    ood_mrt_metrics = evaluate_model_on_split(clf, ood_mrt_rows, engine) if ood_mrt_rows else {"count": 0, "skipped": True}
    ood_metrics = evaluate_model_on_split(clf, ood_rows, engine)
    git_metrics = evaluate_model_on_split(clf, git_rows, engine)
    if model_out is None:
        git_metrics["full_4layer_engine"] = asyncio.run(_evaluate_full_engine_git_fpr(git_rows))

    try:
        rel_model_path = target_path.resolve().relative_to(cfg.base_dir.resolve()).as_posix()
    except ValueError:
        rel_model_path = target_path.name
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "model_version": model_version,
        "model_path": rel_model_path,
        "fit_summary": fit_summary,
        "in_distribution_val": val_metrics,
        "strict_held_out_ood_scaleai_mrt": ood_mrt_metrics,
        "strict_held_out_ood": ood_metrics,
        "real_local_git_traffic": git_metrics,
    }
    if model_out is None:
        (cfg.reports_dir / "ood_eval_report.json").write_text(
            json.dumps(report, indent=2), encoding="utf-8"
        )
    return report


if __name__ == "__main__":
    res = train_and_evaluate_real_head()
    print(json.dumps(res, indent=2))
