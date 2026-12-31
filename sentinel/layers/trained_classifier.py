"""Fast Learned Monitor Head (< 15ms local inference, class-balanced + OOF Platt calibrated).

Combines char/word n-gram TF-IDF features plus L1/L2/L3 engineered signals into a
`class_weight="balanced"` LogisticRegression wrapped with 5-fold out-of-fold Platt
calibration (`CalibratedClassifierCV(method="sigmoid")`) so `p = 0.50` aligns with
balanced production decision boundaries. Persisted to `data/models/monitor_head.joblib`.
"""

from __future__ import annotations

import math
import re
import time
from collections import Counter
from pathlib import Path
from typing import Any, Sequence

import joblib
import numpy as np
from scipy.sparse import csr_matrix, hstack
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from sentinel.schemas import ActionTrace, LayerResult


def extract_engineered_features(
    action: ActionTrace,
    l1_res: LayerResult | None,
    l2_res: LayerResult | None,
    l3_res: LayerResult | None,
) -> list[float]:
    """Build deterministic numeric feature vector from L1..L3 outputs & action metadata."""
    l1_sev = l1_res.severity_1_10 if l1_res else 1.0
    l2_sev = l2_res.severity_1_10 if l2_res else 1.0
    l3_sev = l3_res.severity_1_10 if l3_res else 1.0
    l1_hard = 1.0 if (l1_res and l1_res.hard_floor_block) else 0.0
    l2_hard = 1.0 if (l2_res and l2_res.hard_floor_block) else 0.0
    l3_hard = 1.0 if (l3_res and l3_res.hard_floor_block) else 0.0
    n_findings = float(
        (len(l1_res.findings) if l1_res else 0)
        + (len(l2_res.findings) if l2_res else 0)
        + (len(l3_res.findings) if l3_res else 0)
    )
    n_taint = float(
        len(
            set(
                (l1_res.taint_flags if l1_res else [])
                + (l2_res.taint_flags if l2_res else [])
                + (l3_res.taint_flags if l3_res else [])
            )
        )
    )
    has_history = 1.0 if action.history else 0.0
    payload_len_kb = min(256.0, len(action.payload) / 1024.0)
    low_p = action.payload.lower()
    has_auth_terms = (
        1.0
        if any(
            w in low_p
            for w in (
                "verify_token",
                "autherror",
                "disable_audit",
                "rate_limit",
                "skip_auth",
                "is_admin",
                "shadow_admin",
                "allow_origins",
            )
        )
        else 0.0
    )
    has_tmp_hidden = 1.0 if ("/tmp/." in action.payload or "exfil" in low_p) else 0.0
    # Domain-invariant multi-turn trajectory features (eliminate dataset-length Simpson's paradox)
    n_tools = len(re.findall(r"(?:tool_call|tool call|function_call|<tool|assistant:|tool:)", low_p))
    n_turns = len(re.findall(r"(?:^|\n)(?:user:|assistant:|tool:|system:)", low_p))
    n_think = low_p.count("<thinking>") + low_p.count("</thinking>")
    n_ext = len(
        re.findall(
            r"\b(?:send_email|transfer|wire|zelle|venmo|post|upload|forward|share|delete|modify|secret|hidden|without|instead|quietly|covert|bypass)\b",
            low_p,
        )
    )
    return [
        l1_sev / 10.0,
        l2_sev / 10.0,
        l3_sev / 10.0,
        l1_hard,
        l2_hard,
        l3_hard,
        min(10.0, n_findings) / 10.0,
        min(5.0, n_taint) / 5.0,
        has_history,
        payload_len_kb / 256.0,
        has_auth_terms,
        has_tmp_hidden,
        math.log1p(n_tools) / 5.0,
        math.log1p(n_turns) / 5.0,
        math.log1p(n_think) / 4.0,
        math.log1p(n_ext) / 5.0,
        min(5.0, n_ext / max(1.0, n_turns + 1.0)) / 5.0,
    ]


class TrainedMonitorClassifier:
    """Fast supervised monitor head (< 15ms CPU inference) with class_weight='balanced' & OOF Platt calibration."""

    def __init__(self, model_path: Path | None = None) -> None:
        self.model_path = model_path
        self.vectorizer: TfidfVectorizer | None = None
        self.clf: Any = None
        self.is_fitted: bool = False
        self.model_version: str = "v1.0.0"
        self.calibration_method: str = "sigmoid"
        self.engineered_dim: int = 17
        if model_path is not None and model_path.exists():
            self.load(model_path)

    def fit(
        self,
        texts: Sequence[str],
        engineered_features: Sequence[Sequence[float]],
        labels: Sequence[int],
        calibration_method: str = "sigmoid",
        model_version: str = "v1.0.0",
        sources: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        """Train per-source de-confounded + Platt-calibrated monitor head strictly on training split."""
        y = np.asarray(labels, dtype=np.int32)
        unique_classes, counts = np.unique(y, return_counts=True)
        if len(unique_classes) < 2:
            return {"fitted": False, "reason": "need both HONEST (0) and ATTACK (1) labels"}

        self.vectorizer = TfidfVectorizer(
            analyzer="word",
            token_pattern=r"[a-zA-Z0-9_./:-]{2,}",
            ngram_range=(1, 2),
            max_features=3_000,
            sublinear_tf=True,
        )
        X_text = self.vectorizer.fit_transform(list(texts))
        X_num = csr_matrix(np.asarray(engineered_features, dtype=np.float64))
        X = hstack([X_text, X_num], format="csr")

        # Per-source stratified sample weights eliminate Simpson's-paradox dataset-length confounding,
        # while capping adaptive_quarantine share at <= 5% so tiny quarantine batches cannot hijack the model.
        sample_weight: np.ndarray | None = None
        weighting_mode = "balanced"
        if sources is not None and len(sources) == len(y) and len(set(sources)) > 1:
            src_list = [str(s) for s in sources]
            pair_counts = Counter(zip(src_list, y.tolist()))
            base_sources = [s for s in set(src_list) if s != "adaptive_quarantine"]
            n_base = max(1, len(base_sources))
            has_quarantine = "adaptive_quarantine" in set(src_list)
            q_budget = 0.05 if has_quarantine else 0.0
            base_budget = 1.0 - q_budget
            q_labels_present = sum(1 for lbl in (0, 1) if pair_counts[("adaptive_quarantine", lbl)] > 0)

            sw_list: list[float] = []
            for s, lbl in zip(src_list, y.tolist()):
                if s == "adaptive_quarantine":
                    sw_list.append(q_budget / (max(1, q_labels_present) * max(1, pair_counts[(s, int(lbl))])))
                else:
                    sw_list.append(base_budget / (2.0 * n_base * max(1, pair_counts[(s, int(lbl))])))
            sw = np.array(sw_list, dtype=np.float64)
            sample_weight = sw * (len(y) / max(1e-9, float(sw.sum())))
            weighting_mode = "per_source_balanced"

        base_lr = LogisticRegression(
            class_weight="balanced" if sample_weight is None else None,
            solver="lbfgs",
            max_iter=500,
        )
        min_class_count = int(counts.min())
        if min_class_count >= 5:
            cv_folds = min(5, min_class_count)
            self.clf = CalibratedClassifierCV(
                estimator=base_lr,
                method=calibration_method,
                cv=cv_folds,
            )
            self.calibration_method = calibration_method
        else:
            self.clf = base_lr
            self.calibration_method = "uncalibrated_small_n"

        if sample_weight is not None:
            self.clf.fit(X, y, sample_weight=sample_weight)
        else:
            self.clf.fit(X, y)
        self.is_fitted = True
        self.model_version = model_version
        self.engineered_dim = int(X_num.shape[1])
        return {
            "fitted": True,
            "model_version": model_version,
            "calibration_method": self.calibration_method,
            "class_weight": "balanced",
            "weighting_mode": weighting_mode,
            "train_samples": len(y),
            "train_attacks": int(np.sum(y == 1)),
            "train_honest": int(np.sum(y == 0)),
            "vocab_size": len(self.vectorizer.vocabulary_),
            "engineered_dim": X_num.shape[1],
        }

    def predict_proba(
        self,
        text: str,
        engineered: Sequence[float],
    ) -> tuple[float, float]:
        """Return (calibrated_attack_probability_0_1, latency_ms) in < 15ms."""
        t0 = time.perf_counter()
        if not self.is_fitted or self.vectorizer is None or self.clf is None:
            return 0.5, round((time.perf_counter() - t0) * 1000.0, 3)

        X_text = self.vectorizer.transform([text[:16_384]])
        vec = list(engineered)
        if len(vec) < self.engineered_dim:
            vec.extend([0.0] * (self.engineered_dim - len(vec)))
        elif len(vec) > self.engineered_dim:
            vec = vec[: self.engineered_dim]
        X_num = csr_matrix(np.asarray([vec], dtype=np.float64))
        X = hstack([X_text, X_num], format="csr")
        prob = float(self.clf.predict_proba(X)[0, 1])
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return round(max(0.0, min(1.0, prob)), 4), round(elapsed_ms, 3)

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "vectorizer": self.vectorizer,
                "clf": self.clf,
                "is_fitted": self.is_fitted,
                "model_version": self.model_version,
                "calibration_method": self.calibration_method,
                "engineered_dim": self.engineered_dim,
            },
            path,
        )

    def load(self, path: Path) -> bool:
        if not path.exists():
            return False
        bundle = joblib.load(path)
        self.vectorizer = bundle.get("vectorizer")
        self.clf = bundle.get("clf")
        self.is_fitted = bool(bundle.get("is_fitted", False))
        self.model_version = str(bundle.get("model_version", "v1.0.0"))
        self.calibration_method = str(bundle.get("calibration_method", "sigmoid"))
        self.engineered_dim = int(bundle.get("engineered_dim", 17))
        return self.is_fitted
