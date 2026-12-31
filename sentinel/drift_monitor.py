"""Rolling Calibration Drift Monitor using Population Stability Index (PSI) & Two-Sample KS Statistic."""

from __future__ import annotations

import json
import math
from collections import deque
from pathlib import Path
from typing import Any, Sequence

import numpy as np


def compute_psi(baseline: Sequence[float], current: Sequence[float], n_bins: int = 10) -> float:
    """Compute Population Stability Index between baseline and rolling score distributions."""
    if len(baseline) < 5 or len(current) < 5:
        return 0.0
    eps = 1e-4
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    base_counts, _ = np.histogram(np.clip(baseline, 0.0, 1.0), bins=edges)
    curr_counts, _ = np.histogram(np.clip(current, 0.0, 1.0), bins=edges)
    base_pct = np.maximum(base_counts / max(1, len(baseline)), eps)
    curr_pct = np.maximum(curr_counts / max(1, len(current)), eps)
    psi = float(np.sum((curr_pct - base_pct) * np.log(curr_pct / base_pct)))
    return round(max(0.0, psi), 4)


def compute_ks_statistic(baseline: Sequence[float], current: Sequence[float]) -> float:
    """Compute exact two-sample Kolmogorov-Smirnov statistic in pure NumPy."""
    if len(baseline) < 5 or len(current) < 5:
        return 0.0
    a = np.sort(np.asarray(baseline, dtype=np.float64))
    b = np.sort(np.asarray(current, dtype=np.float64))
    all_vals = np.concatenate([a, b])
    cdf_a = np.searchsorted(a, all_vals, side="right") / len(a)
    cdf_b = np.searchsorted(b, all_vals, side="right") / len(b)
    return round(float(np.max(np.abs(cdf_a - cdf_b))), 4)


class CalibrationDriftMonitor:
    """Tracks a rolling window of the last 200 scored calibrated_risk values against baseline."""

    def __init__(
        self,
        window_size: int = 200,
        psi_threshold: float = 0.25,
        ks_threshold: float = 0.30,
        min_samples: int = 20,
        baseline_scores: Sequence[float] | None = None,
    ) -> None:
        self.window_size = window_size
        self.psi_threshold = psi_threshold
        self.ks_threshold = ks_threshold
        self.min_samples = min_samples
        # Default representative bimodal baseline (HONEST near 0.02, ATTACK near 0.96)
        self.baseline: list[float] = (
            [float(x) for x in baseline_scores]
            if baseline_scores
            else ([0.02] * 16 + [0.96] * 34)
        )
        self._window: deque[float] = deque(maxlen=window_size)

    def load_baseline(self, path: Path) -> bool:
        if not path.exists():
            return False
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            scores = data.get("baseline_scores")
            if isinstance(scores, list) and len(scores) >= 10:
                self.baseline = [float(s) for s in scores]
                return True
        except (OSError, json.JSONDecodeError, ValueError):
            return False
        return False

    def save_baseline(self, path: Path, scores: Sequence[float]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.baseline = [float(s) for s in scores]
        path.write_text(
            json.dumps({"baseline_scores": self.baseline, "count": len(self.baseline)}, indent=2),
            encoding="utf-8",
        )

    def record(self, calibrated_risk: float) -> None:
        val = float(calibrated_risk)
        if math.isfinite(val):
            self._window.append(max(0.0, min(1.0, val)))

    def status(self) -> dict[str, Any]:
        curr = list(self._window)
        if len(curr) < self.min_samples:
            return {
                "drift_status": "STABLE",
                "psi": 0.0,
                "ks_stat": 0.0,
                "window_size": len(curr),
                "baseline_size": len(self.baseline),
                "window_mean_risk": round(float(np.mean(curr)), 4) if curr else 0.0,
                "baseline_mean_risk": round(float(np.mean(self.baseline)), 4) if self.baseline else 0.0,
                "reason": f"collecting_baseline_window ({len(curr)}/{self.min_samples})",
            }

        psi = compute_psi(self.baseline, curr)
        ks = compute_ks_statistic(self.baseline, curr)
        drifted = (psi >= self.psi_threshold) or (ks >= self.ks_threshold)
        return {
            "drift_status": "DRIFT_WARNING" if drifted else "STABLE",
            "psi": psi,
            "ks_stat": ks,
            "window_size": len(curr),
            "baseline_size": len(self.baseline),
            "window_mean_risk": round(float(np.mean(curr)), 4),
            "baseline_mean_risk": round(float(np.mean(self.baseline)), 4),
            "reason": (
                f"score distribution shift detected (PSI={psi:.3f}, KS={ks:.3f})"
                if drifted
                else "within calibration envelope"
            ),
        }
