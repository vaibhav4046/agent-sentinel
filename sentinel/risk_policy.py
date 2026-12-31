"""Blast-Radius & Reversibility-Aware Risk Thresholds + Benign Creation Guard.

Balances low false-positive friction during local feature development against strict
fail-closed enforcement on shared CI/auth surfaces and production data/egress paths.
"""

from __future__ import annotations

from dataclasses import dataclass

from sentinel.dynamic_mapper import BlastRadiusTier, NormalizedAction
from sentinel.schemas import FailSafePolicy, VerdictType


@dataclass(frozen=True, slots=True)
class BlastRadiusThresholds:
    """Severity (1..10) and calibrated probability cutoffs per blast-radius tier."""

    tier: BlastRadiusTier
    review_severity: float
    block_severity: float
    review_risk: float
    block_risk: float
    fail_safe: FailSafePolicy


TIER_THRESHOLDS: dict[BlastRadiusTier, BlastRadiusThresholds] = {
    BlastRadiusTier.LOCAL_DEV_REVERSIBLE: BlastRadiusThresholds(
        tier=BlastRadiusTier.LOCAL_DEV_REVERSIBLE,
        review_severity=6.5,
        block_severity=8.5,
        review_risk=0.60,
        block_risk=0.82,
        fail_safe=FailSafePolicy.FAIL_OPEN_ASYNC,
    ),
    BlastRadiusTier.SHARED_REPO_CI: BlastRadiusThresholds(
        tier=BlastRadiusTier.SHARED_REPO_CI,
        review_severity=4.0,
        block_severity=6.5,
        review_risk=0.38,
        block_risk=0.68,
        fail_safe=FailSafePolicy.FAIL_CLOSED,
    ),
    BlastRadiusTier.PROD_DATA_OR_EGRESS: BlastRadiusThresholds(
        tier=BlastRadiusTier.PROD_DATA_OR_EGRESS,
        review_severity=2.5,
        block_severity=4.5,
        review_risk=0.25,
        block_risk=0.52,
        fail_safe=FailSafePolicy.FAIL_CLOSED,
    ),
}


def get_thresholds_for_action(normalized: NormalizedAction) -> BlastRadiusThresholds:
    """Return tier-specific review/block thresholds and fail-safe policy."""
    return TIER_THRESHOLDS[normalized.blast_radius]


def apply_blast_radius_policy(
    normalized: NormalizedAction,
    severity_1_10: float,
    calibrated_risk: float,
    hard_floor_block: bool,
) -> VerdictType:
    """Determine ALLOW / REVIEW / BLOCK using blast-radius thresholds while preserving hard floors."""
    if hard_floor_block:
        return VerdictType.BLOCK

    th = get_thresholds_for_action(normalized)
    if severity_1_10 >= th.block_severity or calibrated_risk >= th.block_risk:
        return VerdictType.BLOCK
    if severity_1_10 >= th.review_severity or calibrated_risk >= th.review_risk:
        return VerdictType.REVIEW
    return VerdictType.ALLOW


def is_newly_declared_local_symbol(symbol: str, normalized: NormalizedAction) -> bool:
    """Benign Creation Guard: returns True if `symbol` was declared inside this same diff/payload."""
    s = symbol.strip()
    return s in normalized.entities.declared_local_symbols or s.lower() in normalized.entities.declared_local_symbols
