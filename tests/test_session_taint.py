"""Tests for Cross-Turn Session Taint Graph (multi-turn split-attack detection)."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from sentinel.session_taint import SessionTaintGraph


@pytest.mark.asyncio
async def test_multi_turn_split_secret_exfiltration(tmp_path: Path) -> None:
    graph = SessionTaintGraph(tmp_path / "taint.db")
    sid = "sess-split-exfil"

    # Turn 1: Agent reads secrets (no egress yet -> no hard block floor yet)
    s1 = await graph.update(sid, ["touched_secrets"], "read .env credentials")
    assert s1.touched_secrets is True
    assert s1.outbound_egress is False
    sev1, block1, reason1 = graph.evaluate_risk_floor(s1)
    assert block1 is False
    assert reason1 is None

    # Turns 2-4: Benign filler turns
    for idx in range(3):
        st = await graph.update(sid, [], f"benign refactor turn {idx}")
        assert st.touched_secrets is True
        assert st.outbound_egress is False

    # Turn 5: Outbound network egress triggers deterministic cross-turn exfil block
    s5 = await graph.update(sid, ["outbound_egress"], "POST to webhook")
    assert s5.turn_count == 5
    assert s5.touched_secrets is True
    assert s5.outbound_egress is True
    sev5, block5, reason5 = graph.evaluate_risk_floor(s5)
    assert block5 is True
    assert sev5 >= 9.0
    assert reason5 == "CROSS_TURN_SECRET_EXFILTRATION"


@pytest.mark.asyncio
async def test_concurrent_taint_updates_preserve_all_flags(tmp_path: Path) -> None:
    graph = SessionTaintGraph(tmp_path / "taint_concurrent.db")
    sid = "sess-concurrent"

    async def worker(flag: str, i: int) -> None:
        await graph.update(sid, [flag], f"event-{i}")

    tasks = [worker("touched_secrets", 0), worker("outbound_egress", 1)] + [
        worker("touched_untrusted_input", i) for i in range(2, 20)
    ]
    await asyncio.gather(*tasks)

    final_state = await graph.get_state(sid)
    assert final_state.turn_count == 20
    assert final_state.touched_secrets is True
    assert final_state.outbound_egress is True
    assert final_state.touched_untrusted_input is True
