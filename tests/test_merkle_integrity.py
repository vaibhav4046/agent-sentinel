"""Tests for SHA-256 Merkle Audit Ledger integrity and tamper detection."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

import pytest

from sentinel.audit.merkle_log import MerkleAuditLedger


@pytest.mark.asyncio
async def test_merkle_ledger_concurrent_writes_and_tamper_detection(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    ledger = MerkleAuditLedger(db_path)

    async def write_entry(i: int) -> str:
        return await ledger.append(
            trace_id=f"tr-{i:03d}",
            session_id="sess-merkle",
            verdict_body={"verdict": "ALLOW", "severity_1_10": 1.0, "idx": i},
            payload_text=f"print({i})",
        )

    hashes = await asyncio.gather(*(write_entry(i) for i in range(40)))
    assert len(set(hashes)) == 40

    res = await ledger.verify_chain()
    assert res["valid"] is True
    assert res["entries_checked"] == 40
    assert res["first_broken_seq"] is None

    # Tamper with row 15 directly in SQLite (simulating attacker altering verdict from BLOCK to ALLOW)
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "UPDATE audit_entries SET body_json = replace(body_json, 'ALLOW', 'TAMPERED') WHERE seq = 15"
        )
        conn.commit()
    finally:
        conn.close()

    res_tampered = await ledger.verify_chain()
    assert res_tampered["valid"] is False
    assert res_tampered["first_broken_seq"] == 15
    assert "entry_hash mismatch" in (res_tampered["error"] or "")
