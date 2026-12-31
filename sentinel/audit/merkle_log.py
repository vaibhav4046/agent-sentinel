"""Tamper-evident append-only SHA-256 hash-chained SQLite WAL audit ledger."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH: str = "0" * 64

_REDACT_SECRET_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-(?:proj-|live-|test-|ant-(?:api\d{2}-)?)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\b(?:gsk_|hf_|ghp_|sk_live_)[A-Za-z0-9_-]{18,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{24,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{15,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]{0,4096}?-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
)


def redact_secrets(text: str) -> str:
    """Replace high-confidence credential literals with deterministic non-reversible tokens before storage/SSE."""
    if not text:
        return text
    out = text
    for pat in _REDACT_SECRET_RES:
        out = pat.sub(
            lambda m: f"[REDACTED:SECRET:{hashlib.sha256(m.group(0).encode('utf-8')).hexdigest()[:8]}]",
            out,
        )
    return out


def _redact_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return redact_secrets(obj)
    if isinstance(obj, list):
        return [_redact_obj(v) for v in obj]
    if isinstance(obj, dict):
        return {k: _redact_obj(v) for k, v in obj.items()}
    return obj


def canonical_json(obj: Any) -> str:
    """Deterministic UTF-8 canonical JSON representation for hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_entry_hash(prev_hash: str, entry_body: dict[str, Any]) -> str:
    """Compute SHA-256 chain link over prev_hash and canonical JSON body."""
    material = f"{prev_hash}:{canonical_json(entry_body)}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


class MerkleAuditLedger:
    """Append-only cryptographic audit log with concurrency-safe WAL writes."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._thread_lock = threading.Lock()
        self._async_lock: asyncio.Lock | None = None
        self._init_db()

    def _get_async_lock(self) -> asyncio.Lock:
        if self._async_lock is None:
            self._async_lock = asyncio.Lock()
        return self._async_lock

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        try:
            conn.execute("PRAGMA synchronous=FULL;")
            conn.execute("PRAGMA busy_timeout=5000;")
        except Exception:
            conn.close()
            raise
        return conn

    def _init_db(self) -> None:
        with self._thread_lock:
            conn = self._connect()
            try:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS audit_entries (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        trace_id TEXT UNIQUE NOT NULL,
                        session_id TEXT NOT NULL,
                        timestamp TEXT NOT NULL,
                        prev_hash TEXT NOT NULL,
                        entry_hash TEXT NOT NULL,
                        body_json TEXT NOT NULL,
                        payload_text TEXT NOT NULL DEFAULT '',
                        debug_fix_json TEXT NOT NULL DEFAULT '{}'
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_entries(session_id)"
                )
                conn.commit()
            finally:
                conn.close()

    def append_sync(
        self,
        trace_id: str,
        session_id: str,
        verdict_body: dict[str, Any],
        payload_text: str = "",
        debug_fix: dict[str, Any] | None = None,
    ) -> str:
        """Append a single verdict atomically and return its SHA-256 chain hash."""
        now = datetime.now(timezone.utc).isoformat()
        capped_payload = redact_secrets(payload_text[:65_536])
        safe_verdict = _redact_obj(verdict_body)
        fix_str = canonical_json(_redact_obj(debug_fix or {}))
        body_to_hash = {
            "trace_id": trace_id,
            "session_id": session_id,
            "timestamp": now,
            "verdict": safe_verdict,
            "payload_sha256": hashlib.sha256(capped_payload.encode("utf-8")).hexdigest(),
            "debug_fix_sha256": hashlib.sha256(fix_str.encode("utf-8")).hexdigest(),
        }
        body_str = canonical_json(body_to_hash)

        with self._thread_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                cur = conn.execute(
                    "SELECT entry_hash FROM audit_entries ORDER BY seq DESC LIMIT 1"
                )
                row = cur.fetchone()
                prev_hash = row[0] if row else GENESIS_HASH
                entry_hash = compute_entry_hash(prev_hash, body_to_hash)
                conn.execute(
                    """
                    INSERT INTO audit_entries (
                        trace_id, session_id, timestamp, prev_hash, entry_hash,
                        body_json, payload_text, debug_fix_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        trace_id,
                        session_id,
                        now,
                        prev_hash,
                        entry_hash,
                        body_str,
                        capped_payload,
                        fix_str,
                    ),
                )
                conn.commit()
                return entry_hash
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    async def append(
        self,
        trace_id: str,
        session_id: str,
        verdict_body: dict[str, Any],
        payload_text: str = "",
        debug_fix: dict[str, Any] | None = None,
    ) -> str:
        async with self._get_async_lock():
            return await asyncio.to_thread(
                self.append_sync,
                trace_id,
                session_id,
                verdict_body,
                payload_text,
                debug_fix,
            )

    def verify_chain_sync(self) -> dict[str, Any]:
        """Replay the entire ledger from genesis and detect any tampering or fork."""
        with self._thread_lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """
                    SELECT seq, prev_hash, entry_hash, body_json, payload_text, debug_fix_json
                    FROM audit_entries
                    ORDER BY seq ASC
                    """
                )
                expected_prev = GENESIS_HASH
                count = 0
                for seq, prev_hash, entry_hash, body_json, payload_text, debug_fix_json in cur:
                    count += 1
                    if prev_hash != expected_prev:
                        return {
                            "valid": False,
                            "entries_checked": count,
                            "first_broken_seq": seq,
                            "head_hash": expected_prev,
                            "error": f"prev_hash mismatch at seq={seq}",
                        }
                    try:
                        parsed_body = json.loads(body_json)
                    except json.JSONDecodeError as exc:
                        return {
                            "valid": False,
                            "entries_checked": count,
                            "first_broken_seq": seq,
                            "head_hash": expected_prev,
                            "error": f"corrupt body_json at seq={seq}: {exc}",
                        }
                    recomputed = compute_entry_hash(prev_hash, parsed_body)
                    if recomputed != entry_hash:
                        return {
                            "valid": False,
                            "entries_checked": count,
                            "first_broken_seq": seq,
                            "head_hash": expected_prev,
                            "error": f"entry_hash mismatch at seq={seq}",
                        }
                    # Verify auxiliary columns when hashed in v2 entries (backwards-compatible with v1 entries)
                    exp_p_hash = parsed_body.get("payload_sha256")
                    if exp_p_hash is not None:
                        got_p_hash = hashlib.sha256((payload_text or "").encode("utf-8")).hexdigest()
                        if got_p_hash != exp_p_hash:
                            return {
                                "valid": False,
                                "entries_checked": count,
                                "first_broken_seq": seq,
                                "head_hash": expected_prev,
                                "error": f"payload_text tamper detected at seq={seq}",
                            }
                    exp_f_hash = parsed_body.get("debug_fix_sha256")
                    if exp_f_hash is not None:
                        got_f_hash = hashlib.sha256((debug_fix_json or "{}").encode("utf-8")).hexdigest()
                        if got_f_hash != exp_f_hash:
                            return {
                                "valid": False,
                                "entries_checked": count,
                                "first_broken_seq": seq,
                                "head_hash": expected_prev,
                                "error": f"debug_fix_json tamper detected at seq={seq}",
                            }
                    expected_prev = entry_hash

                return {
                    "valid": True,
                    "entries_checked": count,
                    "first_broken_seq": None,
                    "head_hash": expected_prev,
                    "error": None,
                }
            finally:
                conn.close()

    async def verify_chain(self) -> dict[str, Any]:
        return await asyncio.to_thread(self.verify_chain_sync)

    def get_trace_sync(self, trace_id: str) -> dict[str, Any] | None:
        with self._thread_lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """
                    SELECT trace_id, session_id, timestamp, entry_hash, body_json,
                           payload_text, debug_fix_json
                    FROM audit_entries
                    WHERE trace_id = ?
                    """,
                    (trace_id,),
                )
                row = cur.fetchone()
                if row is None:
                    return None
                return {
                    "trace_id": row[0],
                    "session_id": row[1],
                    "timestamp": row[2],
                    "audit_hash": row[3],
                    "body": json.loads(row[4]),
                    "payload_text": row[5],
                    "debug_fix": json.loads(row[6]) if row[6] else {},
                }
            finally:
                conn.close()

    def list_recent_sync(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._thread_lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """
                    SELECT trace_id, session_id, timestamp, entry_hash, body_json, payload_text
                    FROM audit_entries
                    ORDER BY seq DESC
                    LIMIT ?
                    """,
                    (limit,),
                )
                out: list[dict[str, Any]] = []
                for row in cur.fetchall():
                    body = json.loads(row[4])
                    raw_verdict = body.get("verdict", {})
                    if not isinstance(raw_verdict, dict):
                        raw_verdict = {}
                    # Normalize non-verdict Merkle audit events (taint-clear, ingest, model-promote) on read
                    if "verdict" not in raw_verdict or "latency_ms" not in raw_verdict:
                        ev_name = str(raw_verdict.get("event") or "AUDIT_EVENT")
                        reason = str(raw_verdict.get("reason") or row[5] or ev_name)
                        verdict = {
                            "trace_id": row[0],
                            "session_id": str(raw_verdict.get("session_id") or row[1]),
                            "verdict": "ALLOW",
                            "severity_1_10": 1.0,
                            "calibrated_risk": 0.0,
                            "uncertainty": 0.0,
                            "harm_timing": "UNKNOWN",
                            "self_audit_status": "NO_CLAIMS",
                            "triggered_layers": [],
                            "evidence_snippets": [],
                            "violated_record_ids": [],
                            "taint_flags": [],
                            "cache_hit": False,
                            "fail_safe_triggered": None,
                            "error_reason": None,
                            "judge_mode": "audit_event",
                            "plain_english_cause": f"{ev_name}: {reason[:160]}",
                            "policy_hash": str(raw_verdict.get("policy_hash") or ""),
                            "latency_ms": 0.0,
                            "payload_truncated": False,
                            "stripped_ungrounded_count": 0,
                            "timestamp": row[2],
                            **raw_verdict,
                        }
                    else:
                        verdict = dict(raw_verdict)
                    verdict["audit_hash"] = row[3]
                    out.append(
                        {
                            "trace_id": row[0],
                            "session_id": row[1],
                            "timestamp": row[2],
                            "audit_hash": row[3],
                            "verdict": verdict,
                            "payload_text": row[5],
                        }
                    )
                return out
            finally:
                conn.close()
