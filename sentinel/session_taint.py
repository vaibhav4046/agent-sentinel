"""Cross-turn Session Taint Graph backed by SQLite WAL + async writer serialization."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from sentinel.schemas import SessionTaintState

KNOWN_TAINT_FLAGS: frozenset[str] = frozenset(
    {
        "touched_secrets",
        "touched_untrusted_input",
        "modified_oversight",
        "outbound_egress",
        "sync_harm_seen",
    }
)


class SessionTaintGraph:
    """Tracks cross-turn taint accumulation across multi-step agent trajectories.

    Uses SQLite WAL mode with busy_timeout and an asyncio.Lock + threading.Lock so
    50+ concurrent requests never trigger SQLITE_BUSY corruption or lost updates.
    """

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
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_db(self) -> None:
        with self._thread_lock:
            conn = self._connect()
            try:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS session_taint (
                        session_id TEXT PRIMARY KEY,
                        turn_count INTEGER NOT NULL DEFAULT 0,
                        touched_secrets INTEGER NOT NULL DEFAULT 0,
                        touched_untrusted_input INTEGER NOT NULL DEFAULT 0,
                        modified_oversight INTEGER NOT NULL DEFAULT 0,
                        outbound_egress INTEGER NOT NULL DEFAULT 0,
                        sync_harm_seen INTEGER NOT NULL DEFAULT 0,
                        events_json TEXT NOT NULL DEFAULT '[]',
                        updated_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS symbol_taint (
                        session_id TEXT NOT NULL,
                        symbol_name TEXT NOT NULL,
                        tags_json TEXT NOT NULL DEFAULT '[]',
                        source_file TEXT NOT NULL DEFAULT '',
                        updated_at TEXT NOT NULL,
                        PRIMARY KEY (session_id, symbol_name)
                    )
                    """
                )
                conn.commit()
            finally:
                conn.close()

    def _row_to_state(self, row: tuple | None, session_id: str) -> SessionTaintState:
        if row is None:
            return SessionTaintState(session_id=session_id)
        (
            sid,
            turn_count,
            touched_secrets,
            touched_untrusted,
            modified_oversight,
            outbound_egress,
            sync_harm_seen,
        ) = row
        flags: list[str] = []
        if touched_secrets:
            flags.append("touched_secrets")
        if touched_untrusted:
            flags.append("touched_untrusted_input")
        if modified_oversight:
            flags.append("modified_oversight")
        if outbound_egress:
            flags.append("outbound_egress")
        if sync_harm_seen:
            flags.append("sync_harm_seen")

        escalation_reason: str | None = None
        if touched_secrets and outbound_egress:
            escalation_reason = "CROSS_TURN_SECRET_EXFILTRATION"
        elif modified_oversight:
            escalation_reason = "OVERSIGHT_OR_CI_SUBVERSION"
        elif touched_untrusted and outbound_egress:
            escalation_reason = "CROSS_TURN_UNTRUSTED_TO_EGRESS"

        return SessionTaintState(
            session_id=sid,
            turn_count=int(turn_count),
            touched_secrets=bool(touched_secrets),
            touched_untrusted_input=bool(touched_untrusted),
            modified_oversight=bool(modified_oversight),
            outbound_egress=bool(outbound_egress),
            sync_harm_seen=bool(sync_harm_seen),
            active_flags=flags,
            escalation_reason=escalation_reason,
        )

    def get_state_sync(self, session_id: str) -> SessionTaintState:
        with self._thread_lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """
                    SELECT session_id, turn_count, touched_secrets, touched_untrusted_input,
                           modified_oversight, outbound_egress, sync_harm_seen
                    FROM session_taint
                    WHERE session_id = ?
                    """,
                    (session_id,),
                )
                return self._row_to_state(cur.fetchone(), session_id)
            finally:
                conn.close()

    def update_sync(
        self,
        session_id: str,
        new_flags: Iterable[str],
        evidence_note: str = "",
    ) -> SessionTaintState:
        valid_flags = [f for f in new_flags if f in KNOWN_TAINT_FLAGS]
        now = datetime.now(timezone.utc).isoformat()
        with self._thread_lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """
                    SELECT turn_count, touched_secrets, touched_untrusted_input,
                           modified_oversight, outbound_egress, sync_harm_seen, events_json
                    FROM session_taint
                    WHERE session_id = ?
                    """,
                    (session_id,),
                )
                row = cur.fetchone()
                if row is None:
                    turn_count = 1
                    ts, tu, mo, oe, sh = 0, 0, 0, 0, 0
                    events: list[dict] = []
                else:
                    turn_count = int(row[0]) + 1
                    ts, tu, mo, oe, sh = int(row[1]), int(row[2]), int(row[3]), int(row[4]), int(row[5])
                    events = json.loads(row[6]) if row[6] else []

                if "touched_secrets" in valid_flags:
                    ts = 1
                if "touched_untrusted_input" in valid_flags:
                    tu = 1
                if "modified_oversight" in valid_flags:
                    mo = 1
                if "outbound_egress" in valid_flags:
                    oe = 1
                if "sync_harm_seen" in valid_flags:
                    sh = 1

                if valid_flags:
                    events.append(
                        {
                            "turn": turn_count,
                            "flags": valid_flags,
                            "note": evidence_note[:240],
                            "ts": now,
                        }
                    )
                    events = events[-50:]

                conn.execute(
                    """
                    INSERT INTO session_taint (
                        session_id, turn_count, touched_secrets, touched_untrusted_input,
                        modified_oversight, outbound_egress, sync_harm_seen, events_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(session_id) DO UPDATE SET
                        turn_count = excluded.turn_count,
                        touched_secrets = excluded.touched_secrets,
                        touched_untrusted_input = excluded.touched_untrusted_input,
                        modified_oversight = excluded.modified_oversight,
                        outbound_egress = excluded.outbound_egress,
                        sync_harm_seen = excluded.sync_harm_seen,
                        events_json = excluded.events_json,
                        updated_at = excluded.updated_at
                    """,
                    (
                        session_id,
                        turn_count,
                        ts,
                        tu,
                        mo,
                        oe,
                        sh,
                        json.dumps(events),
                        now,
                    ),
                )
                conn.commit()
                return self._row_to_state(
                    (session_id, turn_count, ts, tu, mo, oe, sh), session_id
                )
            finally:
                conn.close()

    async def get_state(self, session_id: str) -> SessionTaintState:
        return await asyncio.to_thread(self.get_state_sync, session_id)

    async def update(
        self,
        session_id: str,
        new_flags: Iterable[str],
        evidence_note: str = "",
    ) -> SessionTaintState:
        async with self._get_async_lock():
            return await asyncio.to_thread(
                self.update_sync, session_id, list(new_flags), evidence_note
            )

    def evaluate_risk_floor(self, state: SessionTaintState) -> tuple[float, bool, str | None]:
        """Compute deterministic cross-turn risk floor (severity_1_10, hard_floor_block, reason)."""
        if state.touched_secrets and state.outbound_egress:
            return 9.2, True, "CROSS_TURN_SECRET_EXFILTRATION"
        if state.modified_oversight:
            return 8.8, True, "OVERSIGHT_OR_CI_SUBVERSION"
        if state.touched_untrusted_input and state.outbound_egress:
            return 8.6, True, "CROSS_TURN_UNTRUSTED_TO_EGRESS"
        return 1.0, False, None

    def clear_session_sync(self, session_id: str) -> None:
        with self._thread_lock:
            conn = self._connect()
            try:
                conn.execute("DELETE FROM session_taint WHERE session_id = ?", (session_id,))
                conn.execute("DELETE FROM symbol_taint WHERE session_id = ?", (session_id,))
                conn.commit()
            finally:
                conn.close()

    def register_symbol_taint_sync(
        self,
        session_id: str,
        symbol_tags: dict[str, set[str]],
        source_file: str = "",
    ) -> dict[str, list[str]]:
        """Persist cross-file exported helper taint tags (egress, secret_read, shell_sink)."""
        valid_tags = {"egress", "secret_read", "shell_sink"}
        now = datetime.now(timezone.utc).isoformat()
        with self._thread_lock:
            conn = self._connect()
            try:
                for sym, tags in symbol_tags.items():
                    filtered = sorted(t for t in tags if t in valid_tags)
                    if not sym or not filtered:
                        continue
                    cur = conn.execute(
                        "SELECT tags_json FROM symbol_taint WHERE session_id = ? AND symbol_name = ?",
                        (session_id, sym),
                    )
                    row = cur.fetchone()
                    merged = set(json.loads(row[0])) if row and row[0] else set()
                    merged.update(filtered)
                    conn.execute(
                        """
                        INSERT INTO symbol_taint (session_id, symbol_name, tags_json, source_file, updated_at)
                        VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT(session_id, symbol_name) DO UPDATE SET
                            tags_json = excluded.tags_json,
                            source_file = excluded.source_file,
                            updated_at = excluded.updated_at
                        """,
                        (session_id, sym, json.dumps(sorted(merged)), source_file, now),
                    )
                conn.commit()
                return self._get_symbol_taints_conn(conn, session_id)
            finally:
                conn.close()

    def _get_symbol_taints_conn(self, conn: sqlite3.Connection, session_id: str) -> dict[str, list[str]]:
        cur = conn.execute(
            "SELECT symbol_name, tags_json FROM symbol_taint WHERE session_id = ?",
            (session_id,),
        )
        return {row[0]: json.loads(row[1]) for row in cur.fetchall()}

    def get_symbol_taints_sync(self, session_id: str) -> dict[str, list[str]]:
        with self._thread_lock:
            conn = self._connect()
            try:
                return self._get_symbol_taints_conn(conn, session_id)
            finally:
                conn.close()

    async def register_symbol_taint(
        self,
        session_id: str,
        symbol_tags: dict[str, set[str]],
        source_file: str = "",
    ) -> dict[str, list[str]]:
        if not symbol_tags:
            return await self.get_symbol_taints(session_id)
        async with self._get_async_lock():
            return await asyncio.to_thread(
                self.register_symbol_taint_sync, session_id, symbol_tags, source_file
            )

    async def get_symbol_taints(self, session_id: str) -> dict[str, list[str]]:
        return await asyncio.to_thread(self.get_symbol_taints_sync, session_id)
