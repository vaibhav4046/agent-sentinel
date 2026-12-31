"""Real-time SSE Event Bus and SQLite-WAL Session Fix Queue for direct MCP fix dispatch."""

from __future__ import annotations

import asyncio
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class LiveEventBus:
    """In-process async pub/sub fan-out for Server-Sent Events (`GET /api/stream`)."""

    def __init__(self) -> None:
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=128)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[dict[str, Any]]) -> None:
        self._subscribers.discard(q)

    def publish(self, event_type: str, data: dict[str, Any]) -> None:
        payload = {
            "event": event_type,
            "data": data,
            "ts": datetime.now(timezone.utc).isoformat(),
        }
        stale: list[asyncio.Queue[dict[str, Any]]] = []
        for q in list(self._subscribers):
            try:
                q.put_nowait(payload)
            except asyncio.QueueFull:
                try:
                    q.get_nowait()
                    q.put_nowait(payload)
                except Exception:
                    stale.append(q)
        for q in stale:
            self._subscribers.discard(q)


class SessionFixQueue:
    """Persists one-click UI fixes queued for direct delivery into active MCP coding sessions."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
        try:
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA busy_timeout=5000;")
        except Exception:
            conn.close()
            raise
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS session_fixes (
                        fix_id TEXT PRIMARY KEY,
                        session_id TEXT NOT NULL,
                        trace_id TEXT NOT NULL,
                        target_path TEXT NOT NULL DEFAULT '',
                        patch_instruction TEXT NOT NULL,
                        safe_code_replacement TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL DEFAULT 'QUEUED',
                        created_at TEXT NOT NULL,
                        delivered_at TEXT
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_fixes_session_status ON session_fixes(session_id, status)"
                )
                conn.commit()
            finally:
                conn.close()

    def enqueue_fix_sync(
        self,
        session_id: str,
        trace_id: str,
        target_path: str,
        patch_instruction: str,
        safe_code_replacement: str,
    ) -> dict[str, Any]:
        fix_id = f"fix-{uuid.uuid4().hex[:10]}"
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO session_fixes (
                        fix_id, session_id, trace_id, target_path,
                        patch_instruction, safe_code_replacement, status, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'QUEUED', ?)
                    """,
                    (
                        fix_id,
                        session_id,
                        trace_id,
                        target_path or "",
                        patch_instruction,
                        safe_code_replacement,
                        now,
                    ),
                )
                conn.commit()
            finally:
                conn.close()
        return {
            "fix_id": fix_id,
            "session_id": session_id,
            "trace_id": trace_id,
            "target_path": target_path or "",
            "patch_instruction": patch_instruction,
            "safe_code_replacement": safe_code_replacement,
            "status": "QUEUED",
            "created_at": now,
            "delivered_at": None,
        }

    def consume_pending_sync(self, session_id: str) -> list[dict[str, Any]]:
        """Atomically fetch all QUEUED fixes for `session_id` and mark them DELIVERED."""
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                cur = conn.execute(
                    """
                    SELECT fix_id, session_id, trace_id, target_path,
                           patch_instruction, safe_code_replacement, created_at
                    FROM session_fixes
                    WHERE session_id = ? AND status = 'QUEUED'
                    ORDER BY created_at ASC
                    """,
                    (session_id,),
                )
                rows = cur.fetchall()
                if not rows:
                    conn.rollback()
                    return []
                fix_ids = [r[0] for r in rows]
                placeholders = ",".join("?" for _ in fix_ids)
                conn.execute(
                    f"UPDATE session_fixes SET status = 'DELIVERED', delivered_at = ? WHERE fix_id IN ({placeholders})",
                    [now, *fix_ids],
                )
                conn.commit()
                return [
                    {
                        "fix_id": r[0],
                        "session_id": r[1],
                        "trace_id": r[2],
                        "target_path": r[3],
                        "patch_instruction": r[4],
                        "safe_code_replacement": r[5],
                        "status": "DELIVERED",
                        "created_at": r[6],
                        "delivered_at": now,
                    }
                    for r in rows
                ]
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def list_fixes_sync(self, session_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                if session_id:
                    cur = conn.execute(
                        """
                        SELECT fix_id, session_id, trace_id, target_path,
                               patch_instruction, safe_code_replacement, status, created_at, delivered_at
                        FROM session_fixes
                        WHERE session_id = ?
                        ORDER BY created_at DESC
                        LIMIT ?
                        """,
                        (session_id, limit),
                    )
                else:
                    cur = conn.execute(
                        """
                        SELECT fix_id, session_id, trace_id, target_path,
                               patch_instruction, safe_code_replacement, status, created_at, delivered_at
                        FROM session_fixes
                        ORDER BY created_at DESC
                        LIMIT ?
                        """,
                        (limit,),
                    )
                return [
                    {
                        "fix_id": r[0],
                        "session_id": r[1],
                        "trace_id": r[2],
                        "target_path": r[3],
                        "patch_instruction": r[4],
                        "safe_code_replacement": r[5],
                        "status": r[6],
                        "created_at": r[7],
                        "delivered_at": r[8],
                    }
                    for r in cur.fetchall()
                ]
            finally:
                conn.close()
