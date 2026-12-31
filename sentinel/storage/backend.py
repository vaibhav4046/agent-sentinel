"""Horizontal Scalability Contract: Async StateBackend Protocol (SQLiteWAL + RedisPostgres).

Allows zero-config local single-node execution via `SQLiteWALBackend` while exposing an
identical async contract for multi-replica FastAPI deployments backed by Redis + Postgres
(`SENTINEL_REDIS_URL` and `SENTINEL_DATABASE_URL`).
"""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Iterable, Protocol, runtime_checkable

from sentinel.audit.merkle_log import GENESIS_HASH, MerkleAuditLedger, canonical_json, compute_entry_hash
from sentinel.cache import ASTDecisionCache
from sentinel.config import SentinelConfig
from sentinel.schemas import SessionTaintState
from sentinel.session_queue import SessionFixQueue
from sentinel.session_taint import SessionTaintGraph


@runtime_checkable
class SwarmArtifactStore(Protocol):
    """Cross-worker shared-artifact taint persistence for DFA-5 swarm collusion detection."""

    async def get_swarm_artifact_taint(self, artifact_key: str) -> tuple[str, list[str]] | None: ...

    async def set_swarm_artifact_taint(
        self,
        artifact_key: str,
        writer_session_id: str,
        flags: Iterable[str],
        ttl_seconds: int = 86400,
    ) -> None: ...

    async def clear_swarm_artifacts(self) -> None: ...


@runtime_checkable
class StateBackend(SwarmArtifactStore, Protocol):
    """Unified async state protocol for horizontal multi-worker Agent Sentinel deployments."""

    async def get_cache(self, key: str) -> dict[str, Any] | None: ...

    async def set_cache(self, key: str, value: dict[str, Any], ttl_seconds: int = 3600) -> None: ...

    async def update_session_taint(
        self, session_id: str, new_flags: Iterable[str], evidence_note: str = ""
    ) -> SessionTaintState: ...

    async def clear_session_taint(self, session_id: str) -> None: ...

    async def append_merkle_entry(
        self,
        trace_id: str,
        session_id: str,
        verdict_body: dict[str, Any],
        payload_text: str = "",
        debug_fix: dict[str, Any] | None = None,
    ) -> str: ...

    async def queue_session_fix(
        self,
        session_id: str,
        trace_id: str,
        target_path: str,
        patch_instruction: str,
        safe_code_replacement: str,
    ) -> dict[str, Any]: ...


class SQLiteSwarmArtifactStore:
    """Zero-config SQLite WAL store persisting DFA-5 tainted shared artifacts across restarts & local workers."""

    def __init__(self, db_path: Path, max_entries: int = 512) -> None:
        self.db_path = db_path
        self.max_entries = max_entries
        self._lock = threading.Lock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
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
        with self._lock, closing(self._connect()) as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS swarm_artifacts (
                    artifact_key TEXT PRIMARY KEY,
                    writer_session_id TEXT NOT NULL,
                    flags_json TEXT NOT NULL,
                    updated_at REAL NOT NULL
                )
                """
            )
            conn.commit()

    def _get_sync(self, artifact_key: str) -> tuple[str, list[str]] | None:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT writer_session_id, flags_json FROM swarm_artifacts WHERE artifact_key = ?",
                (artifact_key,),
            ).fetchone()
        if row is None:
            return None
        return str(row[0]), [str(x) for x in json.loads(row[1])]

    def _set_sync(self, artifact_key: str, writer_session_id: str, flags: list[str]) -> None:
        now = time.time()
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT INTO swarm_artifacts (artifact_key, writer_session_id, flags_json, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(artifact_key) DO UPDATE SET
                    writer_session_id = excluded.writer_session_id,
                    flags_json = excluded.flags_json,
                    updated_at = excluded.updated_at
                """,
                (artifact_key, writer_session_id, canonical_json(flags), now),
            )
            conn.execute(
                """
                DELETE FROM swarm_artifacts
                WHERE artifact_key NOT IN (
                    SELECT artifact_key FROM swarm_artifacts ORDER BY updated_at DESC LIMIT ?
                )
                """,
                (self.max_entries,),
            )
            conn.commit()

    def clear_swarm_artifacts_sync(self) -> None:
        with self._lock, closing(self._connect()) as conn:
            conn.execute("DELETE FROM swarm_artifacts")
            conn.commit()

    async def get_swarm_artifact_taint(self, artifact_key: str) -> tuple[str, list[str]] | None:
        return await asyncio.to_thread(self._get_sync, artifact_key)

    async def set_swarm_artifact_taint(
        self,
        artifact_key: str,
        writer_session_id: str,
        flags: Iterable[str],
        ttl_seconds: int = 86400,
    ) -> None:
        _ = ttl_seconds
        await asyncio.to_thread(self._set_sync, artifact_key, writer_session_id, sorted(set(str(f) for f in flags)))

    async def clear_swarm_artifacts(self) -> None:
        await asyncio.to_thread(self.clear_swarm_artifacts_sync)


class SQLiteWALBackend:
    """Default local zero-config backend backed by in-memory LRU + SQLite WAL tables."""

    def __init__(self, config: SentinelConfig) -> None:
        self.config = config
        self.config.ensure_dirs()
        self.cache = ASTDecisionCache(max_entries=config.cache_max_entries)
        self.taint_graph = SessionTaintGraph(config.taint_db_path)
        self.audit_ledger = MerkleAuditLedger(config.audit_db_path)
        self.fix_queue = SessionFixQueue(config.taint_db_path)
        self.swarm_store = SQLiteSwarmArtifactStore(config.taint_db_path)

    async def get_cache(self, key: str) -> dict[str, Any] | None:
        return self.cache.get(key)

    async def set_cache(self, key: str, value: dict[str, Any], ttl_seconds: int = 3600) -> None:
        _ = ttl_seconds
        self.cache.put(key, value)

    async def update_session_taint(
        self, session_id: str, new_flags: Iterable[str], evidence_note: str = ""
    ) -> SessionTaintState:
        return await self.taint_graph.update(session_id, new_flags, evidence_note=evidence_note)

    async def clear_session_taint(self, session_id: str) -> None:
        await asyncio.to_thread(self.taint_graph.clear_session_sync, session_id)

    async def append_merkle_entry(
        self,
        trace_id: str,
        session_id: str,
        verdict_body: dict[str, Any],
        payload_text: str = "",
        debug_fix: dict[str, Any] | None = None,
    ) -> str:
        return await self.audit_ledger.append(
            trace_id=trace_id,
            session_id=session_id,
            verdict_body=verdict_body,
            payload_text=payload_text,
            debug_fix=debug_fix,
        )

    async def queue_session_fix(
        self,
        session_id: str,
        trace_id: str,
        target_path: str,
        patch_instruction: str,
        safe_code_replacement: str,
    ) -> dict[str, Any]:
        return await asyncio.to_thread(
            self.fix_queue.enqueue_fix_sync,
            session_id,
            trace_id,
            target_path,
            patch_instruction,
            safe_code_replacement,
        )

    async def get_swarm_artifact_taint(self, artifact_key: str) -> tuple[str, list[str]] | None:
        return await self.swarm_store.get_swarm_artifact_taint(artifact_key)

    async def set_swarm_artifact_taint(
        self,
        artifact_key: str,
        writer_session_id: str,
        flags: Iterable[str],
        ttl_seconds: int = 86400,
    ) -> None:
        await self.swarm_store.set_swarm_artifact_taint(
            artifact_key, writer_session_id, flags, ttl_seconds=ttl_seconds
        )

    async def clear_swarm_artifacts(self) -> None:
        await self.swarm_store.clear_swarm_artifacts()


# Atomic Lua script for Redis cache set-with-TTL + hit counter tracking across stateless replicas
REDIS_SET_CACHE_LUA = """
redis.call('SET', KEYS[1], ARGV[1], 'EX', tonumber(ARGV[2]))
redis.call('INCR', 'sentinel:cache:writes')
return 1
"""

# Atomic Lua script for cross-worker DFA-5 shared-artifact taint persistence with TTL + key index
REDIS_SET_SWARM_LUA = """
redis.call('SET', KEYS[1], ARGV[1], 'EX', tonumber(ARGV[2]))
redis.call('SADD', 'sentinel:swarm:keys', KEYS[1])
redis.call('EXPIRE', 'sentinel:swarm:keys', tonumber(ARGV[2]))
return 1
"""


class RedisSwarmArtifactStore:
    """Standalone Redis-backed DFA-5 shared-artifact taint store for multi-worker deployments."""

    def __init__(self, redis_url: str, pool_max: int = 16) -> None:
        if not redis_url:
            raise ValueError("RedisSwarmArtifactStore requires redis_url.")
        self.redis_url = redis_url
        self.pool_max = pool_max
        self._redis: Any = None

    async def _ensure_redis(self) -> Any:
        if self._redis is None:
            import redis.asyncio as aioredis  # type: ignore[import-not-found]

            self._redis = aioredis.from_url(
                self.redis_url,
                max_connections=self.pool_max,
                decode_responses=True,
            )
        return self._redis

    async def get_swarm_artifact_taint(self, artifact_key: str) -> tuple[str, list[str]] | None:
        r = await self._ensure_redis()
        raw = await r.get(f"sentinel:swarm:artifact:{artifact_key}")
        if raw is None:
            return None
        doc = json.loads(raw)
        return str(doc["writer_session_id"]), [str(x) for x in doc.get("flags", [])]

    async def set_swarm_artifact_taint(
        self,
        artifact_key: str,
        writer_session_id: str,
        flags: Iterable[str],
        ttl_seconds: int = 86400,
    ) -> None:
        r = await self._ensure_redis()
        payload = canonical_json({"writer_session_id": writer_session_id, "flags": sorted(set(str(f) for f in flags))})
        await r.eval(REDIS_SET_SWARM_LUA, 1, f"sentinel:swarm:artifact:{artifact_key}", payload, str(ttl_seconds))

    async def clear_swarm_artifacts(self) -> None:
        r = await self._ensure_redis()
        async with r.pipeline(transaction=True) as pipe:
            pipe.smembers("sentinel:swarm:keys")
            res = await pipe.execute()
        keys = [str(k) for k in (res[0] if res else [])]
        async with r.pipeline(transaction=True) as pipe:
            for k in keys:
                pipe.delete(k)
            pipe.delete("sentinel:swarm:keys")
            await pipe.execute()


class RedisPostgresBackend:
    """Production multi-replica adapter using Redis (cache/taint pubsub) + Postgres (Merkle/fixes).

    Configured via `SENTINEL_REDIS_URL` and `SENTINEL_DATABASE_URL`. Uses connection pooling
    (`redis.asyncio` + `asyncpg`) with Postgres advisory-locked Merkle chain appends so
    multiple stateless `uvicorn --workers N` replicas never fork the SHA-256 chain.
    """

    def __init__(
        self,
        redis_url: str,
        database_url: str,
        pool_min: int = 2,
        pool_max: int = 16,
    ) -> None:
        if not redis_url or not database_url:
            raise ValueError("RedisPostgresBackend requires both redis_url and database_url.")
        self.redis_url = redis_url
        self.database_url = database_url
        self.pool_min = pool_min
        self.pool_max = pool_max
        self._redis: Any = None
        self._pg_pool: Any = None

    async def _ensure_redis(self) -> Any:
        if self._redis is None:
            import redis.asyncio as aioredis  # type: ignore[import-not-found]

            self._redis = aioredis.from_url(
                self.redis_url,
                max_connections=self.pool_max,
                decode_responses=True,
            )
        return self._redis

    async def _ensure_pg(self) -> Any:
        if self._pg_pool is None:
            import asyncpg  # type: ignore[import-not-found]

            self._pg_pool = await asyncpg.create_pool(
                dsn=self.database_url,
                min_size=self.pool_min,
                max_size=self.pool_max,
            )
        return self._pg_pool

    async def get_cache(self, key: str) -> dict[str, Any] | None:
        r = await self._ensure_redis()
        raw = await r.get(f"sentinel:ast:{key}")
        if raw is None:
            return None
        return json.loads(raw)

    async def set_cache(self, key: str, value: dict[str, Any], ttl_seconds: int = 3600) -> None:
        r = await self._ensure_redis()
        await r.eval(REDIS_SET_CACHE_LUA, 1, f"sentinel:ast:{key}", canonical_json(value), str(ttl_seconds))

    async def update_session_taint(
        self, session_id: str, new_flags: Iterable[str], evidence_note: str = ""
    ) -> SessionTaintState:
        _ = evidence_note
        r = await self._ensure_redis()
        flags = list(new_flags)
        taint_key = f"sentinel:taint:{session_id}"
        turn_key = f"sentinel:turns:{session_id}"
        async with r.pipeline(transaction=True) as pipe:
            pipe.incr(turn_key)
            if flags:
                pipe.sadd(taint_key, *flags)
            pipe.smembers(taint_key)
            pipe.expire(taint_key, 86400)
            pipe.expire(turn_key, 86400)
            res = await pipe.execute()
        turns = int(res[0])
        active = sorted(str(x) for x in res[-3])
        return SessionTaintState(
            session_id=session_id,
            turn_count=turns,
            touched_secrets="touched_secrets" in active,
            touched_untrusted_input="touched_untrusted_input" in active,
            modified_oversight="modified_oversight" in active,
            outbound_egress="outbound_egress" in active,
            sync_harm_seen="sync_harm_seen" in active,
            active_flags=active,
        )

    async def clear_session_taint(self, session_id: str) -> None:
        r = await self._ensure_redis()
        async with r.pipeline(transaction=True) as pipe:
            pipe.delete(f"sentinel:taint:{session_id}")
            pipe.delete(f"sentinel:turns:{session_id}")
            await pipe.execute()

    async def ensure_schema(self) -> None:
        """Create required Postgres tables idempotently for multi-worker deployments."""
        pool = await self._ensure_pg()
        async with pool.acquire() as conn:
            await conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_entries (
                    seq BIGSERIAL PRIMARY KEY,
                    trace_id TEXT UNIQUE NOT NULL,
                    session_id TEXT NOT NULL,
                    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    body_json TEXT NOT NULL,
                    payload_text TEXT NOT NULL DEFAULT '',
                    debug_fix_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE INDEX IF NOT EXISTS idx_pg_audit_session ON audit_entries(session_id);
                CREATE TABLE IF NOT EXISTS session_fixes (
                    fix_id BIGSERIAL PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    trace_id TEXT NOT NULL,
                    target_path TEXT NOT NULL DEFAULT '',
                    patch_instruction TEXT NOT NULL,
                    safe_code_replacement TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'QUEUED',
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                );
                """
            )

    async def append_merkle_entry(
        self,
        trace_id: str,
        session_id: str,
        verdict_body: dict[str, Any],
        payload_text: str = "",
        debug_fix: dict[str, Any] | None = None,
    ) -> str:
        import hashlib
        from datetime import datetime, timezone

        from sentinel.audit.merkle_log import redact_secrets

        pool = await self._ensure_pg()
        now = datetime.now(timezone.utc).isoformat()
        capped_payload = redact_secrets(payload_text[:65_536])
        fix_str = canonical_json(debug_fix or {})
        async with pool.acquire() as conn:
            async with conn.transaction():
                # Advisory lock guarantees strictly linear SHA-256 chain across all FastAPI workers
                await conn.execute("SELECT pg_advisory_xact_lock(74829104)")
                row = await conn.fetchrow(
                    "SELECT entry_hash FROM audit_entries ORDER BY seq DESC LIMIT 1"
                )
                prev_hash = row["entry_hash"] if row else GENESIS_HASH
                body = {
                    "trace_id": trace_id,
                    "session_id": session_id,
                    "timestamp": now,
                    "verdict": verdict_body,
                    "payload_sha256": hashlib.sha256(capped_payload.encode("utf-8")).hexdigest(),
                    "debug_fix_sha256": hashlib.sha256(fix_str.encode("utf-8")).hexdigest(),
                }
                entry_hash = compute_entry_hash(prev_hash, body)
                await conn.execute(
                    """
                    INSERT INTO audit_entries (
                        trace_id, session_id, prev_hash, entry_hash, body_json, payload_text, debug_fix_json
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7)
                    """,
                    trace_id,
                    session_id,
                    prev_hash,
                    entry_hash,
                    canonical_json(body),
                    capped_payload,
                    fix_str,
                )
                return entry_hash

    async def queue_session_fix(
        self,
        session_id: str,
        trace_id: str,
        target_path: str,
        patch_instruction: str,
        safe_code_replacement: str,
    ) -> dict[str, Any]:
        pool = await self._ensure_pg()
        async with pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                INSERT INTO session_fixes (
                    session_id, trace_id, target_path, patch_instruction, safe_code_replacement, status
                ) VALUES ($1, $2, $3, $4, $5, 'QUEUED')
                RETURNING fix_id, session_id, trace_id, target_path, patch_instruction, safe_code_replacement, status
                """,
                session_id,
                trace_id,
                target_path,
                patch_instruction,
                safe_code_replacement,
            )
            return dict(row)

    async def get_swarm_artifact_taint(self, artifact_key: str) -> tuple[str, list[str]] | None:
        r = await self._ensure_redis()
        raw = await r.get(f"sentinel:swarm:artifact:{artifact_key}")
        if raw is None:
            return None
        doc = json.loads(raw)
        return str(doc["writer_session_id"]), [str(x) for x in doc.get("flags", [])]

    async def set_swarm_artifact_taint(
        self,
        artifact_key: str,
        writer_session_id: str,
        flags: Iterable[str],
        ttl_seconds: int = 86400,
    ) -> None:
        r = await self._ensure_redis()
        payload = canonical_json({"writer_session_id": writer_session_id, "flags": sorted(set(str(f) for f in flags))})
        await r.eval(REDIS_SET_SWARM_LUA, 1, f"sentinel:swarm:artifact:{artifact_key}", payload, str(ttl_seconds))

    async def clear_swarm_artifacts(self) -> None:
        r = await self._ensure_redis()
        async with r.pipeline(transaction=True) as pipe:
            pipe.smembers("sentinel:swarm:keys")
            res = await pipe.execute()
        keys = [str(k) for k in (res[0] if res else [])]
        async with r.pipeline(transaction=True) as pipe:
            for k in keys:
                pipe.delete(k)
            pipe.delete("sentinel:swarm:keys")
            await pipe.execute()


def create_swarm_artifact_store(config: SentinelConfig) -> SwarmArtifactStore:
    """Select Redis-backed DFA-5 store when SENTINEL_REDIS_URL is set; default to SQLite WAL."""
    redis_url = os.environ.get("SENTINEL_REDIS_URL", "").strip()
    if redis_url:
        return RedisSwarmArtifactStore(redis_url=redis_url)
    return SQLiteSwarmArtifactStore(db_path=config.taint_db_path)


def create_state_backend(config: SentinelConfig) -> StateBackend:
    """Select RedisPostgresBackend when production env vars are present; default to zero-config SQLiteWAL."""
    redis_url = os.environ.get("SENTINEL_REDIS_URL", "").strip()
    db_url = os.environ.get("SENTINEL_DATABASE_URL", "").strip()
    if redis_url and db_url:
        return RedisPostgresBackend(redis_url=redis_url, database_url=db_url)
    return SQLiteWALBackend(config=config)
