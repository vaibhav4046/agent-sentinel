"""Horizontal Scalability Contract: Async StateBackend Protocol (SQLiteWAL + RedisPostgres).

Allows zero-config local single-node execution via `SQLiteWALBackend` while exposing an
identical async contract for multi-replica FastAPI deployments backed by Redis + Postgres
(`SENTINEL_REDIS_URL` and `SENTINEL_DATABASE_URL`).
"""

from __future__ import annotations

import asyncio
import json
import os
from typing import Any, Iterable, Protocol, runtime_checkable

from sentinel.audit.merkle_log import GENESIS_HASH, MerkleAuditLedger, canonical_json, compute_entry_hash
from sentinel.cache import ASTDecisionCache
from sentinel.config import SentinelConfig
from sentinel.schemas import SessionTaintState
from sentinel.session_queue import SessionFixQueue
from sentinel.session_taint import SessionTaintGraph


@runtime_checkable
class StateBackend(Protocol):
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


class SQLiteWALBackend:
    """Default local zero-config backend backed by in-memory LRU + SQLite WAL tables."""

    def __init__(self, config: SentinelConfig) -> None:
        self.config = config
        self.config.ensure_dirs()
        self.cache = ASTDecisionCache(max_entries=config.cache_max_entries)
        self.taint_graph = SessionTaintGraph(config.taint_db_path)
        self.audit_ledger = MerkleAuditLedger(config.audit_db_path)
        self.fix_queue = SessionFixQueue(config.taint_db_path)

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


# Atomic Lua script for Redis cache set-with-TTL + hit counter tracking across stateless replicas
REDIS_SET_CACHE_LUA = """
redis.call('SET', KEYS[1], ARGV[1], 'EX', tonumber(ARGV[2]))
redis.call('INCR', 'sentinel:cache:writes')
return 1
"""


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

    async def append_merkle_entry(
        self,
        trace_id: str,
        session_id: str,
        verdict_body: dict[str, Any],
        payload_text: str = "",
        debug_fix: dict[str, Any] | None = None,
    ) -> str:
        pool = await self._ensure_pg()
        async with pool.acquire() as conn:
            async with conn.transaction():
                # Advisory lock guarantees strictly linear SHA-256 chain across all FastAPI workers
                await conn.execute("SELECT pg_advisory_xact_lock(74829104)")
                row = await conn.fetchrow(
                    "SELECT entry_hash FROM audit_entries ORDER BY seq DESC LIMIT 1"
                )
                prev_hash = row["entry_hash"] if row else GENESIS_HASH
                body = {"trace_id": trace_id, "session_id": session_id, "verdict": verdict_body}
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
                    payload_text[:65_536],
                    canonical_json(debug_fix or {}),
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


def create_state_backend(config: SentinelConfig) -> StateBackend:
    """Select RedisPostgresBackend when production env vars are present; default to zero-config SQLiteWAL."""
    redis_url = os.environ.get("SENTINEL_REDIS_URL", "").strip()
    db_url = os.environ.get("SENTINEL_DATABASE_URL", "").strip()
    if redis_url and db_url:
        return RedisPostgresBackend(redis_url=redis_url, database_url=db_url)
    return SQLiteWALBackend(config=config)
