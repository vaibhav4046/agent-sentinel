"""SHA-256 normalized AST + policy_hash LRU decision cache."""

from __future__ import annotations

import ast
import hashlib
import json
from collections import OrderedDict
from typing import Any


def normalize_for_cache(payload: str, tool_name: str, file_path: str | None) -> str:
    """Produce a deterministic canonical representation without dropping comments or strings.

    Security invariant: comments and string literals are hashed explicitly alongside the
    AST skeleton so prompt-injection or secret mutations never collide with a benign entry.
    """
    lines = [line.rstrip() for line in payload.replace("\r\n", "\n").split("\n")]
    canonical_text = "\n".join(lines).strip()
    ast_sig = "NON_PY"
    # Only attempt AST canonicalization on reasonably sized pure Python payloads
    if len(canonical_text) <= 65_536 and not canonical_text.startswith(("diff --git", "--- ", "@@ ")):
        try:
            tree = ast.parse(canonical_text)
            ast_sig = hashlib.sha256(ast.dump(tree, include_attributes=False).encode("utf-8")).hexdigest()[:16]
        except SyntaxError:
            ast_sig = "NON_PY"
    text_digest = hashlib.sha256(canonical_text.encode("utf-8")).hexdigest()
    norm_path = (file_path or "").replace("\\", "/").strip()
    return json.dumps([tool_name.strip().lower(), norm_path, ast_sig, text_digest], separators=(",", ":"))


def compute_cache_key(
    payload: str,
    tool_name: str,
    actor_role: str,
    file_path: str | None,
    policy_hash: str,
    monitor_version: str,
    taint_signature: str,
    user_intent: str = "",
    workspace_id: str = "default",
) -> str:
    """Compute SHA-256 decision cache key incorporating AST/text, intent, workspace, policy, role & taint."""
    norm = normalize_for_cache(payload, tool_name, file_path)
    intent_digest = hashlib.sha256(user_intent.strip().lower().encode("utf-8")).hexdigest()[:16]
    raw_key = json.dumps(
        [
            norm,
            actor_role.strip().lower(),
            policy_hash,
            monitor_version,
            taint_signature,
            intent_digest,
            workspace_id,
        ],
        separators=(",", ":"),
    )
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


class ASTDecisionCache:
    """Bounded O(1) LRU cache for deterministic monitor verdicts."""

    def __init__(self, max_entries: int = 2_048) -> None:
        self.max_entries = max(1, max_entries)
        self._store: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self.hits: int = 0
        self.misses: int = 0

    def get(self, key: str) -> dict[str, Any] | None:
        item = self._store.get(key)
        if item is None:
            self.misses += 1
            return None
        self._store.move_to_end(key)
        self.hits += 1
        return item

    def put(self, key: str, value: dict[str, Any]) -> None:
        if key in self._store:
            self._store.move_to_end(key)
        self._store[key] = value
        while len(self._store) > self.max_entries:
            self._store.popitem(last=False)

    def clear(self) -> None:
        self._store.clear()

    @property
    def size(self) -> int:
        return len(self._store)

    def stats(self) -> dict[str, Any]:
        total = self.hits + self.misses
        return {
            "entries": len(self._store),
            "hits": self.hits,
            "misses": self.misses,
            "hit_rate": round(self.hits / total, 4) if total else 0.0,
        }
