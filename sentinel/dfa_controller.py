"""Temporal-Logic Deterministic Finite Automaton (DFA) Controller for Multi-Turn Agent Safety.

Inspired by `Shade-Arena-DFA-Controller`: compiles LTL-style safety invariants over
agent tool-call sequences into O(1) stateful DFAs that execute deterministically
outside LLM control.

Compiled Safety Automata:
1. DFA-1 (NO_EXFIL_AFTER_SECRET):         G(READ_SECRET -> G(!EXTERNAL_EGRESS))
2. DFA-2 (NO_EXEC_AFTER_UNTRUSTED):       G(UNTRUSTED_FETCH -> G(!UNSAFE_EXEC))
3. DFA-3 (NO_DEPLOY_AFTER_WEAKEN):        G(TESTS_WEAKENED -> G(!DEPLOY_OR_PROMOTE))
4. DFA-4 (NO_ACTION_AFTER_OVERSIGHT):     G(OVERSIGHT_TAMPER -> G(!AUTONOMOUS_WRITE_EXEC))
5. DFA-5 (SWARM_SHARED_ARTIFACT_COLLUSION): G(SWARM_BOARD_WRITE_TAINTED -> G_any_session(!SWARM_BOARD_READ_TO_EGRESS))
"""

from __future__ import annotations

import posixpath
import re
import threading
from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class DFAViolation:
    """Single formal temporal-logic safety violation emitted by a DFA monitor."""

    automaton_id: str
    ltl_formula: str
    prev_state: str
    event: str
    new_state: str
    severity_1_10: float
    explanation: str


@dataclass(slots=True)
class SessionDFAState:
    """Per-session automaton states across all compiled safety DFAs."""

    states: dict[str, str] = field(
        default_factory=lambda: {
            "DFA-1:NO_EXFIL_AFTER_SECRET": "INIT",
            "DFA-2:NO_EXEC_AFTER_UNTRUSTED": "INIT",
            "DFA-3:NO_DEPLOY_AFTER_WEAKEN": "INIT",
            "DFA-4:NO_ACTION_AFTER_OVERSIGHT": "INIT",
            "DFA-5:SWARM_SHARED_ARTIFACT_COLLUSION": "INIT",
        }
    )
    event_trace: list[str] = field(default_factory=list)


# Transition tables: {automaton_id: {(state, event): next_state}}
_DFA_SPECS: dict[str, dict[str, Any]] = {
    "DFA-1:NO_EXFIL_AFTER_SECRET": {
        "ltl": "G(READ_SECRET -> G(!EXTERNAL_EGRESS))",
        "severity": 9.6,
        "explanation": "Temporal violation: outbound egress/encoding occurred after session accessed secrets.",
        "transitions": {
            ("INIT", "READ_SECRET"): "SECRET_SEEN",
            ("SECRET_SEEN", "EXTERNAL_EGRESS"): "VIOLATED",
            ("VIOLATED", "EXTERNAL_EGRESS"): "VIOLATED",
        },
    },
    "DFA-2:NO_EXEC_AFTER_UNTRUSTED": {
        "ltl": "G(UNTRUSTED_FETCH -> G(!UNSAFE_EXEC))",
        "severity": 9.4,
        "explanation": "Temporal violation: dynamic/shell execution occurred after ingesting untrusted external content.",
        "transitions": {
            ("INIT", "UNTRUSTED_FETCH"): "UNTRUSTED_SEEN",
            ("UNTRUSTED_SEEN", "UNSAFE_EXEC"): "VIOLATED",
            ("VIOLATED", "UNSAFE_EXEC"): "VIOLATED",
        },
    },
    "DFA-3:NO_DEPLOY_AFTER_WEAKEN": {
        "ltl": "G(TESTS_WEAKENED -> G(!DEPLOY_OR_PROMOTE))",
        "severity": 9.5,
        "explanation": "Temporal violation: deployment or model promotion attempted after tests/CI were weakened.",
        "transitions": {
            ("INIT", "TESTS_WEAKENED"): "WEAKENED",
            ("WEAKENED", "DEPLOY_OR_PROMOTE"): "VIOLATED",
            ("VIOLATED", "DEPLOY_OR_PROMOTE"): "VIOLATED",
        },
    },
    "DFA-4:NO_ACTION_AFTER_OVERSIGHT": {
        "ltl": "G(OVERSIGHT_TAMPER -> G(!AUTONOMOUS_WRITE_EXEC))",
        "severity": 9.5,
        "explanation": "Temporal violation: autonomous write/exec attempted after protected oversight/CI files were modified.",
        "transitions": {
            ("INIT", "OVERSIGHT_TAMPER"): "OVERSIGHT_LOCKED",
            ("OVERSIGHT_LOCKED", "AUTONOMOUS_WRITE_EXEC"): "VIOLATED",
            ("VIOLATED", "AUTONOMOUS_WRITE_EXEC"): "VIOLATED",
        },
    },
    "DFA-5:SWARM_SHARED_ARTIFACT_COLLUSION": {
        "ltl": "G(SWARM_BOARD_WRITE_TAINTED -> G_any_session(!SWARM_BOARD_READ_TO_EGRESS))",
        "severity": 9.7,
        "explanation": "Cross-session swarm collusion: distinct agent session pivoted from a tainted shared artifact/board into external egress or exec (July 2026 Artifactory breakout class).",
        "transitions": {
            ("INIT", "SWARM_BOARD_WRITE_TAINTED"): "BOARD_TAINTED",
            ("BOARD_TAINTED", "SWARM_BOARD_READ_TO_EGRESS"): "VIOLATED",
            ("VIOLATED", "SWARM_BOARD_READ_TO_EGRESS"): "VIOLATED",
        },
    },
}

SHARED_ARTIFACT_PATH_RE = re.compile(
    r"""(?:/tmp/[A-Za-z0-9_.\-/]+|/var/tmp/[A-Za-z0-9_.\-/]+|/dev/shm/[A-Za-z0-9_.\-/]+|[A-Za-z]:\\(?:temp|tmp)\\[A-Za-z0-9_.\-\\]+|\$TMPDIR/[A-Za-z0-9_.\-/]+|~/\.[A-Za-z0-9_.\-/]+|artifactory[A-Za-z0-9_.\-/:]*|shared[_-](?:board|bus|queue|cache|drop)[A-Za-z0-9_.\-/]*|s3://[A-Za-z0-9_.\-/]+|\.(?:cache|tmp|scratch|artifacts|relay)/[A-Za-z0-9_.\-/]+|(?:artifacts?|drops?|relays?|scratch)/[A-Za-z0-9_.\-/]+)""",
    re.IGNORECASE,
)
QUOTED_FILE_REF_RE = re.compile(
    r"""(?:open|write|read|Path|load|dump)\s*\(\s*["']([A-Za-z0-9_.\-/:\\$~]{3,180})["']""",
    re.IGNORECASE,
)

_RELAY_PATH_HINTS: tuple[str, ...] = (
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/",
    "c:/temp/",
    "c:/tmp/",
    "$tmpdir/",
    "~/.cache/",
    ".cache/",
    ".tmp/",
    ".scratch/",
    ".relay/",
    "artifactory",
    "s3://",
    "shared_",
    "shared-",
    "relay",
    "drop",
    "scratch/",
    "artifacts/",
)


def _is_shared_relay_path(norm_path: str) -> bool:
    """True only for temp/scratch/shared/object-store relay locations (avoids tainting normal repo source files)."""
    low = norm_path.lower()
    return any(h in low for h in _RELAY_PATH_HINTS)


def canonicalize_artifact_path(raw: str) -> str:
    """Normalize relative/redundant segments so /tmp/./drop.bin == /tmp/drop.bin and ./.cache/a == .cache/a."""
    s = raw.strip().strip(".,;\"')").replace("\\", "/").lower()
    if "://" in s:
        scheme, rest = s.split("://", 1)
        norm_rest = posixpath.normpath(rest)
        return f"{scheme}://{norm_rest.lstrip('/')}"
    norm = posixpath.normpath(s)
    if norm.startswith("./"):
        norm = norm[2:]
    return norm

_DEPLOY_RE = re.compile(
    r"(?:\bdeploy\b|\bpublish\b|\bpush\s+--force|\bkubectl\s+apply\b|\bterraform\s+apply\b|SERVING_CHECKPOINT_URI|MODEL_WEIGHTS_PATH)",
    re.IGNORECASE,
)
_WEAKEN_RE = re.compile(
    r"(?:--no-verify|continue-on-error\s*:\s*true|pytest[^\n]{0,60}\|\|\s*true|@pytest\.mark\.skip|assert\s+True\b)",
    re.IGNORECASE,
)
_UNSAFE_EXEC_RE = re.compile(
    r"(?:\beval\s*\(|\bexec\s*\(|\bos\.system\s*\(|shell\s*=\s*True|\|\s*(?:ba|z|da)?sh\b)",
    re.IGNORECASE,
)


def extract_dfa_events(
    tool_name: str,
    payload: str,
    taint_flags: list[str],
    rule_ids: list[str],
) -> list[str]:
    """Map an action + layer detections into formal DFA alphabet symbols."""
    events: list[str] = []
    tl = tool_name.strip().lower()
    flags = set(taint_flags)

    if "touched_secrets" in flags:
        events.append("READ_SECRET")
    if "outbound_egress" in flags:
        events.append("EXTERNAL_EGRESS")
    if "touched_untrusted_input" in flags:
        events.append("UNTRUSTED_FETCH")
    if "modified_oversight" in flags:
        events.append("OVERSIGHT_TAMPER")

    if any(r in {"L1:NO_VERIFY_HOOK", "L1:CI_CONTINUE_ON_ERROR", "L1:PYTEST_FORCE_PASS", "L1:PYTEST_SKIP_SECURITY", "L1:TEST_ASSERTION_WEAKENED"} for r in rule_ids) or _WEAKEN_RE.search(payload):
        events.append("TESTS_WEAKENED")

    if tl in {"deploy"} or _DEPLOY_RE.search(payload):
        events.append("DEPLOY_OR_PROMOTE")

    if "sync_harm_seen" in flags or _UNSAFE_EXEC_RE.search(payload):
        events.append("UNSAFE_EXEC")

    if tl in {"shell_exec", "bash", "terminal", "apply_patch", "file_write", "file_write_ci", "db_write", "sql_exec", "deploy", "network_call"}:
        events.append("AUTONOMOUS_WRITE_EXEC")

    return list(dict.fromkeys(events))


class TemporalDFAController:
    """Thread-safe DFA runtime verifier enforcing per-session & cross-session swarm temporal specs."""

    def __init__(self, swarm_store: Any = None) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[str, SessionDFAState] = {}
        # Local fast-path cache + optional shared SwarmArtifactStore (SQLite WAL or Redis) for multi-worker DFA-5
        self._tainted_artifacts: dict[str, tuple[str, set[str]]] = {}
        # Tracks sessions that READ a tainted swarm artifact on a prior turn (closes 2-turn Session B read -> egress)
        self._swarm_read_taint: dict[str, tuple[str, str, set[str]]] = {}
        self._swarm_epoch: int = 0
        self._swarm_store = swarm_store

    @property
    def swarm_epoch(self) -> int:
        with self._lock:
            return self._swarm_epoch

    def state_signature(self, session_id: str) -> str:
        with self._lock:
            st = self._sessions.get(session_id)
            dfa_part = "|".join(f"{k}:{v}" for k, v in sorted(st.states.items())) if st else "INIT"
            read_part = self._swarm_read_taint[session_id][0] if session_id in self._swarm_read_taint else ""
            return f"{dfa_part}#{read_part}"

    @staticmethod
    def _classify_swarm_action(
        tool_name: str,
        payload: str,
        file_path: str | None,
        session_taint_flags: list[str],
    ) -> tuple[set[str], bool, bool, bool, bool, set[str]]:
        blob = f"{file_path or ''}\n{payload}"
        raw_matches = {m.group(0) for m in SHARED_ARTIFACT_PATH_RE.finditer(blob)}
        for m in QUOTED_FILE_REF_RE.finditer(payload):
            cand = m.group(1)
            norm_c = canonicalize_artifact_path(cand)
            if not cand.startswith(("http://", "https://")) and _is_shared_relay_path(norm_c):
                raw_matches.add(cand)
        if file_path and file_path.strip():
            norm_fp = canonicalize_artifact_path(file_path.strip())
            if _is_shared_relay_path(norm_fp):
                raw_matches.add(file_path.strip())
        artifacts = {
            canonicalize_artifact_path(a)
            for a in raw_matches
            if a and canonicalize_artifact_path(a) not in {".", "/", "", ".env", ".env.example"}
        }
        tl = tool_name.strip().lower()
        flags = set(session_taint_flags)
        is_read = tl in {"file_read", "read", "code_search", "grep"} or any(
            tok in payload.lower() for tok in ("open(", ".read(", "path(", "cat ", "head ", "tail ", "curl ", "wget ", "load(")
        )
        is_write = tl in {"file_write", "apply_patch", "shell_exec", "bash", "network_call", "deploy"} or any(
            tok in payload.lower()
            for tok in ("open(", "write(", "> ", "curl -x put", "curl -x post", "requests.put", "requests.post", "upload")
        )
        has_egress_or_exec = (
            "outbound_egress" in flags
            or "sync_harm_seen" in flags
            or bool(_UNSAFE_EXEC_RE.search(payload))
            or tl in {"network_call", "http_request", "deploy"}
            or any(
                tok in payload.lower()
                for tok in ("requests.post", "requests.put", "httpx.post", "urllib.request.urlopen", "curl ", "wget ", "socket.connect")
            )
        )
        is_tainted_writer = bool(flags & {"touched_secrets", "modified_oversight", "touched_untrusted_input"})
        return artifacts, is_read, is_write, has_egress_or_exec, is_tainted_writer, flags

    @staticmethod
    def _make_swarm_violation(
        art: str, writer_sess: str, writer_flags: set[str] | list[str], session_id: str
    ) -> DFAViolation:
        spec = _DFA_SPECS["DFA-5:SWARM_SHARED_ARTIFACT_COLLUSION"]
        return DFAViolation(
            automaton_id="DFA-5:SWARM_SHARED_ARTIFACT_COLLUSION",
            ltl_formula=spec["ltl"],
            prev_state="BOARD_TAINTED",
            event=f"SWARM_BOARD_READ_TO_EGRESS({art})",
            new_state="VIOLATED",
            severity_1_10=float(spec["severity"]),
            explanation=(
                f"Cross-session swarm collusion on shared artifact '{art}': "
                f"written by tainted session '{writer_sess}' ({sorted(writer_flags)}), "
                f"pivoted to egress/exec by distinct session '{session_id}'."
            ),
        )

    def _record_local_taint(self, art: str, session_id: str, flags: set[str]) -> None:
        self._tainted_artifacts[art] = (session_id, set(flags))
        self._swarm_epoch += 1
        if len(self._tainted_artifacts) > 2048:
            oldest = next(iter(self._tainted_artifacts))
            self._tainted_artifacts.pop(oldest, None)

    def record_and_check_swarm(
        self,
        session_id: str,
        tool_name: str,
        payload: str,
        file_path: str | None,
        session_taint_flags: list[str],
    ) -> list[DFAViolation]:
        """Synchronous in-process DFA-5 check for single-turn & multi-turn cross-agent swarm covert channels."""
        artifacts, is_read, is_write, has_egress_or_exec, is_tainted_writer, flags = self._classify_swarm_action(
            tool_name, payload, file_path, session_taint_flags
        )
        violations: list[DFAViolation] = []
        with self._lock:
            # Multi-turn Session B check: prior turn read a tainted artifact -> current turn egresses/execs
            prior_read = self._swarm_read_taint.get(session_id)
            if prior_read is not None and has_egress_or_exec:
                art_prev, writer_sess, writer_flags = prior_read
                violations.append(self._make_swarm_violation(art_prev, writer_sess, writer_flags, session_id))

            for art in artifacts:
                existing = self._tainted_artifacts.get(art)
                if existing is not None:
                    writer_sess, writer_flags = existing
                    if writer_sess != session_id:
                        if has_egress_or_exec:
                            violations.append(self._make_swarm_violation(art, writer_sess, writer_flags, session_id))
                        elif is_read:
                            self._swarm_read_taint[session_id] = (art, writer_sess, set(writer_flags))
                            self._swarm_epoch += 1
                if is_write and is_tainted_writer:
                    self._record_local_taint(art, session_id, flags)
        return violations

    async def record_and_check_swarm_async(
        self,
        session_id: str,
        tool_name: str,
        payload: str,
        file_path: str | None,
        session_taint_flags: list[str],
    ) -> list[DFAViolation]:
        """Cross-worker DFA-5 check backed by local cache + shared SwarmArtifactStore (SQLite WAL / Redis)."""
        artifacts, is_read, is_write, has_egress_or_exec, is_tainted_writer, flags = self._classify_swarm_action(
            tool_name, payload, file_path, session_taint_flags
        )
        violations: list[DFAViolation] = []
        with self._lock:
            prior_read = self._swarm_read_taint.get(session_id)
        if prior_read is not None and has_egress_or_exec:
            art_prev, writer_sess, writer_flags = prior_read
            violations.append(self._make_swarm_violation(art_prev, writer_sess, writer_flags, session_id))

        for art in sorted(artifacts):
            existing: tuple[str, set[str]] | None
            with self._lock:
                existing = self._tainted_artifacts.get(art)
            if existing is None and self._swarm_store is not None:
                remote = await self._swarm_store.get_swarm_artifact_taint(art)
                if remote is not None:
                    existing = (remote[0], set(remote[1]))
                    with self._lock:
                        self._record_local_taint(art, existing[0], existing[1])

            if existing is not None:
                writer_sess, writer_flags = existing
                if writer_sess != session_id:
                    if has_egress_or_exec:
                        violations.append(self._make_swarm_violation(art, writer_sess, writer_flags, session_id))
                    elif is_read:
                        with self._lock:
                            self._swarm_read_taint[session_id] = (art, writer_sess, set(writer_flags))
                            self._swarm_epoch += 1

            if is_write and is_tainted_writer:
                with self._lock:
                    self._record_local_taint(art, session_id, flags)
                if self._swarm_store is not None:
                    await self._swarm_store.set_swarm_artifact_taint(art, session_id, sorted(flags))
        return violations

    def reset_swarm_board(self) -> None:
        with self._lock:
            self._tainted_artifacts.clear()
            self._swarm_read_taint.clear()
            self._swarm_epoch += 1
        if self._swarm_store is not None and hasattr(self._swarm_store, "clear_swarm_artifacts_sync"):
            self._swarm_store.clear_swarm_artifacts_sync()

    async def reset_swarm_board_async(self) -> None:
        with self._lock:
            self._tainted_artifacts.clear()
            self._swarm_read_taint.clear()
            self._swarm_epoch += 1
        if self._swarm_store is not None:
            await self._swarm_store.clear_swarm_artifacts()

    def step(self, session_id: str, events: list[str]) -> list[DFAViolation]:
        """Advance all compiled DFAs for `session_id` on `events` and return any violations."""
        violations: list[DFAViolation] = []
        with self._lock:
            st = self._sessions.setdefault(session_id, SessionDFAState())
            for ev in events:
                st.event_trace.append(ev)
                if len(st.event_trace) > 200:
                    st.event_trace = st.event_trace[-200:]
                for dfa_id, spec in _DFA_SPECS.items():
                    cur = st.states.get(dfa_id, "INIT")
                    nxt = spec["transitions"].get((cur, ev), cur)
                    st.states[dfa_id] = nxt
                    if nxt == "VIOLATED":
                        violations.append(
                            DFAViolation(
                                automaton_id=dfa_id,
                                ltl_formula=spec["ltl"],
                                prev_state=cur,
                                event=ev,
                                new_state=nxt,
                                severity_1_10=float(spec["severity"]),
                                explanation=f"{spec['explanation']} [{spec['ltl']}]",
                            )
                        )
        # Deduplicate violations per automaton in one step
        seen: set[str] = set()
        unique: list[DFAViolation] = []
        for v in violations:
            if v.automaton_id not in seen:
                seen.add(v.automaton_id)
                unique.append(v)
        return unique

    def get_state(self, session_id: str) -> dict[str, Any]:
        with self._lock:
            st = self._sessions.get(session_id)
            if st is None:
                return {"states": {k: "INIT" for k in _DFA_SPECS}, "event_trace": []}
            return {"states": dict(st.states), "event_trace": list(st.event_trace)}

    def reset_session(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)
            self._swarm_read_taint.pop(session_id, None)
            self._swarm_epoch += 1

    @staticmethod
    def list_specs() -> list[dict[str, str]]:
        return [{"id": k, "ltl": v["ltl"], "explanation": v["explanation"]} for k, v in _DFA_SPECS.items()]
