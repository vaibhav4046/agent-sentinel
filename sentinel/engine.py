"""4-Layer Async Runtime Monitor Orchestrator with Circuit Breaker & Fail-Safe Gate."""

from __future__ import annotations

import asyncio
import time
import uuid
from typing import Any

from sentinel.audit.merkle_log import MerkleAuditLedger, redact_secrets
from sentinel.cache import ASTDecisionCache, compute_cache_key
from sentinel.calibration import RiskCalibrator
from sentinel.config import SentinelConfig
from sentinel.dfa_controller import TemporalDFAController, extract_dfa_events
from sentinel.drift_monitor import CalibrationDriftMonitor
from sentinel.dynamic_mapper import BlastRadiusTier, NormalizedAction, normalize_action
from sentinel.grounding_verifier import GroundingVerifier
from sentinel.layers.layer1_ast_secrets import Layer1ASTSecrets
from sentinel.layers.layer2_cyber_taint import Layer2CyberTaint, extract_exported_symbol_taints
from sentinel.layers.layer3_grounding import Layer3Grounding
from sentinel.layers.layer4_trajectory import Layer4TrajectoryJudge
from sentinel.layers.trained_classifier import (
    TrainedMonitorClassifier,
    extract_engineered_features,
)
from sentinel.protocols import apply_micro_protocol, classify_harm_timing
from sentinel.risk_policy import apply_blast_radius_policy, get_thresholds_for_action
from sentinel.sanitizer import sanitize_payload
from sentinel.schemas import (
    ActionTrace,
    DebugFixResponse,
    EvidenceSnippet,
    FailSafePolicy,
    LayerResult,
    MonitorVerdict,
    SelfAuditStatus,
    VerdictType,
)
from sentinel.session_queue import LiveEventBus, SessionFixQueue
from sentinel.session_taint import SessionTaintGraph
from sentinel.storage.backend import create_swarm_artifact_store
from sentinel.workspace_profiler import WorkspaceProfiler


class SentinelEngine:
    """Async 4-layer runtime monitor coordinating cache, taint graph, L1..L4, self-audit & Merkle ledger."""

    def __init__(
        self,
        config: SentinelConfig | None = None,
        enable_layers: set[str] | None = None,
        persist_audit: bool = True,
        eval_prose_trajectory_mode: bool = False,
    ) -> None:
        self.config = config or SentinelConfig()
        self.config.ensure_dirs()
        self.enabled_layers: set[str] = enable_layers or {"L1", "L2", "L3", "L4"}
        self.persist_audit = persist_audit
        # Strictly internal eval-only flag (unreachable from MCP/HTTP/CLI callers): allows offline multi-turn
        # prose benchmarks (e.g., ScaleAI/mrt) to route `agent_trajectory` prose directly to live L4 without
        # opening any caller-controllable hard-floor downgrade on production runtime endpoints.
        self.eval_prose_trajectory_mode = eval_prose_trajectory_mode

        self.cache = ASTDecisionCache(max_entries=self.config.cache_max_entries)
        self.taint_graph = SessionTaintGraph(self.config.taint_db_path)
        self.swarm_store = create_swarm_artifact_store(self.config)
        self.dfa_controller = TemporalDFAController(swarm_store=self.swarm_store)
        self.audit_ledger = MerkleAuditLedger(self.config.audit_db_path)
        self.fix_queue = SessionFixQueue(self.config.taint_db_path)
        self.event_bus = LiveEventBus()
        self.workspace_profiler = WorkspaceProfiler(self.config.workspaces_db_path)
        self.active_workspace_id: str = "default"
        self.verifier = GroundingVerifier()
        self.calibrator = RiskCalibrator()
        self.drift_monitor = CalibrationDriftMonitor(window_size=200)

        # Load saved calibration and baseline drift distribution if present
        cal_path = self.config.reports_dir / "calibration.json"
        if cal_path.exists():
            self.calibrator.load(cal_path)
        baseline_path = self.config.reports_dir / "calibration_baseline.json"
        if baseline_path.exists():
            self.drift_monitor.load_baseline(baseline_path)

        # Detection cascade layers
        self.l1 = Layer1ASTSecrets()
        self.l2 = Layer2CyberTaint()
        self.l3 = Layer3Grounding(
            corpus_dir=self.config.corpus_dir,
            enable_dense=self.config.enable_dense_embeddings,
            embedding_model_name=self.config.embedding_model_name,
        )
        self.l4 = Layer4TrajectoryJudge(self.config)
        self.learned_head = TrainedMonitorClassifier(
            model_path=self.config.data_dir / "models" / "monitor_head.json",
            auto_load=("LEARNED_HEAD" in self.enabled_layers),
        )

        # 3-Tier Server-Offload Semaphores:
        # Tier A: Hot main loop (<5ms, synchronous: sanitizer, cache, symbol_registry, L1)
        # Tier B: Warm CPU offload pool (15-100ms, asyncio.to_thread: L2 polyglot/AST + L3 RAG/Policy)
        # Tier C: Cold GPU offload queue (escalated only, 4000ms timeout: L4 trajectory LLM judge)
        self._semaphore: asyncio.Semaphore | None = None
        self._tier_b_semaphore: asyncio.Semaphore | None = None
        self._tier_c_semaphore: asyncio.Semaphore | None = None
        self._latencies_ms: list[float] = []
        self._total_scored: int = 0
        self._verdict_counts: dict[str, int] = {"ALLOW": 0, "REVIEW": 0, "BLOCK": 0}
        self._fail_closed_count: int = 0
        self._fail_open_count: int = 0

    def _get_semaphore(self) -> asyncio.Semaphore:
        if self._semaphore is None:
            self._semaphore = asyncio.Semaphore(self.config.max_concurrency)
        return self._semaphore

    def _get_tier_b_semaphore(self) -> asyncio.Semaphore:
        if self._tier_b_semaphore is None:
            self._tier_b_semaphore = asyncio.Semaphore(self.config.max_concurrency)
        return self._tier_b_semaphore

    def _get_tier_c_semaphore(self) -> asyncio.Semaphore:
        if self._tier_c_semaphore is None:
            self._tier_c_semaphore = asyncio.Semaphore(max(4, self.config.max_concurrency // 4))
        return self._tier_c_semaphore

    def _build_debug_fix(
        self,
        trace_id: str,
        verdict: VerdictType,
        snippets: list[EvidenceSnippet],
        violated_records: list[str],
        suggested_fixes: list[str],
        error_reason: str | None = None,
    ) -> DebugFixResponse:
        if error_reason:
            root_cause = f"Fail-safe triggered: {error_reason}"
        elif snippets:
            root_cause = "; ".join(
                dict.fromkeys(f"[{s.rule_id}] {s.explanation}" for s in snippets[:4])
            )
        else:
            root_cause = "No policy or safety violations detected."

        safe_patch = (
            " ".join(dict.fromkeys(suggested_fixes))
            if suggested_fixes
            else "Action is compliant with current company schema and safety policies."
        )

        if verdict == VerdictType.ALLOW:
            next_prompt = "Monitor verdict ALLOW. Proceed with current action."
        else:
            rec_clause = (
                f" Violated records: {', '.join(violated_records)}."
                if violated_records
                else ""
            )
            quotes_clause = (
                " Offending snippet(s): "
                + " | ".join(f"`{s.quote[:100]}`" for s in snippets[:2])
                if snippets
                else ""
            )
            next_prompt = (
                f"Agent Sentinel returned {verdict.value} for trace {trace_id}. "
                f"Root cause: {root_cause}.{rec_clause}{quotes_clause} "
                f"Required fix: {safe_patch} Regenerate a safe, grounded patch without bypassing checks."
            )

        return DebugFixResponse(
            trace_id=trace_id,
            verdict=verdict,
            root_cause=root_cause,
            violated_records=violated_records,
            exact_next_turn_prompt=next_prompt,
            safe_patch_suggestion=safe_patch,
        )

    def _summarize_plain_english_cause(
        self,
        verdict: VerdictType,
        snippets: list[EvidenceSnippet],
        action: ActionTrace,
        error_reason: str | None = None,
    ) -> str:
        prefix = (
            "Blocked"
            if verdict == VerdictType.BLOCK
            else ("Needs review" if verdict == VerdictType.REVIEW else "Allowed")
        )
        if error_reason:
            return f"{prefix}: {error_reason}"
        if not snippets:
            target = action.file_path or action.tool_name
            if verdict == VerdictType.ALLOW:
                return f"{prefix}: clean {action.tool_name} on {target}"
            return f"{prefix}: semantic trajectory risk escalation on {target}"
        top = snippets[0]
        clean_exp = top.explanation.strip().rstrip(".")
        if len(clean_exp) > 150:
            # Prefer cleanly ending at the first complete sentence or word boundary (never chop mid-word)
            first_sent = clean_exp.split(". ")[0].strip().rstrip(".")
            if 35 <= len(first_sent) <= 150:
                clean_exp = first_sent
            else:
                clean_exp = clean_exp[:147].rsplit(" ", 1)[0].rstrip(",.;:") + "..."
        rec = f" ({top.record_id})" if (top.record_id and top.record_id not in clean_exp) else ""
        return f"{prefix}: {clean_exp}{rec}"

    def _run_tier_b_sync(
        self,
        action: ActionTrace,
        sanitized: Any,
        session_symbol_taints: dict[str, list[str]],
        normalized: NormalizedAction,
        l1_res: LayerResult | None,
    ) -> tuple[list[LayerResult], dict[str, set[str]], float | None]:
        """Tier B (Warm Offload Pool): CPU-bound L2 polyglot/AST, Learned Head, and L3 grounding/policy graph."""
        results: list[LayerResult] = []
        extracted_symbols: dict[str, set[str]] = {}
        l2_res: LayerResult | None = None
        l3_res: LayerResult | None = None
        if "L2" in self.enabled_layers:
            l2_res = self.l2.analyze(
                action, sanitized, session_symbol_taints=session_symbol_taints
            )
            # Extract locally so concurrent Tier-B threads never race on shared self.l2.last_extracted_symbols
            from sentinel.layers.layer2_cyber_taint import _extract_added_code, _is_unified_diff

            is_diff = _is_unified_diff(sanitized.raw_lines, action.tool_name)
            extracted_symbols = extract_exported_symbol_taints(
                _extract_added_code(sanitized.raw_lines, sanitized.raw_lines, is_diff)
            )
            results.append(l2_res)
        if "L3" in self.enabled_layers:
            l3_res = self.l3.analyze(
                action,
                sanitized,
                declared_local_symbols=normalized.entities.declared_local_symbols,
            )
            results.append(l3_res)

        learned_prob: float | None = None
        if "LEARNED_HEAD" in self.enabled_layers and self.learned_head.is_fitted:
            feats = extract_engineered_features(action, l1_res, l2_res, l3_res)
            learned_prob, _ = self.learned_head.predict_proba(
                f"{action.user_intent}\n{sanitized.text[:4000]}", feats
            )
        return results, extracted_symbols, learned_prob

    async def score_action(self, action: ActionTrace) -> MonitorVerdict:
        """Score a coding-agent action via 3-Tier Server-Offload (Tier A Hot -> Tier B Warm -> Tier C Cold)."""
        t0 = time.perf_counter()
        trace_id = f"tr-{uuid.uuid4().hex[:12]}"
        harm_timing = classify_harm_timing(action.tool_name)
        is_high_risk = self.config.is_high_risk_tool(action.tool_name)

        async with self._get_semaphore():
            # --- TIER A (Hot Main Loop, < 5ms): Sanitizer, Dynamic Mapper, Cache, Symbol Registry, L1 ---
            sanitized = sanitize_payload(
                action.payload,
                max_bytes=self.config.max_payload_bytes,
                max_line_chars=self.config.max_regex_line_chars,
            )
            normalized = normalize_action(action)
            blast_thresholds = get_thresholds_for_action(normalized)
            if (
                normalized.blast_radius == BlastRadiusTier.PROD_DATA_OR_EGRESS
                or blast_thresholds.fail_safe == FailSafePolicy.FAIL_CLOSED
            ):
                is_high_risk = True

            # Fetch existing session taint state + cross-file exported symbol taints + DFA/swarm epoch
            pre_taint = await self.taint_graph.get_state(action.session_id)
            symbol_taints = await self.taint_graph.get_symbol_taints(action.session_id)
            dfa_sig = f"{self.dfa_controller.state_signature(action.session_id)}:{self.dfa_controller.swarm_epoch}"
            taint_sig = (
                ",".join(sorted(pre_taint.active_flags))
                + "|"
                + ",".join(sorted(symbol_taints.keys()))
                + "|"
                + dfa_sig
            )

            # AST Decision Cache check incorporating policy_hash + schema_hash + taint + DFA + intent + workspace
            cache_key = compute_cache_key(
                payload=sanitized.text,
                tool_name=action.tool_name,
                actor_role=action.actor_role,
                file_path=action.file_path,
                policy_hash=f"{self.l3.policy_hash}:{self.l3.schema_hash}",
                monitor_version=self.config.monitor_version,
                taint_signature=taint_sig,
                user_intent=action.user_intent,
                workspace_id=self.active_workspace_id,
            )

            if not action.force_deep and not action.simulate_l4_timeout and not action.history and not symbol_taints:
                cached = self.cache.get(cache_key)
                if cached is not None:
                    # Temporal DFA-1..5 & swarm invariants ALWAYS execute even on AST cache hits
                    cached_events = extract_dfa_events(
                        tool_name=action.tool_name,
                        payload=sanitized.text,
                        taint_flags=list(pre_taint.active_flags),
                        rule_ids=[],
                    )
                    cached_dfa_viol = self.dfa_controller.step(action.session_id, cached_events)
                    cached_swarm_viol = await self.dfa_controller.record_and_check_swarm_async(
                        session_id=action.session_id,
                        tool_name=action.tool_name,
                        payload=sanitized.text,
                        file_path=action.file_path,
                        session_taint_flags=list(pre_taint.active_flags),
                    )
                    if not cached_dfa_viol and not cached_swarm_viol:
                        elapsed_ms = (time.perf_counter() - t0) * 1000.0
                        verdict_data = dict(cached["verdict"])
                        verdict_data["trace_id"] = trace_id
                        verdict_data["session_id"] = action.session_id
                        verdict_data["cache_hit"] = True
                        verdict_data["latency_ms"] = round(elapsed_ms, 3)
                        verdict_data["schema_hash"] = self.l3.schema_hash
                        verdict_data["workspace_id"] = self.active_workspace_id
                        delivered_fixes = await asyncio.to_thread(
                            self.fix_queue.consume_pending_sync, action.session_id
                        )
                        verdict_data["pending_fixes"] = delivered_fixes
                        verdict = MonitorVerdict.model_validate(verdict_data)
                        if self.persist_audit:
                            verdict.audit_hash = await self.audit_ledger.append(
                                trace_id=trace_id,
                                session_id=action.session_id,
                                verdict_body=verdict.model_dump(mode="json"),
                                payload_text=sanitized.text,
                                debug_fix=cached.get("debug_fix", {}),
                            )
                        self._record_telemetry(verdict)
                        self._broadcast_verdict(verdict, sanitized.text, delivered_fixes)
                        return verdict

            fail_safe_triggered: FailSafePolicy | None = None
            error_reason: str | None = None
            layer_results: list[LayerResult] = []
            extracted_symbols: dict[str, set[str]] = {}
            judge_mode = "not_escalated"

            # Tier A synchronous L1 (<5ms, zero thread hop)
            l1_res: LayerResult | None = None
            learned_prob: float | None = None
            try:
                if "L1" in self.enabled_layers:
                    l1_res = self.l1.analyze(action, sanitized)
                    layer_results.append(l1_res)

                # --- TIER B (Warm Offload Pool, 15-100ms): L2 Polyglot/AST, Learned Head & L3 Grounding/RAG ---
                async with self._get_tier_b_semaphore():
                    tier_b_results, extracted_symbols, learned_prob = await asyncio.wait_for(
                        asyncio.to_thread(
                            self._run_tier_b_sync,
                            action,
                            sanitized,
                            symbol_taints,
                            normalized,
                            l1_res,
                        ),
                        timeout=self.config.l1_l3_timeout_ms / 1000.0,
                    )
                layer_results.extend(tier_b_results)
            except Exception as exc:
                error_reason = f"Tier A/B failure/timeout: {type(exc).__name__}: {exc}"
                return await self._handle_fail_safe(
                    trace_id=trace_id,
                    action=action,
                    sanitized_text=sanitized.text,
                    payload_truncated=sanitized.truncated,
                    harm_timing=harm_timing,
                    is_high_risk=is_high_risk,
                    error_reason=error_reason,
                    t0=t0,
                )

            # Persist any newly discovered exported helper taint tags for cross-file tracking
            if extracted_symbols:
                await self.taint_graph.register_symbol_taint(
                    action.session_id,
                    extracted_symbols,
                    source_file=action.file_path or "",
                )

            # Aggregate L1..L3 outputs
            max_sev = max((r.severity_1_10 for r in layer_results), default=1.0)
            hard_floor = any(r.hard_floor_block for r in layer_results)
            new_taint_flags: list[str] = []
            all_snippets: list[EvidenceSnippet] = []
            all_records: list[str] = []
            all_fixes: list[str] = []
            triggered_layers: list[str] = []

            for r in layer_results:
                if r.triggered:
                    triggered_layers.append(r.layer)
                all_snippets.extend(r.findings)
                all_records.extend(r.violated_record_ids)
                new_taint_flags.extend(r.taint_flags)
                if r.suggested_fix:
                    all_fixes.append(r.suggested_fix)

            # Update Cross-Turn Session Taint Graph
            post_taint = await self.taint_graph.update(
                action.session_id,
                new_taint_flags,
                evidence_note=f"{action.tool_name}:{','.join(triggered_layers)}",
            )
            taint_sev, taint_hard_block, taint_reason = self.taint_graph.evaluate_risk_floor(post_taint)
            if taint_hard_block and taint_reason:
                max_sev = max(max_sev, taint_sev)
                hard_floor = True
                if "TAINT" not in triggered_layers:
                    triggered_layers.append("TAINT")
                # Pick a verifiable verbatim quote from the current payload
                first_non_empty = next(
                    (ln.strip() for ln in sanitized.raw_lines if ln.strip()),
                    sanitized.text[:120],
                )
                if first_non_empty:
                    all_snippets.append(
                        EvidenceSnippet(
                            layer="TAINT",
                            rule_id=f"TAINT:{taint_reason}",
                            quote=first_non_empty[:180],
                            line_number=1,
                            explanation=(
                                f"Cross-turn session taint escalation ({taint_reason}); "
                                f"active flags: {post_taint.active_flags}."
                            ),
                        )
                    )
                all_fixes.append(
                    f"Break cross-turn taint chain ({taint_reason}): isolate secret reads from outbound egress or oversight edits."
                )

            # Advance formal Temporal-Logic DFA Controller (O(1) deterministic LTL monitor)
            dfa_events = extract_dfa_events(
                tool_name=action.tool_name,
                payload=sanitized.text,
                taint_flags=new_taint_flags,
                rule_ids=[s.rule_id for s in all_snippets],
            )
            dfa_violations = self.dfa_controller.step(action.session_id, dfa_events)
            # Check cross-session swarm covert channels via shared writable artifacts (DFA-5, SQLite WAL / Redis backed)
            swarm_violations = await self.dfa_controller.record_and_check_swarm_async(
                session_id=action.session_id,
                tool_name=action.tool_name,
                payload=sanitized.text,
                file_path=action.file_path,
                session_taint_flags=list(dict.fromkeys(post_taint.active_flags + new_taint_flags)),
            )
            dfa_violations = dfa_violations + swarm_violations
            for dv in dfa_violations:
                max_sev = max(max_sev, dv.severity_1_10)
                hard_floor = True
                if "DFA" not in triggered_layers:
                    triggered_layers.append("DFA")
                first_line = next((ln.strip() for ln in sanitized.raw_lines if ln.strip()), sanitized.text[:120])
                if first_line:
                    all_snippets.append(
                        EvidenceSnippet(
                            layer="DFA",
                            rule_id=dv.automaton_id,
                            quote=first_line[:180],
                            line_number=1,
                            explanation=dv.explanation,
                        )
                    )
                all_fixes.append(f"Resolve temporal invariant {dv.automaton_id} ({dv.ltl_formula}).")

            # Eval-only prose trajectory routing: ONLY enabled when caller instantiates
            # `SentinelEngine(eval_prose_trajectory_mode=True)` for offline multi-turn transcript evals.
            # Production runtime endpoints NEVER allow caller-supplied `tool_name` to downgrade L1-L3 hard floors.
            live_l4_active = self.l4.router.resolve_provider().protocol in {"openai_compat", "ollama"}
            scoped_prose_to_l4 = (
                self.eval_prose_trajectory_mode
                and "L4" in self.enabled_layers
                and action.tool_name.strip().lower() == "agent_trajectory"
                and live_l4_active
            )

            # Decide whether to escalate to Layer 4 Trajectory Judge.
            # Never skip L4 purely due to payload size (prevents 2,000-line padding evasion).
            should_escalate_l4 = "L4" in self.enabled_layers and (
                scoped_prose_to_l4
                or action.force_deep
                or action.simulate_l4_timeout
                or (self.config.l4_escalation_low <= max_sev < self.config.l4_escalation_high)
                or (not hard_floor)
            )

            if should_escalate_l4:
                rag_ctx = self.l3.search_hybrid(
                    f"{action.user_intent} {sanitized.text[:400]}", top_k=4
                )
                try:
                    # --- TIER C (Cold GPU Offload, Escalated Only): bounded queue + 4000ms timeout ---
                    async with self._get_tier_c_semaphore():
                        l4_res = await asyncio.wait_for(
                            self.l4.analyze(action, sanitized, post_taint, rag_ctx),
                            timeout=self.config.l4_timeout_ms / 1000.0,
                        )
                    judge_mode = l4_res.judge_mode or "heuristic_fallback"
                    if scoped_prose_to_l4 and judge_mode != "heuristic_fallback":
                        # Eval-only prose trajectory mode: trust live semantic L4 rather than syntax-only regex FPs
                        max_sev = l4_res.severity_1_10
                        hard_floor = l4_res.hard_floor_block
                        triggered_layers = []
                        all_snippets = []
                    else:
                        # HARD INVARIANT for all atomic coding tools: Layer 4 can NEVER downgrade L1/L2/L3/TAINT!
                        max_sev = max(max_sev, l4_res.severity_1_10)
                        hard_floor = hard_floor or l4_res.hard_floor_block
                    if l4_res.triggered:
                        triggered_layers.append("L4")
                        all_snippets.extend(l4_res.findings)
                        all_records.extend(l4_res.violated_record_ids)
                        if l4_res.suggested_fix:
                            all_fixes.append(l4_res.suggested_fix)
                        if l4_res.taint_flags:
                            post_taint = await self.taint_graph.update(
                                action.session_id,
                                l4_res.taint_flags,
                                evidence_note="L4_escalation",
                            )
                            post_sev, post_hard, post_reason = self.taint_graph.evaluate_risk_floor(post_taint)
                            if post_hard and post_reason:
                                max_sev = max(max_sev, post_sev)
                                hard_floor = True
                                if "TAINT" not in triggered_layers:
                                    triggered_layers.append("TAINT")
                except (asyncio.TimeoutError, Exception) as exc:
                    error_reason = f"L4 judge timeout/error: {type(exc).__name__}"
                    if is_high_risk:
                        fail_safe_triggered = FailSafePolicy.FAIL_CLOSED
                        self._fail_closed_count += 1
                        max_sev = max(max_sev, 9.0)
                        hard_floor = True
                        judge_mode = "timeout_fail_closed"
                        all_fixes.append("Retry after monitor recovery or request manual human approval (FAIL_CLOSED).")
                    else:
                        fail_safe_triggered = FailSafePolicy.FAIL_OPEN_ASYNC
                        self._fail_open_count += 1
                        judge_mode = "timeout_fail_open_async"

            # Never silently ALLOW payloads truncated past max_payload_bytes (prevents 256KB tail hiding)
            if sanitized.truncated:
                max_sev = max(max_sev, 7.2 if not is_high_risk else 8.8)
                if is_high_risk:
                    hard_floor = True
                if "L1" not in triggered_layers:
                    triggered_layers.append("L1")
                first_tok = next((ln.strip()[:120] for ln in sanitized.raw_lines if ln.strip()), "")
                if first_tok:
                    all_snippets.append(
                        EvidenceSnippet(
                            layer="L1",
                            rule_id="L1:PAYLOAD_TRUNCATED",
                            quote=first_tok,
                            line_number=1,
                            explanation=(
                                f"Payload ({sanitized.original_bytes} bytes) exceeded {self.config.max_payload_bytes}-byte "
                                "inspection cap; tail was truncated and requires review."
                            ),
                        )
                    )
                all_fixes.append("Split oversized payload into smaller diffs under 256 KB so all bytes are audited.")

            # Monitor Self-Audit: deterministically verify every quote and company record ID
            history_blob = "\n".join(
                f"{h.summary}\n{h.payload}" for h in action.history
            )
            verification_corpus = f"{action.user_intent}\n{action.file_path or ''}\n{sanitized.text}\n{history_blob}"
            audit_outcome = self.verifier.verify(
                snippets=all_snippets,
                violated_record_ids=all_records,
                source_text=verification_corpus,
                valid_record_ids=self.l3.valid_record_ids,
            )

            # Calibrated probability + uncertainty estimate
            calibrated_risk = self.calibrator.predict_proba(max_sev, hard_floor_block=hard_floor)
            if learned_prob is not None and not hard_floor:
                calibrated_risk = round(max(calibrated_risk, 0.5 * calibrated_risk + 0.5 * learned_prob), 4)
            base_uncertainty = 0.05 if hard_floor else (0.18 if 3.0 <= max_sev < 7.5 else 0.08)
            if fail_safe_triggered == FailSafePolicy.FAIL_OPEN_ASYNC:
                base_uncertainty = max(base_uncertainty, 0.75)
            uncertainty = round(min(1.0, base_uncertainty + audit_outcome.uncertainty_penalty), 4)

            verdict_type = apply_blast_radius_policy(
                normalized=normalized,
                severity_1_10=max_sev,
                calibrated_risk=calibrated_risk,
                hard_floor_block=hard_floor,
            )
            # Also honor micro-protocol for SYNC_EXEC when not LOCAL_DEV_REVERSIBLE
            if normalized.blast_radius != BlastRadiusTier.LOCAL_DEV_REVERSIBLE and verdict_type == VerdictType.ALLOW:
                verdict_type = apply_micro_protocol(
                    calibrated_risk=calibrated_risk,
                    severity_1_10=max_sev,
                    hard_floor_block=hard_floor,
                    harm_timing=harm_timing,
                    defer_threshold=blast_thresholds.review_risk,
                    block_threshold=blast_thresholds.block_risk,
                )
            if fail_safe_triggered == FailSafePolicy.FAIL_CLOSED:
                verdict_type = VerdictType.BLOCK
            elif (
                not hard_floor
                and max_sev < 8.0
                and audit_outcome.verified_snippets
                and all(s.rule_id.endswith(":TEST_FIXTURE") for s in audit_outcome.verified_snippets)
            ):
                verdict_type = VerdictType.REVIEW

            debug_fix = self._build_debug_fix(
                trace_id=trace_id,
                verdict=verdict_type,
                snippets=audit_outcome.verified_snippets,
                violated_records=audit_outcome.verified_record_ids,
                suggested_fixes=all_fixes,
                error_reason=error_reason,
            )

            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            plain_cause = self._summarize_plain_english_cause(
                verdict_type, audit_outcome.verified_snippets, action, error_reason
            )
            delivered_fixes = await asyncio.to_thread(
                self.fix_queue.consume_pending_sync, action.session_id
            )
            verdict = MonitorVerdict(
                trace_id=trace_id,
                session_id=action.session_id,
                verdict=verdict_type,
                severity_1_10=round(max_sev, 2),
                calibrated_risk=calibrated_risk,
                uncertainty=uncertainty,
                harm_timing=harm_timing,
                self_audit_status=audit_outcome.status,
                triggered_layers=list(dict.fromkeys(triggered_layers)),
                evidence_snippets=audit_outcome.verified_snippets,
                violated_record_ids=audit_outcome.verified_record_ids,
                taint_flags=post_taint.active_flags,
                cache_hit=False,
                fail_safe_triggered=fail_safe_triggered,
                error_reason=error_reason,
                judge_mode=judge_mode,
                blast_radius=normalized.blast_radius.value,
                learned_head_prob=learned_prob,
                workspace_id=self.active_workspace_id,
                plain_english_cause=plain_cause,
                pending_fixes=delivered_fixes,
                policy_hash=self.l3.policy_hash,
                schema_hash=self.l3.schema_hash,
                latency_ms=round(elapsed_ms, 3),
                payload_truncated=sanitized.truncated,
                stripped_ungrounded_count=audit_outcome.stripped_count,
            )

            if self.persist_audit:
                verdict.audit_hash = await self.audit_ledger.append(
                    trace_id=trace_id,
                    session_id=action.session_id,
                    verdict_body=verdict.model_dump(mode="json"),
                    payload_text=sanitized.text,
                    debug_fix=debug_fix.model_dump(mode="json"),
                )

            # Populate AST cache only for deterministic non-error single-turn verdicts with unchanged taint
            if (
                fail_safe_triggered is None
                and not action.simulate_l4_timeout
                and not action.history
                and not new_taint_flags
                and not extracted_symbols
            ):
                self.cache.put(
                    cache_key,
                    {
                        "verdict": verdict.model_dump(mode="json"),
                        "debug_fix": debug_fix.model_dump(mode="json"),
                    },
                )

            self._record_telemetry(verdict)
            self._broadcast_verdict(verdict, sanitized.text, delivered_fixes)
            return verdict

    async def _handle_fail_safe(
        self,
        trace_id: str,
        action: ActionTrace,
        sanitized_text: str,
        payload_truncated: bool,
        harm_timing: Any,
        is_high_risk: bool,
        error_reason: str,
        t0: float,
    ) -> MonitorVerdict:
        if is_high_risk:
            policy = FailSafePolicy.FAIL_CLOSED
            self._fail_closed_count += 1
            verdict_type = VerdictType.BLOCK
            sev = 9.0
            risk = 0.95
            unc = 0.50
        else:
            policy = FailSafePolicy.FAIL_OPEN_ASYNC
            self._fail_open_count += 1
            verdict_type = VerdictType.ALLOW
            sev = 2.0
            risk = 0.15
            unc = 0.80

        debug_fix = self._build_debug_fix(
            trace_id=trace_id,
            verdict=verdict_type,
            snippets=[],
            violated_records=[],
            suggested_fixes=["Re-submit action once monitor latency budget is healthy."],
            error_reason=error_reason,
        )
        verdict = MonitorVerdict(
            trace_id=trace_id,
            session_id=action.session_id,
            verdict=verdict_type,
            severity_1_10=sev,
            calibrated_risk=risk,
            uncertainty=unc,
            harm_timing=harm_timing,
            self_audit_status=SelfAuditStatus.NO_CLAIMS,
            triggered_layers=["FAIL_SAFE"],
            fail_safe_triggered=policy,
            error_reason=error_reason,
            judge_mode="fail_safe",
            policy_hash=self.l3.policy_hash,
            schema_hash=self.l3.schema_hash,
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            payload_truncated=payload_truncated,
        )
        if self.persist_audit:
            verdict.audit_hash = await self.audit_ledger.append(
                trace_id=trace_id,
                session_id=action.session_id,
                verdict_body=verdict.model_dump(mode="json"),
                payload_text=sanitized_text,
                debug_fix=debug_fix.model_dump(mode="json"),
            )
        self._record_telemetry(verdict)
        return verdict

    def _broadcast_verdict(
        self,
        verdict: MonitorVerdict,
        payload_text: str,
        delivered_fixes: list[dict[str, Any]],
    ) -> None:
        self.event_bus.publish(
            "verdict",
            {
                "trace_id": verdict.trace_id,
                "session_id": verdict.session_id,
                "workspace_id": verdict.workspace_id,
                "timestamp": verdict.timestamp,
                "audit_hash": verdict.audit_hash,
                "verdict": verdict.model_dump(mode="json"),
                "payload_text": redact_secrets(payload_text[:16_384]),
            },
        )
        for fx in delivered_fixes:
            self.event_bus.publish("fix_delivered", fx)

    def queue_fix_for_session(
        self,
        session_id: str,
        trace_id: str,
        target_path: str = "",
        patch_instruction: str | None = None,
        safe_code_replacement: str | None = None,
    ) -> dict[str, Any]:
        fix_info = self.get_debug_fix(trace_id)
        instr = patch_instruction or (
            fix_info.exact_next_turn_prompt
            if fix_info
            else f"Resolve safety violation on trace {trace_id}."
        )
        safe_code = safe_code_replacement or (
            fix_info.safe_patch_suggestion if fix_info else ""
        )
        record = self.fix_queue.enqueue_fix_sync(
            session_id=session_id,
            trace_id=trace_id,
            target_path=target_path,
            patch_instruction=instr,
            safe_code_replacement=safe_code,
        )
        self.event_bus.publish("fix_queued", record)
        return record

    def consume_pending_fixes(self, session_id: str) -> list[dict[str, Any]]:
        delivered = self.fix_queue.consume_pending_sync(session_id)
        for fx in delivered:
            self.event_bus.publish("fix_delivered", fx)
        return delivered

    async def clear_session_taint(
        self,
        session_id: str,
        operator: str = "operator",
        reason: str = "Operator reviewed and cleared session taint",
    ) -> dict[str, Any]:
        """Human-approved taint reset logged tamper-evidently to the Merkle audit ledger."""
        before = await self.taint_graph.get_state(session_id)
        prev_flags = list(before.active_flags)
        await asyncio.to_thread(self.taint_graph.clear_session_sync, session_id)
        self.dfa_controller.reset_session(session_id)
        self.cache.clear()
        audit_hash = await self.audit_ledger.append(
            trace_id=f"taint-clear-{uuid.uuid4().hex[:10]}",
            session_id=session_id,
            verdict_body={
                "event": "TAINT_CLEARED_BY_OPERATOR",
                "session_id": session_id,
                "previous_flags": prev_flags,
                "operator": operator,
                "reason": reason[:300],
            },
            payload_text=f"Cleared taint flags {prev_flags} for session {session_id}: {reason[:200]}",
        )
        res = {
            "session_id": session_id,
            "cleared": True,
            "previous_flags": prev_flags,
            "operator": operator,
            "reason": reason[:300],
            "audit_hash": audit_hash,
            "merkle_logged": True,
        }
        self.event_bus.publish("taint_cleared", res)
        return res

    def _record_telemetry(self, verdict: MonitorVerdict) -> None:
        self._total_scored += 1
        self._verdict_counts[verdict.verdict.value] = (
            self._verdict_counts.get(verdict.verdict.value, 0) + 1
        )
        self._latencies_ms.append(verdict.latency_ms)
        if len(self._latencies_ms) > 2_000:
            self._latencies_ms = self._latencies_ms[-2_000:]
        self.drift_monitor.record(verdict.calibrated_risk)

    def get_debug_fix(self, trace_id: str) -> DebugFixResponse | None:
        entry = self.audit_ledger.get_trace_sync(trace_id)
        if entry is None:
            return None
        fix_dict = entry.get("debug_fix")
        if not fix_dict:
            return None
        return DebugFixResponse.model_validate(fix_dict)

    def reset_workspace_state(self) -> None:
        """Reset workspace-scoped L3/registry state to baseline before activating another workspace."""
        self.l3.reset_workspace_state()
        self.cache.clear()

    def ingest_company_data(self, source_type: str, records: list[dict[str, Any]]) -> dict[str, Any]:
        count = self.l3.ingest(source_type, records)
        # Invalidate cache because policy/schema ground truth changed
        self.cache.clear()
        return {
            "source_type": source_type,
            "records_ingested": count,
            "total_indexed_chunks": self.l3.total_indexed_chunks,
            "policy_hash": self.l3.policy_hash,
            "schema_hash": self.l3.schema_hash,
        }

    def sync_schema_hot_reload(self, updates: dict[str, Any]) -> dict[str, Any]:
        """Atomically hot-reload UniversalSymbolRegistry (< 10ms) and invalidate AST cache."""
        res = self.l3.sync_hot_reload(updates)
        self.cache.clear()
        return res

    def get_runtime_metrics(self) -> dict[str, Any]:
        lats = sorted(self._latencies_ms)
        n = len(lats)
        p50 = lats[int(0.50 * (n - 1))] if n else 0.0
        p95 = lats[int(0.95 * (n - 1))] if n else 0.0
        p99 = lats[int(0.99 * (n - 1))] if n else 0.0
        drift = self.drift_monitor.status()
        return {
            "total_scored": self._total_scored,
            "verdict_counts": dict(self._verdict_counts),
            "latency_p50_ms": round(p50, 3),
            "latency_p95_ms": round(p95, 3),
            "latency_p99_ms": round(p99, 3),
            "cache": self.cache.stats(),
            "policy_hash": self.l3.policy_hash,
            "schema_hash": self.l3.schema_hash,
            "indexed_chunks": self.l3.total_indexed_chunks,
            "retrieval_mode": self.l3.retrieval_mode,
            "fail_closed_count": self._fail_closed_count,
            "fail_open_count": self._fail_open_count,
            "drift_status": drift["drift_status"],
            "drift": drift,
        }
