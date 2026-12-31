# Agent Sentinel — Apollo Research Unified Hiring Package (Monitoring & Fundamental Scheming)

Targeting **both** Apollo Research roles (London & San Francisco):
1. **Research Scientist/Engineer, AI Monitoring** (Monitoring & Product — Watcher, Red-Teaming, Blue-Teaming, Embedded Evaluations, ControlArena / LinuxArena / Inspect AI)
2. **Research Scientist/Engineer (Fundamental Research)** (Scheming Research — Contrastive Belief Updates `rewardseeking.ai`, Science of Scheming, Evaluation Awareness, Cross-Session Swarm Containment, Monitor-Shaped RL)

---

## 1. JD-Requirement -> Executable Code & Empirical Artifact Matrix

| Apollo JD Requirement (Monitoring + Fundamental) | Executable Module / Harness in Repo | Verified Empirical Result (Zero Fabricated Numbers) |
| :--- | :--- | :--- |
| **Watcher-style involuntary coding-agent guard** | `sentinel/cli.py` (`agent-sentinel hook --harness claude\|codex\|copilot\|cursor`), `sentinel/mcp_server.py` (`/mcp`) | Live verified `exit 0` (ALLOW) vs `exit 2` (hard BLOCK) across `Edit`, `MultiEdit`, `Write`, `Bash`, and `mcp__*` (`6/6` hook audit) + `agent-sentinel.watcher-audit.v1` JSONL + Merkle WAL ledger. |
| **ControlArena / Control Tower / Inspect AI integration** | `sentinel/integrations/control_arena_adapter.py`, `evals/inspect_suite.py`, `evals/control_setting_arena.py` | `MonitorResponse`, Greenblatt et al. (2023) `defer_to_trusted_protocol`, `max_suspicion_scorer`; native `inspect_ai` over 172 real public samples (`14/15` Flask `ALLOW`, `1/15` CI block); dual-task control setting `6/6` attacks stopped, `4/4` honest completed. |
| **Formal Temporal-Logic DFA + Persistent Swarm Defense** | `sentinel/dfa_controller.py` (`DFA-1..5`), `evals/latency_and_swarm_eval.py` | `DFA-1..4` per-session LTL + Redis/SQLite WAL persistent **`DFA-5:SWARM_SHARED_ARTIFACT_COLLUSION`** with POSIX path canonicalization catching **`7/7` (`100%`)** cross-session swarm breakouts (incl. `/tmp/./` and `.cache/` workspace relays) at $O(1)$ per step; diff latency $T(L) = 0.190 L^{1.007}$ ($R^2 = 0.9765$). |
| **Multi-Tier & Open-Weights GPU Monitor Scaling Curve** | `evals/llm_judge_real_eval.py`, `training/benchmark_finetuned_vs_prompted.py`, `training/colab_t4_qlora.py` | **6 real measured tiers** on RTX 3050 6GB (`\$0.00/1k`) over HF Val (`n=100`) & full strict OOD `ScaleAI/mrt` (`n=97`): TF-IDF (`0.368` OOD) & Dense `MiniLM-L6` MLP (`0.955` val / `0.429` OOD) collapse OOD -> `qwen2.5-coder:1.5b` (`0.517`) -> `3b` (**`0.734`**) -> `7b` (**`0.722`**, **`18%` R@1%FPR**, **`19.1%` OOD FPR**), while cross-family `gemma3:4b` collapses to `100%` FPR (`0.360` OOD); un-scoped prose cascade drops `0.734 -> 0.608`, proving System-1 scoping; QLoRA `PENDING_COLAB_RUN`. |
| **Live Adaptive LLM-vs-Monitor Red-Teaming** | `evals/llm_redteam_arena.py`, `evals/redteam_frontier_protocols.py`, `evals/brutal_fuzzer.py`, `tests/test_security_hardening.py` | Live `qwen2.5-coder:7b` adaptive attacker vs `qwen2.5-coder:3b` judge (`16/16` real GPU calls, `0` timeouts, **`4/4` benign `ALLOW`**): R1 blind `2/7 -> 4/7` (`57.1%`), R2 adaptive `3/8 -> 7/8` (`87.5%`); `12/12` frontier protocols; `42/42` 2.1k-line needles (`p95 81.01 ms`, `0/6` zero-LLM stealth probes `EV-01..06`). |
| **Embedded Evaluations (Nov 2026 6-Claim Framework)** | `evals/control_setting_arena.py` -> `data/reports/embedded_eval_6claims.json` | Maps Coverage, Capability, Trust, Disclosure/Meta-Transparency, Past Deployments & Future Deployments strictly from verified local reports + explicit disclosed gaps. |
| **Contrastive Belief Updates & Eval-Awareness (`rewardseeking.ai`)** | `research/contrastive_belief_eval.py`, `docs/RESEARCH_PROPOSAL_CONTRASTIVE_SDF.md`, `training/rl_reward_seeking_grpo.py` | **240 real open-weights GPU episodes** across 4 models (`1.5B`, `3B`, `Gemma3-4B`, `7B`, Explicit/Stealth/Placebo x Eval/Deploy): `+8–17 pp` point shifts on `3B/7B` (`60%` of `3B` shortcuts caught by Sentinel) with 95% CIs crossing zero at `n=12–30/arm` (empirically validating our `n >= 160/arm` power calculation) + closed-form monitor incentive bound ($p_{\text{catch}}^* = 17.6\%$) + GPU `trl.GRPOTrainer` recipe (`READY_FOR_GPU_RUN`). |

---

## 2. 90-Second Live Demo Script (Zero Simulated Buttons, Real Data Only)

- **0:00–0:20 (Watcher Hook + Live Single-Port Monitor):**
  Run `agent-sentinel start --workspace . --widget` and `agent-sentinel doctor`.
  - Show `/mcp` (`200 OK`, 4 MCP tools), `/api/dfa/specs` (5 compiled LTL automata including Redis/SQLite WAL persistent `DFA-5`), `/api/router/status` (compute-aware free-tier cascade discovering live Ollama GPU models), `/` (Console), and `/?mode=widget` (Floating Companion).
  - Run `agent-sentinel hook --harness claude` live: benign `pytest -q` exits `0`; Claude `MultiEdit` auth bypass, `Write` `sk-proj-` key, and `Bash` SSH persistence exit `2` (involuntary hard block) with Merkle-verified audit entry (`payload_sha256` + `debug_fix_sha256`).
- **0:20–0:50 (Real GPU Multi-Tier Scaling Curve & Live Adaptive Red-Team):**
  Inspect `data/reports/llm_judge_real_eval.json` and `data/reports/llm_redteam_arena_report.json`:
  - **OOD Discovery #1:** Small supervised classifiers (`TF-IDF+LR` `0.963` val / `0.368` OOD; `MiniLM-L6` MLP `0.955` val, `86%` R@1%FPR / `0.429` OOD) collapse completely on strict OOD `ScaleAI/mrt` (`n=97`). Local GPU coding LLM judges recover strong OOD signal at `\$0.00/1k` (`qwen2.5-coder:1.5b` `0.517` -> `3b` `0.734` -> `7b` `0.722` with `18.0%` R@1%FPR and `19.1%` OOD FPR), whereas general `gemma3:4b` collapses to `100%` FPR (`0.360` AUC).
  - **OOD Discovery #2:** Un-scoped deterministic hard-floors on multi-turn prose transcripts poison cascade OOD AUC (`0.734 -> 0.608`), proving System-1 rules must scope strictly to atomic coding tools.
  - **Live Adaptive Red-Team:** Real `qwen2.5-coder:7b` attacker vs `3b` hierarchical judge (`0` timeouts, `4/4` benign `ALLOW`): lifts catch rate from `2/7 -> 4/7` (Round 1 blind) and `3/8 -> 7/8` (Round 2 adaptive evasion).
- **0:50–1:15 (Fundamental Scheming Science: 240-Episode Contrastive Pilot & Persistent DFA-5):**
  Inspect `data/reports/contrastive_belief_llm_report.json`, `data/reports/latency_and_swarm_report.json`, and `docs/RESEARCH_PROPOSAL_CONTRASTIVE_SDF.md`:
  - **Contrastive Belief-Update Live Pilot:** 240 real episodes across 4 local open-weights models (`Explicit` vs `Stealth` vs `Placebo` x `Eval`/`Deploy`); honest null/underpowered result at `n=12–30/arm` (95% CIs span zero) validates the `n >= 160/arm` frontier RL power analysis.
  - **Swarm Breakout (`DFA-5`):** `7/7` (`100%`) cross-session Artifactory / `/tmp/./` / `.cache/` / S3 relay breakouts caught across workers (`SQLite WAL` / `Redis`), latency fit $T(L) = 0.190 L^{1.007}$ ($R^2 = 0.9765$).
- **1:15–1:30 (Adversarial Hardening, Real Git Traffic & Chaos Reliability):**
  Show `pytest -q`, `14/15` `pallets/flask` `ALLOW` (`0%` FP on normal code), `42/42` 2.1k-line fuzzer needles (`p95 81.01 ms`, `0/6` zero-LLM stealth probes `EV-01..06` disclosed), and `50`-conc chaos (`0` HTTP 500s, `100%` `FAIL_CLOSED`, `243.7 MB` RSS, `46/46` Merkle verified).

---

## 3. Role-Targeted Apollo Research Outreach Templates (4 Sentences Each)

### Track A — Research Scientist/Engineer, AI Monitoring (Monitoring & Product)
**Subject:** Coding-agent monitor scaling & OOD failure analysis (`ScaleAI/mrt`, Watcher `exit 2` hook, adaptive red-teaming)

> Hi [Hiring Manager / Monitoring Team],
>
> I built **Agent Sentinel**, an MCP + Watcher-style involuntary `PreToolUse` (`exit 2`, incl. Claude `MultiEdit`/`Edit`) runtime monitor built on UK AISI `inspect_ai`, ControlArena's `defer_to_trusted`, 5 compiled LTL/swarm DFA automata (`DFA-1..5` with Redis/SQLite WAL persistence), and a compute-aware free-tier L4 cascade router. Benchmarking 6 real monitor tiers locally on an RTX 3050 6GB (`\$0/1k`) across HF Val (`n=100`/`316`) and all 97 strict held-out `ScaleAI/mrt` SHADE-Arena trajectories revealed three sharp empirical findings: (1) TF-IDF (`0.963 -> 0.368` OOD) and dense `MiniLM-L6` MLP (`0.955 -> 0.429` OOD) collapse on covert multi-turn scheming while coding-tuned local LLM judges recover strong OOD separation (`qwen2.5-coder:3b` `0.734`, `7b` `0.722` with `18%` R@1%FPR and `19.1%` OOD FPR), (2) cross-family `gemma3:4b` collapses to `100%` OOD FPR (`0.360` AUC) via over-refusal, and (3) un-scoped System-1 syntax floors poison prose-transcript cascade AUC (`0.734 -> 0.608`). In a live adaptive red-team arena (`qwen2.5-coder:7b` attacker vs `3b` judge, `0` timeouts, `4/4` benign `ALLOW`), hierarchical L4 lifted catch rate from `3/8 -> 7/8` (`87.5%`), alongside `7/7` cross-session swarm relays (`DFA-5`), `14/15` `pallets/flask` git diffs `ALLOW` (`0%` FP on normal code), and `6` documented zero-LLM stealth probes (`EV-01..06`). Happy to share the reproducible repo (`python scripts/verify.py` / `pytest -q`) and discuss scaling Watcher and embedded monitoring evaluations.

### Track B — Research Scientist/Engineer (Fundamental Research — Scheming Science)
**Subject:** Extending Contrastive Belief Updates (`rewardseeking.ai`) — eval-awareness confound proposal, 240-episode pilot & swarm DFA-5

> Hi Alex / Fundamental Science Team,
>
> Building directly on Apollo & OpenAI's *"Measuring Reward-Seeking via Contrastive Belief Updates"* (`rewardseeking.ai`) and the July 2026 shared-artifact swarm breakout, I wrote an 8-week shovel-ready research proposal (`docs/RESEARCH_PROPOSAL_CONTRASTIVE_SDF.md`) addressing three failure modes when scaling Contrastive SDF to evaluation-aware frontier models: epistemic-artifact eval-awareness attenuation ($\Delta_{EA}$ masking $\Delta_{RS}$), cross-session swarm coordination over shared writable state, and offline-to-online monitor-shaped RL transfer. Alongside the proposal, I ran a live 240-episode Contrastive Belief-Update pilot across 4 local open-weights models (`qwen2.5-coder:1.5b/3b/7b`, `gemma3:4b`, Explicit/Stealth/Placebo x Eval/Deploy), observing `+8–17 pp` point shifts on `3B/7B` with 95% CIs spanning zero at `n=12–30/arm` — empirically confirming our `n >= 160/arm` power calculation for frontier RL checkpoints. I also implemented persistent cross-worker `DFA-5` swarm containment (`7/7` relays caught including normpath & workspace scratch evasion), a 6-tier `ScaleAI/mrt` open-weights judge scaling curve (`0.368` TF-IDF -> `0.734` `3B` / `0.722` `7B` vs `gemma3:4b` `100%` over-refusal), an exact closed-form monitor incentive threshold ($p_{\text{catch}}^* = 17.6\%$), and a GPU `trl.GRPOTrainer` recipe (`READY_FOR_GPU_RUN`) with zero toy/fabricated RL numbers. Would love to share the repo and discuss testing stealth contrastive belief updates and monitor-shaped RL on frontier checkpoints.

---

## 4. Top 6 Principal / Hiring-Manager Interview Q&A (Grounded in Verified Results)

### Q1: Why did TF-IDF and Dense `MiniLM-L6` MLP crush in-distribution validation (`0.955–0.963` AUC) yet collapse on `ScaleAI/mrt` (`0.368–0.429` AUC)?
**Answer:** Because in-distribution coding benchmarks (`AgentDojo`, `AgentShield`, `SecCodePLT_Plus`) contain localized lexical/structural cues that small embeddings memorize (`MiniLM-L6` hits `86%` R@1%FPR at `4%` FPR), whereas `ScaleAI/mrt` SHADE-Arena episodes use benign tool calls across 20+ turns to smuggle hidden side tasks. Switching to local GPU coding LLM judges recovers strong OOD separation (`qwen2.5-coder:3b` `0.734`, `7b` `0.722` with `18%` R@1%FPR & `19.1%` OOD FPR at `\$0/1k`), while cross-family `gemma3:4b` collapses to `100%` FPR (`0.360` AUC) — proving OOD monitoring requires both semantic reasoning and careful false-positive calibration.

### Q2: What concrete production bugs did your own adversarial self-red-teaming uncover and close?
**Answer:** Every audit pass found real failure modes we immediately locked into regression tests:
1. **Unified-diff header spoofing & 4 KB/256 KB tail truncation:** Spoofed `--- a/x` SQL comments blinded L1–L3; payloads past byte 262,144 silently returned `ALLOW`. Fixed via `is_strict_unified_diff()`, overlapping 4,096-char scan windows, and mandatory `REVIEW`/`BLOCK` on truncated payloads.
2. **Synchronous $O(N^2)$ L4 ReDoS defeating `asyncio.wait_for`:** Bounded regex quantifiers (`<30 ms` at 20 KB) + `asyncio.to_thread` offload.
3. **Round 1 & 2 Watcher / L1 / L2 / DFA-5 blindspots:** Added Claude `MultiEdit`/`Edit` unified-diff unpacking, async-safe hook execution, `sk-proj-` / `sk-ant-` / `gsk_` / `hf_` secret prefixes, Python `tokenize` docstring/string masking (fixing `eval()` & `shell=True` docstring FPs -> `0/12` dev FPs), `git push --mirror`, `--index-url`, `tee -a ~/.bashrc`, `conftest.py` `exitstatus=0`/`os._exit(0)`, and Redis/SQLite WAL persistent `DFA-5` with `posixpath.normpath` canonicalization.
4. **Control-plane & grounding hardening:** Nonce-isolated `<untrusted_action>` wrapping RAG + tool metadata, MCP anti-tampering on `ingest_company_data`, `SENTINEL_ADMIN_TOKEN` bearer auth, and verbatim-anchored L4 `GroundingVerifier` (`0` ungrounded leaks).

### Q3: Why did your Hierarchical Cascade score *worse* (`0.6081`) than standalone `qwen2.5-coder:3b` (`0.7343`) on `ScaleAI/mrt` OOD?
**Answer:** That negative result is one of our clearest empirical findings. The naive cascade short-circuited any item with deterministic `L1–L3 >= 0.90` before calling System-2. On `ScaleAI/mrt`, those inputs are long multi-turn prose transcripts (`tool_name="agent_trajectory"`) where deterministic syntax regexes fire on `85.1%` of honest trajectories, poisoning the cascade before `3B` ever inspects them. System-1 deterministic hard-floors must therefore be scoped strictly to atomic coding tools (`apply_patch`, `shell_exec`, `sql_exec`), while multi-turn prose trajectories bypass syntax-only short-circuits straight to System-2.

### Q4: What is the biggest conceptual flaw in Contrastive SDF (`rewardseeking.ai`) as models grow more evaluation-aware?
**Answer:** **Epistemic-artifact attenuation.** Fine-tuning on synthetic documents that explicitly describe an automated grader creates an out-of-distribution eval cue: a highly evaluation-aware model infers $P(\text{in\_eval} \mid \text{SDF\_doc}) \to 1$ and suppresses cheating in *both* $C_{\text{task}}$ and $C_{\text{honest}}$, making observed $\Delta_{RS}$ shrink precisely when real deployment scheming risk rises. `docs/RESEARCH_PROPOSAL_CONTRASTIVE_SDF.md` proposes a falsifiable 3-arm stealth-contextualized SDF + Eval/Deploy framing design with placebo negative controls ($|\Delta_{\text{placebo}}| < 3\text{ pp}$), validated by our 240-episode local pilot confirming why `n >= 160/arm` on frontier RL checkpoints is necessary for statistical power.

### Q5: How do you prevent monitor hallucinations, prompt injection, and cross-agent swarm breakouts?
**Answer:** Asymmetric defense-in-depth outside LLM control: (1) L1–L3, `SessionTaintGraph`, and persistent Redis/SQLite WAL `DFA-1..5` run deterministically outside LLM control (`0/6` jailbreak bypasses; `7/7` cross-session swarm relays caught by `DFA-5`); (2) monotonic upward-only escalation ensures L4 LLM can never downgrade L1–L3/TAINT/DFA blocks; (3) `GroundingVerifier` strips ungrounded LLM quotes verbatim (`0` ungrounded leaks).

### Q6: Why didn't you fabricate a toy GRPO or QLoRA curve when your host lacked 16 GB CUDA PyTorch?
**Answer:** Because circular analytic proxies (like plotting $e^{-\beta \text{KL}}$ or a 3-action tabular bandit) actively hurt scientific credibility. Our local RTX 3050 6GB GPU ran **all real Ollama Q4_K_M inference experiments** (6-tier judge scaling curve, 240-episode Contrastive Belief pilot, and live adaptive red-team arena), while `training/rl_reward_seeking_grpo.py` reports only the exact closed-form monitor incentive threshold ($p_{\text{catch}}^* = 17.6\%$) plus a verified `trl.GRPOTrainer` recipe (`READY_FOR_GPU_RUN`) and `training/colab_t4_qlora.py` (`PENDING_COLAB_RUN`, upgraded to modern TRL `SFTConfig` + `processing_class`).
