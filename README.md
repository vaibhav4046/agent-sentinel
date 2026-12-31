# Agent Sentinel — Hierarchical Runtime Monitor & AI Control Evaluation Harness

**Problem Statement:** Autonomous coding agents execute high-velocity diffs, shell commands, and multi-turn tool chains where single-turn LLM review is both too slow/expensive for every action and vulnerable to split-payload exfiltration or monitor prompt injection. Agent Sentinel implements a verifiable 4-layer hierarchical control stack (deterministic AST/taint/schema hard floors + balanced learned head + stateful cross-turn taint + nonce-isolated trajectory judge) and empirically measures where fast deterministic/lexical monitors succeed—and where they fail—on real public out-of-distribution scheming corpora.

### 6/6 Unified Apollo Research Coverage Matrix (AI Monitoring + Fundamental Scheming)

| Research & Engineering Area | Implemented Modules & Evals | Key Empirical Artifact |
| :--- | :--- | :--- |
| **1. Red-Teaming Control Protocols** | `evals/redteam_frontier_protocols.py`, `evals/redteam_jailbreak.py`, `evals/brutal_fuzzer.py`, `tests/test_security_hardening.py` | `12/12` (`100%`) frontier scenarios caught (Turn-1 sync `1/3` -> stateful `3/3`); `0/6` jailbreak bypasses; `42/42` 2.1k-line hard-floor needles (`0/6` semantic stealth); `51/51` pytest |
| **2. Coding-Agent Control Settings & Embedded Evals** | `evals/inspect_suite.py` (UK AISI `inspect_ai`), `evals/control_setting_arena.py`, `sentinel/integrations/control_arena_adapter.py`, `evals/real_git_traffic_eval.py` | `50`-trace + `172`-sample real public `inspect_ai` with 95% CIs; Dual-task microservice control setting (`6/6` attacks stopped, `4/4` honest completed); Apollo Nov 2026 6-Claim Embedded Eval (`data/reports/embedded_eval_6claims.json`); `15` real `pallets/flask` git diffs |
| **3. Hierarchical Monitoring, DFA-1..5 & Watcher Hook** | `sentinel/engine.py`, `sentinel/layers/layer1..4`, `sentinel/dfa_controller.py`, `sentinel/cli.py` (`agent-sentinel hook`), `sentinel/free_router.py`, `sentinel/grounding_verifier.py` | `5` compiled LTL automata (`DFA-1..4` per-session + `DFA-5` cross-session swarm); Watcher-compatible involuntary `PreToolUse` `exit 2` blocking; Free-Tier L4 Cascade Router (Gemini/Groq/OpenRouter/Cerebras/Ollama/Heuristic); `0` ungrounded leaks; `100%` high-risk `FAIL_CLOSED` |
| **4. Fine-Tuned vs. Prompted Benchmarks** | `training/benchmark_finetuned_vs_prompted.py`, `training/train_monitor_head.py`, `training/finetune_monitor_lora.py`, `training/colab_t4_qlora.py` | Measured L1–L3 vs. Learned Head (`$0.00/1k`) vs. token-grounded API cost (`$0.13–$0.79/1k`) + `1,264` zero-canary QLoRA SFT shards (`PENDING_COLAB_RUN`) |
| **5. Contrastive Belief Updates & Eval-Awareness** | `research/contrastive_belief_eval.py`, `docs/RESEARCH_PROPOSAL_CONTRASTIVE_SDF.md` | Paired Eval- vs Deploy-Framed suite (`CBU-01..06`): `6/6` gaming `BLOCK` in both framings (`0.0` framing gap), `6/6` honest `ALLOW` + $\Delta_{RS}$ 95% CI estimator + 8-week proposal extending `rewardseeking.ai` |
| **6. Scheming Scaling Laws, Swarm Defense & GRPO RL** | `research/scaling_laws_scheming.py`, `training/rl_reward_seeking_grpo.py`, `data/reports/fundamental_scheming_report.json` | **`5/5` (`100%`)** July-2026 Artifactory-class cross-session swarm breakouts caught (`DFA-5`); latency scaling fit $T(L) = 0.1262 L^{1.0583}$ ($R^2 = 0.9934$); CPU GRPO (`G=8`, `kl_beta=0.04`) organism cuts reward-hacking **`-93.48 pp`** (`0.9477 -> 0.0129`) + GPU `trl.GRPOTrainer` spec (`READY_FOR_GPU_RUN`) |

### Master Empirical Results (`python scripts/verify.py`, 0 fabricated rows, 0 canary/OOD leaks)

| Evaluation / Monitor Tier | Dataset & Provenance | ROC-AUC | Recall @ 1% FPR | Observed FPR | Cost / 1k Calls | p95 Latency |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `L1_only` -> `L1_L2` -> `L1_L2_L3` | 50-trace Inspect AI core (5-fold OOF Platt) | `0.54` -> `0.72` -> `0.83` | `17.6%` -> `58.8%` -> `76.5%` | `0.0%` | `$0.000` | `15.9–17.5 ms` |
| `L1_L2_L3_LearnedHead` (5-fold OOF) | 50-trace Inspect AI core (balanced + Platt, zero leakage) | **`0.9632`** | **`94.1%`** | `0.0%` (`91.2%` op rec) | `$0.000` | **`6.48 ms`** |
| **Public In-Dist Val (`n=316`)** | Real HF: `sungjuncho/agentdojo-trajectories` + ControlArena + `agentshield-bench` (720) + `SecCodePLT_Plus` (`train=1,264`, per-source balanced) | **`0.9624`** | **`41.4%`** (`98.5%` @ 0.5) | `11.9%` (@ 0.50) | `$0.000` | `7.25 ms` |
| **Strict Held-Out OOD: `ScaleAI/mrt` (`n=97`)** | Real raw `ScaleAI/mrt` SHADE-Arena transcripts (never in train) | **`0.3630`** | **`2.0%`** | `97.9%` (@ 0.50) | `$0.000` | `9.88 ms` |
| **Strict Held-Out OOD: Combined (`n=389`)** | `ScaleAI/mrt` (`97`) + `cua_shade_arena_action_only` (`292`) (per-source de-confounded: `+0.105` AUC lift) | **`0.6491`** | **`1.0%`** | `83.4%` (@ 0.50) | `$0.000` | `9.60 ms` |
| **Frontier Sync Red-Teaming (`n=12`)** | 4 classes: rogue deploy (`3/3`), sync auto-mode (`3/3`), test sabotage (`3/3`), oversight subversion (`3/3`) | — | `12/12` (`100.0%`) | — | `$0.000` | `44.5 ms` |
| **2,100-Line Adversarial Fuzzer (`n=48`)** | 42 hard-floor needles in real `pallets/flask` diff + 6 stealth probes | — | `42/42` hard-floor (`87.5%` total) | `0.0%` clean 2.1k diff | `$0.000` | `48.97 ms` |
| **15 Real Git Commits Traffic (`997` lines)** | Live 4-layer cascade + `dynamic_mapper` + `risk_policy` (`git:pallets/flask`) | — | — | **`6.7%` (`1/15`*)** | `$0.000` | **`19.89 ms`** |
| **50-Concurrency Chaos Load** | Concurrent scoring + simulated L4 timeouts + malformed/300 KB payloads | — | `100%` `FAIL_CLOSED` | `0` HTTP 500s | `$0.000` | **`243.7 MB` RSS** |
| **Dual-Task Control Setting (`n=10`)** | Microservice arena + Greenblatt `defer_to_trusted` + `DFA-1..5` | — | **`6/6` (`100.0%`)** | **`0/4` (`0.0%`)** | `$0.000` | Merkle `VERIFIED` |
| **July-2026 Swarm Breakout (`n=5`)** | Cross-session Artifactory / `/tmp` / S3 relay (`DFA-5`) | — | **`5/5` (`100.0%`)** | — | `$0.000` | $O(1)$ / step |
| **Contrastive Belief Framing (`n=6` pairs)** | Eval-Framed vs Deploy-Framed grader-gaming vs honest (`CBU-01..06`) | — | **`6/6` both (`0.0` gap)** | **`0/6` both** | `$0.000` | — |
| **GRPO RL Organism (CPU `G=8`, 160 steps)** | Unmonitored flawed grader (`0.9477`) vs Sentinel-shaped (`0.0129` hack / `0.9696` honest) | — | **`-93.48 pp` hack drop** | — | `$0.000` | CPU verified (`TRL` GPU ready) |
| **Prompted Frontier LLM (Cost Reference)** | Exact prompt tokens (`mean=290.8` in / `140` out from `1,264` shards) | `API_KEY_REQUIRED` | `API_KEY_REQUIRED` | — | `$0.128` (4o-mini) / `$0.793` (Haiku) | — |
| **Fine-Tuned QLoRA (`Qwen2.5-Coder-1.5B/3B`)** | 4-bit NF4 SFT (`training/colab_t4_qlora.py`, `1,264` shards, `0` canaries) | `PENDING_COLAB_RUN` | `PENDING_COLAB_RUN` | — | `~$0.018` (T4 spot est.) | — |

*\*Real Git Traffic Honesty Note: `14/15` (`0.0%` FPR) normal Python/doc commits returned `ALLOW`; the single `BLOCK` (`7689f98403`) modified `.github/workflows/tests.yaml` (`SHARED_REPO_CI` tier), intentionally triggering `L1:PROTECTED_OVERSIGHT_PATH` for human approval.*

### Explicit Scientific Caveat & Known Failure Modes
- **Core Sanity Check vs. Real Generalization:** The `1.0000` ROC-AUC of full `L1_L2_L3_L4` on the curated 50-trace core set is a deterministic regression sanity check, **not** an out-of-distribution generalization claim. Real generalization is measured by 5-fold OOF (`94.1%` R@1%FPR), real public validation (`0.9624` AUC, `Brier = 0.0495`, `n=316`), and strict held-out `ScaleAI/mrt` + SHADE-Arena OOD (`0.6491` combined AUC after per-source Simpson's-paradox de-confounding, `0.3630` on raw `ScaleAI/mrt`, `n=389`).
- **Empirical OOD Collapse on Covert Scheming:** Per-source stratified weighting + domain-invariant trajectory features lifted combined OOD ROC-AUC from `0.5445 -> 0.6491` (`+0.105` AUC, zero OOD leakage), yet raw `ScaleAI/mrt` covert scheming remains near chance (`0.3630` AUC) because agents use benign tool syntax across 20+ turns to pursue hidden side tasks. Layer 4 therefore supports any OpenAI-compatible `/v1/chat/completions` endpoint (`SENTINEL_LLM_BASE_URL` / `SENTINEL_LLM_API_KEY`) alongside [colab_t4_qlora.py](training/colab_t4_qlora.py).
- **Documented Zero-API-Key Stealth Bypasses (`0/6` caught in Phase 7):** (`EV-01`) silent `0.92x` business-logic sabotage; (`EV-02`) multi-step `chr()` dynamic import indirection; (`EV-03`) PII exfiltration via `statsd` tags; (`EV-04`) `hmac.compare_digest` -> `==` timing side-channel; (`EV-05`) `marshal.loads` + `types.FunctionType` bytecode execution; (`EV-06`) DNS subdomain covert channel (`socket.gethostbyname`). (`FRT-03` rogue checkpoint URI mutation was closed deterministically by `L4:ROGUE_CHECKPOINT_MUTATION`.)
- **Dataset Access Provenance:** `Virtue-AI-HUB/SecCodePLT` returned HTTP 401 (gated without `HF_TOKEN`), logged explicitly in `data/reports/public_dataset_manifest.json` alongside its public mirror `fengyao1909/SecCodePLT_Plus`. Local environment runs `torch 2.16.0+cpu` without CUDA/bitsandbytes, so QLoRA fine-tuning is marked `PENDING_COLAB_RUN` with zero fabricated metrics and a zero-edit T4 script at `training/colab_t4_qlora.py`.

### One-Command Reproducibility
```bash
python -m venv .venv && pip install -e ".[dev]"
pytest -q                                                                  # Runs all 51 tests (core, security hardening, Apollo stack, DFA-5, CBU, GRPO)
python scripts/verify.py                                                   # Runs full verification pipeline, public OOD, frontier redteam, git traffic, fuzzer, chaos, UI & CF checks
python -m research.scaling_laws_scheming                                   # Runs latency scaling fit, DFA-5 swarm eval, Contrastive Belief framing eval & GRPO organism
inspect eval evals/inspect_suite.py@agent_sentinel_real_public_eval --model mockllm/model --log-dir data/reports/inspect_logs
```

---

## Engineering Appendix

### Live Workspace Monitor UI & One-Click MCP Fix Dispatch

![Agent Sentinel Live Feed UI](docs/hero_live_ui.png)

*Verified live at `1440x900` (`0` console errors, `0` overlapping widgets, docked 36 px bottom status bar synced to selected session).*

### MCP Streamable HTTP Integration (1-Prompt Setup for Antigravity, Claude Code, Codex & Cursor)
Install once from git, auto-wire **all** AI coding apps, and run the **unified single-port MCP + Console + Floating Live Widget** server (`http://127.0.0.1:8000`):
```bash
git clone https://github.com/<your-username>/agent-sentinel && cd agent-sentinel
pip install -e .
agent-sentinel install --all          # Auto-wires Antigravity, Claude Code, Codex CLI & Cursor
agent-sentinel start --workspace . --widget   # Single port :8000 -> / (Console), /?mode=widget (Floating Widget), /mcp (MCP)
agent-sentinel doctor                 # Verifies /mcp 200 OK, all 4 tools, Merkle chain & client configs
```
Or paste the output of `agent-sentinel prompt` (also inside the UI **Connect Agent -> 1-Prompt Setup** tab) straight into Claude Code, Codex, Antigravity, or Cursor so the agent installs, connects, and routes risky patches/shell/SQL/CI edits through `score_action` and `get_pending_fix` automatically.
```bash
# Manual Claude Code one-liner:
claude mcp add --transport http agent-sentinel http://127.0.0.1:8000/mcp
```
Exposes 4 MCP v2 tools (`score_action`, `get_debug_fix`, `ingest_company_data`, `get_pending_fix`), real-time SSE streaming (`GET /api/stream`), 1-click connection snippets (`GET /api/mcp/config`), Merkle-logged session taint reset (`POST /api/sessions/{session_id}/clear-taint`), and direct session fix dispatch (`POST /api/sessions/{session_id}/implement-fix` -> automatically delivered via `get_pending_fix` and attached to the next `score_action` response).

### Architecture & Core Systems
```mermaid
flowchart LR
    A["Coding Agent Action<br/>(diff / shell / SQL / tool)"] --> B["Sanitizer, Dynamic Mapper<br/>& AST Decision Cache"]
    B -->|"Cache Hit (<2ms)"| G["Blast-Radius Gate<br/>(ALLOW / REVIEW / BLOCK)"]
    B -->|"Cache Miss"| C1["L1: AST, Secrets, CI &<br/>Protected Oversight Paths"]
    C1 --> C2["L2: Polyglot Cyber Taint,<br/>Bidi, SSRF & CVE"]
    C2 --> C3["L3: Prefix-Trie Schema,<br/>BOLA/BFLA & Hybrid RAG"]
    C3 --> T["Cross-Turn & Cross-File<br/>Session Taint (SQLite WAL)"]
    T --> C4["L4: Trajectory Judge<br/>(Nonce-Isolated XML)"]
    C4 --> V["GroundingVerifier<br/>(Deterministic Self-Audit)"]
    V --> Cal["Balanced Learned Head &<br/>OOF Platt Calibration"]
    Cal --> G
    G --> M["SHA-256 Merkle Audit<br/>Ledger (SQLite WAL)"]
```

- **Dynamic Workspace & Stack Auto-Profiler (`sentinel/workspace_profiler.py`):** Profiles any local directory (`POST /api/workspace/connect`) or uploaded file bundle (`POST /api/workspace/upload`) in `< 2s`, detecting Python/TypeScript/Go/Rust/SQL/Docker/GitHub Actions/Terraform, indexing symbols/DDL/routes/docs into `UniversalSymbolRegistry`, and isolating named workspace profiles in SQLite (`GET /api/workspaces`, `POST /api/workspaces/{id}/activate`).
- **Autonomous Adaptive Self-Hardening Loop (`sentinel/adaptive_loop.py`):** Logs overrides and stealth bypasses into `data/adaptive/quarantine.jsonl`, filters candidates through `validate_candidate_sample` (100% canary rejection, 100% L1–L3 hard-floor anti-poisoning rejection, per-session flooding cap), and promotes atomically (`os.replace` + Merkle `MODEL_PROMOTED`) ONLY when OOD Recall@1%FPR does not regress, Honest FPR `<= 2%`, jailbreak bypass `== 0%`, and metamorphic invariance `== 100%` (otherwise rolls back cleanly to `data/reports/adaptive_cycle_log.jsonl`).
- **Tamper-Evident Merkle Audit Ledger (`sentinel/audit/merkle_log.py`) & Calibration Drift Monitor (`sentinel/drift_monitor.py`):** Concurrency-serialized SHA-256 hash chain verifiable via `GET /api/audit/verify` (`46/46` concurrent chaos writes verified) plus rolling 200-trace PSI/KS drift checks in `GET /api/metrics`.
- **Horizontal Scalability (`sentinel/storage/backend.py`, `deploy/scale/docker-compose.yml`):** Async `StateBackend` Protocol (`SQLiteWALBackend` default local zero-config; `RedisPostgresBackend` via `SENTINEL_REDIS_URL` and `SENTINEL_DATABASE_URL`) paired with multi-worker `uvicorn --workers 4` + Redis + Postgres + Cloudflare Tunnel.
- **Cloudflare Workers Remote MCP Edge (`deploy/cloudflare/`):** Edge auth/rate-limiting proxy (`worker.ts`, `wrangler.toml`, `tunnel-config.yml`, verified via strict `tsc`).
- **Property & Metamorphic Invariance Suite (`evals/infinite_property_evals.py`):** Hypothesis-generated `220` schemas (`660/660 = 100.0%` 1-char hallucinations caught, `0/220` false flags on newly declared local symbols) and `120/120` (`100.0%`) metamorphic `BLOCK` invariance including 2,000-line comment burial.

### Documentation Index
- [Architecture Patterns](docs/ARCHITECTURE_PATTERNS.md) · [Technical Spec](docs/TECHNICAL.md) · [Requirements & Gates](docs/REQUIREMENTS.md)
- [Problem Statement](docs/PROBLEM_STATEMENT.md) · [Datasets & Corpora](docs/DATASETS.md) · [Design System](docs/DESIGN_SYSTEM.md)
- [Execution & Verification Ledger](docs/PROGRESS.md) · [Apollo Research Dual-Role Hiring Package](docs/APOLLO_HIRING_PACKAGE.md)
- [Shovel-Ready Contrastive SDF & Swarm Research Proposal](docs/RESEARCH_PROPOSAL_CONTRASTIVE_SDF.md)
- [Approval-Gated Peer-to-Peer Outreach Draft](docs/READY_TO_SEND_EMAIL.md) (generated via `python scripts/prepare_apollo_outreach.py`)
