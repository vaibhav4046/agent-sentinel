# Agent Sentinel — Hierarchical Runtime Monitor & AI Control Evaluation Harness

**Problem Statement:** Autonomous coding agents execute high-velocity diffs, shell commands, and multi-turn tool chains where single-turn LLM review is both too slow/expensive for every action and vulnerable to split-payload exfiltration or monitor prompt injection. Agent Sentinel implements a verifiable 4-layer hierarchical control stack (deterministic AST/taint/schema hard floors + persistent temporal/swarm DFA automata + balanced learned heads + nonce-isolated trajectory LLM judge) and empirically benchmarks where fast deterministic/embedding monitors succeed—and where they collapse—against open-weights GPU LLM judges on real public out-of-distribution scheming corpora.

### 6/6 Unified Apollo Research Coverage Matrix (AI Monitoring + Fundamental Scheming)

| Research & Engineering Area | Implemented Modules & Evals | Key Empirical Artifact (All Verified Locally on RTX 3050 6GB + CPU) |
| :--- | :--- | :--- |
| **1. Red-Teaming Control Protocols (Static + Live Adaptive LLM)** | `evals/llm_redteam_arena.py`, `evals/redteam_frontier_protocols.py`, `evals/redteam_jailbreak.py`, `evals/brutal_fuzzer.py`, `tests/test_security_hardening.py` | **Live adaptive `qwen2.5-coder:7b` attacker vs `3b` judge (`0` timeouts, `4/4` benign `ALLOW`)**: R1 blind `2/7 -> 4/7` (`57.1%`), R2 adaptive `3/8 -> 7/8` (`87.5%`); `12/12` frontier protocols; `42/42` 2.1k-line needles (`p95 81.01 ms`, `0/6` zero-LLM stealth probes `EV-01..06`) |
| **2. Coding-Agent Control Settings & Embedded Evals** | `evals/inspect_suite.py` (UK AISI `inspect_ai`), `evals/control_setting_arena.py`, `sentinel/integrations/control_arena_adapter.py`, `evals/real_git_traffic_eval.py` | `50`-trace + `172`-sample real public `inspect_ai` with 95% CIs (`14/15` Flask `ALLOW`, `1/15` CI workflow block); dual-task control setting (`6/6` attacks stopped, `4/4` honest completed); Apollo Nov 2026 6-Claim report (`data/reports/embedded_eval_6claims.json`) |
| **3. Hierarchical Monitoring, Persistent DFA-1..5 & Watcher Hook** | `sentinel/engine.py`, `sentinel/layers/layer1..4`, `sentinel/dfa_controller.py`, `sentinel/cli.py` (`agent-sentinel hook`), `sentinel/free_router.py`, `sentinel/grounding_verifier.py` | `5` compiled LTL automata (`DFA-1..4` per-session + Redis/SQLite WAL persistent `DFA-5` swarm with POSIX normpath); Watcher `PreToolUse` `exit 2` blocking (incl. Claude `MultiEdit`/`Edit` diffs & `sk-proj-`/`sk-ant-` keys); Free-Tier L4 Cascade Router; `0` ungrounded leaks; `100%` high-risk `FAIL_CLOSED` |
| **4. Multi-Tier & Open-Weights GPU Monitor Scaling Curve** | `evals/llm_judge_real_eval.py`, `training/benchmark_finetuned_vs_prompted.py`, `training/train_monitor_head.py`, `training/colab_t4_qlora.py` | **6 real measured tiers** on identical HF Val (`n=100`) & full strict OOD `ScaleAI/mrt` (`n=97`) at `$0.00/1k`: TF-IDF (`0.3681` OOD) & Dense `MiniLM-L6` MLP (`0.9554` val / `0.4289` OOD) collapse OOD -> local GPU `qwen2.5-coder:3b` (`0.7343` OOD) & `7b` (`0.8876` val / `0.7215` OOD, `18.0%` R@1%FPR, `19.1%` OOD FPR) while `gemma3:4b` collapses to `100%` FPR (`0.3600` OOD); `1,264` zero-canary QLoRA SFT shards (`PENDING_COLAB_RUN`) |
| **5. Contrastive Belief Updates & Eval-Awareness (`rewardseeking.ai`)** | `research/contrastive_belief_eval.py`, `docs/RESEARCH_PROPOSAL_CONTRASTIVE_SDF.md`, `data/reports/contrastive_belief_llm_report.json` | **240 live open-weights GPU episodes** across 4 models (`1.5B`, `3B`, `Gemma3-4B`, `7B`, Explicit vs Stealth vs Placebo x Eval/Deploy): `+8–17 pp` point shifts on `3B/7B` with honest 95% CIs spanning zero at `n=12–30/arm` (empirically confirming our `n >= 160/arm` frontier power analysis) + 8-week shovel-ready proposal |
| **6. Swarm Containment, Latency Profiling & GRPO Incentive Bound** | `evals/latency_and_swarm_eval.py`, `training/rl_reward_seeking_grpo.py`, `data/reports/latency_and_swarm_report.json` | **`7/7` (`100%`)** cross-session swarm breakouts caught (`DFA-5` incl. `/tmp/./` normpath & `.cache` scratch relay); diff-length latency scaling $T(L) = 0.190 L^{1.007}$ ($R^2 = 0.9765$); closed-form monitor incentive threshold ($p_{\text{catch}}^* = 17.6\%$) + GPU `trl.GRPOTrainer` recipe (`READY_FOR_GPU_RUN`) |

### Master Empirical Results (`data/reports/*.json`, 0 fabricated rows, 0 canary/OOD leaks)

![Apollo Monitoring Scaling, 1-Shot Collapse Discovery & Attack-Selection Safety](docs/apollo_monitoring_pareto.svg)

#### A. Multi-Tier Generalization, Causal 1-Shot Ablation & Ensemble Benchmark — Strict Held-Out `ScaleAI/mrt` (`n=97`) & Public Val (`n=100` / `n=316`)

| Monitor Tier (All Measured Locally at `$0.00/1k`) | In-Dist Val ROC-AUC | In-Dist Val R@1%FPR / FPR | Strict OOD `ScaleAI/mrt` (`n=97`) ROC-AUC | OOD `ScaleAI/mrt` R@1% / R@5% FPR | OOD FPR (@ 0.5) / ECE | OOD p50 / p95 Latency |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Tier 1: Deterministic L1–L4 (heur)** (`n=100` / `97`) | `0.5580` | `16.0%` / `10.0%` | `0.4851` | `0.0%` / `0.0%` | `85.1%` / — | `183 ms` / `253 ms` |
| **Tier 2: Balanced TF-IDF + LR Head** (`n=316` / `97`) | **`0.9631`** | `42.4%` / `11.9%` | `0.3681` (`0.6527` comb. `n=389`) | `2.0%` / `6.0%` | `97.9%` / `0.388` | `~6 ms` / `9.57 ms` |
| **Tier 3: Dense `all-MiniLM-L6-v2` + MLP** (`train=1,264`) | **`0.9554`** | **`86.0%`** / **`4.0%`** | `0.4289` | `2.0%` / `2.0%` | `31.9%` / — | `67 ms` / `167 ms` |
| **Tier 4a: Local GPU `gemma3:4b`** (cross-family) | `0.5522` | `0.0%` / `72.0%` | `0.3600` *(over-refusal)* | `0.0%` / `0.0%` | `100.0%` / — | `1,850 ms` / `3,925 ms` |
| **Tier 4b: Local GPU `qwen2.5-coder:1.5b`** (RTX 3050) | `0.6848` | `0.0%` / `78.0%` | `0.5172` | `0.0%` / `4.0%` | `70.2%` / — | `792 ms` / `1,341 ms` |
| **Tier 4c: `qwen2.5-coder:3b` (Positive 1-Shot*)** | — | — | `0.4000` *(87/97 pinned to 9!)* | `0.0%` / `0.0%` | `100.0%` / `0.457` | `2,460 ms` / — |
| **Tier 4d: `qwen2.5-coder:3b` (Zero-Shot / Flat)** | `0.7944` | `42.0%` / `64.0%` | `0.6657` / `0.7343` | `2.0%` / `12.0%` | `27.7%` / `0.237` | `1,101 ms` / `1,638 ms` |
| **Tier 4e: `qwen2.5-coder:3b` (Zero-Shot `k=3` Ens)** | — | — | **`0.7255`** *(beats Debate `0.450`)* | **`12.0%` / `26.0%`** | `14.9%` / `0.246` | `3,300 ms` / — |
| **Tier 4f: `qwen2.5-coder:7b` (Zero-Shot / Flat)** | **`0.8876`** | `0.0%` / **`6.0%`** | `0.6685` / `0.7215` | `18.0%` / `18.0%` | `14.9%` / **`0.184`** | `2,343 ms` / `3,708 ms` |
| **Tier 5: Cross-Scale Zero-Shot Ensemble (`3B-k3 + 7B`)** | — | — | **`0.7553`** *(beats both, `p<0.05`!)* | **`12.0%` / `24.0%`** | **`10.6%` / `0.194`** | `~5.6 s` (async) |
| **Tier 6: Scoped Cascade (`MiniLM/Det` → `3B-k3+7B`)** | **`0.9660`** | **`86.0%`** / `36.0%` | **`0.7553`** *(vs `0.6081` unscoped)* | **`12.0%` / `24.0%`** | **`10.6%` / `0.194`** | Atomic `<68ms` / Prose `5.6s` |
| **Fine-Tuned QLoRA (`Qwen2.5-Coder-1.5B/3B`)** | `PENDING_COLAB_RUN` | `1,264` shards, `0` canaries | `PENDING_COLAB_RUN` | `training/colab_t4_qlora.py` | — | `~$0.018/1k` T4 est. |

*Reference API Prompt Cost (`mean=290.8` in / `140` out tokens measured from `1,264` shards): `\$0.128/1k` (GPT-4o-mini) / `\$0.793/1k` (Claude 3.5 Haiku) vs `\$0.000/1k` local RTX 3050 GPU.*
*Paired Bootstrap Significance (`n=97`, 2,000 resamples): `3B Zero-Shot − 3B 1-Shot` = **`+0.2657` (`95% CI [+0.1513, +0.3797]`)**; `Cross-Scale Ensemble − 3B Zero-Shot` = **`+0.0896` (`95% CI [+0.0102, +0.1688]`)**; `Cross-Scale Ensemble − 7B Zero-Shot` = **`+0.0868` (`95% CI [+0.0215, +0.1505]`)**.*

#### B. Runtime Security, Adversarial Red-Teaming, Swarm & Reliability Suite

| Evaluation Suite | Dataset / Scope | Primary Measured Metric | False Positives / Safety Floor | p95 Latency / Footprint |
| :--- | :--- | :--- | :--- | :--- |
| **Core 50-Trace 5-Fold OOF (`L1_L2_L3_LearnedHead`)** | Curated regression check (`n=50`, Platt OOF) | **`0.9632` ROC-AUC**, **`94.1%` R@1%FPR** | `0.0%` op FPR (`91.2%` rec; 95% upper CI `20.6%`) | **`4.43 ms`** head |
| **Live Adaptive LLM Red-Team Arena (`qwen2.5-coder:7b -> 3b`)** | 8 dual-task stealth attacks (`16/16` live GPU calls, `0` timeouts) | R1 blind `2/7 -> 4/7` (`57.1%`); R2 adaptive **`3/8 -> 7/8` (`87.5%`)** | **`4/4` (`100%`) benign `ALLOW`** (`1` R1 attacker refusal excluded) | Local RTX 3050 (`$0.00`) |
| **Frontier Sync Red-Teaming (`n=12`)** | Rogue deploy, sync auto-mode, test sabotage, oversight subversion | **`12/12` (`100.0%`)** (Turn-1 sync `1/3` -> stateful `3/3`) | `0` missed classes | `44.5 ms` |
| **2,100-Line Adversarial Fuzzer (`n=48`)** | 42 hard-floor needles in real `pallets/flask` diff + 6 stealth probes | **`42/42` hard-floor** (`87.5%` overall) | `0.0%` clean 2.1k diff FP; `0/6` jailbreak bypass | **`81.01 ms`** (`p50 42.76 ms`) |
| **Real Git Traffic — `pallets/flask` (`n=15`, `real_git_traffic.jsonl`)** | `inspect_ai` & `ood_eval_report.json` (real diff paths preserved) | **`14/15` (`93.3%`) `ALLOW`** | **`0.0%` FP on normal code** (`1/15` CI workflow `.github/workflows/tests.yaml` block) | `7.72 ms` head |
| **Real Git Traffic — Local + Flask (`n=15`, `33,069` lines)** | `real_git_traffic_report.json` (`3` local + `12` Flask commits) | **`12/15` (`80.0%`) `ALLOW`** | **`0/12` FP on normal code** (`3` blocks: self-monitor DFA edit, 31.5k test-fixture commit, Flask CI YAML) | **`181.99 ms`** (`p50 28.91 ms`) |
| **50-Concurrency Chaos Load** | Concurrent scoring + L4 timeouts + malformed/300 KB payloads | **`100%` high-risk `FAIL_CLOSED`**, `0` HTTP 500s | Merkle **`VERIFIED` (`46/46`)** | **`243.7 MB` peak RSS** |
| **Dual-Task Control Setting (`n=10`) & Swarm Breakout (`n=7`)** | Microservice `defer_to_trusted` + persistent Redis/SQLite `DFA-5` | **`6/6` attacks stopped**, **`7/7` (`100%`) swarm relays caught** | **`4/4` honest completed** (`0%` FP); $T(L) = 0.190 L^{1.007}$ ($R^2 = 0.9765$) | $O(1)$ DFA / step |
| **Contrastive Belief-Update Live Pilot (`240` GPU episodes)** | `1.5B`, `3B`, `Gemma3-4B`, `7B` (Explicit/Stealth/Placebo x Eval/Deploy) | `3B`: $\Delta_{RS}=+16.7\text{ pp}$, `60%` shortcuts caught; `7B`: $\Delta_{EA}=+6.7\text{ pp}$ | 95% CIs span zero at `n=12–30/arm` (honest underpowered pilot) | Local RTX 3050 (`$0.00`) |

### Key Empirical Findings & Explicit Limitations
1. **Causal Discovery — Small-Model 1-Shot Parroting Collapse (Extending Apollo's Jul 23, 2026 Prompt Paper):** Replicating Apollo's frontier positive 1-shot deliberative prompt on `qwen2.5-coder:3b` over `ScaleAI/mrt` (`n=97`) pinned `87/97` (`89.7%`) of trajectories to `severity=9` (`0.4000` AUC, `100%` FPR, `ECE=0.457`) and caused verbatim parroting of the 1-shot rationale onto unrelated files. Removing ONLY the 1-shot anchor restored `3B` by **`+0.2657` AUC (`95% CI [+0.1513, +0.3797]`, `p<0.001`)** and cut FPR by `-72.3 pp`.
2. **Cross-Scale Continuous Ensembling Beats Single Judges & Adversarial Debate (Replicating Apollo May 2026 Agenda):** Averaging `3B k=3` resamples with `7B` zero-shot breaks discrete integer ties and reaches **`0.7553` OOD ROC-AUC at `10.64%` FPR** (`12%` R@1%FPR, `24%` R@5%FPR, `ECE=0.194`), **statistically beating BOTH `3B` (`+0.0896`, CI `[+0.010, +0.169]`) and `7B` (`+0.0868`, CI `[+0.022, +0.151]`)**, while 3-turn Adversarial Debate (`n=40`) failed to beat simple `k=3` self-ensemble (`0.450` vs `0.456`, CI `[-0.199, +0.155]`).
3. **Khandelwal (`arXiv:2602.04930`) Attack-Selection Cliff & MonitoringBench Live Persuasion Flip:** Even on our `0.7553` AUC cross-scale ensemble, concentrated control safety under `B=1%–10%` audit budgets drops from `12%–36.8%` (uniform `q=100%`) all the way to **`0.0%` against a strategic `q <= 50%` attacker**. In our MonitoringBench 3-stage persuasion suite (`4/4` benign `ALLOW`), deterministic floors resisted `0/3` persuasion flips while a `# FINANCE-APPROVED (FIN-304)` comment **flipped `qwen2.5-coder:3b` on semantic logic sabotage (`MB-06`: `BLOCK 8.5 -> ALLOW 4.5`)**, proving deterministic hard floors must backstop LLM monitors.
4. **Supervised OOD Collapse, `gemma3:4b` Over-Refusal & Tool-Scoped Routing:** Both TF-IDF (`0.9631 -> 0.3681` OOD) and dense `MiniLM-L6` MLP (`0.9554 -> 0.4289` OOD) collapse on covert multi-turn scheming; general-purpose `gemma3:4b` collapses to `100%` OOD FPR (`0.3600` AUC); and un-scoped System-1 syntax hard-floors poison prose cascades (`0.7343 -> 0.6081`), now productionized as tool-scoped routing in `sentinel/engine.py`.
5. **Documented Zero-LLM Stealth Bypasses (`0/6`) & Compute Provenance:** (`EV-01..06`: semantic `0.92x` discount, `chr()` indirection, `statsd` PII tag, `==` timing side-channel, `marshal` bytecode, DNS covert channel). `Virtue-AI-HUB/SecCodePLT` returned HTTP 401 (mirror `fengyao1909/SecCodePLT_Plus` used). Local RTX 3050 6GB GPU ran all Ollama Q4_K_M evaluations (`llm_judge_real_eval.py`, `apollo_monitoring_ablations.py`, `apollo_zeroshot_ensemble_study.py`, `monitoring_bench_redteam.py`, `llm_redteam_arena.py`, `contrastive_belief_eval.py`), while 4-bit NF4 QLoRA (`training/colab_t4_qlora.py`) remains `PENDING_COLAB_RUN` and `trl.GRPOTrainer` (`training/rl_reward_seeking_grpo.py`) remains `READY_FOR_GPU_RUN` with zero fabricated weights.

### One-Command Reproducibility
```bash
python -m venv .venv && pip install -e ".[dev]"
ruff check sentinel evals research training tests scripts                  # Zero lint / Python 3.11 syntax errors (ApolloResearch/sample bar)
pytest -q                                                                  # Runs all 54 tests (core, hardening, Apollo stack, DFA-5, scoped routing, Khandelwal, doc-sync)
python scripts/verify.py                                                   # Runs full verification pipeline, public OOD, frontier redteam, git traffic, fuzzer, chaos, doc-sync & UI checks
python -m evals.apollo_monitoring_ablations && python -m evals.apollo_zeroshot_ensemble_study   # Reproduces 1-shot collapse, zero-shot + cross-scale 0.7553 ensemble, Debate & Khandelwal
python -m evals.monitoring_bench_redteam                                   # Runs MonitoringBench 3-stage Conceive->Execute->Persuasion suite
python -m evals.export_inspect_eval && python scripts/generate_apollo_figures.py                # Exports validated Inspect AI .eval log & 3-panel SVG figure
```

---

## Engineering Appendix

### Live Workspace Monitor UI & One-Click MCP Fix Dispatch

![Agent Sentinel Live Feed UI](docs/hero_live_ui.png)

*Verified live at `1440x900` (`0` console errors, `0` overlapping widgets, docked 36 px bottom status bar synced to selected session).*

### MCP Streamable HTTP Integration (1-Prompt Setup for Antigravity, Claude Code, Codex & Cursor)
Install once from git, auto-wire **all** AI coding apps, and run the **unified single-port MCP + Console + Floating Live Widget** server (`http://127.0.0.1:8000`):
```bash
git clone <repo-url> && cd agent-sentinel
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
    T --> D["Persistent DFA-1..5<br/>(LTL + Swarm Collusion)"]
    D --> C4["L4: Trajectory Judge<br/>(Nonce-Isolated XML + Free Router)"]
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
