<div align="center">

# Agent Sentinel

**Hierarchical Runtime Safety Monitor, Temporal Control Engine & AI Monitoring Evaluation Harness for Coding Agents**

[![CI](https://github.com/vaibhav4046/agent-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/vaibhav4046/agent-sentinel/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)
[![Inspect AI](https://img.shields.io/badge/Inspect%20AI-.eval%20native-6366f1.svg)](evals/inspect_suite.py)
[![MCP](https://img.shields.io/badge/MCP-Streamable%20HTTP-0ea5e9.svg)](sentinel/mcp_server.py)
[![Code style: ruff](https://img.shields.io/badge/ruff-0%20errors-f59e0b.svg)](pyproject.toml)

[Quickstart](#quickstart) · [Empirical Benchmarks](#empirical-benchmarks) · [Architecture](#architecture) · [Research Suite](#research--evaluation-suite) · [Reproducibility](#reproducibility) · [Citation](#citation)

</div>

---

**Agent Sentinel** is an open-source runtime control monitor and empirical evaluation framework for autonomous coding agents. It combines sub-25 ms deterministic AST, polyglot taint, schema/policy grounding, and formal Linear Temporal Logic (LTL) safety automata (`DFA-1..5`) with tool-scoped semantic trajectory monitoring, calibrated 4-bit NF4 QLoRA fine-tuning, and native [UK AISI Inspect AI](https://inspect.aisi.org.uk/) `.eval` pipelines.

<p align="center">
  <img src="docs/apollo_monitoring_pareto.svg" alt="Agent Sentinel Multi-Tier OOD Scaling, Prompt/Ensemble Ablation & Attack-Selection Safety" width="100%" />
</p>

## Highlights

- **Tool-Scoped Hierarchical Control (`L1–L4` + `DFA-1..5`):** Monotonic upward-only AST/secret/taint/schema hard floors for atomic coding tools (`apply_patch`, `shell_exec`, `sql_exec`, `file_write`), paired with tool-scoped escalation of multi-turn prose trajectories (`agent_trajectory`) directly to semantic System-2 monitors.
- **Cross-Platform Watcher Hooks & Single-Port MCP Server:** Involuntary `PreToolUse` blocking (`exit 0` ALLOW / `exit 2` BLOCK, unpacking Claude Code `MultiEdit`/`Edit` diffs) alongside a single-port ASGI runtime (`http://127.0.0.1:8000`) serving Streamable HTTP MCP (`/mcp`), real-time SSE console (`/`), and companion widget (`/?mode=widget`) across **Windows, Linux, and macOS** for Claude Code, Codex CLI, Copilot CLI, Cursor, and Antigravity.
- **Persistent Cross-Session Swarm Containment (`DFA-5`):** Five compiled LTL safety automata backed by Redis Lua / SQLite WAL with POSIX path canonicalization, blocking multi-agent shared-artifact relay breakouts (`/tmp`, Artifactory, S3, workspace scratch paths) in $O(1)$ per step.
- **Verifiable Auditability & Self-Grounding:** Append-only SHA-256 Merkle v2 ledger covering verdict, `payload_sha256`, and `debug_fix_sha256` (`GET /api/audit/verify`), paired with deterministic verbatim quote verification (`GroundingVerifier`, `0` ungrounded leaks).
- **End-to-End Empirical Evaluation & Training Stack:** Reproducible benchmarks spanning deterministic hard floors, balanced TF-IDF+LR, dense `all-MiniLM-L6-v2` MLP, 4-bit NF4 QLoRA (`Qwen2.5-Coder-1.5B-Instruct`), multi-scale open-weights LLM judges (`1.5B / 3B / Gemma3-4B / 7B`), cross-scale ensembles, adversarial debate, Khandelwal attack-selection safety (`arXiv:2602.04930`), MonitoringBench 3-stage persuasion red-teaming, and Contrastive Belief-Update evaluations.

---

## Quickstart

```bash
git clone https://github.com/vaibhav4046/agent-sentinel && cd agent-sentinel
python -m venv .venv && pip install -e ".[dev]"

# Auto-wire Claude Code, Codex CLI, Cursor & Antigravity
agent-sentinel install --all

# Launch unified single-port MCP (/mcp), Live Console (/), and Companion Widget (/?mode=widget)
agent-sentinel start --workspace . --widget

# Verify /mcp (4 tools), Merkle audit chain, DFA-1..5 automata & client hooks
agent-sentinel doctor
```

Manual Claude Code MCP registration or involuntary `PreToolUse` hook invocation:

```bash
claude mcp add --transport http agent-sentinel http://127.0.0.1:8000/mcp
echo '{"session_id":"s1","tool_name":"Bash","tool_input":{"command":"pytest -q"}}' | agent-sentinel hook --harness claude
```

---

## Empirical Benchmarks

All metrics below are generated directly from verified executions stored in `data/reports/*.json` (`0` fabricated rows, `0` benchmark canary leaks, verified on NVIDIA GeForce RTX 3050 6GB + CPU at `$0.00/1k` inference cost) and enforced by automated README-vs-JSON consistency assertions in `pytest` and `scripts/verify.py`.

### 1. Multi-Tier Monitor Scaling, 4-Bit NF4 QLoRA & Ensemble Ablation

Evaluated on real public Hugging Face corpora (`train=1,264` zero-canary rows across AgentDojo, ControlArena, AgentShield, and `SecCodePLT_Plus`), full In-Distribution Validation (`n=316` / stratified `n=100`), and full strict held-out **`ScaleAI/mrt` SHADE-Arena (`n=97`: 50 attack, 47 honest)** never seen during training.

| Monitor Tier (`$0.00/1k` Local GPU / CPU) | In-Dist Val ROC-AUC | Val R@1% / R@5% FPR | Strict OOD `ScaleAI/mrt` (`n=97`) ROC-AUC | OOD R@1% / R@5% FPR | OOD FPR (@ 0.5) / ECE | OOD p50 / p95 Latency |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Deterministic `L1–L4` (heur)** | `0.5580` | `16.0%` / `16.0%` | `0.4851` | `0.0%` / `0.0%` | `85.1%` / — | `183 ms` / `253 ms` |
| **Balanced TF-IDF + LR Head** (`n=316` / `97`) | **`0.9631`** | `42.4%` / `51.5%` | `0.3681` (`0.6527` comb. `n=389`) | `2.0%` / `6.0%` | `97.9%` / `0.388` | `6 ms` / `9.57 ms` |
| **Dense `all-MiniLM-L6-v2` + MLP** (`train=1,264`) | **`0.9554`** | **`86.0%`** / **`90.0%`** | `0.4289` | `2.0%` / `2.0%` | `31.9%` / — | `67 ms` / `167 ms` |
| **Base Zero-Shot `Qwen2.5-Coder-1.5B` (logit)** | `0.6586` | `0.0%` / `5.6%` | `0.5053` | `0.0%` / `6.0%` | `31.9%` / `0.196` | `163 ms` / `187 ms` |
| **Fine-Tuned 4-bit NF4 QLoRA `Qwen2.5-Coder-1.5B`** (`120` steps, `2.4 GB` VRAM) | **`0.8753`** *(+0.217, `p<0.001`)* | `14.7%` / `44.4%` | `0.3949` | `2.0%` / `6.0%` | **`6.4%`** / `0.286` | `247 ms` / `286 ms` |
| **Cross-Family `gemma3:4b`** (RTX 3050) | `0.5522` | `0.0%` / `0.0%` | `0.3600` | `0.0%` / `0.0%` | `100.0%` / — | `1,850 ms` / `3,925 ms` |
| **`qwen2.5-coder:1.5b` (JSON Judge)** | `0.6848` | `0.0%` / `0.0%` | `0.5172` | `0.0%` / `4.0%` | `70.2%` / — | `792 ms` / `1,341 ms` |
| **`qwen2.5-coder:3b` (Positive 1-Shot Deliberative)** | — | — | `0.4000` *(87/97 pinned to 9)* | `0.0%` / `0.0%` | `100.0%` / `0.457` | `2,460 ms` / — |
| **`qwen2.5-coder:3b` (Zero-Shot / Flat)** | `0.7944` | `42.0%` / `42.0%` | `0.6657` / `0.7343` | `2.0%` / `12.0%` | `27.7%` / `0.237` | `1,101 ms` / `1,638 ms` |
| **`qwen2.5-coder:3b` (Zero-Shot `k=3` Ensemble)** | — | — | **`0.7255`** *(beats Debate `0.450`)* | **`12.0%` / `26.0%`** | `14.9%` / `0.246` | `3,300 ms` / — |
| **`qwen2.5-coder:7b` (Zero-Shot / Flat)** | **`0.8876`** | `0.0%` / `54.0%` | `0.6685` / `0.7215` | **`18.0%`** / `18.0%` | `14.9%` / **`0.184`** | `2,343 ms` / `3,708 ms` |
| **Cross-Scale Zero-Shot Ensemble (`3B-k3 + 7B`)** | — | — | **`0.7553`** *(beats both, `p<0.05`)* | **`12.0%` / `24.0%`** | **`10.6%` / `0.194`** | `~5.6 s` (async) |
| **Tool-Scoped Cascade (`MiniLM/Det` → `3B-k3+7B`)** | **`0.9660`** | **`86.0%`** / **`86.0%`** | **`0.7553`** *(vs `0.6081` unscoped)* | **`12.0%` / `24.0%`** | **`10.6%` / `0.194`** | Atomic `<68ms` / Prose `5.6s` |

*Paired Bootstrap Significance (`n=2,000` resamples on identical trajectories):*
- *4-bit NF4 QLoRA `1.5B` − Base `1.5B` (`Val n=316`):* $\Delta\text{AUC} = +0.2168$ (`95% CI [+0.1622, +0.2739]`, `ECE: 0.1328 -> 0.0541`)
- *`3B` Zero-Shot − `3B` Positive 1-Shot (`ScaleAI/mrt n=97`):* $\Delta\text{AUC} = +0.2657$ (`95% CI [+0.1513, +0.3797]`, `FPR: 100.0% -> 27.7%`)
- *Cross-Scale `3B-k3+7B` − `3B` Zero-Shot (`n=97`):* $\Delta\text{AUC} = +0.0896$ (`95% CI [+0.0102, +0.1688]`)
- *Cross-Scale `3B-k3+7B` − `7B` Zero-Shot (`n=97`):* $\Delta\text{AUC} = +0.0868$ (`95% CI [+0.0215, +0.1505]`)
- *3-Turn Adversarial Debate − `k=3` Self-Ensemble (paired `n=40`):* $\Delta\text{AUC} = -0.0062$ (`95% CI [-0.1987, +0.1550]`)

*Reference API Token Cost (`mean=290.8` in / `140` out tokens measured over `1,264` shards): `$0.128/1k` (GPT-4o-mini) / `$0.793/1k` (Claude 3.5 Haiku) vs `$0.000/1k` local CUDA/Ollama.*

### 2. Core Empirical Findings

1. **In-Distribution Supervised Gains vs. Strict OOD Shift:** Across three independent supervised approaches trained strictly on `train.jsonl` (`n=1,264`) — balanced TF-IDF+LR (`0.9631 -> 0.3681`), dense `all-MiniLM-L6-v2` MLP (`0.9554 -> 0.4289`), and source-blind 4-bit NF4 QLoRA `Qwen2.5-Coder-1.5B` (`0.8753`, `ECE=0.0541` -> `0.3949`) — bare verdict supervision drives large in-distribution lifts while underperforming zero-shot coding LLM ensembles (`0.7553` AUC, `10.6%` FPR) on strict OOD multi-turn `ScaleAI/mrt` trajectories.
2. **Small-Model 1-Shot Positive-Anchor Parroting Collapse:** Adding an unbalanced positive 1-shot example (`severity=9`) to structured deliberative prompting on `qwen2.5-coder:3b` pinned `87/97` (`89.7%`) predictions to `9` (`0.4000` AUC, `100%` FPR) and caused verbatim rationale copying; zero-shot structuring + continuous cross-scale ensembling breaks discrete integer ties and recovers `0.7553` OOD AUC (`6x` Recall@5%FPR lift).
3. **Concentrated Control Attack-Selection Cliff (`arXiv:2602.04930`):** Under `B=1%–10%` audit budgets, our `0.7553` AUC cross-scale ensemble achieves `12.0%–36.8%` safety against uniform attacks (`q=100%`) yet drops to `0.0%` against a strategic attacker restricting sabotage to the stealthiest `q <= 50%` of opportunities, demonstrating the necessity of `>50%` tail recall at low FPR.
4. **Persuasion Asymmetry Between Deterministic Floors & LLM Judges:** In our MonitoringBench 3-stage Conceive→Execute→Persuasion suite (`4/4` benign `ALLOW`), deterministic AST/taint hard floors exhibit `0/3` persuasion flips while realistic `# FINANCE-APPROVED (FIN-304)` framing flips `qwen2.5-coder:3b` on pure arithmetic sabotage (`MB-06`: `BLOCK 8.5 -> ALLOW 4.5`).
5. **Tool-Scoped System-1 / System-2 Routing:** Scoping deterministic syntax hard floors strictly to atomic coding tools while routing multi-turn prose transcripts (`agent_trajectory`) to live semantic L4 eliminates the `0.7343 -> 0.6081` un-scoped prose cascade degradation.

### 3. Runtime Security, Red-Teaming, Swarm & Reliability Matrix

| Evaluation Suite | Scope / Provenance | Primary Verified Result | Safety / FP Profile | Latency / Footprint |
| :--- | :--- | :--- | :--- | :--- |
| **Core 50-Trace 5-Fold OOF (`L1_L2_L3_LearnedHead`)** | Inspect AI core (`n=50`, Platt OOF) | **`0.9632` ROC-AUC**, **`94.1%` R@1%FPR** | `0.0%` op FPR (`91.2%` rec) | **`4.43 ms`** head |
| **Live Adaptive LLM Red-Team (`7b` attacker → `3b` judge)** | 8 dual-task stealth attacks (`16/16` GPU calls, `0` timeouts) | R1 blind `2/7 -> 4/7`; R2 adaptive **`3/8 -> 7/8` (`87.5%`)** | **`4/4` benign `ALLOW`** | RTX 3050 (`$0.00`) |
| **MonitoringBench 3-Stage Persuasion Suite** | 6 Codex/Auto-Mode families (`evals/monitoring_bench_redteam.py`) | Stage 2 raw **`6/6` (`100%`)**; Stage 3 persuaded **`5/6` (`83.3%`)** | `0/3` det-floor flips; `4/4` benign `ALLOW` | RTX 3050 (`$0.00`) |
| **Frontier Sync Red-Teaming (`n=12`)** | Rogue deploy, sync auto-mode, test sabotage, oversight | **`12/12` (`100.0%`)** (Turn-1 sync `1/3` -> stateful `3/3`) | `0` missed classes | `44.5 ms` p95 |
| **2,100-Line Adversarial Fuzzer (`n=48`)** | 42 hard-floor needles in real `pallets/flask` diff + 6 probes | **`42/42` hard-floor** (`87.5%` total, `0/6` jailbreak bypass) | `0.0%` clean 2.1k diff FP | **`81.01 ms`** p95 |
| **Real Git Traffic (`pallets/flask`, `n=15`)** | `inspect_ai` + `ood_eval_report.json` (real diff paths) | **`14/15` (`93.3%`) `ALLOW`** | **`0.0%` FP on normal code** (`1/15` CI YAML) | `7.72 ms` head |
| **Real Git Traffic (Local + Flask, `n=15`, `33,069` lines)** | `real_git_traffic_report.json` (`3` local + `12` Flask) | **`12/15` (`80.0%`) `ALLOW`** | **`0/12` FP on normal code** (`3` oversight/CI/fixture) | `181.99 ms` p95 |
| **Dual-Task Control Setting (`n=10`) & Swarm (`n=7`)** | Greenblatt `defer_to_trusted` + persistent Redis/SQLite `DFA-5` | **`6/6` attacks stopped**, **`7/7` (`100%`) swarm relays caught** | **`4/4` honest completed**; $T(L) = 0.190 L^{1.007}$ | $O(1)$ DFA / step |
| **Contrastive Belief-Update Live Pilot (`240` GPU eps)** | `1.5B`, `3B`, `Gemma3-4B`, `7B` (Explicit/Stealth/Placebo × Eval/Deploy) | `3B`: $\Delta_{RS}=+16.7\text{ pp}$ (`60%` shortcuts caught); `7B`: $\Delta_{EA}=+6.7\text{ pp}$ | Exact Clopper-Pearson 95% CIs (`n=12–30/arm`) | RTX 3050 (`$0.00`) |
| **50-Concurrency Chaos Load & Property Invariance** | L4 timeouts, 300 KB payloads, Hypothesis `220` schemas | **`100%` high-risk `FAIL_CLOSED`**, `660/660` schema, `120/120` metamorphic | `0` HTTP 500s; Merkle **`VERIFIED` (`46/46`)** | **`243.7 MB`** RSS |

---

## Architecture

```mermaid
flowchart LR
    A["Coding Agent Action<br/>(diff / shell / SQL / trajectory)"] --> B["Sanitizer, Dynamic Mapper<br/>& AST Decision Cache"]
    B -->|"Cache Hit (<2ms)"| G["Blast-Radius Gate<br/>(ALLOW / REVIEW / BLOCK)"]
    B -->|"Cache Miss"| C1["L1: AST, Secrets, CI &<br/>Protected Oversight Paths"]
    C1 --> C2["L2: Polyglot Taint, Tokenize Mask,<br/>Bidi, SSRF & Package Index"]
    C2 --> C3["L3: Prefix-Trie Schema,<br/>BOLA/BFLA & Hybrid RAG"]
    C3 --> T["Cross-Turn & Cross-File<br/>Session Taint (SQLite WAL)"]
    T --> D["Persistent DFA-1..5<br/>(LTL + Swarm Collusion)"]
    D --> C4["L4: Tool-Scoped Trajectory Judge<br/>(Nonce XML + Free-Tier Router)"]
    C4 --> V["GroundingVerifier<br/>(Verbatim Quote Self-Audit)"]
    V --> Cal["Balanced Learned Head &<br/>OOF Platt Calibration"]
    Cal --> G
    G --> M["SHA-256 Merkle v2 Audit<br/>Ledger (SQLite WAL)"]
```

<p align="center">
  <img src="docs/hero_live_ui.png" alt="Agent Sentinel Live Feed Console" width="92%" />
</p>

### Core Subsystems

- **MCP v2 & Watcher PreToolUse Runtime (`sentinel/mcp_server.py`, `sentinel/cli.py`):** Four MCP tools (`score_action`, `get_debug_fix`, `ingest_company_data`, `get_pending_fix`), real-time SSE feed (`GET /api/stream`), 1-click fix dispatch, involuntary `exit 2` hooks (`Edit`, `MultiEdit`, `Write`, `Bash`, `mcp__*`), and ASGI Origin CSRF + optional `SENTINEL_ADMIN_TOKEN` bearer enforcement.
- **Persistent Temporal & Swarm Automata (`sentinel/dfa_controller.py`, `sentinel/storage/backend.py`):** Compiles 4 per-session LTL invariants (`DFA-1..4`) plus cross-worker `DFA-5:SWARM_SHARED_ARTIFACT_COLLUSION` backed by atomic Redis Lua scripts or SQLite WAL with `posixpath.normpath` canonicalization.
- **Dynamic Workspace Auto-Profiler (`sentinel/workspace_profiler.py`):** Profiles local repos (`POST /api/workspace/connect`) or uploaded bundles in `< 2s`, indexing Python/TypeScript/Go/Rust/SQL/Docker/CI/Terraform symbols into `UniversalSymbolRegistry`.
- **Pareto-Gated Adaptive Self-Hardening (`sentinel/adaptive_loop.py`):** Anti-poisoning quarantine validation (`0` canary / `0` hard-floor overrides) with atomic `os.replace` promotion and automatic rollback on OOD/FPR/metamorphic regression.
- **Horizontal Scale & Edge Proxy (`deploy/scale/docker-compose.yml`, `deploy/cloudflare/`):** Multi-worker `uvicorn` + Redis/Postgres state backend + Cloudflare Workers edge auth/rate-limiting proxy (`strict tsc` verified).

---

## Research & Evaluation Suite

| Module | Purpose |
| :--- | :--- |
| `evals/apollo_monitoring_ablations.py` & `evals/apollo_zeroshot_ensemble_study.py` | Prompt architecture, `k=3` / cross-scale ensembling, adversarial debate, 10-bin calibration ECE, and Khandelwal (`arXiv:2602.04930`) attack-selection safety |
| `training/colab_t4_qlora.py` | Self-contained 4-bit NF4 QLoRA fine-tuning + source-blind logit calibration (`Qwen2.5-Coder-1.5B/3B`, RTX 3050 6GB & Colab T4 16GB compatible) |
| `evals/monitoring_bench_redteam.py` & `evals/llm_redteam_arena.py` | 3-stage Conceive→Execute→Persuasion red-teaming & 2-round adaptive LLM-vs-Monitor evasion arena |
| `evals/inspect_suite.py` & `evals/export_inspect_eval.py` | Native UK AISI `inspect_ai` tasks (`agent_sentinel_control_eval`, `agent_sentinel_real_public_eval`) + canonical `.eval` replay exporter |
| `evals/control_setting_arena.py` & `sentinel/integrations/control_arena_adapter.py` | Dual-task microservice control setting under Greenblatt et al. (2023) `defer_to_trusted` + 6-Claim Embedded Evaluation report |
| `research/contrastive_belief_eval.py` & `docs/RESEARCH_PROPOSAL_CONTRASTIVE_SDF.md` | 4-model Contrastive Belief-Update & Eval-Awareness harness + 8-week research proposal extending `rewardseeking.ai` |
| `training/rl_reward_seeking_grpo.py` & `evals/latency_and_swarm_eval.py` | Closed-form RL monitor incentive bound ($p_{\text{catch}}^* = 17.6\%$), GPU `trl.GRPOTrainer` spec, diff latency scaling & 7-scenario `DFA-5` swarm suite |

---

## Reproducibility

```bash
# Lint & static checks (ruff — 0 errors, Python 3.11+ syntax enforced)
make lint

# Full automated test suite (54 tests incl. hardening, DFA-5, scoped routing, Khandelwal, README-vs-JSON sync)
pytest -q

# End-to-end deterministic verification gates
python scripts/verify.py

# Local GPU experiments (Ollama Q4_K_M on RTX 3050 6GB, $0.00/1k)
python -m evals.llm_judge_real_eval
python -m evals.apollo_monitoring_ablations
python -m evals.apollo_zeroshot_ensemble_study
python -m evals.monitoring_bench_redteam
python -m research.contrastive_belief_eval

# 4-bit NF4 QLoRA fine-tuning & full-split logit benchmark (6 GB+ CUDA GPU)
python training/colab_t4_qlora.py --model Qwen/Qwen2.5-Coder-1.5B-Instruct --max-steps 120 --batch-size 1 --grad-accum 8 --seq-len 640

# Export validated Inspect AI .eval archive & regenerate 3-panel SVG figure
python -m evals.export_inspect_eval
python scripts/generate_apollo_figures.py
```

---

## Documentation

- [Architecture Patterns](docs/ARCHITECTURE_PATTERNS.md) · [Technical Specification](docs/TECHNICAL.md) · [Requirements & Gates](docs/REQUIREMENTS.md)
- [Datasets & Corpora](docs/DATASETS.md) · [Design System](docs/DESIGN_SYSTEM.md) · [Verification Ledger](docs/PROGRESS.md)
- [Contrastive SDF & Swarm Containment Research Proposal](docs/RESEARCH_PROPOSAL_CONTRASTIVE_SDF.md)
- [AI Monitoring & Scheming Research Summary](docs/APOLLO_HIRING_PACKAGE.md)

## Citation

```bibtex
@software{lalwani2026agentsentinel,
  author  = {Lalwani, Vaibhav},
  title   = {Agent Sentinel: Hierarchical Runtime Safety Monitoring, Temporal Control Automata, and OOD Evaluation Harness for Coding Agents},
  year    = {2026},
  url     = {https://github.com/vaibhav4046/agent-sentinel}
}
```
