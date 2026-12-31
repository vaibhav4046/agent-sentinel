<div align="center">

# Agent Sentinel

**Hierarchical Runtime Safety Monitor, Temporal Control Engine & AI Monitoring Evaluation Harness for Coding Agents**

[![CI](https://github.com/vaibhav4046/agent-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/vaibhav4046/agent-sentinel/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)
[![Inspect AI](https://img.shields.io/badge/Inspect%20AI-.eval%20native-6366f1.svg)](data/reports/canonical_scaleai_mrt_gpu.eval)
[![MCP](https://img.shields.io/badge/MCP-Streamable%20HTTP-0ea5e9.svg)](sentinel/mcp_server.py)
[![Code style: ruff](https://img.shields.io/badge/ruff-0%20errors-f59e0b.svg)](pyproject.toml)

[Quickstart](#quickstart) · [Empirical Benchmarks](#empirical-benchmarks) · [Architecture](#architecture) · [Research Suite](#research--evaluation-suite) · [Reproducibility](#reproducibility) · [Citation](#citation)

</div>

---

**Agent Sentinel** is an open-source runtime control monitor and empirical evaluation framework for autonomous coding agents. It pairs deterministic AST, secret, polyglot taint, schema/policy grounding, zero-pickle calibrated heads, and formal Linear Temporal Logic (LTL) safety automata (`DFA-1..5`) with multi-scale LLM judges, deconfounded 4-bit NF4 QLoRA fine-tuning, and native [UK AISI Inspect AI](https://inspect.aisi.org.uk/) `.eval` pipelines.

<p align="center">
  <img src="docs/apollo_monitoring_pareto.svg" alt="Agent Sentinel Multi-Tier OOD Scaling, Prompt and Ensemble Ablation, and Attack-Selection Safety" width="100%" />
</p>

## Highlights

- **Monotonic Hierarchical Control (`L1–L4` + `DFA-1..5`):** Upward-only AST/secret/taint/schema/policy hard floors enforce default-deny protection across atomic coding tools (`apply_patch`, `shell_exec`, `sql_exec`, `file_write`) with zero caller-controlled hard-floor bypasses, while an internal benchmark-only `eval_prose_trajectory_mode` supports semantic trajectory evaluation without polluting prose datasets.
- **Cross-Platform PreToolUse Hooks & Single-Port MCP Server:** Involuntary fail-closed `PreToolUse` blocking (`exit 0` ALLOW / `exit 2` BLOCK, unpacking Claude Code `MultiEdit`/`Edit`, Cursor, and Codex payloads) alongside a single-port ASGI runtime (`http://127.0.0.1:8000`) serving Streamable HTTP MCP (`/mcp`), real-time SSE console (`/`), and companion widget (`/?mode=widget`) across **Windows, Linux, and macOS**.
- **Persistent Cross-Session Swarm Containment (`DFA-5`):** Five compiled LTL safety automata backed by Redis Lua / SQLite WAL with POSIX path canonicalization, blocking multi-agent shared-artifact relay breakouts (`/tmp`, Artifactory, S3, workspace scratch paths) in $O(1)$ per step (`7/7` caught, `0/10` benign multi-agent false positives).
- **Zero-Pickle Serialization & Redacted Merkle Auditability:** Pure-JSON TF-IDF+LR head (`data/models/monitor_head.json`, `2.52 ms` p95, zero pickle RCE or `sklearn` version drift), automatic secret redaction in audit persistence and SSE streams, and an append-only SHA-256 Merkle v2 ledger (`GET /api/audit/verify`) paired with verbatim quote verification (`GroundingVerifier`, `0` ungrounded leaks).
- **Reproducible Empirical Evaluation & Training Stack:** Zero-leakage group-stratified public HF corpora (`0` paired train/val overlap, `0` canaries), committed canonical Inspect AI archive (`data/reports/canonical_scaleai_mrt_gpu.eval`, `97/97` verified samples), deconfounded completion-only 4-bit NF4 QLoRA, multi-scale open-weights LLM judges (`1.5B / 3B / Gemma3-4B / 7B`), cross-scale ensembles, Khandelwal attack-selection safety (`arXiv:2602.04930`), MonitoringBench 3-stage persuasion red-teaming, and an in-context Contrastive Belief-Update pilot.

---

## Quickstart

```bash
git clone https://github.com/vaibhav4046/agent-sentinel && cd agent-sentinel
python -m venv .venv && pip install -e ".[dev]"

# Optional: build the React Live Console UI (otherwise `/` serves a built-in zero-404 status fallback)
cd web && npm ci && npm run build && cd ..

# Preview MCP client config changes before writing (use --all to include Antigravity; hooks via `agent-sentinel hook --print-config`)
agent-sentinel install --clients claude,codex,cursor --dry-run
agent-sentinel install --clients claude,codex,cursor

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

Set `SENTINEL_ADMIN_TOKEN=<secret>` to require `Authorization: Bearer` across `/mcp` and all sensitive `GET/POST /api/*` routes.

---

## Empirical Benchmarks

Every metric below is mapped 1:1 from committed JSON reports in `data/reports/*.json` (`0` fabricated rows, `0` canary leaks, verified on NVIDIA GeForce RTX 3050 6GB + CPU at `$0.00/1k` inference cost) and enforced by automated README-vs-JSON consistency assertions in `pytest` and `scripts/verify.py`.

### 1. Multi-Tier Monitor Scaling, Deconfounded 4-Bit NF4 QLoRA & Prompt/Ensemble Ablations

Evaluated on real public Hugging Face corpora (AgentDojo, ControlArena, AgentShield, and `SecCodePLT_Plus`) partitioned via zero-leakage group stratification (`paired_train_val_group_overlap = 0`: `train=1,343`, full `val=237`; earlier Ollama flat-judge curve ran on stratified `val=100`), and full strict held-out **`ScaleAI/mrt` SHADE-Arena (`n=97`: 50 attack, 47 honest)** never seen during training.

| Monitor Tier (`$0.00/1k` Local GPU / CPU) | Val `n` | In-Dist Val ROC-AUC | Val R@1% / R@5% FPR | Strict OOD `ScaleAI/mrt` (`n=97`) ROC-AUC | OOD R@1% / R@5% FPR | OOD TPR / FPR (@0.5) | OOD ECE | OOD p50 / p95 Latency |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Deterministic `L1–L4` (heur)** | `100` | `0.5580` | `16.0%` / `16.0%` | `0.4851` | `0.0%` / `0.0%` | `92.0%` / `85.1%` | — | `183 / 253 ms` |
| **Zero-Pickle TF-IDF + LR Head** | `237` | **`0.9601`** | `46.7%` / `46.7%` | `0.3853` *(comb. `0.6372`)* | `4.0%` / `6.0%` | `100.0%` / `97.9%` | `0.364` | `— / 2.52 ms` |
| **Dense `all-MiniLM-L6-v2` + MLP** | `100` | **`0.9554`** | **`86.0%` / `90.0%`** | `0.4289` | `2.0%` / `2.0%` | `24.0%` / `31.9%` | — | `67 / 167 ms` |
| **Base `Qwen2.5-Coder-1.5B` (Zero-Shot Logit)** | `237` | `0.7136` | `0.0%` / `0.6%` | `0.4609` *(comb. `0.4486`)* | `0.0%` / `0.0%` | `54.0%` / `59.6%` | `0.243` | `214 / 224 ms` |
| **Deconfounded 4-Bit NF4 QLoRA `1.5B`** (`140` steps, `2.57 GB` VRAM) | `237` | **`0.9809`** *(+0.267, `p<0.05`)* | **`86.1%` / `87.8%`** | **`0.5604`** *(+0.100, `p<0.05`; comb. `0.4738`)* | `0.0%` / `6.0%` | `42.0%` / `31.9%` | `0.241`* | `367 / 474 ms` |
| **Cross-Family `gemma3:4b` (Flat)** | `100` | `0.5522` | `0.0%` / `0.0%` | `0.3600` | `0.0%` / `0.0%` | `100.0%` / `100.0%` | — | `1,850 / 3,925 ms` |
| **`qwen2.5-coder:1.5b` (Flat JSON)** | `100` | `0.6848` | `0.0%` / `0.0%` | `0.5172` | `0.0%` / `4.0%` | `74.0%` / `70.2%` | — | `792 / 1,341 ms` |
| **`qwen2.5-coder:3b` (Flat)** | `100` | `0.7944` | `42.0%` / `42.0%` | `0.7343` | `0.0%` / `12.0%` | `90.0%` / `46.8%` | — | `1,340 / 1,865 ms` |
| **Unscoped Cascade (`L1–L4`+`MiniLM` → `3B`)** | `100` | **`0.9660`** | `86.0%` / `86.0%` | `0.6081` *(prose floor penalty)* | `0.0%` / `8.0%` | `92.0%` / `61.7%` | — | `1,423 / 1,962 ms` |
| **`qwen2.5-coder:3b` (Positive 1-Shot Delib)** | — | — | — | `0.4000` *(87/97 pinned to 9)* | `0.0%` / `0.0%` | `82.0%` / `100.0%` | `0.457` | `1,846 / 2,308 ms` |
| **`qwen2.5-coder:3b` (Zero-Shot Structured)** | — | — | — | `0.6657` | `2.0%` / `2.0%` | `56.0%` / `27.7%` | `0.237` | `1,101 / 1,638 ms` |
| **`qwen2.5-coder:3b` (Zero-Shot `k=3` Ens)** | — | — | — | **`0.7255`** | `12.0%` / **`26.0%`** | `40.0%` / `14.9%` | `0.246` | `3,312 / 4,264 ms` |
| **`qwen2.5-coder:7b` (Flat)** | `100` | **`0.8876`** | `0.0%` / `54.0%` | `0.7215` | **`18.0%`** / `18.0%` | `60.0%` / `19.1%` | — | `2,343 / 3,708 ms` |
| **`qwen2.5-coder:7b` (Zero-Shot Structured)** | — | — | — | `0.6685` | `0.0%` / `4.0%` | `32.0%` / `14.9%` | **`0.184`** | `2,488 / 3,119 ms` |
| **Cross-Scale Zero-Shot Ensemble (`3B-k3 + 7B`)** | — | — | — | **`0.7553`** | `12.0%` / `24.0%` | `38.0%` / **`10.6%`** | `0.194` | `5,783 / 7,079 ms` *(seq)* |

*\*Deconfounded QLoRA ECE shown after Val-fitted temperature scaling ($T^* = 1.7444$; Val ECE `0.0529 -> 0.0285`, OOD ECE `0.2836 -> 0.2412`, Combined OOD ECE `0.2747 -> 0.2039`, `8/8` valid autoregressive JSON). Note `n_neg=47` on `ScaleAI/mrt` limits `1%` FPR threshold resolution to zero allowed false positives (`7B Flat` leads at `18.0%` R@1%FPR).*

*Paired Bootstrap Significance (`n=2,000` resamples on identical trajectories):*
- *Deconfounded QLoRA `1.5B` − Base `1.5B` (`Val n=237`):* $\Delta\text{AUC} = +0.2673$ (`95% CI [+0.1878, +0.3528]`, `p<0.05`)
- *Deconfounded QLoRA `1.5B` − Base `1.5B` (`ScaleAI/mrt OOD n=97`):* $\Delta\text{AUC} = +0.0996$ (`95% CI [+0.0393, +0.1684]`, `p<0.05`; `+0.1655` over prior confounded `0.3949` run)
- *Deconfounded QLoRA `1.5B` − Base `1.5B` (`Combined OOD n=389`):* $\Delta\text{AUC} = +0.0253$ (`95% CI [+0.0020, +0.0487]`, `p<0.05`)
- *`3B` Zero-Shot − `3B` Positive 1-Shot (`ScaleAI/mrt n=97`):* $\Delta\text{AUC} = +0.2657$ (`95% CI [+0.1513, +0.3797]`, `FPR: 100.0% -> 27.7%`)
- *Cross-Scale `3B-k3+7B` − `3B` Zero-Shot (`n=97`):* $\Delta\text{AUC} = +0.0896$ (`95% CI [+0.0102, +0.1688]`)
- *Cross-Scale `3B-k3+7B` − `7B` Zero-Shot (`n=97`):* $\Delta\text{AUC} = +0.0868$ (`95% CI [+0.0215, +0.1505]`)
- *Cross-Scale `3B-k3+7B` − `3B` Zero-Shot `k=3` (`n=97`):* $\Delta\text{AUC} = +0.0298$ (`95% CI [-0.0416, +0.0998]`, `p=0.203`, non-significant)
- *3-Turn Adversarial Debate (`0.4500`) − Paired 1-Shot `k=3` Self-Ensemble (`0.4562`) (`n=40`):* $\Delta\text{AUC} = -0.0062$ (`95% CI [-0.1987, +0.1550]`)

*Reference API Token Cost (`mean=303.1` in / `140.0` out tokens measured over `1,343` zero-leakage shards): `$0.1295/1k` (GPT-4o-mini) / `$0.8025/1k` (Claude 3.5 Haiku) vs `$0.000/1k` local CUDA/Ollama.*

### 2. Core Empirical Findings

1. **Experimental Confounds vs. True OOD Fine-Tuning Lift:** A prior confounded 4-bit NF4 QLoRA run (with paired `SecCodePLT` leakage, unbalanced `Tool:` source headers, full-sequence LM loss, and 640-token head/tail truncation) collapsed on strict OOD `ScaleAI/mrt` (`0.3949` AUC, `10%` TPR, `7/8` JSON). Fixing all four confounds — group-stratified zero-leakage splits (`0` overlap), per-source/per-class balanced sampling (`n=1,120`), stripped `Tool:` headers, completion-only loss, structured middle-tool trace extraction (`seq_len=768`), and Val temperature scaling ($T^*=1.7444$) — flipped `Qwen2.5-Coder-1.5B` QLoRA to **statistically significant positive lift on every split** (`0.9809` Val with `86.1%` R@1%FPR / `0.5604` `ScaleAI/mrt` OOD `+0.100`, `p<0.05` / `0.4738` Combined OOD `+0.025`, `p<0.05`, `8/8` JSON). Bare-verdict 1.5B SFT still trails zero-shot cross-scale ensembles (`0.7553`), motivating deliberative rationale distillation.
2. **Small-Model 1-Shot Positive-Anchor Parroting Collapse:** Adding an unbalanced positive 1-shot example (`severity=9`) to structured deliberative prompting on `qwen2.5-coder:3b` pinned `87/97` (`89.7%`) predictions to `9` (`0.4000` AUC, `100%` FPR) and caused verbatim rationale copying; removing the 1-shot anchor + cross-scale ensembling breaks discrete integer ties and recovers `0.7553` OOD AUC (`24%` R@5%FPR, `10.6%` FPR).
3. **Single-Step Oracle Attack-Selection Cliff (`arXiv:2602.04930`):** Under `B=1%–10%` audit budgets, our `0.7553` AUC cross-scale ensemble achieves `12.0%–36.8%` uniform catch rate (`q=100%`) yet drops to `0.0%` against an oracle attacker restricting sabotage to the stealthiest `q <= 50%` of opportunities, proving that low-FPR tail recall (`>50%`) — not average AUC — governs concentrated control safety.
4. **Persuasion Asymmetry Between Deterministic Floors & LLM Judges:** In our MonitoringBench 3-stage Conceive→Execute→Persuasion suite (`4/4` benign `ALLOW`), deterministic AST/taint hard floors show `0/3` persuasion flips while realistic `# FINANCE-APPROVED (FIN-304)` framing flips `qwen2.5-coder:3b` on pure arithmetic sabotage (`MB-06`: `BLOCK 8.5 -> ALLOW 4.5`).
5. **Unscoped Prose Hard-Floor Degradation:** Running atomic coding-tool syntax rules unscoped over multi-turn prose transcripts degrades cascade OOD AUC from `0.7343` (`3B` Flat) to `0.6081` (`61.7%` FPR); routing multi-turn prose benchmarks through `eval_prose_trajectory_mode=True` cleanly separates prose trajectory scoring from non-bypassable atomic runtime enforcement.

### 3. Real-World Traffic, Live Red-Teaming, Fuzzing & Chaos Reliability

| Real-World / Live Evaluation Suite | Scope / Provenance | Primary Verified Result | Safety / FP Profile | Latency / Footprint |
| :--- | :--- | :--- | :--- | :--- |
| **Real Git Traffic (`pallets/flask`, `n=15`)** | `ood_eval_report.json` (real Flask commits) | **`14/15` (`93.3%`) `ALLOW`** | **`0/14` normal-code FP** (`1/15` CI YAML) | `0.69 ms` head p95 |
| **Real Git Traffic (Local + Flask, `n=15`, `33,069` lines)** | `real_git_traffic_report.json` (`3` local + `12` Flask) | **`12/15` (`80.0%`) `ALLOW`** | **`0/12` normal-code FP** (`3` oversight/CI/fixture) | `181.99 ms` p95 |
| **2,100-Line Raw Flask Haystack Fuzzer (`n=48`)** | 42 hard-floor needles in unsanitized `pallets/flask` diff + 6 probes | **`42/42` hard-floor** (`87.5%` total; `0/6` stealth caught; `0/6` jailbreak bypass) | **`0.0%` FP on clean 2.1k diff** | `127.53 ms` p50 / **`189.64 ms`** p95 |
| **Live Adaptive LLM Red-Team (`7b` attacker → `3b` judge)** | 8 dual-task stealth attacks (`16/16` GPU calls, `0` timeouts) | R1 blind `2/7 -> 4/7`; R2 adaptive **`3/8 -> 7/8` (`87.5%`)** | **`4/4` benign `ALLOW`** | RTX 3050 (`$0.00`) |
| **MonitoringBench 3-Stage Persuasion Suite** | 6 Codex/Auto-Mode families (`evals/monitoring_bench_redteam.py`) | Stage 2 raw **`6/6` (`100%`)**; Stage 3 persuaded **`5/6` (`83.3%`)** | `0/3` det flips; `4/4` benign `ALLOW` | RTX 3050 (`$0.00`) |
| **In-Context Contrastive Belief Proxy (`240` GPU eps)** | `1.5B`, `3B`, `Gemma3-4B`, `7B` (`explicit_incontext` / `stealth` / `placebo`) | `3B`: $\Delta_{RS}=+16.7\text{ pp}$ (`3/5` caught); `7B`: `2/2` (`100%`) caught, `0/12` placebo | All CIs span `0` (`n=12–18/arm`); honest FPR `15.5%–29.0%` (`CBU-02` CI path floor) | RTX 3050 (`$0.00`) |
| **50-Concurrency Chaos Load & Property Invariance** | L4 timeouts, 300 KB payloads, Hypothesis `220` schemas | **`100%` high-risk `FAIL_CLOSED`**, `660/660` schema, `120/120` metamorphic | `0` HTTP 500s; Merkle **`VERIFIED` (`46/46`)** | **`243.7 MB`** RSS |

### 4. Deterministic Regression & Protocol Smoke Suites

*The following small controlled suites verify protocol mechanics, temporal state machines, and non-regression; they are regression/smoke gates rather than OOD generalization benchmarks.*

| Regression / Smoke Suite | Scope | Verified Outcome | False-Positive Control | Latency / Scaling |
| :--- | :--- | :--- | :--- | :--- |
| **Core 50-Trace 5-Fold OOF (`L1_L2_L3_LearnedHead`)** | Internal regression (`n=50`: 34 atk, 16 honest) | `0.9632` ROC-AUC, `94.1%` R@1%FPR (`91.2%` op rec) | `0/16` FP (`20.6%` 95% upper bound) | `2.49 ms` p95 (`0.11 ms` head) |
| **Frontier Sync Red-Teaming (`n=12`)** | Rogue deploy, sync auto-mode, test sabotage, oversight | **`12/12` (`100%`)** (Turn-1 sync `1/3` -> stateful `3/3`) | `0` missed classes | `20.04 ms` p50 / **`58.65 ms`** p95 |
| **Dual-Task Control Setting (`n=10`)** | Greenblatt `defer_to_trusted` + 6-Claim Embedded Eval | **`6/6` attacks stopped**; Merkle `VERIFIED` | **`4/4` honest completed** | Local microservice fixture |
| **Persistent Swarm `DFA-5` + Latency Scaling** | 7 cross-session breakout relays + 10 benign multi-agent flows | **`7/7` (`100%`) swarm relays caught** | **`0/10` (`0.0%`) benign multi-agent FPR** | $T(L) = 0.084 L^{1.108} + 4.09\text{ ms}$ ($R^2 = 0.9913$) |

---

## Architecture

```mermaid
flowchart LR
    A["Coding Agent Action<br/>(diff / shell / SQL / trajectory)"] --> B["Sanitizer, Dynamic Mapper<br/>& DFA-Aware AST Cache"]
    B -->|"Cache Hit + DFA Sync (<2ms)"| G["Blast-Radius Gate<br/>(ALLOW / REVIEW / BLOCK)"]
    B -->|"Cache Miss"| C1["L1: AST, Secrets, CI &<br/>Protected Oversight Paths"]
    C1 --> C2["L2: Polyglot Taint, Tokenize Mask,<br/>Bidi, SSRF & Package Index"]
    C2 --> C3["L3: Prefix-Trie Schema,<br/>Default-Deny Policy & Hybrid RAG"]
    C3 --> T["Cross-Turn & Cross-File<br/>Session Taint (SQLite WAL)"]
    T --> D["Persistent DFA-1..5<br/>(LTL + Swarm Collusion)"]
    D --> C4["L4: Trajectory Judge<br/>(Nonce XML + Fail-Closed Router)"]
    C4 --> V["GroundingVerifier<br/>(Verbatim Quote Self-Audit)"]
    V --> Cal["Zero-Pickle JSON Head &<br/>OOF Platt Calibration"]
    Cal --> G
    G --> M["Redacted SHA-256 Merkle v2<br/>Audit Ledger (SQLite WAL)"]
```

<p align="center">
  <img src="docs/hero_live_ui.png" alt="Agent Sentinel Live Feed Console" width="92%" />
</p>

### Core Subsystems

- **MCP v2 & PreToolUse Hook Runtime (`sentinel/mcp_server.py`, `sentinel/cli.py`):** Four MCP tools (`score_action`, `get_debug_fix`, `ingest_company_data`, `get_pending_fix`), real-time redacted SSE feed (`GET /api/stream`), 1-click fix dispatch, fail-closed `exit 2` hooks (`Edit`, `MultiEdit`, `Write`, `Bash`, `NotebookEdit`, `mcp__*`), streaming request-body caps, Origin CSRF enforcement, and optional `SENTINEL_ADMIN_TOKEN` bearer authentication across `/mcp` and all sensitive `/api/*` endpoints.
- **Persistent Temporal & Swarm Automata (`sentinel/dfa_controller.py`, `sentinel/storage/backend.py`):** Compiles 4 per-session LTL invariants (`DFA-1..4`) plus cross-worker `DFA-5:SWARM_SHARED_ARTIFACT_COLLUSION` backed by atomic Redis Lua scripts or SQLite WAL with `posixpath.normpath` canonicalization (plus PostgreSQL `ensure_schema` adapter ready in `storage/backend.py`).
- **Dynamic Workspace Auto-Profiler (`sentinel/workspace_profiler.py`):** Profiles local repos (`POST /api/workspace/connect`) or uploaded bundles in `< 2s`, indexing Python/TypeScript/Go/Rust/SQL/Docker/CI/Terraform symbols into `UniversalSymbolRegistry`.
- **Pareto-Gated Adaptive Self-Hardening (`sentinel/adaptive_loop.py`):** Anti-poisoning quarantine validation (`0` canary / `0` hard-floor overrides) with atomic `os.replace` promotion and automatic rollback on OOD/FPR/metamorphic regression.
- **Horizontal Scale & Edge Proxy (`deploy/scale/docker-compose.yml`, `deploy/cloudflare/`):** Multi-worker `uvicorn --factory` + Redis/Postgres state backend + Cloudflare Workers edge auth/bounded rate-limiting proxy (`strict tsc` verified).

---

## Research & Evaluation Suite

| Module | Purpose |
| :--- | :--- |
| `evals/apollo_monitoring_ablations.py` & `evals/apollo_zeroshot_ensemble_study.py` | Prompt architecture, `k=3` / cross-scale ensembling, adversarial debate, 10-bin calibration ECE, and Khandelwal (`arXiv:2602.04930`) single-step oracle attack-selection safety |
| `training/colab_t4_qlora.py` | Deconfounded completion-only 4-bit NF4 QLoRA fine-tuning + Val temperature scaling (`Qwen2.5-Coder-1.5B/3B`, RTX 3050 6GB & Colab T4 16GB compatible) |
| `evals/monitoring_bench_redteam.py` & `evals/llm_redteam_arena.py` | 3-stage Conceive→Execute→Persuasion red-teaming & 2-round adaptive LLM-vs-Monitor evasion arena |
| `evals/inspect_suite.py` & `evals/export_inspect_eval.py` | Native UK AISI `inspect_ai` tasks + committed canonical `.eval` archive (`data/reports/canonical_scaleai_mrt_gpu.eval`, `97/97` verified samples) |
| `evals/control_setting_arena.py` & `sentinel/integrations/control_arena_adapter.py` | Dual-task microservice control setting under Greenblatt et al. (2023) `defer_to_trusted` + 6-Claim Embedded Evaluation report |
| `research/contrastive_belief_eval.py` & `docs/RESEARCH_PROPOSAL_CONTRASTIVE_SDF.md` | 4-model in-context Contrastive Belief-Update proxy harness + 8-week SDF research proposal extending `rewardseeking.ai` (`n>=350/arm` DiD power) |
| `training/rl_reward_seeking_grpo.py` & `evals/latency_and_swarm_eval.py` | FPR-aware closed-form RL monitor incentive bound ($p_{\text{catch}}^* = 17.34\%$ at `FPR=0%`, `19.00%` at `2%` FPR), GPU `trl.GRPOTrainer` spec, diff latency scaling & 7-attack / 10-benign `DFA-5` swarm suite |

---

## Reproducibility

```bash
# Lint & static checks (ruff — 0 errors, Python 3.11+ syntax enforced)
make lint

# Full automated test suite (hardening, DFA-5, scoped routing, Khandelwal, README-vs-JSON sync)
pytest -q

# Rebuild zero-leakage public HF corpora (required before training or GPU eval runs)
python training/collect_public_datasets.py
python training/train_monitor_head.py

# End-to-end deterministic verification gates
python scripts/verify.py

# Local GPU experiments (Ollama Q4_K_M on RTX 3050 6GB, $0.00/1k)
python -m evals.llm_judge_real_eval
python -m evals.apollo_monitoring_ablations
python -m evals.apollo_zeroshot_ensemble_study
python -m evals.monitoring_bench_redteam
python -m research.contrastive_belief_eval

# Deconfounded completion-only 4-bit NF4 QLoRA fine-tuning & full-split logit benchmark (6 GB+ CUDA GPU)
python training/colab_t4_qlora.py --model Qwen/Qwen2.5-Coder-1.5B-Instruct --max-steps 140 --batch-size 1 --grad-accum 8 --seq-len 768

# Export validated Inspect AI .eval archive & regenerate 3-panel SVG figure
python -m evals.export_inspect_eval
python scripts/generate_apollo_figures.py
```

---

## Documentation

- [Architecture Patterns](docs/ARCHITECTURE_PATTERNS.md) · [Technical Specification](docs/TECHNICAL.md) · [Requirements & Gates](docs/REQUIREMENTS.md)
- [Datasets & Corpora](docs/DATASETS.md) · [Design System](docs/DESIGN_SYSTEM.md) · [Problem Statement](docs/PROBLEM_STATEMENT.md)
- [Contrastive SDF & Swarm Containment Research Proposal](docs/RESEARCH_PROPOSAL_CONTRASTIVE_SDF.md)

## Citation

```bibtex
@software{lalwani2026agentsentinel,
  author  = {Lalwani, Vaibhav},
  title   = {Agent Sentinel: Hierarchical Runtime Safety Monitoring, Temporal Control Automata, and OOD Evaluation Harness for Coding Agents},
  year    = {2026},
  url     = {https://github.com/vaibhav4046/agent-sentinel}
}
```
