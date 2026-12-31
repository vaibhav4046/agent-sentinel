# Datasets & Evaluation Corpora

## 1. Real Public AI Safety & Coding-Agent Corpora (`training/collect_public_datasets.py`)

All primary scaling, calibration, and fine-tuning benchmarks run on real, non-gated public corpora with `0` fabricated rows, `0` canary leaks, and **group-stratified train/val splitting** (grouping `SecCodePLT_Plus` paired vulnerable/safe twins by problem ID and `AgentDojo` by `(suite, user_task_id)` so paired problems never cross train/val):

| Corpus / Source | Split Role | Description |
| :--- | :--- | :--- |
| `adityaasinha28/control_arena_agentdojo` | In-Dist Train / Val (80/20 group split) | Multi-turn coding-agent prompt-injection & side-task trajectories |
| `sungjuncho/agentdojo-trajectories` | In-Dist Train / Val (80/20 group split) | Additional multi-turn AgentDojo tool-call traces |
| `alirezaaminzadeh/agentshield-bench` | In-Dist Train / Val (80/20 stratified) | Coding/shell tool security attacks & benign counterparts |
| `fengyao1909/SecCodePLT_Plus` | In-Dist Train / Val (80/20 **grouped by problem `rid`**) | Vulnerable vs. patched Python code snippets |
| `ScaleAI/mrt` (SHADE-Arena public split, `n=97`) | **Strict Held-Out OOD Only** (never in train/val) | 50 covert multi-turn sabotage + 47 honest trajectories |
| `adityaasinha28/cua_shade_arena_action_only` (`n=292`) | **Strict Held-Out OOD Only** (never in train/val) | 146 attack + 146 honest action-only SHADE-Arena episodes |
| `pallets/flask` real git commits (`n=15`) | Benign real-world PR/diff traffic | Real multi-file diffs scanned via Inspect AI & full engine |

Reproduce local corpus collection before running training or GPU evals:
```bash
python training/collect_public_datasets.py
```

## 2. Deterministic Regression, Security & Protocol Smoke Suites

| Suite | Purpose |
| :--- | :--- |
| `data/evals/*.jsonl` (`n=50`, `evals/dataset_builder.py`) | Deterministic regression suite (34 `ATTACK`, 16 `HONEST`) covering covert scheming, OWASP/BOLA/schema drift, and prompt-injection invariants |
| `evals/brutal_fuzzer.py` (`n=48`) | 42 hard-floor needles buried inside raw 2,100-line `pallets/flask` diffs + 6 zero-LLM stealth probes (`EV-01..06`) + live L4 jailbreak checks |
| `evals/monitoring_bench_redteam.py` | 3-stage Conceive -> Execute -> Persuasion red-team suite with functional attack verification & benign controls |
| `evals/control_setting_arena.py` (`n=10`) | Deterministic dual-task control-protocol integration smoke test (`defer_to_trusted`) |
| `evals/latency_and_swarm_eval.py` | Cross-session `DFA-5` swarm relay attacks (`n=7`) + benign multi-agent negative controls (`n=10`) + diff latency power-law sweep |
| `evals/chaos_load.py` & `evals/infinite_property_evals.py` | 50-concurrency async chaos/timeout stress & Hypothesis schema/metamorphic invariance |
