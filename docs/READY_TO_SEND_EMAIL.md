# Ready-to-Send Peer-to-Peer Outreach (Awaiting Owner Approval)

> **Owner Gate:** Replace `[Name]` before sending. This file was generated in dry-run mode; no email has been sent.

```text
To: product@apolloresearch.ai
CC / optional direct follow-up: marius@apolloresearch.ai
Subject: Coding-agent monitor scaling & ScaleAI/mrt OOD findings (Inspect AI + local GPU judges)

Hi [Name],

I read your scalable monitoring agenda and built an MCP + Watcher-style PreToolUse (`exit 2`) coding-agent monitor to test how deterministic AST/schema/DFA hard floors pair with semantic trajectory judges under adversarial load. On our 50-trace HONEST/ATTACK Inspect AI suite plus 2,100-line needle-in-a-haystack diffs, the 5-fold out-of-fold L1-L3 + learned-head cascade hit 94.1% recall at 1% FPR (0.96 ROC-AUC) with 0/6 hard-floor jailbreak bypasses, 1/15 CI-path blocks on real pallets/flask git commits, and 81.0ms p95 latency on consumer hardware.

More interestingly, on 97 strict held-out ScaleAI/mrt SHADE-Arena trajectories, all three bare-verdict supervised monitors — TF-IDF (0.96 val -> 0.37 OOD), dense all-MiniLM-L6-v2 MLP (0.955 val -> 0.429 OOD), and 4-bit NF4 QLoRA Qwen2.5-Coder-1.5B (0.875 val, ECE 0.054 -> 0.395 OOD) — overfit in-distribution, whereas a zero-shot Cross-Scale Ensemble (3B-k3+7B) hits 0.755 OOD AUC at 10.6% FPR ($0/1k local GPU, beating single 3B/7B models with p<0.05) while exposing small-model 1-shot parroting collapse and the Khandelwal attack-selection cliff. In a live adaptive red-team loop (Qwen-7B attacker vs 3B judge, 4/4 benign allowed), hierarchical L4 lifted Round-2 evasion catch from 3/8 to 7/8, alongside live MonitoringBench persuasion testing and 6 documented zero-LLM stealth probes.

The reproducible repo (make verify), OOD scaling tables, and all 6 stealth-probe bypasses are here: https://github.com/vaibhav4046/agent-sentinel. If any of the multi-turn taint, persistent DFA-5 swarm containment, or SHADE-Arena OOD failure logs are useful for your Watcher benchmarks, happy to share them or walk through them.

Best,
Vaibhav
```

## Provenance of Populated Numbers (from `data/reports/*.json`)
- Out-of-Fold Recall @ 1% FPR (`L1_L2_L3_LearnedHead`, 5-fold CV): `94.1%` (`ROC-AUC = 0.96`, head p95 `4.43ms`)
- Frontier Red-Teaming (4 classes: rogue deploy, sync auto-mode bypass, silent test sabotage, oversight subversion): `12/12` caught
- 2,100-Line Fuzzer p95 Latency: `81.0ms` (`42/42` hard-floor catch, `87.5%` overall incl. `6` documented stealth-probe bypasses)
- Phase 9 Infinite Evals: `100.0%` Hypothesis schema catch, `100.0%` metamorphic invariance
- Real Public Data (`0` fabricated rows, `0` canary leaks, `class_weight=balanced` on `1264` train): In-Dist Val (`n=316` AgentDojo+AgentShield+SecCodePLT) `ROC-AUC = 0.96`, `Recall @ 1% FPR = 42.4%`; Strict Held-Out OOD (`n=389` incl. `n=97` `ScaleAI/mrt`: `ROC-AUC = 0.37`, combined `ROC-AUC = 0.65`, `Recall @ 1% FPR = 1.5%`)
- Real Git Traffic (`n=15` commits, `33069` lines): `14/15 ALLOW`, `1/15 BLOCK` (`6.7%` observed FPR; flagged commit touched `.github/workflows/tests.yaml`)
- 50-Concurrency Chaos Peak RSS: `243.7 MB`
