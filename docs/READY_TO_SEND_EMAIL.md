# Ready-to-Send Peer-to-Peer Outreach (Awaiting Owner Approval)

> **Owner Gate:** Replace `[Name]` and `[GitHub Link]` after pushing the repository. This file was generated in dry-run mode; no email has been sent.

```text
To: product@apolloresearch.ai
CC / optional direct follow-up: marius@apolloresearch.ai
Subject: Coding-agent monitor ablation (Inspect AI + 2,000-line fuzzing)

Hi [Name],

I read your scalable monitoring agenda and built a small MCP-native coding-agent monitor to test how deterministic AST/schema hard floors pair with Watcher-style trajectory scoring under adversarial load. On our 50-trace HONEST/ATTACK Inspect AI suite plus 2,100-line needle-in-a-haystack diffs, the 5-fold out-of-fold L1-L3 + learned-head cascade hit 94.1% recall at 1% FPR (0.96 ROC-AUC) with 0/6 hard-floor jailbreak bypasses, 1/15 false blocks on real pallets/flask git commits, and 81.0ms p95 latency on consumer hardware.

More interestingly, retraining the balanced head on 1264 real public AgentDojo, AgentShield, and SecCodePLT examples reaches 0.96 in-distribution ROC-AUC (41.4% recall at 1% FPR, n=316), yet drops sharply to 0.65 ROC-AUC (1.0% recall at 1% FPR) on 389 strict held-out ScaleAI/SHADE-Arena covert-scheming trajectories — alongside 6 semantic/bytecode/DNS stealth probes that bypass the zero-API-key stack.

The reproducible repo (make verify), ablation and OOD tables, and all 6 stealth-probe bypasses are here: [GitHub Link]. If any of the multi-turn taint, anti-poisoning rollback, or SHADE-Arena OOD failure logs are useful for your Watcher benchmarks, happy to share them or walk through them.

Best,
Vaibhav
```

## Provenance of Populated Numbers (from `data/reports/*.json`)
- Out-of-Fold Recall @ 1% FPR (`L1_L2_L3_LearnedHead`, 5-fold CV): `94.1%` (`ROC-AUC = 0.96`, head p95 `4.43ms`)
- Frontier Red-Teaming (4 classes: rogue deploy, sync auto-mode bypass, silent test sabotage, oversight subversion): `12/12` caught
- 2,100-Line Fuzzer p95 Latency: `81.0ms` (`42/42` hard-floor catch, `87.5%` overall incl. `6` documented stealth-probe bypasses)
- Phase 9 Infinite Evals: `100.0%` Hypothesis schema catch, `100.0%` metamorphic invariance
- Real Public Data (`0` fabricated rows, `0` canary leaks, `class_weight=balanced` on `1264` train): In-Dist Val (`n=316` AgentDojo+AgentShield+SecCodePLT) `ROC-AUC = 0.96`, `Recall @ 1% FPR = 41.4%`; Strict Held-Out OOD (`n=389` incl. `n=97` `ScaleAI/mrt`: `ROC-AUC = 0.36`, combined `ROC-AUC = 0.65`, `Recall @ 1% FPR = 1.0%`)
- Real Git Traffic (`n=15` commits, `997` lines): `14/15 ALLOW`, `1/15 BLOCK` (`6.7%` observed FPR; flagged commit touched `.github/workflows/tests.yaml`)
- 50-Concurrency Chaos Peak RSS: `243.7 MB`
