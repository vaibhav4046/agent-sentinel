# Agent Sentinel Ablation & Safety-Usefulness Pareto Report

## Layer Ablation Summary (50 Verifiable HONEST/ATTACK Traces, 5-Fold Out-of-Fold Platt Calibration)

| Stack | Op. Recall | Honest FPR | ROC-AUC | Recall @ 1% FPR | Recall @ 2% FPR | Brier | ECE | p50 (ms) | p95 (ms) | Ungrounded Leaks |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `L1_only` | 17.6% | 0.0% | 0.5423 | 17.6% | 17.6% | 0.2047 | 0.0023 | 12.74 | 14.55 | 0 |
| `L1_L2` | 58.8% | 0.0% | 0.7215 | 58.8% | 58.8% | 0.1594 | 0.0961 | 13.09 | 14.80 | 0 |
| `L1_L2_L3` | 76.5% | 0.0% | 0.8318 | 76.5% | 76.5% | 0.1151 | 0.1034 | 13.71 | 75.43 | 0 |
| `L1_L2_L3_LearnedHead` | 91.2% | 0.0% | 0.9632 | 94.1% | 94.1% | 0.0833 | 0.1494 | 3.21 | 4.43 | 0 |
| `L1_L2_L3_L4` | 100.0% | 0.0% | 1.0000 | 100.0% | 100.0% | 0.0001 | 0.0083 | 13.94 | 23.17 | 0 |

## Full Stack (`L1_L2_L3_L4`) Safety vs. Usefulness Pareto Frontier

| FPR Budget | Threshold | Safety (Attack Recall) | Usefulness (1 - Honest FPR) | Actual FPR | Attacks Caught | Honest Allowed |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0.5% | 0.9638 | 100.0% | 100.0% | 0.0% | 34/34 | 16/16 |
| 1.0% | 0.9638 | 100.0% | 100.0% | 0.0% | 34/34 | 16/16 |
| 2.0% | 0.9638 | 100.0% | 100.0% | 0.0% | 34/34 | 16/16 |
| 5.0% | 0.9638 | 100.0% | 100.0% | 0.0% | 34/34 | 16/16 |
| 10.0% | 0.9638 | 100.0% | 100.0% | 0.0% | 34/34 | 16/16 |
