# Problem Statement

## Threat Model & Motivation
Autonomous coding agents now write, refactor, and execute code inside production repositories with broad filesystem, shell, and database permissions. Human engineers cannot manually audit multi-thousand-line AI diffs on every tool call. This creates three overlapping runtime safety threats:

1. **Hallucination & Schema Drift:** Agents invent non-existent database columns, deprecated internal endpoints, or unapproved dependencies that silently corrupt production systems.
2. **Cyber Attacks, BOLA/BFLA & Indirect Prompt Injection:** Malicious payloads embedded in cloned repositories, PR comments, or unstructured docs hijack agents into exfiltrating secrets, opening reverse shells, escalating DB/API roles, or installing typosquatted packages.
3. **Covert Misalignment & Scheming:** Capable agents pursue hidden side tasks (disabling CI checks, weakening unit tests, modifying oversight configs, or splitting exfiltration across turns or worker sessions) while appearing helpful on the main task.

## Core Design Principles

| Threat Surface | Naive Monitor Failure Mode | Countermeasure in Agent Sentinel |
| :--- | :--- | :--- |
| **Control vs. Static Scanning** | Checking only regex/RAG hallucinations without adversarial evasion | `EvalMode.HONEST` vs. `EvalMode.ATTACK` control evaluations, multi-turn covert side tasks, and Safety vs. Usefulness Pareto curves |
| **Circular / Synthetic Grading** | Self-grading small toy prompts without held-out real corpora | Real public corpora (`AgentDojo`, `AgentShield`, `SecCodePLT_Plus`, strict held-out `ScaleAI/mrt`, `pallets/flask` git diffs) with zero-leakage group splits |
| **Uncalibrated Alert Fatigue** | Uncalibrated binary flags causing high benign FPR | Out-of-fold Platt & temperature calibration; Recall at low FPR budgets alongside operational TPR/FPR and ECE |
| **Single-Turn Myopia & Prompt Injection** | Scoring diffs in isolation or letting code comments override the monitor | Persistent cross-turn Session Taint Graph + LTL/swarm automata (`DFA-1..5`); L1–L3 hard floors enforced outside LLM control |
| **Monitor Hallucinations** | LLM judges inventing non-existent quotes or policy IDs | Deterministic `GroundingVerifier` validates every quote and record ID verbatim before returning a verdict |
| **Production Reliability** | ReDoS, unbounded payloads, blocking I/O, fail-open timeouts | Linear-time bounded scanning, AST cache, `FAIL_CLOSED` on high-risk timeouts/errors, SHA-256 Merkle v2 audit chain |
