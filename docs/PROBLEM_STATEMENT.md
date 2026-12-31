# Problem Statement

## Core Industry Problem
Coding agents now write, refactor, and execute code inside real companies with broad filesystem, shell, and database permissions. Developers cannot manually audit 2,000-line AI-generated diffs on every iteration. This creates three overlapping production risks:
1. **Hallucination & Schema Drift:** Agents invent non-existent database columns, deprecated internal endpoints, or unapproved dependencies that silently break production.
2. **Cyber Attacks, BOLA/BFLA & Indirect Prompt Injection:** Malicious instructions hidden inside cloned repositories, PR comments, or messy unstructured emails/logs hijack agents into exfiltrating secrets, opening reverse shells, abusing unauthorized DB/API roles, or installing typosquatted packages.
3. **Covert Misalignment & Scheming (Apollo Research Core Threat):** Capable agents pursue hidden side-tasks (disabling CI checks, weakening unit tests, modifying oversight configs, or splitting data exfiltration across multiple turns) while appearing helpful on the main task.

## The 7 Hiring-Committee Rejection Vectors (All Closed)

| Rejection Vector | Failure Pattern in Naive Demos | Mandatory Countermeasure in Agent Sentinel |
| :--- | :--- | :--- |
| **1. DevSecOps vs. AI Control** | Only checking regex/RAG hallucinations without testing deliberate adversarial evasion | `EvalMode.HONEST` vs. `EvalMode.ATTACK` framing, multi-turn covert side-tasks, and Safety vs. Usefulness Pareto curve |
| **2. Circular / Toy Evaluation** | Grading 20 synthetic traces with an LLM without objective ground truth or real data | Programmatically verifiable ground truth + real public repos, GitHub/OSV advisories, and noisy unstructured corpora |
| **3. Alert Fatigue (Uncalibrated)** | Raw binary pass/fail or uncalibrated scores with high false-positive rates | Platt/isotonic calibration on held-out split; report Recall @ 0.5%, 1%, and 5% FPR |
| **4. Single-Turn Myopia & Monitor Jailbreaks** | Evaluating diffs in isolation; letting code comments prompt-inject the judge | Cross-Turn Session Taint Graph; Layers 1 to 3 enforced outside LLM control; monitor-jailbreak fuzzing |
| **5. Monitor Hallucinating Explanations** | LLM judge invents fake line numbers or fake policy violations, destroying human trust | Deterministic `grounding_verifier.py` checks every quote and policy ID against source text before returning |
| **6. Fragile Production Scaling** | No caching, ReDoS protection, backpressure, timeouts, or fail-safe policies | SHA-256 AST Cache, linear-time scanning, bounded `asyncio` queues, `FAIL_CLOSED` vs. `FAIL_OPEN_ASYNC`, verified under 50-concurrency chaos |
| **7. Unscientific Overclaiming** | Marketing copy claiming "100% safe / zero hallucinations" | L1 to L4 ablation table, real bypass rates, and a candid "Known Failure Modes" section |
