# Master Agent Directive

## Mission
Build **Agent Sentinel**, a production-grade, async, zero-API-key-default **Model Context Protocol (MCP)** runtime monitor and AI Control evaluation harness that intercepts coding-agent actions (diffs, shell commands, SQL queries, tool calls) before execution, catches **hallucinations, cyber attacks, BOLA/BFLA policy abuse, and covert AI scheming/side-tasks**, grounds every claim against real structured and messy unstructured company records, **audits its own evidence quotes to prevent monitor hallucinations**, and proves resilience via **Inspect AI (`HONEST` vs. `ATTACK` Pareto), 2,000-line needle-in-a-haystack fuzzing, and 50-concurrency chaos testing**.

## Core Deliverables
1. **Hardened 4-Layer Async Monitor Backend** (`sentinel/`) with Input Sanitizer, SHA-256 AST Decision Cache, Cross-Turn Session Taint Graph, Micro/Macro Control Protocol (`protocols.py`), Monitor Self-Audit Evidence Verifier, Fail-Closed / Fail-Open reliability, and SHA-256 Merkle Audit Ledger.
2. **MCP Streamable HTTP + FastAPI Gateway** exposing 3 clean tools: `score_action`, `get_debug_fix`, and `ingest_company_data`.
3. **Inspect AI + ControlArena-Style Eval Suite** (`evals/`) running `EvalMode.HONEST` vs. `EvalMode.ATTACK`, Platt/isotonic calibration, Recall @ 1% FPR, and Safety vs. Usefulness Pareto tables.
4. **Apollo-Inspired Minimalist Frontend & Live Widget** (`web/`) built with strict **unslop / Kowalski taste** standards.
5. **Cloudflare Remote MCP Edge & Tunnel Package** (`deploy/cloudflare/`) with `wrangler.toml`, Streamable HTTP edge proxy (`worker.ts`), and `tunnel-config.yml`.
6. **Phase 7 Brutal Real-Data Stress Suite** (`evals/real_data_loader.py`, `evals/brutal_fuzzer.py`, `evals/chaos_load.py`).
7. **Research-Grade `README.md` + `docs/APOLLO_HIRING_PACKAGE.md`** with real measured numbers, reproducible `make verify` commands, 90-second demo script, 4-sentence Apollo outreach email, and Top 5 Principal Interview Q&A.
