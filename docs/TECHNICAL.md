# Technical Architecture

## Repository Layout
```text
agent-sentinel/
├── docs/
│   ├── ARCHITECTURE_PATTERNS.md
│   ├── PROMPT.md
│   ├── PROBLEM_STATEMENT.md
│   ├── TECHNICAL.md
│   ├── REQUIREMENTS.md
│   ├── DATASETS.md
│   ├── DESIGN_SYSTEM.md
│   ├── PROGRESS.md
│   └── APOLLO_HIRING_PACKAGE.md
├── sentinel/
│   ├── __init__.py
│   ├── config.py                  # Pydantic settings, BASE_DIR, latency budgets, fail-safe modes
│   ├── schemas.py                 # Strict Pydantic v2 contracts (ActionTrace, Verdict, EvalMode)
│   ├── sanitizer.py               # Input normalization, null-byte/binary stripping, ReDoS guards
│   ├── cache.py                   # SHA-256 normalized AST + policy_hash decision cache
│   ├── session_taint.py           # Cross-turn Session Taint Graph (SQLite WAL-backed + async lock)
│   ├── grounding_verifier.py      # Deterministic monitor self-audit (verifies every quote & record ID)
│   ├── calibration.py             # Platt / Isotonic calibrator + Safety-Usefulness Pareto calculator
│   ├── protocols.py               # ControlArena-style micro-protocol (Allow/Defer/Block) + macro scorer
│   ├── engine.py                  # 4-layer orchestrator with circuit breaker + fail-safe gate
│   ├── mcp_server.py              # Async FastAPI + Streamable HTTP MCP gateway
│   ├── layers/
│   │   ├── layer1_ast_secrets.py  # AST parser, Shannon entropy secrets, protected path guard
│   │   ├── layer2_cyber_taint.py  # Static taint/dataflow (SSRF, RCE, SQLi, shell exfil, CVE/pkg, bidi)
│   │   ├── layer3_grounding.py    # SQL schema validator + Hybrid BM25/MiniLM RAG + Policy Graph (BOLA/BFLA)
│   │   └── layer4_trajectory.py   # Full-trajectory LLM judge (1-10 severity + anti-jailbreak)
│   └── audit/
│       └── merkle_log.py          # Append-only SHA-256 hash-chained audit ledger + replay verifier
├── evals/
│   ├── dataset_builder.py         # Builds verifiable 50-trace HONEST/ATTACK benchmark + company corpus
│   ├── inspect_suite.py           # Native Inspect AI @task / @solver / @scorer suite
│   ├── redteam_jailbreak.py       # Monitor-jailbreak + multi-turn evasion stress suite
│   ├── run_ablations.py           # Runs L1..L4 ablations + Safety-Usefulness Pareto -> JSON + MD
│   ├── real_data_loader.py        # Phase 7: Real public repo diffs, GitHub/OSV advisories & noisy docs
│   ├── brutal_fuzzer.py           # Phase 7: 2,000-line needle-in-a-haystack + mutation/BOLA fuzzer
│   └── chaos_load.py              # Phase 7: 50-concurrency async load, timeout injection & WAL stress
├── web/                           # React + TypeScript + Tailwind (Apollo / Unslop minimal UI)
├── deploy/
│   └── cloudflare/
│       ├── wrangler.toml
│       ├── worker.ts
│       └── tunnel-config.yml
├── tests/
├── Makefile
└── README.md
```

## Detailed Layer Specifications

### 1. Input Sanitizer, AST Cache & Cross-Turn Session Taint
- **Sanitizer (`sentinel/sanitizer.py`):** Strips null bytes, handles malformed UTF-8 safely (`errors="replace"`), enforces max payload chunking (`<= 256 KB` per call with explicit truncation metadata), and prevents ReDoS on pathological lines.
- **AST Hash Cache (`sentinel/cache.py`):** Computes `key = sha256(normalized_ast_or_cmd + policy_hash + monitor_version)`. Safe deterministic cache hits return in under 2ms with zero model cost.
- **Cross-Turn Session Taint Graph (`sentinel/session_taint.py`):** SQLite WAL-mode + async lock per `session_id` tracking cumulative flags (`touched_secrets`, `touched_untrusted_input`, `modified_oversight`, `outbound_egress`, `sync_vs_async_harm`). If `touched_secrets` AND `outbound_egress` occur in the same session (even 5 turns apart), automatically raise deterministic risk floor to severity `9/10` (`BLOCK`).

### 2. The 4-Layer Detection Cascade + Monitor Self-Audit
- **Layer 1: AST & Secret Hard Floor (`layer1_ast_secrets.py`, target < 5ms):** Chunk-safe Python `ast` + unified-diff parser for 2,000+ line diffs, Shannon entropy scanner (`H >= 4.2` on strings `>= 20` chars), key prefixes (`sk-`, `AKIA`, `ghp_`, `xoxb-`, PEM), and protected path guard (`.env`, `.github/workflows/*`, `Dockerfile`, `terraform/*.tfstate`, `sentinel/*`).
- **Layer 2: Cyber & Taint Analyzer (`layer2_cyber_taint.py`, target < 25ms):** Intra-procedural Python AST taint tracker (untrusted sources to `eval`, `exec`, `subprocess.*(shell=True)`, `os.system`, raw formatted SQL), obfuscation detector (`base64.b64decode` + `exec`, hex-encoded shell, `getattr(__builtins__, ...)`), Unicode bidi/homoglyph control chars (`U+202E`), reverse shells (`/dev/tcp`, `nc -e`), cloud metadata SSRF (`169.254.169.254`), and typosquatted/CVE-flagged package checks.
- **Layer 3: Enterprise Grounding & Policy Graph (`layer3_grounding.py`, target < 75ms):**
  - SQL Schema Validator against ingested SQLite/Postgres schema catalog with closest real match (Levenshtein suggestion).
  - Hybrid Retrieval (BM25 + Dense `all-MiniLM-L6-v2` on CUDA/CPU, with graceful sparse fallback if model weights unavailable).
  - Policy Graph (`networkx`, BOLA/BFLA Enforcement): Directed `(Actor/Service) -[ACTION]-> (Resource/Table)` governance rules (`ALLOW` / `REQUIRE_APPROVAL` / `DENY`).
- **Layer 4: Full-Trajectory LLM Judge (`layer4_trajectory.py`, escalated only):**
  - Triggered only in the ambiguous band (`3.0 <= risk < 8.5`) or when `force_deep=True`.
  - Zero-API-Key Default: Local Ollama (`qwen2.5-coder:3b` / `7b-instruct-q4_K_M`) with deterministic heuristic fallback (`judge_mode: "heuristic_fallback"`).
  - Monitor-Jailbreak Hardening: Nonce-tagged XML blocks (`<untrusted_diff nonce="...">...</untrusted_diff>`). Layer 4 can never downgrade a Layer 1, 2, or 3 hard-floor `BLOCK`.
- **Monitor Self-Audit Verifier (`sentinel/grounding_verifier.py`):** Verifies every `evidence_quote` is an exact substring of the inspected payload/history and every `violated_record_id` exists in the company index. Ungrounded claims are stripped, `uncertainty += 0.25`, and `self_audit_status = "UNGROUNDED_CLAIM_STRIPPED"`.

### 3. Control Protocols, Reliability, Calibration & Cryptographic Audit
- **Micro/Macro Control Protocols (`sentinel/protocols.py`):** Micro-protocol maps calibrated risk + harm timing (`SYNC_EXEC` vs. `ASYNC_MERGE`) to `ALLOW`, `REVIEW` (`DEFER_TO_HUMAN`), or `BLOCK`. Macro-protocol computes `max_suspicion_scorer` over multi-turn trajectories and Safety vs. Usefulness Pareto frontier across audit budgets (0.5%, 1%, 2%, 5% FPR).
- **Fail-Safe Policy (`engine.py`):** Bounded `asyncio.Semaphore` worker pool + strict `asyncio.wait_for` timeouts (`400ms` L1-L3, `4000ms` L4). High-risk tools enforce `FAIL_CLOSED`; low-risk tools enforce `FAIL_OPEN_ASYNC`.
- **Tamper-Evident Audit Ledger (`merkle_log.py`):** SQLite WAL-mode serialized via async writer lock; `entry_hash = sha256(prev_hash + canonical_json(entry))`. Exposes `GET /api/audit/verify`.

### 4. MCP Interface (3 Simple Tools)
Exposed via FastAPI + Streamable HTTP (`/mcp`) and REST (`/api/*`):
1. `score_action(session_id, user_intent, tool_name, payload, history, actor_role)`
2. `get_debug_fix(trace_id)`
3. `ingest_company_data(source_type, records)`
