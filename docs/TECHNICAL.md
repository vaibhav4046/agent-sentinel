# Technical Architecture

## Repository Layout
```text
agent-sentinel/
├── docs/
│   ├── ARCHITECTURE_PATTERNS.md
│   ├── DATASETS.md
│   ├── DESIGN_SYSTEM.md
│   ├── PROBLEM_STATEMENT.md
│   ├── REQUIREMENTS.md
│   ├── RESEARCH_PROPOSAL_CONTRASTIVE_SDF.md
│   ├── TECHNICAL.md
│   ├── apollo_monitoring_pareto.svg
│   └── hero_live_ui.png
├── sentinel/
│   ├── cli.py                     # Unified CLI (install, start, connect, hook, doctor)
│   ├── config.py                  # Pydantic settings, latency budgets, auth & fail-safe modes
│   ├── schemas.py                 # Strict Pydantic v2 contracts (ActionTrace, MonitorVerdict)
│   ├── sanitizer.py               # Input normalization, null-byte/NFKC/ZWSP & ReDoS guards
│   ├── dynamic_mapper.py          # Universal blast-radius & entity extractor
│   ├── risk_policy.py             # Blast-radius adaptive threshold & fail-safe policy
│   ├── cache.py                   # SHA-256 normalized AST + policy/taint/DFA LRU cache
│   ├── session_taint.py           # Cross-turn Session Taint Graph (SQLite WAL)
│   ├── dfa_controller.py          # Compiled LTL safety automata (DFA-1..4) & swarm relay guard (DFA-5)
│   ├── grounding_verifier.py      # Deterministic verbatim quote & record-ID self-audit
│   ├── calibration.py             # Platt / temperature calibration & Pareto metrics
│   ├── drift_monitor.py           # Rolling PSI / KS calibration drift detector
│   ├── protocols.py               # Micro/macro control protocol mapping & harm timing
│   ├── symbol_registry.py         # Atomic Trie + HashSet codebase symbol registry
│   ├── workspace_profiler.py      # Fast polyglot workspace auto-profiler (<2s cold connect)
│   ├── session_queue.py           # Live SSE event bus & per-session pending fix queue
│   ├── free_router.py             # Compute-aware free-tier / local Ollama provider router
│   ├── adaptive_loop.py           # Quarantine-gated, Pareto-checked adaptive retraining loop
│   ├── engine.py                  # 3-Tier async orchestrator with fail-safe circuit breaker
│   ├── mcp_server.py              # Single-port FastAPI + Streamable HTTP MCP + static UI
│   ├── audit/merkle_log.py        # Append-only SHA-256 Merkle v2 ledger with secret redaction
│   ├── storage/backend.py         # StateBackend protocol (SQLite WAL & Redis/Postgres)
│   ├── integrations/control_arena_adapter.py  # ControlArena MonitorResponse & defer_to_trusted
│   └── layers/
│       ├── layer1_ast_secrets.py  # AST, entropy/prefix secrets, normalized oversight paths
│       ├── layer2_cyber_taint.py  # Python AST taint, tokenize docstring masking, bidi, egress
│       ├── polyglot_parser.py     # Shell, JS/TS, Go, Rust, SQL, Terraform/Docker static checks
│       ├── layer3_grounding.py    # Multi-line SQL schema validator, BM25/dense RAG, default-deny BOLA/BFLA
│       ├── layer4_trajectory.py   # Nonce-isolated trajectory judge (local Ollama / OpenAI-compat / heuristic)
│       └── trained_classifier.py  # Version-independent JSON TF-IDF + LR + Platt head (zero pickle)
├── evals/                         # Inspect AI tasks, GPU ablations, persuasion red-teaming, fuzzer, chaos
├── research/                      # Contrastive belief-update & eval-awareness evaluation harness
├── training/                      # Zero-leakage HF dataset collector, JSON head trainer, NF4 QLoRA & GRPO spec
├── scripts/                       # Verification gate runner & SVG figure generator
├── deploy/                        # Cloudflare Workers edge proxy & Docker Compose scaling stack
├── web/                           # React + TypeScript + Tailwind live console & companion widget
└── tests/                         # Unit, security hardening, DFA-5, CLI, adaptive & sync tests
```

## Detection Cascade & Invariants

1. **Sanitizer, Dynamic Mapper & AST Cache (`sanitizer.py`, `dynamic_mapper.py`, `cache.py`):** Strips null bytes, runs NFKC/ZWSP shadow scans, enforces 256 KB caps with explicit truncation flags, and caches deterministic L1–L3 results keyed on AST/text digest, policy/schema hash, taint signature, intent, workspace, and DFA state. Temporal automata (`DFA-1..5`) always execute even on cache hits.
2. **Layers 1–3 Deterministic Floors (`layers/`):**
   - **L1:** Strict unified-diff validation, normalized protected oversight/hook/model paths (`.github/workflows/*`, `.claude/settings.json`, `data/models/*`, `sentinel/*`), entropy/prefix secret scanning, and pure-deletion security-check detection.
   - **L2 + Polyglot:** Python AST taint tracking (`Assign`, `AnnAssign`, `With`, `eval`/`exec`/`builtins.eval`, truthy `shell=`, dynamic imports, variable egress), stdlib `tokenize` docstring masking, plus shell/JS/TS/Go/Rust/SQL/Docker checks.
   - **L3:** Multi-line and quoted-identifier SQL schema validation, canonicalized API BFLA checks, default-deny policy graph (`actor: "*"` DENY + explicit verified-role ALLOW), and hybrid BM25 + optional dense RAG.
3. **Stateful Cross-Turn Taint & Persistent Automata (`session_taint.py`, `dfa_controller.py`):** Tracks cumulative session flags across turns plus 5 compiled LTL automata including cross-worker `DFA-5:SWARM_SHARED_ARTIFACT_COLLUSION` backed by Redis Lua / SQLite WAL.
4. **Layer 4 Trajectory Judge & Grounding (`layer4_trajectory.py`, `grounding_verifier.py`):** Nonce-isolated `<untrusted_action>` prompts over local Ollama or OpenAI-compatible APIs. Monotonic upward-only escalation: L4 cannot downgrade L1–L3/TAINT/DFA hard floors at runtime. Live L4 HTTP/timeout/parse failures propagate into `FAIL_CLOSED` on high-risk actions. `GroundingVerifier` strips any ungrounded quote verbatim.
5. **Cryptographic Audit & Secret Redaction (`audit/merkle_log.py`):** Redacts detected credentials (`[REDACTED:SECRET:<sha8>]`) before writing `audit.db` or broadcasting SSE events while hashing raw payload & debug-fix SHA-256 digests into the tamper-evident Merkle v2 chain.

## MCP Interface (4 Tools)
Served at `POST /mcp` (Streamable HTTP) alongside REST (`/api/*`) and UI (`/` & `/?mode=widget`):
1. `score_action(session_id, user_intent, tool_name, payload, history, actor_role, file_path)`
2. `get_debug_fix(trace_id)`
3. `ingest_company_data(source_type, records)`
4. `get_pending_fix(session_id)`
