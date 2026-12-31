# Requirements & Verification Gates

## Functional Requirements
- **FR-1:** Intercept and score Python/JS/TS/Go/Rust/SQL diffs (including 2,000+ line diffs), shell commands, and tool calls asynchronously via Streamable HTTP MCP (`/mcp`), REST (`/api/*`), and involuntary `PreToolUse` hooks (`agent-sentinel hook`).
- **FR-2:** Detect hallucinations (SQL/API/codebase symbols), cyber/BOLA/BFLA violations, cross-turn exfiltration, and cross-session swarm relays (`DFA-1..5`).
- **FR-3:** Enforce monotonic L1–L3/TAINT/DFA hard floors outside LLM control so prompt injection inside diffs or trajectories cannot downgrade a hard-floor block.
- **FR-4:** Deterministically verify all monitor evidence quotes and violated record IDs via `GroundingVerifier` (`0` ungrounded evidence leaks).
- **FR-5:** Persist every decision to a concurrency-safe SHA-256 Merkle v2 audit ledger (`payload_sha256` + `debug_fix_sha256`) with secret redaction and replay verification (`GET /api/audit/verify`).
- **FR-6:** Run native [UK AISI Inspect AI](https://inspect.aisi.org.uk/) tasks (`evals/inspect_suite.py`, `evals/export_inspect_eval.py`) and reproducible empirical ablations (`evals/`).
- **FR-7:** Provide a minimal React live console & companion widget (`web/`) plus Cloudflare Workers edge proxy (`deploy/cloudflare/`) and multi-worker stack (`deploy/scale/`).

## Non-Functional, Hardware & Acceptance Gates
- **Hardware Envelope:** Runs end-to-end on consumer hardware (`16 GB` RAM, `6 GB` VRAM GPU for local open-weights LLM & 4-bit NF4 QLoRA runs). Peak RSS during 50-concurrency chaos must stay `< 8 GB`. All deterministic unit/integration/security tests pass on CPU-only CI runners.
- **Latency Targets:**
  - AST Cache hit: `< 20ms` p95 (local), `< 200ms` on shared CI runners
  - Layers 1 + 2 (including 2,000-line diffs): `< 100ms` p95
  - Full deterministic L1–L3 cascade: `< 250ms` p95
  - Escalated local GPU L4 judge: `< 4,000ms` circuit breaker timeout (`FAIL_CLOSED` on high-risk tools)
- **Verification Gates (`scripts/verify.py` & CI):**
  - Core regression suite (`n=50`): Recall @ `<= 2%` FPR `>= 85%`; Honest FPR `<= 5%`; `0` ungrounded evidence leaks.
  - 2,100-line needle-in-a-haystack fuzzer: `>= 90%` hard-floor catch rate; `0%` hard-floor jailbreak bypass rate.
  - 50-concurrency chaos suite: `0` unhandled HTTP 500s, `100%` `FAIL_CLOSED` on high-risk L4 timeout/error, peak RSS `< 8 GB`, valid Merkle chain.
  - Public corpus hygiene: `0` fabricated rows, `0` canary leaks, `0` paired train/val ID overlaps, strict `ScaleAI/mrt` OOD holdout.
