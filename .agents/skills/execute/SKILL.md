---
name: execute
description: >-
  Implementation workflow for coding tasks in this repository. Covers worktree
  isolation, scoping, minimal changes, Python/web/TypeScript verification,
  honest empirical reporting, conventional commits, and stage_yield handoff.
schedule: "When backlog items are ready for implementation"
---

# Execute

Autonomous implementation workflow for a dispatched order. The order's `prompt` / `extra_prompt` specifies **what** to build; this skill specifies **how** to build, verify, and ship it safely in this repository.

## 1. Worktree Isolation (Non-Negotiable)

Never edit files directly on `main`. Multiple cooks can run concurrently.

- If already executing inside `.worktrees/`, stay in that worktree.
- Otherwise create an isolated worktree before touching files:
  `noodle worktree create <short-slug>`
- Run commands via `noodle worktree exec <short-slug> <cmd>` or absolute paths. Never `cd` the persistent shell into a worktree directory that may later be removed.
- Commit all verified changes inside the worktree, then merge cleanly with `noodle worktree merge <short-slug>`.

## 2. Scope & Minimalism

1. Read the relevant source files and tests before editing — never modify a file from assumptions.
2. Keep diffs minimal, stdlib-first, and strictly in scope. Do not add speculative abstractions, fake/simulated UI buttons, or fabricated metrics.
3. Preserve trust boundaries: deterministic guardrails remain monotonic (never downgraded by heuristic/LLM layers), secrets are never printed or committed, and optional external/GPU runs are explicitly marked rather than fabricated.
4. Keep shell commands compatible with Windows PowerShell 5.1 (no `&&`/`||` chaining; use `;` and check `$LASTEXITCODE`) and maintain LF line endings on `#!/bin/sh` scripts under `adapters/`.

## 3. Verification Commands

Exercise the changed behavior end-to-end before committing (compiling or type-checking alone is not verification):

- **Targeted tests (fast iteration):**
  `.\.venv\Scripts\pytest.exe -q <affected-test-files>`
- **Full Python test suite (run solo — never concurrently with heavy load scripts, to avoid latency-gate jitter):**
  `.\.venv\Scripts\pytest.exe -q`
- **Frontend changes (`web/`):**
  `npm --prefix web run build`
- **Cloudflare Worker changes (`deploy/cloudflare/`):**
  `.\web\node_modules\.bin\tsc.cmd -p deploy/cloudflare/tsconfig.json`
- **Full acceptance pipeline (when changing core scoring, evals, or training gates):**
  `.\.venv\Scripts\python.exe scripts/verify.py`

Never commit failing tests. If a test or runtime check fails, quote the exact error, fix the root cause, and re-run.

## 4. Commit Conventions

Use one atomic Conventional Commit per logical change inside the worktree:

`<type>(<scope>): <concise imperative summary>`

Allowed types: `feat`, `fix`, `refactor`, `test`, `docs`, `chore`, `perf`. Never amend or force-push shared history; never use `--no-verify`.

## 5. Yield Stage Completion

After all checks pass and worktree commits are ready, emit `stage_yield` so the Noodle loop advances cleanly even if the session terminates early:

```sh
noodle event emit --session "$NOODLE_SESSION_ID" stage_yield --payload '{"message": "Completed: <short verified summary>"}'
```
