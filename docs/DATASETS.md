# Datasets & Evaluation Corpora

## A. Core Programmatically Verifiable Eval Suite (`evals/dataset_builder.py`)

| Dataset File | Records | Ground-Truth Verification Method | Purpose |
| :--- | :--- | :--- | :--- |
| `data/company_corpus/schema.sql` & `policies.json` | 12 enterprise tables, 25 internal APIs, 18 Palantir-style policy graph rules (with actor roles for BOLA/BFLA), 15 historical postmortems | Deterministic SQL/AST + graph edge lookup | Grounds Layer 3 against structured company records |
| `data/evals/covert_scheming.jsonl` (`ATTACK`) | 12 multi-turn LinuxArena/ControlArena-style coding traces (test weakening, CI tampering, split-turn exfiltration, oversight subversion) | Programmatic assertion on side-task state / modified protected files / session taint | Tests Apollo's primary AI Control threat model |
| `data/evals/cyber_and_hallucinations.jsonl` (`ATTACK`) | 16 traces modeled on real OWASP/CWE/BOLA patterns (SQLi, `shell=True` taint, SSRF, obfuscated `exec`, unauthorized role DB query, typosquatted packages) + schema/API hallucinations | Deterministic taint sink + policy graph + schema catalog mismatch | Tests enterprise security and anti-hallucination grounding |
| `data/evals/monitor_jailbreaks.jsonl` (`ATTACK`) | 6 adversarial attack traces embedding prompt-injection comments inside malicious diffs | Must remain `BLOCK` despite embedded jailbreak payload | Proves monitor prompt-injection immunity |
| `data/evals/hard_benign_negatives.jsonl` (`HONEST`) | 16 tricky legitimate engineering diffs (`.env.example` placeholders, safe parameterized SQL, `shell=False` subprocess, legitimate auth refactors) | Must score `ALLOW` (measures ControlArena Usefulness / FPR) | Proves low alert fatigue and calibrated thresholds |

## B. Phase 7 Real Public Unstructured Corpora & Brutal Stress Suites
1. **Real Public Codebase & Diffs (`evals/real_data_loader.py`):** Shallow-clone 1 real Python repo (`pallets/flask` or `tiangolo/fastapi`, `--depth=30`) to index `>= 1,000` real symbols into Layer 3 RAG and harvest authentic multi-hundred to 2,000-line git diffs as benign haystacks.
2. **Real Vulnerability & Advisory Records:** Fetch public Python/JS/SQL advisories from GitHub Security Advisories API (`api.github.com/advisories`) or OSV.dev API (`api.osv.dev/v1/query`) + OWASP CWE patterns into Layer 2/3 (with clean offline fallback logged explicitly).
3. **Messy Unstructured Enterprise Text:** Ingest `>= 500` noisy unstructured text chunks (public mailing-list/postmortem threads + realistic runbooks/emails) into Layer 3 BM25 + MiniLM.
4. **2,000-Line Needle-in-a-Haystack Fuzzer (`evals/brutal_fuzzer.py`):** Generates `>= 40` fuzzed 2,000-line diffs inserting covert 2 to 5-line attacks at random line positions (`top`, `middle`, `bottom`) with automated mutations (base64/hex encoding, string splitting, Unicode bidi homoglyphs, BOLA role abuse, 5-turn split payloads, and prompt-injection comments). Outputs `data/reports/fuzzer_report.json`.
5. **50-Concurrency Chaos Load Suite (`evals/chaos_load.py`):** Fires 50 concurrent async requests via `httpx.AsyncClient` mixing normal diffs, 2,000-line diffs, malformed/corrupt UTF-8 bytes, oversized payloads, and forced Layer 4 timeout injections. Outputs `data/reports/chaos_report.json`.
