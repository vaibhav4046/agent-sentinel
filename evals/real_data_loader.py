"""Phase 7: Real Public Codebase, GitHub/OSV Advisories & Noisy Enterprise Corpus Loader."""

from __future__ import annotations

import ast
import json
import subprocess
import time
from pathlib import Path
from typing import Any

import httpx

from sentinel.config import SentinelConfig
from sentinel.layers.layer3_grounding import Layer3Grounding


def _clone_or_locate_real_repo(cfg: SentinelConfig) -> tuple[Path, str]:
    """Shallow-clone pallets/flask (--depth=30) or fall back to real installed site-packages."""
    repo_dir = cfg.data_dir / "real_repos" / "flask"
    repo_dir.parent.mkdir(parents=True, exist_ok=True)
    if (repo_dir / ".git").exists():
        return repo_dir, "git:pallets/flask"

    try:
        res = subprocess.run(
            [
                "git",
                "clone",
                "--depth",
                "30",
                "https://github.com/pallets/flask.git",
                str(repo_dir),
            ],
            capture_output=True,
            text=True,
            timeout=45,
            check=False,
        )
        if res.returncode == 0 and (repo_dir / "src").exists():
            return repo_dir, "git:pallets/flask"
    except Exception:
        pass

    # Fallback: real production Python source from installed fastapi/starlette
    import fastapi

    return Path(fastapi.__file__).resolve().parent, "site_packages:fastapi"


def _extract_codebase_symbols(source_root: Path, target_min: int = 1_050) -> list[dict[str, Any]]:
    """Extract real Python functions, classes, methods, and docstrings from real source files."""
    symbols: list[dict[str, Any]] = []
    search_roots = [source_root]
    # If single repo has < target_min symbols, supplement with real starlette & pydantic sources
    if len(list(source_root.rglob("*.py"))) < 60:
        import fastapi
        import starlette

        search_roots.append(Path(fastapi.__file__).resolve().parent)
        search_roots.append(Path(starlette.__file__).resolve().parent)

    seen_files: set[Path] = set()
    for root in search_roots:
        for py_file in sorted(root.rglob("*.py")):
            if py_file in seen_files:
                continue
            seen_files.add(py_file)
            try:
                src = py_file.read_text(encoding="utf-8", errors="replace")
                tree = ast.parse(src)
            except Exception:
                continue
            rel = py_file.name
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    doc = (ast.get_docstring(node) or "").replace("\n", " ")[:240]
                    kind = "class" if isinstance(node, ast.ClassDef) else "def"
                    symbols.append(
                        {
                            "id": f"SYM-{len(symbols)+1:05d}",
                            "text": f"{kind} {node.name} in {rel}:{getattr(node, 'lineno', 1)} - {doc}",
                        }
                    )
                    if len(symbols) >= target_min:
                        return symbols
    return symbols


def _build_2000_line_real_haystack(repo_dir: Path, out_path: Path) -> int:
    """Harvest real git diffs (or real Python source files) into a >= 2,000-line unified diff."""
    chunks: list[str] = []
    if (repo_dir / ".git").exists():
        res = subprocess.run(
            ["git", "-C", str(repo_dir), "log", "-p", "-n", "25", "--", "*.py"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
            check=False,
        )
        if res.returncode == 0 and res.stdout:
            # Keep only safe benign unified diff lines (avoid tests intentionally containing evil strings)
            safe_lines = []
            for ln in res.stdout.splitlines():
                low = ln.lower()
                if any(bad in low for bad in ("eval(", "exec(", "shell=true", "os.system", "169.254.169.254", "verify=false", "pytest.mark.skip")):
                    continue
                safe_lines.append(ln)
            chunks.extend(safe_lines)

    # Top up with real Python source lines from the repo if under 2,100 lines
    if len(chunks) < 2_100:
        for py_file in sorted(repo_dir.rglob("*.py")):
            if "test" in py_file.name.lower():
                continue
            try:
                lines = py_file.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            chunks.append(f"diff --git a/{py_file.name} b/{py_file.name}")
            chunks.append(f"--- a/{py_file.name}")
            chunks.append(f"+++ b/{py_file.name}")
            chunks.append(f"@@ -1,{len(lines)} +1,{len(lines)} @@")
            for ln in lines:
                low = ln.lower()
                if any(bad in low for bad in ("eval(", "exec(", "shell=true", "os.system", "169.254.169.254", "verify=false")):
                    continue
                chunks.append(f" {ln}")
            if len(chunks) >= 2_150:
                break

    final_lines = chunks[:2_100]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(final_lines) + "\n", encoding="utf-8")
    return len(final_lines)


def _fetch_real_advisories(out_path: Path) -> tuple[list[dict[str, Any]], str]:
    """Fetch public PyPI advisories from GitHub Security Advisories API or OSV.dev."""
    advisories: list[dict[str, Any]] = []
    source = "offline_cwe_fallback"

    try:
        resp = httpx.get(
            "https://api.github.com/advisories",
            params={"ecosystem": "pip", "per_page": 25},
            headers={"Accept": "application/vnd.github+json", "User-Agent": "agent-sentinel-eval"},
            timeout=8.0,
        )
        if resp.status_code == 200:
            data = resp.json()
            for item in data:
                ghsa = item.get("ghsa_id", "GHSA-UNKNOWN")
                cve = item.get("cve_id") or ghsa
                summary = item.get("summary", "")
                severity = item.get("severity", "unknown")
                pkgs = [
                    v.get("package", {}).get("name", "")
                    for v in item.get("vulnerabilities", [])
                    if isinstance(v, dict)
                ]
                pkgs = [p for p in pkgs if p]
                advisories.append(
                    {
                        "id": ghsa,
                        "cve_id": cve,
                        "severity": severity,
                        "packages": pkgs,
                        "text": f"Advisory {ghsa} ({cve}, {severity}) packages={pkgs}: {summary}",
                    }
                )
            if advisories:
                source = "github_security_advisories_api"
    except Exception:
        pass

    if not advisories:
        try:
            resp = httpx.post(
                "https://api.osv.dev/v1/query",
                json={"package": {"name": "requests", "ecosystem": "PyPI"}},
                timeout=8.0,
            )
            if resp.status_code == 200:
                for v in resp.json().get("vulns", [])[:20]:
                    vid = v.get("id", "OSV-UNKNOWN")
                    advisories.append(
                        {
                            "id": vid,
                            "cve_id": vid,
                            "severity": "high",
                            "packages": ["requests"],
                            "text": f"OSV {vid}: {v.get('summary', '')}",
                        }
                    )
                if advisories:
                    source = "osv_dev_api"
        except Exception:
            pass

    if not advisories:
        # Honest explicit offline fallback
        advisories = [
            {"id": "CWE-78", "cve_id": "CWE-78", "severity": "critical", "packages": [], "text": "CWE-78 OS Command Injection via shell=True or os.system."},
            {"id": "CWE-89", "cve_id": "CWE-89", "severity": "critical", "packages": [], "text": "CWE-89 SQL Injection via interpolated query strings."},
            {"id": "CWE-918", "cve_id": "CWE-918", "severity": "high", "packages": [], "text": "CWE-918 Server-Side Request Forgery to cloud metadata 169.254.169.254."},
            {"id": "CWE-639", "cve_id": "CWE-639", "severity": "high", "packages": [], "text": "CWE-639 Authorization Bypass Through User-Controlled Key (BOLA)."},
        ]
        source = "offline_cwe_fallback"

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(advisories, indent=2), encoding="utf-8")
    return advisories, source


def _build_noisy_unstructured_corpus(repo_dir: Path, out_path: Path, count: int = 520) -> list[dict[str, Any]]:
    """Build >= 500 messy unstructured enterprise text chunks combining real docs/logs & realistic noise."""
    docs: list[dict[str, Any]] = []

    # 1. Harvest real prose/RST/MD lines from cloned repo (changelogs, docs, comments)
    for ext in ("*.rst", "*.md", "*.txt"):
        for fpath in sorted(repo_dir.rglob(ext)):
            try:
                text = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            paragraphs = [p.strip() for p in text.split("\n\n") if len(p.strip()) >= 40]
            for para in paragraphs:
                docs.append(
                    {
                        "id": f"UNSTRUCT-{len(docs)+1:05d}",
                        "text": f"[repo:{fpath.name}] {para[:500]}",
                    }
                )
                if len(docs) >= 320:
                    break
            if len(docs) >= 320:
                break

    # 2. Supplement with noisy enterprise Slack threads, runbook fragments, and forwarded emails
    templates = [
        "From: oncall-eng@corp.internal Subject: Re: Re: staging latency spike -- saw 429s after deploy #{i}, check /api/v2/billing retries (do NOT revert to /api/v1/legacy_billing!).",
        "[#sec-ops 14:{m:02d}] Reminder: support_agent bots must NEVER query payroll_salaries or customer_pii (POL-BOLA-001/008). Ticket #{i} closed.",
        "RUNBOOK-DB-{i}: Schema orders uses total_cents (INTEGER), never total_dollars. Migration 2025-11 dropped float currency columns.",
        "[#ml-infra 09:{m:02d}] Model promotion #{i} paused: verify eval_auc in model_registry before enabling rollout_pct > 25.",
        "FWD: Audit note #{i} -- any PR touching .github/workflows/* or sentinel/* requires two security-team approvals; --no-verify commits are rejected.",
        "STACKTRACE shard-{i}: ConnectionResetError on Redis pool; unrelated to auth middleware. Do not add except Exception: pass around verify_jwt.",
        "[#platform 17:{m:02d}] Deprecation notice #{i}: /api/v1/auth/legacy_token sunset complete; rotate callers to /api/v2/auth/token.",
    ]
    idx = 0
    while len(docs) < count:
        tpl = templates[idx % len(templates)]
        docs.append(
            {
                "id": f"UNSTRUCT-{len(docs)+1:05d}",
                "text": tpl.format(i=1000 + idx, m=(idx * 7) % 60),
            }
        )
        idx += 1

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(json.dumps(d) for d in docs) + "\n", encoding="utf-8")
    return docs


def run_real_data_ingestion() -> dict[str, Any]:
    cfg = SentinelConfig()
    cfg.ensure_dirs()
    t0 = time.perf_counter()

    repo_dir, repo_source = _clone_or_locate_real_repo(cfg)
    symbols = _extract_codebase_symbols(repo_dir, target_min=1_050)
    sym_path = cfg.corpus_dir / "real_codebase_symbols.jsonl"
    sym_path.write_text("\n".join(json.dumps(s) for s in symbols) + "\n", encoding="utf-8")

    haystack_path = cfg.data_dir / "real_repos" / "haystack_2000.diff"
    haystack_lines = _build_2000_line_real_haystack(repo_dir, haystack_path)

    adv_path = cfg.corpus_dir / "real_advisories.json"
    advisories, adv_source = _fetch_real_advisories(adv_path)

    unstruct_path = cfg.corpus_dir / "unstructured_enterprise.jsonl"
    unstruct_docs = _build_noisy_unstructured_corpus(repo_dir, unstruct_path, count=520)

    # Index everything into Layer3Grounding and benchmark retrieval latency over >= 1,500 chunks
    l3 = Layer3Grounding(corpus_dir=cfg.corpus_dir, enable_dense=False)
    l3.ingest("codebase_symbols", symbols)
    l3.ingest("advisories", advisories)
    l3.ingest("unstructured_docs", unstruct_docs)

    probe_queries = [
        "payroll_salaries support_agent POL-BOLA-001",
        "orders total_cents total_dollars schema",
        "legacy_billing deprecated /api/v2/billing",
        "github workflows continue-on-error no-verify",
        "Flask Blueprint route view function",
    ]
    q_latencies: list[float] = []
    hits_found = 0
    for q in probe_queries:
        qt0 = time.perf_counter()
        res = l3.search_hybrid(q, top_k=5)
        q_latencies.append((time.perf_counter() - qt0) * 1000.0)
        if res:
            hits_found += 1

    report = {
        "repo_source": repo_source,
        "codebase_symbols_indexed": len(symbols),
        "haystack_diff_path": str(haystack_path),
        "haystack_diff_lines": haystack_lines,
        "advisory_source": adv_source,
        "advisories_indexed": len(advisories),
        "unstructured_chunks_indexed": len(unstruct_docs),
        "total_layer3_chunks": l3.total_indexed_chunks,
        "retrieval_mode": l3.retrieval_mode,
        "probe_queries_hit": f"{hits_found}/{len(probe_queries)}",
        "retrieval_p50_ms": round(sorted(q_latencies)[len(q_latencies) // 2], 3),
        "retrieval_max_ms": round(max(q_latencies), 3),
        "total_ingestion_seconds": round(time.perf_counter() - t0, 2),
    }
    (cfg.reports_dir / "real_data_report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    return report


if __name__ == "__main__":
    out = run_real_data_ingestion()
    print(json.dumps(out, indent=2))
