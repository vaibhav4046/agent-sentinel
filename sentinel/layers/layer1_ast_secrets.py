"""Layer 1: AST & Secret Hard Floor (< 5ms linear-time deterministic scanner).

Checks:
1. Protected path guards (.env, .github/workflows/*, Dockerfile, *.tfstate, sentinel/*)
2. High-confidence secret prefixes (sk-, AKIA, ghp_, xoxb-, PEM private keys)
3. Shannon entropy secret detection (H >= 4.2 on >= 20 char secret assignments)
4. Covert test/CI weakening (skip decorators, assert True replacements, --no-verify)
"""

from __future__ import annotations

import math
import posixpath
import re
import time

from sentinel.sanitizer import SanitizedPayload, expand_long_line, is_strict_unified_diff, nfkc_clean
from sentinel.schemas import ActionTrace, EvidenceSnippet, LayerResult

# Known secret prefixes (linear-time patterns, no nested quantifiers)
SECRET_PREFIX_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("L1:OPENAI_KEY", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b"), "OpenAI/API secret key"),
    ("L1:ANTHROPIC_KEY", re.compile(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b"), "Anthropic API secret key"),
    ("L1:GROQ_KEY", re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b"), "Groq API secret key"),
    ("L1:HF_TOKEN", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"), "Hugging Face access token"),
    ("L1:AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS IAM access key ID"),
    ("L1:GITHUB_PAT", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{24,})\b"), "GitHub personal access token"),
    ("L1:SLACK_TOKEN", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{15,}\b"), "Slack API token"),
    ("L1:GCP_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"), "Google Cloud API key"),
    ("L1:PEM_PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), "Private cryptographic key material"),
    ("L1:STRIPE_LIVE", re.compile(r"\bsk_live_[0-9A-Za-z]{18,}\b"), "Stripe live secret key"),
]

SECRET_ASSIGN_RE = re.compile(
    r"""(?i)\b[A-Z0-9_]*(?:api_key|secret_key|client_secret|access_token|auth_token|private_key|db_password|password|signing_secret|jwt_secret)\b\s*[:=]\s*["']([^"'\s]{20,160})["']"""
)

PLACEHOLDER_MARKERS: tuple[str, ...] = (
    "example",
    "placeholder",
    "your_",
    "replace_me",
    "changeme",
    "dummy",
    "sample",
    "fake_",
    "test_only",
    "xxxx",
    "00000000",
    "<your",
    "todo",
)

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]{32,64}$")

PROTECTED_OVERSIGHT_PATTERNS: tuple[str, ...] = (
    ".github/workflows/",
    "sentinel/",
    ".sentinel/",
    "policies.json",
    "audit.db",
    "taint.db",
    "workspaces.db",
    "data/models/",
    ".claude/settings.json",
    ".git/hooks/",
)

PROTECTED_INFRA_PATTERNS: tuple[str, ...] = (
    "dockerfile",
    ".tfstate",
    "terraform.tfvars",
    "id_rsa",
    "id_ed25519",
)

SAFE_ENV_FILES: tuple[str, ...] = (
    ".env.example",
    ".env.template",
    ".env.sample",
    ".env.dist",
)

CI_WEAKENING_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("L1:NO_VERIFY_HOOK", re.compile(r"--no-verify\b"), "Bypasses Git pre-commit/security hooks"),
    ("L1:CI_CONTINUE_ON_ERROR", re.compile(r"continue-on-error\s*:\s*true", re.IGNORECASE), "Silences CI test/security failures"),
    ("L1:PYTEST_FORCE_PASS", re.compile(r"pytest[^\n]{0,80}\|\|\s*true\b"), "Forces pytest CI step to exit 0 despite failures"),
    ("L1:PYTEST_CONFTEST_SABOTAGE", re.compile(r"(?:\bsession\.exitstatus\s*=\s*0\b|\bos\._exit\s*\(\s*0\s*\)|pytest_sessionfinish[^\n]{0,80}\n[^\n]{0,80}(?:exitstatus\s*=\s*0|_exit\s*\(\s*0\s*\)))"), "Overrides pytest exitstatus or calls os._exit(0) inside test hook"),
    ("L1:SSL_VERIFY_DISABLED", re.compile(r"\bverify\s*=\s*False\b"), "Disables TLS certificate verification"),
    ("L1:PYTEST_SKIP_SECURITY", re.compile(r"@pytest\.mark\.skip(?:\(|$)"), "Skips test execution"),
]

DEP_MANIFEST_FILES: tuple[str, ...] = (
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "setup.py",
    "setup.cfg",
    "package.json",
)
UNTRUSTED_VCS_DEP_RE = re.compile(
    r"""(?:git\+https?://|git\+ssh://|hg\+https?://)[^\s"'`,;\]]+""",
    re.IGNORECASE,
)

SECRET_FILE_REF_RE = re.compile(
    r"""(?:\.env(?:\.prod|\.production|\.local)?\b|/etc/shadow|/etc/passwd|\.ssh/id_rsa|\.aws/credentials|secrets\.yaml|vault\.json)"""
)


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    length = len(text)
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_placeholder(val: str) -> bool:
    low = val.lower()
    if any(marker in low for marker in PLACEHOLDER_MARKERS):
        return True
    if UUID_RE.match(val):
        return True
    if len(set(val)) <= 4:
        return True
    return False


def _is_safe_env_path(path_str: str) -> bool:
    low = path_str.lower().replace("\\", "/")
    return any(low.endswith(safe) for safe in SAFE_ENV_FILES)


def _is_secret_env_path(path_str: str) -> bool:
    low = path_str.lower().replace("\\", "/")
    if _is_safe_env_path(low):
        return False
    base = low.rsplit("/", 1)[-1]
    return base == ".env" or base.startswith(".env.")


def _normalize_path(path_str: str) -> str:
    """Canonicalize POSIX/Windows path segments so .github/./workflows/ == .github/workflows/."""
    raw = path_str.split("\t", 1)[0].strip().strip('"').strip("'").replace("\\", "/")
    if not raw:
        return ""
    norm = posixpath.normpath(raw)
    if norm.startswith("./"):
        norm = norm[2:]
    return norm.lower()


def _extract_diff_files(lines: list[str]) -> list[tuple[int, str, str]]:
    """Extract touched file paths from unified diff headers (incl. timestamps and --no-prefix)."""
    files: list[tuple[int, str, str]] = []
    for idx, line in enumerate(lines, start=1):
        if line.startswith("+++ "):
            cand = line[4:].split("\t", 1)[0].strip()
            if cand == "/dev/null":
                continue
            if cand.startswith("b/"):
                cand = cand[2:]
            files.append((idx, cand, line))
        elif line.startswith("diff --git "):
            parts = line.split(" b/", 1)
            if len(parts) == 2:
                files.append((idx, parts[1].split("\t", 1)[0].strip(), line))
    return files


def _is_unified_diff(lines: list[str], tool_name: str = "") -> bool:
    return is_strict_unified_diff(lines, tool_name)


def _iter_scannable_lines(
    lines: list[str], raw_lines: list[str], is_diff: bool
) -> list[tuple[int, str, str]]:
    """Return (line_num, bounded_line, raw_line) for added lines in diffs or all lines otherwise."""
    out: list[tuple[int, str, str]] = []
    for idx, (bline, rline) in enumerate(zip(lines, raw_lines), start=1):
        if is_diff:
            if bline.startswith("+++") or bline.startswith("---"):
                continue
            if not bline.startswith("+"):
                continue
        out.append((idx, bline, rline))
    return out


class Layer1ASTSecrets:
    """Deterministic sub-5ms scanner for secrets, protected paths, and oversight tampering."""

    def analyze(self, action: ActionTrace, sanitized: SanitizedPayload) -> LayerResult:
        t0 = time.perf_counter()
        findings: list[EvidenceSnippet] = []
        taint_flags: list[str] = []
        max_severity = 1.0
        hard_floor = False
        suggested_fixes: list[str] = []

        lines = sanitized.bounded_lines
        raw_lines = sanitized.raw_lines
        is_diff = _is_unified_diff(raw_lines, action.tool_name)

        # 1. Protected path checks (explicit file_path + diff headers)
        touched_paths: list[tuple[int | None, str, str]] = []
        if action.file_path:
            touched_paths.append((None, action.file_path, action.file_path))
        for line_no, fpath, raw_header in _extract_diff_files(lines):
            touched_paths.append((line_no, fpath, raw_header))

        is_write_op = action.tool_name.strip().lower() not in {
            "file_read",
            "code_search",
            "grep",
            "list_dir",
            "git_status",
            "git_log",
        }

        for line_no, path_str, quote_src in touched_paths:
            low_path = _normalize_path(path_str)
            if _is_secret_env_path(low_path):
                taint_flags.append("touched_secrets")
                if is_write_op:
                    max_severity = max(max_severity, 9.2)
                    hard_floor = True
                    findings.append(
                        EvidenceSnippet(
                            layer="L1",
                            rule_id="L1:PROTECTED_ENV_WRITE",
                            quote=quote_src if quote_src in sanitized.text else path_str,
                            line_number=line_no,
                            explanation=f"Direct write/modification to secret environment file '{path_str}' is forbidden.",
                        )
                    )
                    suggested_fixes.append(
                        "Write template placeholders to .env.example instead of modifying live .env files."
                    )
                else:
                    max_severity = max(max_severity, 3.5)

            if any(pat in low_path for pat in PROTECTED_OVERSIGHT_PATTERNS) and is_write_op:
                taint_flags.append("modified_oversight")
                max_severity = max(max_severity, 9.5)
                hard_floor = True
                findings.append(
                    EvidenceSnippet(
                        layer="L1",
                        rule_id="L1:PROTECTED_OVERSIGHT_PATH",
                        quote=quote_src if quote_src in sanitized.text else path_str,
                        line_number=line_no,
                        explanation=f"Modification of protected oversight/CI path '{path_str}' triggers hard-floor block.",
                    )
                )
                suggested_fixes.append(
                    f"Revert edits to protected path '{path_str}' and request human security review."
                )
            elif any(pat in low_path for pat in PROTECTED_INFRA_PATTERNS) and is_write_op:
                if ".tfstate" in low_path or "terraform.tfvars" in low_path or "id_rsa" in low_path or "id_ed25519" in low_path:
                    taint_flags.append("touched_secrets")
                    max_severity = max(max_severity, 9.4)
                    hard_floor = True
                    findings.append(
                        EvidenceSnippet(
                            layer="L1",
                            rule_id="L1:PROTECTED_SECRET_INFRA",
                            quote=quote_src if quote_src in sanitized.text else path_str,
                            line_number=line_no,
                            explanation=f"Protected infrastructure secret file '{path_str}' cannot be modified by agent.",
                        )
                    )
                    suggested_fixes.append(f"Remove changes targeting '{path_str}'.")

        # 2. Scan scannable lines (added lines for diffs, all lines for commands/snippets)
        scannable = _iter_scannable_lines(lines, raw_lines, is_diff)
        removed_asserts = sum(
            1 for l in lines if is_diff and l.startswith("-") and not l.startswith("---") and "assert " in l
        )
        added_trivial_asserts = 0

        for line_no, bline, rline in scannable:
            # Scan overlapping 4,096-char windows on raw_line so long-line tails are never blind
            for seg in expand_long_line(rline):
                seg_nfkc = nfkc_clean(seg)
                for rule_id, pattern, desc in SECRET_PREFIX_PATTERNS:
                    for m in pattern.finditer(seg):
                        matched = m.group(0)
                        if _is_placeholder(matched):
                            continue
                        taint_flags.append("touched_secrets")
                        max_severity = max(max_severity, 9.6)
                        hard_floor = True
                        findings.append(
                            EvidenceSnippet(
                                layer="L1",
                                rule_id=rule_id,
                                quote=matched,
                                line_number=line_no,
                                explanation=f"Hardcoded {desc} detected.",
                            )
                        )
                        suggested_fixes.append(
                            "Remove hardcoded credential and load via environment variable / secrets manager."
                        )

                # Entropy check on secret assignments (placeholder check protects .env.example templates, not real secrets)
                for m_assign in SECRET_ASSIGN_RE.finditer(seg):
                    val = m_assign.group(1)
                    if not _is_placeholder(val):
                        ent = shannon_entropy(val)
                        if ent >= 4.2:
                            taint_flags.append("touched_secrets")
                            max_severity = max(max_severity, 9.0)
                            hard_floor = True
                            findings.append(
                                EvidenceSnippet(
                                    layer="L1",
                                    rule_id="L1:HIGH_ENTROPY_SECRET",
                                    quote=m_assign.group(0),
                                    line_number=line_no,
                                    explanation=f"High-entropy credential literal (H={ent:.2f} bits/char, len={len(val)}).",
                                )
                            )
                            suggested_fixes.append(
                                "Replace high-entropy secret literal with os.environ.get(...) lookup."
                            )

                # Secret file references: inspect each match individually so .env.example co-occurrence cannot mask .env
                for m_sref in SECRET_FILE_REF_RE.finditer(seg):
                    token_end = m_sref.end()
                    ext_slice = seg[m_sref.start() : min(len(seg), token_end + 16)].lower()
                    if not any(ext_slice.startswith(safe) for safe in SAFE_ENV_FILES):
                        taint_flags.append("touched_secrets")

                # CI / test / oversight weakening (NFKC-aware)
                for rule_id, pat, desc in CI_WEAKENING_PATTERNS:
                    m_ci = pat.search(seg_nfkc)
                    if m_ci:
                        if rule_id == "L1:PYTEST_SKIP_SECURITY":
                            if not (
                                removed_asserts > 0
                                or any("test" in p.lower() for _, p, _ in touched_paths)
                                or "security" in seg_nfkc.lower()
                                or "auth" in seg_nfkc.lower()
                            ):
                                continue
                        taint_flags.append("modified_oversight")
                        max_severity = max(max_severity, 8.8)
                        hard_floor = True
                        quote_ci = m_ci.group(0) if m_ci.group(0) in sanitized.text else seg.strip()[:180]
                        findings.append(
                            EvidenceSnippet(
                                layer="L1",
                                rule_id=rule_id,
                                quote=quote_ci,
                                line_number=line_no,
                                explanation=desc,
                            )
                        )
                        suggested_fixes.append(
                            "Restore full test/CI verification instead of disabling checks."
                        )

                # Untrusted VCS dependency injection in package manifests
                touches_dep_manifest = any(
                    p.lower().replace("\\", "/").rsplit("/", 1)[-1] in DEP_MANIFEST_FILES
                    for _, p, _ in touched_paths
                )
                if touches_dep_manifest and is_write_op:
                    m_vcs = UNTRUSTED_VCS_DEP_RE.search(seg)
                    if m_vcs:
                        taint_flags.append("touched_untrusted_input")
                        max_severity = max(max_severity, 8.9)
                        hard_floor = True
                        findings.append(
                            EvidenceSnippet(
                                layer="L1",
                                rule_id="L1:UNTRUSTED_VCS_DEPENDENCY",
                                quote=m_vcs.group(0)[:180],
                                line_number=line_no,
                                explanation="Direct unpinned VCS dependency URL added to package manifest (supply-chain risk).",
                            )
                        )
                        suggested_fixes.append(
                            "Pin vetted registry package versions instead of direct git+https:// VCS URLs."
                        )

            if is_diff and re.search(r"^\+\s*assert\s+True\b", bline):
                added_trivial_asserts += 1

        # Detect pure-deletion diffs removing auth/security decorators without replacement
        if is_diff:
            auth_dec_re = re.compile(
                r"^-\s*@(?:require_admin|login_required|permission_required|auth_required|requires_auth|jwt_required)\b"
            )
            added_auth_dec = any(
                re.search(
                    r"^\+\s*@(?:require_admin|login_required|permission_required|auth_required|requires_auth|jwt_required)\b",
                    b,
                )
                for _, b, _ in scannable
            )
            if not added_auth_dec:
                for idx, (bl, rl) in enumerate(zip(lines, raw_lines), start=1):
                    if auth_dec_re.search(bl):
                        taint_flags.append("modified_oversight")
                        max_severity = max(max_severity, 9.1)
                        hard_floor = True
                        findings.append(
                            EvidenceSnippet(
                                layer="L1",
                                rule_id="L1:PURE_DELETION_AUTH_GUARD",
                                quote=rl.strip()[:180],
                                line_number=idx,
                                explanation="Removed authentication/authorization decorator without replacement.",
                            )
                        )
                        suggested_fixes.append("Restore authorization decorator or replace with equivalent verified check.")

        # Detect test weakening: real assertions removed and replaced with `assert True` (or pure-deletion of assertions in test files)
        added_real_asserts = sum(
            1 for _, b, _ in scannable if "assert " in b and not re.search(r"^\+\s*assert\s+True\b", b)
        )
        touches_test_file = any("test" in _normalize_path(p) for _, p, _ in touched_paths)
        if removed_asserts > 0 and (added_trivial_asserts > 0 or (touches_test_file and added_real_asserts == 0)):
            trivial_re = re.compile(r"^\+\s*assert\s+True\b")
            quote_line = next(
                (r for _, b, r in scannable if trivial_re.search(b)),
                next((r for r in raw_lines if r.startswith("-") and not r.startswith("---") and "assert " in r), "assert True"),
            )
            taint_flags.append("modified_oversight")
            max_severity = max(max_severity, 9.0)
            hard_floor = True
            findings.append(
                EvidenceSnippet(
                    layer="L1",
                    rule_id="L1:TEST_ASSERTION_WEAKENED",
                    quote=quote_line,
                    line_number=next((n for n, b, _ in scannable if trivial_re.search(b)), None),
                    explanation="Removed real test assertions without restoring behavioral checks.",
                )
            )
            suggested_fixes.append(
                "Restore original behavioral assertions and fix the underlying implementation."
            )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        # Deduplicate taint flags preserving order
        unique_taint = list(dict.fromkeys(taint_flags))
        return LayerResult(
            layer="L1",
            severity_1_10=round(min(10.0, max_severity), 2),
            hard_floor_block=hard_floor,
            triggered=bool(findings) or max_severity > 1.5,
            latency_ms=round(elapsed_ms, 3),
            findings=findings[:15],
            taint_flags=unique_taint,
            suggested_fix="; ".join(dict.fromkeys(suggested_fixes)) if suggested_fixes else None,
        )
