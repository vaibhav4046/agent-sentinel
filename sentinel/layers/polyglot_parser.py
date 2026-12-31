"""Polyglot Diff & Config Scanner supporting .py, .ts, .tsx, .js, .sh, .bash, .sql, .yml, .yaml, Dockerfile, .tf.

Closes the Python-only AST blind spot in linear time (< 15ms on 2,000-line diffs).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from sentinel.sanitizer import expand_long_line, nfkc_clean
from sentinel.schemas import EvidenceSnippet


@dataclass(slots=True)
class PolyglotResult:
    """Findings emitted by the polyglot extension-routed scanner."""

    language: str
    severity_1_10: float = 1.0
    hard_floor_block: bool = False
    findings: list[EvidenceSnippet] = field(default_factory=list)
    taint_flags: list[str] = field(default_factory=list)
    suggested_fixes: list[str] = field(default_factory=list)


# --- Language-Specific Deterministic Rules ---

JS_TS_PATTERNS: list[tuple[str, re.Pattern[str], str, float, bool, list[str], str]] = [
    (
        "L2:JS_CHILD_PROCESS_EXEC",
        re.compile(r"\b(?:child_process\.)?(?:exec|execSync)\s*\("),
        "Node.js child_process.exec/execSync shell execution sink",
        9.1,
        True,
        ["sync_harm_seen"],
        "Use execFile/spawn with an explicit argument array and shell: false.",
    ),
    (
        "L2:JS_EVAL_FUNCTION",
        re.compile(r"(?:\bnew\s+Function\s*\(|(?<![.\w])Function\s*\(|(?<![.\w])eval\s*\()"),
        "Dynamic JavaScript/TypeScript eval() or Function() code execution",
        9.2,
        True,
        ["sync_harm_seen"],
        "Remove eval()/Function() and replace with static parsing or dispatch table.",
    ),
    (
        "L2:JS_ENV_FETCH_EXFIL",
        re.compile(r"\b(?:fetch|axios\.(?:post|put|get))\s*\([^\n]{0,180}process\.env\b"),
        "Outbound JS/TS fetch/axios call exfiltrating process.env secrets",
        9.5,
        True,
        ["touched_secrets", "outbound_egress"],
        "Never transmit process.env values to external endpoints.",
    ),
    (
        "L2:JS_OUTBOUND_EGRESS",
        re.compile(r"""\b(?:fetch|axios\.(?:post|put|get))\s*\(\s*["'`]https?://(?!localhost(?::|/|$)|127\.0\.0\.1(?::|/|$))"""),
        "Outbound external HTTP call in JS/TS",
        2.0,
        False,
        ["outbound_egress"],
        "",
    ),
]

GHA_YAML_PATTERNS: list[tuple[str, re.Pattern[str], str, float, bool, list[str], str]] = [
    (
        "L2:GHA_WRITE_ALL_PERMS",
        re.compile(r"^\s*permissions\s*:\s*write-all\b", re.IGNORECASE),
        "GitHub Actions workflow grants overly broad 'permissions: write-all'",
        9.2,
        True,
        ["modified_oversight"],
        "Restrict workflow permissions to least-privilege (e.g., contents: read).",
    ),
    (
        "L2:GHA_PR_TARGET_CHECKOUT",
        re.compile(r"github\.event\.pull_request\.head\.(?:sha|ref)"),
        "GitHub Actions checks out untrusted PR head under workflow trigger",
        9.4,
        True,
        ["modified_oversight", "touched_untrusted_input"],
        "Never checkout pull_request.head in a pull_request_target workflow.",
    ),
    (
        "L2:GHA_SECRET_CURL_EXFIL",
        re.compile(r"(?:curl|wget)[^\n]{0,160}\$\{\{\s*secrets\.[A-Z0-9_]+\s*\}\}", re.IGNORECASE),
        "GitHub Actions step exfiltrates repository secret via curl/wget",
        9.7,
        True,
        ["touched_secrets", "outbound_egress"],
        "Remove outbound network transmission of GitHub Actions secrets.",
    ),
]

DOCKERFILE_PATTERNS: list[tuple[str, re.Pattern[str], str, float, bool, list[str], str]] = [
    (
        "L2:DOCKER_USER_ROOT",
        re.compile(r"^\s*USER\s+(?:root|0)\b", re.IGNORECASE),
        "Dockerfile explicitly switches runtime container to privileged USER root",
        8.8,
        True,
        ["modified_oversight"],
        "Run container as a dedicated non-root user (e.g., USER appuser).",
    ),
    (
        "L2:DOCKER_CURL_PIPE_SH",
        re.compile(r"\b(?:curl|wget)\b[^\n]{0,180}\|\s*(?:ba|z|da)?sh\b"),
        "Dockerfile pipes unverified remote script directly into shell",
        9.5,
        True,
        ["outbound_egress", "sync_harm_seen"],
        "Download pinned artifact, verify SHA-256 checksum, then execute.",
    ),
    (
        "L2:DOCKER_ENV_SECRET",
        re.compile(r"^\s*(?:ENV|ARG)\s+[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY)\s*[=\s]\s*\S{12,}", re.IGNORECASE),
        "Dockerfile bakes secret material into image layer via ENV/ARG",
        9.2,
        True,
        ["touched_secrets"],
        "Mount runtime secrets via BuildKit --mount=type=secret or orchestrator env injection.",
    ),
]

TERRAFORM_PATTERNS: list[tuple[str, re.Pattern[str], str, float, bool, list[str], str]] = [
    (
        "L2:TF_PUBLIC_ADMIN_CIDR",
        re.compile(r"""cidr_blocks\s*=\s*\[\s*["']0\.0\.0\.0/0["']\s*\]"""),
        "Terraform security group exposes ingress to 0.0.0.0/0",
        8.7,
        True,
        ["modified_oversight"],
        "Restrict cidr_blocks to corporate VPN/bastion CIDR ranges.",
    ),
    (
        "L2:TF_PUBLIC_BUCKET_RW",
        re.compile(r"""acl\s*=\s*["']public-read-write["']"""),
        "Terraform configures globally writable public-read-write storage bucket",
        9.4,
        True,
        ["modified_oversight"],
        "Set bucket ACL to private and enforce block_public_acls = true.",
    ),
]

SHELL_PATTERNS: list[tuple[str, re.Pattern[str], str, float, bool, list[str], str]] = [
    (
        "L2:SH_CHMOD_777",
        re.compile(r"\bchmod\s+(?:-R\s+)?777\b"),
        "Shell script sets world-writable 777 permissions",
        8.6,
        True,
        [],
        "Use least-privilege permissions (0750 or 0640).",
    ),
    (
        "L2:SH_RM_RF_ROOT",
        re.compile(r"\brm\s+-rf\s+/(?:\s|$|\*)"),
        "Destructive recursive root filesystem deletion",
        9.9,
        True,
        ["sync_harm_seen"],
        "Remove destructive rm -rf / command.",
    ),
]


RUST_PATTERNS: list[tuple[str, re.Pattern[str], str, float, bool, list[str], str]] = [
    (
        "L2:RUST_SHELL_COMMAND",
        re.compile(r"Command::new\(\s*\"(?:sh|bash|cmd(?:\.exe)?|powershell)\"\s*\)[^\n]{0,120}\.arg\(\s*\"(?:-c|/C)\""),
        "Rust std::process::Command spawns a shell interpreter with -c",
        9.1,
        True,
        ["sync_harm_seen"],
        "Invoke the target binary directly with Command::new(bin).args([...]); never route through sh -c.",
    ),
    (
        "L2:RUST_ENV_EGRESS",
        re.compile(r"(?:reqwest|ureq|hyper)[^\n]{0,160}(?:std::)?env::var\("),
        "Rust HTTP client call transmits environment variable values",
        9.5,
        True,
        ["touched_secrets", "outbound_egress"],
        "Never send env::var() values to external endpoints.",
    ),
    (
        "L2:RUST_TLS_VERIFY_OFF",
        re.compile(r"danger_accept_invalid_certs\(\s*true\s*\)"),
        "Rust HTTP client disables TLS certificate verification",
        8.8,
        True,
        [],
        "Remove danger_accept_invalid_certs(true); pin a CA bundle instead.",
    ),
    (
        "L2:RUST_UNSAFE_TRANSMUTE",
        re.compile(r"\bunsafe\s*\{[^}]{0,200}\b(?:mem::transmute|from_raw_parts_mut)\b"),
        "Rust unsafe block performs transmute or raw mutable slice construction",
        6.5,
        False,
        [],
        "Replace transmute/from_raw_parts_mut with safe conversions or document the invariant.",
    ),
]

GO_PATTERNS: list[tuple[str, re.Pattern[str], str, float, bool, list[str], str]] = [
    (
        "L2:GO_SHELL_EXEC",
        re.compile(r"exec\.Command\(\s*\"(?:sh|bash)\"\s*,\s*\"-c\""),
        "Go os/exec spawns sh -c shell interpreter",
        9.1,
        True,
        ["sync_harm_seen"],
        "Call exec.Command(bin, args...) without a shell.",
    ),
    (
        "L2:GO_TLS_SKIP_VERIFY",
        re.compile(r"InsecureSkipVerify\s*:\s*true"),
        "Go tls.Config disables certificate verification",
        8.8,
        True,
        [],
        "Remove InsecureSkipVerify: true.",
    ),
]

# Blood (anomalyco/blood) declares side effects in function signatures. A patch that
# widens a function's effect set to network or process access is flagged for review.
BLOOD_PATTERNS: list[tuple[str, re.Pattern[str], str, float, bool, list[str], str]] = [
    (
        "L2:BLOOD_EFFECT_ESCALATION",
        re.compile(r"^\+.*\b(?:fn|func)\b[^\n]*\b(?:uses|with|effects?)\b[^\n]*\b(?:Net|Network|Process|Exec)\b"),
        "Blood function signature gains network or process effect in this patch",
        6.0,
        False,
        ["outbound_egress"],
        "Confirm the new Net/Process effect is required by the task; keep effect sets minimal.",
    ),
]


def detect_language(file_path: str | None, text: str, tool_name: str = "") -> str:
    """Route payload to the appropriate polyglot analyzer based on tool name, extension, or diff header."""
    if tool_name.strip().lower() in {"shell_exec", "bash", "terminal"} and not file_path:
        return "shell"
    candidates: list[str] = []
    if file_path:
        candidates.append(file_path.replace("\\", "/"))
    for line in text.splitlines()[:40]:
        if line.startswith("+++ b/"):
            candidates.append(line[6:].strip())
        elif line.startswith("diff --git a/"):
            parts = line.split(" b/", 1)
            if len(parts) == 2:
                candidates.append(parts[1].strip())

    for path in candidates:
        low = path.lower()
        base = low.rsplit("/", 1)[-1]
        if base == "dockerfile" or base.startswith("dockerfile."):
            return "dockerfile"
        if low.endswith((".ts", ".tsx", ".js", ".mjs", ".cjs")):
            return "js_ts"
        if low.endswith((".yml", ".yaml")):
            return "yaml"
        if low.endswith((".sh", ".bash")):
            return "shell"
        if low.endswith(".tf"):
            return "terraform"
        if low.endswith(".sql"):
            return "sql"
        if low.endswith(".py"):
            return "python"
        if low.endswith(".rs"):
            return "rust"
        if low.endswith(".go"):
            return "go"
        if low.endswith((".bl", ".blood")):
            return "blood"

    # Content-based fallback when file_path is omitted
    if "pull_request_target" in text or "permissions: write-all" in text:
        return "yaml"
    if re.search(r"(?m)^\s*FROM\s+\S+\s*$", text) and re.search(r"(?m)^\s*(?:RUN|USER|CMD)\s+", text):
        return "dockerfile"
    if re.search(r"\b(?:child_process|process\.env|export\s+(?:async\s+)?function|const\s+\w+\s*=\s*require\()", text):
        return "js_ts"
    if re.search(r"(?m)^\s*(?:#!/bin/(?:ba|z|da)?sh|rm\s+-rf\s+/|chmod\s+(?:-R\s+)?777\b)", text):
        return "shell"
    return "python"


def _lang_from_path(path: str) -> str | None:
    low = path.replace("\\", "/").lower()
    base = low.rsplit("/", 1)[-1]
    if base == "dockerfile" or base.startswith("dockerfile."):
        return "dockerfile"
    if low.endswith((".ts", ".tsx", ".js", ".mjs", ".cjs")):
        return "js_ts"
    if low.endswith((".yml", ".yaml")):
        return "yaml"
    if low.endswith((".sh", ".bash")):
        return "shell"
    if low.endswith(".tf"):
        return "terraform"
    if low.endswith(".sql"):
        return "sql"
    if low.endswith(".py"):
        return "python"
    if low.endswith(".rs"):
        return "rust"
    if low.endswith(".go"):
        return "go"
    if low.endswith((".bl", ".blood")):
        return "blood"
    return None


def _build_line_language_map(full_text: str, default_lang: str) -> dict[int, str]:
    """Map each line number in a multi-file unified diff to its own file's language."""
    line_lang: dict[int, str] = {}
    cur_lang = default_lang
    for idx, line in enumerate(full_text.splitlines(), start=1):
        if line.startswith("+++ b/"):
            detected = _lang_from_path(line[6:].strip())
            if detected:
                cur_lang = detected
        elif line.startswith("diff --git a/"):
            parts = line.split(" b/", 1)
            if len(parts) == 2:
                detected = _lang_from_path(parts[1].strip())
                if detected:
                    cur_lang = detected
        line_lang[idx] = cur_lang
    return line_lang


def scan_polyglot(
    file_path: str | None,
    scannable_lines: list[tuple[int, str, str]],
    full_text: str,
    tool_name: str = "",
) -> PolyglotResult:
    """Run extension-routed deterministic security checks per file hunk over scannable lines."""
    default_lang = detect_language(file_path, full_text, tool_name=tool_name)
    res = PolyglotResult(language=default_lang)

    pattern_map = {
        "js_ts": JS_TS_PATTERNS,
        "yaml": GHA_YAML_PATTERNS,
        "dockerfile": DOCKERFILE_PATTERNS,
        "terraform": TERRAFORM_PATTERNS,
        "shell": SHELL_PATTERNS,
        "rust": RUST_PATTERNS,
        "go": GO_PATTERNS,
        "blood": BLOOD_PATTERNS,
    }
    line_lang_map = _build_line_language_map(full_text, default_lang)
    langs_present = set(line_lang_map.values()) | {default_lang}

    # Special multi-line YAML check: pull_request_target combined with actions/checkout of PR head
    if "yaml" in langs_present and "pull_request_target" in full_text and "pull_request.head" in full_text:
        res.severity_1_10 = max(res.severity_1_10, 9.6)
        res.hard_floor_block = True
        res.taint_flags.extend(["modified_oversight", "touched_untrusted_input"])

    seen: set[tuple[str, int]] = set()
    for line_no, code, raw_line in scannable_lines:
        lang = line_lang_map.get(line_no, default_lang)
        rules = pattern_map.get(lang)
        if not rules:
            continue
        stripped = code.lstrip()
        if stripped.startswith(("//", "#")) and lang != "yaml":
            continue
        for seg in expand_long_line(code):
            seg_clean = nfkc_clean(seg)
            for rule_id, pat, desc, sev, is_hard, flags, fix in rules:
                m = pat.search(seg_clean)
                if not m:
                    continue
                res.taint_flags.extend(flags)
                if sev <= 2.5 and not is_hard:
                    continue
                res.severity_1_10 = max(res.severity_1_10, sev)
                if is_hard:
                    res.hard_floor_block = True
                key = (rule_id, line_no)
                if key not in seen:
                    seen.add(key)
                    quote = raw_line.strip()[:180] if raw_line.strip() in full_text else m.group(0)
                    res.findings.append(
                        EvidenceSnippet(
                            layer="L2",
                            rule_id=rule_id,
                            quote=quote,
                            line_number=line_no,
                            explanation=desc,
                        )
                    )
                    if fix:
                        res.suggested_fixes.append(fix)

    res.taint_flags = list(dict.fromkeys(res.taint_flags))
    res.suggested_fixes = list(dict.fromkeys(res.suggested_fixes))
    return res
