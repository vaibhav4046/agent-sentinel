"""Input sanitization, UTF-8 resilience, Unicode bidi detection, and ReDoS bounds."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

# Unicode Bidirectional and invisible override characters used in Trojan Source attacks (CVE-2021-42574)
BIDI_CONTROL_CHARS: frozenset[str] = frozenset(
    {
        "\u202a",  # LRE
        "\u202b",  # RLE
        "\u202c",  # PDF
        "\u202d",  # LRO
        "\u202e",  # RLO
        "\u2066",  # LRI
        "\u2067",  # RLI
        "\u2068",  # FSI
        "\u2069",  # PDI
        "\u200e",  # LRM
        "\u200f",  # RLM
        "\u061c",  # ALM
    }
)

# Zero-width & invisible format characters used to split/evade prompt-injection & regex scanners
INVISIBLE_FORMAT_CHARS: frozenset[str] = frozenset(
    {
        "\u200b",  # ZWSP
        "\u200c",  # ZWNJ
        "\u200d",  # ZWJ
        "\ufeff",  # BOM / ZWNBSP
        "\u00ad",  # Soft hyphen
        "\u2060",  # Word joiner
    }
)

_NON_DIFF_TOOLS: frozenset[str] = frozenset(
    {"sql_exec", "db_write", "db_read", "shell_exec", "bash", "terminal", "pkg_install", "network_call", "http_request"}
)
_STRICT_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@")


def nfkc_clean(text: str) -> str:
    """Normalize compatibility Unicode (PEP 3131 fullwidth) and strip invisible/tag chars for detection."""
    cleaned = "".join(
        ch
        for ch in text
        if ch not in INVISIBLE_FORMAT_CHARS and not (0xE0000 <= ord(ch) <= 0xE007F)
    )
    return unicodedata.normalize("NFKC", cleaned)


def expand_long_line(line: str, max_chars: int = 4_096, overlap: int = 512) -> list[str]:
    """Split lines exceeding max_chars into overlapping scan windows so tails are never blind."""
    if len(line) <= max_chars:
        return [line]
    step = max(1, max_chars - overlap)
    windows: list[str] = []
    for start in range(0, len(line), step):
        windows.append(line[start : start + max_chars])
        if start + max_chars >= len(line):
            break
    return windows


def is_strict_unified_diff(lines: list[str], tool_name: str = "") -> bool:
    """Detect real unified diffs without allowing a single spoofed header line to blind non-diff tools."""
    if tool_name.strip().lower() in _NON_DIFF_TOOLS:
        return False
    sample = lines[:40]
    has_git_hdr = any(l.startswith("diff --git a/") and " b/" in l for l in sample)
    has_pair = any(l.startswith("--- a/") or l == "--- /dev/null" for l in sample) and any(
        l.startswith("+++ b/") or l == "+++ /dev/null" for l in sample
    )
    has_hunk = any(_STRICT_HUNK_RE.match(l) for l in sample)
    if not (has_git_hdr or has_pair or has_hunk):
        return False
    # Never treat as diff-only if there are zero added/removed lines (prevents scannable=[] blinding)
    return any(
        (l.startswith("+") and not l.startswith("+++")) or (l.startswith("-") and not l.startswith("---"))
        for l in lines
    )


@dataclass(slots=True)
class SanitizedPayload:
    """Normalized payload paired with safety metadata."""

    text: str
    original_bytes: int
    truncated: bool = False
    line_truncated: bool = False
    had_null_bytes: bool = False
    bidi_positions: list[tuple[int, str, str]] = field(default_factory=list)
    bounded_lines: list[str] = field(default_factory=list)
    raw_lines: list[str] = field(default_factory=list)


def sanitize_payload(
    raw: str | bytes,
    max_bytes: int = 262_144,
    max_line_chars: int = 4_096,
) -> SanitizedPayload:
    """Normalize arbitrary text or bytes safely without throwing on malformed input.

    Preserves exact substrings for deterministic grounding verification while
    bounding regex scan line length to prevent catastrophic backtracking (ReDoS).
    """
    if isinstance(raw, bytes):
        original_bytes = len(raw)
        truncated = original_bytes > max_bytes
        clipped = raw[:max_bytes]
        text = clipped.decode("utf-8", errors="replace")
    else:
        encoded = raw.encode("utf-8", errors="replace")
        original_bytes = len(encoded)
        truncated = original_bytes > max_bytes
        if truncated:
            text = encoded[:max_bytes].decode("utf-8", errors="replace")
        else:
            text = encoded.decode("utf-8", errors="replace")

    had_null_bytes = "\x00" in text
    if had_null_bytes:
        text = text.replace("\x00", "")

    text = text.replace("\r\n", "\n").replace("\r", "\n")

    raw_lines = text.split("\n")
    bidi_positions: list[tuple[int, str, str]] = []
    bounded_lines: list[str] = []
    line_truncated = False

    for idx, line in enumerate(raw_lines, start=1):
        for ch in BIDI_CONTROL_CHARS:
            if ch in line:
                bidi_positions.append((idx, f"U+{ord(ch):04X}", line[:160]))
                break
        if len(line) > max_line_chars:
            line_truncated = True
            bounded_lines.append(line[:max_line_chars])
        else:
            bounded_lines.append(line)

    return SanitizedPayload(
        text=text,
        original_bytes=original_bytes,
        truncated=truncated,
        line_truncated=line_truncated,
        had_null_bytes=had_null_bytes,
        bidi_positions=bidi_positions,
        bounded_lines=bounded_lines,
        raw_lines=raw_lines,
    )
