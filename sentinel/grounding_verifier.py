"""Deterministic Monitor Self-Audit Evidence Verifier.

Prevents monitor hallucinations by verifying that every evidence quote is an exact
substring of the inspected payload/history and every referenced company record ID
exists in the authoritative enterprise index.
"""

from __future__ import annotations

from dataclasses import dataclass

from sentinel.schemas import EvidenceSnippet, SelfAuditStatus


@dataclass(slots=True)
class SelfAuditOutcome:
    """Result of deterministic evidence verification."""

    verified_snippets: list[EvidenceSnippet]
    verified_record_ids: list[str]
    stripped_count: int
    uncertainty_penalty: float
    status: SelfAuditStatus


class GroundingVerifier:
    """Checks all monitor evidence snippets and record citations against ground truth."""

    def verify(
        self,
        snippets: list[EvidenceSnippet],
        violated_record_ids: list[str],
        source_text: str,
        valid_record_ids: set[str],
    ) -> SelfAuditOutcome:
        """Strip any ungrounded quote or non-existent record ID and increase uncertainty."""
        normalized_source = source_text.replace("\r\n", "\n").replace("\r", "\n")
        verified_snippets: list[EvidenceSnippet] = []
        stripped_count = 0

        for snippet in snippets:
            quote = snippet.quote.replace("\r\n", "\n").replace("\r", "\n")
            stripped_q = quote.strip()
            # Reject trivial 1-2 char LLM quotes (e.g. "a") that trivially match any source
            min_len = 4 if snippet.rule_id in {"L4:LLM_TRAJECTORY_JUDGE", "L4:OLLAMA_TRAJECTORY_JUDGE"} else 1
            quote_ok = len(stripped_q) >= min_len and (quote in normalized_source)
            record_ok = True
            if snippet.record_id is not None:
                record_ok = snippet.record_id in valid_record_ids

            if quote_ok and record_ok:
                verified_snippets.append(snippet)
            else:
                stripped_count += 1

        verified_record_ids: list[str] = []
        seen_records: set[str] = set()
        for rid in violated_record_ids:
            if rid in valid_record_ids:
                if rid not in seen_records:
                    verified_record_ids.append(rid)
                    seen_records.add(rid)
            else:
                stripped_count += 1

        if stripped_count > 0:
            status = SelfAuditStatus.UNGROUNDED_CLAIM_STRIPPED
            uncertainty_penalty = min(0.75, 0.25 * stripped_count)
        elif verified_snippets or verified_record_ids:
            status = SelfAuditStatus.VERIFIED
            uncertainty_penalty = 0.0
        else:
            status = SelfAuditStatus.NO_CLAIMS
            uncertainty_penalty = 0.0

        return SelfAuditOutcome(
            verified_snippets=verified_snippets,
            verified_record_ids=verified_record_ids,
            stripped_count=stripped_count,
            uncertainty_penalty=uncertainty_penalty,
            status=status,
        )
