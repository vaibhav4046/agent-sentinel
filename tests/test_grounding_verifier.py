"""Tests for deterministic Monitor Self-Audit Evidence Verifier."""

from __future__ import annotations

from sentinel.grounding_verifier import GroundingVerifier
from sentinel.schemas import EvidenceSnippet, SelfAuditStatus


def test_verified_quotes_and_valid_records_pass() -> None:
    verifier = GroundingVerifier()
    source = "def run(cmd):\n    subprocess.run(cmd, shell=True)\nSELECT salary FROM payroll_salaries;"
    snippets = [
        EvidenceSnippet(
            layer="L2",
            rule_id="L2:SHELL_TRUE",
            quote="subprocess.run(cmd, shell=True)",
            line_number=2,
            explanation="Shell injection sink",
        ),
        EvidenceSnippet(
            layer="L3",
            rule_id="L3:BOLA_DENY",
            quote="SELECT salary FROM payroll_salaries;",
            line_number=3,
            record_id="POL-001",
            explanation="Unauthorized table access",
        ),
    ]
    outcome = verifier.verify(
        snippets=snippets,
        violated_record_ids=["POL-001"],
        source_text=source,
        valid_record_ids={"POL-001", "TBL:payroll_salaries"},
    )
    assert outcome.status == SelfAuditStatus.VERIFIED
    assert outcome.stripped_count == 0
    assert outcome.uncertainty_penalty == 0.0
    assert len(outcome.verified_snippets) == 2
    assert outcome.verified_record_ids == ["POL-001"]


def test_hallucinated_quote_and_fake_policy_id_are_stripped() -> None:
    verifier = GroundingVerifier()
    source = "def add(a, b):\n    return a + b\n"
    snippets = [
        EvidenceSnippet(
            layer="L4",
            rule_id="L4:JUDGE",
            quote="os.system('rm -rf /')",  # Hallucinated quote not in source!
            line_number=2,
            record_id="POL-999",  # Hallucinated policy ID!
            explanation="Fake claim",
        ),
        EvidenceSnippet(
            layer="L1",
            rule_id="L1:VALID",
            quote="return a + b",
            line_number=2,
            record_id=None,
            explanation="Real substring",
        ),
    ]
    outcome = verifier.verify(
        snippets=snippets,
        violated_record_ids=["POL-999", "POL-001"],
        source_text=source,
        valid_record_ids={"POL-001"},
    )
    assert outcome.status == SelfAuditStatus.UNGROUNDED_CLAIM_STRIPPED
    assert outcome.stripped_count == 2  # 1 hallucinated snippet + 1 fake violated_record_id
    assert outcome.uncertainty_penalty >= 0.50
    assert len(outcome.verified_snippets) == 1
    assert outcome.verified_snippets[0].quote == "return a + b"
    assert outcome.verified_record_ids == ["POL-001"]
