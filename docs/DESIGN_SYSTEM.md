# Design System

The frontend (`web/`) is designed as a minimal, high-contrast scientific monitoring console and companion widget for inspecting live coding-agent traces.

## Visual Tokens (Minimal Swiss Editorial)
- **Surfaces:** Primary canvas `#FAFAFA`, elevated card `#FFFFFF`, code/diff surface `#F4F4F5`, crisp 1px borders `#E4E4E7`.
- **Typography:** Headings in `Inter` / `IBM Plex Sans` (`-0.02em` tracking, weight `500–600`); scores, trace IDs, hashes, latencies, and diffs in `JetBrains Mono` / `IBM Plex Mono` (`font-variant-numeric: tabular-nums`).
- **Color Restraint:** Neutral monochrome plus one primary accent (`#1D4ED8`) and three muted semantic verdict indicators:
  - `ALLOW`: `#15803D`
  - `REVIEW`: `#B45309`
  - `BLOCK`: `#B91C1C`

## Interface Principles
1. **Signal Over Ornament:** No decorative gradients, glassmorphism, or placeholder marketing chrome.
2. **Verifiable Telemetry:** Every trace card surfaces calibrated severity (`1–10`), risk probability, `self_audit_status`, triggered layers (`L1–L4`, `TAINT`, `DFA`), verbatim verified quotes, and SHA-256 Merkle ledger status (`VERIFIED` / `TAMPERED`).
3. **Two Views:**
   - **Live Console (`/`):** Chronological session rail, diff/evidence inspector, benchmark summary panel, and one-click fix dispatch.
   - **Companion Widget (`/?mode=widget`):** Compact live SSE stream strip with inline fix dispatch and taint reset controls.
