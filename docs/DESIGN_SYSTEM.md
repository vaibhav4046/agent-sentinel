# Design System (Apollo Research Aesthetic + Unslop Standards)

The frontend (`web/`) is designed as an **internal scientific monitoring instrument built at Apollo Research in London**, not a generic AI SaaS template.

## Visual Tokens (Minimal, High-Contrast, Swiss Editorial)
- **Surfaces:** Primary canvas `#FAFAFA`, elevated card `#FFFFFF`, code/diff surface `#F4F4F5`, 1px crisp borders `#E4E4E7` (dark mode optional toggle: `#0A0A0B` canvas, `#141416` surface, `#27272A` border).
- **Typography:** Headings in `Inter` or `IBM Plex Sans` (tight tracking `-0.02em`, weight `500` to `600`, no heavy all-caps hype banners); all scores, trace IDs, hashes, latency readouts, and code diffs in `JetBrains Mono` / `IBM Plex Mono` (`font-variant-numeric: tabular-nums`).
- **Color Restraint:** Strictly neutral monochrome plus **one primary accent** (Apollo Cobalt `#1D4ED8`) and three muted, accessible semantic indicators reserved strictly for verdicts:
  - `ALLOW`: `#15803D` (subtle green dot + text, never bright neon card fills)
  - `REVIEW`: `#B45309` (amber dot + border accent)
  - `BLOCK`: `#B91C1C` (crimson dot + 2px left border on offending diff lines)

## Strict Unslop Rules (Zero Violations Allowed)
1. **No AI Cliches:** Zero purple/pink/cyan gradients, zero glassmorphism (`backdrop-blur`), zero glowing shadows, zero marketing hero sections, zero emojis in UI chrome, zero em-dashes in copy.
2. **Information Density with Breathing Room:** Every component displays real verifiable telemetry: live 1 to 10 severity score, calibrated risk probability, uncertainty range, `self_audit_status`, triggered layer badges (`L1` to `L4`), verbatim verified evidence quote, and SHA-256 Merkle chain status (`VERIFIED` / `TAMPERED`).
3. **Two Clean Views Only:**
   - **Floating Live Widget Bar:** Ultra-compact status strip showing current session state (`ALLOW` / `REVIEW` / `BLOCK`), p95 latency, taint flags, and one-click expand.
   - **Evidence & Pareto Inspector:** Split-pane view (left: chronological session trace & diff with highlighted offending lines; right: grounded company record violation, Safety vs. Usefulness Pareto + fuzzing/chaos telemetry, and one-click `Copy Next-Turn Debug Fix`).
