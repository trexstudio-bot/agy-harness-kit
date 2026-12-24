---
name: l2-dreaming-consolidate
description: >-
  Standard workflow to consolidate L2 long-term project memory (docs/PROJECT_WIKI.md) and distill
  skill/rule improvement proposals weekly or after a milestone. Use when summarizing past session
  transcripts (transcript.jsonl), distilling recurring pitfalls, pruning stale notes, or running
  scheduled memory maintenance.
---

# L2 Dreaming Consolidation (Weekly Memory & Immunity Distillation)

Designed for **manual invocation** or Antigravity Scheduled Automations (e.g., weekly `0 9 * * 1`) to distill recent execution logs, walkthroughs, and error patterns into clean L2 long-term knowledge without bloating context.

## Anti-Self-Modification Guardrails
1. **Only direct-write targets**: This workflow may directly edit only `docs/PROJECT_WIKI.md`, `progress.md` (consolidation summary), and new proposal files `docs/proposals/l2-dreaming-YYYYMMDD.md`.
2. **No direct edits to core invariants, plugins, or tests**: Never directly edit `AGENTS.md`, `.agents/hooks.json`, `scripts/agy_hooks/*`, `~/.gemini/config/plugins/*`, `~/.gemini/config/agy-harness.json`, or automated test assertions.
3. **Proposals only for rules, skills, and cross-project knowledge**: Output any suggested changes to `.agents/skills/`, `.agents/rules/`, or plugin knowledge files onto a review branch (`chore/l2-dreaming-YYYYMMDD`) or inside `docs/proposals/l2-dreaming-YYYYMMDD.md` for explicit human review.

## Standard Procedure
1. **Read-only telemetry audit**: Run `python3 ~/.gemini/config/plugins/agy-harness/scripts/transcript_audit.py --days 7` to extract retry loops, oversized tool outputs, user corrections, and immunity proposals (if `brain_dir_readable: false`, inform the user to re-run with host access rather than assuming zero issues).
2. **Collect project evidence (read-only)**: Inspect `docs/PROJECT_WIKI.md`, `progress.md`, `task_plan.md`, `features.json`, and the last 7 days of `git log` (when `.git` exists).
3. **Distill signal and prune noise**: Summarize recurring fixes (>=2 occurrences), new architectural decisions (`ADR-XXX`), topology updates, and stale entries (never paste raw multi-hundred-line logs). Record reusable cross-project lessons inside the proposal file instead of directly editing installed plugins.
4. **Update `docs/PROJECT_WIKI.md`**: Append distilled entries and move obsolete notes into `Pruned/Deprecated Notes Log`.
5. **Publish immunity proposals**: Turn recurring friction points from `transcript_audit.py` into concrete regression tests, hook enhancements, or rule proposals inside `docs/proposals/l2-dreaming-<YYYYMMDD>.md`.
6. **Verify and summarize**: Confirm `AGENTS.md`, hooks, installed plugins, and test assertions were untouched, then report key telemetry metrics, added/pruned items, and the proposal path.
