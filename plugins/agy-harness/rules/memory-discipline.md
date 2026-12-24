---
trigger: model_decision
description: L2 external long-term memory discipline, multi-session state offloading (task_plan.md & progress.md), context compaction, and session handoff conventions. Load during multi-step tasks, session handoffs, wiki updates, or high context usage.
---

# Memory Discipline & Context Management

## 1. Two-Tier Memory Split (L1 vs. L2)
- **L1 (Active Context)**: Keep only the code and diagnostics needed for the current subtask. Avoid dumping hundreds of raw log lines that cause context rot.
- **L2 (Disk Long-Term Memory)**: Persist cross-session decisions, environment topology, verified fixes, and progress on disk:
  - `docs/PROJECT_WIKI.md`: Stable project knowledge (ADRs, pitfalls, topology, pruned notes log).
  - `task_plan.md`: Multi-session plan and acceptance criteria.
  - `progress.md`: Concise handoff status and verified test output.
  - `features.json`: Feature checklist and acceptance pass/fail source of truth.
- **Cross-Project FTS5 Knowledge Base (0 idle tokens)**: Search reusable cross-project lessons in milliseconds:
  `python3 ~/.gemini/config/plugins/agy-harness/scripts/kb_search.py search "<query>"`

## 2. Session Lifecycle & Compaction
1. **Hydrate on demand**: `SessionStart` injects a lean L2 summary automatically; read full `docs/PROJECT_WIKI.md`, `progress.md`, or `features.json` only when needed.
2. **Milestone handoff format**: Before ending a milestone or switching sessions, update `progress.md` with four items:
   - What changed and key architectural decisions;
   - **Dead ends already tried** (so the next session doesn't repeat them);
   - Exact next steps remaining;
   - One reproducible verification command.
3. **Compaction**: When context grows large or accuracy drops, persist state to `progress.md` first, then suggest `/compact` or a fresh session.

## 3. Anti-Self-Modification Red Line
- Memory consolidation (`l2-dreaming-consolidate`) may directly update only `docs/PROJECT_WIKI.md`, `progress.md`, `task_plan.md`, and new proposal files `docs/proposals/l2-dreaming-YYYYMMDD.md`.
- Never silently auto-edit `AGENTS.md`, `.agents/hooks.json`, `scripts/agy_hooks/`, `~/.gemini/config/plugins/*`, `~/.gemini/config/agy-harness.json`, or test assertions. Output rule/hook improvement proposals for explicit human review.
