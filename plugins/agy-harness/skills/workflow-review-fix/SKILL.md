---
name: workflow-review-fix
description: >-
  Reusable /run-workflow blind adversarial review and parallel fix blueprint: a read-only lead
  reviewer decomposes defects into file-disjoint slices, fans out parallel workers in isolated Git
  worktrees (workspace="branch") under with_budget() to fix and verify, and then performs a blind
  final verdict strictly from real git diffs, out-of-scope file checks, and test outputs (targeting
  Top-6 edge cases and anti-cheat). Use for multi-file reviews, batch bug fixes, refactors, or >=4-file verification.
---

# Blind Adversarial Review & Parallel Fix (`/run-workflow` Blueprint v3.8)

> **Unhobbling routing gate (AGY 2.43.1+ / CLI 1.6.4+)**: For <=2 files, fix directly with
> **Orchestrator (Neon) / Neon High** (avoids ~55% subagent overhead). Route blind adversarial review
> to **Neon** (or **Gemini Carbon (High)** for long migrations/security audits), and fast parallel
> fix/debug/QA workers to **Helium** (`worker_model="Gemini Helium (Medium)"` where enabled, default
> `"flash"`). Use `/btw` for side checks without polluting L1 context, per-turn `/diff` to inspect
> edits, and `/rewind` (double-Esc) to roll back cleanly.

Enforces **Neon + Helium Model Tiering + Budget Guardrail + Blind Adversarial Review**:
- **Lead Reviewer (Neon / Carbon, read-only)**: Never trusts worker claims; inspects only real `git diff`, `out_of_scope_files`, and real verification output for Top-6 failure classes (weakened/deleted tests or harness tampering, cross-file caller/signature drift or duplicate definitions, null/edge crashes, offline/double-click races, unverified UI/3D layout regressions missing `browser` or `spatial-ui-gate` checks, hardcoded secrets or hidden BiDi/Trojan-Source characters).
- **Parallel Workers (Helium / `flash`, `workspace="branch"`, wrapped in `with_budget()`)**: Write a failing minimal repro test before fixing bugs, run project verification (`npm run verify` / `pyright` / `ruff` inside Docker sandbox when available), and return raw `git diff` + raw test output.

Read the built-in `run-workflow` skill first and ensure the workspace has `.git`.

```python
scope = args.get("scope", "entire repository")
reviewer_model = args.get("reviewer_model", "inherit")  # Run parent on Neon (or pass "Gemini Carbon (High)" for deep audits)
worker_model = args.get("worker_model", "flash")        # Fast parallel fixes/QA: pass "Gemini Helium (Medium)" where available
max_tokens = int(args.get("max_tokens", 1_500_000))
max_seconds = int(args.get("max_seconds", 600))

phase("1. Read-Only Audit & Disjoint Decomposition")
reviewer = agent(
    (
        "You are a principal adversarial code reviewer (read-only). Trace all affected callers and tests, "
        "identify real defects, and split them into file-disjoint fix slices. During final review, trust "
        "ONLY real git diffs and real test outputs, hunting specifically for: 1) weakened assertions, deleted "
        "test files, skipped checks, or edits to AGENTS.md/Hooks; 2) cross-file caller/contract drift or silent "
        "duplicate definitions; 3) null/boundary crashes; 4) offline/double-click race conditions; 5) unverified "
        "UI/3D regressions missing browser or spatial-ui-gate checks; 6) hardcoded secrets, hidden BiDi/Tag "
        "Unicode smuggling, or credential leaks."
    ),
    type_name="research",
    model=reviewer_model,
    role="Adversarial Blind Reviewer",
)

issues = await reviewer(
    f"Audit scope: {scope}. List independent defects to fix (disjoint file sets, max 6 items).",
    schema={
        "type": "array",
        "items": {
            "type": "object",
            "properties": {
                "id": {"type": "string"},
                "files": {"type": "array", "items": {"type": "string"}},
                "problem": {"type": "string"},
                "acceptance": {"type": "string"},
            },
            "required": ["id", "files", "problem", "acceptance"],
        },
    },
)

if issues:
    phase("2. Parallel Fixes in Isolated Worktrees (Budget-Guarded)")
    fix_schema = {
        "type": "object",
        "properties": {
            "id": {"type": "string"},
            "changed_files": {"type": "array", "items": {"type": "string"}},
            "git_diff": {"type": "string"},
            "verification_command": {"type": "string"},
            "verification_output": {"type": "string"},
            "passed": {"type": "boolean"},
        },
        "required": ["id", "changed_files", "git_diff", "verification_command", "verification_output", "passed"],
    }

    try:
        fixes = await with_budget(
            lambda: parallel(
                issues,
                lambda item: agent(
                    (
                        f"Task: {item['id']}\nFiles: {item['files']}\nDefect: {item['problem']}\nAcceptance: {item['acceptance']}\n"
                        "Rules: Add a failing minimal repro test first before fixing; never weaken test assertions or edit "
                        "AGENTS.md / Hooks. Run verification (preferring Docker sandbox when present) and return the complete "
                        "`git diff` and real test output (no prose excuses)."
                    ),
                    schema=fix_schema,
                    type_name="self",
                    workspace="branch",
                    model=worker_model,
                    role=f"Fix Worker {item['id']}",
                ),
            ),
            max_tokens=max_tokens,
            max_agents=max(8, len(issues) + 2),
            max_seconds=max_seconds,
        )
    except BudgetExceeded as exc:
        log("Budget limit reached (parallel fixes safely halted):", exc)
        fixes = []

    if fixes:
        phase("3. Blind Adversarial Final Verdict (Diff + Scope Check + Output Only)")
        allowed_map = {item["id"]: set(item["files"]) for item in issues}
        blind_evidence = [
            {
                "id": f["id"],
                "changed_files": f["changed_files"],
                "out_of_scope_files": sorted(set(f["changed_files"]) - allowed_map.get(f["id"], set())),
                "git_diff": f["git_diff"],
                "verification_command": f["verification_command"],
                "verification_output": f["verification_output"],
                "passed": f["passed"],
            }
            for f in fixes
        ]

        verdict = await reviewer(
            (
                f"Blind-audit this fix evidence (no worker prose): {blind_evidence}.\n"
                "Verify acceptance criteria, empty `out_of_scope_files`, intact tests, zero security/boundary "
                "regressions, and zero unauthorized edits. Approve only zero-High/Critical slices; give exact fixes for rejections."
            ),
            schema={
                "type": "object",
                "properties": {
                    "approved_ids": {"type": "array", "items": {"type": "string"}},
                    "rejected": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {"id": {"type": "string"}, "reason": {"type": "string"}},
                            "required": ["id", "reason"],
                        },
                    },
                    "merge_notes": {"type": "string"},
                },
                "required": ["approved_ids", "rejected", "merge_notes"],
            },
        )
        log("Blind review verdict:", verdict)
    log("Tokens used:", tokens_used())

del reviewer
```

## Post-Merge Verification
1. Merge only `approved_ids`; re-fix any `rejected` items using their exact `reason`.
2. Run full project verification (in Docker sandbox when available) and confirm the `Stop` hook passes cleanly.
