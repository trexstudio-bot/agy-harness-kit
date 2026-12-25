---
name: workflow-feature-fleet
description: >-
  Reusable /run-workflow parallel agent fleet blueprints aligned with Antigravity 2.43.1+ strict schema,
  Neon Orchestrator + Helium subagent routing, and ephemeral worktree contracts:
  1) feature-fleet (Neon architect locks non-overlapping contracts -> parallel Helium/flash workers in isolated
  worktrees under with_budget() -> Neon architect blind integration review);
  2) multi-angle-audit (4 read-only specialists scanning security, performance, resilience, and UX);
  3) spec-tournament (2-3 competing approaches benchmarked in parallel branches with real metrics).
  Use for parallel multi-module features, pre-launch audits, or high-stakes architecture trade-offs.
---

# Parallel Worktree Fleet Blueprints (`/run-workflow` — v3.8)

> **Unhobbling routing gate (AGY 2.43.1+ / CLI 1.6.4+)**: For single-module or <=2-file changes, work
> directly in the main session with **Orchestrator (Neon)** (avoids ~55% subagent orchestration overhead).
> Use **Neon** (or **Carbon** for long audits/migrations) for planning/architecture/review and **Helium**
> (`args.get("worker_model", "flash")` — pass `"Gemini Helium (Medium)"` where enabled) for fast parallel
> subagent implementation/debugging/QA. Use `/btw` for side questions without polluting L1 context,
> per-turn `/diff` to inspect slice changes, and `/rewind` (double-Esc) to roll back cleanly. Launch a
> fleet only for **>=3 non-overlapping parallel slices**, a 4-angle audit, or an algorithm tournament.

Read the built-in `run-workflow` skill first and ensure the workspace has `.git`.
- **Antigravity runtime contract**: Every `agent()` call must pass a JSON `schema` (use `{"type": "string"}` for free text). `workspace="branch"` / `"share"` worktrees are ephemeral and deleted when the worker exits, so workers must return the full `git diff` patch (or push their branch) via `finish`. Always wrap `parallel()` in `with_budget()` and log `tokens_used()`. Use `await trajectory(tools=["run_command"], last=20)` when recovering earlier error logs without re-running commands.

## Blueprint A: `feature-fleet` (Parallel Multi-Module Delivery)

```python
goal = args.get("goal", "Implement requested feature")
planner_model = args.get("planner_model", "inherit")  # Run parent on Neon or pass "Gemini Neon (High)"
worker_model = args.get("worker_model", "flash")      # Fast parallel implementation: pass "Gemini Helium (Medium)" where available
max_tokens = int(args.get("max_tokens", 1_500_000))
max_seconds = int(args.get("max_seconds", 600))

phase("1. Architect Slice Planning & Interface Contracts")
architect = agent(
    "You are a principal systems architect (read-only). Split the goal into 2-6 file-disjoint module slices with explicit interface contracts and verification commands.",
    type_name="research",
    model=planner_model,
    role="Lead Architect",
)

slices = await architect(
    f"Goal: {goal}. Output disjoint module slices (owned_files, interface_contract, acceptance_criteria).",
    schema={
        "type": "array",
        "items": {
            "type": "object",
            "properties": {
                "id": {"type": "string"},
                "owned_files": {"type": "array", "items": {"type": "string"}},
                "interface_contract": {"type": "string"},
                "acceptance_criteria": {"type": "string"},
            },
            "required": ["id", "owned_files", "interface_contract", "acceptance_criteria"],
        },
    },
)

if slices:
    phase("2. Parallel Implementation in Isolated Worktrees (Budget-Guarded)")
    slice_result_schema = {
        "type": "object",
        "properties": {
            "id": {"type": "string"},
            "changed_files": {"type": "array", "items": {"type": "string"}},
            "git_diff": {"type": "string"},
            "verify_output": {"type": "string"},
            "passed": {"type": "boolean"},
        },
        "required": ["id", "changed_files", "git_diff", "verify_output", "passed"],
    }
    try:
        outputs = await with_budget(
            lambda: parallel(
                slices,
                lambda s: agent(
                    (
                        f"Slice: {s['id']}\nOwned files only: {s['owned_files']}\n"
                        f"Interface contract: {s['interface_contract']}\nAcceptance: {s['acceptance_criteria']}\n"
                        "Rules: Never edit files outside owned_files; never modify AGENTS.md or Hooks. "
                        "Run project verification and return the complete `git diff` plus real test output via finish "
                        "(ephemeral branch worktrees are deleted on exit)."
                    ),
                    schema=slice_result_schema,
                    type_name="self",
                    workspace="branch",
                    model=worker_model,
                    role=f"Implementer {s['id']}",
                ),
            ),
            max_tokens=max_tokens,
            max_agents=max(8, len(slices) + 2),
            max_seconds=max_seconds,
        )
    except BudgetExceeded as exc:
        log("Budget limit reached (parallel implementation safely halted):", exc)
        outputs = []

    if outputs:
        phase("3. Blind Integration Contract Review")
        review = await architect(
            f"Audit each slice's git diff and real test output for contract mismatches, type drift, or edge-case gaps: {outputs}",
            schema={"type": "string"},
        )
        log("Integration review:", review)
    log("Tokens used:", tokens_used())

del architect
```

---

## Blueprint B: `multi-angle-audit` (4-Specialist Pre-Launch Audit)

```python
scope = args.get("scope", "entire repository")
worker_model = args.get("worker_model", "flash")  # Pass "Gemini Helium (Medium)" for fast parallel QA/audit scans
lead_model = args.get("lead_model", "inherit")    # Run parent on Neon / Carbon for deduplication
max_tokens = int(args.get("max_tokens", 800_000))
angles = [
    ("Security Auditor", "Check secret leaks, injection/XSS, auth bypass, Docker sandbox baseline, and dependency risks"),
    ("Performance Auditor", "Check render bottlenecks, memory leaks, oversized bundles/assets, redundant queries or I/O"),
    ("Resilience Auditor", "Check offline handling, empty states, double-click race conditions, schema migration, and error handling"),
    ("UX & Accessibility Auditor", "Check mobile 390x844 overflow, keyboard/touch reachability, loading/error states, and copy consistency"),
]

phase("1. Four-Angle Read-Only Parallel Audit")
try:
    reports = await with_budget(
        lambda: parallel(
            angles,
            lambda a: agent(
                f"You are {a[0]} (read-only). Scope: {scope}. Focus: {a[1]}. Report only concrete High/Medium findings with file and line citations.",
                schema={"type": "string"},
                type_name="research",
                model=worker_model,
                role=a[0],
            ),
        ),
        max_tokens=max_tokens,
        max_agents=6,
        max_seconds=300,
    )
except BudgetExceeded as exc:
    log("Audit hit budget cap:", exc)
    reports = []

if reports:
    phase("2. Lead Deduplication & Prioritization")
    lead = agent("You are the lead auditor. Deduplicate and rank the top 8 P0/P1/P2 findings.", type_name="research", model=lead_model, role="Lead Auditor")
    summary = await lead(f"Consolidate these 4 audit reports: {reports}", schema={"type": "string"})
    log("Audit summary:", summary)
    del lead
log("Tokens used:", tokens_used())
```

---

## Blueprint C: `spec-tournament` (Competing Approaches Benchmark)

```python
problem = str(args.get("problem", "")).strip()
approaches = args.get("approaches", ["Approach A (minimal)", "Approach B (performance-first)"])
if not problem or not isinstance(approaches, list) or not approaches:
    raise ValueError("spec-tournament requires a non-empty `problem` and `approaches` list[str].")
competitor_model = args.get("competitor_model", "inherit")
max_tokens = int(args.get("max_tokens", 1_500_000))
max_seconds = int(args.get("max_seconds", 600))

phase("1. Parallel Implementation & Benchmarking (Test-Time Compute)")
entry_schema = {
    "type": "object",
    "properties": {
        "approach": {"type": "string"},
        "metrics": {"type": "string"},
        "git_diff": {"type": "string"},
        "passed": {"type": "boolean"},
    },
    "required": ["approach", "metrics", "git_diff", "passed"],
}
try:
    entries = await with_budget(
        lambda: parallel(
            approaches,
            lambda name: agent(
                (
                    f"Problem: {problem}\nAssigned approach: {name}. "
                    "Write failing repro/invariant tests first, implement, run real unit tests + micro-benchmarks, "
                    "and return objective metrics and full git diff via finish."
                ),
                schema=entry_schema,
                type_name="self",
                workspace="branch",
                model=competitor_model,
                role=f"Contender {name}",
            ),
        ),
        max_tokens=max_tokens,
        max_agents=max(6, len(approaches) + 2),
        max_seconds=max_seconds,
    )
except BudgetExceeded as exc:
    log("Tournament hit budget cap:", exc)
    entries = []

if entries:
    phase("2. Objective Benchmark Judge")
    judge = agent("You are an objective benchmark judge. Select the winner strictly from real test pass rates, measured metrics, and maintainability.", type_name="research", model="inherit", role="Benchmark Judge")
    winner = await judge(f"Evaluate these empirical results and pick the winner with justification: {entries}", schema={"type": "string"})
    log("Tournament result:", winner)
    del judge
log("Tokens used:", tokens_used())
```
