---
name: vibe-ship-gate
description: >-
  A 4-gate software delivery workflow designed for product-focused builders and vibe coders
  (on-demand, 0 idle tokens). Use when locking specs before a new project, pausing right after
  an MVP works to decouple modules and write INTERFACE.md, running pre-launch failure-path stress
  tests (offline, double-click, legacy data migration, security baseline), or adding CI/CD and a
  rollback card before shipping.
---

# 4-Gate Software Delivery Workflow (`vibe-ship-gate`)

> Designed for product owners and builders who focus on direction and acceptance while the agent
> handles implementation and verification. Communicate in plain, jargon-free language and offer
> clear multiple-choice options whenever a product decision is needed.

---

## Gate 1 (Before Coding): Plain-Language Spec Lock, SSOT & Time Machine

Before writing production code:
1. **Git time machine**: Check for `.git`; if missing, suggest `git init` and a feature branch so any change can be rolled back in one command.
2. **Spike high-risk unknowns first**: For unproven external integrations (API quotas, realtime sync, hardware/browser permissions), validate with the smallest disposable spike before designing the full architecture.
3. **Confirm 3 plain-language questions via `ask_question`** and record the answers in `task_plan.md`:
   - **Single Source of Truth**: Does the server/database or local browser/device own the canonical data when they conflict?
   - **MVP Cut Line**: What are the 1-3 must-have features for v1, and what is explicitly out of scope?
   - **Failure UX**: On network drop, permission error, or save failure, should the UI show an explicit retry banner or auto-save a local draft?

---

## Gate 2 (Right After MVP Works): Pause, Decouple & Write `INTERFACE.md`

When the first end-to-end flow works, **pause before stacking new features**:
1. **Modular monolith separation**: Separate **Domain** (core rules), **UI** (views/components), and **Infra** (DB/APIs) with one-way dependencies (Domain never imports UI).
2. **Avoid premature abstraction**: Keep modules inside the repo until a second project genuinely needs a shared package.
3. **Write/update `INTERFACE.md`**: Document each core module's path, responsibility, inputs, outputs, and usage example.
4. **Plain summary**: Report in 3 short sentences which modules were separated, why UI edits won't break business logic, and that existing tests pass.

---

## Gate 3 (Feature-Complete): Failure-Path Stress Tests & Security Baseline

Verify all 5 resilience checks with real evidence:
1. **Structured errors (never swallow silently)**: Simulate API failures/timeouts; verify structured logging and a clear user-facing retry action.
2. **Idempotency & rollback**: Simulate mid-write network loss or rapid double-clicks on submit buttons; confirm no partial corruption or duplicate writes.
3. **Empty state & legacy migration**: Verify fresh empty state and missing fields from older `localStorage`/schemas degrade gracefully without blank screens.
4. **Security baseline**: Confirm zero hardcoded secrets, `.env` gitignored, server-side authority for scores/billing/permissions, CORS/rate limits/input validation, and run `osv-scanner` (or dependency audit) on lockfiles.
5. **Independent review & browser check**: For multi-file changes, run `workflow-review-fix` for blind diff review; for UI changes, inspect rendered desktop and mobile (`390x844`) views in the browser with zero console/network errors.

---

## Gate 4 (Pre-Launch): Clean Build, Edge Protection, CI & Rollback Card

1. **Clean container build**: Build from scratch and run full lint/test inside Docker; verify `.env.example` covers every required variable.
2. **Public edge protection**: For public apps with forms, auth, multiplayer, or paid APIs, recommend WAF/rate limiting, bot protection, and hard monthly API spending caps.
3. **Automated CI**: Add a lean `.github/workflows/ci.yml` running lint, test, and build on every push/PR.
4. **Sign-off card (<=12 lines)**: Summarize verified tests/stress checks, known deferred limitations, and the **exact 1-step rollback procedure** if production breaks.
