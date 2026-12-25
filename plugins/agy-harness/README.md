# AGY Agent Harness (v3.8.0)

Post-trust deterministic safety guardrails, multi-file anti-drift verification, L2 memory hydration, and telemetry self-auditing packaged as a single Antigravity 2.43.1+ global plugin — **zero third-party dependencies** (pure Python 3.9+ stdlib) and lean always-on rules (7 lines / ~1.7 KB / ~485 tokens per turn). Complements native AGY Workspace Trust (Restricted Mode), `/btw`, `/rewind`, and per-turn `/diff`.

## Included Components
- **Lean & Conditional Rules (`rules/`)**:
  - `AGENTS.md`: Always-on 7-line core engineering principles (English default; 9 zero-bloat locale packs under `locales/AGENTS.<lang>.md`: `en`, `zh-HK`, `zh-TW`, `zh-CN`, `ja`, `ko`, `es`, `de`, `fr`, plus lazy-loaded hook verdicts in `locales/messages/<lang>.json`).
  - `docker-sandbox.md` (`trigger: model_decision`): Non-root Docker & `gVisor` isolation baseline.
  - `memory-discipline.md` (`trigger: model_decision`): L1/L2 memory discipline and anti-self-modification red lines.
- **Deterministic Lifecycle Hooks (`hooks.json` + `scripts/`)**:
  - `SessionStart` (`session_context.py --session-start`): Hydrates lean L2 status (`git`, `features.json`, `task_plan.md`, `progress.md`) and pins a worktree-scoped `base_sha`.
  - `PreInvocation` (`session_context.py --pre-invocation`): Zero-noise pass-through (`{}`) on `invocationNum > 0`; real-token context-rot metering on `invocationNum == 0` (160K warn / 240K critical across `neon`, `helium`, `carbon`, `hydrogen`, and 1M-window models, reset cleanly on `/compact` and `CHECKPOINT`).
  - `PreToolUse` (`pre_tool_guard.py`): Hard `deny` on destructive host ops (POSIX, PowerShell, polyglot), Docker escapes (including Windows named pipes), private keys, credential directories, hardcoded live secrets, and BiDi/Trojan-Source Unicode smuggling; `force_ask` (auto fail-closed under `AGY_UNATTENDED=1`) on destructive Git, `.env` reads, env dumps, unsafe code patterns, `git push` pre-flight diff scans, untrusted-repo indirect prompt-injection reads (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.github/copilot-instructions.md`), and harness anti-tampering (including `~/.gemini/config/agy-harness.json`). When sibling `context-mode` is co-installed and enabled, runs `context_mode_hook.evaluate_payload()` **in-process** after security gates allow — eliminating the second Python cold-start process.
  - `PostToolUse` (`stop_verify.py --post-tool`): Worktree-scoped dirty marker and instant syntax validation for modified harness configs/scripts.
  - `Stop` (`stop_verify.py`): Static Python AST duplicate-definition & duplicate-key checks, `.mjs`/`.cjs`/`.json` validation, empty-repo / root-commit / `--amend` safe anti-reward-hacking diff gate (catches deleted test files & newly added `@ts-ignore`/`pytest.mark.skip`), Trust-Gate cross-file typecheckers (`tsc`, `pyright`, `cargo check`, `go vet`), and container-first verification.
- **External User & Project Configuration (`scripts/harness_config.py`)**:
  - Global user config (`~/.gemini/config/agy-harness.json`) survives plugin upgrades untouched and is anti-tamper protected. Supports `language` (`"en"` | `"zh-HK"` | `"zh-TW"` | `"zh-CN"` | `"ja"` | `"ko"` | `"es"` | `"de"` | `"fr"`), `context_window_tokens`, `context_warn_tokens`, `context_crit_tokens`, `blind_review_threshold`, `max_agents_md_lines`, `extra_secret_filenames`, `extra_secret_patterns`, and allowlisted `disable_checks`.
  - Project config (`.agy-harness.json`) is strictly monotonic: repos can add `extra_secret_filenames` / `extra_secret_patterns` or tune `blind_review_threshold`, but can never disable security checks or execute host commands.
- **Diagnostics & Knowledge Base (`scripts/` + `knowledge/`)**:
  - `harness_doctor.py`: Unified health watchdog (`--fix` self-heals FTS5 KB, missing `context-mode` `node_modules` via `npm ci`, and script permissions) plus `SessionStart` silent-crash visibility.
  - `harness_stats.py`: Local-only subtractive telemetry summarizer (`--days 30`, strict 4-key `{ts, hook, rule_id, verdict}` JSONL with size auto-rotation; never logs paths, commands, code, or secrets).
  - `harness_audit.py`: Unhobbling prompt-debt & hook schema auditor (0-100 score).
  - `transcript_audit.py`: Scans `transcript.jsonl` to surface retry loops, oversized tool outputs, and immunity proposals.
  - `kb_search.py` + `knowledge/*.md`: Millisecond SQLite FTS5 cross-project knowledge index (0 idle tokens).
- **On-Demand Skills (`skills/`)**:
  - `critical-architect`: Proactive blind-spot & Unknown-Unknowns auditor + high-density concept pack + execution contract synthesizer (0 idle tokens).
  - `spatial-ui-gate`: Hardened headless Playwright Desktop/Mobile/3D WebGL geometry & visual verification gate (`scripts/spatial_audit.py`).
  - `workflow-review-fix`: Blind adversarial multi-agent review and parallel fix blueprint (`with_budget()` + `out_of_scope_files` check).
  - `workflow-feature-fleet`: Parallel worktree fleet blueprints (`feature-fleet`, `multi-angle-audit`, `spec-tournament`).
  - `l2-dreaming-consolidate`, `vibe-ship-gate`.

## Running Tests Locally
```bash
python3 tests/test_harness.py
python3 tests/redline_evals.py --bench
python3 scripts/harness_audit.py
python3 scripts/harness_doctor.py --workspace .
```
