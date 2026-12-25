# Contributing to AGY Harness Kit

Thank you for helping make Antigravity agents safer, faster, and more reliable.

## Core Design Principles
1. **Zero external Python dependencies**: All scripts in `agy-harness`, `skill-guard`, and `context-mode` hooks must run on **Python 3.9+ stdlib only**.
2. **Cross-platform parity**: Every hook, test, and installer must work on **macOS, Linux, and Windows** (PowerShell 5.1+ scripts must remain **pure ASCII**).
3. **Zero prompt bloat (Unhobbling)**: Keep always-on `rules/AGENTS.md` under 40 lines and `harness_audit.py` score >= 95/100. Prefer deterministic hooks over verbose system-prompt instructions.
4. **Every bug fix needs a regression test**: Never fix a hook bypass or false positive without adding a test case to `test_harness.py`, `behavioral_evals.json`, `test_context_mode_hook.py`, or `test_skill_guard.py`.

## Local Verification Checklist

Run the full suite before opening a PR:

```bash
# 1. Core regression tests (agy-harness, redline evals, context-mode, skill-guard)
python3 plugins/agy-harness/tests/test_harness.py
python3 plugins/agy-harness/tests/redline_evals.py --bench
python3 plugins/context-mode/tests/test_context_mode_hook.py
python3 plugins/skill-guard/tests/test_skill_guard.py

# 2. Unhobbling prompt-debt & hook schema audit
python3 plugins/agy-harness/scripts/harness_audit.py --workspace .

# 3. Antigravity plugin manifest strict validation (when agy CLI is installed)
agy plugin validate plugins/agy-harness --strict
agy plugin validate plugins/skill-guard --strict
agy plugin validate plugins/context-mode --strict

# 4. Dogfood self-scan on shipped knowledge & SVG assets (must return SAFE / exit 0)
python3 plugins/skill-guard/scripts/skill_guard.py scan plugins/agy-harness/assets
python3 plugins/skill-guard/scripts/skill_guard.py scan plugins/skill-guard/assets
python3 plugins/skill-guard/scripts/skill_guard.py scan plugins/context-mode/assets
python3 plugins/skill-guard/scripts/skill_guard.py scan plugins/agy-harness/knowledge

# 5. Package release zips & verify deterministic SHA-256 sums
python3 scripts/package_release.py --version dev --repo-url https://github.com/trexstudio-bot/agy-harness-kit
```

## Editing Installed Plugins vs. Source Repo
`agy-harness` intentionally blocks silent edits to `~/.gemini/config/plugins/*` and `~/.gemini/config/agy-harness.json`. Develop inside this repo's `plugins/` directory, run tests, and deploy cleanly via `./install.sh --upgrade` (or `.\install.ps1 -Upgrade`).
