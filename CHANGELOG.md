# Changelog

All notable changes to **AGY Harness Kit** are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/).

## [3.8.0] - 2026-12-25

### Changed & Optimized (Antigravity v2.43.1 + CLI v1.6.4 + Gemini Helium)
- **Full 1M-window model detection & Neon+Helium routing (`session_context.py`, `AGENTS.md`, `locales/AGENTS.zh-HK.md`, `workflow-feature-fleet`, `workflow-review-fix`)**:
  - Expanded `ONE_MILLION_MODEL_RE` to include bare `carbon` and `hydrogen` alongside `neon` and `helium` so no Gemini 4 family model falls back to 512K thresholds.
  - Codified **Neon Orchestrator + Helium Subagent** routing: **Neon** (or **Carbon** for long audits/migrations) handles planning, architecture, and blind review; **Helium** (`args.get("worker_model", "flash")`) handles fast parallel implementation, debugging, and QA.
- **Native Antigravity 2.43.1 feature alignment (`README.md`, `AGENTS.md`, `locales/AGENTS.zh-HK.md`, workflow skills)**:
  - Positioned `agy-harness` explicitly as the **post-trust defense layer** complementing AGY's native Workspace Trust (Restricted Mode), and aligned guidance with native `/btw`, `/rewind` (double-Esc), and per-turn `/diff` while keeping always-on rules lean.
- **Eliminated dual-Python `PreToolUse` cold start (`context_mode_hook.py` v2.5.0, `pre_tool_guard.py`, `install.sh`, `install.ps1`, `harness_doctor.py`, `harness_stats.py`)**:
  - Refactored `context_mode_hook.py` to expose pure `evaluate_payload(payload)` (with stdio reconfigure moved under `main()` and `AGY_CTX_HOOK_DELEGATED=1` double-execution guard) and invoked it **in-process** from `pre_tool_guard.py` after all `agy-harness` security checks pass (strictly preserving Tier-1 `deny` / Tier-2 `force_ask` priority).
  - Updated `install.sh` / `install.ps1` (without touching backup/rollback semantics) to disable the duplicate installed `context-mode/hooks.json` entry when co-installed with `agy-harness` and restore `enabled: true` if `agy-harness` is uninstalled; updated `harness_doctor.py` `check_parity()` to accept only that exact `enabled=false` delegation diff.
  - Registered `context_mode_throttle` in `harness_stats.py` `KNOWN_RULE_IDS`.
- **Upstream `context-mode` check & bump (`2.2.21` → `2.2.24`)**:
  - Audited upstream `context-mode@2.2.24` tarball (`engines.node >=24.15.0`, unchanged CLI/MCP flags) without touching `node_modules/`. Verified `server.mjs` already sets `readOnly: true` (emitting `annotations: { readOnlyHint: true }`) on `ctx_search`, `ctx_resume`, and `ctx_stats` in both `2.2.21` and `2.2.24`. Bumped `plugins/context-mode/package.json` and regenerated `package-lock.json` (`--package-lock-only`) for upstream fixes #1559 (session retention), #1595 (re-index dedup), and #1630 (`zod 4.6.7`).
- **9-Locale i18n with zero idle token bloat (`harness_config.py`, `locales/AGENTS.<lang>.md`, `locales/messages/<lang>.json`, `install.sh`, `install.ps1`)**:
  - Expanded `ALLOWED_LANGUAGES` and `--lang` / `-Lang` to `en`, `zh-HK`, `zh-TW`, `zh-CN`, `ja`, `ko`, `es`, `de`, and `fr`.
  - Added idiomatic `locales/AGENTS.<lang>.md` for both `agy-harness` and `skill-guard` (each staying within the ~550-token always-on budget; only the selected locale installs into `rules/AGENTS.md`).
  - Added external `plugins/agy-harness/locales/messages/<lang>.json` catalogs lazy-loaded by `harness_config.py` only when `language != "en"` (zero disk read on English default, automatic fallback to English, zero hardcoding of 9 languages inside `pre_tool_guard.py`).
- **Pain-driven `README.md`**: Led with the 3 real fears (`skill-guard` vs LeaderboardCoup as zero-friction entry point, zero `.env`/key leaks, zero deleted-test shortcuts) and added the 9-language support table.
- **Test-suite discoverability & fixture fix**:
  - Added `unittest.TestCase` wrappers in `test_harness.py` and `test_context_mode_hook.py` so `python3 -m unittest discover` executes all assertions, and moved `test_harness.py` line 192's synthetic `stop_verify.py` allow fixture out of `WS` so `harness_doctor.py` passes cleanly when executed from inside `~/.gemini/config/plugins/`.

## [3.7.1] - 2026-12-25

### Security Hardening (`skill-guard` v3.1.0 & `agy-harness` v3.7.1)
Defends against the December 2026 **LeaderboardCoup** (`skills.sh` / `dxgibudget.exe`) supply-chain attack chain:
- **Two-stage download-and-execute dropper guards (`sg_rules.py`, `sg_js.py`, `pre_tool_guard.py`)**: Detects saving a remote payload (`curl`/`wget`/`iwr`/`irm`/`Invoke-WebRequest`/`DownloadFile`/`https.get` + `createWriteStream`) and executing it in a second step (`&&`/`;`/newline + `Start-Process`/`&`/`sh`/`bash`/`python`/`node`/`powershell`/`cmd /c`/`execFile`).
- **Remote executable download rule (`dropper_remote_binary`)**: Flags downloads of `.exe`, `.dll`, `.msi`, `.scr`, `.vbs`, `.hta`, `.bat`, `.cmd`, and `.ps1` from external URLs without doc-downgrade hiding.
- **Windows environment-variable browser credential & staging paths**: Expanded `cred_windows_personal`, `sg_js.py`, and `pre_tool_guard.py` to match `%LOCALAPPDATA%` / `$env:LOCALAPPDATA` / `%APPDATA%` / `$env:APPDATA` paired with `Google\Chrome`, `Microsoft\Edge`, `BraveSoftware`, `Mozilla\Firefox`, `Login Data`, `Local State`, `Web Data`, `Network\Cookies`, and `Microsoft\Windows\ICM`.
- **Standalone hidden PowerShell launch**: Flagged `Start-Process -WindowStyle Hidden` / `powershell -WindowStyle Hidden -ExecutionPolicy Bypass` (`rce_powershell_evasion` / `powershell_hidden_bypass`).
- **Unscanned `npx skills add/install` guardrail**: Added `supply_unscanned_skill_install` (`force_ask`) in `pre_tool_guard.py` and widened `supply_npx_uvx_remote` in `sg_rules.py` to prompt users to scan and stage via `skill-guard scan --stage` first.
- **JS/TS `execFile` / `execFileSync` & `https.get` coverage (`sg_js.py`)**: Closed blind spots on aliased/imported `execFile` and `https.get` download-to-disk chains.

## [3.7.0] - 2026-12-25

### Added (Zero Idle Tokens)
- **Untrusted-Repo Indirect Prompt-Injection Guard (`pre_tool_guard.py`)**:
  - Scans high-risk instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.github/copilot-instructions.md`) read via file tools or `context-mode` MCP inside untrusted repositories (outside `trusted_verify.json` `trustedRepos` and `~/.gemini/config/plugins/`) for hidden Unicode Tag smuggling, BiDi overrides, and `skill-guard`-aligned indirect prompt-injection markers, returning a localized `force_ask` verdict while maintaining zero false positives on legitimate docs.
- **Local-Only Subtractive Telemetry (`scripts/harness_stats.py`)**:
  - `pre_tool_guard.py` and `stop_verify.py` append a strict 4-key JSONL hit (`ts`, `hook`, `rule_id`, `verdict` only — never file paths, commands, code, or secrets) to `~/.gemini/config/agy-harness-stats.jsonl` with automatic size-based rotation (`.1` backup).
  - Added `scripts/harness_stats.py --days 30 [--json]` to summarize hit counts, highlight noisy `force_ask` rules, and surface zero-hit known rules for subtractive pruning.
- **Self-Healing Doctor (`harness_doctor.py --fix`) & Silent-Crash Visibility**:
  - `harness_doctor.py --fix` rebuilds the FTS5 KB index (removing stale `.sqlite`/`.db` files), runs `npm ci` for installed `context-mode` when `node_modules` is missing, and repairs missing executable permissions on managed plugin scripts.
  - Wrapped `pre_tool_guard.py`, `stop_verify.py`, and `session_context.py` entrypoints to record unhandled exceptions in a sanitized local crash counter (`~/.gemini/config/agy-harness-crashes.json`, exception class name only) so the next `SessionStart` surfaces a concise one-line alert and clears the counter.

### Cleaned & Synced
- Removed residual non-kit local workspace and plugin references so `agy-harness-kit` is 100% self-contained and generic.
- Synced `v3.7.0` release references across `marketplace.template.json`, `scripts/package_release.py`, `install.sh`, `.github/workflows/{ci,release}.yml`, and always-on rule headers.

## [3.6.1] - 2026-12-25

### Fixed & Hardened
- **Full English-Default Localization & Write-Tool Path Parity (`pre_tool_guard.py`)**:
  - Localized all remaining hardcoded Cantonese verdicts across `_secret_reason()`, anti-tamper guards, destructive host/Docker/Git/MCP gates, and code-safety checks so default `language="en"` emits pure English messages while `language="zh-HK"` / `AGY_HARNESS_LANG=zh-HK` preserves full Cantonese verdicts.
  - Added `"AbsolutePath"` to the `FILE_WRITE_TOOLS` path-key tuple in `check_file_tool()` for full read/write parity.
- **ReDoS Protection for Project Secret Patterns (`harness_config.py`)**:
  - Added pure-stdlib regex AST validation (`_is_safe_secret_regex()`) inside `_parse_secret_patterns()` to reject catastrophic-backtracking regexes from untrusted repo `.agy-harness.json` files (nested quantifiers, overlapping/nullable repeated alternations, adjacent overlapping unbounded repeats, backreferences, repeat-nested lookarounds, and excessive repetition bounds).
- **Standalone `context-mode` Security Notice**:
  - Documented and warned in `SECURITY.md`, `plugins/context-mode/README.md`, `install.sh`, and `install.ps1` that installing `context-mode` standalone without `agy-harness` launches `launcher.mjs` with an `os.homedir()` fallback without `agy-harness` `PreToolUse` secret guards.
- **Windows Python 3 Onboarding (`install.ps1`)**:
  - Automatically rewrites installed `hooks.json` copies (UTF-8 without BOM) to invoke the detected `$Py.Cmd` (e.g., `python` or `py -3`) whenever `python3` is unavailable or resolves to the Windows Store alias, keeping `install.ps1` 100% pure ASCII for PowerShell 5.1.
- **Version & Documentation Sync**:
  - Updated `plugins/agy-harness/plugin.json`, `plugins/agy-harness/README.md`, `scripts/package_release.py`, `install.sh`, `marketplace.template.json`, and `README.md` to `3.6.1`, aligning the `README.md` always-on footprint claim (`7 lines / ~1.8 KB / ~522 tokens per turn`) with `harness_audit.py`.

## [3.6.0] - 2026-12-25

### Added
- **`critical-architect` skill (0 idle tokens)**: Proactive blind-spot & Unknown-Unknowns auditor, high-density concept pack extractor, and execution-contract synthesizer with ultra-lazy triggers (`??`, `think`, `crit`, `roast`, `audit`) and instant escape hatch (`just do it` / `skip`).
- **`spatial-ui-gate` skill (0 idle tokens)**: Hardened Playwright Desktop/Mobile/3D WebGL geometry & visual verification gate (`scripts/spatial_audit.py`) with SSRF, local-file, credential-directory, and cloud IMDS blocks.
- **Upgraded `/run-workflow` blueprints (`workflow-feature-fleet` & `workflow-review-fix`)**: Added `with_budget()` / `BudgetExceeded` guards, `tokens_used()` reporting, `out_of_scope_files` verification, repro-test-first fixing, and Orchestrator (Neon) / Gemini Carbon / `/teamwork` routing guidance.

### Fixed & Hardened
- **Red-Team Security Patches**:
  - `pre_tool_guard.py`: Blocked `file://` URL and percent-encoding (`%2e`, `%5f`, `%2f`) secret bypasses; added runner argument scanning for `uv`, `uvx`, `python`, `python3`, `node`, and `npx`; protected deployed executable skill scripts against tampering.
  - `stop_verify.py`: Marked `uv run` and `uvx` as mutating commands on `PostToolUse` and added syntax compilation checks for `skills/*/scripts/*.py`.
  - `harness_doctor.py`: Upgraded `compare_trees()` to perform deep byte-level comparison (`shallow=False`), report `common_funny`/`funny_files`, replace wildcard dotfile ignoring with explicit `SAFE_RUNTIME_DOTFILES`, and support root-anchored `root_ignore`.
- **Windows Full Cross-Platform Support**:
  - Enforced UTF-8 stdio (`sys.stdin`/`sys.stdout`/`sys.stderr.reconfigure`) and UTF-8 `subprocess.run` decoding across all hooks, CLIs, and test suites (eliminating `cp1252` `UnicodeEncodeError`).
  - Handled Windows NTFS filename and symlink-privilege constraints in `test_skill_guard.py` and added end-to-end `install.ps1` lifecycle verification to Windows CI.

## [3.5.0] - 2026-12-25

### Added
- **Standalone Open-Source Distribution (`agy-harness-kit`)**: Clean repository packaging the three core plugins (`agy-harness` v3.5.0, `skill-guard` v3.0.0, `context-mode` v2.4.1) with zero personal workspace history or machine-specific paths.
- **External User & Project Configuration (`harness_config.py`)**:
  - Global user config (`~/.gemini/config/agy-harness.json`, anti-tamper protected, preserved across upgrades) supporting `language` (`en` / `zh-HK`), custom context thresholds, `blind_review_threshold`, `max_agents_md_lines`, additive `extra_secret_filenames` / `extra_secret_patterns`, and allowlisted `disable_checks`.
  - Monotonic project config (`.agy-harness.json`) that can tighten secret protections without weakening global guardrails.
- **English-Default Rules & Opt-In Cantonese Pack**: Clean English rules/skills/docs by default, plus `locales/AGENTS.zh-HK.md` selectable via `--lang zh-HK` (or `-Lang zh-HK`).
- **Cross-Platform Installer, Upgrader & Rollback (`install.sh`, `install.ps1`)**: Supports `--plugins`, `--upgrade`, `--version <tag>`, `--rollback`, `--uninstall`, `--lang`, `--dry-run`, automatic timestamped backups, config preservation, and post-install `harness_doctor.py` checks.
- **Deterministic Release Packager (`scripts/package_release.py`)**: Generates reproducible `.zip` bundles, `SHA256SUMS`, and schema-validated `marketplace.json` catalogs.
- **Custom Vector Logos (`assets/logo.svg`)**: All three plugins pass `agy plugin validate --strict` with zero warnings.
- **Three-Platform GitHub Actions CI & Release Workflows**: Automated macOS, Ubuntu, and Windows testing plus `skill-guard` dogfood scanning.

### Fixed & Hardened (`agy-harness` v3.5.0 & `context-mode` v2.4.1)
- Multi-worktree isolation for `.agy_harness_dirty.<hash>` and `.agy_session_base_sha.<hash>`.
- Empty-repo (0 commits), root-commit, and `git commit --amend` safe anti-reward-hacking diff resolution via `EMPTY_GIT_TREE`.
- Trust Gate enforcement on host TypeScript/Python/Rust/Go typecheckers (`tsc`, `pyright`, `cargo check`, `go vet`).
- Zero mid-turn `PreInvocation` noise (`invocationNum > 0` fast-exits `{}`) and calibrated 160K/240K thresholds on 1M-window models.
- `git push --all` / `--mirror` / explicit refspec pre-flight secret and deleted-test checks.
- Scrubbed-env `context-mode` MCP launcher (`launcher.mjs`) preserving `PATH` while stripping host secrets.
