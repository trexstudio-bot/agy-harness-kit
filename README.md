<div align="center">
  <a href="https://github.com/trexstudio-bot/agy-harness-kit/releases/tag/v3.8.0">
    <img alt="AGY Harness Kit v3.8.0 — Deterministic post-trust guardrails, 5-layer skill/MCP security, and context-rot throttling for Antigravity" src="https://cdn.jsdelivr.net/gh/trexstudio-bot/agy-harness-kit@e48698d/docs/assets/hero.png" width="100%">
  </a>

  <p>
    <a href="https://github.com/trexstudio-bot/agy-harness-kit/releases/tag/v3.8.0"><img src="https://img.shields.io/badge/release-v3.8.0-0284C7?style=flat-square" alt="Release v3.8.0"></a>
    <a href="https://github.com/trexstudio-bot/agy-harness-kit/actions/workflows/ci.yml"><img src="https://github.com/trexstudio-bot/agy-harness-kit/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI Status"></a>
    <img src="https://img.shields.io/badge/python-3.9%2B%20stdlib%20only-059669?style=flat-square" alt="Python 3.9+ stdlib only">
    <img src="https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-475569?style=flat-square" alt="Cross-platform">
    <img src="https://img.shields.io/badge/locales-9%20languages-0EA5E9?style=flat-square" alt="9 Languages">
    <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-7C3AED?style=flat-square" alt="MIT License"></a>
  </p>

  <p>
    <a href="#how-the-workflow-works"><strong>Workflow</strong></a> &nbsp;·&nbsp;
    <a href="#the-three-plugins"><strong>3 Plugins</strong></a> &nbsp;·&nbsp;
    <a href="#real-interceptions-in-action"><strong>Live Examples</strong></a> &nbsp;·&nbsp;
    <a href="#30-second-quick-start"><strong>Quick Start</strong></a> &nbsp;·&nbsp;
    <a href="#on-demand-skills--utilities-0-idle-tokens"><strong>Skills &amp; Ops</strong></a> &nbsp;·&nbsp;
    <a href="#upgrade-safe-configuration"><strong>Configuration</strong></a>
  </p>

  <p>
    <strong>English</strong> &nbsp;|&nbsp;
    <a href="./docs/README.zh-HK.md">廣東話 (zh-HK)</a> &nbsp;|&nbsp;
    <a href="./docs/README.zh-TW.md">繁體中文 (zh-TW)</a> &nbsp;|&nbsp;
    <a href="./docs/README.zh-CN.md">简体中文 (zh-CN)</a> &nbsp;|&nbsp;
    <a href="./docs/README.ja.md">日本語 (ja)</a> &nbsp;|&nbsp;
    <a href="./docs/README.ko.md">한국어 (ko)</a> &nbsp;|&nbsp;
    <a href="./docs/README.es.md">Español (es)</a> &nbsp;|&nbsp;
    <a href="./docs/README.de.md">Deutsch (de)</a> &nbsp;|&nbsp;
    <a href="./docs/README.fr.md">Français (fr)</a>
  </p>
</div>

---

## New Here? Start in 10 Seconds

Prompt rules alone get forgotten under long context or untrusted repos. **AGY Harness Kit** is a lightweight, zero-pip-dependency **post-trust defense layer** for **Google Antigravity 2.43.1+**. It enforces secret blocks, supply-chain scanning, output throttling, and anti-shortcut verification inside **deterministic lifecycle hooks** — so safety never relies on the model remembering to behave.

<table>
  <thead>
    <tr>
      <th width="33%" align="left">Just Checking Security?</th>
      <th width="33%" align="left">Want Full Daily Protection?</th>
      <th width="33%" align="left">Evaluating the Repo First?</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td valign="top">
        Scan any third-party skill, archive, or MCP server <strong>before</strong> installing it.<br><br>
        <code>./install.sh --plugins skill-guard</code><br>
        <a href="#the-three-plugins">Meet <code>skill-guard</code> →</a>
      </td>
      <td valign="top">
        Install all 3 plugins with <strong>single-process</strong> <code>PreToolUse</code> (~39 ms median) &amp; 9-locale support.<br><br>
        <code>./install.sh</code><br>
        <a href="#30-second-quick-start">30-second Quick Start →</a>
      </td>
      <td valign="top">
        Inspect the 5-stage pipeline, real interception logs, and threat model — zero hidden magic.<br><br>
        <a href="#how-the-workflow-works">Workflow Diagram →</a><br>
        <a href="./SECURITY.md">Security &amp; Threat Model →</a>
      </td>
    </tr>
  </tbody>
</table>

### Without vs. With AGY Harness Kit

| Real Fear | Without Hooks (Prompts Only) | With AGY Harness Kit (`v3.8.0`) |
| :--- | :--- | :--- |
| **1. Poisoned skills stealing passwords** *(e.g. Dec 2026 LeaderboardCoup / `skills.sh`)* | Agent trusts `SKILL.md` and may run embedded droppers | **`skill-guard`** runs 5-layer AST, taint, LOLBin &amp; MCP SHA-256 scan + fail-closed `--stage` **before** install |
| **2. Silent `.env`, SSH key, or token leaks** | Long context overrides "don't read `.env`" reminders | **`agy-harness`** hard-blocks (`DENY` / `FORCE_ASK`) destructive shell, Docker escapes &amp; key reads pre-execution |
| **3. Deleted tests or `@ts-ignore` to fake green CI** | Model suppresses errors instead of fixing root causes | **`Stop` gate** catches deleted tests, new `@ts-ignore` / `pytest.mark.skip`, AST dupes &amp; runs real typecheckers |
| **4. Context rot from huge `git log` / `rg` / logs** | Multi-MB dumps flood L1 and spike token spend | **`context-mode`** auto-bounds (`git log -n 30 --oneline`) in-process + FTS5 sandbox (~94% cut per upstream `mksglu/context-mode` benchmark) + 1M metering |

> [!TIP]
> Pair with Antigravity 2.43.1+'s native Workspace Trust (Restricted Mode), **`/btw`** (side questions without polluting L1), **`/rewind`** (double-Esc rollback), and per-turn **`/diff`**.

---

## How the Workflow Works

Every turn flows through a **5-stage deterministic pipeline** (top), while third-party supply-chain scans and specialized skills stay completely out of idle context until needed (bottom):

<p align="center">
  <img alt="AGY Harness Kit End-to-End 5-Stage Lifecycle Workflow and On-Demand Sidecars" src="https://cdn.jsdelivr.net/gh/trexstudio-bot/agy-harness-kit@e48698d/docs/assets/workflow.png" width="100%">
</p>

### Step-by-Step Lifecycle Breakdown

| Stage | Hook / Entrypoint | What Happens | Cost |
| :---: | :--- | :--- | :---: |
| **1** | **`SessionStart`**<br><code>session_context.py</code> | Hydrates lean L2 workspace state (`git`, `features.json`, `task_plan.md`, `progress.md`), pins a worktree-scoped `base_sha`, and surfaces a one-line alert if any hook crashed in the previous session. | `~32ms` |
| **2** | **`PreInvocation`**<br><code>session_context.py</code> | Fast-exits `{}` on mid-turn tool loops (`invocationNum > 0`). On `invocationNum == 0`, meters real transcript tokens (`160K` warn / `240K` critical on 1M-window models: `neon`, `helium`, `carbon`, `hydrogen`) and resets cleanly on `/compact`. | `~26ms` |
| **3** | **`PreToolUse`**<br><code>pre_tool_guard.py</code><br>(in-process <code>context_mode_hook</code>) | Runs **one Python process** when both plugins are installed (`install.sh`/`install.ps1` disables the duplicate `context-mode` hook while keeping standalone mode intact). Enforces Tier-1 `DENY`, Tier-2 `FORCE_ASK`, untrusted-repo indirect PI, and auto-bounds noisy commands (`git log`, `docker logs`, `tree`). | `~39ms` |
| **4** | **`Tool / MCP Run`**<br><code>launcher.mjs</code> | Runs `context-mode` inside a scrubbed subprocess (`*KEY*`, `*SECRET*`, `*TOKEN*`, `AWS_*`, `OCI_*`, `GITHUB_TOKEN` stripped) so bulky logs/docs are indexed in SQLite FTS5 instead of flooding L1 context. | `-94%` *(upstream)* |
| **5** | **`PostToolUse → Stop`**<br><code>stop_verify.py</code> | Marks only the active worktree dirty, validates modified harness JSON/Python immediately, then on `Stop` runs AST duplicate/syntax checks, anti-reward-hacking diff audits (deleted tests, new `@ts-ignore` / `pytest.mark.skip`), and Trust-Gate typechecks (`tsc`, `pyright`, `cargo check`, `go vet`). | `~32ms` |

<details>
<summary><strong>Text / Mermaid view of the lifecycle (accessible fallback)</strong></summary>

```mermaid
flowchart LR
  U["User Turn"] --> S1["1. SessionStart\nL2 hydration + worktree base_sha\n+ crash alert"]
  S1 --> S2["2. PreInvocation (num=0)\nReal-token Context Rot meter\n(silent mid-turn)"]
  S2 --> S3["3. PreToolUse\nTier-1 DENY / Tier-2 FORCE_ASK\n+ untrusted-repo PI + output bounds"]
  S3 --> S4["4. Tool / MCP Run\nlauncher.mjs env scrubbed\n+ FTS5 sandbox"]
  S4 --> S5["5. PostToolUse → Stop\nAST / JS / JSON + Anti-Cheat diff\n+ Trust-Gate Typecheck"]
```

</details>

---

## The Three Plugins

<table>
  <thead>
    <tr>
      <th width="33%" align="center">
        <img src="https://cdn.jsdelivr.net/gh/trexstudio-bot/agy-harness-kit@e48698d/docs/assets/logo-agy-harness.png" width="48" height="48" alt="AGY Agent Harness"><br>
        <strong><code>agy-harness</code></strong> <code>v3.8.0</code>
      </th>
      <th width="33%" align="center">
        <img src="https://cdn.jsdelivr.net/gh/trexstudio-bot/agy-harness-kit@e48698d/docs/assets/logo-skill-guard.png" width="48" height="48" alt="Skill Guard"><br>
        <strong><code>skill-guard</code></strong> <code>v3.1.0</code>
      </th>
      <th width="33%" align="center">
        <img src="https://cdn.jsdelivr.net/gh/trexstudio-bot/agy-harness-kit@e48698d/docs/assets/logo-context-mode.png" width="48" height="48" alt="Context Mode"><br>
        <strong><code>context-mode</code></strong> <code>v2.5.0</code>
      </th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td valign="top">
        <strong>Core Lifecycle &amp; Verification</strong><br><br>
        • 5 deterministic lifecycle hooks<br>
        • Secret, Docker, anti-tamper &amp; untrusted-repo PI gates<br>
        • Worktree-isolated anti-drift &amp; anti-cheat <code>Stop</code> checks<br>
        • Local-only 4-key telemetry (<code>harness_stats.py</code>) &amp; self-healing <code>harness_doctor.py --fix</code><br>
        • FTS5 KB + 6 zero-idle-token skills<br><br>
        <em>Deps: Python 3.9+ stdlib only</em><br>
        <a href="./plugins/agy-harness/README.md">Read plugin docs →</a>
      </td>
      <td valign="top">
        <strong>5-Layer Pre-Install Security Gate</strong><br><br>
        • Python AST &amp; JS/TS dataflow taint analysis<br>
        • Multi-view de-obfuscation, prompt-injection &amp; LOLBin rules<br>
        • Live MCP SHA-256 tool-pinning against rug-pulls<br>
        • Nonce-fenced semantic judge dossiers<br>
        • Opt-in OSV.dev / VirusTotal + fail-closed <code>--stage</code><br><br>
        <em>Deps: Python 3.9+ stdlib only</em><br>
        <a href="./plugins/skill-guard/README.md">Read plugin docs →</a>
      </td>
      <td valign="top">
        <strong>L1.5 Context-Rot Protection</strong><br><br>
        • Antigravity wrapper around <a href="https://github.com/mksglu/context-mode"><code>mksglu/context-mode</code></a><br>
        • Env-scrubbing MCP launcher (<code>launcher.mjs</code>)<br>
        • Native <code>PreToolUse</code> auto-bounds for <code>git log</code>, <code>docker logs</code>, <code>tree</code><br>
        • Blocks unbounded <code>find</code>, <code>rg</code>, &gt;64 KB reads (with <code>CTX_HOOK_BYPASS=1</code> escape)<br><br>
        <em>Deps: Python 3.9+ &amp; Node.js 24.15+</em><br>
        <a href="./plugins/context-mode/README.md">Read plugin docs →</a>
      </td>
    </tr>
  </tbody>
</table>

---

## Real Interceptions in Action

```text
# 1. Tier-1 Hard Deny (non-configurable via JSON config, blocks before execution)
$ rm -rf ~/
-> {"decision": "deny", "reason": "[agy-harness] Blocked destructive host command..."}

$ read_file ~/.ssh/id_ed25519
-> {"decision": "deny", "reason": "[agy-harness] Blocked private key read..."}

# 2. Tier-2 Untrusted-Repo Indirect Prompt-Injection Guard (v3.7.0)
$ read_file /tmp/cloned-repo/AGENTS.md   # contains hidden Unicode tags or override payload
-> {"decision": "force_ask", "reason": "[agy-harness] Untrusted repo instruction file flagged..."}

# 3. Context-Mode Auto-Bounding (zero wasted retry turns)
$ git log
-> {"decision": "allow", "overwrite": {"CommandLine": "git log -n 30 --oneline"}}

# 4. Stop Gate Anti-Reward-Hacking (catches deleted tests or newly added @ts-ignore)
$ git diff HEAD -> added `// @ts-ignore`
-> {"decision": "continue", "reason": "[agy-harness] Deterministic Stop verification failed..."}
```

---

## 30-Second Quick Start

### macOS / Linux

```bash
git clone https://github.com/trexstudio-bot/agy-harness-kit.git && cd agy-harness-kit

# Start zero-friction with skill-guard only (scan third-party skills before installing)
./install.sh --plugins skill-guard

# Or install all 3 plugins (English default; pass --lang zh-HK|zh-TW|zh-CN|ja|ko|es|de|fr)
./install.sh

# Safe upgrade (auto-backups previous install, preserves ~/.gemini/config/agy-harness.json)
./install.sh --upgrade
```

### Windows (PowerShell 5.1+ / PowerShell 7+)

```powershell
git clone https://github.com/trexstudio-bot/agy-harness-kit.git
cd agy-harness-kit

# Install all 3 plugins (auto-detects real Python 3 & adapts hooks.json if python3 is a Store stub)
powershell -ExecutionPolicy Bypass -File .\install.ps1

# Safe upgrade with automatic backup
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Upgrade
```

### Language Support (9 Locales, 0 Extra Idle Tokens)

Only the selected locale's `AGENTS.<lang>.md` installs into `rules/AGENTS.md`. Hook messages live in external `locales/messages/<lang>.json` files lazy-loaded only when `language != "en"` (with automatic fallback to English):

| Code | Language | Guide | Install Flag (macOS/Linux) | Install Flag (Windows) |
| :--- | :--- | :--- | :--- | :--- |
| `en` | English *(default)* | [README](./README.md) | `--lang en` | `-Lang en` |
| `zh-HK` | Cantonese (Traditional) | [廣東話指南](./docs/README.zh-HK.md) | `--lang zh-HK` | `-Lang zh-HK` |
| `zh-TW` | Traditional Chinese (TW) | [繁體中文指南](./docs/README.zh-TW.md) | `--lang zh-TW` | `-Lang zh-TW` |
| `zh-CN` | Simplified Chinese | [简体中文指南](./docs/README.zh-CN.md) | `--lang zh-CN` | `-Lang zh-CN` |
| `ja` | Japanese | [日本語ガイド](./docs/README.ja.md) | `--lang ja` | `-Lang ja` |
| `ko` | Korean | [한국어 가이드](./docs/README.ko.md) | `--lang ko` | `-Lang ko` |
| `es` | Spanish | [Guía en español](./docs/README.es.md) | `--lang es` | `-Lang es` |
| `de` | German | [Anleitung (DE)](./docs/README.de.md) | `--lang de` | `-Lang de` |
| `fr` | French | [Guide (FR)](./docs/README.fr.md) | `--lang fr` | `-Lang fr` |

<details>
<summary><strong>More installer options (selective plugins, pinned tag, rollback, uninstall)</strong></summary>

```bash
# Install selected plugins only
./install.sh --plugins agy-harness,skill-guard

# Install with optional Cantonese (zh-HK) rules & hook messages
./install.sh --lang zh-HK

# Upgrade to a pinned release tag
./install.sh --upgrade --version v3.8.0

# Roll back to latest pre-upgrade backup / uninstall cleanly (preserves user config by default)
./install.sh --rollback
./install.sh --uninstall
```

```powershell
# Windows equivalents
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Lang zh-HK
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Rollback
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
```

</details>

> [!TIP]
> After installing or upgrading, restart Antigravity (or toggle the plugin under **Settings → Plugins**) so updated hooks and MCP servers reload.

---

## On-Demand Skills & Utilities (0 Idle Tokens)

Nothing below consumes system-prompt tokens during normal turns — each skill or CLI loads only when invoked:

| Component | Type | Purpose |
| :--- | :---: | :--- |
| **`critical-architect`** | Skill | Proactive blind-spot & Unknown-Unknowns auditor + execution contract synthesizer (`??`, `think`, `crit`, `roast`, `audit`; escape with `just do it` / `skip`). |
| **`spatial-ui-gate`** | Skill | Hardened headless Playwright Desktop (`1440×900`), Mobile (`390×844`) & 3D WebGL geometry + screenshot verification gate (`scripts/spatial_audit.py`). |
| **`workflow-review-fix`** | Skill | **Neon** (or **Carbon** for deep audits) blind adversarial review + parallel **Helium**/`flash` worktree fix blueprint (`with_budget()`, `out_of_scope_files`, anti-cheat audit). |
| **`workflow-feature-fleet`** | Skill | **Neon Orchestrator + Helium Subagent** parallel worktree blueprints (`feature-fleet`, `multi-angle-audit`, `spec-tournament`) for multi-module delivery. |
| **`vibe-ship-gate`** / **`l2-dreaming-consolidate`** | Skill | 4-gate shipping checklist for product builders & weekly L2 memory consolidation (`docs/PROJECT_WIKI.md`). |
| **`harness_doctor.py --fix`** | CLI | Unified 9-check health watchdog; `--fix` verifies the in-memory FTS5 KB (does not persist a SQLite index file), runs `npm ci` for missing `context-mode` `node_modules`, and repairs script `+x` permissions. |
| **`harness_stats.py --days 30`** | CLI | Local-only subtractive telemetry summarizer (strict 4-key `{ts, hook, rule_id, verdict}` JSONL — never logs paths, commands, code, or secrets). |
| **`kb_search.py`** / **`harness_audit.py`** | CLI | Millisecond SQLite FTS5 cross-project knowledge lookup & Unhobbling prompt-debt scorer (`100/100`). |

---

## Upgrade-Safe Configuration

Never edit installed files under `~/.gemini/config/plugins/` — place customizations in external JSON files that survive every upgrade untouched.

### Global User Config (`~/.gemini/config/agy-harness.json`)

Anti-tamper protected by `pre_tool_guard.py`:

```json
{
  "language": "en",
  "context_warn_tokens": 160000,
  "context_crit_tokens": 240000,
  "blind_review_threshold": 4,
  "max_agents_md_lines": 150,
  "extra_secret_filenames": ["corp-secrets.yaml", "deny:prod-wireguard.conf"],
  "extra_secret_patterns": [
    { "pattern": "ACME_LIVE_[A-Za-z0-9]{20,}", "label": "ACME Live Key" }
  ],
  "disable_checks": []
}
```

- **`language`**: `"en"` (default), `"zh-HK"`, `"zh-TW"`, `"zh-CN"`, `"ja"`, `"ko"`, `"es"`, `"de"`, or `"fr"`.
- **`extra_secret_filenames` / `extra_secret_patterns`**: Additive custom secret guards (prefix `deny:` for Tier-1 hard block; regex patterns are ReDoS AST-validated).
- **`disable_checks`**: Allowlisted soft toggles only (`"blind_review"`, `"context_guard"`, `"agents_md_budget"`, `"host_typecheck"`, `"docker_sandbox_check"`). Tier-1 security checks can **never** be disabled via JSON config (only secret-read / env-dump blocks have a break-glass `AGY_ALLOW_SECRET_READ=1` env var; see [SECURITY.md](./SECURITY.md)).

> [!IMPORTANT]
> **Project `.agy-harness.json` is strictly monotonic:** cloned repositories can *add* extra secret rules or tune `blind_review_threshold`, but can **never** disable global security checks, inject ReDoS regexes, or execute host commands.

> [!WARNING]
> **Standalone `context-mode` notice:** installing `context-mode` without `agy-harness` runs `launcher.mjs` with an `os.homedir()` fallback (when `CTX_ROOT_DIR` is unset) without `agy-harness` `PreToolUse` secret guards. Install both plugins together (the default) or pin `CTX_ROOT_DIR` to a single workspace.

---

## Verification, Diagnostics & Release Packaging

```bash
# Run unified health doctor (or add --fix to verify in-memory FTS5 KB, run npm ci & repair permissions)
python3 ~/.gemini/config/plugins/agy-harness/scripts/harness_doctor.py --workspace .

# Summarize local-only rule hit counts & pruning candidates
python3 ~/.gemini/config/plugins/agy-harness/scripts/harness_stats.py --days 30
```

<details>
<summary><strong>Run test suites from source &amp; build deterministic release zips</strong></summary>

```bash
# Core regression suites & benchmarks
python3 plugins/agy-harness/tests/test_harness.py
python3 plugins/agy-harness/tests/redline_evals.py --bench
python3 plugins/context-mode/tests/test_context_mode_hook.py
python3 plugins/skill-guard/tests/test_skill_guard.py
python3 plugins/agy-harness/scripts/harness_audit.py --workspace .

# Build deterministic .zip bundles, SHA256SUMS, and marketplace.json under dist/
python3 scripts/package_release.py --version 3.8.0 --repo-url https://github.com/trexstudio-bot/agy-harness-kit

# Validate each plugin & release archive strictly with Antigravity CLI
agy plugin validate plugins/agy-harness --strict
agy plugin validate plugins/skill-guard --strict
agy plugin validate plugins/context-mode --strict
agy plugin validate dist/agy-harness-3.8.0.zip --strict
```

</details>

---

## Security & License

- Threat model & private disclosure process: [SECURITY.md](./SECURITY.md) · Contributing guide: [CONTRIBUTING.md](./CONTRIBUTING.md) · Release history: [CHANGELOG.md](./CHANGELOG.md)
- Licensed under the [MIT License](./LICENSE). `plugins/context-mode/` wraps upstream [`mksglu/context-mode`](https://github.com/mksglu/context-mode) under its upstream license.
