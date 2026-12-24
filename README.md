# AGY Harness Kit

**Deterministic safety guardrails, third-party skill/MCP security scanning, and context-rot protection for Google Antigravity.**

Pure Python 3.9+ stdlib for all hooks and scanners. Cross-platform (**macOS, Linux, Windows**). Lean always-on footprint (**7 lines / ~1.8 KB / ~522 tokens per turn**).

---

## Included Plugins

| Plugin | Version | What It Does | Dependencies |
| :--- | :--- | :--- | :--- |
| **`agy-harness`** | `3.7.0` | Lifecycle hooks (`SessionStart`, `PreInvocation`, `PreToolUse`, `PostToolUse`, `Stop`), secret/Docker/anti-tamper & untrusted-repo indirect prompt-injection gates, local-only subtractive telemetry (`harness_stats.py`), self-healing `harness_doctor.py --fix` + crash alerts, multi-worktree anti-drift & anti-reward-hacking checks, Trust-Gate typecheckers, FTS5 KB, plus `critical-architect` & `spatial-ui-gate` skills | Python 3.9+ stdlib only |
| **`skill-guard`** | `3.0.0` | 5-layer pre-install security gate for third-party GitHub skills, archives, and live MCP servers (Python AST + JS/TS taint analysis, nonce-fenced semantic judge dossiers, MCP tool-pinning against rug-pulls, opt-in OSV.dev/VirusTotal, SHA-256 staging) | Python 3.9+ stdlib only |
| **`context-mode`** | `2.4.1` | Antigravity plugin wrapper around [`mksglu/context-mode`](https://github.com/mksglu/context-mode) with secret-scrubbing MCP launcher (`launcher.mjs`) and native `PreToolUse` output throttling (`git log` / `docker logs` / `tree` / `rg` / `find` / >64 KB reads) | Python 3.9+ & Node.js 18+ |

---

## How It Works

```mermaid
flowchart LR
  U["User Turn"] --> SS["SessionStart\nL2 hydration + worktree base_sha"]
  SS --> PI["PreInvocation (num=0)\nReal-token Context Rot meter"]
  PI --> PTU["PreToolUse\nTier-1 deny / Tier-2 force_ask\n+ context-mode throttling"]
  PTU --> TOOL["Tool / MCP Execution\n(launcher.mjs env scrubbed)"]
  TOOL --> POST["PostToolUse\nWorktree dirty marker + syntax gate"]
  POST --> STOP["Stop Hook\nAST / JS / JSON / Anti-Cheat diff\n+ Trust-Gate Typecheck & Verify"]
```

### Real Interceptions in Action

```text
# 1. PreToolUse blocks destructive host ops & secret leaks deterministically
$ rm -rf ~/
-> {"decision": "deny", "reason": "..."}

$ read_file ~/.ssh/id_ed25519
-> {"decision": "deny", "reason": "..."}

# 2. Stop hook catches silent reward hacking (e.g., deleted test file or newly added @ts-ignore)
$ git diff HEAD -> added `// @ts-ignore`
-> {"decision": "continue", "reason": "[agy-harness] Deterministic Stop verification failed..."}

# 3. Context Mode auto-bounds verbose commands without wasting a retry turn
$ git log
-> {"overwrite": {"CommandLine": "git log -n 20 --oneline"}}
```

---

## 30-Second Quick Start

### macOS / Linux

```bash
# Install all 3 plugins (English default)
./install.sh

# Install specific plugins only
./install.sh --plugins agy-harness,skill-guard

# Install with optional Cantonese (zh-HK) rules & hook messages
./install.sh --lang zh-HK

# Safe upgrade (auto-backups previous install, preserves ~/.gemini/config/agy-harness.json)
./install.sh --upgrade

# Upgrade to a specific release tag
./install.sh --upgrade --version v3.7.0

# Roll back immediately to the previous backup
./install.sh --rollback

# Cleanly remove all installed kit plugins (keeps your config unless --purge-config is passed)
./install.sh --uninstall
```

### Windows (PowerShell 5.1+ / PowerShell 7+)

```powershell
# Install all 3 plugins
powershell -ExecutionPolicy Bypass -File .\install.ps1

# Safe upgrade with automatic backup
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Upgrade

# Install with Cantonese (zh-HK) language pack
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Lang zh-HK

# Roll back or uninstall cleanly
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Rollback
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
```

> **After installing or upgrading**, restart Antigravity (or toggle the plugin in **Settings → Plugins**) so updated hooks and MCP servers reload.

---

## External User & Project Configuration (Upgrade-Safe)

Never edit installed plugin scripts directly — your customizations belong in external JSON files that survive every upgrade untouched.

### 1. Global User Config (`~/.gemini/config/agy-harness.json`)

Protected against silent agent tampering by `pre_tool_guard.py`.

```json
{
  "language": "en",
  "context_warn_tokens": 160000,
  "context_crit_tokens": 240000,
  "blind_review_threshold": 4,
  "max_agents_md_lines": 150,
  "extra_secret_filenames": [
    "corp-secrets.yaml",
    "deny:prod-wireguard.conf"
  ],
  "extra_secret_patterns": [
    { "pattern": "ACME_LIVE_[A-Za-z0-9]{20,}", "label": "ACME Live Key" }
  ],
  "disable_checks": []
}
```

- **`language`**: `"en"` (default) or `"zh-HK"` (Cantonese).
- **`extra_secret_filenames`**: Glob/basename matches (`force_ask` by default; prefix `deny:` for hard block).
- **`extra_secret_patterns`**: Additional regexes blocked on `write_file`/`edit_file`.
- **`disable_checks`**: Optional allowlisted toggles (`"blind_review"`, `"context_guard"`, `"agents_md_budget"`, `"host_typecheck"`, `"docker_sandbox_check"`). Tier-1 hard security checks can **never** be disabled.

### 2. Project Config (`.agy-harness.json`, Strictly Monotonic)

Repositories may include a `.agy-harness.json` to **add** project-specific `extra_secret_filenames`, `extra_secret_patterns`, or tune `blind_review_threshold`. For security, cloned repositories can **never** weaken global checks or execute host commands via `.agy-harness.json`.

---

## Packaging Releases & Antigravity Marketplace Catalog

```bash
# Build deterministic .zip bundles, SHA256SUMS, and marketplace.json under dist/
python3 scripts/package_release.py --version 3.7.0 --repo-url https://github.com/<owner>/agy-harness-kit

# Validate each plugin & release zip strictly with Antigravity CLI
agy plugin validate plugins/agy-harness --strict
agy plugin validate plugins/skill-guard --strict
agy plugin validate plugins/context-mode --strict
agy plugin validate dist/agy-harness-3.7.0.zip --strict
```

---

## Verification & Health Check

```bash
# Unified doctor (syntax, all test suites, redline evals, Unhobbling score, FTS5 KB, parity, MCP)
python3 ~/.gemini/config/plugins/agy-harness/scripts/harness_doctor.py --workspace .

# Self-heal FTS5 KB, missing context-mode node_modules (npm ci), and script permissions
python3 ~/.gemini/config/plugins/agy-harness/scripts/harness_doctor.py --fix --workspace .

# Summarize local-only subtractive telemetry (hit counts & zero-hit pruning candidates; never logs code/paths/secrets)
python3 ~/.gemini/config/plugins/agy-harness/scripts/harness_stats.py --days 30

# Run suites directly from source
python3 plugins/agy-harness/tests/test_harness.py
python3 plugins/agy-harness/tests/redline_evals.py --bench
python3 plugins/context-mode/tests/test_context_mode_hook.py
python3 plugins/skill-guard/tests/test_skill_guard.py
```

---

## Security & License

- See [SECURITY.md](./SECURITY.md) for the threat model and vulnerability disclosure process.
- Licensed under the [MIT License](./LICENSE).
- `plugins/context-mode/` wraps upstream [`mksglu/context-mode`](https://github.com/mksglu/context-mode) (subject to its upstream license).
