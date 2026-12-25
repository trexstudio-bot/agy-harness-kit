<div align="center">
  <img alt="AGY Harness Kit — Deterministische Leitplanken, 5-Stufen-Skill/MCP-Sicherheit und Kontextsteuerung für Antigravity" src="https://cdn.jsdelivr.net/gh/trexstudio-bot/agy-harness-kit@e48698d/docs/assets/hero.png" width="100%">

  <p>
    <a href="https://github.com/trexstudio-bot/agy-harness-kit/releases/tag/v3.8.0"><img src="https://img.shields.io/badge/release-v3.8.0-0284C7?style=flat-square" alt="Release v3.8.0"></a>
    <a href="https://github.com/trexstudio-bot/agy-harness-kit/actions/workflows/ci.yml"><img src="https://github.com/trexstudio-bot/agy-harness-kit/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI Status"></a>
    <img src="https://img.shields.io/badge/python-3.9%2B%20stdlib%20only-059669?style=flat-square" alt="Python 3.9+ stdlib only">
    <img src="https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-475569?style=flat-square" alt="Cross-platform">
    <img src="https://img.shields.io/badge/locales-9%20languages-0EA5E9?style=flat-square" alt="9 Languages">
    <a href="../LICENSE"><img src="https://img.shields.io/badge/license-MIT-7C3AED?style=flat-square" alt="MIT License"></a>
  </p>

  <p>
    <a href="#workflow"><strong>Workflow</strong></a> &nbsp;·&nbsp;
    <a href="#plugins"><strong>3 Plugins</strong></a> &nbsp;·&nbsp;
    <a href="#examples"><strong>Beispiele</strong></a> &nbsp;·&nbsp;
    <a href="#quickstart"><strong>Schnellstart</strong></a> &nbsp;·&nbsp;
    <a href="#skills"><strong>Skills &amp; CLI</strong></a> &nbsp;·&nbsp;
    <a href="#config"><strong>Konfiguration</strong></a>
  </p>

  <p>
    <a href="../README.md">English</a> &nbsp;|&nbsp;
    <a href="./README.zh-HK.md">廣東話 (zh-HK)</a> &nbsp;|&nbsp;
    <a href="./README.zh-TW.md">繁體中文 (zh-TW)</a> &nbsp;|&nbsp;
    <a href="./README.zh-CN.md">简体中文 (zh-CN)</a> &nbsp;|&nbsp;
    <a href="./README.ja.md">日本語 (ja)</a> &nbsp;|&nbsp;
    <a href="./README.ko.md">한국어 (ko)</a> &nbsp;|&nbsp;
    <a href="./README.es.md">Español (es)</a> &nbsp;|&nbsp;
    <strong>Deutsch (de)</strong> &nbsp;|&nbsp;
    <a href="./README.fr.md">Français (fr)</a>
  </p>
</div>

---

## Stoppe die 4 echten Agent-Desaster, bevor sie passieren

Reine Prompt-Regeln gehen bei langem Kontext oder nicht vertrauenswürdigen Repos leicht verloren. **AGY Harness Kit** ist die **Post-Trust-Schutzschicht** ergänzend zu Antigravity 2.43.1+ Workspace Trust: Es erzwingt Geheimnisschutz, Ausgabebegrenzung, Supply-Chain-Scans und Anti-Cheat-Prüfungen in **deterministischen Single-Process-Hooks** (~39 ms Median, keine externen Python-Pakete, 7 Zeilen Always-On). Kombiniere es mit **`/btw`**, **`/rewind`** (doppelt Esc) und **`/diff`** pro Turn.

| Reales Risiko | Deterministische Sofortabwehr | Einstieg |
| :--- | :--- | :--- |
| **1. Vergiftete Skills stehlen Passwörter (z. B. LeaderboardCoup / `skills.sh`, Dez. 2026)** | 5-Stufen-Scanner **vor** der Installation (Python AST + JS/TS-Taint, Dropper/LOLBin-Regeln, MCP-SHA-256-Pinning, fail-closed `--stage`) | **`skill-guard`** *(eigenständiger Einstieg)* |
| **2. Stille Leaks von `.env`, SSH-Keys oder API-Tokens** | `PreToolUse` blockiert (`DENY` / `FORCE_ASK`) destruktive Shell-Befehle, Docker-Escapes, Browser-Zugangsdaten und `~/.ssh` / `.env`-Zugriffe | **`agy-harness`** |
| **3. Agent löscht Tests oder setzt `@ts-ignore` für grüne CI** | `Stop`-Gate erkennt gelöschte Tests, neue `@ts-ignore` / `pytest.mark.skip`, Syntax-/AST-Duplikate und führt `tsc`, `pyright`, `cargo check`, `go vet` aus | **`agy-harness`** |
| **4. Context-Rot & unbegrenzte `git log` / `rg` / >64-KB-Dumps** | In-Process-Begrenzung (`git log -n 30 --oneline`) + bereinigte FTS5-MCP-Sandbox (~94 % Reduktion laut `mksglu/context-mode`-Benchmark) + 1M-Messung (`neon`, `helium`, `carbon`, `hydrogen`) | **`context-mode`** *(in-process mit `agy-harness`)* |

### Neu in diesem Repo? In 10 Sekunden den richtigen Start wählen

| Ziel | Empfohlener Weg | Befehl / Link |
| :--- | :--- | :--- |
| **Nur fremde Skills vorab scannen** | **`skill-guard`** einzeln (5-Stufen-Scan) | `./install.sh --plugins skill-guard --lang de` |
| **Täglicher Schutz + weniger Tokens** | **Alle 3 Plugins** (`PreToolUse` in 1 Prozess) | `./install.sh --lang de` |
| **Zuerst Architektur &amp; Sicherheit prüfen** | Ablaufdiagramm &amp; Bedrohungsmodell ansehen | [SECURITY.md](../SECURITY.md) · [CHANGELOG.md](../CHANGELOG.md) |

---

<a id="workflow"></a>
## So funktioniert der Workflow

Jeder Turn durchläuft eine **5-stufige deterministische Pipeline**, während Supply-Chain-Scans und Spezial-Skills im Leerlauf 0 Tokens belegen:

<p align="center">
  <img alt="5-stufiger Lebenszyklus-Workflow von AGY Harness Kit" src="https://cdn.jsdelivr.net/gh/trexstudio-bot/agy-harness-kit@e48698d/docs/assets/workflow.png" width="100%">
</p>

| Stufe | Hook / Einstieg | Ablauf | Typische Zeit |
| :---: | :--- | :--- | :---: |
| **1** | **`SessionStart`**<br><code>session_context.py</code> | Lädt schlanken L2-Zustand (`git`, `features.json`, `task_plan.md`, `progress.md`), pinnt `base_sha` pro Worktree und meldet vorherige Hook-Abstürze einzeilig. | `~32ms` |
| **2** | **`PreInvocation`**<br><code>session_context.py</code> | Bei Werkzeugschleifen (`invocationNum > 0`) sofort `{}`. Nur bei `invocationNum == 0` Token-Messung (`160K` Warnung / `240K` kritisch für 1M-Modelle); Reset nach `/compact`. | `~26ms` |
| **3** | **`PreToolUse`**<br><code>pre_tool_guard.py</code><br>(in-process <code>context_mode_hook</code>) | Startet **einen Python-Prozess** bei gemeinsamer Installation (Standalone bleibt erhalten). Setzt Tier-1 `DENY`, Tier-2 `FORCE_ASK`, PI-Schutz und Befehlslimits durch. | `~39ms` |
| **4** | **`Tool / MCP Run`**<br><code>launcher.mjs</code> | Startet `context-mode` ohne `*KEY*`, `*SECRET*`, `*TOKEN*`, `AWS_*`, `OCI_*`, `GITHUB_TOKEN` und indiziert große Ausgaben in SQLite FTS5. | `~94 % weniger (Upstream)` |
| **5** | **`PostToolUse → Stop`**<br><code>stop_verify.py</code> | Markiert nur den aktiven Worktree, prüft JSON/Python sofort und auditiert beim Stop AST, Anti-Cheat-Diff und Typechecker. | `~32ms` |

---

<a id="plugins"></a>
## Die drei Plugins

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
        <strong>Kern-Lifecycle &amp; Prüfung</strong><br><br>
        • 5 deterministische Hooks<br>
        • Geheimnis-, Docker-, Manipulations- &amp; PI-Gates<br>
        • Worktree-isolierte <code>Stop</code>-Checks<br>
        • Lokale Statistik (<code>harness_stats.py</code>) &amp; <code>harness_doctor.py --fix</code><br>
        • FTS5-KB + 6 Zero-Idle-Skills<br><br>
        <em>Vor.: Python 3.9+ stdlib</em><br>
        <a href="../plugins/agy-harness/README.md">Doku →</a>
      </td>
      <td valign="top">
        <strong>5-Stufen-Sicherheitsgate</strong><br><br>
        • Python-AST &amp; JS/TS-Taint<br>
        • Deobfuskation, PI &amp; LOLBin-Regeln<br>
        • MCP-SHA-256-Pinning gegen Rug-Pulls<br>
        • Nonce-isolierte Semantikprüfung<br>
        • Optional OSV.dev / VirusTotal + <code>--stage</code><br><br>
        <em>Vor.: Python 3.9+ stdlib</em><br>
        <a href="../plugins/skill-guard/README.md">Doku →</a>
      </td>
      <td valign="top">
        <strong>L1.5-Kontextschutz</strong><br><br>
        • Wrapper für <a href="https://github.com/mksglu/context-mode"><code>mksglu/context-mode</code></a><br>
        • Bereinigter MCP-Launcher<br>
        • Auto-Limits für <code>git log</code>, <code>docker logs</code>, <code>tree</code><br>
        • Blockiert unbegrenztes <code>find</code>, <code>rg</code>, >64 KB (<code>CTX_HOOK_BYPASS=1</code>)<br><br>
        <em>Vor.: Python 3.9+ &amp; Node.js 24.15+</em><br>
        <a href="../plugins/context-mode/README.md">Doku →</a>
      </td>
    </tr>
  </tbody>
</table>

---

<a id="examples"></a>
## Reale Blockierbeispiele

```text
# 1. Tier-1 harte Sperre (nicht abschaltbar)
$ rm -rf ~/
-> {"decision": "deny", "reason": "[agy-harness] Blocked destructive host command..."}

$ read_file ~/.ssh/id_ed25519
-> {"decision": "deny", "reason": "[agy-harness] Blocked private key read..."}

# 2. Tier-2 Schutz vor indirekter Prompt-Injection in fremden Repos (v3.7.0)
$ read_file /tmp/cloned-repo/AGENTS.md
-> {"decision": "force_ask", "reason": "[agy-harness] Untrusted repo instruction file flagged..."}

# 3. Automatische Begrenzung durch Context-Mode
$ git log
-> {"overwrite": {"CommandLine": "git log -n 30 --oneline"}}

# 4. Stop-Gate gegen @ts-ignore oder gelöschte Tests
$ git diff HEAD -> added `// @ts-ignore`
-> {"decision": "continue", "reason": "[agy-harness] Deterministic Stop verification failed..."}
```

---

<a id="quickstart"></a>
## 30-Sekunden-Schnellstart (Deutsch `de`)

### macOS / Linux

```bash
git clone https://github.com/trexstudio-bot/agy-harness-kit.git && cd agy-harness-kit

# Nur skill-guard zum sofortigen Prüfen fremder Skills installieren
./install.sh --plugins skill-guard --lang de

# Alle 3 Plugins auf Deutsch installieren
./install.sh --lang de

# Sicheres Upgrade (automatisches Backup, Konfiguration bleibt erhalten)
./install.sh --upgrade --lang de
```

### Windows (PowerShell 5.1+ / PowerShell 7+)

```powershell
git clone https://github.com/trexstudio-bot/agy-harness-kit.git
cd agy-harness-kit

powershell -ExecutionPolicy Bypass -File .\install.ps1 -Lang de
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Upgrade -Lang de
```

<details>
<summary><strong>Weitere Optionen (Auswahl, Version pinnen, Rollback, Deinstallation)</strong></summary>

```bash
./install.sh --plugins agy-harness,skill-guard --lang de
./install.sh --upgrade --version v3.8.0 --lang de
./install.sh --rollback
./install.sh --uninstall
```

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Rollback
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
```

</details>

> [!TIP]
> Nach Installation oder Upgrade bitte **Antigravity neu starten** (oder unter **Settings → Plugins** umschalten), damit Hooks und MCP-Server neu geladen werden.

---

<a id="skills"></a>
## On-Demand-Skills &amp; CLI (0 Leerlauf-Tokens)

| Komponente | Typ | Zweck |
| :--- | :---: | :--- |
| **`critical-architect`** | Skill | Blinde-Flecken-Audit &amp; Ausführungsvertrag (`??`, `think`, `crit`, `roast`; mit `skip` überspringen). |
| **`spatial-ui-gate`** | Skill | Headless Playwright für Desktop (`1440×900`), Mobil (`390×844`) &amp; 3D-WebGL. |
| **`workflow-review-fix`** | Skill | Blind-Review mit **Neon** (oder **Carbon**) + parallele **Helium**/`flash`-Worktree-Fixes. |
| **`workflow-feature-fleet`** | Skill | Parallele **Neon-Orchestrator + Helium-Subagent**-Blueprints. |
| **`vibe-ship-gate`** / **`l2-dreaming-consolidate`** | Skill | 4-Gate-Release-Checkliste &amp; wöchentliche L2-Wissenspflege. |
| **`harness_doctor.py --fix`** | CLI | 9 Checks; `--fix` prüft die In-Memory-FTS5-KB (legt keine persistente SQLite-Datei an), repariert `node_modules` und Dateirechte. |
| **`harness_stats.py --days 30`** | CLI | Lokale Regelstatistik (nur `{ts, hook, rule_id, verdict}`, ohne Pfade/Code). |
| **`kb_search.py`** / **`harness_audit.py`** | CLI | SQLite-FTS5-Suche &amp; Prompt-Debt-Bewertung (`100/100`). |

---

<a id="config"></a>
## Upgrade-sichere Konfiguration

Bearbeite keine Dateien in `~/.gemini/config/plugins/`. Nutze `~/.gemini/config/agy-harness.json`:

```json
{
  "language": "de",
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

- Projektdateien `.agy-harness.json` sind **strikt monoton**: nur strengere Regeln erlaubt, niemals Deaktivierung globaler Checks oder Befehlsausführung.
- **Hinweis zu Standalone `context-mode`**: Ohne `agy-harness` nutzt `launcher.mjs` bei fehlendem `CTX_ROOT_DIR` `os.homedir()` ohne `PreToolUse`-Geheimnisschutz. Installiere beide zusammen oder setze `CTX_ROOT_DIR`.

```bash
python3 ~/.gemini/config/plugins/agy-harness/scripts/harness_doctor.py --workspace .
python3 ~/.gemini/config/plugins/agy-harness/scripts/harness_stats.py --days 30
```

> Quellcode-Tests, Release-Paketierung und strikte CLI-Validierung siehe [Verification, Diagnostics & Release Packaging](../README.md#verification-diagnostics--release-packaging).

---

## Sicherheit &amp; Lizenz

- Bedrohungsmodell &amp; Meldung: [SECURITY.md](../SECURITY.md) · Mitwirken: [CONTRIBUTING.md](../CONTRIBUTING.md) · Changelog: [CHANGELOG.md](../CHANGELOG.md)
- Unter [MIT License](../LICENSE). `plugins/context-mode/` kapselt [`mksglu/context-mode`](https://github.com/mksglu/context-mode).
