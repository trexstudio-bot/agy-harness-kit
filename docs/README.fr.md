<div align="center">
  <img alt="AGY Harness Kit — Garde-fous déterministes, sécurité Skill/MCP en 5 couches et contrôle du contexte pour Antigravity" src="https://cdn.jsdelivr.net/gh/trexstudio-bot/agy-harness-kit@e48698d/docs/assets/hero.png" width="100%">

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
    <a href="#plugins"><strong>3 plugins</strong></a> &nbsp;·&nbsp;
    <a href="#examples"><strong>Exemples</strong></a> &nbsp;·&nbsp;
    <a href="#quickstart"><strong>Démarrage rapide</strong></a> &nbsp;·&nbsp;
    <a href="#skills"><strong>Skills &amp; CLI</strong></a> &nbsp;·&nbsp;
    <a href="#config"><strong>Configuration</strong></a>
  </p>

  <p>
    <a href="../README.md">English</a> &nbsp;|&nbsp;
    <a href="./README.zh-HK.md">廣東話 (zh-HK)</a> &nbsp;|&nbsp;
    <a href="./README.zh-TW.md">繁體中文 (zh-TW)</a> &nbsp;|&nbsp;
    <a href="./README.zh-CN.md">简体中文 (zh-CN)</a> &nbsp;|&nbsp;
    <a href="./README.ja.md">日本語 (ja)</a> &nbsp;|&nbsp;
    <a href="./README.ko.md">한국어 (ko)</a> &nbsp;|&nbsp;
    <a href="./README.es.md">Español (es)</a> &nbsp;|&nbsp;
    <a href="./README.de.md">Deutsch (de)</a> &nbsp;|&nbsp;
    <strong>Français (fr)</strong>
  </p>
</div>

---

## Stoppe les 4 vraies catastrophes d’agents avant qu’elles n’arrivent

Les simples règles en prompt s’oublient vite sur un long contexte ou des dépôts non fiables. **AGY Harness Kit** est la **couche de défense post-confiance** qui complète le Workspace Trust natif d’Antigravity 2.43.1+ : blocage des secrets, limitation des sorties, analyse de chaîne d’approvisionnement et vérifications anti-triche via des **hooks déterministes en processus unique** (~39 ms médiane, zéro dépendance Python externe, 7 lignes toujours actives). À combiner avec **`/btw`**, **`/rewind`** (double Esc) et **`/diff`** à chaque tour.

| Risque réel | Défense déterministe immédiate | Point d’entrée |
| :--- | :--- | :--- |
| **1. Skills piégées volant les mots de passe (ex. LeaderboardCoup / `skills.sh`, déc. 2026)** | Scanner 5 couches **avant** installation (AST Python + taint JS/TS, règles dropper/LOLBin, pinning SHA-256 MCP et `--stage` fail-closed) | **`skill-guard`** *(entrée autonome sans friction)* |
| **2. Fuites silencieuses de `.env`, clés SSH ou jetons API** | `PreToolUse` applique `DENY` / `FORCE_ASK` avant l’exécution de commandes destructrices, évasions Docker, identifiants navigateur et lectures `~/.ssh` / `.env` | **`agy-harness`** |
| **3. Tests supprimés ou `@ts-ignore` ajoutés pour simuler un vert** | La porte `Stop` repère tests supprimés, nouveaux `@ts-ignore` / `pytest.mark.skip`, doublons syntaxe/AST et lance `tsc`, `pyright`, `cargo check`, `go vet` | **`agy-harness`** |
| **4. Dégradation du contexte &amp; sorties `git log` / `rg` / >64 Ko** | Bornage automatique en processus (`git log -n 30 --oneline`) + sandbox MCP FTS5 nettoyée (~94 % de réduction selon le benchmark `mksglu/context-mode`) + suivi 1M (`neon`, `helium`, `carbon`, `hydrogen`) | **`context-mode`** *(in-process avec `agy-harness`)* |

### Nouveau sur ce dépôt ? Choisis ton point de départ en 10 secondes

| Objectif | Parcours recommandé | Commande / lien |
| :--- | :--- | :--- |
| **Scanner uniquement les skills tierces** | **`skill-guard`** seul (scan 5 couches) | `./install.sh --plugins skill-guard --lang fr` |
| **Protection complète + économie de tokens** | **Les 3 plugins** (`PreToolUse` en 1 processus) | `./install.sh --lang fr` |
| **Évaluer d’abord l’architecture et la sécurité** | Parcours le schéma 5 étapes et la menace | [SECURITY.md](../SECURITY.md) · [CHANGELOG.md](../CHANGELOG.md) |

---

<a id="workflow"></a>
## Fonctionnement du workflow

Chaque tour suit un **pipeline déterministe en 5 étapes**, tandis que les scans et skills spécialisées coûtent 0 token au repos :

<p align="center">
  <img alt="Pipeline en 5 étapes d'AGY Harness Kit" src="https://cdn.jsdelivr.net/gh/trexstudio-bot/agy-harness-kit@e48698d/docs/assets/workflow.png" width="100%">
</p>

| Étape | Hook / entrée | Ce qui se passe | Coût typique |
| :---: | :--- | :--- | :---: |
| **1** | **`SessionStart`**<br><code>session_context.py</code> | Charge un état L2 léger (`git`, `features.json`, `task_plan.md`, `progress.md`), fige `base_sha` par worktree et signale en une ligne un éventuel crash précédent. | `~32ms` |
| **2** | **`PreInvocation`**<br><code>session_context.py</code> | Renvoie `{}` sur les boucles d’outils (`invocationNum > 0`). Mesure les vrais tokens uniquement à `invocationNum == 0` (`160K` alerte / `240K` critique sur modèles 1M), réinitialisé par `/compact`. | `~26ms` |
| **3** | **`PreToolUse`**<br><code>pre_tool_guard.py</code><br>(<code>context_mode_hook</code> in-process) | Exécute **un seul processus Python** quand les deux plugins sont installés (mode autonome préservé). Applique Tier-1 `DENY`, Tier-2 `FORCE_ASK`, défense PI indirecte et bornage des commandes. | `~39ms` |
| **4** | **`Tool / MCP Run`**<br><code>launcher.mjs</code> | Lance `context-mode` sans `*KEY*`, `*SECRET*`, `*TOKEN*`, `AWS_*`, `OCI_*`, `GITHUB_TOKEN`, en indexant les gros logs dans SQLite FTS5. | `~94 % réduits (amont)` |
| **5** | **`PostToolUse → Stop`**<br><code>stop_verify.py</code> | Marque uniquement le worktree actif, vérifie JSON/Python immédiatement puis contrôle AST, diff anti-triche et typecheckers à l’arrêt. | `~32ms` |

---

<a id="plugins"></a>
## Les trois plugins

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
        <strong>Cycle de vie &amp; vérification</strong><br><br>
        • 5 hooks déterministes<br>
        • Secrets, Docker, anti-altération &amp; PI<br>
        • Contrôles <code>Stop</code> isolés par worktree<br>
        • Stats locales (<code>harness_stats.py</code>) &amp; <code>harness_doctor.py --fix</code><br>
        • KB FTS5 + 6 skills 0 token<br><br>
        <em>Req. : Python 3.9+ stdlib</em><br>
        <a href="../plugins/agy-harness/README.md">Documentation →</a>
      </td>
      <td valign="top">
        <strong>Portail sécurité 5 couches</strong><br><br>
        • AST Python &amp; taint JS/TS<br>
        • Désobfuscation, PI &amp; règles LOLBin<br>
        • Pinning SHA-256 MCP anti rug-pull<br>
        • Audit sémantique isolé par nonce<br>
        • OSV.dev / VirusTotal optionnel + <code>--stage</code><br><br>
        <em>Req. : Python 3.9+ stdlib</em><br>
        <a href="../plugins/skill-guard/README.md">Documentation →</a>
      </td>
      <td valign="top">
        <strong>Protection de contexte L1.5</strong><br><br>
        • Wrapper autour de <a href="https://github.com/mksglu/context-mode"><code>mksglu/context-mode</code></a><br>
        • Lanceur MCP sans secrets<br>
        • Bornage auto de <code>git log</code>, <code>docker logs</code>, <code>tree</code><br>
        • Bloque <code>find</code>, <code>rg</code>, lectures >64 Ko (<code>CTX_HOOK_BYPASS=1</code>)<br><br>
        <em>Req. : Python 3.9+ &amp; Node.js 24.15+</em><br>
        <a href="../plugins/context-mode/README.md">Documentation →</a>
      </td>
    </tr>
  </tbody>
</table>

---

<a id="examples"></a>
## Exemples réels d’interception

```text
# 1. Blocage strict Tier-1 (non désactivable)
$ rm -rf ~/
-> {"decision": "deny", "reason": "[agy-harness] Blocked destructive host command..."}

$ read_file ~/.ssh/id_ed25519
-> {"decision": "deny", "reason": "[agy-harness] Blocked private key read..."}

# 2. Défense Tier-2 contre injection indirecte en dépôt non fiable (v3.7.0)
$ read_file /tmp/cloned-repo/AGENTS.md
-> {"decision": "force_ask", "reason": "[agy-harness] Untrusted repo instruction file flagged..."}

# 3. Bornage automatique Context-Mode
$ git log
-> {"overwrite": {"CommandLine": "git log -n 30 --oneline"}}

# 4. Porte Stop anti-triche (@ts-ignore ou tests supprimés)
$ git diff HEAD -> added `// @ts-ignore`
-> {"decision": "continue", "reason": "[agy-harness] Deterministic Stop verification failed..."}
```

---

<a id="quickstart"></a>
## Démarrage rapide en 30 secondes (Français `fr`)

### macOS / Linux

```bash
git clone https://github.com/trexstudio-bot/agy-harness-kit.git && cd agy-harness-kit

# Commence avec skill-guard uniquement (analyse les skills tierces avant installation)
./install.sh --plugins skill-guard --lang fr

# Ou installe les 3 plugins en français
./install.sh --lang fr

# Mise à niveau sûre (sauvegarde auto et conservation de la configuration)
./install.sh --upgrade --lang fr
```

### Windows (PowerShell 5.1+ / PowerShell 7+)

```powershell
git clone https://github.com/trexstudio-bot/agy-harness-kit.git
cd agy-harness-kit

powershell -ExecutionPolicy Bypass -File .\install.ps1 -Lang fr
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Upgrade -Lang fr
```

<details>
<summary><strong>Plus d’options (sélection, version figée, restauration, désinstallation)</strong></summary>

```bash
./install.sh --plugins agy-harness,skill-guard --lang fr
./install.sh --upgrade --version v3.8.0 --lang fr
./install.sh --rollback
./install.sh --uninstall
```

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Rollback
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
```

</details>

> [!TIP]
> Après installation ou mise à jour, **redémarre Antigravity** (ou bascule le plugin dans **Settings → Plugins**) pour recharger les hooks et serveurs MCP.

---

<a id="skills"></a>
## Skills et outils à la demande (0 token au repos)

| Composant | Type | Rôle |
| :--- | :---: | :--- |
| **`critical-architect`** | Skill | Audit des angles morts et contrat d’exécution (`??`, `think`, `crit`, `roast` ; passer avec `skip`). |
| **`spatial-ui-gate`** | Skill | Vérification Playwright headless desktop (`1440×900`), mobile (`390×844`) et 3D WebGL. |
| **`workflow-review-fix`** | Skill | Revue à l’aveugle **Neon** (ou **Carbon**) + correctifs parallèles **Helium**/`flash` en worktrees. |
| **`workflow-feature-fleet`** | Skill | Modèles parallèles **Neon Orchestrateur + sous-agents Helium**. |
| **`vibe-ship-gate`** / **`l2-dreaming-consolidate`** | Skill | Checklist 4 portes avant mise en prod et consolidation mémoire L2 hebdomadaire. |
| **`harness_doctor.py --fix`** | CLI | 9 contrôles ; `--fix` vérifie la base FTS5 en mémoire (sans fichier SQLite persistant), répare `node_modules` et les permissions. |
| **`harness_stats.py --days 30`** | CLI | Statistiques locales (`{ts, hook, rule_id, verdict}` uniquement, sans chemins ni code). |
| **`kb_search.py`** / **`harness_audit.py`** | CLI | Recherche SQLite FTS5 et score de dette de prompt (`100/100`). |

---

<a id="config"></a>
## Configuration durable aux mises à jour

Ne modifie pas les fichiers de `~/.gemini/config/plugins/`. Utilise `~/.gemini/config/agy-harness.json` :

```json
{
  "language": "fr",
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

- Le fichier `.agy-harness.json` d’un projet est **strictement monotone** : il peut durcir les règles mais jamais désactiver la protection globale ni exécuter de commandes.
- **Note `context-mode` autonome** : sans `agy-harness`, `launcher.mjs` retombe sur `os.homedir()` si `CTX_ROOT_DIR` n’est pas défini et sans blocages secrets `PreToolUse`. Installe les deux ensemble ou fige `CTX_ROOT_DIR`.

```bash
python3 ~/.gemini/config/plugins/agy-harness/scripts/harness_doctor.py --workspace .
python3 ~/.gemini/config/plugins/agy-harness/scripts/harness_stats.py --days 30
```

> Pour les tests depuis les sources, l’empaquetage et la validation stricte CLI, voir [Verification, Diagnostics & Release Packaging](../README.md#verification-diagnostics--release-packaging).

---

## Sécurité et licence

- Modèle de menace &amp; signalement : [SECURITY.md](../SECURITY.md) · Contribuer : [CONTRIBUTING.md](../CONTRIBUTING.md) · Historique : [CHANGELOG.md](../CHANGELOG.md)
- Sous [MIT License](../LICENSE). `plugins/context-mode/` encapsule [`mksglu/context-mode`](https://github.com/mksglu/context-mode).
