<div align="center">
  <img alt="AGY Harness Kit — Protecciones deterministas, seguridad Skill/MCP en 5 capas y control de contexto para Antigravity" src="https://cdn.jsdelivr.net/gh/trexstudio-bot/agy-harness-kit@e48698d/docs/assets/hero.png" width="100%">

  <p>
    <a href="https://github.com/trexstudio-bot/agy-harness-kit/releases/tag/v3.8.0"><img src="https://img.shields.io/badge/release-v3.8.0-0284C7?style=flat-square" alt="Release v3.8.0"></a>
    <a href="https://github.com/trexstudio-bot/agy-harness-kit/actions/workflows/ci.yml"><img src="https://github.com/trexstudio-bot/agy-harness-kit/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI Status"></a>
    <img src="https://img.shields.io/badge/python-3.9%2B%20stdlib%20only-059669?style=flat-square" alt="Python 3.9+ stdlib only">
    <img src="https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-475569?style=flat-square" alt="Cross-platform">
    <img src="https://img.shields.io/badge/locales-9%20languages-0EA5E9?style=flat-square" alt="9 Languages">
    <a href="../LICENSE"><img src="https://img.shields.io/badge/license-MIT-7C3AED?style=flat-square" alt="MIT License"></a>
  </p>

  <p>
    <a href="#workflow"><strong>Flujo</strong></a> &nbsp;·&nbsp;
    <a href="#plugins"><strong>3 plugins</strong></a> &nbsp;·&nbsp;
    <a href="#examples"><strong>Ejemplos</strong></a> &nbsp;·&nbsp;
    <a href="#quickstart"><strong>Inicio rápido</strong></a> &nbsp;·&nbsp;
    <a href="#skills"><strong>Skills y CLI</strong></a> &nbsp;·&nbsp;
    <a href="#config"><strong>Configuración</strong></a>
  </p>

  <p>
    <a href="../README.md">English</a> &nbsp;|&nbsp;
    <a href="./README.zh-HK.md">廣東話 (zh-HK)</a> &nbsp;|&nbsp;
    <a href="./README.zh-TW.md">繁體中文 (zh-TW)</a> &nbsp;|&nbsp;
    <a href="./README.zh-CN.md">简体中文 (zh-CN)</a> &nbsp;|&nbsp;
    <a href="./README.ja.md">日本語 (ja)</a> &nbsp;|&nbsp;
    <a href="./README.ko.md">한국어 (ko)</a> &nbsp;|&nbsp;
    <strong>Español (es)</strong> &nbsp;|&nbsp;
    <a href="./README.de.md">Deutsch (de)</a> &nbsp;|&nbsp;
    <a href="./README.fr.md">Français (fr)</a>
  </p>
</div>

---

## Detén los 4 desastres reales de agentes antes de que ocurran

Las instrucciones en prompt se olvidan bajo contexto largo o archivos no confiables. **AGY Harness Kit** es la **capa de defensa post-confianza** que complementa el Workspace Trust nativo de Antigravity 2.43.1+: aplica bloqueo de secretos, control de salida, escaneo de cadena de suministro y verificación antitrampas en **hooks deterministas de proceso único** (~39 ms de mediana, cero dependencias externas de Python, 7 líneas siempre activas). Combínalo con **`/btw`**, **`/rewind`** (doble Esc) y **`/diff`** por turno.

| Riesgo real | Defensa determinista inmediata | Punto de entrada |
| :--- | :--- | :--- |
| **1. Skills maliciosas que roban contraseñas (ej. LeaderboardCoup / `skills.sh`, dic. 2026)** | Escáner de 5 capas **antes** de instalar (Python AST + taint JS/TS, reglas dropper/LOLBin, pinning SHA-256 de MCP y `--stage` fail-closed) | **`skill-guard`** *(entrada independiente sin fricción)* |
| **2. Fugas silenciosas de `.env`, claves SSH o tokens API** | `PreToolUse` aplica `DENY` / `FORCE_ASK` antes de ejecutar shell destructivo, escapes de Docker, almacenes de navegador y lecturas de `~/.ssh` / `.env` | **`agy-harness`** |
| **3. Agentes que borran tests o añaden `@ts-ignore` para fingir verde** | La puerta `Stop` detecta tests borrados, nuevos `@ts-ignore` / `pytest.mark.skip`, duplicados AST/sintaxis y ejecuta `tsc`, `pyright`, `cargo check`, `go vet` | **`agy-harness`** |
| **4. Degradación de contexto y volcados de `git log` / `rg` / >64 KB** | Acotado automático en el mismo proceso (`git log -n 30 --oneline`) + sandbox MCP FTS5 sin secretos (~94% de recorte según benchmark de `mksglu/context-mode`) + medición 1M (`neon`, `helium`, `carbon`, `hydrogen`) | **`context-mode`** *(en proceso con `agy-harness`)* |

### ¿Primera vez en este repo? Elige tu ruta en 10 segundos

| Objetivo | Ruta recomendada | Comando / enlace |
| :--- | :--- | :--- |
| **Solo escanear skills de terceros** | **`skill-guard`** independiente (5 capas) | `./install.sh --plugins skill-guard --lang es` |
| **Seguridad diaria + ahorro de tokens** | **Los 3 plugins** (`PreToolUse` en 1 proceso) | `./install.sh --lang es` |
| **Evaluar arquitectura y seguridad primero** | Revisa el flujo de 5 etapas y el modelo | [SECURITY.md](../SECURITY.md) · [CHANGELOG.md](../CHANGELOG.md) |

---

<a id="workflow"></a>
## Cómo funciona el flujo de trabajo

Cada turno atraviesa una **tubería determinista de 5 etapas**, mientras los escaneos y skills especializadas permanecen en 0 tokens hasta que se necesitan:

<p align="center">
  <img alt="Flujo de ciclo de vida de 5 etapas de AGY Harness Kit" src="https://cdn.jsdelivr.net/gh/trexstudio-bot/agy-harness-kit@e48698d/docs/assets/workflow.png" width="100%">
</p>

| Etapa | Hook / entrada | Qué ocurre | Coste típico |
| :---: | :--- | :--- | :---: |
| **1** | **`SessionStart`**<br><code>session_context.py</code> | Hidrata el estado L2 (`git`, `features.json`, `task_plan.md`, `progress.md`), fija `base_sha` por worktree y avisa en una línea si un hook falló antes. | `~32ms` |
| **2** | **`PreInvocation`**<br><code>session_context.py</code> | En bucles intermedios (`invocationNum > 0`) devuelve `{}`. Solo en `invocationNum == 0` mide tokens reales (`160K` aviso / `240K` crítico en modelos 1M) y se reinicia tras `/compact`. | `~26ms` |
| **3** | **`PreToolUse`**<br><code>pre_tool_guard.py</code><br>(<code>context_mode_hook</code> en proceso) | Ejecuta **un solo proceso Python** cuando ambos plugins están instalados (el modo independiente sigue intacto). Aplica Tier-1 `DENY`, Tier-2 `FORCE_ASK`, defensa PI indirecta y acotado de comandos. | `~39ms` |
| **4** | **`Tool / MCP Run`**<br><code>launcher.mjs</code> | Lanza `context-mode` sin variables `*KEY*`, `*SECRET*`, `*TOKEN*`, `AWS_*`, `OCI_*`, `GITHUB_TOKEN`, indexando salidas grandes en SQLite FTS5. | `~94% menos (upstream)` |
| **5** | **`PostToolUse → Stop`**<br><code>stop_verify.py</code> | Marca solo el worktree activo, valida JSON/Python al instante y al cerrar audita AST, diff antitrampas y typecheckers (`tsc`, `pyright`, `cargo check`, `go vet`). | `~32ms` |

---

<a id="plugins"></a>
## Los tres plugins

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
        <strong>Ciclo de vida y verificación</strong><br><br>
        • 5 hooks deterministas<br>
        • Bloqueo de secretos, Docker, antimanipulación y PI<br>
        • Verificación <code>Stop</code> por worktree<br>
        • Telemetría local (<code>harness_stats.py</code>) y <code>harness_doctor.py --fix</code><br>
        • KB FTS5 + 6 skills de 0 tokens inactivos<br><br>
        <em>Req.: Python 3.9+ stdlib</em><br>
        <a href="../plugins/agy-harness/README.md">Documentación →</a>
      </td>
      <td valign="top">
        <strong>Puerta de seguridad en 5 capas</strong><br><br>
        • AST Python y taint JS/TS<br>
        • Desofuscación, PI y reglas LOLBin<br>
        • Pinning SHA-256 de MCP contra rug-pulls<br>
        • Auditoría semántica aislada con nonce<br>
        • OSV.dev / VirusTotal opcional + <code>--stage</code><br><br>
        <em>Req.: Python 3.9+ stdlib</em><br>
        <a href="../plugins/skill-guard/README.md">Documentación →</a>
      </td>
      <td valign="top">
        <strong>Protección de contexto L1.5</strong><br><br>
        • Envoltorio sobre <a href="https://github.com/mksglu/context-mode"><code>mksglu/context-mode</code></a><br>
        • Lanzador MCP sin secretos<br>
        • Límite automático para <code>git log</code>, <code>docker logs</code>, <code>tree</code><br>
        • Bloquea <code>find</code>, <code>rg</code> y lecturas >64 KB (<code>CTX_HOOK_BYPASS=1</code>)<br><br>
        <em>Req.: Python 3.9+ y Node.js 24.15+</em><br>
        <a href="../plugins/context-mode/README.md">Documentación →</a>
      </td>
    </tr>
  </tbody>
</table>

---

<a id="examples"></a>
## Intercepciones reales

```text
# 1. Bloqueo duro Tier-1 (no desactivable)
$ rm -rf ~/
-> {"decision": "deny", "reason": "[agy-harness] Blocked destructive host command..."}

$ read_file ~/.ssh/id_ed25519
-> {"decision": "deny", "reason": "[agy-harness] Blocked private key read..."}

# 2. Protección Tier-2 contra inyección indirecta en repos no confiables (v3.7.0)
$ read_file /tmp/cloned-repo/AGENTS.md
-> {"decision": "force_ask", "reason": "[agy-harness] Untrusted repo instruction file flagged..."}

# 3. Acotado automático de Context-Mode
$ git log
-> {"overwrite": {"CommandLine": "git log -n 30 --oneline"}}

# 4. Puerta Stop antitrampas (@ts-ignore o tests eliminados)
$ git diff HEAD -> added `// @ts-ignore`
-> {"decision": "continue", "reason": "[agy-harness] Deterministic Stop verification failed..."}
```

---

<a id="quickstart"></a>
## Inicio rápido en 30 segundos (Español `es`)

### macOS / Linux

```bash
git clone https://github.com/trexstudio-bot/agy-harness-kit.git && cd agy-harness-kit

# Empieza solo con skill-guard (escanea skills de terceros antes de instalar)
./install.sh --plugins skill-guard --lang es

# O instala los 3 plugins en español
./install.sh --lang es

# Actualización segura (copia de seguridad automática y conservación de configuración)
./install.sh --upgrade --lang es
```

### Windows (PowerShell 5.1+ / PowerShell 7+)

```powershell
git clone https://github.com/trexstudio-bot/agy-harness-kit.git
cd agy-harness-kit

powershell -ExecutionPolicy Bypass -File .\install.ps1 -Lang es
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Upgrade -Lang es
```

<details>
<summary><strong>Más opciones (selección de plugins, versión fija, reversión, desinstalación)</strong></summary>

```bash
./install.sh --plugins agy-harness,skill-guard --lang es
./install.sh --upgrade --version v3.8.0 --lang es
./install.sh --rollback
./install.sh --uninstall
```

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Rollback
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
```

</details>

> [!TIP]
> Tras instalar o actualizar, **reinicia Antigravity** (o activa/desactiva el plugin en **Settings → Plugins**) para recargar hooks y servidores MCP.

---

<a id="skills"></a>
## Skills y utilidades bajo demanda (0 tokens inactivos)

| Componente | Tipo | Propósito |
| :--- | :---: | :--- |
| **`critical-architect`** | Skill | Auditoría de puntos ciegos y síntesis de contrato (`??`, `think`, `crit`, `roast`; omitir con `skip`). |
| **`spatial-ui-gate`** | Skill | Verificación Playwright headless en escritorio (`1440×900`), móvil (`390×844`) y 3D WebGL. |
| **`workflow-review-fix`** | Skill | Revisión ciega con **Neon** (o **Carbon**) + corrección paralela en worktrees con **Helium**/`flash`. |
| **`workflow-feature-fleet`** | Skill | Plantillas paralelas **Neon Orquestador + subagentes Helium**. |
| **`vibe-ship-gate`** / **`l2-dreaming-consolidate`** | Skill | Lista de 4 puertas antes de lanzar y consolidación semanal de memoria L2. |
| **`harness_doctor.py --fix`** | CLI | 9 comprobaciones; `--fix` verifica el KB FTS5 en memoria (sin persistir archivo SQLite), repara `node_modules` y permisos. |
| **`harness_stats.py --days 30`** | CLI | Estadísticas locales (solo `{ts, hook, rule_id, verdict}`, sin rutas ni código). |
| **`kb_search.py`** / **`harness_audit.py`** | CLI | Búsqueda SQLite FTS5 y puntuación de deuda de prompts (`100/100`). |

---

<a id="config"></a>
## Configuración segura para actualizaciones

No edites archivos dentro de `~/.gemini/config/plugins/`. Usa `~/.gemini/config/agy-harness.json`:

```json
{
  "language": "es",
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

- `.agy-harness.json` de proyecto es estrictamente **monotónico**: solo puede añadir restricciones, nunca desactivar protecciones globales ni ejecutar comandos.
- **Aviso sobre `context-mode` independiente**: sin `agy-harness`, `launcher.mjs` cae a `os.homedir()` si falta `CTX_ROOT_DIR` y no aplica los bloqueos de secretos `PreToolUse`. Instala ambos o fija `CTX_ROOT_DIR`.

```bash
python3 ~/.gemini/config/plugins/agy-harness/scripts/harness_doctor.py --workspace .
python3 ~/.gemini/config/plugins/agy-harness/scripts/harness_stats.py --days 30
```

> Para pruebas desde código fuente, empaquetado de releases y validación estricta, consulta [Verification, Diagnostics & Release Packaging](../README.md#verification-diagnostics--release-packaging).

---

## Seguridad y licencia

- Modelo de amenazas y reportes: [SECURITY.md](../SECURITY.md) · Contribuir: [CONTRIBUTING.md](../CONTRIBUTING.md) · Cambios: [CHANGELOG.md](../CHANGELOG.md)
- Bajo [MIT License](../LICENSE). `plugins/context-mode/` envuelve [`mksglu/context-mode`](https://github.com/mksglu/context-mode).
