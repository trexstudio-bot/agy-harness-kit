<div align="center">
  <img alt="AGY Harness Kit — Antigravity 确定性安全护栏、5 层 Skill/MCP 安全扫描与上下文节流套件" src="https://cdn.jsdelivr.net/gh/trexstudio-bot/agy-harness-kit@e48698d/docs/assets/hero.png" width="100%">

  <p>
    <a href="https://github.com/trexstudio-bot/agy-harness-kit/releases/tag/v3.8.0"><img src="https://img.shields.io/badge/release-v3.8.0-0284C7?style=flat-square" alt="Release v3.8.0"></a>
    <a href="https://github.com/trexstudio-bot/agy-harness-kit/actions/workflows/ci.yml"><img src="https://github.com/trexstudio-bot/agy-harness-kit/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI Status"></a>
    <img src="https://img.shields.io/badge/python-3.9%2B%20stdlib%20only-059669?style=flat-square" alt="Python 3.9+ stdlib only">
    <img src="https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-475569?style=flat-square" alt="Cross-platform">
    <img src="https://img.shields.io/badge/locales-9%20languages-0EA5E9?style=flat-square" alt="9 Languages">
    <a href="../LICENSE"><img src="https://img.shields.io/badge/license-MIT-7C3AED?style=flat-square" alt="MIT License"></a>
  </p>

  <p>
    <a href="#workflow"><strong>工作流程</strong></a> &nbsp;·&nbsp;
    <a href="#plugins"><strong>三大插件</strong></a> &nbsp;·&nbsp;
    <a href="#examples"><strong>实战拦截</strong></a> &nbsp;·&nbsp;
    <a href="#quickstart"><strong>30 秒快速安装</strong></a> &nbsp;·&nbsp;
    <a href="#skills"><strong>按需技能与工具</strong></a> &nbsp;·&nbsp;
    <a href="#config"><strong>升级安全配置</strong></a>
  </p>

  <p>
    <a href="../README.md">English</a> &nbsp;|&nbsp;
    <a href="./README.zh-HK.md">廣東話 (zh-HK)</a> &nbsp;|&nbsp;
    <a href="./README.zh-TW.md">繁體中文 (zh-TW)</a> &nbsp;|&nbsp;
    <strong>简体中文 (zh-CN)</strong> &nbsp;|&nbsp;
    <a href="./README.ja.md">日本語 (ja)</a> &nbsp;|&nbsp;
    <a href="./README.ko.md">한국어 (ko)</a> &nbsp;|&nbsp;
    <a href="./README.es.md">Español (es)</a> &nbsp;|&nbsp;
    <a href="./README.de.md">Deutsch (de)</a> &nbsp;|&nbsp;
    <a href="./README.fr.md">Français (fr)</a>
  </p>
</div>

---

## 在事故发生前拦住 4 大真实 AI Agent 灾难

仅靠提示词规则，在长对话或不可信内容面前很容易失效。**AGY Harness Kit** 是 Antigravity 2.43.1+ 原生 Workspace Trust（受限模式）之后的**信任后防线**：通过**单进程确定性生命周期 Hook**（中位耗时约 39 ms、零 Python 第三方依赖、常驻仅 7 行规则）强制执行机密拦截、输出节流、供应链扫描与反作弊验证。建议配合原生 **`/btw`**（不污染主上下文的旁路提问）、**`/rewind`**（双击 Esc 回滚）和逐轮 **`/diff`** 使用。

| 真实风险 | 即时确定性防御 | 推荐入口 |
| :--- | :--- | :--- |
| **1. 恶意 Skill 窃取密码（如 2026 年 12 月 LeaderboardCoup / `skills.sh`）** | 安装**前**运行 5 层扫描（Python AST + JS/TS 污点分析、dropper/LOLBin 规则、MCP SHA-256 固定、fail-closed `--stage`） | **`skill-guard`** *（零门槛独立入口）* |
| **2. `.env`、SSH 私钥或 API Token 悄悄泄露** | `PreToolUse` 硬性 `DENY` / `FORCE_ASK`，执行前阻断高危 shell、Docker 逃逸、浏览器凭据库及 `~/.ssh` / `.env` 读取 | **`agy-harness`** |
| **3. Agent 删除测试或添加 `@ts-ignore` 伪造通过** | `Stop` 门禁检测被删测试文件、新增 `@ts-ignore` / `pytest.mark.skip`、语法与 AST 重复，并执行 `tsc` / `pyright` / `cargo check` / `go vet` | **`agy-harness`** |
| **4. 上下文腐化与无上限 `git log` / `rg` / >64 KB 倾泻** | 单进程自动收敛命令（`git log -n 30 --oneline`）+ 环境变量脱敏 FTS5 MCP 沙盒（上游 `mksglu/context-mode` 基准测试报告削减约 94%）+ 1M 窗口计量（`neon`、`helium`、`carbon`、`hydrogen`） | **`context-mode`** *（与 `agy-harness` 同进程执行）* |

### 第一次访问本 Repo？10 秒选好起步路径

| 目标 | 推荐路径 | 命令 / 入口 |
| :--- | :--- | :--- |
| **只想先给第三方 Skill 扫毒** | 单装 **`skill-guard`**（5 层扫描防投毒） | `./install.sh --plugins skill-guard --lang zh-CN` |
| **日常防泄露＋反作弊＋省 Token** | 安装 **3 个插件**（单进程 `PreToolUse`） | `./install.sh --lang zh-CN` |
| **想先评估架构与安全模型** | 先看下方流程图与威胁模型 | [安全说明](../SECURITY.md) · [更新日志](../CHANGELOG.md) |

---

<a id="workflow"></a>
## 整体工作流程如何运作

每轮对话依次经过**5 阶段确定性流水线**，第三方供应链扫描与专项技能平时不占常驻 token，按需加载：

<p align="center">
  <img alt="AGY Harness Kit 5 阶段生命周期工作流程" src="https://cdn.jsdelivr.net/gh/trexstudio-bot/agy-harness-kit@e48698d/docs/assets/workflow.png" width="100%">
</p>

| 阶段 | Hook / 入口 | 执行内容 | 典型耗时 |
| :---: | :--- | :--- | :---: |
| **1** | **`SessionStart`**<br><code>session_context.py</code> | 精简加载 L2 状态（`git`、`features.json`、`task_plan.md`、`progress.md`），锁定 worktree 专属 `base_sha`；若上次 hook 异常，显示一行提醒。 | `~32ms` |
| **2** | **`PreInvocation`**<br><code>session_context.py</code> | 工具循环中途（`invocationNum > 0`）直接返回 `{}`；仅在 `invocationNum == 0` 统计真实 transcript token（1M 模型 `neon`/`helium`/`carbon`/`hydrogen` 为 `160K` 警告 / `240K` 临界），`/compact` 后自动重置。 | `~26ms` |
| **3** | **`PreToolUse`**<br><code>pre_tool_guard.py</code><br>（in-process <code>context_mode_hook</code>） | 三插件共存时仅启动**一个 Python 进程**（安装脚本自动停用重复的 `context-mode` hook，独立安装不受影响）。执行 Tier-1 `DENY`、Tier-2 `FORCE_ASK`、不可信仓库间接提示注入防护并自动截断冗余输出。 | `~39ms` |
| **4** | **`Tool / MCP Run`**<br><code>launcher.mjs</code> | 在脱敏子进程中运行 `context-mode`（剔除 `*KEY*`、`*SECRET*`、`*TOKEN*`、`AWS_*`、`OCI_*`、`GITHUB_TOKEN`），将大日志/文档写入 SQLite FTS5。 | `省 ~94%（上游）` |
| **5** | **`PostToolUse → Stop`**<br><code>stop_verify.py</code> | 仅将当前 worktree 标记为 dirty，即时校验 JSON/Python 语法；`Stop` 阶段执行 AST 重复、反作弊 diff（删测试／新增 `@ts-ignore` 或 `pytest.mark.skip`）及类型检查（`tsc`、`pyright`、`cargo check`、`go vet`）。 | `~32ms` |

---

<a id="plugins"></a>
## 三大插件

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
        <strong>核心生命周期与验证</strong><br><br>
        • 5 个确定性生命周期 Hook<br>
        • 机密、Docker、防篡改及不可信仓库注入门禁<br>
        • Worktree 隔离的防漂移与反作弊 <code>Stop</code> 检查<br>
        • 本地 4 字段统计（<code>harness_stats.py</code>）与 <code>harness_doctor.py --fix</code> 自愈<br>
        • FTS5 知识库 + 6 个零常驻技能<br><br>
        <em>依赖：Python 3.9+ 标准库</em><br>
        <a href="../plugins/agy-harness/README.md">插件文档 →</a>
      </td>
      <td valign="top">
        <strong>5 层安装前安全网关</strong><br><br>
        • Python AST 与 JS/TS 数据流污点分析<br>
        • 多视角反混淆、提示注入及 LOLBin 规则<br>
        • Live MCP SHA-256 固定防 rug-pull<br>
        • Nonce 隔离语义审计材料<br>
        • 可选 OSV.dev / VirusTotal + fail-closed <code>--stage</code><br><br>
        <em>依赖：Python 3.9+ 标准库</em><br>
        <a href="../plugins/skill-guard/README.md">插件文档 →</a>
      </td>
      <td valign="top">
        <strong>L1.5 上下文腐化防护</strong><br><br>
        • 封装上游 <a href="https://github.com/mksglu/context-mode"><code>mksglu/context-mode</code></a><br>
        • 脱敏 MCP 启动器（<code>launcher.mjs</code>）<br>
        • <code>PreToolUse</code> 自动收敛 <code>git log</code>、<code>docker logs</code>、<code>tree</code><br>
        • 拦截无上限 <code>find</code>、<code>rg</code>、>64 KB 读取（可用 <code>CTX_HOOK_BYPASS=1</code> 跳过）<br><br>
        <em>依赖：Python 3.9+ 与 Node.js 24.15+</em><br>
        <a href="../plugins/context-mode/README.md">插件文档 →</a>
      </td>
    </tr>
  </tbody>
</table>

---

<a id="examples"></a>
## 实战拦截示例

```text
# 1. Tier-1 硬性阻断（不可关闭，执行前直接拦截）
$ rm -rf ~/
-> {"decision": "deny", "reason": "[agy-harness] Blocked destructive host command..."}

$ read_file ~/.ssh/id_ed25519
-> {"decision": "deny", "reason": "[agy-harness] Blocked private key read..."}

# 2. Tier-2 不可信仓库间接提示注入防护 (v3.7.0)
$ read_file /tmp/cloned-repo/AGENTS.md   # 含隐藏 Unicode tag 或覆写指令
-> {"decision": "force_ask", "reason": "[agy-harness] Untrusted repo instruction file flagged..."}

# 3. Context-Mode 自动收敛输出（避免无效重试）
$ git log
-> {"overwrite": {"CommandLine": "git log -n 30 --oneline"}}

# 4. Stop 门禁反作弊（捕获删除测试或新增 @ts-ignore）
$ git diff HEAD -> added `// @ts-ignore`
-> {"decision": "continue", "reason": "[agy-harness] Deterministic Stop verification failed..."}
```

---

<a id="quickstart"></a>
## 30 秒快速安装（简体中文 `zh-CN`）

### macOS / Linux

```bash
git clone https://github.com/trexstudio-bot/agy-harness-kit.git && cd agy-harness-kit

# 零门槛先装 skill-guard（安装第三方 skill 前先扫描）
./install.sh --plugins skill-guard --lang zh-CN

# 安装全部 3 个插件并应用简体中文规则与提示信息
./install.sh --lang zh-CN

# 安全升级（自动备份旧版，保留 ~/.gemini/config/agy-harness.json）
./install.sh --upgrade --lang zh-CN
```

### Windows（PowerShell 5.1+ / PowerShell 7+）

```powershell
git clone https://github.com/trexstudio-bot/agy-harness-kit.git
cd agy-harness-kit

# 安装全部 3 个插件并应用简体中文（自动检测真实 Python 3）
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Lang zh-CN

# 安全升级并自动备份
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Upgrade -Lang zh-CN
```

<details>
<summary><strong>更多安装选项（自选插件、指定版本、回滚、卸载）</strong></summary>

```bash
./install.sh --plugins agy-harness,skill-guard --lang zh-CN
./install.sh --upgrade --version v3.8.0 --lang zh-CN
./install.sh --rollback
./install.sh --uninstall
```

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Rollback
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
```

</details>

> [!TIP]
> 安装或升级后，请**重启 Antigravity**（或在 **Settings → Plugins** 中重新开关插件），让新 Hook 与 MCP 服务器生效。

---

<a id="skills"></a>
## 按需技能与 CLI 工具（0 常驻 Token）

| 组件 | 类型 | 用途 |
| :--- | :---: | :--- |
| **`critical-architect`** | Skill | 遇模糊大需求或触发词（`??`、`think`、`crit`、`roast`、`audit`）时先审视盲区并收敛执行契约（`skip` 可跳过）。 |
| **`spatial-ui-gate`** | Skill | 无头 Playwright 桌面（`1440×900`）、移动（`390×844`）及 3D WebGL 几何与截图验收（`scripts/spatial_audit.py`）。 |
| **`workflow-review-fix`** | Skill | **Neon**（深审可用 **Carbon**）盲审 + 并行 **Helium**/`flash` worktree 修复蓝图。 |
| **`workflow-feature-fleet`** | Skill | **Neon 总控 + Helium 子代理** 并行多模块开发蓝图（`feature-fleet`、`multi-angle-audit`、`spec-tournament`）。 |
| **`vibe-ship-gate`** / **`l2-dreaming-consolidate`** | Skill | 上线前 4 道检查清单与每周 L2 记忆整理（`docs/PROJECT_WIKI.md`）。 |
| **`harness_doctor.py --fix`** | CLI | 9 项健康检查；`--fix` 校验内存态 FTS5 知识库（不持久化 SQLite 文件）、补装 `context-mode` `node_modules` 并修复权限。 |
| **`harness_stats.py --days 30`** | CLI | 本地离线规则命中统计（仅记录 `{ts, hook, rule_id, verdict}`，绝不记录路径、命令、代码或机密）。 |
| **`kb_search.py`** / **`harness_audit.py`** | CLI | 毫秒级 SQLite FTS5 知识库检索及常驻规则债务评分（`100/100`）。 |

---

<a id="config"></a>
## 升级安全配置与诊断

请勿直接修改 `~/.gemini/config/plugins/` 内的文件；所有自定义配置请写入 `~/.gemini/config/agy-harness.json`（升级自动保留，受 `pre_tool_guard.py` 防篡改保护）：

```json
{
  "language": "zh-CN",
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

- 项目内 `.agy-harness.json` 严格**单调递加**：只能*增加*更严密的机密规则或调整 `blind_review_threshold`，永远不能禁用全局安全检查或执行宿主命令。
- **独立安装 `context-mode` 提醒**：未安装 `agy-harness` 而单独安装 `context-mode` 时，`launcher.mjs` 在未设置 `CTX_ROOT_DIR` 时会回退到 `os.homedir()`，且缺少 `PreToolUse` 机密拦截。建议同时安装两者，或明确固定 `CTX_ROOT_DIR`。

```bash
python3 ~/.gemini/config/plugins/agy-harness/scripts/harness_doctor.py --workspace .
python3 ~/.gemini/config/plugins/agy-harness/scripts/harness_stats.py --days 30
```

> 完整源码测试、发布打包及 CLI 严格校验命令请参阅：[Verification, Diagnostics & Release Packaging](../README.md#verification-diagnostics--release-packaging)。

---

## 安全与许可

- 威胁模型与漏洞披露：[SECURITY.md](../SECURITY.md) · 贡献指南：[CONTRIBUTING.md](../CONTRIBUTING.md) · 更新日志：[CHANGELOG.md](../CHANGELOG.md)
- 基于 [MIT License](../LICENSE) 开源；`plugins/context-mode/` 封装上游 [`mksglu/context-mode`](https://github.com/mksglu/context-mode)。
