<div align="center">
  <img alt="AGY Harness Kit — Antigravity 確定性安全護欄、5 層 Skill/MCP 安全掃描與 Context 節流套件" src="https://cdn.jsdelivr.net/gh/trexstudio-bot/agy-harness-kit@e48698d/docs/assets/hero.png" width="100%">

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
    <a href="#plugins"><strong>三大外掛</strong></a> &nbsp;·&nbsp;
    <a href="#examples"><strong>實戰攔截</strong></a> &nbsp;·&nbsp;
    <a href="#quickstart"><strong>30 秒快速安裝</strong></a> &nbsp;·&nbsp;
    <a href="#skills"><strong>按需技能與工具</strong></a> &nbsp;·&nbsp;
    <a href="#config"><strong>升級安全設定</strong></a>
  </p>

  <p>
    <a href="../README.md">English</a> &nbsp;|&nbsp;
    <a href="./README.zh-HK.md">廣東話 (zh-HK)</a> &nbsp;|&nbsp;
    <strong>繁體中文 (zh-TW)</strong> &nbsp;|&nbsp;
    <a href="./README.zh-CN.md">简体中文 (zh-CN)</a> &nbsp;|&nbsp;
    <a href="./README.ja.md">日本語 (ja)</a> &nbsp;|&nbsp;
    <a href="./README.ko.md">한국어 (ko)</a> &nbsp;|&nbsp;
    <a href="./README.es.md">Español (es)</a> &nbsp;|&nbsp;
    <a href="./README.de.md">Deutsch (de)</a> &nbsp;|&nbsp;
    <a href="./README.fr.md">Français (fr)</a>
  </p>
</div>

---

## 在事故發生前攔下 4 大 AI Agent 風險

只靠文字提示詞規則，在長對話或不可信檔案面前很容易被忽略。**AGY Harness Kit** 是 Antigravity 2.43.1+ 原生 Workspace Trust（受限模式）之後的**信任後防線**：以**單進程確定性生命週期 Hook**（中位數約 39 ms、零 Python 第三方套件、常駐僅 7 行規則）強制執行機密防護、輸出節流、供應鏈掃描與反作弊驗證。建議搭配原生 **`/btw`**（不污染主上下文的側邊提問）、**`/rewind`**（連按兩次 Esc 回溯）與逐輪 **`/diff`** 使用。

| 真實風險 | 即時確定性防禦 | 建議入口 |
| :--- | :--- | :--- |
| **1. 惡意 Skill 竊取密碼（如 2026 年 12 月 LeaderboardCoup / `skills.sh`）** | 安裝**前**執行 5 層掃描（Python AST + JS/TS taint、dropper/LOLBin 規則、MCP SHA-256 釘選、fail-closed `--stage`） | **`skill-guard`** *（零門檻獨立入口）* |
| **2. `.env`、SSH 私鑰或 API Token 外洩** | `PreToolUse` 硬性 `DENY` / `FORCE_ASK`，於執行前攔截高風險 shell、Docker 逃逸、瀏覽器密碼庫及 `~/.ssh` / `.env` 讀取 | **`agy-harness`** |
| **3. Agent 刪除測試或加入 `@ts-ignore` 假裝通過** | `Stop` 閘門抓出被刪測試檔、新增 `@ts-ignore` / `pytest.mark.skip`、語法與 AST 重複，並執行 `tsc` / `pyright` / `cargo check` / `go vet` | **`agy-harness`** |
| **4. Context 腐化與無上限 `git log` / `rg` / >64 KB 傾倒** | 單進程自動收斂指令（`git log -n 30 --oneline`）+ 環境變數脫敏 FTS5 MCP 沙盒（上游 `mksglu/context-mode` 基準測試報告節省約 94%）+ 1M 視窗計量（`neon`、`helium`、`carbon`、`hydrogen`） | **`context-mode`** *（與 `agy-harness` 同進程執行）* |

### 第一次來到這個 Repo？10 秒選擇起步路線

| 目標 | 建議路線 | 指令 / 入口 |
| :--- | :--- | :--- |
| **只想先掃描第三方 Skill** | 單裝 **`skill-guard`**（5 層掃描防投毒） | `./install.sh --plugins skill-guard --lang zh-TW` |
| **日常防外洩＋反作弊＋省 Token** | 安裝 **3 個外掛**（單進程 `PreToolUse`） | `./install.sh --lang zh-TW` |
| **想先了解架構與安全模型** | 先看下方流程圖與威脅模型 | [安全說明](../SECURITY.md) · [版本紀錄](../CHANGELOG.md) |

---

<a id="workflow"></a>
## 整體工作流程如何運作

每一輪對話依序經過**5 階段確定性流水線**，而第三方供應鏈掃描與進階技能平時不佔常駐 token，僅在需要時載入：

<p align="center">
  <img alt="AGY Harness Kit 5 階段生命週期工作流程" src="https://cdn.jsdelivr.net/gh/trexstudio-bot/agy-harness-kit@e48698d/docs/assets/workflow.png" width="100%">
</p>

| 階段 | Hook / 入口 | 執行內容 | 典型耗時 |
| :---: | :--- | :--- | :---: |
| **1** | **`SessionStart`**<br><code>session_context.py</code> | 精簡載入 L2 狀態（`git`、`features.json`、`task_plan.md`、`progress.md`），鎖定 worktree 專屬 `base_sha`；若前次 hook 發生例外，顯示一行提醒。 | `~32ms` |
| **2** | **`PreInvocation`**<br><code>session_context.py</code> | 回合中工具迴圈（`invocationNum > 0`）直接回傳 `{}`；僅於 `invocationNum == 0` 計算真實 transcript token（1M 模型 `neon`/`helium`/`carbon`/`hydrogen` 為 `160K` 警示 / `240K` 臨界），`/compact` 後重置。 | `~26ms` |
| **3** | **`PreToolUse`**<br><code>pre_tool_guard.py</code><br>（in-process <code>context_mode_hook</code>） | 三個外掛並存時僅啟動**一個 Python 進程**（安裝腳本自動停用重複的 `context-mode` hook，獨立安裝時維持正常）。執行 Tier-1 `DENY`、Tier-2 `FORCE_ASK`、不可信 repo 間接提示詞注入防護，並自動截斷冗長指令。 | `~39ms` |
| **4** | **`Tool / MCP Run`**<br><code>launcher.mjs</code> | 於脫敏子進程啟動 `context-mode`（移除 `*KEY*`、`*SECRET*`、`*TOKEN*`、`AWS_*`、`OCI_*`、`GITHUB_TOKEN`），將大型 log/文件存入 SQLite FTS5。 | `省 ~94%（上游）` |
| **5** | **`PostToolUse → Stop`**<br><code>stop_verify.py</code> | 僅標記當前 worktree 為 dirty，即時檢查 JSON/Python 語法；`Stop` 階段檢查 AST 重複、反作弊 diff（刪測試／新增 `@ts-ignore` 或 `pytest.mark.skip`）及型別檢查（`tsc`、`pyright`、`cargo check`、`go vet`）。 | `~32ms` |

---

<a id="plugins"></a>
## 三大外掛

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
        <strong>核心生命週期與驗證</strong><br><br>
        • 5 個確定性生命週期 Hook<br>
        • 機密、Docker、防竄改及不可信 repo 注入閘門<br>
        • Worktree 隔離的防偏移與反作弊 <code>Stop</code> 檢查<br>
        • 本機 4 欄位統計（<code>harness_stats.py</code>）與 <code>harness_doctor.py --fix</code> 自癒<br>
        • FTS5 知識庫 + 6 個零常駐技能<br><br>
        <em>相依套件：Python 3.9+ 標準函式庫</em><br>
        <a href="../plugins/agy-harness/README.md">外掛文件 →</a>
      </td>
      <td valign="top">
        <strong>5 層安裝前安全閘道</strong><br><br>
        • Python AST 與 JS/TS 資料流污點分析<br>
        • 多視角反混淆、提示詞注入與 LOLBin 規則<br>
        • Live MCP SHA-256 釘選防 rug-pull<br>
        • Nonce 隔離語意審計素材<br>
        • 選用 OSV.dev / VirusTotal + fail-closed <code>--stage</code><br><br>
        <em>相依套件：Python 3.9+ 標準函式庫</em><br>
        <a href="../plugins/skill-guard/README.md">外掛文件 →</a>
      </td>
      <td valign="top">
        <strong>L1.5 Context 腐化防護</strong><br><br>
        • 封裝上游 <a href="https://github.com/mksglu/context-mode"><code>mksglu/context-mode</code></a><br>
        • 脫敏 MCP 啟動器（<code>launcher.mjs</code>）<br>
        • <code>PreToolUse</code> 自動收斂 <code>git log</code>、<code>docker logs</code>、<code>tree</code><br>
        • 阻擋無上限 <code>find</code>、<code>rg</code>、>64 KB 讀取（可用 <code>CTX_HOOK_BYPASS=1</code> 繞過）<br><br>
        <em>相依套件：Python 3.9+ 與 Node.js 24.15+</em><br>
        <a href="../plugins/context-mode/README.md">外掛文件 →</a>
      </td>
    </tr>
  </tbody>
</table>

---

<a id="examples"></a>
## 實戰攔截範例

```text
# 1. Tier-1 硬性封鎖（不可停用，執行前直接攔截）
$ rm -rf ~/
-> {"decision": "deny", "reason": "[agy-harness] Blocked destructive host command..."}

$ read_file ~/.ssh/id_ed25519
-> {"decision": "deny", "reason": "[agy-harness] Blocked private key read..."}

# 2. Tier-2 不可信 repo 間接提示詞注入防護 (v3.7.0)
$ read_file /tmp/cloned-repo/AGENTS.md   # 含隱藏 Unicode tag 或覆寫指令
-> {"decision": "force_ask", "reason": "[agy-harness] Untrusted repo instruction file flagged..."}

# 3. Context-Mode 自動收斂輸出（減少無效重試）
$ git log
-> {"overwrite": {"CommandLine": "git log -n 30 --oneline"}}

# 4. Stop 閘門反作弊（偵測刪除測試或新增 @ts-ignore）
$ git diff HEAD -> added `// @ts-ignore`
-> {"decision": "continue", "reason": "[agy-harness] Deterministic Stop verification failed..."}
```

---

<a id="quickstart"></a>
## 30 秒快速安裝（繁體中文 `zh-TW`）

### macOS / Linux

```bash
git clone https://github.com/trexstudio-bot/agy-harness-kit.git && cd agy-harness-kit

# 零門檻先裝 skill-guard（安裝第三方 skill 前先掃毒）
./install.sh --plugins skill-guard --lang zh-TW

# 安裝全部 3 個外掛並套用繁體中文規則與訊息
./install.sh --lang zh-TW

# 安全升級（自動備份舊版，保留 ~/.gemini/config/agy-harness.json）
./install.sh --upgrade --lang zh-TW
```

### Windows（PowerShell 5.1+ / PowerShell 7+）

```powershell
git clone https://github.com/trexstudio-bot/agy-harness-kit.git
cd agy-harness-kit

# 安裝全部 3 個外掛並套用繁體中文（自動偵測真實 Python 3）
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Lang zh-TW

# 安全升級並自動備份
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Upgrade -Lang zh-TW
```

<details>
<summary><strong>更多安裝選項（自選外掛、指定版本、回滾、解除安裝）</strong></summary>

```bash
./install.sh --plugins agy-harness,skill-guard --lang zh-TW
./install.sh --upgrade --version v3.8.0 --lang zh-TW
./install.sh --rollback
./install.sh --uninstall
```

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Rollback
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
```

</details>

> [!TIP]
> 安裝或升級後，請**重新啟動 Antigravity**（或於 **Settings → Plugins** 重新啟用外掛），以載入新版 Hook 與 MCP 伺服器。

---

<a id="skills"></a>
## 按需技能與 CLI 工具（0 常駐 Token）

| 元件 | 類型 | 用途 |
| :--- | :---: | :--- |
| **`critical-architect`** | Skill | 遇模糊大需求或關鍵字（`??`、`think`、`crit`、`roast`、`audit`）時先檢查盲點並整理執行契約（`skip` 可略過）。 |
| **`spatial-ui-gate`** | Skill | 無頭 Playwright 桌面（`1440×900`）、手機（`390×844`）及 3D WebGL 幾何與截圖驗收（`scripts/spatial_audit.py`）。 |
| **`workflow-review-fix`** | Skill | **Neon**（深度稽核用 **Carbon**）盲審 + 平行 **Helium**/`flash` worktree 修復藍圖。 |
| **`workflow-feature-fleet`** | Skill | **Neon 總控 + Helium 子代理** 平行多模組開發藍圖（`feature-fleet`、`multi-angle-audit`、`spec-tournament`）。 |
| **`vibe-ship-gate`** / **`l2-dreaming-consolidate`** | Skill | 上線前 4 道檢查清單與每週 L2 記憶整理（`docs/PROJECT_WIKI.md`）。 |
| **`harness_doctor.py --fix`** | CLI | 9 項健康檢查；`--fix` 驗證記憶體內 FTS5 知識庫（不產生常駐 SQLite 檔案）、補裝 `context-mode` `node_modules` 及修復權限。 |
| **`harness_stats.py --days 30`** | CLI | 本機離線命中統計（僅記錄 `{ts, hook, rule_id, verdict}`，絕不記錄路徑、指令、程式碼或機密）。 |
| **`kb_search.py`** / **`harness_audit.py`** | CLI | 毫秒級 SQLite FTS5 知識庫搜尋與常駐規則債務評分（`100/100`）。 |

---

<a id="config"></a>
## 升級安全設定與診斷

請勿直接修改 `~/.gemini/config/plugins/` 內的檔案；所有個人設定請寫入 `~/.gemini/config/agy-harness.json`（升級時自動保留，並受 `pre_tool_guard.py` 防竄改保護）：

```json
{
  "language": "zh-TW",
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

- 專案內的 `.agy-harness.json` 為**嚴格單調規則**：只能*新增*更嚴格的機密規則或調整 `blind_review_threshold`，永遠無法關閉全域安全檢查或執行主機指令。
- **獨立安裝 `context-mode` 提醒**：未安裝 `agy-harness` 而單獨安裝 `context-mode` 時，`launcher.mjs` 在未設 `CTX_ROOT_DIR` 的情況下會回退到 `os.homedir()`，且缺乏 `PreToolUse` 機密防護。建議兩者一併安裝，或明確指定 `CTX_ROOT_DIR`。

```bash
python3 ~/.gemini/config/plugins/agy-harness/scripts/harness_doctor.py --workspace .
python3 ~/.gemini/config/plugins/agy-harness/scripts/harness_stats.py --days 30
```

> 完整原始碼測試、打包與 CLI 嚴格驗證指令請參閱：[Verification, Diagnostics & Release Packaging](../README.md#verification-diagnostics--release-packaging)。

---

## 安全與授權

- 威脅模型與漏洞回報：[SECURITY.md](../SECURITY.md) · 貢獻指南：[CONTRIBUTING.md](../CONTRIBUTING.md) · 版本紀錄：[CHANGELOG.md](../CHANGELOG.md)
- 採用 [MIT License](../LICENSE)；`plugins/context-mode/` 封裝上游 [`mksglu/context-mode`](https://github.com/mksglu/context-mode)。
