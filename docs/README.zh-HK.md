<div align="center">
  <img alt="AGY Harness Kit — Antigravity 嘅確定性安全防線、5 層 Skill/MCP 掃描與 Context 節流套件" src="https://cdn.jsdelivr.net/gh/trexstudio-bot/agy-harness-kit@e48698d/docs/assets/hero.png" width="100%">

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
    <strong>廣東話 (zh-HK)</strong> &nbsp;|&nbsp;
    <a href="./README.zh-TW.md">繁體中文 (zh-TW)</a> &nbsp;|&nbsp;
    <a href="./README.zh-CN.md">简体中文 (zh-CN)</a> &nbsp;|&nbsp;
    <a href="./README.ja.md">日本語 (ja)</a> &nbsp;|&nbsp;
    <a href="./README.ko.md">한국어 (ko)</a> &nbsp;|&nbsp;
    <a href="./README.es.md">Español (es)</a> &nbsp;|&nbsp;
    <a href="./README.de.md">Deutsch (de)</a> &nbsp;|&nbsp;
    <a href="./README.fr.md">Français (fr)</a>
  </p>
</div>

---

## 未出事前擋住 4 大真實 AI Agent 災難

單靠文字 prompt 規則，一旦對話變長或者讀到不可信內容，Agent 好易唔記得。**AGY Harness Kit** 係 Antigravity 2.43.1+ 原生 Workspace Trust（受限模式）之後嘅**信任後防線**：透過**單進程確定性生命週期 Hook**（中位數約 39 ms、零 Python 第三方依賴、常駐只有 7 行規則）強制執行機密攔截、輸出節流、供應鏈掃描同反偷雞驗收。建議配合原生 **`/btw`**（順帶提問唔污染 L1）、**`/rewind`**（雙按 Esc 回溯）同逐輪 **`/diff`** 一齊用。

| 真實風險 | 即時確定性防禦 | 建議入口 |
| :--- | :--- | :--- |
| **1. 毒 Skill 偷密碼（例如 2026 年 12 月 LeaderboardCoup / `skills.sh`）** | 安裝**前**跑 5 層掃描（Python AST + JS/TS taint、dropper/LOLBin 規則、MCP SHA-256 釘選、fail-closed `--stage`） | **`skill-guard`** *（零門檻獨立入口）* |
| **2. `.env`、SSH 私鑰或 API Token 悄悄外洩** | `PreToolUse` 硬性 `DENY` / `FORCE_ASK`，執行前擋住高危 shell、Docker 逃逸、瀏覽器密碼庫及 `~/.ssh` / `.env` 讀取 | **`agy-harness`** |
| **3. Agent 刪測試或加 `@ts-ignore` 扮全綠** | `Stop` 閘門偵測被刪測試檔、新增 `@ts-ignore` / `pytest.mark.skip`、語法與 AST 重複，並執行 `tsc` / `pyright` / `cargo check` / `go vet` | **`agy-harness`** |
| **4. Context 爆窗同無上限 `git log` / `rg` / >64 KB 輸出** | 單進程自動收窄指令（`git log -n 30 --oneline`）+ 脫敏 FTS5 MCP 沙盒（上游 `mksglu/context-mode` 基準測試報告減約 94%）+ 1M 模型 token 計量（`neon`、`helium`、`carbon`、`hydrogen`） | **`context-mode`** *（與 `agy-harness` 同進程執行）* |

### 第一次嚟呢個 Repo？10 秒揀啱你嘅起步路線

| 目標 | 建議路線 | 指令 / 入口 |
| :--- | :--- | :--- |
| **只想先幫第三方 Skill 掃毒** | 單裝 **`skill-guard`**（5 層掃描防投毒） | `./install.sh --plugins skill-guard --lang zh-HK` |
| **日常防洩密＋防偷雞＋慳 Token** | 裝齊 **3 個外掛**（單進程 `PreToolUse`） | `./install.sh --lang zh-HK` |
| **想先評估架構同安全模型** | 先睇下方流程圖同威脅模型 | [安全說明](../SECURITY.md) · [更新紀錄](../CHANGELOG.md) |

---

<a id="workflow"></a>
## 整體工作流程點樣運作

每一輪對話會經過**5 階段確定性流水線**，而第三方供應鏈掃描同專項技能平時零常駐 token，要用先載入：

<p align="center">
  <img alt="AGY Harness Kit 5 階段生命週期工作流程" src="https://cdn.jsdelivr.net/gh/trexstudio-bot/agy-harness-kit@e48698d/docs/assets/workflow.png" width="100%">
</p>

| 階段 | Hook / 入口 | 做啲咩 | 一般耗時 |
| :---: | :--- | :--- | :---: |
| **1** | **`SessionStart`**<br><code>session_context.py</code> | 輕量載入 L2 狀態（`git`、`features.json`、`task_plan.md`、`progress.md`），釘選 worktree 專屬 `base_sha`；如上一輪有 hook 當機，只提示一行警報。 | `~32ms` |
| **2** | **`PreInvocation`**<br><code>session_context.py</code> | 中途工具循環（`invocationNum > 0`）直接回 `{}`；只有 `invocationNum == 0` 計算真實 transcript token（1M 視窗模型 `neon`/`helium`/`carbon`/`hydrogen` 為 `160K` 警示 / `240K` 臨界），`/compact` 後自動重置。 | `~26ms` |
| **3** | **`PreToolUse`**<br><code>pre_tool_guard.py</code><br>（in-process <code>context_mode_hook</code>） | 同時裝齊三個外掛時只啟動**一個 Python 進程**（安裝腳本會自動停用重複嘅 `context-mode` hook，獨立安裝時照舊運作）。執行 Tier-1 `DENY`、Tier-2 `FORCE_ASK`、不可信 repo 間接提示詞注入防護，並自動截斷嘈雜指令。 | `~39ms` |
| **4** | **`Tool / MCP Run`**<br><code>launcher.mjs</code> | 喺脫敏子進程內跑 `context-mode`（自動移除 `*KEY*`、`*SECRET*`、`*TOKEN*`、`AWS_*`、`OCI_*`、`GITHUB_TOKEN`），將大份 log/文件索引落 SQLite FTS5。 | `省 ~94%（上游）` |
| **5** | **`PostToolUse → Stop`**<br><code>stop_verify.py</code> | 只標記當前 worktree 為 dirty，即時檢查 JSON/Python 語法；`Stop` 時核對 AST 重複、反偷雞 diff（刪測試／新增 `@ts-ignore` 或 `pytest.mark.skip`）及型別檢查（`tsc`、`pyright`、`cargo check`、`go vet`）。 | `~32ms` |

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
        <strong>核心生命週期與驗收</strong><br><br>
        • 5 個確定性生命週期 Hook<br>
        • 機密、Docker、防竄改及不可信 repo 注入閘門<br>
        • Worktree 隔離嘅防偏移與反偷雞 <code>Stop</code> 檢查<br>
        • 本機 4 欄位統計（<code>harness_stats.py</code>）及 <code>harness_doctor.py --fix</code> 自癒<br>
        • FTS5 知識庫 + 6 個零常駐技能<br><br>
        <em>依賴：Python 3.9+ 標準庫</em><br>
        <a href="../plugins/agy-harness/README.md">外掛詳細說明 →</a>
      </td>
      <td valign="top">
        <strong>5 層安裝前安全閘道</strong><br><br>
        • Python AST 與 JS/TS 資料流污點分析<br>
        • 多視角反混淆、提示詞注入及 LOLBin 規則<br>
        • Live MCP SHA-256 釘選防 rug-pull<br>
        • Nonce 圍欄語意審計素材<br>
        • 可選 OSV.dev / VirusTotal + fail-closed <code>--stage</code><br><br>
        <em>依賴：Python 3.9+ 標準庫</em><br>
        <a href="../plugins/skill-guard/README.md">外掛詳細說明 →</a>
      </td>
      <td valign="top">
        <strong>L1.5 Context 腐化防護</strong><br><br>
        • 封裝上游 <a href="https://github.com/mksglu/context-mode"><code>mksglu/context-mode</code></a><br>
        • 脫敏 MCP 啟動器（<code>launcher.mjs</code>）<br>
        • <code>PreToolUse</code> 自動收窄 <code>git log</code>、<code>docker logs</code>、<code>tree</code><br>
        • 擋住無上限 <code>find</code>、<code>rg</code>、>64 KB 讀取（可用 <code>CTX_HOOK_BYPASS=1</code> 豁免）<br><br>
        <em>依賴：Python 3.9+ 及 Node.js 24.15+</em><br>
        <a href="../plugins/context-mode/README.md">外掛詳細說明 →</a>
      </td>
    </tr>
  </tbody>
</table>

---

<a id="examples"></a>
## 實戰攔截示範

```text
# 1. Tier-1 硬性封鎖（唔可以關閉，執行前直接擋）
$ rm -rf ~/
-> {"decision": "deny", "reason": "[agy-harness] Blocked destructive host command..."}

$ read_file ~/.ssh/id_ed25519
-> {"decision": "deny", "reason": "[agy-harness] Blocked private key read..."}

# 2. Tier-2 不可信 repo 間接提示詞注入防護 (v3.7.0)
$ read_file /tmp/cloned-repo/AGENTS.md   # 含隱藏 Unicode tag 或越權指令
-> {"decision": "force_ask", "reason": "[agy-harness] Untrusted repo instruction file flagged..."}

# 3. Context-Mode 自動收窄輸出（慳返多餘重試輪數）
$ git log
-> {"overwrite": {"CommandLine": "git log -n 30 --oneline"}}

# 4. Stop 閘門反偷雞（抓到刪測試或新增 @ts-ignore）
$ git diff HEAD -> added `// @ts-ignore`
-> {"decision": "continue", "reason": "[agy-harness] Deterministic Stop verification failed..."}
```

---

<a id="quickstart"></a>
## 30 秒快速安裝（廣東話 `zh-HK`）

### macOS / Linux

```bash
git clone https://github.com/trexstudio-bot/agy-harness-kit.git && cd agy-harness-kit

# 最快試用：先單裝 skill-guard（安裝第三方 skill 前掃毒）
./install.sh --plugins skill-guard --lang zh-HK

# 安裝全部 3 個外掛並套用廣東話規則與提示訊息
./install.sh --lang zh-HK

# 安全升級（自動備份舊版，保留 ~/.gemini/config/agy-harness.json 自訂設定）
./install.sh --upgrade --lang zh-HK
```

### Windows（PowerShell 5.1+ / PowerShell 7+）

```powershell
git clone https://github.com/trexstudio-bot/agy-harness-kit.git
cd agy-harness-kit

# 安裝全部 3 個外掛並套用廣東話（自動偵測真正 Python 3，避開 Store stub）
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Lang zh-HK

# 安全升級並保留備份
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Upgrade -Lang zh-HK
```

<details>
<summary><strong>更多安裝選項（自選外掛、指定版本、回滾、移除）</strong></summary>

```bash
# 指定安裝部分外掛
./install.sh --plugins agy-harness,skill-guard --lang zh-HK

# 升級至指定版本 tag
./install.sh --upgrade --version v3.8.0 --lang zh-HK

# 回滾去上一個備份 / 乾淨移除（預設保留個人設定檔）
./install.sh --rollback
./install.sh --uninstall
```

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Rollback
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
```

</details>

> [!TIP]
> 安裝或升級完成後，請**重啟 Antigravity**（或喺 **Settings → Plugins** 開關一次外掛），令最新 Hook 同 MCP 伺服器正式生效。

---

<a id="skills"></a>
## 按需技能與工具（0 常駐 Token）

| 元件 | 類型 | 用途 |
| :--- | :---: | :--- |
| **`critical-architect`** | Skill | 遇模糊大需求或訊號（`??`、`think`、`crit`、`roast`、`諗下先`、`有冇伏`）時先審盲區並收斂執行契約（`skip` 可跳過）。 |
| **`spatial-ui-gate`** | Skill | 無頭 Playwright 桌面（`1440×900`）、手機（`390×844`）及 3D WebGL 幾何與截圖驗收閘門（`scripts/spatial_audit.py`）。 |
| **`workflow-review-fix`** | Skill | **Neon**（深審可用 **Carbon**）盲審 + 平行 **Helium**/`flash` 隔離 worktree 修復藍圖。 |
| **`workflow-feature-fleet`** | Skill | **Neon 總指揮 + Helium 子代理** 平行多模組開發藍圖（`feature-fleet`、`multi-angle-audit`、`spec-tournament`）。 |
| **`vibe-ship-gate`** / **`l2-dreaming-consolidate`** | Skill | 上線前 4 閘門清單與每週 L2 記憶整理（`docs/PROJECT_WIKI.md`）。 |
| **`harness_doctor.py --fix`** | CLI | 9 項健康檢查；加 `--fix` 驗證記憶體內 FTS5 KB（唔會留低 SQLite 檔案）、補裝 `context-mode` `node_modules` 及修復腳本執行權限。 |
| **`harness_stats.py --days 30`** | CLI | 本機離線規則命中統計（只記錄 `{ts, hook, rule_id, verdict}`，絕唔記路徑、指令、程式碼或機密）。 |
| **`kb_search.py`** / **`harness_audit.py`** | CLI | 毫秒級 SQLite FTS5 知識庫搜尋及常駐規則瘦身評分（`100/100`）。 |

---

<a id="config"></a>
## 升級安全設定與常見驗證

切勿直接改 `~/.gemini/config/plugins/` 入面嘅檔案；所有自訂設定請放喺 `~/.gemini/config/agy-harness.json`（升級時自動保留，並受 `pre_tool_guard.py` 防竄改保護）：

```json
{
  "language": "zh-HK",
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

- 專案內 `.agy-harness.json` 採**嚴格單調規則**：只可以*加嚴*機密規則或調整 `blind_review_threshold`，永遠唔可以停用全域安全檢查或執行主機指令。
- **獨立安裝 `context-mode` 提醒**：唔裝 `agy-harness` 而單裝 `context-mode` 時，`launcher.mjs` 喺未設定 `CTX_ROOT_DIR` 下會回退至 `os.homedir()`，而且冇 `agy-harness` 嘅 `PreToolUse` 機密攔截。建議兩個外掛一齊裝，或者固定設定 `CTX_ROOT_DIR`。

```bash
# 健康體檢（加 --fix 驗證記憶體內 FTS5 KB、補裝 node_modules 及修復權限）
python3 ~/.gemini/config/plugins/agy-harness/scripts/harness_doctor.py --workspace .

# 查看近 30 日規則攔截統計
python3 ~/.gemini/config/plugins/agy-harness/scripts/harness_stats.py --days 30
```

> 完整原始碼測試、打包發佈及 CLI 嚴格驗證指令請參閱：[Verification, Diagnostics & Release Packaging](../README.md#verification-diagnostics--release-packaging)。

---

## 安全與授權

- 威脅模型與回報流程：[SECURITY.md](../SECURITY.md) · 貢獻指南：[CONTRIBUTING.md](../CONTRIBUTING.md) · 更新紀錄：[CHANGELOG.md](../CHANGELOG.md)
- 以 [MIT License](../LICENSE) 授權；`plugins/context-mode/` 封裝上游 [`mksglu/context-mode`](https://github.com/mksglu/context-mode)。
