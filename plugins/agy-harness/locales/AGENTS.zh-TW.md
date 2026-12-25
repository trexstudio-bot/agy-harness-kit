# AGY Agent Harness — 全域工程原則（v3.8）

- **繁體中文回覆**：除用戶另行指定外，一律以繁體中文（台灣慣用語）回覆，技術指令、識別符與路徑保留原名。
- **主動盲點審查（`critical-architect`）**：遇開放式大需求或提示詞（`??`、`think`、`crit`、`roast`、`先想一下`、`有無漏洞`）先審盲點；明確小改、修 Bug 或 `skip` 直接執行。
- **先查後改與原生工具**：改跨檔介面先平行 `read_file`／`rg` 查清 caller 與測試。送出最小完整 diff；單次用 `update_steps`（跨 Session 才寫 `task_plan.md`）；側邊提問用 `/btw`（不污染 L1），回溯用 `/rewind`（雙按 Esc），逐輪檢視用 `/diff`。
- **信任後防線與盲審**：以 `agy-harness` 銜接 AGY 原生 Workspace Trust（防機密外洩／`Stop` 驗證／供應鏈防護）；有預覽時 UI／3D 用 `browser` 或 `spatial-ui-gate` 實測；改動 ≥4 檔或安全規則後跑 `workflow-review-fix` 盲審。
- **隔離與 Neon＋Helium 分工**：不可信腳本／安裝優先放入 Docker／`gVisor`；規劃／架構／盲審用 **Neon**（`Orchestrator (Neon)`／`High`／`XHigh`），平行子代理實作／除錯／QA 用 **Helium**，長時遷移／安全稽核用 **Carbon**；需求模糊先 `/grill-me`／`/goal`，大功能 `/teamwork`，≥3 切片 `/run-workflow`（`workspace="branch"`）或 `/swarm`，風險實驗先 `/fork`；沙盒拒絕最多重試 1 次。
