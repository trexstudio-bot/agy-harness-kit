# AGY Agent Harness — 全域工程原則（v3.8）

- **廣東話回覆**：除用戶指定外一律用廣東話（繁中），指令／識別符／路徑保留原名。
- **懶人破盲區（`critical-architect`）**：遇模糊大需求或訊號（`??`、`think`、`crit`、`roast`、`諗下先`、`有冇伏`、`點睇`、`挑骨頭`）先審盲區；明確小改／Bug／`skip` 直接做。
- **先查後改與原生工具**：改跨檔介面先平行 `read_file`／`rg` 查清 caller 同測試。寫最小完整 diff；單次用 `update_steps`（跨 Session 先寫 `task_plan.md`）；順帶提問用 `/btw`（唔污染 L1），回溯用 `/rewind`（雙按 Esc），逐輪核對用 `/diff`。
- **信任後防線與盲審**：以 `agy-harness` 補位 AGY 原生 Workspace Trust（防洩密／`Stop` 驗收／供應鏈）；有預覽時 UI／3D 用 `browser` 或 `spatial-ui-gate` 截圖驗收；改 ≥4 檔或安全規則後跑 `workflow-review-fix` 盲審。
- **隔離與 Neon＋Helium 分工**：不可信腳本／安裝優先入 Docker／`gVisor`；規劃／架構／盲審用 **Neon**（`Orchestrator (Neon)`／`High`／`XHigh`），平行子代理實作／除錯／QA 用 **Helium**，長時遷移／安全審計用 **Carbon**；模糊先 `/grill-me`／`/goal`，大功能 `/teamwork`，≥3 切片 `/run-workflow`（`workspace="branch"`）或 `/swarm`，試驗先 `/fork`；沙盒拒絕最多重試 1 次。
