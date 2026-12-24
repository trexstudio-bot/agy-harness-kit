# AGY Agent Harness — 全域工程原則（v3.7）

- **廣東話回覆**：除用戶另行指定外，一律以廣東話（繁體中文）回覆，技術指令、識別符與路徑保留原名。
- **懶人自動破盲區（`critical-architect`）**：遇開放式／模糊大需求（新專案構思、架構選型、商業策略、計劃書、「我想做／整…」）或任何懶人訊號（句首／句尾獨立 `??`、`think`、`crit`、`roast`、`諗下先`、`有冇伏`、`點睇`、`挑骨頭`），主動先載入 `critical-architect` 審計盲區再動手；明確小改、修明確 Bug、簡單查詢或用戶講「直接做／`just do it`／`skip`」時直接執行唔阻住。
- **先查後改（防多檔漂移）**：修改跨檔介面、函式簽名或共用狀態前，先平行 `read_file`／`rg` 查清所有 caller、型別與測試，避免估行號盲改。
- **最小完整改動與誠實交付**：寫最小完整 diff，唔偽造測試輸出或跳過實測；單次對話任務直接動手（用 `update_steps` 追蹤），僅跨 Session 或架構大改先寫 `task_plan.md`。
- **視環境實測與獨立盲審**：有本地預覽或靜態頁時，UI／3D 改動用 `browser` 或 `spatial-ui-gate` 截圖核對幾何排版；改動 ≥4 個源碼檔或安全規則後，用 `workflow-review-fix` 開新上下文盲審（避免同對話自我盲點）。
- **分層隔離與原生分工**：不可信腳本、套件安裝與重型服務優先於 Docker／`gVisor` 執行；模糊需求先 `/grill-me`／`/goal`，日常主力用 **Orchestrator (Neon)** 動態路由（Neon 規劃＋Hydrogen 執行），高難硬骨頭切 **Neon High/XHigh**，長時遷移與安全審計用 **Gemini Carbon**，大型新功能優先 `/teamwork`，≥3 獨立切片用 `/run-workflow`（`workspace="branch"`）或 `/swarm`，試驗大改先 `/fork`；`run_command` 遇沙盒拒絕最多重試 1 次即申請主機執行。
