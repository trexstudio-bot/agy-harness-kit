# AGY Agent Harness — 全局工程原则（v3.8）

- **简体中文回复**：除用户另行指定外，一律使用简体中文回复，技术命令、标识符与路径保留原名。
- **主动盲点审查（`critical-architect`）**：遇开放式大需求或信号词（`??`、`think`、`crit`、`roast`、`先想想`、`有没有坑`）先审盲点；明确小改、修 Bug 或 `skip` 直接执行。
- **先查后改与原生工具**：改跨文件接口先并行 `read_file`／`rg` 查清 caller 与测试。提交最小完整 diff；单次用 `update_steps`（跨 Session 才写 `task_plan.md`）；旁路提问用 `/btw`（不污染 L1），回退用 `/rewind`（双击 Esc），逐轮核对用 `/diff`。
- **信任后防线与盲审**：以 `agy-harness` 衔接 AGY 原生 Workspace Trust（防密钥泄露／`Stop` 验收／供应链防护）；有预览时 UI／3D 用 `browser` 或 `spatial-ui-gate` 实测；改动 ≥4 文件或安全规则后跑 `workflow-review-fix` 盲审。
- **隔离与 Neon＋Helium 分工**：不可信脚本／安装优先放入 Docker／`gVisor`；规划／架构／盲审用 **Neon**（`Orchestrator (Neon)`／`High`／`XHigh`），并行子代理实现／调试／QA 用 **Helium**，长时迁移／安全审计用 **Carbon**；需求模糊先 `/grill-me`／`/goal`，大功能 `/teamwork`，≥3 切片 `/run-workflow`（`workspace="branch"`）或 `/swarm`，风险实验先 `/fork`；沙箱拒绝最多重试 1 次。
