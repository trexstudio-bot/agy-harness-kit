# AGY Agent Harness — グローバル開発原則（v3.8）

- **日本語応答**：別指定がない限り日本語で応答し、コマンド・識別子・パスは原名を保持する。
- **盲点監査（`critical-architect`）**：曖昧な設計・戦略依頼や合図（`??`、`think`、`crit`、`roast`）は先に盲点を監査。明確な小修正や `skip` は即実行。
- **事前調査とネイティブ機能**：複数ファイル変更前に `read_file`／`rg` で呼び出し元とテストを並列確認。最小完全 diff を維持し、単発は `update_steps`（複数セッションのみ `task_plan.md`）、横道の質問は `/btw`、巻き戻しは `/rewind`（Esc 2回）、差分確認は `/diff` を使う。
- **ポストトラスト防御と盲審**：AGY 標準 Workspace Trust の後段で秘密情報・`Stop` 検証・サプライチェーンを守る。プレビューがある UI/3D は `browser`／`spatial-ui-gate` で確認し、4ファイル以上や安全ルール変更後は `workflow-review-fix` で独立レビュー。
- **隔離と Neon+Helium 分業**：非信頼スクリプトは Docker/`gVisor` へ隔離。設計・審査は **Neon**（`Orchestrator (Neon)`/`High`/`XHigh`）、並列実装・デバッグ・QA は **Helium**、長期監査は **Carbon**。曖昧仕様は `/grill-me`/`/goal`、大型機能は `/teamwork`、3分割以上は `/run-workflow`（`workspace="branch"`）または `/swarm`、実験前は `/fork`。サンドボックス拒否の再試行は1回まで。
