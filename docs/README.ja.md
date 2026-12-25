<div align="center">
  <img alt="AGY Harness Kit — Antigravity 向け決定論的ガードレール、5 層 Skill/MCP セキュリティとコンテキスト制御" src="https://cdn.jsdelivr.net/gh/trexstudio-bot/agy-harness-kit@e48698d/docs/assets/hero.png" width="100%">

  <p>
    <a href="https://github.com/trexstudio-bot/agy-harness-kit/releases/tag/v3.8.0"><img src="https://img.shields.io/badge/release-v3.8.0-0284C7?style=flat-square" alt="Release v3.8.0"></a>
    <a href="https://github.com/trexstudio-bot/agy-harness-kit/actions/workflows/ci.yml"><img src="https://github.com/trexstudio-bot/agy-harness-kit/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI Status"></a>
    <img src="https://img.shields.io/badge/python-3.9%2B%20stdlib%20only-059669?style=flat-square" alt="Python 3.9+ stdlib only">
    <img src="https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-475569?style=flat-square" alt="Cross-platform">
    <img src="https://img.shields.io/badge/locales-9%20languages-0EA5E9?style=flat-square" alt="9 Languages">
    <a href="../LICENSE"><img src="https://img.shields.io/badge/license-MIT-7C3AED?style=flat-square" alt="MIT License"></a>
  </p>

  <p>
    <a href="#workflow"><strong>ワークフロー</strong></a> &nbsp;·&nbsp;
    <a href="#plugins"><strong>3 つのプラグイン</strong></a> &nbsp;·&nbsp;
    <a href="#examples"><strong>ブロック例</strong></a> &nbsp;·&nbsp;
    <a href="#quickstart"><strong>30 秒導入</strong></a> &nbsp;·&nbsp;
    <a href="#skills"><strong>オンデマンド機能</strong></a> &nbsp;·&nbsp;
    <a href="#config"><strong>設定</strong></a>
  </p>

  <p>
    <a href="../README.md">English</a> &nbsp;|&nbsp;
    <a href="./README.zh-HK.md">廣東話 (zh-HK)</a> &nbsp;|&nbsp;
    <a href="./README.zh-TW.md">繁體中文 (zh-TW)</a> &nbsp;|&nbsp;
    <a href="./README.zh-CN.md">简体中文 (zh-CN)</a> &nbsp;|&nbsp;
    <strong>日本語 (ja)</strong> &nbsp;|&nbsp;
    <a href="./README.ko.md">한국어 (ko)</a> &nbsp;|&nbsp;
    <a href="./README.es.md">Español (es)</a> &nbsp;|&nbsp;
    <a href="./README.de.md">Deutsch (de)</a> &nbsp;|&nbsp;
    <a href="./README.fr.md">Français (fr)</a>
  </p>
</div>

---

## 事故が起きる前に 4 つの AI エージェント災害を防ぐ

プロンプト指示だけでは、長いコンテキストや信頼できないファイルの前で忘れられがちです。**AGY Harness Kit** は Antigravity 2.43.1+ の Workspace Trust（制限モード）を補完する**信頼後の防御層**です。**単一プロセスの決定論的ライフサイクルフック**（中央値 約 39 ms、Python 外部依存ゼロ、常時ルール 7 行）で機密保護・出力制御・サプライチェーン検証・テスト改ざん検知を強制します。ネイティブの **`/btw`**、**`/rewind`**（Esc 2 回）、ターンごとの **`/diff`** と併用してください。

| 現実のリスク | 決定論的な防御 | 入口プラグイン |
| :--- | :--- | :--- |
| **1. 悪性スキルによる認証情報窃取（例：2026 年 12 月 LeaderboardCoup / `skills.sh`）** | 導入**前**の 5 層スキャン（Python AST + JS/TS taint、dropper/LOLBin 検知、MCP SHA-256 固定、fail-closed `--stage`） | **`skill-guard`** *（単体ですぐ導入可能）* |
| **2. `.env`、SSH 秘密鍵、API トークンの漏洩** | `PreToolUse` で危険なシェル、Docker 脱出、ブラウザ資格情報、`~/.ssh` / `.env` の読取を実行前に `DENY` / `FORCE_ASK` | **`agy-harness`** |
| **3. テスト削除や `@ts-ignore` による偽のグリーン CI** | `Stop` ゲートがテスト削除・新規 `@ts-ignore` / `pytest.mark.skip`・構文／AST 重複を検知し、`tsc` / `pyright` / `cargo check` / `go vet` を実行 | **`agy-harness`** |
| **4. コンテキスト肥大化と無制限 `git log` / `rg` / >64 KB 出力** | 同一プロセス内で自動上限適用（`git log -n 30 --oneline`）+ 環境変数洗浄済み FTS5 MCP サンドボックス（上流 `mksglu/context-mode` のベンチマークで約 94% 削減）+ 1M モデル計測（`neon`、`helium`、`carbon`、`hydrogen`） | **`context-mode`** *（`agy-harness` と同プロセス実行）* |

### 初めてこの Repo を訪れた方へ（10 秒で選ぶ開始ルート）

| 目的 | おすすめルート | コマンド / リンク |
| :--- | :--- | :--- |
| **外部 Skill を導入前にスキャンしたい** | **`skill-guard`** 単体導入（5 層スキャン） | `./install.sh --plugins skill-guard --lang ja` |
| **毎日の漏洩防止＋検証＋節約をまとめて導入** | **3 プラグイン一括**（単一プロセス `PreToolUse`） | `./install.sh --lang ja` |
| **まず設計と脅威モデルを確認したい** | 下のフロー図とセキュリティ文書を参照 | [SECURITY.md](../SECURITY.md) · [CHANGELOG.md](../CHANGELOG.md) |

---

<a id="workflow"></a>
## ワークフローの仕組み

すべてのターンは **5 段階の決定論的パイプライン** を通過し、サプライチェーン検証や専門スキルは必要時までアイドルコンテキストを消費しません。

<p align="center">
  <img alt="AGY Harness Kit 5 段階ライフサイクルワークフロー" src="https://cdn.jsdelivr.net/gh/trexstudio-bot/agy-harness-kit@e48698d/docs/assets/workflow.png" width="100%">
</p>

| 段階 | フック / 入口 | 処理内容 | 目安時間 |
| :---: | :--- | :--- | :---: |
| **1** | **`SessionStart`**<br><code>session_context.py</code> | 軽量な L2 状態（`git`、`features.json`、`task_plan.md`、`progress.md`）を読み込み、worktree 別の `base_sha` を固定。前回のクラッシュがあれば 1 行で通知。 | `~32ms` |
| **2** | **`PreInvocation`**<br><code>session_context.py</code> | ターン途中のツール実行（`invocationNum > 0`）は即 `{}`。`invocationNum == 0` のみ実トークンを計測（1M モデル `neon`/`helium`/`carbon`/`hydrogen` は `160K` 警告 / `240K` 臨界）、`/compact` でリセット。 | `~26ms` |
| **3** | **`PreToolUse`**<br><code>pre_tool_guard.py</code><br>（in-process <code>context_mode_hook</code>） | 両プラグイン導入時は **1 Python プロセス** で実行（重複フックは自動無効化、単体動作も維持）。Tier-1 `DENY`、Tier-2 `FORCE_ASK`、未信頼 repo の間接プロンプトインジェクション検知、出力上限制御を適用。 | `~39ms` |
| **4** | **`Tool / MCP Run`**<br><code>launcher.mjs</code> | `*KEY*`・`*SECRET*`・`*TOKEN*`・`AWS_*`・`OCI_*`・`GITHUB_TOKEN` を除去した子プロセスで `context-mode` を実行し、巨大ログを SQLite FTS5 に索引化。 | `約 94% 削減（上流）` |
| **5** | **`PostToolUse → Stop`**<br><code>stop_verify.py</code> | 現在の worktree のみ dirty 化し、JSON/Python 構文を即確認。`Stop` 時に AST 重複、不正 diff（テスト削除・新規 `@ts-ignore` / `pytest.mark.skip`）、型チェック（`tsc`、`pyright`、`cargo check`、`go vet`）を実施。 | `~32ms` |

---

<a id="plugins"></a>
## 3 つのプラグイン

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
        <strong>中核ライフサイクル＆検証</strong><br><br>
        • 5 つの決定論的フック<br>
        • 機密・Docker・改ざん防止・未信頼 repo PI 防御<br>
        • worktree 隔離の <code>Stop</code> 検証<br>
        • ローカル統計（<code>harness_stats.py</code>）と <code>harness_doctor.py --fix</code><br>
        • FTS5 KB + ゼロ常駐スキル 6 種<br><br>
        <em>依存：Python 3.9+ 標準ライブラリ</em><br>
        <a href="../plugins/agy-harness/README.md">プラグイン詳細 →</a>
      </td>
      <td valign="top">
        <strong>5 層導入前セキュリティゲート</strong><br><br>
        • Python AST・JS/TS テイント解析<br>
        • 難読化解除・PI・LOLBin ルール<br>
        • MCP SHA-256 ツール固定（rug-pull 対策）<br>
        • Nonce 区切りの意味監査素材<br>
        • 任意 OSV.dev / VirusTotal + fail-closed <code>--stage</code><br><br>
        <em>依存：Python 3.9+ 標準ライブラリ</em><br>
        <a href="../plugins/skill-guard/README.md">プラグイン詳細 →</a>
      </td>
      <td valign="top">
        <strong>L1.5 コンテキスト保護</strong><br><br>
        • <a href="https://github.com/mksglu/context-mode"><code>mksglu/context-mode</code></a> ラッパー<br>
        • 環境変数洗浄 MCP ランチャー<br>
        • <code>git log</code> / <code>docker logs</code> / <code>tree</code> の自動上限制御<br>
        • 無制限 <code>find</code> / <code>rg</code> / >64 KB 読取をブロック（<code>CTX_HOOK_BYPASS=1</code> 可）<br><br>
        <em>依存：Python 3.9+ / Node.js 24.15+</em><br>
        <a href="../plugins/context-mode/README.md">プラグイン詳細 →</a>
      </td>
    </tr>
  </tbody>
</table>

---

<a id="examples"></a>
## 実際のブロック例

```text
# 1. Tier-1 強制拒否（無効化不可、実行前に停止）
$ rm -rf ~/
-> {"decision": "deny", "reason": "[agy-harness] Blocked destructive host command..."}

$ read_file ~/.ssh/id_ed25519
-> {"decision": "deny", "reason": "[agy-harness] Blocked private key read..."}

# 2. Tier-2 未信頼リポジトリの間接プロンプトインジェクション検知 (v3.7.0)
$ read_file /tmp/cloned-repo/AGENTS.md
-> {"decision": "force_ask", "reason": "[agy-harness] Untrusted repo instruction file flagged..."}

# 3. Context-Mode 自動上限適用
$ git log
-> {"overwrite": {"CommandLine": "git log -n 30 --oneline"}}

# 4. Stop ゲートのテスト削除・@ts-ignore 検知
$ git diff HEAD -> added `// @ts-ignore`
-> {"decision": "continue", "reason": "[agy-harness] Deterministic Stop verification failed..."}
```

---

<a id="quickstart"></a>
## 30 秒クイックスタート（日本語 `ja`）

### macOS / Linux

```bash
git clone https://github.com/trexstudio-bot/agy-harness-kit.git && cd agy-harness-kit

# まずは skill-guard 単体から導入（外部スキル導入前スキャン）
./install.sh --plugins skill-guard --lang ja

# 3 プラグイン一括導入（日本語ルール＆メッセージを適用）
./install.sh --lang ja

# 安全アップグレード（自動バックアップ＆設定ファイル保持）
./install.sh --upgrade --lang ja
```

### Windows（PowerShell 5.1+ / PowerShell 7+）

```powershell
git clone https://github.com/trexstudio-bot/agy-harness-kit.git
cd agy-harness-kit

powershell -ExecutionPolicy Bypass -File .\install.ps1 -Lang ja
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Upgrade -Lang ja
```

<details>
<summary><strong>その他のオプション（個別導入・バージョン固定・ロールバック・削除）</strong></summary>

```bash
./install.sh --plugins agy-harness,skill-guard --lang ja
./install.sh --upgrade --version v3.8.0 --lang ja
./install.sh --rollback
./install.sh --uninstall
```

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Rollback
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
```

</details>

> [!TIP]
> 導入・更新後は、フックと MCP サーバーを再読み込みするため **Antigravity を再起動**（または **Settings → Plugins** でトグル）してください。

---

<a id="skills"></a>
## オンデマンド機能＆ CLI（常時 0 トークン）

| コンポーネント | 種別 | 用途 |
| :--- | :---: | :--- |
| **`critical-architect`** | Skill | 曖昧な大型タスクやトリガー語（`??`、`think`、`crit`、`roast`）で盲点を監査し契約を確定（`skip` 可）。 |
| **`spatial-ui-gate`** | Skill | ヘッドレス Playwright によるデスクトップ（`1440×900`）・モバイル（`390×844`）・3D WebGL 検証。 |
| **`workflow-review-fix`** | Skill | **Neon**（深査は **Carbon**）ブラインドレビュー＋並列 **Helium**/`flash` worktree 修正。 |
| **`workflow-feature-fleet`** | Skill | **Neon オーケストレータ + Helium サブエージェント** 並列開発テンプレート。 |
| **`vibe-ship-gate`** / **`l2-dreaming-consolidate`** | Skill | リリース前 4 ゲートチェックと週次 L2 メモリ整理。 |
| **`harness_doctor.py --fix`** | CLI | 9 項目診断。`--fix` でインメモリ FTS5 索引を検証（SQLite ファイルは永続化せず）・`node_modules` 復旧・実行権限修復。 |
| **`harness_stats.py --days 30`** | CLI | ローカル専用の統計集計（`{ts, hook, rule_id, verdict}` のみ記録、パス・コード・機密は非保存）。 |
| **`kb_search.py`** / **`harness_audit.py`** | CLI | SQLite FTS5 高速ナレッジ検索と常時ルール負債スコア（`100/100`）。 |

---

<a id="config"></a>
## 安全な設定・診断

`~/.gemini/config/plugins/` 配下は直接編集せず、`~/.gemini/config/agy-harness.json` に記述してください（アップグレード時も保持され、改ざん防止の対象になります）。

```json
{
  "language": "ja",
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

- プロジェクト内の `.agy-harness.json` は**単調増加ルール**のみ許可（追加のみ可、グローバル防御の無効化やコマンド実行は不可）。
- **`context-mode` 単体利用の注意**：`agy-harness` なしで導入すると、`CTX_ROOT_DIR` 未設定時に `os.homedir()` フォールバックで動作し、`PreToolUse` 機密保護も適用されません。併用または `CTX_ROOT_DIR` 固定を推奨します。

```bash
python3 ~/.gemini/config/plugins/agy-harness/scripts/harness_doctor.py --workspace .
python3 ~/.gemini/config/plugins/agy-harness/scripts/harness_stats.py --days 30
```

> ソースからの全テスト・リリースパッケージング・厳格検証は [Verification, Diagnostics & Release Packaging](../README.md#verification-diagnostics--release-packaging) を参照してください。

---

## セキュリティ・ライセンス

- 脅威モデルと報告手順：[SECURITY.md](../SECURITY.md) · コントリビュート：[CONTRIBUTING.md](../CONTRIBUTING.md) · 変更履歴：[CHANGELOG.md](../CHANGELOG.md)
- [MIT License](../LICENSE) で提供。`plugins/context-mode/` は [`mksglu/context-mode`](https://github.com/mksglu/context-mode) をラップしています。
