<div align="center">
  <img alt="AGY Harness Kit — Antigravity용 결정적 안전 가드레일, 5계층 Skill/MCP 보안, 컨텍스트 제어" src="https://cdn.jsdelivr.net/gh/trexstudio-bot/agy-harness-kit@e48698d/docs/assets/hero.png" width="100%">

  <p>
    <a href="https://github.com/trexstudio-bot/agy-harness-kit/releases/tag/v3.8.0"><img src="https://img.shields.io/badge/release-v3.8.0-0284C7?style=flat-square" alt="Release v3.8.0"></a>
    <a href="https://github.com/trexstudio-bot/agy-harness-kit/actions/workflows/ci.yml"><img src="https://github.com/trexstudio-bot/agy-harness-kit/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI Status"></a>
    <img src="https://img.shields.io/badge/python-3.9%2B%20stdlib%20only-059669?style=flat-square" alt="Python 3.9+ stdlib only">
    <img src="https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-475569?style=flat-square" alt="Cross-platform">
    <img src="https://img.shields.io/badge/locales-9%20languages-0EA5E9?style=flat-square" alt="9 Languages">
    <a href="../LICENSE"><img src="https://img.shields.io/badge/license-MIT-7C3AED?style=flat-square" alt="MIT License"></a>
  </p>

  <p>
    <a href="#workflow"><strong>워크플로우</strong></a> &nbsp;·&nbsp;
    <a href="#plugins"><strong>3개 플러그인</strong></a> &nbsp;·&nbsp;
    <a href="#examples"><strong>차단 예시</strong></a> &nbsp;·&nbsp;
    <a href="#quickstart"><strong>30초 빠른 시작</strong></a> &nbsp;·&nbsp;
    <a href="#skills"><strong>온디맨드 도구</strong></a> &nbsp;·&nbsp;
    <a href="#config"><strong>설정</strong></a>
  </p>

  <p>
    <a href="../README.md">English</a> &nbsp;|&nbsp;
    <a href="./README.zh-HK.md">廣東話 (zh-HK)</a> &nbsp;|&nbsp;
    <a href="./README.zh-TW.md">繁體中文 (zh-TW)</a> &nbsp;|&nbsp;
    <a href="./README.zh-CN.md">简体中文 (zh-CN)</a> &nbsp;|&nbsp;
    <a href="./README.ja.md">日本語 (ja)</a> &nbsp;|&nbsp;
    <strong>한국어 (ko)</strong> &nbsp;|&nbsp;
    <a href="./README.es.md">Español (es)</a> &nbsp;|&nbsp;
    <a href="./README.de.md">Deutsch (de)</a> &nbsp;|&nbsp;
    <a href="./README.fr.md">Français (fr)</a>
  </p>
</div>

---

## 사고가 나기 전에 4가지 AI 에이전트 재해를 차단하세요

프롬프트 규칙만으로는 긴 대화나 신뢰할 수 없는 저장소 앞에서 쉽게 무시됩니다. **AGY Harness Kit**은 Antigravity 2.43.1+의 기본 Workspace Trust(제한 모드)를 보완하는 **신뢰 이후 방어 계층**입니다. **단일 프로세스 결정적 훅**(중앙값 약 39 ms, Python 외부 의존성 0개, 상시 규칙 7줄)으로 비밀 보호, 출력 제한, 공급망 검사, 테스트 조작 방지를 강제합니다. 기본 **`/btw`**, **`/rewind`**(Esc 두 번), 턴별 **`/diff`**와 함께 사용하세요.

| 실제 위협 | 즉각적인 결정적 방어 | 진입점 |
| :--- | :--- | :--- |
| **1. 악성 스킬의 비밀번호 탈취(예: 2026년 12월 LeaderboardCoup / `skills.sh`)** | 설치 **전** 5계층 스캔(Python AST + JS/TS taint, dropper/LOLBin 규칙, MCP SHA-256 고정, fail-closed `--stage`) | **`skill-guard`** *(단독 즉시 시작 가능)* |
| **2. `.env`, SSH 개인키, API 토큰 유출** | `PreToolUse`에서 위험한 셸, Docker 탈출, 브라우저 자격 증명, `~/.ssh` / `.env` 읽기를 실행 전 `DENY` / `FORCE_ASK` | **`agy-harness`** |
| **3. 테스트 삭제나 `@ts-ignore`로 가짜 통과 만들기** | `Stop` 게이트가 삭제된 테스트, 신규 `@ts-ignore` / `pytest.mark.skip`, 구문·AST 중복을 탐지하고 `tsc` / `pyright` / `cargo check` / `go vet` 실행 | **`agy-harness`** |
| **4. 컨텍스트 저하 및 무제한 `git log` / `rg` / >64 KB 덤프** | 단일 프로세스 자동 제한(`git log -n 30 --oneline`) + 환경 변수 정리된 FTS5 MCP 샌드박스(상위 `mksglu/context-mode` 벤치마크 기준 약 94% 절감) + 1M 창 계측(`neon`, `helium`, `carbon`, `hydrogen`) | **`context-mode`** *(`agy-harness`와 단일 프로세스 실행)* |

### 이 저장소가 처음이신가요? 10초 만에 시작 경로 고르기

| 목적 | 추천 경로 | 명령어 / 링크 |
| :--- | :--- | :--- |
| **외부 Skill 설치 전 스캔만 먼저 사용** | **`skill-guard`** 단독 설치 (5계층 스캔) | `./install.sh --plugins skill-guard --lang ko` |
| **일상 보안·검증·토큰 절약을 한 번에 적용** | **3개 플러그인 전체** (단일 프로세스 `PreToolUse`) | `./install.sh --lang ko` |
| **먼저 구조와 위협 모델을 살펴보고 싶음** | 아래 워크플로우와 보안 문서 확인 | [SECURITY.md](../SECURITY.md) · [CHANGELOG.md](../CHANGELOG.md) |

---

<a id="workflow"></a>
## 워크플로우 동작 방식

모든 턴은 **5단계 결정적 파이프라인**을 거치며, 공급망 검사와 전문 스킬은 필요할 때만 로드됩니다.

<p align="center">
  <img alt="AGY Harness Kit 5단계 라이프사이클 워크플로우" src="https://cdn.jsdelivr.net/gh/trexstudio-bot/agy-harness-kit@e48698d/docs/assets/workflow.png" width="100%">
</p>

| 단계 | 훅 / 진입점 | 동작 | 평균 시간 |
| :---: | :--- | :--- | :---: |
| **1** | **`SessionStart`**<br><code>session_context.py</code> | 가벼운 L2 상태(`git`, `features.json`, `task_plan.md`, `progress.md`)를 불러오고 worktree별 `base_sha` 고정. 이전 세션 크래시 시 1줄 알림 표시. | `~32ms` |
| **2** | **`PreInvocation`**<br><code>session_context.py</code> | 턴 중간 도구 호출(`invocationNum > 0`)은 즉시 `{}` 반환. `invocationNum == 0`에서만 실제 토큰 계측(1M 모델 `160K` 경고 / `240K` 임계), `/compact` 시 초기화. | `~26ms` |
| **3** | **`PreToolUse`**<br><code>pre_tool_guard.py</code><br>(in-process <code>context_mode_hook</code>) | 동시 설치 시 **Python 프로세스 1개**만 실행(중복 훅 자동 비활성화, 단독 설치 호환 유지). Tier-1 `DENY`, Tier-2 `FORCE_ASK`, 비신뢰 저장소 간접 프롬프트 인젝션 탐지 및 출력 제한 적용. | `~39ms` |
| **4** | **`Tool / MCP Run`**<br><code>launcher.mjs</code> | `*KEY*`, `*SECRET*`, `*TOKEN*`, `AWS_*`, `OCI_*`, `GITHUB_TOKEN`을 제거한 자식 프로세스에서 `context-mode`를 실행하고 대용량 로그를 SQLite FTS5에 인덱싱. | `~94% 절감 (상위)` |
| **5** | **`PostToolUse → Stop`**<br><code>stop_verify.py</code> | 현재 worktree만 dirty로 표시하고 JSON/Python 구문을 즉시 확인. `Stop` 시 AST 중복, 조작 diff(테스트 삭제·`@ts-ignore`·`pytest.mark.skip`), 타입 체크 실행. | `~32ms` |

---

<a id="plugins"></a>
## 3개 플러그인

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
        <strong>핵심 라이프사이클 &amp; 검증</strong><br><br>
        • 5개 결정적 라이프사이클 훅<br>
        • 비밀·Docker·변조 방지·비신뢰 repo PI 게이트<br>
        • worktree 격리 <code>Stop</code> 검증<br>
        • 로컬 통계(<code>harness_stats.py</code>) &amp; <code>harness_doctor.py --fix</code><br>
        • FTS5 KB + 상시 0토큰 스킬 6종<br><br>
        <em>의존성: Python 3.9+ 표준 라이브러리</em><br>
        <a href="../plugins/agy-harness/README.md">플러그인 문서 →</a>
      </td>
      <td valign="top">
        <strong>5계층 설치 전 보안 게이트</strong><br><br>
        • Python AST·JS/TS 테인트 분석<br>
        • 난독화 해제·PI·LOLBin 규칙<br>
        • MCP SHA-256 고정(rug-pull 방지)<br>
        • Nonce 분리 시맨틱 감사 자료<br>
        • 선택 OSV.dev / VirusTotal + fail-closed <code>--stage</code><br><br>
        <em>의존성: Python 3.9+ 표준 라이브러리</em><br>
        <a href="../plugins/skill-guard/README.md">플러그인 문서 →</a>
      </td>
      <td valign="top">
        <strong>L1.5 컨텍스트 보호</strong><br><br>
        • <a href="https://github.com/mksglu/context-mode"><code>mksglu/context-mode</code></a> 래퍼<br>
        • 환경 변수 정리 MCP 런처<br>
        • <code>git log</code> / <code>docker logs</code> / <code>tree</code> 자동 제한<br>
        • 무제한 <code>find</code> / <code>rg</code> / >64 KB 읽기 차단(<code>CTX_HOOK_BYPASS=1</code>)<br><br>
        <em>의존성: Python 3.9+ &amp; Node.js 24.15+</em><br>
        <a href="../plugins/context-mode/README.md">플러그인 문서 →</a>
      </td>
    </tr>
  </tbody>
</table>

---

<a id="examples"></a>
## 실제 차단 예시

```text
# 1. Tier-1 강제 거부 (해제 불가, 실행 전 차단)
$ rm -rf ~/
-> {"decision": "deny", "reason": "[agy-harness] Blocked destructive host command..."}

$ read_file ~/.ssh/id_ed25519
-> {"decision": "deny", "reason": "[agy-harness] Blocked private key read..."}

# 2. Tier-2 비신뢰 저장소 간접 프롬프트 인젝션 탐지 (v3.7.0)
$ read_file /tmp/cloned-repo/AGENTS.md
-> {"decision": "force_ask", "reason": "[agy-harness] Untrusted repo instruction file flagged..."}

# 3. Context-Mode 자동 제한
$ git log
-> {"overwrite": {"CommandLine": "git log -n 30 --oneline"}}

# 4. Stop 게이트 테스트 삭제 / @ts-ignore 탐지
$ git diff HEAD -> added `// @ts-ignore`
-> {"decision": "continue", "reason": "[agy-harness] Deterministic Stop verification failed..."}
```

---

<a id="quickstart"></a>
## 30초 빠른 시작 (한국어 `ko`)

### macOS / Linux

```bash
git clone https://github.com/trexstudio-bot/agy-harness-kit.git && cd agy-harness-kit

# skill-guard만 가볍게 시작하기 (외부 스킬 설치 전 검사)
./install.sh --plugins skill-guard --lang ko

# 3개 플러그인 전체 설치 (한국어 규칙 및 메시지 적용)
./install.sh --lang ko

# 안전 업그레이드 (자동 백업 및 사용자 설정 보존)
./install.sh --upgrade --lang ko
```

### Windows (PowerShell 5.1+ / PowerShell 7+)

```powershell
git clone https://github.com/trexstudio-bot/agy-harness-kit.git
cd agy-harness-kit

powershell -ExecutionPolicy Bypass -File .\install.ps1 -Lang ko
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Upgrade -Lang ko
```

<details>
<summary><strong>추가 옵션 (선택 설치, 버전 고정, 롤백, 제거)</strong></summary>

```bash
./install.sh --plugins agy-harness,skill-guard --lang ko
./install.sh --upgrade --version v3.8.0 --lang ko
./install.sh --rollback
./install.sh --uninstall
```

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Rollback
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
```

</details>

> [!TIP]
> 설치 또는 업그레이드 후 훅과 MCP 서버를 다시 불러오려면 **Antigravity를 재시작**(또는 **Settings → Plugins**에서 토글)하세요.

---

<a id="skills"></a>
## 온디맨드 스킬 및 CLI 도구 (상시 0 토큰)

| 구성 요소 | 유형 | 역할 |
| :--- | :---: | :--- |
| **`critical-architect`** | Skill | 모호한 대형 작업이나 트리거어(`??`, `think`, `crit`, `roast`)에서 맹점 점검 후 실행 계약 정리(`skip` 가능). |
| **`spatial-ui-gate`** | Skill | 헤드리스 Playwright 데스크톱(`1440×900`)·모바일(`390×844`)·3D WebGL 검증. |
| **`workflow-review-fix`** | Skill | **Neon**(심층 감사는 **Carbon**) 블라인드 리뷰 + 병렬 **Helium**/`flash` worktree 수정. |
| **`workflow-feature-fleet`** | Skill | **Neon 오케스트레이터 + Helium 서브에이전트** 병렬 개발 템플릿. |
| **`vibe-ship-gate`** / **`l2-dreaming-consolidate`** | Skill | 출시 전 4단계 체크리스트 및 주간 L2 메모리 정리. |
| **`harness_doctor.py --fix`** | CLI | 9개 항목 점검. `--fix`로 메모리 내 FTS5 인덱스 검증(SQLite 파일 미저장), `node_modules` 복구, 권한 수정. |
| **`harness_stats.py --days 30`** | CLI | 로컬 전용 통계 요약(`{ts, hook, rule_id, verdict}`만 저장, 경로·코드·비밀 미저장). |
| **`kb_search.py`** / **`harness_audit.py`** | CLI | SQLite FTS5 고속 검색 및 상시 규칙 부채 점수(`100/100`). |

---

<a id="config"></a>
## 업그레이드 안전 설정 및 진단

`~/.gemini/config/plugins/` 내부 파일을 직접 수정하지 말고 `~/.gemini/config/agy-harness.json`에 설정하세요(업그레이드 시 유지되며 변조 방지 보호 대상입니다).

```json
{
  "language": "ko",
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

- 프로젝트 `.agy-harness.json`은 **단조 강화 규칙**만 허용합니다(비밀 규칙 추가만 가능, 전역 보안 비활성화 및 호스트 명령 실행 불가).
- **`context-mode` 단독 설치 주의**: `agy-harness` 없이 설치하면 `CTX_ROOT_DIR` 미지정 시 `os.homedir()` 폴백으로 실행되며 `PreToolUse` 비밀 차단이 없습니다. 함께 설치하거나 `CTX_ROOT_DIR`을 고정하세요.

```bash
python3 ~/.gemini/config/plugins/agy-harness/scripts/harness_doctor.py --workspace .
python3 ~/.gemini/config/plugins/agy-harness/scripts/harness_stats.py --days 30
```

> 소스 테스트, 릴리스 패키징 및 CLI 엄격 검증 명령은 [Verification, Diagnostics & Release Packaging](../README.md#verification-diagnostics--release-packaging)을 참고하세요.

---

## 보안 및 라이선스

- 위협 모델 및 제보 절차: [SECURITY.md](../SECURITY.md) · 기여 가이드: [CONTRIBUTING.md](../CONTRIBUTING.md) · 변경 내역: [CHANGELOG.md](../CHANGELOG.md)
- [MIT License](../LICENSE) 라이선스. `plugins/context-mode/`는 [`mksglu/context-mode`](https://github.com/mksglu/context-mode)를 래핑합니다.
