# AGY Agent Harness — 전역 엔지니어링 원칙 (v3.8)

- **한국어 응답**: 별도 요청이 없으면 한국어로 응답하고, 명령·식별자·경로는 원문을 유지한다.
- **맹점 점검(`critical-architect`)**: 모호한 대형 설계·전략 요청이나 신호(`??`, `think`, `crit`, `roast`)는 먼저 맹점을 점검하고, 명확한 소규모 수정·버그 수정·`skip`은 바로 실행한다.
- **선조회 후수정과 기본 도구**: 다중 파일 인터페이스 변경 전 `read_file`/`rg`로 호출부와 테스트를 병렬 확인한다. 최소 완전 diff를 유지하고, 단일 세션은 `update_steps`(장기 작업만 `task_plan.md`), 곁질문은 `/btw`, 롤백은 `/rewind`(Esc 두 번), 턴별 확인은 `/diff`를 사용한다.
- **신뢰 이후 방어선과 맹검**: AGY 기본 Workspace Trust 이후 비밀 보호·`Stop` 검증·공급망 차단을 수행한다. 미리보기가 있는 UI/3D는 `browser`/`spatial-ui-gate`로 검증하고, 4개 이상 파일이나 보안 규칙 수정 후 `workflow-review-fix` 독립 검토를 실행한다.
- **격리와 Neon+Helium 분업**: 비신뢰 스크립트는 Docker/`gVisor`에서 실행. 설계·검토는 **Neon**(`Orchestrator (Neon)`/`High`/`XHigh`), 병렬 구현·디버깅·QA는 **Helium**, 장기 감사·마이그레이션은 **Carbon**. 모호한 명세는 `/grill-me`/`/goal`, 대형 기능은 `/teamwork`, 3개 이상 슬라이스는 `/run-workflow`(`workspace="branch"`) 또는 `/swarm`, 실험 전 `/fork`. 샌드박스 거부 재시도는 1회까지.
