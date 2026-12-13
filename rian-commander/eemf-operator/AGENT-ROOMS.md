# RIAN Commander — Agent Rooms

독립 브랜치 `feature/rian-commander-agent-rooms-20261213`에서 기존 미완료 기능 개발 브랜치와 운영 환경을 건드리지 않고 병렬 구현한 AI 협업 작업방 기능입니다.

## 아키텍처 및 기존 기능 재사용

별도 인증 시스템이나 중복 공동 기억 서버를 만들지 않고 기존 RIAN Commander V2 코어 모듈을 그대로 재사용합니다.

| 재사용 대상 | 모듈 | 연계 방식 |
| --- | --- | --- |
| 통합 인증 | `OwnerCenterStore`, `TenantDirectory`, `owner-center.mjs` | `__Host-rian_owner` 세션 쿠키(패스키·Google·소유자 복구 암호) 및 소유자 Bearer 토큰 재사용. 미인증 브라우저는 `/v2/permissions`로 리다이렉트 |
| 공동 기억 | `ProjectMemory` (`project-memory.mjs`) | 동일 `memory_events` 암호화 테이블에 작업방 생성·작업 상태·결과물 버전·인계·중간 개입·최종 취합을 자동 기록하고 실행 전 `roomResume()` 컨텍스트를 자동 주입 |
| 작업 인계 | `agent-handoff.mjs` | `classifyClaudeStop`, `inspectWorktree`, 민감 경로 필터와 `rian-agent-handoff/v1` 호환 패킷 구조 재사용 |
| 암호화 저장소 | `StagingSqlite` (`staging-sqlite.mjs`) | AES-256-GCM AAD 암호화 및 `PRAGMA user_version=3` 롤백 호환 additive 테이블 |
| 장기 작업·Fleet·전송 | `LongJobQueue`, `DirectTransferControl`, `TransferIntents` | 작업방 태스크에 `linked_job_id`, `linked_transfer_id`, `fleet_device_id` 참조 연결 |

## 핵심 기능 (13종)

1. **프로젝트별 AI 협업 작업방 생성**: `POST /v2/rooms/api/rooms` (`project_id`, `name`, `goal`, `workspace_path`)
2. **AI 초대 및 참여**: `POST /v2/rooms/api/rooms/:id/participants` (`claude-code`, `codex`, `antigravity`, 확장용 `chatgpt-web`, `claude-web`, `mcp-external`)
3. **총괄 AI 지정**: `POST /v2/rooms/api/rooms/:id/coordinator`
4. **AI별 역할 및 모델 설정**: `PATCH /v2/rooms/api/rooms/:id/participants/:pid` (`role`, `model`, `effort`, `sandbox`)
5. **업무 자동 분배와 병렬 실행**: `POST /v2/rooms/api/rooms/:id/tasks` (`auto_distribute: true`) + `POST /v2/rooms/api/rooms/:id/run` (동일 Wave 내 `Promise.allSettled` 병렬 실행, 의존성 Wave 순차 진행)
6. **AI 간 메시지 전달 및 결과 공유**: `POST /v2/rooms/api/rooms/:id/messages` + 작업 완료 시 `share_result` 자동 공유
7. **공동 기억 자동 연계**: `ProjectMemory` (`roomAppend` / `roomResume`) 자동 동기화
8. **작업 결과물 및 버전 관리**: `POST /v2/rooms/api/rooms/:id/artifacts`, `GET .../artifacts/:key?version=N` (불변 순차 버전 `v1, v2, ...` + SHA-256)
9. **실시간 작업 진행 상태**: `GET /v2/rooms/api/rooms/:id/events?stream=1` (SSE 스트리밍 및 폴링)
10. **사용량 한도 및 인증 오류 표시**: `classifyProviderError()`로 `QUOTA_EXCEEDED`, `RATE_LIMITED`, `AUTH_ERROR`, `CLI_UNAVAILABLE`, `TIMEOUT`, `CANCELLED` 분류 및 참여자 상태 배지 실시간 표시
11. **다른 AI로 작업 인계**: `POST /v2/rooms/api/rooms/:id/handoff` (수동 인계 + 한도/인증 오류 시 자동 인계 옵션)
12. **사용자 중간 개입 및 작업 중단**: `POST /v2/rooms/api/rooms/:id/intervene` (`steer`, `pause`, `resume`, `cancel_task`, `stop` — 실행 중 자식 CLI 프로세스 즉시 `AbortSignal`/`taskkill` 중단)
13. **최종 결과 자동 취합**: `POST /v2/rooms/api/rooms/:id/aggregate` (총괄 AI가 `final-synthesis` 버전 산출물 및 공동 기억 리포트 자동 생성)

## 공식 CLI 구독 연동 및 향후 확장

- **1차 실연동 (기존 구독 · 공식 CLI 전용, 추가 유료 API 키 미사용)**:
  - **Claude Code** (`claude.exe -p --output-format json`) — 자식 프로세스에서 유료 API 키 환경변수를 제거하여 기존 `claude.ai` 구독 사용
  - **Codex** (`codex.exe exec --json --sandbox ...`) — 유료 API 키 환경변수 제거 후 기존 ChatGPT 구독 사용
  - **Antigravity** (`agy.exe --print --output-format json`) — 기존 Antigravity 인증 세션 사용
- **2차 확장 구조**: `ExternalBridgeAdapter` (`chatgpt-web`, `claude-web`, `mcp-external`)가 기존 Owner Center / `ProjectMemory` MCP 브리지를 통해 외부 웹 AI와 동일한 방·산출물·공동 기억 프로토콜로 참여할 수 있도록 설계되어 있습니다.

## 활성화 및 보호 원칙

- 기본값은 **비활성화(OFF)**이며, 스테이징 테스트 시 `RIAN_STAGE_AGENT_ROOMS_ENABLED=1`로 명시적 옵트인합니다.
- 실제 고객자료 제공, 운영 환경 배포 및 추가 유료 API 사용은 별도 승인 대상으로 유지합니다.
