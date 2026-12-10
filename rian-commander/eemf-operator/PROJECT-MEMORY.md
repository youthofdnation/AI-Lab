# RIAN Commander 공동 프로젝트 기억

2026-12-10 기준. Commander V2 스테이징에 선택적으로 추가하는 Streamable HTTP 도구다. 같은 프로젝트를 승인받은 클라이언트가 업무 요약, 근거, 분석, 검토 이력을 이어서 사용한다. 모델 호출과 모델 선택은 각 클라이언트가 담당한다.

## 한 프로젝트에서 이어 일하기

1. 소유자가 권한센터의 **AI 공동 프로젝트 기억**에서 프로젝트와 클라이언트, 조회·기록 추가·교차검토 범위, 시간을 확인한 뒤 패스키로 승인한다. 승인받은 조회자는 해당 프로젝트에 이미 있는 기록과 승인 기간 중 추가되는 기록을 읽을 수 있다. 공유 대상이 다르면 프로젝트를 분리한다.
2. ChatGPT 프로젝트에서 공유할 대화와 자료를 선택해 근거가 있는 요약을 만든다. 연결된 클라이언트는 `rian_v2_memory_append`로 이를 기록한다. 기존 RIAN State 요약은 권한센터에서 `chat_sessions/*.json` 한 파일을 선택하고 미리 본 뒤 공유한다. 프로젝트 ID가 일치해야 한다. 합성 예시는 `chat_sessions/demo.json`이다.
3. 새 세션은 `rian_v2_memory_resume({})`으로 시작한다. `next_after`가 있으면 그 값을 `after`에 넣고 첫 페이지의 `through`를 유지해 끝까지 읽는다. 특정 주제의 원문과 이전 결정은 `rian_v2_memory_history`에서 확인한다. 이후 변경분만 읽으려면 직전 조회를 마친 `through`를 새 요청의 `after`로 사용한다.
4. 분석을 등록할 때 `kind=analysis`와 근거 식별자를 기록한다. 다른 제공자의 클라이언트가 원 근거에 접근할 수 있는 범위에서 검증하고 `review_of`에 분석 리비전을 지정한다. 근거가 부족하면 `needs_evidence`로 기록한다. 검토 결과가 충돌하면 각각의 의견과 근거를 이력에 보존한다.
5. 작업 종료 시 같은 `task_id`로 업무 상태를 추가하고 다음 계획을 `next`로 남긴다. 새 사실로 기존 결정을 정정할 때는 이전 리비전을 근거로 인용한다. 소유자는 권한센터에서 즉시 철회할 수 있다. 이미 읽은 데이터에는 수신 서비스의 보관 정책이 적용된다.

| 도구 | 허용 권한 | 반환 내용과 동작 |
| --- | --- | --- |
| `rian_v2_memory_resume` | read | 분류별 최근 기록, 업무·산출물별 현재 상태, 분석자별 최근 의견, 분석별 검토자 의견 |
| `rian_v2_memory_history` | read | 시간순 원문과 작성 주체, 서버 시각, 리비전. `kind`로 필터링 가능 |
| `rian_v2_memory_append` | append | 기본정보 overview, 맥락 context, 진행 progress, 업무 task, 결정 decision, 분석 analysis, 근거 evidence, 보고서 report, 파일 file, 지시사항 메모 instruction, 다음 계획 next |
| `rian_v2_memory_review` | review | 같은 프로젝트의 다른 제공자가 쓴 분석에 agree, disagree, needs_evidence 및 사유 추가 |

예시 입력은 순서대로 업무 기록, 분석, 분석 리비전이 2인 경우의 검토다.

```json
{"request_key":"t1-start","kind":"task","task_id":"t1","status":"in_progress","text":"재현 절차 확인"}
```

```json
{"request_key":"analysis-v1","kind":"analysis","text":"두 실행에서 같은 결과를 얻었다.","evidence":["run-1","run-2"]}
```

```json
{"request_key":"review-v1","review_of":2,"verdict":"needs_evidence","text":"두 실행의 입력 해시가 필요하다."}
```

업무 상태는 `open`, `in_progress`, `blocked`, `done`을 지원한다. 파일·보고서는 `artifact_id`, `version`, `sha256`이 필수다. 등록된 해시는 작성자가 제공한 메타데이터다. 실제 파일 검증에는 Commander의 기존 파일 접근·전송 절차와 영수증을 사용한다. `text`는 최대 4,000자, `evidence`는 각 300자 이내의 참조 최대 8개다. 참조 대상으로 자동 접속하지 않는다.

## 기존 시스템과 경계

- `staging-server.mjs`가 기존 V2 서비스에서 `/v2/collaboration/mcp`를 처리한다. `owner-center.mjs`의 소유자 세션, WebAuthn, 1회성 챌린지와 `direct-owner-oauth.mjs`의 PKCE·코드 교환을 재사용한다. 웹용 리소스와 범위는 프로젝트 전용이다.
- `staging-sqlite.mjs`의 트랜잭션과 AES-256-GCM을 사용한다. 본문과 작성자는 암호화하며 프로젝트 범위, 리비전, 재시도 식별자, 분류, 주제를 인증 데이터에 결합한다. DB에는 분류와 리비전 및 범위·주제 등의 해시가 남는다. 감사 기록에는 본문과 자격 증명을 넣지 않는다. 이전 기록 수정·삭제를 막는 트리거가 있다. 동일 클라이언트의 같은 `request_key`와 같은 입력은 원래 리비전을 반환하고 다른 입력은 충돌로 거절한다.
- Windows의 `install-v2-agent.ps1`과 macOS의 `install-v2-agent-macos.py`는 기존 Python 에이전트를 실행한다. `durable-long-jobs.mjs`와 `long-job-http.mjs`가 장치 작업, 임대, 승인과 결과를 관리한다. 일반 완료 작업의 결과 보관 기간은 7일이다. 공동 기억에 파일·메일·장치 결과를 자동 복제하지 않는다.
- 기존 64MiB 중계, 직접 mTLS 전송, Model Registry는 각자 승인한 경로와 인증을 사용한다. 공동 기억 권한으로는 해당 도구를 호출할 수 없다. AI가 기록한 지시나 검토 의견은 출처가 표시된 참고 자료다. 작업 실행 승인과 소유자 결정을 대신할 수 없다.
- RIAN State의 `STATE.md`, `DECISIONS.md`, `HANDOFF.md`와 `scripts/handoff.py`가 검증된 인수인계를 관리한다. `scripts/hook_bridge.py`는 Git 메타데이터를 다룬다. Notion 대시보드와 세션 반영은 기존 `scripts/notion_*.py`의 Git 기반 단방향 경로를 사용한다. 가져온 JSON의 `notion_sync`는 새 게시 권한을 부여하지 않는다.
- 요약 입력은 한 파일 64,000바이트 이하, 최대 100개 레코드다. `project`, `session_id`, 선택적인 `notion_sync`, `records`를 받는다. 각 레코드는 `source`, `content`, `status`, `recorded_at`이 필요하다. 세션과 순번으로 재입력을 판별한다. 이미 가져온 항목과 충돌하면 전체 입력을 롤백한다. 원문은 소유자가 전송 전에 검토한다. 알려진 토큰과 키 형식 탐지는 보조 수단이다.

## 스테이징 연결 설정

기존 V2 작업 서비스와 소유자 디렉터리에 `RIAN_STAGE_COLLABORATION_JSON`을 설정한 경우에만 활성화된다. 전송 전용 인스턴스는 설정을 거부한다. 설정 예시에서 각 클라이언트의 해시는 서로 다른 32바이트 무작위 base64url 문자열의 SHA-256 소문자 64자리로 대체한다. 원문 토큰은 해당 클라이언트의 보안 저장소에서 주입한다.

```json
[{
  "tenantId":"A","ownerId":"oa","projectId":"RIAN","projectName":"공동 연구",
  "clients":[
    {"clientId":"chat-web","provider":"chatgpt","redirectUri":"https://chatgpt.com/connector_platform_oauth_redirect","permissions":["read","append","review"],"minutes":480},
    {"clientId":"claude-web","provider":"claude","redirectUri":"https://claude.ai/api/mcp/auth_callback","permissions":["read","append","review"],"minutes":480},
    {"clientId":"gemini-cli","provider":"gemini","tokenSha256":"<gemini-token-hash>","permissions":["read","review"],"minutes":480},
    {"clientId":"codex-cli","provider":"codex","tokenSha256":"<codex-token-hash>","permissions":["read","append"],"minutes":480}
  ]
}]
```

설정 자체는 승인 대기 상태를 만든다. 허용 기간은 1~10,080분이다. 승인 대상은 고객사, 소유자, 프로젝트, 클라이언트, 제공자, 인증 수단, 권한, 시간에 묶인다. 변경된 대상에는 새 승인이 필요하다. 제공자 이름은 서버에서 정하며 AI 모델의 실제 실행이나 분석의 정확성을 증명하지 않는다.

웹 연결은 전용 HTTPS 호스트, 정확한 공급자 콜백과 소유자 선승인이 필요하다. 하나의 콜백은 한 프로젝트 클라이언트에만 배정한다. 동적 클라이언트 등록은 승인된 콜백을 해석한다. 공개 OAuth 클라이언트, S256, 정확한 리소스 URI, `project:memory`, 선택적 `offline_access`를 지원한다. 액세스 토큰은 최대 30분이며 갱신 토큰은 한 번 사용하면 교체된다. 갱신은 승인 만료 시각을 넘길 수 없다. 소유자 철회 시 발급한 토큰과 대기 중인 동의 효력을 제거한다.

Gemini CLI의 `.gemini/settings.json` 예시. 자격 증명은 클라이언트별로 구분한다.

```json
{"mcpServers":{"rian-memory":{"httpUrl":"https://commander.example/v2/collaboration/mcp","headers":{"Authorization":"Bearer ${RIAN_MEMORY_TOKEN}"},"trust":false}}}
```

Claude Code는 같은 서버 항목에서 `type: "http"`와 `url`을 사용한다. Antigravity CLI는 `serverUrl`을 사용한다. Codex는 아래 설정을 지원한다.

```toml
[mcp_servers.rian_memory]
url = "https://commander.example/v2/collaboration/mcp"
bearer_token_env_var = "RIAN_MEMORY_TOKEN"
```

## 공식 지원과 과금 경계

| 환경 | 연결 및 비용 |
| --- | --- |
| ChatGPT | 웹의 전체 MCP 연결과 쓰기 기능은 Business 및 Enterprise/Edu의 관리자 설정과 허용 범위에 따른다. 프로젝트 자료는 사용자가 선택한 요약과 근거로 연결한다. [프로젝트](https://help.openai.com/en/articles/10169521-projects-in-chatgpt) · [MCP](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt) |
| Codex | Streamable HTTP 및 환경변수 기반 Bearer 인증을 지원한다. ChatGPT 플랜 사용량과 API 키 기반 이용 조건이 구분된다. [연결](https://developers.openai.com/codex/mcp/) · [요금](https://developers.openai.com/codex/pricing/) |
| Claude 웹·Code | 웹은 Anthropic에서 도달 가능한 원격 MCP가 필요하다. 무료 플랜은 사용자 지정 커넥터 한 개로 제한된다. Code는 HTTP 및 stdio를 지원한다. [원격 커넥터](https://support.claude.com/en/articles/11175166-getting-started-with-custom-connectors-using-remote-mcp) · [Claude Code](https://code.claude.com/docs/en/mcp) |
| Gemini 웹 | 개인 계정용 커스텀 앱은 미국 거주 만 18세 이상, 영어, 기록 사용 등 조건이 있다. 업무·학교 계정은 별도 제품의 관리자 정책을 확인해야 한다. [개인 계정](https://support.google.com/gemini/answer/17209137?hl=en) · [Gemini Enterprise](https://support.google.com/g/answer/17106276?hl=en) |
| Gemini CLI | 로컬 MCP 연결 확인은 모델 사용권과 독립적이다. Google은 2026-06-18부터 기존 CLI의 개인 무료·AI Pro·Ultra 요청 지원을 종료하고 Antigravity로 전환했다. Code Assist Standard·Enterprise에는 별도 조건이 적용된다. [공식 전환 공지](https://developers.googleblog.com/an-important-update-transitioning-gemini-cli-to-antigravity-cli/) · [기존 MCP](https://geminicli.com/docs/tools/mcp-server/) · [Antigravity MCP](https://antigravity.google/docs/cli/mcp/) |
| API | OpenAI Responses와 Claude Messages는 원격 MCP 도구 연동을 제공한다. 웹 구독과 API 결제를 별도로 관리한다. [OpenAI MCP](https://developers.openai.com/api/docs/guides/tools-connectors-mcp) · [OpenAI 과금](https://help.openai.com/en/articles/8156019-how-can-i-move-my-chatgpt-subscription-to-the-api) · [Claude MCP](https://platform.claude.com/docs/en/agents-and-tools/mcp-connector) · [Claude 과금](https://support.claude.com/en/articles/9876003-why-is-claude-api-usage-billed-separately-from-my-paid-claude-plan) |
| Gemini API 및 향후 모델 | Google Python SDK는 Gemini Developer API에서 실험적 MCP 세션을 지원한다. 모델별 무료 한도와 유료 사용량을 확인해야 한다. 다른 모델도 표준 MCP 클라이언트 또는 승인한 도구만 전달하는 어댑터를 사용할 수 있다. [Google SDK](https://github.com/googleapis/python-genai/blob/main/README.md) · [API 가격](https://ai.google.dev/gemini-api/docs/pricing) |

## 검증 범위

`node --test project-memory.test.mjs`는 임시 SQLite, 가상 WebAuthn 인증기의 실제 서명, 로컬 HTTP로 승인, 재시도, 타 프로젝트 격리, 복원, 교차검토와 웹 OAuth를 검사한다. 외부 실행 파일이 준비된 경우 `RIAN_TEST_CLAUDE_CLI`, `RIAN_TEST_CODEX_CLI`, `RIAN_TEST_GEMINI_CLI`를 각각 실행 파일 또는 Gemini의 JS 엔트리 경로로 지정한다. `RIAN_TEST_GEMINI_CLIENT`는 같은 버전의 `Client`와 `createTransport`를 내보내는 번들 경로다. 번들 내부 API는 이 호환성 시험에만 사용한다.

격리 실행에서 Gemini CLI 0.73.0과 Claude Code 2.1.337의 연결, Codex 0.174.0-alpha.17의 읽기 전용 도구 목록, Gemini 번들 클라이언트의 조회·검토·재조회가 통과했다. 웹 OAuth는 합성 콜백과 임시 토큰으로 검증했다. 실제 웹 계정과 프로젝트 연결, 실데이터 공유 및 독립 모델의 추론은 별도 실증이 필요하다.
    {"clientId":"antigravity-local","provider":"antigravity","tokenSha256":"<antigravity-token-hash>","permissions":["read","append","review"],"minutes":30},
    {"clientId":"claude-code","provider":"claude","tokenSha256":"<independent-cli-token-hash>","permissions":["read","append","review"],"minutes":30},
