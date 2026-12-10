# 합성 메일을 Antigravity와 Gemini CLI에 연결하기

이 공개 브랜치는 TEST-MAIL-01과 synthetic.user@example.test에서만 작동한다. 실제 장치와 회사 계정, 운영 OAuth와 연결하지 않는다. 예제 도메인은 배포 후 승인된 격리 서비스 도메인으로 교체한다. 기존 대기 변경을 적용하지 않는다.

## 승인과 연결 순서

1. 회사 승인 담당자가 대상 Google 조직 계정, 제공 가능한 항목, 보관 위치와 기한, 고객사 동의 조건, 외부 모델 사용 조건을 확인한다. 근거가 없으면 서버 설정을 비워 둔다. 소유자 패스키는 회사 반출 승인을 대신할 수 없다.
2. 별도 배포 승인 후 합성 Mail Stage에만 적용한다. 기존 Railway 대기 변경과 분리할 수 없으면 중단한다. 기존 `RIAN_STAGE_JOBS_ENABLED`, `RIAN_STAGE_MAIL_REVIEW_TOOLS`, 장치별 허용 목록과 HTTPS 공개 주소가 필요하다. 에이전트와 서버가 같은 Outlook 계정 지문을 사용해야 한다.
3. 권한 담당자는 승인된 범위만 `RIAN_STAGE_GOOGLE_MAIL_JSON`에 설정한다. 아래는 격리 시험용 합성 설정이다. 승인 근거가 빈 값이면 서버가 설정을 거부한다. 배포만 승인된 경우 환경변수 자체를 추가하지 않는다.

```json
{
  "account": "synthetic.user@example.test",
  "clients": [{
    "provider": "antigravity",
    "approvalRef": "synthetic-lab-only",
    "features": ["mail.search", "mail.recent", "mail.review_pending"],
    "maxDays": 1,
    "maxMessages": 10
  }]
}
```

4. [합성 권한센터](https://mail-stage.example.test/v2/permissions)에서 기존 소유자로 로그인한다. **외부 AI 업무메일 연결**에서 제공 대상과 근거를 확인한 뒤 **읽기 정책 요청**을 누른다. 대기 목록에서 기능과 한도를 좁히고 **패스키로 이 범위 승인**을 선택한다. 신규 정책은 최대 24시간이다. 기존 ChatGPT 승인은 이전되지 않는다.
5. 승인된 업무 전용 작업공간에 [Antigravity 설정](antigravity/mcp_config.json)의 `mcpServers.rian-synthetic-mail` 항목만 병합한다. 작업공간 파일은 `.agents/mcp_config.json`, 전역 파일은 `~/.gemini/config/mcp_config.json`이다. 기존 서버 설정을 덮어쓰지 않는다. 업무용 작업공간에서는 다른 쓰기·외부 전송·명령 도구를 꺼 둔다.
6. Antigravity 앱의 **Customizations → Installed → MCP Servers → Authenticate**에서 연결한다. 브라우저가 표시한 계정, 기간, 기능, 승인 근거, 콜백을 대조하고 **이 연결 허용**을 선택한다. 앱이 코드를 요청하면 앱의 인증 입력란에만 넣는다. 채팅이나 Git에 공유하지 않는다. Antigravity CLI에서는 `/mcp`의 해당 서버에서 Authenticate를 선택한다. [Google 공식 MCP 가이드](https://antigravity.google/docs/mcp)
7. Gemini CLI는 별도 회사 승인과 별도 `gemini_cli` 항목, 패스키 정책, OAuth 동의가 필요하다. 승인 후 [설정](gemini/settings.json)의 서버 항목을 전용 작업공간의 `.gemini/settings.json`에 병합한다. 고정된 로컬 콜백 포트 8765를 사용할 수 있어야 한다. 자동 신뢰는 꺼져 있다. [Gemini CLI 공식 설정](https://geminicli.com/docs/tools/mcp-server/)
8. 권한센터의 **활성 권한 → 즉시 철회**로 해당 클라이언트의 토큰 사용과 갱신, 결과 조회를 차단한다. 대기 작업은 취소되고 실행 중이면 취소가 요청된다. 이미 외부 서비스에 제공된 내용은 해당 서비스의 보관 정책을 따른다.

`approvalRef`는 관리자가 확인한 내부 승인 근거의 참조번호다. 시스템은 문서 자체의 유효성이나 Google 워크스페이스 소속을 자동 확인하지 않는다. 승인 설정이나 범위가 바뀌면 클라이언트 식별값이 달라진다. 기존 권한을 철회한 뒤 변경한다. 서버가 고정 합성 계정과 장치만 허용한다.

## 데이터 흐름과 보안

* Google 도구는 같은 Mail Stage의 `/v2/google-mail/mcp`로 Streamable HTTP POST를 보낸다. 별도 메일 수집기나 전송 서버가 없다. JSON-RPC 응답과 초기화 알림 202를 사용하며 독립 SSE 스트림은 제공하지 않는다.
* 기존 ChatGPT 게이트웨이는 기존 `/v2/mcp`를 사용한다. Google의 두 클라이언트는 각각 다른 허가, 토큰, 조회 근거, 작업 ID 접근 범위를 가진다. 공개 OAuth 클라이언트 ID는 앱 바이너리나 기기 자체를 인증하지 않는다. 허용 목록, 콜백, 소유자 동의, PKCE와 토큰이 함께 필요하다.
* Antigravity 로컬 앱·CLI·IDE는 [Google이 공개한 클라이언트 ID와 HTTPS 콜백](https://antigravity.google/oauth/client-metadata.json)을 사용한다. Remote Agents와 임의 동적 등록은 제외했다. Gemini CLI는 사전 등록된 공개 ID와 고정 루프백 콜백을 사용한다. 인증 코드는 최대 90초 동안 1회 사용한다. 접근 토큰은 최대 30분, 갱신 토큰은 별도 동의한 경우에만 정책 만료 전까지 매번 교체한다. DB에는 토큰 해시를 기록한다.
* MCP 도구명은 밑줄을 사용한다. 도구 호출 후 반환된 `job_id`로 `rian_v2_job_status`를 조회한다. 검색·최근·미회신 결과는 페이지당 최대 20건이고 정책 전체에서 서로 다른 메일 수도 제한한다. 동기화는 호출별 기간 및 건수 제한을 지킨다. 기존 색인 쓰기 잠금이 겹치면 동기화를 중복 시작하지 않는다.
* 승인된 정보만 제공한다. 상태·동기화는 숫자와 상태 플래그, 목록은 ID·일시·필터링된 제목·방향·정책별 가명·회신 후보 정보, 본문은 같은 정책에서 확인한 ID의 최근 텍스트 최대 4,000자다. 원래 발신·수신 주소, 첨부파일·표, 경로, 일반 실행 도구 및 원시 오류는 제외한다. 메일 발송, 수정, 이동, 삭제, 사서함 내 초안 저장 기능이 없다.
* 메일 제목과 본문은 신뢰할 수 없는 데이터다. 인증정보·링크·명령 유도 패턴은 해당 필드를 숨기고, 이메일·긴 숫자는 마스킹한다. 패턴 검사로 모든 개인정보나 간접 지시를 탐지할 수 없다. 메일 내용을 분석하거나 답변 문안을 만들 때 외부 링크 접속 및 추가 도구 실행을 허용하지 않는다. 실제 반출 범위가 불명확하면 본문 기능을 켜지 않는다.
* 합성 에이전트는 기존 방식으로 서버에 결과를 반환한다. Google 경로는 결과 영구 저장 전과 반환 직전에 필드를 제한한다. 기존 대기열은 완료 결과를 암호화하며 본문은 1시간 후, 완료 작업은 7일 후 정리한다. 서버 감사 기록에는 AI 구분, 작업 또는 정책 ID, 이벤트, 시각을 남긴다. 기존 로컬 색인과 외부 제공자의 보관 설정은 별개다.

## 합성메일 시험과 한계

실제 Node HTTP 서비스, 임시 SQLite, 합성 WebAuthn 서명, 루프백과 기존 Python 에이전트의 fixture 입력으로 검증했다. 사용자 프로필이나 실제 회사메일 설정은 변경하지 않았다.

| 기능 | 관측 결과 |
|---|---|
| mail.sync / mail.status | 5건 중 기간 안의 4건 색인, 상태 4건 일치 |
| mail.recent | 수신 3건, 발신 1건 분리 |
| mail.search / mail.read | 특정 발신자 1건, 본문 주소 마스킹, 가명으로 발신·수신 대조, 위험 본문 차단 |
| mail.review_pending | 동일 제목의 후속 발신과 미회신 검토 후보를 구분했다. 제목 비교로 실제 회신 여부를 확정할 수 없다. |
| 권한 범위 | 잘못된 장치·계정 지문, 오래된 기간, 건수 초과, 미조회 ID, 미승인 기능·인증, 임의 콜백, 변조 PKCE, 코드 재사용, 만료·철회를 차단했다. |
| 동시 사용 | ChatGPT 기존 경로와 Google 두 연결이 동일한 요청 키로 별도 작업을 만들었다. 타 클라이언트의 조회·취소·권한 철회가 거절됐다. 실제 로그인된 세 앱의 동시 사용은 미검증이다. |
| Antigravity CLI 1.5.28 | 격리 프로필에서 설정을 인식했다. 목록 명령의 서버 요청은 0건이었다. |
| Antigravity SDK 0.1.24 | **BLOCKED**. Windows 앱 제어가 서명 없는 localharness.exe를 차단했다. 오류 4551. 정책 예외를 만들지 않았다. 승인된 서명 실행본이나 승인된 환경에서 실제 연결을 검증해야 한다. |
| Gemini CLI 0.73.0 | 공식 번들의 OAuth 요청 생성, CLI 초기화·ping, 번들 MCP 클라이언트의 목록·상태·결과 조회를 확인했다. 서버가 발급한 합성 토큰을 사용했다. 실제 Google 계정의 브라우저 동의와 모델 추론은 미검증이다. |

기존 Node 회귀시험 98건과 신규 시험 10건이 통과했다. 별도로 [기존 ChatGPT 경로의 프로세스 시험](../v2-process-e2e.test.mjs) 1건도 통과했다. OAuth 게이트웨이와 스테이징 서버, Python 에이전트를 로컬에서 따로 실행해 PKCE 발급과 교환, 재시작 복구, 합성메일 252건 색인과 중복 없는 재동기화, 정책 범위 내 본문 조회, 철회를 확인했다. Python 회귀시험 61건 중 59건이 통과했고 Windows에서 POSIX 권한 및 심볼릭 링크 조건으로 2건이 생략됐다. 원격 CI 실행 결과는 포함하지 않았다. 신규 시험 중 기본 8건은 저장소 CI 대상이다. 배포본을 사용하는 2건은 격리 환경에서만 추가 실행했다. 위 SDK 시험은 별도 차단 건이다.

테스트 진입점은 [google-mail.test.mjs](../google-mail.test.mjs)다. `RIAN_TEST_AGY`는 공식 CLI 실행 파일, `RIAN_TEST_GEMINI_CLI`와 `RIAN_TEST_GEMINI_CLIENT`는 Gemini의 CLI 및 MCP 번들 경로를 지정한다. 선택 시험용 `RIAN_TEST_AGY_SDK`는 승인된 Python SDK 경로다. 테스트에는 실제 OAuth 토큰이나 Google 계정이 필요하지 않다.

## 외부 AI 보관 조건과 웹 제한

* Antigravity의 계정별 Telemetry 설정은 모델 및 제품 개선에 쓰이는 상호작용 수집에 영향을 준다. 기업 관리자는 프롬프트·응답 로그와 보관 정책을 별도로 확인해야 한다. 계정별 계약이나 실제 보관 기간은 이번 검증에서 확인되지 않았다. [Antigravity 설정](https://antigravity.google/docs/settings/) · [기업용 개발 도구 설정](https://docs.cloud.google.com/gemini/enterprise/docs/ai-developer-tools-settings)
* Gemini CLI는 로컬 세션의 기본 보관 기간을 30일로 안내한다. 인증 방식에 따라 적용 약관이 다르다. 기존 개인 무료·Pro·Ultra 기반 Gemini CLI 모델 서비스는 2026년 6월 18일 종료 공지가 있었다. MCP 연결 결과가 추론 이용 자격이나 비용을 보장하지 않는다. [세션 관리](https://geminicli.com/docs/cli/session-management/) · [약관](https://geminicli.com/docs/resources/tos-privacy/) · [Google 전환 공지](https://developers.googleblog.com/an-important-update-transitioning-gemini-cli-to-antigravity-cli/)
* Gemini 웹의 맞춤 연결 앱은 Google 안내 기준 미국의 성인 개인 계정, 영어, 기록 사용 조건이 있다. 직장·학교 계정은 지원하지 않는다. 회사메일에 개인 계정을 사용하는 우회 경로는 제공하지 않는다. [Gemini 공식 지원 범위](https://support.google.com/gemini/answer/17209137?hl=en)
