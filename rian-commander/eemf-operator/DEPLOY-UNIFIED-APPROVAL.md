# 통합 승인 운영 반영 절차 (Mac 스테이지 · EEM Gateway · 로그인 한 번)

브랜치 `feature/rian-commander-v2-unified-approval-20261207`의 최신 커밋(이 문서가 들어 있는 커밋)을 배포한다.

**배포 기록 (2026-12-07, 소유자 승인)**
- Mac 스테이지
  - 서비스 `rian-v2-mac-stage`는 브랜치 `feature/rian-commander-v2-eem-research-20261207`을 따라 배포된다.
  - Railway가 브랜치 목록을 불러오지 못해 연결 브랜치를 바꿀 수 없었다. 그래서 그 브랜치를 8271bc5에서 6642de4로 fast-forward하고 "Deploy latest commit"으로 배포했다.
  - 되돌릴 때는 배포 이력의 8271bc5 배포를 다시 배포한다.
  - 실기기 클릭 승인 1건을 통과했다(작업 379235dd, 저장장치 조회 SUCCEEDED).
- Gateway
  - 서비스 `rian-eemf-owner-gateway`는 Bun Function이다. 코드는 Railway의 Source Code 편집기에 있다.
  - 운영 중이던 코드는 `ce6106f`의 배포본이었다(SHA-256 45046465…, 96,608바이트). 배포 브랜치 끝의 배포본(c1ccd75)이 아니었다.
  - 배포 브랜치를 6642de4로 이어 붙였고, CI가 만든 `572f0d6` 배포본(SHA-256 7c6d5088…, 52,125바이트)을 편집기에 넣었다. 편집기 내용의 SHA-256을 확인한 뒤 Deploy Changes로 배포했다.
  - 되돌릴 때는 `git show ce6106f:rian-commander/eemf-operator/gateway.deploy.min.js`의 내용을 같은 방법으로 넣는다.
기능 설명은 `APPROVAL-CENTER.md`에 있다.

이 문서의 각 단계는 소유자가 승인하고 직접 하거나, Railway 권한이 있는 작업자가 한다.
Claude 세션에는 Railway 접근 권한이 없다.

## 0. 결정할 것 (권장안)

| 결정 | 권장 | 이유 |
|---|---|---|
| Gateway 배포 방식 | **(a) 지금처럼 Railway Function, 묶음 배포본** | 배포 경로와 주소가 그대로다. 묶음 배포본은 52,125바이트로 한도(98,295바이트) 안이다. CI가 실제 Bun에서 묶기 전과 같은 화면·내보내기·로그인 한 번 동작을 확인했다. (b) 일반 서비스 이전은 새 서비스, 주소, 시작 설정이 필요하다. 크기 한도에 다시 닿을 때 검토한다. |
| 순서 | **Mac 스테이지 → Gateway → 로그인 한 번 키 → (선택) EEM V2 스테이지** | EEM PC를 바꿀 수 있는 유일한 경로가 Gateway다. 그래서 Gateway는 Mac 스테이지가 정상임을 확인한 뒤에 바꾼다. 키는 양쪽이 새 코드일 때만 쓸 수 있다. |
| 기능 켜기 | **새 변수 없이 먼저 배포** | 모드를 고르지 않은 장치는 지금 동작을 유지한다. 로그인 한 번은 키를 넣기 전까지 꺼져 있다. |

## 1. 배포 전 확인

1. **운영본과 GitHub 일치 확인 (Gateway).**
   - 운영 `/health`에 `v2_jobs` 항목이 없으면 지금처럼 배포 브랜치 2ea75d8(배포본 c1ccd75)이다.
   - 다르면 멈추고, `APPROVAL-CENTER.md` 2절의 방법으로 다시 비교한다.
2. **되돌릴 대상 기록.** Railway에서 두 서비스의 현재 배포를 기록한다.
   - `rian-v2-mac-stage`: 커밋 또는 배포 ID
   - `rian-eemf-owner-gateway`: 함수 코드
   - Gateway는 Railway 편집기에 있는 지금 코드의 SHA-256을 재서, 배포본 이력의 어느 커밋과 같은지 찾아 둔다(2026-12-07에는 `ce6106f`).
3. **진행 중인 작업 확인.**
   - Gateway를 다시 띄우면 메모리에 있던 것이 사라진다: 승인 대기 작업, 시간 제한 세션, 관리센터 로그인.
   - 진행 중인 EEM 작업이 없을 때 한다.
   - ChatGPT의 OAuth 연결은 서명 토큰이라 그대로 유지된다.
4. **보존할 것.**
   - Mac 스테이지 볼륨(`/data`)
   - 기존 변수 전부
   - 기존 패스키와 Google 연결

## 2. Mac 스테이지 재배포 (`rian-v2-mac-stage`)

**같이 실리는 것.** 이 커밋에는 아직 배포 대기 중이던 다음이 함께 들어 있다.
- 패스키 수정 6c44f8f
- SALPION 시험(2c73ef9)
- EEM 연구(8271bc5)

이 셋은 각각의 변수를 넣어야 켜진다. 이번 단계에서는 변수를 더하지 않는다.
- 켤 때는 각 문서를 따른다: `SALPION-QA-SHARD.md`, `EEM-RESEARCH.md` 3절.
- 릴리스 목록은 `mac-agent-testshard-1`만 둔다. maint-1과 maint-2는 넣지 않는다(에이전트가 내려간다).

**절차**
1. 서비스의 배포 소스를 이 커밋으로 바꿔 배포한다. 이미지는 `Dockerfile.staging`이다.
2. 데이터베이스는 표와 열을 더하기만 한다. 따로 옮길 것이 없다.

**확인 (모두 화면 결과로)**
- `/health`에 `"macOwnerCenter":true`와 `"ownerSso":false` 항목이 보인다. `ownerSso` 항목이 있으면 새 코드다.
- `/v2/permissions`에 로그인한다.
  - 패스키 또는 Google로 로그인하고, "로그인 유지시간"을 4시간으로 고른다.
  - 다음이 보여야 한다: 소유자 식별자(`MAC/…`), "장치별 승인 정책"의 각 장치 "모드 미선택", 활성 자동 승인 목록.
- 기존 반복 승인이 남아 있으면 그대로 보이고 그대로 적용된다.

**문제가 생기면** 6절의 되돌리기를 한다.

## 3. Gateway 배포 (`rian-eemf-owner-gateway`, 방식 (a))

1. **배포 브랜치를 앞으로 이어 붙인다.**
   - `feature/rian-eemf-owner-command-mcp`를 이 커밋으로 fast-forward한다. 2ea75d8이 이 커밋의 조상이라 그대로 이어진다.
   - Claude가 소유자 승인 뒤 실행할 수 있다:
     `git push origin <이 커밋>:refs/heads/feature/rian-eemf-owner-command-mcp`
2. **배포본이 만들어지기를 기다린다.**
   - 워크플로 "RIAN Commander Owner Gateway compact deploy artifact"가 `gateway.deploy.min.js`를 만들어 같은 브랜치에 커밋한다.
   - 로그에서 `RIAN_OWNER_DEPLOY_BYTES`가 98,295보다 작은지, `COMPACT_GATEWAY_IMPORT_PASS`가 나왔는지 확인한다.
3. **Railway Function에 반영한다.** 그 `gateway.deploy.min.js`를 지난 배포와 같은 방법으로 반영한다. 변수는 그대로 둔다.
4. **확인한다.**
   - `/health`에 `"v2_jobs":false` 항목이 생긴다(새 코드). V2 연결 변수가 없으므로 false가 맞다.
   - `/operator`에서 소유자 암호로 로그인한다. 유지시간을 고르고, 모드는 "지금 모드 유지"로 둔다.
   - "승인 대기", "장치별 승인 정책 · 매번 승인", "활성 자동 승인", "작업 이력"이 보인다.
   - ChatGPT EEM 앱으로 `python --version`을 요청한다. 승인 링크를 열면 암호 칸 없이 "승인하고 실행" 버튼이 보이고, 누르면 결과가 나온다.

**함께 바뀌는 점**
- 일반 파일 읽기에서 메일 폴더(`rian-mail-v2`, `rian-outlook-bridge` 등)를 막는다(9ef490a). 좁히는 변경이다.
- `rian_v2_*` 연결은 `RIAN_V2_MCP_URL`과 `RIAN_V2_OWNER_TOKEN`을 넣기 전까지 꺼져 있다. 넣을지는 5절에서 따로 정한다.

## 4. 로그인 한 번 키 (두 서비스가 새 코드로 정상일 때)

1. **계획 파일 `plan.json`을 만든다.**
   - 저장소 밖에 둔다.
   - Mac의 `sub`는 2절에서 본 소유자 식별자 그대로 쓴다.

```json
{"services":[
  {"name":"gateway","kind":"gateway","origin":"https://rian-eemf-owner-gateway-production.up.railway.app","label":"EEM Gateway"},
  {"name":"mac","kind":"v2","origin":"https://rian-v2-mac-stage-staging.up.railway.app","label":"Mac 권한 관리센터","sub":"MAC/<소유자 식별자의 뒷부분>"}]}
```

2. **소유자 PC에서 실행한다.** 출력 폴더는 저장소 밖의 새 폴더여야 한다. 저장소 안이면 도구가 거부한다.

```powershell
node rian-commander\eemf-operator\owner-sso-keygen.mjs C:\rian-keys\plan.json C:\rian-keys\out
```

   - 서비스마다 새 Ed25519 키 쌍을 만든다.
   - 모든 서비스 쌍이 서로 로그인되는지 먼저 확인한다.
   - 그다음 `gateway.json`, `mac.json`을 쓴다.
   - 화면에는 파일 이름과 공개키 지문만 나오고, 개인키는 나오지 않는다.
3. **Railway 변수에 넣는다.**
   - `gateway.json` 내용 전체 → Gateway의 `RIAN_OWNER_SSO_JSON`
   - `mac.json` 내용 전체 → Mac 스테이지의 `RIAN_STAGE_OWNER_SSO_JSON`
   - 두 서비스를 다시 배포한다.
   - 채팅, 메일, 저장소에는 붙여 넣지 않는다.
4. **출력 폴더를 지운다.** 키를 다시 만들 때는 1~3을 처음부터 한다(새 폴더).
5. **확인한다.**
   - Mac `/health`에 `"ownerSso":true`가 보인다.
   - Mac 관리센터의 "다른 RIAN 관리센터 → EEM Gateway 열기"를 누르면 Gateway 관리센터가 로그인된 상태로 열린다.
   - 반대 방향도 확인한다.
   - 이렇게 들어간 쪽에서 Auto로 바꾸려 하면 그 서비스의 암호(또는 패스키)를 다시 묻는 것이 정상이다.

## 5. 선택 단계 (각각 따로 승인)

- **EEM V2(메일) 스테이지 권한센터.**
  - 변수: `RIAN_STAGE_OWNER_CENTER_DEVICE=<그 스테이지의 EEM 장치 ID>`
  - 로그인 한 번을 쓰려면 4절 계획에 `{"kind":"v2", …}` 항목을 더해 키를 다시 만든다.
  - 메일 에이전트와 메일 색인은 건드리지 않는다.
- **Gateway의 V2 연결.**
  - 변수: `RIAN_V2_MCP_URL`(대상 스테이지의 `/v2/mcp`)과 `RIAN_V2_OWNER_TOKEN`(그 스테이지에 등록된 소유자 토큰)
  - 켜면 ChatGPT EEM 앱에서 `rian_v2_*` 도구가 보인다. EEM 연구(R11)를 ChatGPT EEM 앱으로 하려면 필요하다.

## 6. 되돌리기

- **Mac 스테이지.**
  - 먼저 관리센터에서 "모든 자동 승인 즉시 철회"를 누른다. 이전 코드는 범위의 요청 앱 묶음과 장치 모드(Deny 포함)를 모르기 때문이다.
  - 그다음 1절에서 기록한 이전 배포로 되돌린다.
  - 새 표와 열은 남아도 이전 코드가 무시한다.
- **Gateway.**
  - 1절에서 기록한 이전 함수 코드(2026-12-07 기준 `ce6106f` 배포본)를 다시 반영한다.
  - 메모리 상태는 초기화된다.
  - 배포 브랜치는 그대로 두어도 된다(배포는 Railway 쪽에서 정해진다).
- **로그인 한 번만 끄기.** 해당 서비스의 SSO 변수를 지우고 다시 배포한다. 다른 기능은 그대로다.

## 7. 실기기 완료 판정 (모두 실제 결과 화면으로)

| # | 서비스 | 확인 | 판정 근거 |
|---|---|---|---|
| 1 | Gateway | EEM 일반 명령 1건을 로그인 세션에서 클릭으로 승인 | ChatGPT의 실제 실행 결과, 관리센터 작업 이력 |
| 2 | Mac 스테이지 | Mac 저장장치 조회 1건을 클릭으로 승인 | ChatGPT의 실제 디스크 결과 |
| 3 | Mac 스테이지 | Mac을 Auto로 두고 "승인 + 같은 범위 자동 승인"(예: 60분·3회) 뒤 같은 요청 1건이 버튼 없이 실행 | `via_standing_grant: true`, 남은 횟수 감소 |
| 4 | 한 곳 이상 | 한 장치를 Deny로 두고 요청 1건이 `OWNER_POLICY_DENY`로 거부, 이어서 원래 모드로 복구 | ChatGPT 오류 응답, 관리센터 모드 표시 |
| 5 | Mac ↔ Gateway | "다른 RIAN 관리센터 열기"로 다시 인증 없이 열림, 두 방향 | 열린 관리센터 화면 |
| 6 | 전체 | 전체 로그아웃 뒤 모든 세션 종료, 범위 철회, Auto였던 장치는 매번 승인 | 관리센터 화면 |

하나라도 실제 결과가 없으면 완료로 판정하지 않는다.

## 8. 하지 않는 것

- 기존 패스키 재등록이나 초기화, Google 인증 재설정
- 기존 OAuth 비밀값, 승인 암호, 패스키 RP 자격의 재사용이나 복사
- 비밀값을 채팅, 저장소, 로그에 넣기
- 메일 색인 변경
- 명령 권한 확대. 원격 실행 브랜치(`feature/rian-commander-v2-remote-exec-20261206`)는 이 배포에 들어 있지 않다.
