# RIAN Commander — 승인형 원격 실행 플랫폼 (Remote Execution Platform)

- **상태:** 1차 구현 완료. 코드, 단위 시험, 실제 프로세스 E2E를 마쳤다. 운영 배포와 실기기 활성화는 하지 않았다. 켜려면 [10절](#10-활성화-절차-별도-소유자-승인-필요)의 별도 소유자 승인이 필요하다.
- **기반:** `feature/rian-self-maintenance-20261205` (`6c44f8f`)
- **통합 승인과 합침 (2026-12-07):** 브랜치 `feature/rian-commander-v2-remote-exec-unified-20261207`. 통합 승인(로그인 한 번, 버튼 승인, 장치별 모드), SALPION 시험, EEM 연구가 들어 있는 `6642de4`(Mac 스테이지 운영본)에 이 기능을 합쳤다. 승인 방식은 소유자 결정(통합 승인)에 따라 아래처럼 바뀌었다.
- **목적:** 실제 사용량 기준 RDC 대체율 v0는 9.2%이고, RDC 사용량의 75%가 원격 명령 실행이다([PRODUCT-ROADMAP](../PRODUCT-ROADMAP.md)). 그 공백을 RIAN의 승인 모델 안에서 메운다.

## 1. 범위

**구현 범위**
1. Windows PowerShell·CMD, macOS zsh·bash·sh 실행
2. Linux 실행 설계(같은 엔진)
3. 작업 디렉터리 지정
4. 장시간 명령
5. 실시간 stdout·stderr 조회
6. 프로세스 목록
7. 실행 중 프로세스에 입력 전달
8. 소유권이 확인된 프로세스만 종료
9. 시간 제한, 연결 단절 후 복구
10. 파일 읽기·쓰기·정밀 편집·검색·목록·이동·폴더 생성

**하지 않는 것**
- 관리자 권한 상승(sudo, runas 등)
- 승인 없는 실행
- 기존 보안 정책 우회
- 다른 고객의 장치·데이터 접근
- RDC 사용

## 2. 보안 원칙

1. **승인 없이는 실행하지 않는다.** 모든 명령·파일 작업은 다음 중 하나가 있어야 실행된다.
   - 권한센터 로그인 세션에서 그 작업에 대한 소유자의 승인 버튼 (일반 명령·파일 작업)
   - 그 작업에 대한 패스키 승인 (위험 명령)
   - 소유자가 패스키로 승인한 **시간 제한 세션 권한**의 범위 안 (장치가 Auto 모드이거나 모드를 고르지 않았을 때)
   - 로그인만으로는 아무것도 실행되지 않는다.
2. **권한센터 전용.** 실행 계열 작업(`exec.*`, `file.*`)은 암호 승인 페이지로 승인할 수 없다(`centerOnly`). 새 실행 세션과 위험 명령은 패스키로만 승인한다(`passkeyOnly`).
3. **세션 권한은 범위가 정해져 있다.**
   - 대상 장치 1대
   - 허용 루트 디렉터리(최대 8개)
   - 허용 기능: `run`, `input`, `processes`, `read`, `search`, `write`, `edit`
   - 명령 범위: 위험하지 않은 명령 전체, 또는 지정한 명령 접두어만
   - 기간: 15·30·60분
   - 최대 실행 횟수: 1~200
   - 세션 승인 자체가 1회 패스키 승인이며, 즉시 철회할 수 있다.
4. **위험 명령은 별도 승인.** 공통 위험 규칙(서버 JS와 에이전트 Python에 같은 규칙, 교차 시험)으로 명령을 세 단계로 나눈다.
   - `normal`: 세션 권한 범위 안이면 바로 실행된다.
   - `dangerous`: 재귀 삭제, 서비스·예약 작업·레지스트리 변경, 원격 코드 내려받아 실행, 강제 git 등. 세션 권한이 있어도 **매번 별도 패스키 승인**이 필요하고, 승인 화면에 이유를 표시한다.
   - `blocked`: 권한 상승, 디스크 포맷·파티션, 전원 종료, 보안 기능 끄기, 계정·자격증명 저장소 조작. 승인과 관계없이 거부한다(서버와 에이전트 양쪽).
5. **이중 강제.**
   - 서버 쪽: 장치별 활성화 설정, 데이터 등급 `remote_exec`, 세션 범위
   - 에이전트 쪽: 로컬 `allowed_kinds`, 로컬 `exec` 정책(허용 루트, 셸, 최대 시간, 차단 규칙)
   - 둘 다 허용해야 실행된다. 서버가 침해돼도 에이전트의 로컬 정책을 넘을 수 없다.
6. **감사.** 다음을 감사 기록에 남긴다.
   - 요청, 승인(방법), 세션 생성·사용·철회, 실행 시작·종료(종료 코드)
   - 입력 전달 사실(작업 ID와 시각만), 취소
   - 명령 원문·출력·입력·파일 내용은 감사 기록이 아니라 암호화된 작업 데이터에만 둔다.
   - 파일 변경의 변경 전후 SHA-256은 작업 결과(암호화)에 남는다.
7. **샌드박스가 아니다.**
   - 명령은 그 PC에 로그인한 사용자 권한으로 실행된다.
   - 작업 디렉터리 제한은 시작 위치와 파일 도구의 경로를 제한할 뿐, 명령이 다른 경로에 접근하는 것까지 막지는 못한다.
   - 그래서 세션은 짧게(최대 60분), 범위는 좁게 주고, 위험 명령은 개별 승인하며, 감사 기록을 남긴다.
   - 더 강한 격리(macOS sandbox, Windows AppContainer, 별도 사용자 계정)는 상용화 단계의 과제다.
8. **고객 격리.** 모든 작업·세션·출력·입력은 테넌트·소유자·장치로 묶인다. 다른 테넌트에서는 `NOT_FOUND`로만 보인다.
9. **에이전트 자기 보호.**
   - 허용 루트가 어디든, 다음 위치에는 파일 도구로 닿을 수 없고 작업 디렉터리로도 쓸 수 없다(`PATH_PROTECTED`).
     - 에이전트 자신의 코드 폴더
     - 상태 폴더
     - `agent.json`이 있는 설치 폴더
     - 장치 토큰 파일
   - 이 위치를 품은 상위 폴더도 목록·검색·이동은 거부한다.
   - 이런 위치를 가리키는 명령(`rian-commander-v2`, `agent.json`, `device-token` 등)은 위험 명령으로 분류해 매번 따로 승인받는다(`AGENT_STATE_ACCESS`).
10. **루트 범위 제한.** 다음은 허용 루트로 쓸 수 없다(`EXEC_POLICY_ROOT_TOO_BROAD`). 서버 릴리스 검증, PC 업데이트, PC 실행 엔진 세 곳이 모두 같은 규칙으로 거부한다. 세 곳이 같은지는 공통 사례 `exec-policy-cases.json`의 `roots`로 확인한다.
    - 디스크 최상위(`/`, `C:\`, `D:\` 등 모든 드라이브)
    - 시스템·설치 프로그램 폴더와 그 아래 전부(`/System`, `/Library`, `/Applications`, `/usr`, `/etc`, `/private`, `/var`, `C:\Windows`, `C:\Program Files`, `C:\ProgramData` 등)
    - 전체 사용자 폴더(`/Users`, `/home`, `C:\Users`)와 한 사용자의 홈 폴더 전체(`/Users/<이름>`, `/home/<이름>`, `C:\Users\<이름>`)
    - 외장 볼륨 목록(`/Volumes`)과 볼륨 하나 전체(`/Volumes/<볼륨>`)
    - 그 아래 하위 폴더(예: `/Users/<이름>/work`, `/Volumes/<볼륨>/projects`)는 쓸 수 있다.
    - PC는 링크를 따라간 실제 경로로도 다시 검사한다(예: `/Volumes/Macintosh HD` → `/`, 시스템 폴더를 가리키는 링크).
    - macOS 임시 폴더(`/var/folders` → `/private/var`)는 시스템 폴더 아래라서 허용 루트가 될 수 없다.

## 3. 구성

| 위치 | 구성 요소 | 재사용 |
|---|---|---|
| 서버 `long-job-kinds.mjs` | `exec.run`, `exec.processes`, `exec.session`, `file.*` 작업 종류(검증·승인 화면 문구) | 기존 작업 종류 체계 |
| 서버 `exec-policy.mjs` | 위험 분류, 세션 범위 검증·일치 판정 | 신규 |
| 서버 `durable-long-jobs.mjs` | 세션 권한(`exec_grants`), 출력(`long_job_output`), 입력(`long_job_input`), 작업별 실행 시간 | 큐·승인·임대·감사·재시작 복구 |
| 서버 `long-job-http.mjs` | MCP 도구 `rian_v2_exec_*`, `rian_v2_file_*`, 하트비트로 출력·입력 교환 | MCP·에이전트 API |
| 서버 `owner-center.mjs` | 실행 작업·세션 승인 화면, 활성 세션 철회 | Google·패스키 권한센터 |
| 에이전트 `rian_exec.py` | 셸 실행, 출력 파일 기록, 입력 전달, 프로세스 트리 종료, 시간 제한, 프로세스 목록, 파일 작업, 위험 분류 | 신규(에이전트 파일 목록에 추가) |
| 에이전트 `rian-v2-agent.py` | 분리 실행기 디스패치, 1초 하트비트로 출력 업로드·입력 수신 | 분리 실행기·저널·재시작 복구 |
| 배포 | 에이전트 자체 업데이트 릴리스(`add_kinds` + 로컬 정책) | `agent.update.apply` |

## 4. 작업 종류

| 종류 | 주요 매개변수 | 세션 기능 | 비고 |
|---|---|---|---|
| `exec.run` | `shell`, `command`(≤8,000자), `cwd`(절대 경로), `timeout_seconds`(1~43,200), `stdin`(입력 허용 여부) | `run` (+`input`) | 출력은 실시간 조회, 결과에 종료 코드·출력 꼬리 |
| `exec.processes` | 없음 | `processes` | PID·부모·이름·CPU·메모리, RIAN이 시작한 프로세스 표시 |
| `exec.session` | `minutes`(15·30·60), `max_runs`, `roots`, `capabilities`, `command_policy` | — | 승인 = 세션 권한 생성. PC로 보내지 않음 |
| `file.read` | `path`, `offset`(줄), `length`(줄) | `read` | 텍스트, 크기 상한, SHA-256 반환 |
| `file.list` | `path`, `depth`(1~3) | `read` | 항목 상한 |
| `file.info` | `path` | `read` | 크기·시각·SHA-256 |
| `file.search` | `root`, `name`, `content`, `max_results` | `search` | 시간·파일 수 상한 |
| `file.write` | `path`, `content`, `mode`(create·overwrite·append), `expected_sha256` | `write` | 원자적 쓰기. 덮어쓰기에는 기존 SHA-256 필요 |
| `file.edit` | `path`, `old_text`, `new_text`, `expected_count`, `expected_sha256` | `edit` | 정확 일치 치환, 횟수 불일치면 변경 없음 |
| `file.mkdir` | `path` | `write` | |
| `file.move` | `from`, `to` | `write` | 대상이 있으면 거부 |

## 5. 승인 흐름

1. **매 작업 승인:** 요청 → `AWAITING_APPROVAL` → 권한센터에서 명령 원문·디렉터리·셸·시간 제한·위험 등급·입력 허용 여부를 확인한다.
   - 일반 명령과 파일 작업: 로그인 세션에서 **승인 버튼**(또는 ChatGPT가 준 승인 링크의 버튼) → `QUEUED`
   - 위험 명령: **패스키** 1회 → `QUEUED`. 버튼으로는 승인되지 않는다(`PASSKEY_APPROVAL_REQUIRED`).
   - 거부 버튼은 어느 작업에나 쓸 수 있다.
2. **세션 승인 (Auto에 해당):**
   - `rian_v2_exec_session_request`로 범위를 요청하고, 권한센터에서 범위를 확인한 뒤 패스키로 승인하면 세션 권한이 생긴다.
   - 장치가 매번 승인(Always Ask) 모드이면 세션을 만들지 않는다(`GRANT_NEEDS_AUTO_MODE`).
   - 이후 범위 안의 `normal` 요청은 바로 `QUEUED`가 되고 남은 횟수가 1 줄어든다. 세션을 만든 요청과 **같은 앱(OAuth 클라이언트)**의 요청에만 적용된다.
   - 범위 밖이나 `dangerous` 요청은 매 작업 승인으로 돌린다. `blocked`는 거부한다.
   - 장치를 매번 승인 모드로 바꾸면 세션은 멈추고(지워지지 않음), 새 작업 차단(Deny) 모드에서는 새 요청·승인·실행이 모두 멈춘다.
3. **철회:** 세션을 철회하면 즉시 효력이 생긴다. 그 세션으로 대기 중인 작업은 취소하고, 실행 중인 명령은 중지를 요청한다(프로세스 트리 종료).
   - 권한센터의 "모든 자동 승인 즉시 철회"와 "전체 로그아웃·권한 철회"도 실행 세션을 모두 철회한다.

## 6. 실행 흐름과 복구

1. 에이전트가 작업을 가져가면(임대 토큰), 분리 실행기가 셸을 새 프로세스 그룹(POSIX 세션 또는 Windows 프로세스 그룹)으로 시작한다.
2. stdout·stderr는 작업 저널 폴더의 파일에 그대로 이어 쓴다.
3. 감독 프로세스는 1초마다 하트비트로 다음을 처리한다.
   - 새 출력을 `seq` 번호와 함께 올리고, 서버의 확인 번호로 커밋한다. 재전송은 같은 바이트라 중복 저장되지 않는다.
   - 서버에 쌓인 입력을 확인 번호 이후만 받아 실행기에 넘긴다.
   - 취소·시간 초과 신호를 받는다.
4. **연결이 끊기면:**
   - 명령은 계속 실행되고 출력은 파일에 남는다.
   - 다시 연결되면 커밋된 위치부터 이어서 올린다.
   - 감독 프로세스가 재시작돼도 저널에서 이어 간다.
   - 임대가 만료되면 서버는 `UNKNOWN_DO_NOT_RETRY`로 표시하고, 나중에 도착한 결과를 받아들인다.
5. **시간 제한·취소:** 작업이 시작한 프로세스 트리만 종료한다(POSIX는 프로세스 그룹에 TERM 후 KILL, Windows는 `taskkill /T /F`).
6. **결과:** 종료 코드, 실행 시간, 출력 바이트 수, 출력 꼬리(stdout·stderr 각 8KB), 잘림 여부. 서버는 작업당 최근 출력 2MB를 암호화해 보관한다.

## 7. 프로세스 종료의 소유권

- 종료는 작업 취소(`rian_v2_cancel_job`)로만 하며, 그 작업이 시작한 프로세스 트리만 대상이다.
- 다른 프로그램의 PID를 지정해 종료하는 기능은 제공하지 않는다. 필요하면 위험 명령으로 별도 승인해 실행한다.
- 운영 서비스(SALPION, Ollama, MLX, 학습)를 보호하기 위해서다.

## 8. 파일 작업

- **경로 제한:** 모든 경로를 실경로(심볼릭 링크 해석 후)로 바꿔 허용 루트 안인지 확인한다.
  - 루트는 세션 범위 ∩ 에이전트 로컬 정책이다.
  - Windows는 대소문자를 구분하지 않고 비교한다.
  - 에이전트 자신의 코드·상태·설치 폴더와 장치 토큰은 루트 안에 있어도 거부한다([2절 9](#2-보안-원칙)).
- **쓰기:** 임시 파일 → 원자적 교체로 쓴다. 기존 파일을 덮어쓰려면 그 파일의 현재 SHA-256을 함께 보내야 해서, 다른 변경을 모르고 덮어쓰지 않는다.
- **편집:** 정확히 일치하는 문자열만 바꾼다. 일치 횟수가 `expected_count`와 다르면 아무것도 바꾸지 않는다.
- **상한:** 읽기 응답 약 60KB, 쓰기 512KB, 검색은 20초·파일 2만 개·결과 200개.

## 9. 플랫폼

| OS | 셸 | 출력 인코딩 | 상태 |
|---|---|---|---|
| macOS | `zsh`(기본)·`bash`·`sh` | UTF-8 | 1차 대상(Mac) |
| Windows | `powershell`(기본)·`cmd` | PowerShell은 출력 인코딩을 UTF-8로, cmd는 `chcp 65001` | 1차 대상(1Q), 이후 EEM·S0UV4D1 |
| Linux | `bash`(기본)·`sh` | UTF-8 | 같은 엔진. 상주는 systemd 사용자 서비스로 설계 |

## 10. 활성화 절차 (별도 소유자 승인 필요)

이번 변경은 코드와 시험만 포함한다. 운영 배포나 장치 권한 확대는 하지 않았다. 장치에서 켜려면 다음이 모두 필요하다.

1. **서버(스테이징):**
   - `RIAN_STAGE_REMOTE_EXEC=1`과 `RIAN_STAGE_REMOTE_EXEC_DEVICES`(장치 목록)
   - 그 장치들이 Fleet 정책에서 `ACTIVE`이고, 패스키 권한센터가 그 장치들을 담당해야 한다.
2. **에이전트:** 릴리스에 PC의 로컬 실행 정책(`exec_policy`)을 실어 보낸다. 필드는 다섯 개이고 모두 필수다.
   - `roots`: 허용 루트
   - `shells`: 셸
   - `max_timeout_seconds`: 명령 최대 시간
   - `allow_stdin`: 실행 중 입력 허용
   - `max_parallel`: 동시 실행 수

   서버 릴리스 검증과 PC 업데이트가 같은 규칙으로 검사한다.
   - **조합 검사:** 원격 실행 작업 종류를 추가하는 릴리스에 이 필드가 없으면 거부한다.
   - **루트 존재 확인:** 루트가 PC에 실제로 없으면 아무것도 바꾸기 전에 멈춘다(`EXEC_POLICY_ROOT_NOT_FOUND`).
   - **새 에이전트 사전 검사:** 바뀐 설정으로 새 에이전트가 스스로 검사를 통과해야 교체한다.
   - **승인 화면:** "⚠ 이 PC의 원격 실행을 켬"과 함께 루트·셸·시간·입력·동시 실행 수를 보여 준다.
   - **롤백:** 정책과 작업 종류, 새 파일까지 모두 이전 상태로 되돌린다.

   다만 지금 PC에 설치된 유지보수 모듈(maint.1·2)은 `rian_exec.py`와 `exec_policy`를 모른다. 그래서 릴리스를 두 번에 나누고, 둘 다 `agent.update.apply`로 매회 패스키 승인을 받는다.
   - **릴리스 A:** 새 `rian-v2-agent.py`와 `rian_maintenance.py`. 원격 실행은 아직 켜지지 않는다.
   - **릴리스 B:** `rian_exec.py`, 원격 실행 작업 종류 10개(`add_kinds`), `exec_policy`
3. **Mac 순서 (모두 maint.1 → maint.2 자체 업데이트 실증 이후):**
   1. 이 브랜치를 Mac 스테이징에 배포하고, 릴리스 목록에 A·B를 추가한다. A·B의 파일 해시는 합친 뒤의 커밋 기준으로 다시 고정한다(에이전트 파일이 바뀌었다).
   2. `apply` A(패스키) → `status`로 에이전트 버전 확인
   3. `apply` B(패스키) → `status`로 원격 실행 작업과 정책 확인
   4. 스테이징에 `RIAN_STAGE_REMOTE_EXEC=1`, `RIAN_STAGE_REMOTE_EXEC_DEVICES=["Oui-MacStudio.local"]`를 넣고 재배포한다.
   5. 해롭지 않은 명령(`pwd`, `ls`) 1건을 버튼으로 승인해 실시간 출력을 확인한다.
   6. Auto 모드에서 세션을 요청한다(패스키, 15분·적은 횟수). 범위 안 명령이 바로 실행되는지 본다.
   7. 루트 안에서 파일 쓰기·읽기를 확인한다.
   8. 위험 명령이 개별 승인을 기다리는지 확인한다.
   9. 세션을 철회하고, 대기 작업이 취소되는지 확인한다.
   **릴리스 A·B (최종, 커밋 `78e776a069bd18e08558e1262043e60fe1404625`, 파일은 LF 기준 SHA-256)**

   | 릴리스 | 파일 | SHA-256 |
   |---|---|---|
   | A `mac-agent-exec-a` | `rian-v2-agent.py` | `4a9852c7b85d819309662d3ba27cd3134bb12bf3a6567c3a552dc42a711cb3df` |
   | A | `rian_maintenance.py` | `cebffa8f8ce5343941f1f99c068d7c75c9463e5a0e70145f475a355cfb92b668` |
   | A | `rian_fleet_tasks.py` | `f53ac2bf742ab7eefd73cbbf9a08d169949b77baded47b779c6b202667bac0c0` |
   | B `mac-agent-exec-b` | `rian_exec.py` | `ebba73f1597c72aaac07e3ce1a7e2c6cdadfd9a003c42e01a395ef77558cd16a` |

   - A는 SALPION `mac-agent-testshard-1`을 대신한다(같은 `rian_fleet_tasks.py`, 더 새 에이전트). 자체 업데이트 실증(P1)이 되고, `dev.test_shard`를 함께 켠다.
   - B는 원격 실행 10종과 로컬 정책을 켠다. 허용 폴더는 **`~/rian-exec-test` 하나**다. B를 적용할 때 Mac 에이전트가 그 빈 폴더를 만들고(0700), 실제 절대 경로를 적용 결과와 `agent.status`에 알려 준다.
   - 이 폴더는 시험용 출발점일 뿐 보안 경계가 아니다. 명령은 Mac 사용자 권한으로 실행되며, 작업 디렉터리 제한은 시작 위치와 파일 도구만 제한한다(2절 7).
   - A·B 모두 서버 릴리스 검증과 작업 종류 정의를 통과한다(원격 실행을 켠 경우와 켜지 않은 경우 모두).

   `RIAN_STAGE_AGENT_RELEASES_JSON`의 기존 목록 끝에 아래 두 항목을 더한다(한 줄 JSON 배열의 원소로).

```json
{"id":"mac-agent-exec-a","device":"Oui-MacStudio.local","platform":"darwin","repo":"youthofdnation/AI-Lab","commit":"78e776a069bd18e08558e1262043e60fe1404625","base_path":"rian-commander/eemf-operator","add_kinds":["dev.test_shard"],"files":{"rian-v2-agent.py":"4a9852c7b85d819309662d3ba27cd3134bb12bf3a6567c3a552dc42a711cb3df","rian_maintenance.py":"cebffa8f8ce5343941f1f99c068d7c75c9463e5a0e70145f475a355cfb92b668","rian_fleet_tasks.py":"f53ac2bf742ab7eefd73cbbf9a08d169949b77baded47b779c6b202667bac0c0"}}
```

```json
{"id":"mac-agent-exec-b","device":"Oui-MacStudio.local","platform":"darwin","repo":"youthofdnation/AI-Lab","commit":"78e776a069bd18e08558e1262043e60fe1404625","base_path":"rian-commander/eemf-operator","add_kinds":["exec.run","exec.processes","file.read","file.list","file.info","file.search","file.write","file.edit","file.mkdir","file.move"],"files":{"rian_exec.py":"ebba73f1597c72aaac07e3ce1a7e2c6cdadfd9a003c42e01a395ef77558cd16a"},"exec_policy":{"roots":["~/rian-exec-test"],"shells":["zsh","bash","sh"],"max_timeout_seconds":1800,"allow_stdin":true,"max_parallel":2}}
```

   **Railway (`rian-v2-mac-stage`) 변수 변경.** 나머지 변수는 그대로 둔다. EEM 연구, SALPION, Google, 패스키, 메일 관련 값은 바꾸지 않는다.

   | 변수 | 값 | 상태 |
   |---|---|---|
   | `RIAN_STAGE_AGENT_RELEASES_JSON` | 기존 목록 + 위 A·B | 있음, 항목만 추가 |
   | `RIAN_STAGE_REMOTE_EXEC` | `1` | 새로 추가 |
   | `RIAN_STAGE_REMOTE_EXEC_DEVICES` | `["Oui-MacStudio.local"]` | 새로 추가 |

   `RIAN_STAGE_AGENT_MAINTENANCE`, `RIAN_STAGE_AGENT_MAINTENANCE_DEVICE`, Fleet 정책은 이미 있다. 원격 실행은 EEM 연구 장치에는 켤 수 없다(`REMOTE_EXEC_NOT_ON_RESEARCH_DEVICE`).

   **배포.** 서비스는 `feature/rian-commander-v2-eem-research-20261207`을 따라간다. 이 브랜치를 이 커밋으로 fast-forward하고 "Deploy latest commit"으로 배포한다. 변수 변경도 같은 배포에 실린다.

   **실기기 확인 (소유자 동작 최소: 패스키 3회, 클릭 2회).** 모든 요청은 ChatGPT가 한 번에 이어서 보낸다.
   1. A 적용 → 패스키 1회. 에이전트가 다시 연결되면 끝.
   2. B 적용 → 패스키 1회. 결과의 `exec_policy.roots`가 시험 폴더의 실제 경로다.
   3. 권한센터에서 Mac을 Auto로 → 클릭 1회(로그인 10분 안이면 암호·패스키 없이).
   4. 실행 세션 요청(15분, 6회, 그 폴더, 기능 run·read·write·edit) → 패스키 1회.
   5. 세션 안에서 승인 없이: `pwd && ls -la` 실행과 출력 조회, 파일 생성(`file.write`), 정밀 편집(`file.edit`), 읽기(`file.read`), `cat`으로 확인.
   6. 권한센터에서 세션 즉시 철회 → 클릭 1회. 이어서 같은 종류 요청 1건이 승인 대기로 바뀌는지 확인하고 거부한다.

4. **소유자가 정할 것:** Mac의 허용 루트(예: 작업 폴더, 외장 SSD 안의 프로젝트 폴더). 홈 폴더 전체, 외장 볼륨 하나 전체, `/Volumes`는 규칙상 허용되지 않는다(그 안의 하위 폴더는 가능).
5. **장치별 순서:** Mac → 1Q → EEM·기타 Windows. 장치마다 따로 승인한다.
   - 1Q는 V2 에이전트 설치가 먼저다.
   - Windows 자체 업데이트(예약 작업 재시작)는 검증 전까지 PC가 거부한다.

## 11. 대체율 목표와 차단 요인

기준은 v0 측정 자료다(이 PC의 Codex RDC 호출 360건, 2026-11-12 ~ 12-05). ChatGPT 웹 기록은 빠져 있다.

**지금 상태와 기능별 대응**
- **검증된 대체율:** 9.2%(33/360). 장치 목록과 Fleet 읽기·목록만 실기기 검증이 있다.
- **이번 구현으로 코드가 생긴 대응:** 명령 실행(`start_process`), 출력 조회(`read_process_output`), 입력(`interact_with_process`), 중지(`force_terminate`, 작업 취소로), 프로세스 목록, 파일 읽기·쓰기·편집·검색·목록·이동·폴더 생성. RDC 사용 기록에 나온 도구 9종 가운데 `who_am_i`만 대응이 없다.

**활성화 단계별 예상 대체율** (장치별 사용 기록 기준. 장치 지정이 없는 호출은 장치를 알 수 없어 보수적으로 제외)

| 목표 | 켜야 하는 것 | 예상 대체율 | 차단 요인 |
|---|---|---:|---|
| 50% | Mac 명령 실행·출력·파일 쓰기 (Mac 243건) | 76.7% | 소유자 활성화 승인, 스테이징 배포, Mac 허용 루트 결정, Mac 릴리스 A·B 승인 |
| 80% | + 1Q (53건) | 91.4% | 1Q V2 에이전트 설치, Windows 셸 실기기 검증(cmd·PowerShell 인코딩 포함) |
| 95% | + 확인하지 못한 2대(Windows로 추정, 13건) | 95.0% | EEM·S0UV4D1 V2 에이전트, Windows 예약 작업 재시작 자체 업데이트 검증 |
| 100% | + 장치를 지정하지 않은 호출 18건(명령 12, 이동 2, 쓰기·출력·폴더·계정 정보 각 1) | 100% | 장치 생략 시 기본 장치 선택, 계정·사용량 정보 도구 |

**주의**
- 예상치는 도구 단위의 기능 대응을 기준으로 한다.
- 실제 대체 판정은 같은 작업을 실기기에서 끝까지 수행한 증거로 다시 측정한다.
- 짧은 명령은 `wait_seconds`로 결과를 바로 돌려주게 해서 RDC의 동기 응답 체감에 맞춘다.

## 12. 공통 플랫폼 계층

- 실행 엔진·세션 권한·출력 채널은 특정 업무와 무관한 V2 공통 계층이다.
- SALPION Distributed Vision Computing과 Mission Control C+는 이 위에서 고정 작업 종류나 별도 범위의 세션 권한을 쓴다.
- 서로의 큐·잠금 그룹·데이터 등급을 침범하지 않는다.
  - 실행 작업은 잠금 그룹이 없다.
  - 장치별 최대 열린 작업 수와 Fleet 동시 실행 상한은 그대로 적용된다.

## 13. 시험

**통합 승인과 합친 뒤 (2026-12-07, 이 PC)**
- 새 시험 `exec-unified-approval.test.mjs`: 일반 명령의 버튼 승인, 암호 페이지 거부, 위험 명령 패스키, 실행 세션과 모드(Ask 멈춤·Deny 차단)·요청 앱 결합, 전체 철회 시 세션 종료
- `remote-exec.test.mjs`는 바뀐 승인 규칙에 맞춰 두 시험을 고쳤다(일반 명령은 권한센터 버튼, 암호 페이지는 `CENTER_APPROVAL_REQUIRED`).
- V2 Node 시험 133개 통과(로컬, 키 도구의 저장소 검사 1건은 CI에서), `rian_exec.test.py` 24개, 설치 스크립트 시험 통과. Fleet 메모리 압박 1건은 이 PC 상태 때문이다.
- CI (2026-12-08, `85fc3fc`): 4개 워크플로 18개 작업 통과. Node 단위, Python(Windows·Ubuntu), EEM Python 3.11·3.13, 실제 프로세스 E2E(Windows·macOS·Ubuntu), Mac 설치 스크립트, 스테이징 이미지, Gateway 묶음이 포함된다.
- 같은 코드에서 GitHub가 macOS 실행기를 내주지 못해 두 작업이 취소됐다(Python 단위 macOS, SALPION 샌드박스 브라우저). SALPION 샌드박스 브라우저는 `6af76f5`에서 통과했고 그 뒤 관련 코드는 바뀌지 않았다.

- **위험 분류:** JS·Python 같은 사례 묶음으로 교차 시험
- **에이전트 단위 시험:** 실행·출력·입력·시간 제한·트리 종료·경로 탈출·원자적 쓰기·편집 횟수 불일치·검색 상한. CI에서 Windows·macOS·Ubuntu 모두 실행한다.
- **서버 단위 시험:** 세션 범위 일치, 위험 명령 개별 승인, 차단 거부, 철회 시 중지, 출력·입력 확인 번호, 다른 테넌트 차단
- **실제 프로세스 E2E:** 서버와 에이전트를 실제 프로세스로 띄우고 세션 승인 → 실행 → 실시간 출력 → 입력 → 취소 → 에이전트 재시작 뒤 출력 이어받기를 확인한다.

**결과 (2026-12-06, 이 PC Windows 11)**

| 시험 | 결과 |
|---|---|
| 에이전트 엔진·스트리밍(`rian_exec.test.py`) | 21개 통과. PowerShell 한글 출력, 입력 중복 제거, 시간 초과 트리 종료, 재전송 일치, 밀린 출력 생략 표시 포함 |
| 위험 분류 교차 시험 | 공통 사례 68개, JS·Python 모두 일치 |
| 서버(`remote-exec.test.mjs`, 권한센터 실행 세션) | 12개 통과 |
| 실제 프로세스 E2E(`exec-process-e2e.test.mjs`) | 통과(24초). 에이전트 강제 종료·재시작 뒤 출력 누락·중복 없음 |
| 기존 시험 | Node 전체 통과, Python 전체 통과 |

**제외 사항**
- Python 시험 가운데 Fleet 메모리 압박 1건은 이 PC의 메모리 상태 때문에 설계대로 실행을 거부했다. 변경과는 무관하며 CI에서 확인한다.
- macOS·Linux는 CI에서 확인한다.
