# Windows PC V2 에이전트 설치 — 첫 대상 1Q(DESKTOP-1QGT8D6)

상태(2026-12-06): 설치 스크립트, 시험, 절차만 준비했다. **실제 1Q에서는 아무것도 실행하지 않았다.**
설치는 소유자가 1Q에서 직접 실행하고, 서버 등록(스테이징 배포)은 별도 승인을 받는다.

## 1. 무엇을 설치하나

- **설치 스크립트:** `install-v2-agent-windows.py`
  - 소유자가 1Q의 본인 PowerShell에서 한 번 실행한다. 이 로컬 실행이 소유자의 명시 승인이다.
  - 관리자 권한, 방화벽·포트·Tailscale 변경, 메일 접근이 없다.
- **설치 위치:** `%LOCALAPPDATA%\RIAN-Commander-V2`(EEM과 같은 구조)
  - 폴더는 현재 사용자만 접근하도록 제한한다(`icacls`, 상속 제거).
- **에이전트 파일 7개:**
  - 고정 커밋에서 내려받는다. 각 파일의 SHA-256이 설치 스크립트에 고정된 값과 같을 때만 쓴다.
  - 로컬 폴더(`--source`)를 줘도 같은 검사를 한다.
  - 넣지 않는 파일:
    - `rian_exec.py`(원격 실행)
    - `youngmin_qlora_measure.py`(GPU 측정)
- **상주 방식:** 사용자 로그온 예약 작업 `RIAN Commander V2 Agent`(EEM과 같은 이름)
  - `pythonw`로 창 없이 실행하고, 일반 권한(Limited)으로 돈다.
  - 실패하면 1분 뒤 다시 시작하고, 두 번 겹쳐 실행되지 않는다.
- **허용 작업(최소):**
  - `storage.inventory`: 저장장치 메타데이터, 읽기 전용
  - `diag.wait`: 합성 진단 대기, 파일·메일·네트워크 접근 없음
  - 선택: `fleet.inventory`(읽기 전용 기기 정보). `--fleet-denylist`로 이 PC가 가질 Fleet 거부 목록 사본을 함께 줄 때만 켠다.
- **절대 켜지 않는 것:**
  - 원격 명령·파일(`exec.*`, `file.*`)과 메일(`mail.*`)
  - 에이전트 업데이트 적용·롤백
  - `dev.test_shard`, 벤치마크, GPU 작업, SALPION 워커 제어
- **장치 토큰:**
  - 1Q 안에서 한 번 만들어 파일로만 보관하고, 화면에는 SHA-256만 출력한다.
  - 다시 실행해도 기존 토큰을 유지한다.

## 2. 지키는 것

- **다른 프로그램:** 다른 예약 작업이나 프로세스(SALPION, CCTV, AI 실행기, Fleet 에이전트)는 멈추거나 바꾸지 않는다.
- **같은 이름의 예약 작업:** 다른 프로그램을 가리키면 아무것도 바꾸지 않고 멈춘다(`TASK_NAME_IN_USE_BY_ANOTHER_PROGRAM`).
- **진행 중인 작업 기록:** 있으면 멈춘다.
- **다른 장치나 서버로 설치된 기존 설정:** 있으면 멈춘다(`EXISTING_AGENT_IDENTITY_MISMATCH`).
- **다시 실행할 때:**
  - 기존 설정과 허용 작업은 그대로 두고 빠진 최소 작업만 더한다.
  - 바꾸기 전 파일과 `agent.json`은 `backups`에 남긴다.
- **1Q에는 대규모 회귀시험을 배정하지 않는다.** 두 겹으로 막는다.
  - 1Q 에이전트의 로컬 허용 목록
  - 서버 Fleet 정책(`gpuSlots: 0`, `maxConcurrent: 1`, `ramReserveMiB: 16384`)

## 3. 소유자 절차 (1Q에서, 소유자 본인의 PowerShell)

준비: Python 3.10 이상이 필요하다. python.org 설치본이어야 하고, Microsoft Store 버전은 거부된다. 1Q에는 3.12.10 기록이 있다.

1. **설치 스크립트 받기와 해시 확인.** `<커밋>`과 기대 해시는 PR 설명 또는 보고에 적힌 값을 쓴다.
   ```powershell
   $c = '<커밋 40자>'
   Invoke-WebRequest -UseBasicParsing "https://raw.githubusercontent.com/youthofdnation/AI-Lab/$c/rian-commander/eemf-operator/install-v2-agent-windows.py" -OutFile "$env:TEMP\install-v2-agent-windows.py"
   (Get-FileHash "$env:TEMP\install-v2-agent-windows.py" -Algorithm SHA256).Hash
   ```
   출력이 기대 해시와 다르면 멈춘다.
2. **상태 확인(읽기 전용):**
   ```powershell
   python "$env:TEMP\install-v2-agent-windows.py"
   ```
3. **준비(아무것도 시작하지 않음):**
   ```powershell
   python "$env:TEMP\install-v2-agent-windows.py" prepare --device DESKTOP-1QGT8D6 --relay https://<스테이징 주소> --commit $c
   ```
   출력의 `token_sha256`과 `register_on_server`를 서버 담당에게 전달한다. 토큰 자체는 출력되지 않는다.
4. **서버 등록(스테이징 배포, 별도 승인):**
   - `RIAN_STAGE_PRINCIPALS_JSON`: `principal` 항목을 추가한다. `tenantId`는 Mac과 같은 값이다.
   - `RIAN_STAGE_DEVICES_JSON`: `device` 항목을 추가한다. `allowedKinds`는 넣지 않는다. Fleet 정책이 있으면 허용 작업은 `fleet_device`만 정하고, `device`에 넣으면 서버가 시작하지 않는다(`FLEET_POLICY_OWNS_DEVICE_KINDS`).
   - `RIAN_STAGE_FLEET_POLICY_JSON`: `devices`에 `fleet_device` 항목을 추가한다.
     - 1Q가 Fleet 거부 목록(denylist)에 있으면 추가할 수 없다. 서버가 시작할 때 거부하므로 소유자 결정이 먼저다.
   - `diag.wait`는 `RIAN_STAGE_ALLOW_DIAGNOSTICS=1`일 때만 서버가 안다. 꺼져 있으면 서버 쪽 항목에서 `diag.wait`를 빼야 한다. 빼지 않으면 `FLEET_POLICY_UNKNOWN_KIND`로 서버가 시작하지 않는다.
   - `storage.inventory`는 `RIAN_STAGE_STORAGE_INVENTORY=1`이 필요하다. Mac용으로 이미 켜져 있다.
5. **설치(예약 작업 등록·시작):**
   ```powershell
   python "$env:TEMP\install-v2-agent-windows.py" install --device DESKTOP-1QGT8D6 --relay https://<스테이징 주소> --commit $c
   ```
   `server_contact: true`를 확인한다. `false`이면 4단계가 끝났는지 확인하고 `status`를 다시 실행한다.
6. **실기기 확인(ChatGPT):**
   - `rian_v2_storage_inventory`를 `device: DESKTOP-1QGT8D6`로 실행하고 승인한 뒤, 1Q 디스크 정보가 돌아오는지 본다.
   - 선택: Fleet 정책을 켰다면 `diag.wait` 5초를 `fleet: {"dataClass": "synthetic"}`로 요청한다.
7. **되돌리기:**
   - `python "$env:TEMP\install-v2-agent-windows.py" uninstall`은 예약 작업만 지운다. 파일, 토큰, 기록은 남는다.
   - 서버에서 `principal`을 지우면 그 즉시 접속이 막힌다.

## 4. 완료 판정

- 1Q에서 `install` 결과가 `server_contact: true`여야 한다.
- ChatGPT에서 1Q 저장장치 조회 결과가 돌아와야 한다.
- 서버 배포 성공만으로는 완료로 판정하지 않는다.

## 5. 다음 단계 (이번 범위 아님, 각각 별도 승인)

- **1Q 원격 실행(대체율 80% 목표):** `rian_exec.py`와 로컬 실행 정책이 필요하다. Windows 자체 업데이트(예약 작업 재시작)는 아직 검증되지 않아, `agent.update.apply`를 Windows에서 거부한다. 다음 둘 중 하나를 따로 승인받아 진행한다.
  - (a) Windows 재시작을 검증한 뒤, Mac과 같은 릴리스 A·B로 켠다.
  - (b) 소유자가 1Q에서 직접 실행하는 활성화 단계를 따로 만든다.
- **에이전트 유지보수 종류(`agent.status` 등):** 서버가 지금은 패스키 권한센터의 장치(Mac)에만 연다.

## 6. 시험

- **`install-v2-agent-windows.test.py`:**
  - 가짜 작업 스케줄러·네트워크로 동작을 시험한다. 설정 검증은 실제 에이전트의 `status`로 한다.
  - 실제 `icacls`로 임시 폴더 권한 제한을 시험한다(`RIAN_TEST_ICACLS=1`).
  - 실제 예약 작업을 고유 이름으로 등록·조회·삭제한다. 시작하지 않으며 CI에서만 돈다(`RIAN_TEST_SCHEDULED_TASK=1`).
- **`windows-agent-registration.test.mjs`:** 설치 스크립트가 실제로 출력하는 `register_on_server`로 Fleet 정책 스테이징 서버를 띄운다.
  - 서버가 시작하는지, 1Q가 설치 스크립트와 같은 작업만 받는지, 모든 작업이 승인 대기로 들어가는지 확인한다.
  - 예전 출력(`device`에 `allowedKinds`)은 서버가 거부하는 것도 확인한다.
- **CI:** `.github/workflows/rian-v2-windows-agent-install.yml`(windows-latest)
- **고정 해시:** 에이전트 파일이 바뀌면 설치 스크립트의 `FILES`를 다시 고정해야 한다.
  - 시험이 바꿀 줄을 그대로 알려 준다.
  - 다른 브랜치(예: `dev.test_shard`)와 합칠 때도 다시 고정해야 한다.
