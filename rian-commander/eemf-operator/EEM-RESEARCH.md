# EEM 제한형 AI 연구 연결과 Youngmin R11 실행

상태 (2026-12-07): 코드와 시험만 준비됐다. EEM 설치, 서버 등록(스테이징 배포), 실제 실행은 소유자 승인을 기다린다.

## 1. 왜, 무엇을

Youngmin R11 실제 자원 제어 검증이 멈춰 있다. 원인은 세 가지다.
- `fleet.inventory`가 `DEVICE_DENIED`로 거부된다. EEM이 Fleet 거부 목록에 있다.
- Owner Gateway의 모델 해시·RAM 조회가 `REJECTED_UNCLASSIFIED`로 거부된다. 미분류 명령은 실행하지 않는다.
- Desktop Commander가 꺼져 있다.

그래서 **EEM에 연구 전용 에이전트를 따로 둔다.**

**분리 방식**
- 기존 업무메일 에이전트(`%LOCALAPPDATA%\RIAN-Commander-V2`, EEM Mail Stage)는 그대로 둔다.
- 연구 에이전트는 자기 폴더, 토큰, 예약 작업을 따로 가진다.
  - 폴더: `%LOCALAPPDATA%\RIAN-Commander-V2-Research`
  - 예약 작업: `RIAN Commander V2 Research Agent`
- 연구 에이전트는 V2 Mac Stage에 별도 장치로 등록한다. ChatGPT와 Mac Codex가 쓰는 같은 MCP로 접근한다.
- 섞이지 않게 두 겹으로 막는다.
  - 에이전트: 메일 작업과 연구 작업이 함께 설정되면 시작하지 않는다(`CONFIG_RESEARCH_AGENT_MUST_BE_SEPARATE`).
  - 서버: 연구 장치에 `mail.*`·`exec.*`·`file.*`가 있으면 시작하지 않는다(`EEM_RESEARCH_DEVICE_MUST_BE_RESEARCH_ONLY`).

**작업 3종**

모두 기존 V2 작업 수명주기(승인, 임대, 하트비트, 진행률, 취소)를 그대로 쓴다.

| 작업 | 내용 | 승인 |
|---|---|---|
| `research.inventory` | CPU·RAM, GPU·VRAM, GPU 프로세스(PID·이름·메모리·소유자·RIAN 작업 여부), Python·Ollama 런타임, Ollama 모델(이름·크기·digest), 실행 중인 연구·운영 프로세스. 읽기 전용 | 1회 승인, 반복 승인 가능 |
| `research.model_hash` | 고정 모델의 manifest와 모든 파일 SHA-256 검증. 큰 파일도 진행률로 조회한다. 결과는 R11 실행 전 확인 기록으로 EEM에 남는다 | 1회 승인, 반복 승인 가능 |
| `youngmin.r11` | 승인된 R11 범위 그대로(아래 표). 모델 SHA-256이 고정된 뒤에만 생긴다 | 첫 실행 1회 승인 + 반복 1회 |

**R11 범위**

| 항목 | 값 | 어디서 강제하나 |
|---|---|---|
| 장치·모델 | EEM RTX3070(GPU 0), `gemma3:4b-it-qat`, SHA-256 고정 | 서버(장치·매개변수 고정), EEM(자기 설정의 고정값과 비교), 서버가 보고하는 digest와도 비교 |
| 입력 | 합성 입력만(고정 문장 2개) | EEM 코드 |
| 횟수 | 최대 2회: 정상 완료 1회 + 소유자 취소 1회 | EEM 기록 파일, 서버 반복 승인 상한(1회, 60분) |
| 동시 실행 | 1개 | GPU 잠금 그룹, 장치 `maxConcurrent: 1`, 에이전트 병렬 1 |
| 시간 | 합계 15분 | EEM 기록 파일, 작업 최대 900초 |
| 비용·금지 | 추가 비용 0원. 신규 다운로드·다른 모델(Qwen)·A100·운영 서비스 종료·일반 PowerShell 없음 | 고정 동작만 있음 |

**한 번의 실행 순서**
1. 직전 `research.model_hash`의 검증 기록(파일 크기·수정 시각)이 그대로인지 확인한다.
2. GPU 여유가 모델 크기 + 1 GiB 이상인지 본다. 부족하면 아무것도 시작하지 않는다(`GPU_MEMORY_BUSY`).
3. 작업 전용 Ollama 서버를 빈 루프백 포트에 띄운다.
   - 기존 Ollama 서비스(11434)는 건드리지 않는다.
   - `OLLAMA_NOPRUNE=1`로 모델 저장소를 바꾸지 않는다.
   - 외부 연결은 닫힌 프록시로 막는다.
4. 서버가 보고하는 모델 digest를 고정값과 대조한다.
5. 합성 입력을 처리한다.
   - 첫 실행은 64토큰을 끝까지 생성한다.
   - 두 번째 실행은 소유자의 취소를 기다린다(생성이 끝나도 최대 5분).
6. 작업 서버를 프로세스 트리째 종료한다.
7. 서버 프로세스와 그 하위 프로세스가 사라졌는지, VRAM이 실행 전 수준(±256 MiB)으로 돌아왔는지 측정해 보고한다.
8. 소유자가 취소한 실행은 `CANCELLED` 상태로 끝나지만, 위 증거를 결과에 담는다.

## 2. MCP 연결 정보 (ChatGPT, Mac Codex)

- **엔드포인트:** V2 Mac Stage의 `https://<V2 Mac Stage 주소>/v2/mcp`.
  - ChatGPT는 기존 OAuth 게이트웨이 연결을, Mac Codex는 기존 V2 MCP 설정을 그대로 쓴다. 새 연결은 필요 없다.
- **연구에 쓰는 도구:**
  - `rian_v2_devices`: 장치와 허용 작업 확인
  - `rian_v2_start_job`: `device: "DESKTOP-EEMFO3L"`에 `kind`를 지정한다. 매개변수는 모두 `{}`이고, 서버가 고정값을 채운다.
    - `research.inventory`, `research.model_hash`, `youngmin.r11`
  - `rian_v2_job_status`: 진행률과 결과
  - `rian_v2_list_jobs`
  - `rian_v2_cancel_job`: 소유자 취소 시험. 자기 작업만 취소할 수 있다.
  - `rian_v2_list_grants`, `rian_v2_revoke_grant`: 반복 승인 확인·취소
- **허용하지 않는 것:** 일반 명령 실행, 파일 읽기·쓰기, 메일 작업, 다른 장치의 연구 작업, 다른 소유자 작업 취소.

## 3. 소유자 절차

1. **EEM에 연구 에이전트 설치**
   - 경로는 둘 중 하나다.
     - ChatGPT EEM 게이트웨이의 `rian_eemf_request_command`. 매회 승인, 90초 제한.
     - EEM 본인 PowerShell.
   - 설치기 `install-v2-agent-windows.py`를 고정 커밋에서 받고 SHA-256을 확인한 뒤 실행한다.
   ```powershell
   python install-v2-agent-windows.py --profile research prepare --device DESKTOP-EEMFO3L --relay https://<V2 Mac Stage 주소> --commit <커밋> --model gemma3:4b-it-qat
   python install-v2-agent-windows.py --profile research install --device DESKTOP-EEMFO3L --relay https://<V2 Mac Stage 주소> --commit <커밋> --model gemma3:4b-it-qat
   ```
   - 출력의 `token_sha256`과 `register_on_server`를 서버 등록에 쓴다. 토큰 자체는 출력되지 않는다.
   - 모델 폴더는 `--models-dir` → 사용자 환경 변수 `OLLAMA_MODELS` → `%USERPROFILE%\.ollama\models` 순서로 정한다. 실행 파일이 기본 위치가 아니면 `--ollama-exe`를 준다.
   - EEM의 `%USERPROFILE%\.ollama`에는 `models` 폴더가 없다(2026-12-07 읽기 전용 확인). 인벤토리의 `ollama.models_dir`와 `service_models`(PC의 Ollama 서비스가 아는 모델과 digest, GET 조회만)로 실제 위치와 이름을 먼저 확인한다.
2. **서버 등록 (Mac Stage 재배포, 별도 승인)**
   - `RIAN_STAGE_PRINCIPALS_JSON`, `RIAN_STAGE_DEVICES_JSON`: `register_on_server`의 `principal`, `device`를 추가한다.
     - `device` 항목에는 `allowedKinds`를 넣지 않는다. Fleet 정책이 있는 서버에서는 허용 작업을 `fleet_device`만 정하고, `device`에 넣으면 서버가 시작하지 않는다(`FLEET_POLICY_OWNS_DEVICE_KINDS`).
   - `RIAN_STAGE_FLEET_POLICY_JSON`:
     - `fleet_device`(`gpuSlots: 1`, `maxConcurrent: 1`, 연구 작업만, `synthetic`)를 추가한다.
     - **이 스테이지의 거부 목록에서 DESKTOP-EEMFO3L만 뺀다.** `DEVICE_DENIED`의 원인이 이것이다. 1Q 등 다른 거부는 그대로 둔다.
   - `RIAN_STAGE_EEM_RESEARCH_JSON='{"device":"DESKTOP-EEMFO3L","model":"gemma3:4b-it-qat"}'`
     - 아직 SHA-256을 넣지 않는다. 이때는 인벤토리와 해시 작업만 생긴다.
3. **읽기 전용 확인 (ChatGPT)**
   - `research.inventory` → `research.model_hash` 순서로 실행한다. 각 1회 승인한다.
   - 해시 결과의 `manifest_sha256`과, 모든 파일이 `verified: true`인지 확인한다.
4. **모델 고정 (안전 조건)**
   - 서버: `RIAN_STAGE_EEM_RESEARCH_JSON`에 `"model_sha256":"<manifest_sha256>"`를 넣고 재배포한다. `youngmin.r11`이 생긴다.
   - EEM: 같은 설치기를 `--model-sha256 <manifest_sha256>`으로 `install` 한 번 실행한다. 에이전트 설정에 고정되고 `youngmin.r11`이 허용된다.
5. **R11 시험 (ChatGPT)**
   1. `rian_v2_start_job youngmin.r11 {}`을 보내고 승인 페이지에서 승인한다. 이때 **반복 승인 1회·60분 이내**를 고른다. 2회 이상이나 60분 초과는 거부된다.
   2. 결과를 확인한다: `result: completed`, `server_stopped`, `memory_returned`, `gpu_release`, 모델 digest.
   3. 다시 `rian_v2_start_job youngmin.r11 {}`을 보낸다. 반복 승인으로 바로 대기열에 들어가므로 중복 승인하지 않는다.
   4. 실행 중(`waiting_for_owner_cancel` 단계)에 `rian_v2_cancel_job`으로 취소한다.
   5. 결과가 `CANCELLED`이고 `cancelled_by_owner: true`, `server_stopped`, `memory_returned`인지 확인한다.
   6. 세 번째 요청은 승인을 다시 요구하고, EEM은 `R11_SCOPE_EXHAUSTED`로 거부한다.

## 4. 한계와 미검증

- **EEM에서 미리 확인한 사실 (읽기 전용 Fleet 조회, 2026-12-07):**
  - GPU: NVIDIA GeForce RTX 3070 Laptop GPU, 8,192 MiB, 드라이버 572.83 (2026-12-03 기록)
  - Python: 기본 `python` 3.11.9, 3.13도 설치. CI가 3.11과 3.13에서도 연구 에이전트를 시험한다.
  - Ollama 앱은 설치돼 있으나 기본 모델 폴더는 없다. Gemma 3 4B의 실제 위치는 인벤토리로 확인한다.

- **실제 EEM에서는 아직 아무것도 실행하지 않았다.** 시험은 합성 모델 저장소와 대역 Ollama 서버로 했다.
  - 대역 서버도 실제 별도 프로세스이고, 하위 프로세스까지 트리째 종료되는지 확인했다.
  - Windows에서는 `taskkill /T`를 쓴다.
- **VRAM 측정:** `nvidia-smi`를 2초 간격으로 표본 측정한다.
  - WDDM에서는 프로세스별 메모리가 `N/A`일 수 있다. 그때는 GPU 전체 사용량으로 반환을 판정한다.
- **실제 Ollama 동작:** 실제 Ollama의 `/api/tags` digest 형식과 `OLLAMA_NOPRUNE` 동작은 EEM 버전에서 확인해야 한다.
- **설치 경로 제약:** EEM 게이트웨이 경로는 90초 제한이 있다. `install`의 첫 서버 연결 대기(최대 90초)가 넘치면 `prepare`와 `install`을 나눠 실행한다.
