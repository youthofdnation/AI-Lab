# SALPION 회귀시험 분할 실행 (`dev.test_shard` 저장소 형식)

상태 (2026-12-06): 코드와 시험만 준비됐다.
- 스테이징 배포, Mac 에이전트 릴리스 적용, 실제 Mac 실행은 소유자 승인을 기다린다.
- 적대적 검토(5개 관점, 발견마다 3명 검증)에서 확인된 문제를 모두 반영했다.

요청 원문은 SALPION 저장소 `rian-vision-reliability`의 `docs/handoff/DEV_TEST_SHARD_CONTRACT.md`(커밋 9c1fc56)다.

## 1. 무엇을 하나

- Mac(`Oui-MacStudio.local`)에서 SALPION 시험 한 분할을 실행한다.
- 결과로 시험별 결과, 생략 사유, 소요 시간, 실행 환경, 최대 RSS를 Commander 작업 결과로 돌려준다.
- **고정 커밋의 시험 코드가 Mac에서 실행된다.** 승인 화면에도 그대로 적는다. 그래서 다음 조건을 지킨다.
  - **macOS 샌드박스(`sandbox-exec`) 안에서만 실행한다.** 샌드박스가 없으면 실행하지 않는다(`SANDBOX_UNAVAILABLE`).
    - 읽기·쓰기 금지:
      - RIAN 에이전트 폴더(장치 토큰, `agent.json`), 키체인, LaunchAgents
      - `.ssh`, `.config`, `.gitconfig`, `.git-credentials`, `.netrc`
      - 클라우드·도구 설정(`.aws`, `.docker`, `.codex`, `.claude`, `.rian*` 등)
    - 쓰기 허용: 실행 폴더, 체크아웃의 작업 트리(`.git` 제외), 임시 폴더만.
    - 네트워크: loopback만.
    - 실행 금지: 키체인 서비스, `launchctl`·`osascript`·`crontab`·`at`·`sudo`·`security`.
  - `HOME`은 실행 폴더 안으로 바꾼다. Git 전역·시스템 설정은 읽지 않는다(`GIT_CONFIG_GLOBAL=/dev/null`).
  - 결과와 Mac에 남기는 파일에서 장치 토큰, GitHub 토큰(`ghp_` 등), `Bearer` 토큰을 가린다.
- 요청이 정할 수 있는 것은 커밋, 시험 경로, 허용 pytest 옵션, 자원 한도뿐이다.
  - 저장소, 작업 폴더(`~/salpion-mac/`), 설치 패키지, 환경 변수는 서버와 Mac 코드에 고정돼 있다.
- 서버(`long-job-kinds.mjs`)와 Mac(`rian_fleet_tasks.py`)은 같은 규칙으로 검사한다. 공통 사례 `dev-test-shard-cases.json` 58개로 두 쪽이 같은지 확인한다.

## 2. 요청 형식

`rian_v2_start_job`에 `kind: "dev.test_shard"`, `device: "Oui-MacStudio.local"`로 보낸다. 후보 9ffd1d8의 두 분할은 다음과 같다.

- **browser-full:** SALPION이 1Q에서 돌린 Playwright 16개 파일(73개 시험).
- **core-full:** `tests`에서 그 16개를 `--ignore`로 뺀 나머지(3,209개 시험).
- 둘 다 `-p no:cacheprovider -rfEs --durations=20`를 붙인다. core-full은 `timeout_s: 7200`.

```json
{"repo": "https://github.com/youthofdnation/rian-vision-reliability",
 "commit": "9ffd1d83bddd3ec6d2290ef4ec39fd5fc2c31f45",
 "shard": {"id": "browser-full", "paths": ["tests/test_live_gpu_acceptance_browser.py", "..."],
           "pytest_args": ["-p", "no:cacheprovider", "-rfEs", "--durations=20"]},
 "limits": {"timeout_s": 3600, "max_threads": 4, "max_rss_mib": 8192}}
```

| 필드 | 규칙 | 생략 시 |
|---|---|---|
| `repo` | 위 주소만 (`.git` 붙여도 됨) | 필수 |
| `commit` | 소문자 40자리 | 필수 |
| `shard.id` | `^[a-z][a-z0-9-]{1,31}$` | 필수 |
| `shard.paths` | 1~64개. `tests` 또는 `tests/...` 아래만. 미디어·가중치 확장자는 거부 | 필수 |
| `shard.pytest_args` | 아래 허용 목록만 | `[]` |
| `python` / `venv` | `"3.12"` / `"~/salpion-mac/qa-venv"`만 | 같음 |
| `extras` | pyproject `dev`·`video`·`road-map`·`api` 중에서 고름(`dev` 필수) | 넷 다 |
| `test_only_deps` | `imageio-ffmpeg==0.8.2`, `playwright==1.60.0`, `av==19.0.2`, `pillow==12.3.0`, `scipy==1.18.1`, `requests==2.34.2`, `psutil==7.2.2` 중에서 고름(`imageio-ffmpeg`는 고정판으로 바뀜) | 모두 |
| `env` | `PYTHONPATH: "src"`, `SALPION_QA_BROWSER_CHANNEL: "chromium"` 중에서 고름(값 고정) | 둘 다 |
| `limits` | `timeout_s` 60~7200, `max_threads` 1~8, `max_rss_mib` 1024~16384, `pause_on_memory_pressure`는 `"warn"`만 | 3600, 4, 8192, warn |

- **추가 패키지:** 9ffd1d8 시험 수집으로 확인했다(251개 파일, 3,282개 시험, 수집 오류 0).
  - 이 패키지들이 없으면 `av`, `PIL`, `scipy`, `requests`에서 수집 오류가 난다.
  - 모두 macOS arm64·Python 3.12 휠이 있다.
- **허용 pytest 옵션:**
  - `-p no:cacheprovider`만 쓸 수 있다. `no:skipping`은 실제 모델·클라우드 차단 조건을 끄므로 거부한다.
  - `-k`·`-m <식>`, `--ignore=tests/...`
  - `-r<문자>`, `-q`, `-v`, `-x`, `--exitfirst`, `--strict-markers`, `--continue-on-collection-errors`, `--tb=...`, `--durations=N`, `--maxfail=N`, `--color=...`

## 3. 권한과 승인

- **서버 스위치.** 두 변수가 모두 있어야 켜진다.
  - `RIAN_STAGE_DEV_TEST_DEVICES='["Oui-MacStudio.local"]'`: 권한센터가 담당하는 Mac만 넣을 수 있다.
  - `RIAN_STAGE_DEV_TEST_UNTIL='2026-12-20T00:00:00Z'`: UTC, 지금부터 30일 안.
  - 형식이 틀리거나 30일을 넘으면 서버가 시작하지 않는다.
  - 종료 시각이 지난 뒤 재시작하면 스위치만 꺼진 채 서비스는 정상으로 뜬다.
- **기간.** 요청, 승인, 실행 시작 세 시점에 모두 확인한다. 승인된 작업도 종료 시각 전에 시작하지 못하면 취소된다.
- **장치.**
  - 다른 장치(1Q 포함)는 서버가 거부한다. Mac 에이전트도 macOS가 아니면 거부한다.
  - 켜진 Mac에서는 기존 suite 형식도 거부한다(`DEV_TEST_REPO_FORM_ONLY`). 비밀번호 승인과 반복 승인이 되살아나지 않게 하려는 것이다.
- **승인.** 작업마다 권한센터에서 패스키로 1회 승인한다. 비밀번호 승인 페이지와 반복 승인은 거부된다.
- **대기열.**
  - 한 장치에 SALPION 분할은 한 번에 하나만 열린다(`salpion-qa` 잠금, 둘째는 `ACTIVE_JOB_CONFLICT`).
  - 우선순위는 -50으로 고정한다. 그래서 유지보수·워커 제어 작업이 먼저 간다.
  - 리스는 600초다. 짧은 네트워크 끊김으로 작업이 취소되지 않게 하려는 것이다.
  - RAM 예약은 `max_rss_mib`이다.
  - 작업 전체 시간은 `7200 + timeout_s`초(최대 4시간)다.
- **재실행.** 자동으로 다시 돌리지 않는다. 다시 돌릴 때는 사람이 새 작업으로 요청한다.

## 4. Mac에서의 단계

1. **자원 대기**
   - 시작 조건은 셋 다 만족해야 한다(SALPION 자원 계약 3절).
     - 가용 RAM이 `max_rss_mib + 8192` MiB 이상이다.
     - OS 메모리 압력이 정상이다.
     - CPU 1분 부하가 코어당 80% 이하다.
   - 최대 30분 기다린다(작업 마감이 가까우면 더 짧게).
   - 그래도 안 되면 `LOCAL_MEMORY_HOLD`, `OS_MEMORY_PRESSURE` 또는 `CPU_BUSY`로 측정값과 함께 끝낸다.
   - 디스크 여유가 6 GiB 미만이면 `DISK_SPACE_LOW`로 끝낸다.
2. **코드** (`~/salpion-mac/qa-repo`)
   - Mac에 이미 있는 GitHub 접근으로 지정 커밋만 받는다(`--depth=1 --filter=blob:none`, sparse checkout).
   - `experiments/` 아래 이미지·영상과 모델 가중치는 내용도 받지 않는다.
   - 요청 경로는 체크아웃 전에 트리 목록(`ls-tree`)으로만 확인한다. 이 확인으로는 파일 내용을 하나도 받지 않는다.
   - 미디어·가중치 경로는 거부한다(`TEST_PATH_EXCLUDED`).
   - git 객체 해시로 커밋을 검증하고, HEAD와 변경 없음을 확인한다.
3. **Python 3.12**
   - 기존 설치를 쓰고, 없으면 고정 빌드를 받는다.
     - 빌드: python-build-standalone 3.12.16, Apple Silicon
     - 크기: 25,272,624바이트
     - SHA-256: `36a3944f…`
   - 압축은 안전하게 푼다(절대 경로, `..`, 밖을 가리키는 링크 거부).
4. **venv**
   - 그 커밋의 pyproject 선택 묶음과 허용 패키지를 PyPI 휠로만 설치한다.
   - 옵션: `--isolated`(Mac 사용자의 pip 설정·색인 무시), `--index-url https://pypi.org/simple`, 캐시는 `~/salpion-mac/pip-cache`.
5. **Chromium**
   - `~/salpion-mac/ms-playwright`에 설치한다.
6. **시험**
   - 실행 방식:
     - 샌드박스 안에서 낮은 우선순위(nice 10)로 실행한다.
     - 스레드 수를 제한한다.
     - `TMPDIR`과 `HOME`을 실행 폴더 안에 둔다.
   - **감시는 프로세스 트리 전체 기준이다.**
     - 2초마다 pytest의 모든 하위 프로세스를 따라간다.
     - Playwright가 별도 프로세스 그룹으로 띄운 Chromium과, launchd로 넘어간 브라우저도 포함한다.
   - **멈춤과 중단:**
     - RSS 합계가 `max_rss_mib`를 넘으면 중단한다.
     - 메모리 압력이 경고이거나 가용 RAM이 4 GiB 미만이면 트리 전체를 일시정지했다가 풀리면 재개한다.
     - 압력이 위험이면 중단한다.
     - 일시정지 합계가 30분을 넘으면 중단한다.
   - **중단 방법:**
     - 먼저 pytest에 SIGINT를 보낸다. pytest는 세션을 마치며 그때까지의 JUnit을 쓴다.
     - 그다음 트리 전체에 SIGTERM, SIGKILL을 보낸다.
     - 작업 마감 5분 전에는 스스로 멈추고(`DEADLINE`) 결과를 정상으로 보고한다.
     - 정상 종료 뒤에도 남은 하위 프로세스를 정리한다.
7. **파일**
   - `~/salpion-mac/runs/<작업 ID>/`에 `junit.xml`, `stdout.log`, `durations.txt`, `env-manifest.json`을 둔다.
   - 같은 파일을 `out/`에 xz+base64 조각(각 90,000자 이하)으로도 둔다.
   - 최근 10개만 남긴다. 한 번에 하나만 실행한다(`SALPION_QA_BUSY`).

## 5. 결과

- `ok`: 시험이 끝까지 돌았는지 여부.
  - 시험 실패가 있어도 `true`이고, `passed`가 `false`가 된다.
  - 중단되면 `error`가 붙는다: `TIMEOUT`, `DEADLINE`, `MAX_RSS_EXCEEDED`, `MEMORY_PRESSURE_CRITICAL`, `MEMORY_PRESSURE_TIMEOUT`.
  - 준비 단계 실패는 `stage`와 `detail`이 붙는다.
- 그 밖의 필드:
  - `counts`
  - `failures`(최대 50개), `skips`(생략 사유, Windows 전용 생략 구분용)
  - `seconds`, `max_rss_mib`(브라우저 포함 트리 합계), `paused_seconds`, `env`
- `files`: 결과 크기 한도(에이전트 검사 방식 그대로 86,000) 안에서 다음 순서로 담는다.
  1. `env-manifest.json`, `durations.txt`
  2. `results.txt`: 시험 클래스마다 한 줄. `클래스<TAB>결과문자(p/f/e/s)+시험이름…`
     - 전부 들어가지 않으면 통과 외 시험 전부와 `passed_count`, `passed_ids_sha256`(정렬한 통과 ID의 SHA-256)를 담는다.
     - SALPION은 같은 커밋의 수집 목록으로 이 해시를 확인할 수 있다.
  3. 실패 메시지, 생략 사유
  4. `junit.xml`
  5. `stdout.log` 끝 4 KB
- 파일마다 `sha256`, `bytes`, `parts_on_mac`이 붙는다. 결과에 못 넣은 파일은 그 조각을 읽기 전용 fleet 파일 읽기로 가져간다.

## 6. 소유자 활성화 절차

1. **Mac에서 GitHub 접근 확인** (한 번)
   - 터미널에서 `git ls-remote https://github.com/youthofdnation/rian-vision-reliability HEAD`를 실행해 해시 한 줄이 나오는지 본다.
2. **스테이징 배포**
   - 이 브랜치로 재배포한다. 기존 변수는 유지하고 3절의 두 변수를 더한다.
   - `RIAN_STAGE_AGENT_RELEASES_JSON`에는 `mac-agent-testshard-1`만 넣는다(롤백 훈련은 넣어도 됨).
   - `mac-agent-maint-1`·`maint-2`는 빼야 한다. 나중에 적용하면 이 기능이 없는 에이전트로 되돌아가기 때문이다.
   - 이 적용이 maint.1에서의 첫 자체 업데이트(P1 실증)를 겸한다.
3. **에이전트 업데이트**
   - ChatGPT에서 `agent.status` → `check` → `plan` → `apply mac-agent-testshard-1`(패스키) → `health` → `status` 순서로 진행한다.
   - Mac의 `agent.json`에 Fleet 거부 목록이 없어도 된다. macOS에서는 `dev.test_shard`만으로 거부 목록을 요구하지 않는다.
4. **시험**
   - browser-full을 먼저 요청하고 패스키로 승인한다.
   - 끝나면 core-full을 요청한다(한 번에 하나만 열린다).
   - 결과는 `rian_v2_job_status`으로 본다.

## 7. 한계와 미검증

- **샌드박스의 범위:**
  - 기본 허용 위에 금지 규칙을 더한 방식이다.
  - 같은 사용자의 다른 프로세스에 신호를 보내거나 launchd XPC를 쓰는 것까지는 막지 못한다.
  - 그래서 매회 패스키 승인과 커밋 고정에 기댄다.
- **CI에서 검증한 것 (macOS):**
  - 실제 Chromium이 이 샌드박스 안에서 뜬다.
  - 비밀 파일 읽기, 밖으로의 쓰기, 외부 접속이 막힌다(`salpion-sandbox-browser.check.py`).
  - 실제 Mac(macOS 26)에서는 아직 확인하지 않았다.
- **검증하지 않은 것:** Mac LaunchAgent가 비공개 저장소를 받을 수 있는지.
- **버전 차이:** pyproject 하한 범위는 설치 시점의 최신으로 풀린다(2026-12-06 기준 OpenCV 5.1, NumPy 2.5). 1Q의 버전과 다를 수 있고, `env-manifest`에 기록된다.
- **RSS:** 2초 간격 표본이다.
