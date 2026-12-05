# SALPION 회귀시험 분할 실행 (`dev.test_shard` 저장소 형식)

상태 (2026-12-06): 코드와 시험만 준비됐다. 다음 세 가지는 소유자 승인을 기다린다.
- 스테이징 배포
- Mac 에이전트 릴리스 적용
- 실제 Mac 실행

요청 원문은 SALPION 저장소 `rian-vision-reliability`의 `docs/handoff/DEV_TEST_SHARD_CONTRACT.md`(커밋 9c1fc56)다.

## 1. 무엇을 하나

- Mac(`Oui-MacStudio.local`)에서 SALPION 시험 한 분할을 실행한다.
- 결과로 시험별 결과(JUnit), 소요 시간, 실행 환경, 최대 RSS를 Commander 작업 결과로 돌려준다.
- 임의 명령 실행 권한이 아니다. 서버와 Mac 코드에 다음이 고정돼 있다.
  - 저장소
  - 작업 폴더(`~/salpion-mac/`)
  - 설치 패키지 허용 목록
  - 환경 변수
  - 허용 pytest 옵션
- 요청이 정할 수 있는 것은 커밋, 시험 경로, 허용 옵션, 자원 한도뿐이다.
- 서버(`long-job-kinds.mjs`)와 Mac(`rian_fleet_tasks.py`)은 같은 규칙으로 요청을 검사한다.
  - 공통 사례 `dev-test-shard-cases.json` 52개로 두 쪽이 같은지 확인한다.

## 2. 요청 형식

`rian_v2_start_job`에 `kind: "dev.test_shard"`, `device: "Oui-MacStudio.local"`로 보낸다.

**browser-full** (경로는 SALPION의 브라우저 회귀 목록으로 채운다):
```json
{
  "repo": "https://github.com/youthofdnation/rian-vision-reliability",
  "commit": "9ffd1d83bddd3ec6d2290ef4ec39fd5fc2c31f45",
  "shard": {"id": "browser-full",
            "paths": ["tests/test_event_snapshot_p1.py", "tests/test_facility_browser.py"],
            "pytest_args": ["-p", "no:cacheprovider", "-rfEs", "--durations=20"]},
  "limits": {"timeout_s": 3600, "max_threads": 4, "max_rss_mib": 8192, "pause_on_memory_pressure": "warn"}
}
```

**core-full** (`tests` 전체에서 브라우저 파일을 하나씩 `--ignore=`로 뺀다):
```json
{
  "repo": "https://github.com/youthofdnation/rian-vision-reliability",
  "commit": "9ffd1d83bddd3ec6d2290ef4ec39fd5fc2c31f45",
  "shard": {"id": "core-full", "paths": ["tests"],
            "pytest_args": ["-p", "no:cacheprovider", "-rfEs", "--durations=20",
                            "--ignore=tests/test_event_snapshot_p1.py", "--ignore=tests/test_facility_browser.py"]}
}
```

| 필드 | 규칙 | 생략 시 |
|---|---|---|
| `repo` | 위 주소만 (`.git` 붙여도 됨) | 필수 |
| `commit` | 소문자 40자리 | 필수 |
| `shard.id` | `^[a-z][a-z0-9-]{1,31}$` | 필수 |
| `shard.paths` | 1~64개. `tests` 또는 `tests/...` 아래만. `.`·`..`·절대 경로·`::` 불가 | 필수 |
| `shard.pytest_args` | 아래 허용 목록만 | `[]` |
| `python` | `"3.12"`만 | `"3.12"` |
| `venv` | `"~/salpion-mac/qa-venv"`만 | 같음 |
| `extras` | pyproject 선택 묶음 `dev`·`video`·`road-map`·`api` 중에서 고름. `dev`는 반드시 포함 | 넷 다 |
| `test_only_deps` | `imageio-ffmpeg`, `playwright==1.60.0` 중에서 고름 | 둘 다 |
| `env` | `PYTHONPATH: "src"`, `SALPION_QA_BROWSER_CHANNEL: "chromium"` 중에서 고름(값 고정) | 둘 다 |
| `limits.timeout_s` | 60~7200 | 3600 |
| `limits.max_threads` | 1~8 | 4 |
| `limits.max_rss_mib` | 1024~16384 | 8192 |
| `limits.pause_on_memory_pressure` | `warn` 또는 `critical` | `warn` |

**허용 pytest 옵션**

- 쓸 수 있는 것:
  - `-p no:<이름>` (플러그인 끄기만)
  - `-k <식>`, `-m <식>` (영숫자·공백·괄호·`[].:-`)
  - `--ignore=tests/...`
  - `-r<문자>`, `-q`, `-v`, `-x`, `--exitfirst`, `--strict-markers`
  - `--tb=...`, `--durations=N`, `--maxfail=N`, `--color=...`
- 쓸 수 없는 것 (거부된다):
  - `--run-real-model`, `--run-real-vlm`, `--allow-cloud-egress`
  - `-p <플러그인>`, `-o`, `-c`, `--rootdir`, `--junitxml`

## 3. 권한과 승인

- **서버 스위치.** 두 변수가 모두 있어야 켜진다.
  - `RIAN_STAGE_DEV_TEST_DEVICES='["Oui-MacStudio.local"]'`
  - `RIAN_STAGE_DEV_TEST_UNTIL='2026-12-20T00:00:00Z'` (UTC, 지금부터 30일 안)
  - 권한센터가 담당하는 Mac 한 대만 넣을 수 있다.
  - 켜지면 그 Mac의 Fleet 허용 작업에 `dev.test_shard`가, 데이터 등급에 `public`이 더해진다.
  - 둘 중 하나만 있거나 형식이 틀리면 서버가 시작하지 않는다.
- **기간.** 종료 시각이 지나면 새 요청을 `DEV_TEST_PERMISSION_EXPIRED`로 거부한다. 기준은 요청 시점이다.
- **장치.**
  - 다른 장치(1Q 포함)는 서버가 `DEV_TEST_DEVICE_NOT_ALLOWED`로 거부한다.
  - Mac 에이전트도 macOS가 아니면 `SALPION_QA_MAC_ONLY`로 거부한다.
- **승인.**
  - 작업마다 권한센터에서 패스키로 1회 승인한다.
  - 비밀번호 승인 페이지와 반복 승인은 거부된다.
  - 승인 화면에 다음이 나온다: 커밋, 경로, 의존성, 자원 한도, 받지 않는 자료, 권한 기간.
- **재실행.** 실패한 작업을 자동으로 다시 돌리지 않는다. 다시 돌릴 때는 사람이 새 작업으로 요청하고 다시 승인한다.
- **기존 형식.** 기존 `{suite, commit, shard, shards}` 형식은 그대로다(비밀번호 승인·반복 승인, 30분, 2 GiB).

## 4. Mac에서의 단계

1. **메모리 대기**
   - 시작 조건:
     - 가용 RAM이 `max_rss_mib + 8192` MiB 이상이다.
     - OS 메모리 압력이 기준 아래다(`warn`이면 경고 미만).
   - 최대 30분 기다린다. 그래도 안 되면 `LOCAL_MEMORY_HOLD` 또는 `OS_MEMORY_PRESSURE`로 끝난다.
   - 디스크 여유가 6 GiB 미만이면 `DISK_SPACE_LOW`로 끝난다.
2. **코드**
   - `~/salpion-mac/repo`에 지정 커밋만 받는다(`--depth=1 --filter=blob:none`, sparse checkout).
   - Mac에 이미 있는 GitHub 접근을 쓴다. Commander는 자격 증명을 보내지 않는다.
   - 받지 않는 것: `experiments/` 아래 이미지·영상(도로 CCTV 화면 캡처 포함), 모든 모델 가중치(`*.pt`, `*.onnx`, `*.safetensors` 등). 내용도 받지 않는다.
   - git의 객체 해시로 커밋을 검증한다. 추가로 다음을 확인한다.
     - HEAD가 요청 커밋이다.
     - 변경된 파일이 없다.
     - 요청 경로와 `--ignore` 경로가 그 커밋에 있다.
   - 이전 실행의 남은 파일은 지운다(`git clean`, 이 체크아웃 안에서만).
3. **Python 3.12**
   - 기존 설치(Homebrew, python.org, pyenv)를 찾는다.
   - 없으면 고정 빌드를 `~/salpion-mac/python`에 받는다. 시스템 전역 설치는 하지 않는다.
     - 빌드: python-build-standalone 3.12.16 (20261201, Apple Silicon)
     - 크기: 25,272,624바이트
     - SHA-256: `36a3944f…`
4. **venv** (`~/salpion-mac/qa-venv`)
   - 그 커밋의 `pyproject.toml` 선택 묶음과 허용 시험 패키지를 휠로만 설치한다(`--only-binary=:all:`).
   - Python과 설치 목록이 같으면 다시 쓴다.
5. **Chromium**
   - `PLAYWRIGHT_BROWSERS_PATH=~/salpion-mac/ms-playwright`로 설치한다.
6. **시험**
   - 실행 방식:
     - 자기 프로세스 그룹으로 실행한다.
     - 낮은 우선순위(nice 10)로 실행한다.
     - 수치 라이브러리 스레드 수를 `max_threads`로 묶는다.
   - 환경:
     - `TMPDIR`을 실행 폴더 안으로 둔다.
     - Python HTTP 클라이언트는 loopback 밖으로 나가지 못한다(닫힌 로컬 프록시).
   - 감시:
     - 2초마다 그룹 전체의 RSS를 합산한다.
     - 5초마다 메모리를 확인한다.
     - 압력이 기준 이상이거나 가용 RAM이 4 GiB 미만이면 그룹을 일시정지(SIGSTOP)한다. 풀리면 재개(SIGCONT)한다. 한 번에 최대 30분이다.
   - 중단: 다음 경우 그룹 전체를 끝낸다.
     - 시간 초과(일시정지 시간 제외)
     - `max_rss_mib` 초과
     - 일시정지 30분 초과
     - 취소
   - 시험이 끝난 뒤 남은 하위 프로세스도 정리한다.
7. **파일**
   - `~/salpion-mac/runs/<작업 ID>/`에 다음을 둔다: `junit.xml`, `stdout.log`, `durations.txt`, `env-manifest.json`.
   - 최근 10개만 남긴다.
   - 한 번에 하나만 실행한다(`SALPION_QA_BUSY`).

## 5. 결과

- `ok`: 시험이 끝까지 돌았는지 여부.
  - 시험 실패가 있어도 `true`이고, `passed`가 `false`가 된다.
  - 준비 단계 실패는 `ok:false`에 `error`·`stage`·`detail`이 붙는다.
- 그 밖의 필드:
  - `commit`, `tree`, `shard`, `exit_code`
  - `counts` {tests, passed, failed, error, skipped}
  - `failures`: 처음 50개 {id, outcome, message}
  - `seconds` {wait, source, setup, tests, total}
  - `max_rss_mib`, `paused_seconds`
  - `env` {python, playwright, imageio_ffmpeg, chromium, os, setup}
  - `kept_on_mac`
- `files`: 파일마다 `sha256`·`bytes`가 붙는다. 내용은 base64로 된 gzip이다(풀 때는 base64 디코드 → gunzip).
  - `results.tsv`: `outcome<TAB>seconds<TAB>classname::name`, 모든 시험. 결과가 너무 크면 통과 외 시험만 담는다.
  - `junit.xml`: 들어가면 전체를 넣는다. 크면 `kept_on_mac: true`이고 Mac에만 남는다.
  - `env-manifest.json`: OS, Python, 설치 패키지와 버전, 브라우저 실행 파일과 버전, 커밋, 시작·종료 시각, 최대 RSS, 일시정지 기록, 받지 않은 자료 목록.
  - `durations.txt`: 본문 그대로(`text`).
  - `stdout.log`: 끝부분(`tail_gzip_base64`).
- 결과 전체는 에이전트 보고 한도(약 90 KB) 안에 맞춘다.

## 6. 소유자 활성화 절차

1. **Mac에서 GitHub 접근 확인** (한 번)
   - 터미널에서 `git ls-remote https://github.com/youthofdnation/rian-vision-reliability HEAD`를 실행한다.
   - 해시 한 줄이 나오면 된다.
   - 안 되면 Mac에서 GitHub에 로그인하거나, Commander 쪽 다른 전달 방식을 정해야 한다.
2. **스테이징 배포**
   - 이 브랜치로 재배포한다. 기존 변수는 유지한다.
   - 3절의 두 변수를 더한다.
   - `RIAN_STAGE_AGENT_RELEASES_JSON`에 Mac 릴리스(`rian-v2-agent.py`와 `rian_fleet_tasks.py`, `add_kinds: ["dev.test_shard"]`)를 더한다.
3. **에이전트 업데이트**
   - ChatGPT에서 `agent.status` → `check` → `plan` → `apply`(패스키) → `health` → `status` 순서로 진행한다.
   - Mac의 `agent.json`에 Fleet 거부 목록이 없으면 사전 검사에서 `CONFIG_FLEET_DENYLIST_REQUIRED`로 멈춘다. 바뀌는 것은 없다.
4. **시험 1건**
   - SALPION(또는 ChatGPT)이 위 요청을 보낸다.
   - 권한센터에서 패스키로 승인한다.
   - 결과는 `rian_v2_get_job`으로 확인한다.

## 7. 한계와 미검증

- 실행기 시험(실제 git·프로세스 그룹·일시정지·RSS 중단)은 POSIX에서만 돈다(CI Linux·macOS). 실제 Mac에서는 아직 돌리지 않았다.
- Mac 에이전트가 LaunchAgent 환경에서 비공개 저장소를 받을 수 있는지는 확인하지 않았다.
- 네트워크 차단에는 한계가 있다.
  - 프록시 변수는 Python 클라이언트만 막는다.
  - Chromium의 외부 접속은 막지 못한다. 시험이 loopback만 쓴다는 SALPION 계약에 기대고 있다.
- 최대 RSS는 2초 간격 표본의 그룹 합계다. 그룹을 떠난 프로세스는 빠진다.
- 일시정지가 있었던 실행은 브라우저 시험의 시간 제한에 걸릴 수 있다. 그래서 `pauses`에 남긴다.
