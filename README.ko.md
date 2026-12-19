# Static_Triage-GUI v0.4.0 — 5-Tool Security Inspection Suite

[English](./README.md) · **Powered by 5 Open-Source Tools: [Decepticon](https://github.com/BitterSecurity/Decepticon) + [REA](https://github.com/morluto/rea) + [CAPA](https://github.com/mandiant/capa) + [FLOSS](https://github.com/mandiant/flare-floss) + [YARA](https://github.com/VirusTotal/yara)**

**5개의 오픈소스 보안·리버싱 도구(Decepticon · REA · CAPA · FLOSS · YARA)를 하나로 통합**해 만든 순수 Python 3.12 + Tkinter 기반 **로컬 정적 보안점검 · 폴더 점검 · PC 점검 · 로컬 LLM 트리아지 GUI**입니다.
단일 도구의 탐지 공백을 줄이기 위해 **메타/패커 분석(Decepticon) → PE 심층/보안완화(REA) → 행위 능력(CAPA) → 난독화 문자열(FLOSS) → 시그니처 룰(YARA)** 5단계를 순차 실행하며, 별도 서드파티 Python 패키지나 Docker 없이 오프라인·저사양 PC에서도 동작합니다.

![Static_Triage-GUI](./assets/screenshot.png)
![Static_Triage-GUI 제어판](./assets/screenshot_control_panel.png)

## 주요 기능

- **기능별 1단 리본 UI**: `제어판` · `파일 분석` · `폴더 점검` · `PC · 감시` · `설정 · AI` 5개 탭, **15개국어**, **5종 현지화 테마**, **8px 라운드 버튼**, `F11` 전체 화면, 무창 실행(`Start_GUI.vbs`) 및 `logs/` 일별 로그 기록. 버튼·체크박스·결과 탭은 마우스 이동/클릭 시 하단 한 줄 상태바에 선택 언어 도움말을 표시합니다.
- **5개 도구 통합 제어판 & 순차 파이프라인**: `제어판`에서 Decepticon · REA · CAPA · FLOSS · YARA 활성화 여부와 경로(접이식 `[경로 설정 ▾]`)를 관리하면 `파일 분석` · `폴더 감시`에 일괄 적용됩니다. 실행 중 `[중지]` 및 단계별 경과/요약을 지원합니다.
- **폴더 점검 & 대용량 웹 내보내기**: `.gitignore` 제외 및 소스/설정 전용 필터, **이전 점검 JSON 비교(Diff)**, 오프라인 **HTML (세로 A4 / 가로 A4 / 전체 폭 · 대용량 자동 분할) / Markdown / JSON / TXT** 원자적 검증 저장 지원.
- **파일 무결성 검사**: 기준선 JSON에 경로·크기·수정시각과 SHA-256/SHA-512를 한 번의 파일 읽기로 함께 저장해 신규/변경/삭제/동일 파일을 비교합니다. 외부 제공 해시는 64자리 SHA-256 또는 128자리 SHA-512를 자동 판별하고, 비교 시 현재 파일의 두 해시도 함께 기록합니다. `File Triage`·`Folder Audit`·`PC · Watch` 기록은 `logs/hash_check_history.json`에 최대 500건 보관하며, 파일/폴더 이력은 다시 비교할 수 있습니다. `Save` 보고서에는 두 해시와 판정이 포함되고, 워크스페이스 복사에는 `.integrity.json` 확인 기록을 함께 만듭니다. SHA-256만 저장된 기준선 버전 1·2도 계속 읽을 수 있습니다. 대용량 파일은 청크 단위 백그라운드 처리 및 중지를 지원합니다. 기준 JSON은 검사 대상 폴더 밖의 신뢰할 수 있는 위치에 보관하세요. 기준 JSON 자체를 인증하는 전자서명은 포함하지 않습니다.
- 폴더 해시 기준 생성 시 체크한 필터와 당시 최상위 `.gitignore` 규칙을 JSON에 저장하고 비교 때 재사용합니다. `.gitignore` 처리는 Folder Audit과 같은 간략 규칙으로, Git의 모든 중첩·전역 규칙을 구현하지 않습니다. 소스/설정 필터도 Folder Audit의 확장자 목록을 사용합니다. 필터 정보가 없는 기존 기준선은 전체 파일을 비교합니다.
- **선택적 빠른 비교**: `폴더 점검 → 해시 검사 → 빠른 비교`는 기준을 만든 원래 경로에서만 사용합니다. 모든 폴더를 열거하되 기준과 크기·수정시각이 같은 파일은 기존 해시를 재사용하고, 신규·변경 파일과 해시 또는 수정시각 정보가 부족한 파일만 다시 해시합니다. 재사용 파일은 화면·JSON·HTML·Markdown·TXT에 **내용 미검증**으로 구분됩니다. 크기와 시각이 같아도 변조될 수 있으므로 보안 확인 시 기존 `저장한 해시 기준과 비교`의 전체 해시 검사를 사용하고 정기적으로 전체 검사를 실행하세요. 이력에서 재검사를 선택하면 전체 해시 검사로 실행합니다.
- Decepticon 정적 분석의 파일당 기본 제한은 **64 MiB**입니다. `설정 · AI`의 `Decepticon 64 MiB` 버튼에서 고성능 PC에 맞게 양의 정수를 직접 입력할 수 있으며, 설정은 저장됩니다. 제한을 높이면 많은 메모리를 사용하여 분석이 실패하거나 PC가 느려질 수 있습니다. 제한 초과 파일도 해시와 선택한 다른 도구는 계속 처리하며 미완료로 표시합니다. 해시는 청크 단위로 중지되지만 Decepticon 자체 처리는 내부 단계 사이에서 중지를 확인합니다. 폴더 점검과 PC 다운로드 점검에도 설정이 적용되며 PC 다운로드의 기존 2/15 MiB 형식별 제한은 별도로 유지됩니다. CLI는 기본 64 MiB를 사용합니다.
- 폴더 점검에서 읽기 오류나 1,500개 파일 상한이 발생하면 미완료 사유를 표시하고 완전한 이력 기준으로 저장하거나 비교하지 않습니다. 폴더 감시 중 바쁜 동안 발견한 파일도 순차 검사하며, 개별 검사 오류 또는 사용자가 중지한 파일은 수동 재검사가 필요합니다. PC 점검은 중지를 지원하지 않으며 포트 조회 실패 시 오류를 표시합니다.
- **로컬 LLM 자동 연동 및 언어 강제**: Ollama(`11434/v1`), `llama-server`, LM Studio 등 `/v1/models` 자동 감지, 시스템·사용자 프롬프트의 선택 언어 강제, CLI 고위험 종료 코드(`--fail-on-secret`, `--fail-on-risk`)를 지원합니다. 기본 OFF인 `전문가 ∞` 모드는 전문가 분석 시 폴더·LLM 입력 제한을 해제합니다.
- **4단계 표준 상태 표시 & 검사 일시 기록**: 지원하지 않는 파일 형식(`⚪ 해당 없음`)과 실제 실행 실패(`🔴 검사 오류`)를 구분해 `✅ 검사 성공` · `⚪ 해당 없음` · `🟡 검사 생략` · `🔴 검사 오류` 4가지 배지로 표시하며, 모든 단일 파일 리포트에 검사 일시(`analyzed_at`)를 기록합니다.
- **잠긴 파일 관리 & 비실행 보안 격리 금고**: Windows Restart Manager 점유 프로세스 진단, `Zone.Identifier` 출처 확인, 시스템 중요 경로 자동 차단, UUID 기반 비실행 `.vault` 보안 격리(`STVAULT1` 마스킹 · SHA-256 무결성 검증 복원 · 30일 만료 정리), `MoveFileExW` 재부팅 삭제 예약, 클라우드/레지스트리/서비스/예약작업 재생성 추적 및 백그라운드 경량 감시, 해시 전용 VirusTotal 조회, 난독화 명령줄·이력 델타 기반 로컬 AI 원인 요약, 1장 진단 리포트(`.txt`/`.json`) 내보내기를 지원하며 15개국어 실시간 전환이 가능합니다.

### 라이선스 정책 (모든 사용자 핵심 기능 무료 · 선택적 HTML 저장 라이선스)

- **개인 및 기업 무료 사용**: 파일 분석, 폴더 점검, PC 점검, 폴더 감시, 해시 무결성 검사, AI 요약, `웹으로 보기` 임시 미리보기, `JSON` / `Markdown(.md)` / `TXT` 저장은 개인 및 회사·기업 내부 업무에서 별도 라이선스 없이 완전 무료입니다.
- **별도 라이선스 기능 (`저장 → HTML 보고서`)**: 영구 오프라인 HTML / 분할 웹 보고서(`.html`) 저장만 Ed25519 시리얼 인증(`STATIC-TRIAGE` / `web-export`)이 필요합니다. (`작업 ▾ → 기업용 웹 저장 라이선스` 또는 `licenses\web-export.serial` 자동 활성화)

### 해시 기준 비교 실패와 복구

- 확인 전 취소나 이력 저장 전 중지: 대상·기준 파일과 기존 이력을 유지합니다. 저장 단계가 이미 시작된 뒤의 중지는 기록이 남을 수 있으며 완료 상태를 표시합니다.
- 이력 저장은 기록 후 파일을 다시 읽어 확인합니다. 저장 오류 또는 저장 직후 응답 유실 시 오류의 작업 ID를 해시 검사 이력에서 확인한 뒤 재검사하세요. 이력 저장과 보고서 저장은 별도 작업입니다. 강제 종료 시 소유권을 확인할 수 없는 임시 파일은 임의 삭제하지 마세요.
- 동시 이력 기록: 새 버전 앱끼리는 운영체제 잠금으로 직렬화합니다. 동일 작업 ID·동일 내용 재시도는 중복 기록하지 않고 내용이 다르면 오류를 표시합니다. 이 보장은 보관된 최근 500건과 잠금을 지키는 프로그램에 한정됩니다. `logs/hash_check_history.json.lock`은 잠금용 파일이므로 앱 실행 중 삭제하지 마세요.
- 해시 비교 중 초기화·저장·작업 메뉴는 잠기며, 창을 닫으면 중지를 요청하고 현재 작업이 끝난 뒤 종료합니다. 폴더 전체는 원자적 스냅샷이 아니므로 외부에서 동시에 변경하지 않는 것이 좋습니다. 빠른 비교의 해시 재사용은 내용 무결성을 증명하지 않습니다.
- 별도 데이터베이스·검색 색인은 없으며, 이력 기록 후 화면 표시나 보고서 저장이 실패하면 이력에서 확인 후 별도로 다시 저장해야 합니다.

## 폴더 구조

```text
Static-Analysis-Tool/
├─ capa-master/
├─ Decepticon-main/
├─ Static_Triage-GUI/
├─ flare-floss-master/
├─ rea-main/
└─ yara-master/
```

위처럼 GUI와 다섯 저장소 폴더를 같은 상위 폴더에 두면 자동으로 찾습니다. 다른 위치에 저장소가 있다면 `확장 도구` 화면의 **저장소 검색 위치**에서 해당 저장소들을 포함하는 상위 폴더를 선택하고 **폴더·도구 찾기**를 누르세요. 선택한 폴더 안에서만 저장소를 검색하며 전체 드라이브는 훑지 않습니다. 검색한 위치는 설정에 저장됩니다.

CAPA/FLOSS/YARA는 각 프로젝트의 CLI 실행 파일을 별도로 준비해야 합니다. 실행 파일은 PATH와 발견한 저장소의 일반적인 빌드/가상환경 위치에서 자동으로 찾고, 찾지 못하면 화면에서 직접 지정할 수 있습니다. 이 GUI는 도구를 자동 설치하거나 다운로드하지 않습니다. YARA에는 검사할 `.yar`/`.yara` 룰 파일이 필요합니다. (향후 배포·최초 설정 검토 사항은 [TOOL_DISTRIBUTION_NOTES.ko.md](./TOOL_DISTRIBUTION_NOTES.ko.md)를 참고하세요.)

## 자동 경로 탐색 순서

1. **Decepticon 정적 리버싱 모듈** (`binary.py`, `packer.py`, `strings.py`, `symbols.py`)
   - `DECEPTICON_REVERSING_DIR` 환경변수
   - `./Decepticon/packages/decepticon/decepticon/tools/reversing`
   - `./Decepticon-main/packages/decepticon/decepticon/tools/reversing`
   - `../Decepticon/packages/...` 및 `../Decepticon-main/packages/...`
   - `./reversing`

2. **REA 정밀 검사 (`scripts/rea.mjs`, 선택)**
   - `REA_ENTRY_PATH` 환경변수
   - `./rea/scripts/rea.mjs` / `./rea-main/scripts/rea.mjs`
   - `../rea/scripts/rea.mjs` / `../rea-main/scripts/rea.mjs`

3. **5개 분석 저장소**
   - GUI 상위 폴더와 GUI 폴더에서 표준 저장소 이름을 우선 탐색
   - 다른 위치는 `확장 도구`의 `저장소 검색 위치`에서 고른 폴더 아래 최대 6단계까지 탐색
   - 전체 드라이브는 자동 검색하지 않음

## 설치 및 실행

1. **Python 3.12+** 설치 (서드파티 패키지 설치 불필요)
2. **원본 저장소 내려받기**:
   `setup_repos.bat`을 실행하거나 직접 아래 폴더에 클론합니다:
   ```bash
   git clone --depth 1 https://github.com/BitterSecurity/Decepticon.git Decepticon
   git clone --depth 1 https://github.com/morluto/rea.git rea
   ```
   *(선택) REA 정밀 검사를 쓰려면 Node.js 설치 후 `rea` 폴더에서 `npm install && npm run build`를 실행하세요.*
3. **실행**:
   `Static_Triage-GUI.bat` 또는 `Start_GUI.vbs` 실행 (`python triage_gui.py`)

## 로컬 LLM 연결 안내 (선택)

LLM 없이도 **정적 분석, 폴더 일괄 점검, 내 PC 점검, REA 정밀 검사**는 모두 동작합니다. 확장 도구는 별도 CLI 실행 파일이 설정된 경우 사용할 수 있습니다.
AI 트리아지 요약을 사용하려면 아래 두 가지 방법 중 하나를 선택하세요.

### 방법 1 — Ollama 사용 (가장 쉬움 · 권장)
1. [Ollama 공식 다운로드](https://ollama.com/download)에서 설치합니다.
2. 터미널에서 원하는 모델을 실행합니다 (예: `ollama run qwen3:8b`).
3. GUI 기본 주소가 `http://127.0.0.1:11434/v1`로 맞춰져 있으므로 **LLM 확인** 버튼만 누르면 바로 연결됩니다.

### 방법 2 — llama-server / GGUF 직접 실행 (고급)
- 포함된 [start_llm_example.bat](./start_llm_example.bat)에 `llama-server.exe`와 `.gguf` 모델 경로를 인자 또는 환경변수(`LLAMA_SERVER`, `GGUF_MODEL`)로 넘겨 실행하면 기본 주소(`http://127.0.0.1:11434/v1`)로 바로 연결됩니다.

## Docker 안내 (선택 — Decepticon 전체 스택 실행 시)

이 GUI의 모든 기능(정적 분석 · REA 정밀 검사 · 폴더/PC 점검 · 폴더 감시 · 로컬 LLM 요약)은 **Docker 없이도 100% 동작**합니다.
`Decepticon` 본체의 전체 에이전트/샌드박스 스택(`docker-compose.yml`)을 함께 실행하려는 경우에만 Docker Desktop이 필요합니다.
- **Docker Desktop 공식 다운로드**: https://www.docker.com/products/docker-desktop/
- **회원가입·로그인 없이 사용 가능**: 첫 실행 시 로그인 화면이 뜨면 하단의 **Continue without signing in**(또는 **Skip**)을 눌러 계정 없이 바로 사용할 수 있습니다. *(익명 Docker Hub pull은 IP당 6시간 100회 제한 내에서 무료 동작하며, 개인·오픈소스·소규모 환경은 무료입니다.)*

## 라이선스 및 면책 고지

- **본 GUI 및 통합 래퍼**: **CC BY-NC-SA 4.0** ([LICENSE](./LICENSE))에 따라 배포됩니다.
- **개인·상업 내부 사용 무료**: 파일/폴더/PC 점검, 폴더 감시, 해시 검사, AI 요약, 웹 미리보기, JSON/Markdown/TXT 저장은 개인·학술·기업 내부 환경에서 무료입니다. 프로젝트 권리자는 수정하지 않은 핵심 기능을 기업 내부 업무에 사용하는 경우 CC BY-NC-SA 상업적 이용 제한의 예외를 명시적으로 허용합니다.
- **제한·별도 라이선스 범위**: 영구 HTML 보고서 저장(`저장 → HTML 보고서`), 상업적 재판매, 독점적 재배포는 별도 라이선스가 필요합니다(적용되는 경우 Ed25519 시리얼 인증).
- 연동되는 5개 오픈소스 도구 라이선스 (번들링 없이 외부 연동, 각 원저작자 라이선스 유지):
  - **Decepticon**: Apache License 2.0
  - **REA (`rea-agents`)**: MIT License
  - **FLARE CAPA**: Apache License 2.0
  - **FLARE FLOSS**: Apache License 2.0
  - **YARA**: BSD-3-Clause License
- 상세 저작권 및 고지 사항은 [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)를 참고하세요.
- **면책 안내**: 본 도구와 5개 분석기의 출력·권장 안내는 정적 지표 기반의 참고용 보조 정보이며 무보증(AS-IS)으로 제공됩니다. 파일의 실행·삭제·차단·배포에 대한 최종 판단과 책임은 사용자에게 있습니다.
