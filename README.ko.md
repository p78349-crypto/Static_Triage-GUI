# Static_Triage-GUI v0.0.1 — 5-Tool Security Inspection Suite

[English](./README.md) · **Powered by 5 Open-Source Tools: [Decepticon](https://github.com/BitterSecurity/Decepticon) + [REA](https://github.com/morluto/rea) + [CAPA](https://github.com/mandiant/capa) + [FLOSS](https://github.com/mandiant/flare-floss) + [YARA](https://github.com/VirusTotal/yara)**

**5개의 오픈소스 보안·리버싱 도구(Decepticon · REA · CAPA · FLOSS · YARA)를 하나로 통합**해 만든 순수 Python 3.12 + Tkinter 기반 **로컬 정적 보안점검 · 폴더 점검 · PC 점검 · 로컬 LLM 트리아지 GUI**입니다.
단일 도구의 탐지 공백을 줄이기 위해 **메타/패커 분석(Decepticon) → PE 심층/보안완화(REA) → 행위 능력(CAPA) → 난독화 문자열(FLOSS) → 시그니처 룰(YARA)** 5단계를 순차 실행하며, 별도 서드파티 Python 패키지나 Docker 없이 오프라인·저사양 PC에서도 동작합니다.

![Static_Triage-GUI](./assets/screenshot.png)
![Static_Triage-GUI 제어판](./assets/screenshot_control_panel.png)

## 주요 기능

- **기능별 1단 리본 UI**: `제어판` · `파일 분석` · `폴더 점검` · `PC · 감시` · `설정 · AI` 5개 탭, **15개국어**, **5종 테마**, **8px 라운드 버튼**, `F11` 전체 화면, 무창 실행(`Start_GUI.vbs`) 및 `logs/` 일별 로그 기록.
- **5개 도구 통합 제어판 & 순차 파이프라인**: `제어판`에서 Decepticon · REA · CAPA · FLOSS · YARA 활성화 여부와 경로(접이식 `[경로 설정 ▾]`)를 관리하면 `파일 분석` · `폴더 감시`에 일괄 적용됩니다. 실행 중 `[중지]` 및 단계별 경과/요약을 지원합니다.
- **폴더 점검 & 대용량 웹 내보내기**: `.gitignore` 제외 및 소스/설정 전용 필터, **이전 점검 JSON 비교(Diff)**, 오프라인 **HTML (세로 A4 / 가로 A4 / 전체 폭 · 대용량 자동 분할) / Markdown / JSON / TXT** 원자적 검증 저장 지원.
- **로컬 LLM 자동 연동**: Ollama(`11434/v1`), `llama-server`, LM Studio 등 `/v1/models` 자동 감지 및 CLI 고위험 종료 코드(`--fail-on-secret`, `--fail-on-risk`) 지원.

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

CAPA/FLOSS/YARA는 각 프로젝트의 CLI 실행 파일을 별도로 준비해야 합니다. 실행 파일은 PATH와 발견한 저장소의 일반적인 빌드/가상환경 위치에서 자동으로 찾고, 찾지 못하면 화면에서 직접 지정할 수 있습니다. 이 GUI는 도구를 자동 설치하거나 다운로드하지 않습니다. YARA에는 검사할 `.yar`/`.yara` 룰 파일이 필요합니다.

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

- 본 GUI 래퍼는 **Apache License 2.0** ([LICENSE](./LICENSE))을 따릅니다.
- 연동되는 5개 오픈소스 도구 라이선스 (모두 Permissive 라이선스로 상호 호환):
  - **Decepticon**: Apache License 2.0
  - **REA (`rea-agents`)**: MIT License
  - **FLARE CAPA**: Apache License 2.0
  - **FLARE FLOSS**: Apache License 2.0
  - **YARA**: BSD-3-Clause License
- 상세 저작권 및 고지 사항은 [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)를 참고하세요.
- **면책 안내**: 본 도구와 5개 분석기의 출력·권장 안내는 정적 지표 기반의 참고용 보조 정보이며 무보증(AS-IS)으로 제공됩니다. 파일의 실행·삭제·차단·배포에 대한 최종 판단과 책임은 사용자에게 있습니다.
