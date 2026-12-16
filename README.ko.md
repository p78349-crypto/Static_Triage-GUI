# Decepticon + REA Triage GUI v0.2

[English](./README.md) · **Powered by [Decepticon](https://github.com/BitterSecurity/Decepticon) + [REA](https://github.com/morluto/rea)**

순수 Python 3.12 + Tkinter 기반의 **로컬 정적 분석 · 폴더 점검 · PC 점검 · 로컬 LLM 트리아지 GUI**입니다.
별도의 서드파티 Python 패키지나 Docker 없이 실행되며, `Decepticon`과 `REA` 원본 저장소를 하위 폴더(`Decepticon/`, `rea/`)에 내려받아 자동 연동하는 구조로 설계되었습니다.

![Decepticon + REA Triage GUI](./assets/screenshot.png)

## 주요 기능

- **기능별 1단 리본 UI**: `파일 분석` · `폴더 점검` · `PC · 감시` · `설정 · AI` 4개 탭, **15개국어**, **5종 테마**, **8px 라운드 버튼**, `F11` 전체 화면, 무창 실행(`Start_GUI.vbs`) 및 `logs/` 일별 로그 기록.
- **폴더 점검 고도화**: `.gitignore` 제외 및 소스/설정 전용 필터, **이전 점검 JSON 비교(Diff)**, 오프라인 **HTML / Markdown / JSON** 보고서 저장.
- **로컬 LLM 자동 연동**: Ollama(`11434/v1`), `llama-server`, LM Studio 등 `/v1/models` 자동 감지 및 CLI 고위험 종료 코드(`--fail-on-secret`, `--fail-on-risk`) 지원.

## 폴더 구조

```text
Decepticon-Triage-GUI/
├─ triage_gui.py              # GUI 본체 (1024x768 호환, 8px 라운드 버튼)
├─ local_triage.py            # 정적/폴더/PC/LLM 분석 및 경로 자동 탐색
├─ theme.py / i18n.py         # 5종 테마 · 15개국어 · settings.json 저장
├─ Decepticon_보조분석_GUI.bat / Start_GUI.vbs
├─ setup_repos.bat            # Decepticon / REA 자동 클론 도우미
├─ start_llm_example.bat      # llama-server GGUF 실행 예시
├─ Decepticon/                # 사용자가 내려받는 폴더 (BitterSecurity/Decepticon)
└─ rea/                       # 사용자가 내려받는 폴더 (morluto/rea, 선택)
```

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
   `Decepticon_보조분석_GUI.bat` 또는 `Start_GUI.vbs` 실행 (`python triage_gui.py`)

## 로컬 LLM 연결 안내 (선택)

LLM 없이도 **정적 분석, 폴더 일괄 점검, 내 PC 점검, REA 정밀 검사**는 모두 동작합니다.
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

## 라이선스

- 본 GUI 래퍼는 Apache License 2.0 ([LICENSE](./LICENSE))을 따릅니다.
- 연동되는 외부 프로젝트의 저작권 및 라이선스 고지는 [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)를 참고하세요.
