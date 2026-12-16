@echo off
chcp 65001 > nul
setlocal

rem 예시: llama-server 로 로컬 GGUF 모델을 포트 11434(OpenAI 호환 /v1)로 실행
rem 사용법 1) 인자로 지정:
rem   start_llm_example.bat "C:\path\to\llama-server.exe" "C:\path\to\model.gguf"
rem 사용법 2) 환경변수로 지정:
rem   set LLAMA_SERVER=C:\path\to\llama-server.exe
rem   set GGUF_MODEL=C:\path\to\model.gguf
rem   start_llm_example.bat

if not "%~1"=="" set "LLAMA_SERVER=%~1"
if not "%~2"=="" set "GGUF_MODEL=%~2"

if "%LLAMA_SERVER%"=="" set "LLAMA_SERVER=llama-server.exe"

if "%GGUF_MODEL%"=="" (
    echo [안내] GGUF 모델 경로를 지정하세요.
    echo   예: start_llm_example.bat "llama-server.exe" "model.gguf"
    pause
    exit /b 1
)

if not exist "%GGUF_MODEL%" (
    echo [오류] 모델 파일을 찾을 수 없습니다: "%GGUF_MODEL%"
    pause
    exit /b 1
)

echo [시작] http://127.0.0.1:11434/v1 에서 로컬 LLM 서버를 실행합니다...
"%LLAMA_SERVER%" -m "%GGUF_MODEL%" --host 127.0.0.1 --port 11434 -c 8192
