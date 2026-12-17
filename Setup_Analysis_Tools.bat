@echo off
chcp 65001 > nul
setlocal
set PYTHONUTF8=1
cd /d "%~dp0"
echo CAPA, FLOSS, YARA 및 제한된 기본 YARA 규칙을 설치합니다.
echo 공식 배포처에서 내려받으므로 인터넷 연결이 필요합니다.
echo 기존 도구 설정과 소스 폴더는 변경하지 않습니다.
echo.
python setup_tools.py
if errorlevel 1 (
    echo.
    echo 설치가 완료되지 않았습니다. 위 오류 내용을 확인하세요.
    pause
    exit /b 1
)
echo.
echo 설치가 완료되었습니다. 앱을 다시 실행하세요.
pause
