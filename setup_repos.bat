@echo off
chcp 65001 > nul
setlocal

cd /d "%~dp0"

where git.exe > nul 2>&1
if not %errorlevel%==0 (
    echo [오류] git.exe 를 찾을 수 없습니다. Git 설치 후 다시 실행하세요.
    pause
    exit /b 1
)

if not exist "Decepticon\.git" (
    echo [1/2] Decepticon 저장소를 Decepticon\ 폴더에 클론합니다...
    git clone --depth 1 https://github.com/BitterSecurity/Decepticon.git Decepticon
) else (
    echo [1/2] Decepticon\ 폴더가 이미 존재합니다.
)

if not exist "rea\.git" (
    echo [2/2] REA 저장소를 rea\ 폴더에 클론합니다...
    git clone --depth 1 https://github.com/morluto/rea.git rea
) else (
    echo [2/2] rea\ 폴더가 이미 존재합니다.
)

echo.
echo [완료] REA 정밀 검사를 쓰려면 Node.js 설치 후 rea\ 폴더에서 아래 명령을 실행하세요:
echo   cd rea ^&^& npm install ^&^& npm run build
pause
