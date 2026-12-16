@echo off
chcp 65001 > nul
setlocal

if "%~1"=="" (
    start "" pythonw "%~dp0triage_gui.py"
) else (
    start "" pythonw "%~dp0triage_gui.py" "%~1"
)
