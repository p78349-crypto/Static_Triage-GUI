$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

python -m PyInstaller --noconfirm --onefile --windowed `
    --name Static_Triage-GUI `
    --add-data "license_keys\issuer-public.pem;license_keys" `
    --hidden-import stage_status `
    --hidden-import locked_file_manager `
    --hidden-import locked_file_manager.dialog `
    --hidden-import locked_file_manager.bg_watcher `
    --hidden-import locked_file_manager.vault `
    --hidden-import locked_file_manager.ai_advisor `
    --hidden-import locked_file_manager.ai_context `
    --exclude-module torch `
    --exclude-module torchaudio `
    --exclude-module torchvision `
    --exclude-module numpy `
    --exclude-module scipy `
    --exclude-module PIL `
    --exclude-module matplotlib `
    --exclude-module pandas `
    --exclude-module faster_whisper `
    --exclude-module ctranslate2 `
    --exclude-module demucs `
    --exclude-module PyQt6 `
    --exclude-module IPython `
    --exclude-module pytest `
    triage_gui.py

if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

$exe = Get-Item (Join-Path $root 'dist\Static_Triage-GUI.exe')
Write-Output ("Built: {0} ({1:N0} bytes)" -f $exe.FullName, $exe.Length)
