$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$Python = Get-Command py -ErrorAction SilentlyContinue
if ($Python) { $PythonCmd = "py"; $PythonArgs = @("-3.12") } else {
    $Python = Get-Command python -ErrorAction SilentlyContinue
    if (-not $Python) { throw "Установи Python 3.12 с python.org и включи Add Python to PATH." }
    $PythonCmd = "python"; $PythonArgs = @()
}
if (-not (Test-Path ".build-venv")) { & $PythonCmd @PythonArgs -m venv .build-venv }
$VenvPython = Join-Path $PSScriptRoot ".build-venv\Scripts\python.exe"
& $VenvPython -m pip install --upgrade pip
& $VenvPython -m pip install -r requirements-build.txt
& (Join-Path $PSScriptRoot ".build-venv\Scripts\pyinstaller.exe") --noconfirm --clean --onefile --windowed --name "MP SIEM Exporter" `
  --collect-all mpsiemlib --collect-all requests --collect-all certifi --collect-all tzdata --collect-all PySide6 `
  --copy-metadata mpsiemlib exporter.py
$Exe = Join-Path $PSScriptRoot "dist\MP SIEM Exporter.exe"
$Zip = Join-Path $PSScriptRoot "dist\MP-SIEM-Exporter-Windows.zip"
if (Test-Path $Zip) { Remove-Item $Zip -Force }
Compress-Archive -Path $Exe -DestinationPath $Zip
Write-Host "Готово: $Exe"
Write-Host "Архив: $Zip"
