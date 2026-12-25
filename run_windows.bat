@echo off
setlocal
cd /d "%~dp0"

if not exist .venv\Scripts\python.exe (
  echo First launch: creating Python virtual environment...
  py -3.12 -m venv .venv 2>nul
  if errorlevel 1 py -3 -m venv .venv
  if errorlevel 1 (
    echo Python 3.12+ was not found. Please install Python from https://www.python.org/downloads/windows/
    echo During installation, enable the option to add Python to PATH.
    pause
    exit /b 1
  )
)
if not exist .venv\.dependencies_installed (
  echo First launch: installing dependencies...
  .venv\Scripts\python.exe -m pip install --upgrade pip
  if errorlevel 1 goto failed
  .venv\Scripts\python.exe -m pip install -r requirements.txt
  if errorlevel 1 goto failed
  type nul > .venv\.dependencies_installed
)
.venv\Scripts\python.exe exporter.py
if errorlevel 1 goto failed
exit /b 0
:failed
echo.
echo Startup failed. See the messages above.
pause
exit /b 1
