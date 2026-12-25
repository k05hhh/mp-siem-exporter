#!/bin/bash
set -e
cd "$(dirname "$0")"
PYTHON=""
for candidate in python3.12 python3; do
  if command -v "$candidate" >/dev/null 2>&1; then
    VERSION=$("$candidate" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
    MAJOR=${VERSION%%.*}; MINOR=${VERSION#*.}
    if [ "$MAJOR" -ge 3 ] && [ "$MINOR" -ge 12 ]; then PYTHON="$candidate"; break; fi
  fi
done
if [ -z "$PYTHON" ]; then
  echo "Нужен Python 3.12 или новее. Установи его с https://www.python.org/downloads/macos/"
  read -r -p "Нажми Enter для выхода..."
  exit 1
fi
[ -d .venv ] || "$PYTHON" -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
chmod +x run_macos.command
echo "Установка завершена. Запусти run_macos.command"
read -r -p "Нажми Enter для закрытия..."
