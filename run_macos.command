#!/bin/bash
set -e
cd "$(dirname "$0")"

PYTHON=""
for candidate in python3.12 python3 python; do
  if command -v "$candidate" >/dev/null 2>&1; then
    VERSION=$("$candidate" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")' 2>/dev/null || true)
    MAJOR=${VERSION%%.*}; MINOR=${VERSION#*.}
    if [[ "$MAJOR" == "3" ]] && [[ "$MINOR" =~ ^[0-9]+$ ]] && (( MINOR >= 12 )); then PYTHON="$candidate"; break; fi
  fi
done
if [ -z "$PYTHON" ]; then
  echo "MP SIEM Exporter требует Python 3.12 или новее."
  echo "Скачать установщик можно с https://www.python.org/downloads/macos/"
  read -r -p "Нажми Enter для закрытия..."
  exit 1
fi

if [ ! -x .venv/bin/python ]; then
  echo "Первый запуск: создаю виртуальное окружение…"
  "$PYTHON" -m venv .venv
fi
if [ ! -f .venv/.dependencies_installed ]; then
  echo "Первый запуск: устанавливаю зависимости…"
  .venv/bin/python -m pip install --upgrade pip
  .venv/bin/python -m pip install -r requirements.txt
  touch .venv/.dependencies_installed
fi
exec .venv/bin/python exporter.py
