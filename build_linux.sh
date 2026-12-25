#!/bin/bash
# Сборка автономного приложения MP SIEM Exporter для Linux (PyInstaller).
set -euo pipefail
cd "$(dirname "$0")"
PYTHON=""
for candidate in python3.12 python3; do
  if command -v "$candidate" >/dev/null 2>&1; then
    VERSION=$("$candidate" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
    MAJOR=${VERSION%%.*}; MINOR=${VERSION#*.}
    if [ "$MAJOR" -ge 3 ] && [ "$MINOR" -ge 12 ]; then PYTHON="$candidate"; break; fi
  fi
done
if [ -z "$PYTHON" ]; then echo "Нужен Python 3.12 или новее."; exit 1; fi
[ -d .build-venv ] || "$PYTHON" -m venv .build-venv
.build-venv/bin/python -m pip install --upgrade pip
.build-venv/bin/python -m pip install -r requirements-build.txt
.build-venv/bin/pyinstaller --noconfirm --clean --onefile --windowed --name "MP SIEM Exporter" \
  --collect-all mpsiemlib --collect-all requests --collect-all certifi --collect-all tzdata --collect-all PySide6 \
  --copy-metadata mpsiemlib exporter.py
echo "Готово: dist/MP SIEM Exporter"
if command -v zip >/dev/null 2>&1; then
  (cd dist && rm -f "MP-SIEM-Exporter-Linux.zip" && zip -qr "MP-SIEM-Exporter-Linux.zip" "MP SIEM Exporter")
  echo "Архив: dist/MP-SIEM-Exporter-Linux.zip"
elif command -v tar >/dev/null 2>&1; then
  (cd dist && rm -f "MP-SIEM-Exporter-Linux.tar.gz" && tar -czf "MP-SIEM-Exporter-Linux.tar.gz" "MP SIEM Exporter")
  echo "Архив: dist/MP-SIEM-Exporter-Linux.tar.gz"
fi