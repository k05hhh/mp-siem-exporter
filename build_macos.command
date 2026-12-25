#!/bin/bash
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
if [ -z "$PYTHON" ]; then echo "Нужен Python 3.12 или новее."; read -r -p "Enter для выхода..."; exit 1; fi
[ -d .build-venv ] || "$PYTHON" -m venv .build-venv
.build-venv/bin/python -m pip install --upgrade pip
.build-venv/bin/python -m pip install -r requirements-build.txt
.build-venv/bin/pyinstaller --noconfirm --clean --windowed --name "MP SIEM Exporter" \
  --osx-bundle-identifier ru.local.mp-siem-exporter \
  --collect-all mpsiemlib --collect-all requests --collect-all certifi --collect-all tzdata --collect-all PySide6 \
  --copy-metadata mpsiemlib exporter.py
echo "Готово: dist/MP SIEM Exporter.app"
if command -v ditto >/dev/null 2>&1; then
  ditto -c -k --sequesterRsrc --keepParent "dist/MP SIEM Exporter.app" "dist/MP-SIEM-Exporter-macOS.zip"
  echo "Архив: dist/MP-SIEM-Exporter-macOS.zip"
fi
if [ -t 0 ]; then read -r -p "Enter для закрытия..." || true; fi
