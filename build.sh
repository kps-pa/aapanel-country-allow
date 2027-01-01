#!/bin/bash
# Build the importable plugin package: dist/country_allow-<ver>.zip
# Upload it in aaPanel: App Store -> /softs/third -> Import plugins
set -e
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VER=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["versions"])' "$ROOT/country_allow/info.json")
mkdir -p "$ROOT/dist"
rm -f "$ROOT/dist/country_allow-$VER.zip"
cd "$ROOT"
zip -r -q "dist/country_allow-$VER.zip" country_allow -x '*/__pycache__/*' '*.pyc'
echo "built: $ROOT/dist/country_allow-$VER.zip"
unzip -l "$ROOT/dist/country_allow-$VER.zip"
