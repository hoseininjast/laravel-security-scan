#!/bin/bash
# Renders art/src/*.html to PNG at 2x with headless Chrome, trimming transparent edges.
# usage: art/src/render.sh <name> <width> <height> [notrim]
set -euo pipefail
cd "$(dirname "$0")/.."
CHROME="${CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"
"$CHROME" --headless=new --disable-gpu --hide-scrollbars --force-device-scale-factor=2 \
  --default-background-color=00000000 --window-size="$2,$3" \
  --screenshot="$1.png" "file://$PWD/src/$1.html" 2>/dev/null
if [ "${4:-}" != "notrim" ]; then magick "$1.png" -fuzz 12% -trim +repage "$1.png"; fi
magick "$1.png" -strip -define png:compression-level=9 "$1.png"
echo "art/$1.png: $(magick identify -format '%wx%h' "$1.png")"
