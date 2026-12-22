#!/bin/bash
# PNG 1024×1024 → .icns (все размеры 16…1024 с @2x). Запуск: scripts/make-icon.sh <AppIcon.png> <AppIcon.icns>
set -euo pipefail
SRC="$1"; OUT="$2"
SET="$(mktemp -d "${TMPDIR:-/tmp}/persona-icon.XXXXXX")/AppIcon.iconset"
trap 'rm -rf "$(dirname "$SET")"' EXIT
mkdir -p "$SET"
for s in 16 32 128 256 512; do
  sips -s format png -z $s $s "$SRC" --out "$SET/icon_${s}x${s}.png" >/dev/null
  sips -s format png -z $((s*2)) $((s*2)) "$SRC" --out "$SET/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$SET" -o "$OUT"
