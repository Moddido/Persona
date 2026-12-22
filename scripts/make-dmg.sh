#!/bin/bash
# Persona.dmg с окном установки (фон, стрелка, ярлык «Программы»), без автоматизации Finder:
# раскладку окна пишет dmgbuild (.DS_Store), он ставится во временный venv и удаляется после сборки.
# Запуск: scripts/make-dmg.sh <Persona.app> <выход.dmg> [иконка.icns]
set -euo pipefail
APP="$1"; OUT="$2"; ICNS="${3:-}"
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/persona-dmg.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

echo "==> фон образа"
swift "$HERE/make-dmg-background.swift" "$WORK/bg" >/dev/null
tiffutil -cathidpicheck "$WORK/bg/background.png" "$WORK/bg/background@2x.png" -out "$WORK/background.tiff" >/dev/null 2>&1

echo "==> dmgbuild (временный venv)"
python3 -m venv "$WORK/venv"
DMG_BUILT=0
if env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
     "$WORK/venv/bin/pip" install -q --disable-pip-version-check dmgbuild 2>/dev/null || \
   "$WORK/venv/bin/pip" install -q --disable-pip-version-check dmgbuild 2>/dev/null; then
  ditto --norsrc --noextattr "$APP" "$WORK/app/Persona.app"; APP="$WORK/app/Persona.app"
  cat > "$WORK/settings.py" <<PY
import os
app = os.environ["P_APP"]
files = [app]
symlinks = {"Программы": "/Applications"}
icon = os.environ.get("P_ICNS") or None
background = os.environ["P_BG"]
format = "UDZO"
filesystem = "APFS"
show_status_bar = show_tab_view = show_toolbar = show_pathbar = show_sidebar = False
window_rect = ((200, 140), (640, 400))
default_view = "icon-view"
icon_size = 112
text_size = 13
arrange_by = None
icon_locations = {
    os.path.basename(app): (170, 175),
    "Программы": (470, 175),
}
PY
  rm -f "$OUT"; mkdir -p "$(dirname "$OUT")"
  if P_APP="$APP" P_BG="$WORK/background.tiff" P_ICNS="$ICNS" \
     "$WORK/venv/bin/dmgbuild" -s "$WORK/settings.py" "Persona" "$OUT" >/dev/null 2>&1; then
    DMG_BUILT=1
  fi
fi

if [ "$DMG_BUILT" = 0 ]; then
  echo "==> hdiutil fallback (без dmgbuild)"
  mkdir -p "$WORK/stage"
  ditto --norsrc --noextattr "$APP" "$WORK/stage/Persona.app"
  ln -s /Applications "$WORK/stage/Программы"
  rm -f "$OUT"; mkdir -p "$(dirname "$OUT")"
  hdiutil create -volname "Persona" -srcfolder "$WORK/stage" -ov -format UDZO "$OUT" >/dev/null
fi
echo "Образ: $OUT"
