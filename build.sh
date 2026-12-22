#!/bin/bash
# Сборка и установка Persona.app (SwiftPM + ручная сборка бандла, без Xcode).
# Каждый запуск собирает с нуля и после установки удаляет .build/ и build/ (в каталоге остаются только исходники).
# KEEP_BUILD=1 ./build.sh — оставить кэш .build/ для быстрых пересборок.
set -euo pipefail
cd "$(dirname "$0")"

STAGE_DIR="$(mktemp -d /tmp/persona-stage.XXXXXX)"
cleanup() { rm -rf build "$STAGE_DIR"; [ "${KEEP_BUILD:-0}" = "1" ] || rm -rf .build; }
trap cleanup EXIT

echo "==> swift build -c release (Persona + persona-proxy)"
swift build -c release ${SWIFT_BUILD_FLAGS:-}
BIN_DIR="$(swift build -c release ${SWIFT_BUILD_FLAGS:-} --show-bin-path)"
BIN="$BIN_DIR/Persona"
PROXY_BIN="$BIN_DIR/persona-proxy"

APP="$STAGE_DIR/Persona.app"
rm -rf build "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/Persona"
install -m 755 "$PROXY_BIN" "$APP/Contents/Resources/persona-proxy"

ICNS=""
if [ -f assets/AppIcon.png ]; then
  echo "==> иконка"
  scripts/make-icon.sh assets/AppIcon.png "$APP/Contents/Resources/AppIcon.icns"
  ICNS="$APP/Contents/Resources/AppIcon.icns"
fi
echo "==> persona-gate"
clang -O2 -Wall -arch "$(uname -m)" -mmacosx-version-min=14.0 -o "$APP/Contents/Resources/persona-gate" Sources/gate/persona-gate.c
for f in setup-firewall.sh remove-firewall.sh grant-firewall.sh; do
  cat "scripts/$f" > "$APP/Contents/Resources/$f"
  chmod 755 "$APP/Contents/Resources/$f"   # без xattr (com.apple.macl не снимается и ломает codesign)
done

cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key><string>ru</string>
    <key>CFBundleExecutable</key><string>Persona</string>
    <key>CFBundleIconFile</key><string>AppIcon</string>
    <key>CFBundleIdentifier</key><string>local.persona.app</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleName</key><string>Persona</string>
    <key>CFBundleDisplayName</key><string>Persona</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>2.0.1</string>
    <key>CFBundleVersion</key><string>3</string>
    <key>LSMinimumSystemVersion</key><string>14.0</string>
    <key>LSUIElement</key><false/>
    <key>NSHighResolutionCapable</key><true/>
    <key>NSPrincipalClass</key><string>NSApplication</string>
    <key>CFBundleURLTypes</key>
    <array>
        <dict>
            <key>CFBundleURLName</key><string>Web site URL</string>
            <key>CFBundleURLSchemes</key><array><string>http</string><string>https</string></array>
        </dict>
        <dict>
            <key>CFBundleURLName</key><string>Persona profile shortcut</string>
            <key>CFBundleURLSchemes</key><array><string>persona</string></array>
        </dict>
        <dict>
            <key>CFBundleURLName</key><string>Claude deep link</string>
            <key>CFBundleURLSchemes</key><array><string>claude</string><string>msauth.com.anthropic.claudefordesktop</string></array>
        </dict>
        <dict>
            <key>CFBundleURLName</key><string>Codex / ChatGPT deep link</string>
            <key>CFBundleURLSchemes</key><array><string>codex</string></array>
        </dict>
        <dict>
            <key>CFBundleURLName</key><string>Antigravity deep link</string>
            <key>CFBundleURLSchemes</key><array><string>antigravity</string></array>
        </dict>
    </array>
    <key>NSAppleEventsUsageDescription</key><string>Persona передаёт ссылки входа в окно нужного профиля (Claude, Codex, Antigravity).</string>
    <key>CFBundleDocumentTypes</key>
    <array>
        <dict>
            <key>CFBundleTypeName</key><string>HTML document</string>
            <key>CFBundleTypeRole</key><string>Viewer</string>
            <key>LSHandlerRank</key><string>Alternate</string>
            <key>LSItemContentTypes</key><array><string>public.html</string><string>public.url</string></array>
        </dict>
    </array>
</dict>
</plist>
PLIST

echo "==> проверка: все бинарники запускаются на macOS 14+"
for b in "$APP/Contents/MacOS/Persona" "$APP/Contents/Resources/persona-proxy" "$APP/Contents/Resources/persona-gate"; do
  m=$(vtool -show-build "$b" | awk '/minos/{print $2}')
  [ "${m%%.*}" -le 14 ] || { echo "ОШИБКА: $b требует macOS $m"; exit 1; }
done

# В таблице символов Swift могут остаться абсолютные пути к объектным файлам.
echo "==> очистка и проверка путей сборки"
for b in "$APP/Contents/MacOS/Persona" "$APP/Contents/Resources/persona-proxy"; do
  strip -S -x "$b"
  codesign -s - --force "$b"
done
python3 - "$APP" <<'PYTHON'
import os
import sys
from pathlib import Path

root = Path(sys.argv[1])
markers = {"/Users/", "/var/folders/", "/.build/", str(Path.cwd()) + "/", os.path.realpath(Path.home()) + "/"}
patterns = [s.encode(enc) for s in markers if len(s) > 2 for enc in ("utf-8", "utf-16le", "utf-16be")]
for file in root.rglob("*"):
    if file.is_file():
        data = file.read_bytes()
        if any(marker in data for marker in patterns):
            sys.exit(f"Локальный путь в {file.relative_to(root)}. Упаковка отменена.")
PYTHON

echo "==> codesign (ad-hoc)"
xattr -cr "$APP"
codesign -s - --force --deep "$APP"

codesign --verify --deep --strict "$APP"

# SKIP_INSTALL=1 ./build.sh — создать DMG без замены установленного приложения.
if [ "${SKIP_INSTALL:-0}" != "1" ]; then
  DEST="/Applications/Persona.app"
  if ! { [ -w /Applications ] || [ -w "$DEST" ]; }; then
    DEST="$HOME/Applications/Persona.app"; mkdir -p "$HOME/Applications"
  fi
  echo "==> install -> $DEST"
  rm -rf "$DEST"
  if ! ditto --norsrc "$APP" "$DEST" 2>/dev/null; then
    DEST="$HOME/Applications/Persona.app"; mkdir -p "$HOME/Applications"
    rm -rf "$DEST"; ditto --norsrc "$APP" "$DEST"
  fi
  xattr -dr com.apple.FinderInfo "$DEST" 2>/dev/null || true
  codesign -s - --force --deep "$DEST"
  echo "Готово: $DEST"
fi
mkdir -p dist
rm -f dist/Persona.zip dist/Persona.dmg.zip
echo "==> образ для друзей"
scripts/make-dmg.sh "$APP" dist/Persona.dmg "$ICNS"
