#!/bin/sh
# Persona: однократная настройка блокировки прямых соединений для копий приложений.
# Запускается из Persona (кнопка «Настроить защиту») или вручную: sudo sh setup-firewall.sh [пользователь]
#   1) группа personanet (+ текущий пользователь в ней);
#   2) правило pf: процессам с эффективной группой personanet запрещены исходящие TCP/UDP
#      кроме loopback (lo0): локальный прокси Persona и ваши localhost-сайты доступны;
#   3) LaunchDaemon, загружающий правило при старте Mac и каждые 60с (самовосстановление после VPN-клиентов).
set -e
[ "$(id -u)" = 0 ] || { echo "Запустите через sudo"; exit 1; }
USER_NAME="${1:-${SUDO_USER:-$(stat -f %Su /dev/console)}}"
GROUP=personanet
ANCHOR=/etc/pf.anchors/persona
PLIST=/Library/LaunchDaemons/local.persona.pf.plist

if ! dscl . -read /Groups/$GROUP >/dev/null 2>&1; then
  dseditgroup -o create -r "Persona: network-restricted apps" $GROUP
fi
dseditgroup -o edit -a "$USER_NAME" -t user $GROUP
GID=$(dscl . -read /Groups/$GROUP PrimaryGroupID | awk '{print $2}')

cat > $ANCHOR <<RULES
# Persona: процессы с эффективной группой $GROUP (gid $GID) — только loopback (lo0).
block drop out quick on ! lo0 all group $GID
RULES
chmod 644 $ANCHOR

cat > $PLIST <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>local.persona.pf</string>
  <key>ProgramArguments</key><array>
    <string>/bin/sh</string><string>-c</string>
    <string>/sbin/pfctl -a com.apple/persona -f $ANCHOR 2>/dev/null || true; /sbin/pfctl -s info 2>/dev/null | grep -q 'Status: Enabled' || /sbin/pfctl -E 2>/dev/null || true</string>
  </key>
  <key>RunAtLoad</key><true/>
  <key>StartInterval</key><integer>15</integer>
</dict></plist>
PL
chmod 644 $PLIST; chown root:wheel $PLIST $ANCHOR
/sbin/pfctl -a com.apple/persona -f "$ANCHOR"
# Берём собственный kernel-токен pfctl -E, чтобы отключение другого VPN (-X) не отключало pf.
/sbin/pfctl -E 2>/dev/null || true
if ! /sbin/pfctl -sr 2>/dev/null | grep -q 'anchor "com.apple/\*"'; then
  echo "ПРЕДУПРЕЖДЕНИЕ: корневой pfctl -sr не содержит anchor \"com.apple/*\" (возможно, сторонний VPN перезаписал корневые правила)." >&2
fi
launchctl bootout system "$PLIST" 2>/dev/null || true
launchctl bootstrap system "$PLIST" 2>/dev/null || launchctl kickstart -k system/local.persona.pf 2>/dev/null || true
# Шлюз persona-gate (аргумент 2) — в этом же окне пароля.
shift || true
sh "$(dirname "$0")/grant-firewall.sh" "$@"
echo "Группа: $GROUP (gid $GID), пользователь $USER_NAME добавлен."
echo "Правило pf:"; pfctl -a com.apple/persona -sr 2>/dev/null
pfctl -s info 2>/dev/null | head -1
echo "Готово."
