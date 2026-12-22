#!/bin/sh
# Persona: удалить блокировку (правило pf, LaunchDaemon, группу personanet). Запуск: sudo sh remove-firewall.sh
[ "$(id -u)" = 0 ] || { echo "Запустите через sudo"; exit 1; }
launchctl bootout system /Library/LaunchDaemons/local.persona.pf.plist 2>/dev/null
rm -f /Library/LaunchDaemons/local.persona.pf.plist /etc/pf.anchors/persona
pfctl -a com.apple/persona -F all 2>/dev/null
rm -rf "/Library/Application Support/Persona"
dseditgroup -o delete personanet 2>/dev/null
echo "Удалено. (pf остаётся включённым, без правил Persona; выключить: sudo pfctl -d)"
