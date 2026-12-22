#!/bin/sh
# Persona: установить шлюз защиты persona-gate (root:personanet, setgid) в /Library/Application Support/Persona.
# Приложения профилей запускаются через него и получают группу personanet (сеть только через прокси профиля).
# Подписанные приложения не изменяются. Аргумент: <путь к persona-gate внутри Persona.app>
set -e
[ "$(id -u)" = 0 ] || { echo "Запустите через sudo"; exit 1; }
GROUP=personanet
DIR="/Library/Application Support/Persona"
SRC="$1"
[ -n "$SRC" ] && [ -f "$SRC" ] || { echo "Нет файла шлюза: $SRC"; exit 1; }
mkdir -p "$DIR"; chown root:wheel "$DIR"; chmod 755 "$DIR"
rm -f "$DIR/egress-probe"
cp -f "$SRC" "$DIR/persona-gate.new"
chown root:$GROUP "$DIR/persona-gate.new"; chmod 2755 "$DIR/persona-gate.new"
mv -f "$DIR/persona-gate.new" "$DIR/persona-gate"
