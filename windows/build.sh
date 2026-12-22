#!/bin/bash
# Кросс-сборка Persona для Windows (x64) на macOS/Linux → dist/Persona.exe и dist/Persona-Windows.zip
# Нужно: .NET SDK 10 в PATH (brew install dotnet или dotnet-install.sh), интернет (пакеты NuGet).
# Нативные vendor/persona-hook64.dll и vendor/persona-guard.exe собираются только на Windows (build.ps1, MSVC) —
# скопируйте их сюда из сборки на Windows.
#
# Установщик dist/Persona-Setup.exe (Inno Setup 6, installer/Persona.iss) здесь НЕ собирается — только на Windows:
#   powershell -ExecutionPolicy Bypass -File build.ps1
# Для раздачи друзьям используйте его: этот скрипт — для проверки, что проект собирается, и запасного Persona.exe.
#
set -euo pipefail
cd "$(dirname "$0")"

# sing-box больше не используется — убираем остатки прежних сборок, чтобы они не попали в exe
rm -f vendor/sing-box.exe vendor/libcronet.dll vendor/LICENSE

if [ ! -f vendor/persona-guard.exe ]; then
  echo "Нет vendor/persona-guard.exe — соберите build.ps1 на Windows (MSVC) и скопируйте его в vendor/." >&2
  exit 1
fi
if [ ! -f vendor/persona-hook64.dll ]; then
  echo "Нет vendor/persona-hook64.dll — соберите build.ps1 на Windows (MSVC) и скопируйте её в vendor/." >&2
  exit 1
fi

version=$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' Persona.csproj | head -n 1)
echo "Persona ${version:-?}"

# Чистим obj/publish, чтобы свежие нативные файлы гарантированно вшились как EmbeddedResource
rm -rf obj publish
dotnet publish Persona.csproj -c Release -r win-x64 -o publish

mkdir -p dist
cp publish/Persona.exe dist/Persona.exe
rm -rf dist/Persona && mkdir -p dist/Persona
cp dist/Persona.exe dist/Persona/
rm -f dist/Persona-Windows.zip
(cd dist/Persona && zip -qr ../Persona-Windows.zip .)
rm -rf dist/Persona
echo "Готово: $(pwd)/dist/Persona.exe и $(pwd)/dist/Persona-Windows.zip"
echo "Установщик Persona-Setup.exe собирается на Windows: build.ps1 (нужен Inno Setup 6)."
