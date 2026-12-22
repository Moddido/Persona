# Сборка Persona для Windows (x64) → dist\Persona-Setup.exe (установщик), dist\Persona.exe и dist\Persona-Windows.zip
# Нужно: .NET SDK 10, VS 2022 Build Tools (VCTools x64, Windows SDK), интернет (MinHook с GitHub, пакеты NuGet),
#        Inno Setup 6 для установщика (winget install JRSoftware.InnoSetup; без него соберутся только exe и zip).
#   powershell -ExecutionPolicy Bypass -File build.ps1
#   powershell -ExecutionPolicy Bypass -File build.ps1 -RequireInstaller    # ошибка, если Inno Setup 6 не найден
# ВАЖНО: файл в UTF-8 с BOM — без него Windows PowerShell 5.1 читает кириллицу в кодировке ANSI.
param(
    [switch]$RequireInstaller
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
Set-Location $PSScriptRoot

$MH_VER = '1.3.4'
$MH_SHA = '172708123daa0c98d20d3a980b16a50be14af243dc95dee6f79c24193ad010e4'
$GUARD_VERSION = 2

# Версия — единственный источник Persona.csproj (<Version>); она же уходит в установщик (/DAppVersion)
$csprojPath = Join-Path $PSScriptRoot 'Persona.csproj'
[xml]$csproj = Get-Content -Raw -Encoding UTF8 $csprojPath
$versionNode = $csproj.SelectSingleNode('/Project/PropertyGroup/Version')
if (-not $versionNode) { throw "В $csprojPath нет <Version>" }
$appVersion = $versionNode.InnerText.Trim()
if ($appVersion -notmatch '^\d+\.\d+\.\d+(\.\d+)?$') { throw "Некорректная <Version> в Persona.csproj: '$appVersion'" }
Write-Host "Persona $appVersion"

$vendor = Join-Path $PSScriptRoot 'vendor'
New-Item -ItemType Directory -Force $vendor | Out-Null

# 0. sing-box больше не используется — убираем остатки прежних сборок, чтобы они не попали в exe
foreach ($stale in @('sing-box.exe', 'libcronet.dll', 'LICENSE')) {
    $p = Join-Path $vendor $stale
    if (Test-Path $p) { Remove-Item -Force $p; Write-Host "Удалён устаревший vendor\$stale" }
}

# 1. MinHook v1.3.4 (распаковка через Copy-Item, безопасно между разными дисками)
$mhDir = Join-Path $PSScriptRoot 'native\minhook'
if (-not (Test-Path (Join-Path $mhDir 'include\MinHook.h'))) {
    $mhZip = Join-Path $env:TEMP "minhook-$MH_VER.zip"
    Invoke-WebRequest -UseBasicParsing "https://github.com/TsudaKageyu/minhook/archive/refs/tags/v$MH_VER.zip" -OutFile $mhZip
    $got = (Get-FileHash -Algorithm SHA256 $mhZip).Hash.ToLower()
    if ($got -ne $MH_SHA) { throw "SHA-256 MinHook не совпал: $got" }
    $mhTmp = Join-Path $env:TEMP "minhook-$MH_VER"
    if (Test-Path $mhTmp) { Remove-Item -Recurse -Force $mhTmp }
    Expand-Archive -Force $mhZip $mhTmp
    if (Test-Path $mhDir) { Remove-Item -Recurse -Force $mhDir }
    New-Item -ItemType Directory -Force $mhDir | Out-Null
    Copy-Item -Recurse -Force "$mhTmp\minhook-$MH_VER\*" $mhDir
    Remove-Item -Recurse -Force $mhTmp, $mhZip
}

# 2. MSVC x64
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) { throw "vswhere.exe не найден: установите Visual Studio 2022 Build Tools (VCTools)." }
$vsPath = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1)
if (-not $vsPath) { throw "MSVC Build Tools (x86/x64) не найдены." }
$vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path $vcvars)) { throw "Не найден vcvars64.bat: $vcvars" }

$objDir = Join-Path $PSScriptRoot 'native\obj'
if (Test-Path $objDir) { Remove-Item -Recurse -Force $objDir }
New-Item -ItemType Directory -Force $objDir | Out-Null

$hookDll  = Join-Path $vendor 'persona-hook64.dll'
$guardExe = Join-Path $vendor 'persona-guard.exe'
foreach ($old in @($hookDll, $guardExe)) { if (Test-Path $old) { Remove-Item -Force $old } }

$nativeDir = Join-Path $PSScriptRoot 'native'
$guardCl = '/nologo /std:c++20 /permissive- /utf-8 /W4 /O1 /Gy /Gw /GL /MT /EHsc /GS /guard:cf ' +
           '/DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN /DNOMINMAX /D_WIN32_WINNT=0x0A00 /DNTDDI_VERSION=0x0A000000'
$guardLink = '/nologo /LTCG /SUBSYSTEM:WINDOWS /ENTRY:wmainCRTStartup /GUARD:CF /CETCOMPAT /DYNAMICBASE /NXCOMPAT ' +
             '/HIGHENTROPYVA /OPT:REF /OPT:ICF /DEPENDENTLOADFLAG:0x800 /MANIFEST:EMBED /MANIFESTUAC:NO'

# 3. Нативные цели одним .cmd (до удаления obj): persona-hook64.dll, persona-guard.exe
$buildBat = Join-Path $objDir 'build_native.cmd'
$batLines = @(
    '@echo off'
    'chcp 65001 >nul'
    "call `"$vcvars`" >nul"
    'if errorlevel 1 exit /b 1'
)
$batLines += @(
    'rem --- persona-hook64.dll (MinHook) ---'
    "cl /nologo /O2 /MT /guard:cf /W3 /I`"$nativeDir`" /I`"$mhDir\include`" /Fo`"$objDir\\`" /c `"$mhDir\src\buffer.c`" `"$mhDir\src\hook.c`" `"$mhDir\src\trampoline.c`" `"$mhDir\src\hde\hde64.c`""
    'if errorlevel 1 exit /b 1'
    "cl /nologo /O2 /MT /guard:cf /std:c++17 /EHsc /W3 /I`"$nativeDir`" /I`"$mhDir\include`" /Fo`"$objDir\\`" /c `"$nativeDir\persona-hook.cpp`""
    'if errorlevel 1 exit /b 1'
    "link /nologo /DLL /GUARD:CF /OUT:`"$hookDll`" /IMPLIB:`"$objDir\persona-hook64.lib`" `"$objDir\buffer.obj`" `"$objDir\hook.obj`" `"$objDir\trampoline.obj`" `"$objDir\hde64.obj`" `"$objDir\persona-hook.obj`" kernel32.lib advapi32.lib ws2_32.lib iphlpapi.lib secur32.lib psapi.lib"
    'if errorlevel 1 exit /b 1'
    'rem --- persona-guard.exe (нативный сторож брандмауэра) ---'
    "cl $guardCl /Fo`"$objDir\\`" /c `"$nativeDir\persona-guard.cpp`""
    'if errorlevel 1 exit /b 1'
    "link $guardLink /MANIFESTINPUT:`"$nativeDir\persona-guard.manifest`" /OUT:`"$guardExe`" `"$objDir\persona-guard.obj`" kernel32.lib advapi32.lib ole32.lib oleaut32.lib bcrypt.lib ws2_32.lib shell32.lib uuid.lib"
    'if errorlevel 1 exit /b 1'
)
# UTF-8 без BOM: cmd.exe не понимает BOM (первая строка «@echo off» сломалась бы); chcp 65001 во 2-й строке
# переключает разбор остальных строк (кириллица в путях и rem) на UTF-8
[System.IO.File]::WriteAllText($buildBat, ($batLines -join "`r`n") + "`r`n", (New-Object System.Text.UTF8Encoding($false)))

& cmd.exe /d /c $buildBat
if ($LASTEXITCODE -ne 0) { throw 'Сборка нативных компонентов (persona-hook64.dll / persona-guard.exe) завершилась с ошибкой' }
if (-not (Test-Path $hookDll)) { throw 'persona-hook64.dll не создана' }
if (-not (Test-Path $guardExe)) { throw 'persona-guard.exe не создан' }
Remove-Item -Recurse -Force $objDir
foreach ($tmpArtifact in @('persona-hook64.lib', 'persona-hook64.exp', 'persona-guard.lib', 'persona-guard.exp')) {
    $p = Join-Path $vendor $tmpArtifact
    if (Test-Path $p) { Remove-Item -Force $p }
}
Write-Host "Собрана DLL: $hookDll"

# 4. Проверки persona-guard.exe: размер, --version
$guardSize = (Get-Item $guardExe).Length
if ($guardSize -gt 400KB) { Write-Warning ("persona-guard.exe больше ожидаемого: {0:N0} КБ (норма 150–250 КБ)" -f ($guardSize / 1KB)) }

function Invoke-Guard([string[]]$guardArgs) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $guardExe
    $psi.Arguments = ($guardArgs | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $proc = [System.Diagnostics.Process]::Start($psi)
    $text = $proc.StandardOutput.ReadToEnd()
    if (-not $proc.WaitForExit(10000)) { try { $proc.Kill() } catch {}; throw "persona-guard.exe $($guardArgs -join ' '): таймаут" }
    if ($proc.ExitCode -ne 0) { throw "persona-guard.exe $($guardArgs -join ' '): код $($proc.ExitCode). $text" }
    return $text.Trim()
}

$ver = Invoke-Guard @('--version')
if ($ver -ne "persona-guard $GUARD_VERSION") { throw "persona-guard.exe --version вернул '$ver', ожидалось 'persona-guard $GUARD_VERSION'" }

Write-Host ("Собран сторож: {0} ({1:N0} КБ, {2})" -f $guardExe, ($guardSize / 1KB), $ver)

# 5. Сборка Persona.exe (.NET 10, всё вшивается внутрь exe)
$dotnetCmd = Get-Command dotnet -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$dotnet = if ($dotnetCmd) { $dotnetCmd.Source } else { "$env:ProgramFiles\dotnet\dotnet.exe" }
if (-not (Test-Path $dotnet)) { throw '.NET SDK 10 не найден' }


# Чистим obj/publish, чтобы свежие persona-hook64.dll и persona-guard.exe гарантированно вшились как EmbeddedResource.
foreach ($cleanDir in @((Join-Path $PSScriptRoot 'obj'), (Join-Path $PSScriptRoot 'publish'))) {
    if (Test-Path $cleanDir) { Remove-Item -Recurse -Force $cleanDir }
}

& $dotnet publish Persona.csproj -c Release -r win-x64 -o publish
if ($LASTEXITCODE -ne 0) { throw 'dotnet publish завершился с ошибкой' }
if (-not (Test-Path 'publish\Persona.exe')) { throw 'publish\Persona.exe не создан' }

# 6. Автономный dist\Persona.exe и dist\Persona-Windows.zip — запасной вариант без установщика
$distRoot = Join-Path $PSScriptRoot 'dist'
New-Item -ItemType Directory -Force $distRoot | Out-Null
$soloExe = Join-Path $distRoot 'Persona.exe'
Copy-Item 'publish\Persona.exe' $soloExe -Force

$out = Join-Path $distRoot 'Persona'
if (Test-Path $out) { Remove-Item -Recurse -Force $out }
New-Item -ItemType Directory -Force $out | Out-Null
Copy-Item $soloExe (Join-Path $out 'Persona.exe') -Force

$zipOut = Join-Path $distRoot 'Persona-Windows.zip'
if (Test-Path $zipOut) { Remove-Item -Force $zipOut }
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory($out, $zipOut, [System.IO.Compression.CompressionLevel]::Optimal, $false, [System.Text.Encoding]::UTF8)
Remove-Item -Recurse -Force $out
Write-Host "Готово: $soloExe и $zipOut"

# 7. Установщик dist\Persona-Setup.exe (Inno Setup 6, installer\Persona.iss)
$iscc = $null
$isccCmd = Get-Command iscc -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if ($isccCmd) { $iscc = $isccCmd.Source }
if (-not $iscc) {
    $isccCandidates = @()
    if (${env:ProgramFiles(x86)}) { $isccCandidates += Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe' }
    if ($env:ProgramFiles) { $isccCandidates += Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe' }
    if ($env:LOCALAPPDATA) { $isccCandidates += Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe' }
    $iscc = $isccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}

if ($iscc) {
    $setupExe = Join-Path $distRoot 'Persona-Setup.exe'
    # Удаляем прежний установщик: проверка ниже должна видеть именно новый файл
    if (Test-Path $setupExe) { Remove-Item -Force $setupExe }
    Write-Host "Inno Setup: $iscc"
    & $iscc "/DAppVersion=$appVersion" (Join-Path $PSScriptRoot 'installer\Persona.iss')
    if ($LASTEXITCODE -ne 0) { throw "ISCC (Inno Setup) завершился с ошибкой (код $LASTEXITCODE)" }
    if (-not (Test-Path $setupExe)) { throw "Установщик не создан: $setupExe" }
    Write-Host "Готово: $setupExe"
}
else {
    $noIscc = 'Inno Setup 6 (ISCC.exe) не найден — установщик dist\Persona-Setup.exe не собран. ' +
              'Установите его: winget install JRSoftware.InnoSetup — и запустите build.ps1 снова.'
    if ($RequireInstaller) { throw $noIscc }
    Write-Warning ($noIscc + ' Собраны только dist\Persona.exe и dist\Persona-Windows.zip.')
}
