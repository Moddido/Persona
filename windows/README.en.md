# Persona - Fixed IP for Apps

[Русский](README.md) · **English** · [Overview and screenshots](../README.en.md)

## Windows x64

Windows 10 version 1903 or later, or Windows 11. Persona includes the .NET runtime. Install the app you want to run separately.

| Build output | Installation |
|---|---|
| `dist\Persona-Setup.exe` | Installs Persona in `C:\Program Files\Persona` and adds a Start menu shortcut. The wizard offers firewall setup and launch at sign-in. Requires administrator privileges. |
| `dist\Persona-Windows.zip` | Extract the archive to a permanent folder and run `Persona.exe`. Click **Настроить защиту** (Set up protection) to install firewall rules. |

## Profiles and networking

- **Proxy.** For a fixed IP, we recommend a dedicated static ISP proxy in the country of the account’s billing address. HTTP and SOCKS5 are supported. With a VPN enabled, its rules determine the route to the proxy.
- **Verification.** Click **Проверить IP** (Check IP) before launch and after reconnecting. Compare the address and latency. The country monitor allows IP changes within the same country.
- **Minimal mode.** The local proxy runs inside `Persona.exe`. The app gets separate data and temporary directories. Direct connections remain possible.
- **Maximum mode.** Persona Guard creates Windows Firewall rules for executables in the app copy and profile directories. Before launch, Persona checks local connectivity and whether direct connections are blocked. A confirmed change of exit country stops the profile.
- **Custom mode.** Configure networking, language, time zone, directories and links independently. System tools outside the profile directories may use their own connections.

## Storage and commands

Persona stores data in `%LOCALAPPDATA%\Persona`. The `profiles.json` file contains settings and proxy passwords encrypted with DPAPI. The `Profiles` directory holds app data, `Apps` holds app copies and `run` holds logs.

Run these commands from the directory containing `Persona.exe` for a profile named Studio.

```powershell
.\Persona.exe --list
.\Persona.exe --launch "Studio"
```

The `--launch` command runs until the app closes. To stop the profile from a second PowerShell window, run `.\Persona.exe --stop "Studio"`.

## Build

Use the `windows` directory with .NET SDK 10, Visual Studio 2022 Build Tools with MSVC x64 and the Windows SDK. Downloading MinHook and NuGet packages requires internet access.

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

The script creates `dist\Persona.exe` and `dist\Persona-Windows.zip`. With Inno Setup 6.3+ installed, it also creates `dist\Persona-Setup.exe`. Use `-RequireInstaller` to make the installer mandatory.

Cross-building on macOS or Linux requires .NET SDK 10, a C++17 compiler and the Windows build outputs `persona-hook64.dll` and `persona-guard.exe` in `vendor`. Run `./build.sh` to produce the EXE and ZIP.

[Interface](src/UI/) · [Profiles](src/Models/Profile.cs) · [Launch](src/Runtime/RuntimeManager.cs) · [Proxy](src/Net/Proxy/) · [Firewall](src/Runtime/Firewall.cs) · [CLI](src/Cli.cs)
