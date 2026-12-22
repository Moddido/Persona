# Persona - Fixed IP for Apps

[Русский](README.md) · **English** · [Windows](windows/README.en.md)

Persona runs apps on macOS and Windows with a separate proxy for each profile. Claude Desktop and Codex, for example, can use different IP addresses at the same time. The system proxy settings stay unchanged.

**[Download Persona 2.0.1 for macOS](https://github.com/Moddido/Persona/releases/download/v2.0.1/Persona.dmg)** · Apple Silicon · macOS 14+

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/profiles-dark.png">
  <img src="docs/screenshots/profiles-light.png" alt="Persona profiles and the SOCKS5 proxy check for Claude Desktop">
</picture>

*macOS · Sample data. The proxy panel shows the exit IP, latency, provider, region, time zone and language.*

## Proxy quality and VPNs

- **Choosing a proxy.** For a fixed IP, we recommend a dedicated static ISP proxy in the country of the account’s billing address. Persona supports HTTP and SOCKS5.
- **Stability.** Run **Проверить IP** (Check IP) several times, including after reconnecting. Compare the exit address and latency. The proxy provider controls the address. A change of IP within the same country will not trigger the country-based shutdown rule.
- **VPNs.** Persona works with a VPN enabled. When the VPN covers the proxy connection, traffic flows from the app → Persona → VPN → proxy → website. With split tunneling, VPN rules determine the route to the proxy. The website sees the proxy’s exit IP.

## First launch

On Mac, open the DMG and drag Persona to Applications. The app is ad hoc signed, so macOS may display a warning. On Windows, [build from source](windows/README.en.md). Install the app you want to run in a profile.

1. Click **+ Новый** (New), select an installed app and name the profile.
2. Enter a proxy such as `socks5://user:pass@proxy.example.com:1080`. You can leave this blank until the first launch, when the host and port are required.
3. Choose a protection mode and click **Создать профиль** (Create profile).
4. Click **Проверить IP** (Check IP) and compare the exit address with the one from your provider. Click **Запустить** (Launch).

<img src="docs/screenshots/new-profile.png" width="520" alt="New profile dialog on macOS with app selection, proxy settings and protection modes">

## macOS updates

Choose **Persona → Проверить обновления…** (Check for updates) to look for a newer stable GitHub release containing `Persona.dmg`. Click **Открыть страницу релиза** (Open release page) to download and install it manually.

The Persona menu bar icon offers **Проверять обновления раз в сутки** (Check daily). This option is off by default. Checks use the Mac’s network connection without the profile proxy. GitHub sees the IP address of that connection. The request excludes profile data and the installed version.

## Protection modes

| Mode | Profile behavior |
|---|---|
| Minimal | Separate data directory, local proxy and connection alerts. Direct connections remain possible. |
| Maximum | App copy, firewall rules, strict DNS and automatic shutdown of the profile after a confirmed change of exit country. Firewall setup requires administrator privileges. |
| Custom | Individual controls for networking, IPv6, language, time zone, directories and links. |

The IP check shows the address of a request sent through the proxy. Background processes and external tools may use their own network settings.

## Platforms

| | macOS | Windows |
|---|---|---|
| System | Apple Silicon, macOS 14+ | x64, Windows 10 version 1903 or later, Windows 11 |
| Apps | Claude Desktop, Antigravity, Electron builds of Codex and ChatGPT, Chromium browsers | Claude Desktop, Codex, ChatGPT, Antigravity and other compatible `.exe` files |
| Firewall | `pf` and `persona-gate` | Windows Firewall and Persona Guard |
| Data | `~/Library/Application Support/Persona` | `%LOCALAPPDATA%\Persona` |

**Links on macOS.** Set Persona as the default browser to route HTTP and HTTPS links. Links from profiles open in the selected Chromium browser through the profile proxy. Choose the browser for other links in the Persona menu. Routing stays active while Persona is the default browser.

## Build

### macOS

Run the following command from the repository root with Swift 6, Command Line Tools and Python 3 installed.

```bash
./build.sh
```

The script replaces the installed copy in `/Applications` or `~/Applications` and creates `dist/Persona.dmg`. Packaging the disk image requires network access. Run `SKIP_INSTALL=1 ./build.sh` to create the DMG without replacing the installed app.

### Windows

[Windows build, installation and CLI](windows/README.en.md)

<details>
<summary>macOS source code</summary>

- [Interface](Sources/Persona/UI/) and [profile settings](Sources/Persona/Models/Profile.swift)
- [Launch options](Sources/Persona/LaunchSpec.swift) and [command line](Sources/Persona/CLI.swift)
- [Local proxy](Sources/PersonaProxy/) and [persona-proxy process](Sources/PersonaProxyHelper/)
- [Firewall](Sources/Persona/Runtime/Firewall.swift) and [link routing](Sources/Persona/Runtime/LinkRouter.swift)

</details>
