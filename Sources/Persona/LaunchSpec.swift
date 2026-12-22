import Darwin
import Foundation

/// ВСЯ сборка argv/env для запуска целевого приложения — только в этом файле.
struct LaunchSpec: Sendable {
    var executable: URL
    var arguments: [String]
    var environment: [String: String]

    /// Переменные, которые наследуются от окружения Persona, но не должны попадать в приложение.
    private static let strippedEnvironmentKeys: Set<String> = [
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY",
        "http_proxy", "https_proxy", "all_proxy", "no_proxy", "ftp_proxy",
        "SOCKS_PROXY", "socks_proxy",
        "ELECTRON_RUN_AS_NODE", "NODE_OPTIONS", "TZ", "LANG", "LC_ALL", "LC_CTYPE", "LANGUAGE",
        "NODE_USE_ENV_PROXY", "__CFBundleIdentifier",
        "CLAUDE_CONFIG_DIR", "CLAUDE_USER_DATA_DIR", "GLOBAL_AGENT_HTTP_PROXY", "GLOBAL_AGENT_NO_PROXY",
        "CODEX_HOME", "OPENAI_API_KEY", "OPENAI_BASE_URL",
        "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "AGY_DESKTOP_HOST_DIR",
        "GH_TOKEN", "GITHUB_TOKEN",
    ]

    /// Loopback и mDNS мимо прокси для дочерних процессов (Claude Code, MCP, node/python/go/curl).
    /// `::1` — для Node core (`NODE_USE_ENV_PROXY`), `[::1]` — для undici/EnvHttpProxyAgent (он разбирает `::1` как «хост `:` порт 1»),
    /// `.localhost` — RFC 6761, `127.0.0.0/8` — для curl/Go/requests с поддержкой CIDR. Совпадает с неявным bypass Chromium.
    static let noProxy = "localhost,.localhost,127.0.0.1,127.0.0.0/8,::1,[::1],.local"

    private static let strippedEnvironmentPrefixes = [
        "GOOGLE_", "AGY_", "ANTHROPIC_", "CLAUDE", "OPENAI_", "CODEX_", "GEMINI_", "ELECTRON_", "DYLD_", "NPM_CONFIG_"
    ]

    enum Engine: Equatable, Sendable {
        case claude
        case codex
        case antigravity
        case chromeBrowser
        case electron
        case nativeUnsupported
    }

    static let chromeBundles: Set<String> = [
        "com.google.Chrome", "com.google.Chrome.beta", "com.google.Chrome.canary", "org.chromium.Chromium",
        "com.brave.Browser", "com.microsoft.edgemac", "com.vivaldi.Vivaldi", "com.operasoftware.Opera",
    ]

    static func engine(of app: AppInfo) -> Engine {
        if app.bundleID == "com.anthropic.claudefordesktop" { return .claude }
        if chromeBundles.contains(app.bundleID) { return .chromeBrowser }
        if app.bundleID == "com.openai.chat" && !app.hasElectronFramework { return .nativeUnsupported }
        if app.bundleID == "com.openai.codex" {
            return (app.hasElectronFramework || app.hasAsar) ? .codex : .nativeUnsupported
        }
        if app.bundleID == "com.google.antigravity" { return .antigravity }
        if app.hasElectronFramework || app.hasAsar { return .electron }
        return .nativeUnsupported
    }

    static func defaultBrowserURL(for app: AppInfo) -> URL {
        switch engine(of: app) {
        case .claude: return URL(string: "https://claude.ai")!
        case .codex: return URL(string: "https://chatgpt.com")!
        case .antigravity: return URL(string: "https://accounts.google.com")!
        case .chromeBrowser, .electron, .nativeUnsupported:
            return URL(string: "https://ipinfo.io")!
        }
    }

    static func make(profile: Profile,
                     localPort: Int,
                     userDataDir: URL,
                     app: AppInfo,
                     userAgent: String?,
                     createDirs: Bool = true,
                     baseEnvironment: [String: String] = ProcessInfo.processInfo.environment) -> LaunchSpec {
        let localProxy = "http://127.0.0.1:\(localPort)"
        let utf8Locale = "\(profile.localeUnderscored).UTF-8"
        let shellLocale = FileManager.default.fileExists(atPath: "/usr/share/locale/\(utf8Locale)")
            ? utf8Locale : "en_US.UTF-8"
        let kind = engine(of: app)

        // ---- окружение ----
        var env = baseEnvironment.filter { kv in
            let k = kv.key
            if strippedEnvironmentKeys.contains(k) { return false }
            let upper = k.uppercased()
            for prefix in strippedEnvironmentPrefixes where upper.hasPrefix(prefix) { return false }
            return true
        }
        env["TZ"] = profile.timezone
        env["LANG"] = shellLocale
        env["LC_ALL"] = shellLocale
        env["LANGUAGE"] = profile.gnuLanguage
        for key in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "GLOBAL_AGENT_HTTP_PROXY", "https_proxy", "http_proxy", "all_proxy"] {
            env[key] = localProxy
        }
        env["NO_PROXY"] = noProxy
        env["no_proxy"] = noProxy
        env["GLOBAL_AGENT_NO_PROXY"] = noProxy
        env["NODE_USE_ENV_PROXY"] = "1"

        let shortBase = Paths.shortEnvDir(profile.id)
        if profile.useIsolatedTemp {
            let tmp = shortBase.appendingPathComponent("t", isDirectory: true)
            if !createDirs || Paths.ensureSafeShortDir(tmp, base: shortBase) {
                env["TMPDIR"] = tmp.path + "/"
            }
        }
        let envDir = Paths.envDir(profile.id)
        if profile.useIsolatedClaudeCode && kind == .claude {
            env["CLAUDE_CONFIG_DIR"] = envDir.appendingPathComponent("claude", isDirectory: true).path
        }
        if profile.useIsolatedCodexHome && kind == .codex {
            env["CODEX_HOME"] = envDir.appendingPathComponent("codex", isDirectory: true).path
        }
        if kind == .antigravity {
            env["AGY_DESKTOP_HOST_DIR"] = envDir.appendingPathComponent("agy-host", isDirectory: true).path
        }
        if profile.useIsolatedHome {
            env["HOME"] = envDir.appendingPathComponent("home", isDirectory: true).path
        }
        if profile.useIsolatedXDG {
            let xdg = envDir.appendingPathComponent("xdg", isDirectory: true)
            env["XDG_CONFIG_HOME"] = xdg.appendingPathComponent("config", isDirectory: true).path
            env["XDG_DATA_HOME"] = xdg.appendingPathComponent("data", isDirectory: true).path
            env["XDG_STATE_HOME"] = xdg.appendingPathComponent("state", isDirectory: true).path
            let cache = shortBase.appendingPathComponent("c", isDirectory: true)
            if !createDirs || Paths.ensureSafeShortDir(cache, base: shortBase) {
                env["XDG_CACHE_HOME"] = cache.path
            }
        }
        if createDirs && kind == .claude && localPort > 0 {
            if let shims = seedMcpProxyShims(profileID: profile.id, env: env, baseEnvironment: baseEnvironment) {
                let curPath = env["PATH"]?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                env["PATH"] = curPath.isEmpty ? "\(shims.shimDir.path):/usr/bin:/bin" : "\(shims.shimDir.path):\(curPath)"
                env["SHELL"] = shims.shellWrapper.path
            }
        }

        // ---- аргументы ----
        var args: [String] = [
            "--user-data-dir=\(userDataDir.path)",
            "--proxy-server=\(localProxy)",
            "--dns-prefetch-disable",
            "--lang=\(profile.normalizedLocale)",
        ]
        // `--force-webrtc-ip-handling-policy` — переключатель слоя Chrome: в Electron Framework (Claude, Codex,
        // Antigravity) этой строки нет, флаг молча игнорируется. Для Electron WebRTC закрывает только pf;
        // встроенный браузер Claude (launch-preview) сам вызывает setWebRTCIPHandlingPolicy("disable_non_proxied_udp").
        switch kind {
        case .claude, .nativeUnsupported:
            break
        case .chromeBrowser:
            args.append("--force-webrtc-ip-handling-policy=\(profile.webrtcPolicy.rawValue)")
            args.append("--accept-lang=\(profile.chromiumAcceptLanguages)")
            if let ua = userAgent, !ua.isEmpty { args.append("--user-agent=\(ua)") }
            if profile.strictDNS {
                args.append("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE localhost , EXCLUDE 127.0.0.1")
            }
            args += ["--no-first-run", "--no-default-browser-check"]
        case .codex, .antigravity, .electron:
            if profile.strictDNS {
                args.append("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE localhost , EXCLUDE 127.0.0.1")
            }
        }
        args += ["-AppleLanguages", profile.appleLanguagesArg, "-AppleLocale", profile.localeUnderscored]
        if kind != .chromeBrowser && kind != .nativeUnsupported {
            args += ["-NSPreferredSpellServerLanguage", profile.localeUnderscored]
        }

        return LaunchSpec(executable: app.executable, arguments: args, environment: env)
    }

    /// Что подменить не получится для данного приложения (показывается в UI).
    static func knownLeaks(for app: AppInfo, preset: IsolationPreset? = nil) -> [String] {
        let isMax = (preset == .maximum)
        switch engine(of: app) {
        case .claude:
            return [
                "DNS: встроенный браузер Claude перед открытием сайта проверяет адрес через системный DNS (mDNSResponder; без этого он отказывается открывать страницы) — DNS-тесты могут показать DNS вашего VPN, но IP не утекает: сами соединения идут только через прокси",
                "Cowork VM: виртуальная машина работает под launchd вне группы personanet и полагается на штатную настройку egressProxyUrl, а не на pf",
                isMax ? "WebRTC/UDP заблокирован правилом pf; встроенный браузер Claude дополнительно включает disable_non_proxied_udp"
                      : "WebRTC/UDP в режиме «Минимальный» не блокируется: Electron игнорирует флаги WebRTC, политику disable_non_proxied_udp включает только встроенный браузер Claude, а не основное окно",
                "User-Agent: Claude игнорирует --user-agent",
                "Общие для всех профилей: ~/Library/Logs/Claude, Keychain (ключ safeStorage для cookies) и автообновление Squirrel",
            ]
        case .codex:
            var items = [
                "Токены Codex CLI: в изолированной папке CODEX_HOME прописан config.toml с хранением токенов в файле (cli_auth_credentials_store = \"file\"), но безопасное хранилище cookies Chromium использует общий Keychain",
                "Экран, WebGL, число ядер, память и системный hostname Mac остаются от этого Mac",
            ]
            if !isMax {
                items.insert("Автообновление Sparkle использует NSURLSession и без pf обращается через системный прокси/VPN", at: 0)
                items.insert("Без блокировки pf WebRTC/UDP не ограничен: Electron игнорирует флаги WebRTC", at: 2)
            }
            return items
        case .antigravity:
            var items = [
                "По умолчанию папки ~/.gemini/antigravity* (включая installation_id и кэш IDE) общие для всех профилей. Чтобы разделить разные аккаунты Antigravity полностью, включите «Отдельная HOME для фоновых процессов» в режиме «Кастомный»",
                "Экран, WebGL, число ядер и память остаются от этого Mac",
            ]
            if !isMax {
                items.insert("agy-desktop-rtc использует UDP — без pf он не ограничен (Electron игнорирует флаги WebRTC)", at: 1)
                items.insert("Автообновление Electron и системные запросы без pf не заблокированы правилом файрвола", at: 2)
            }
            return items
        case .chromeBrowser:
            return [
                "Client Hints (Sec-CH-UA) остаются от реальной версии Chrome — держите ту же major-версию в User-Agent",
                "Экран, WebGL, число ядер и память — от этого Mac",
            ]
        case .electron:
            return [
                "User-Agent, Accept-Language и часть нативных модулей — некоторые Electron-приложения игнорируют эти флаги",
                "Экран, WebGL, число ядер и память — от этого Mac",
            ]
        case .nativeUnsupported:
            return [
                "Это нативное Swift/AppKit приложение (не Electron/Chromium): оно игнорирует --user-data-dir и --proxy-server",
                "В режиме «Максимальный» pf полностью отрежет ему сеть; в «Минимальном» оно пойдёт мимо прокси. Выберите Electron-версию Codex.app или Antigravity/Claude",
            ]
        }
    }

    private static let claudeCatalogs: [String] = [
        "am", "bho", "bn", "da", "de-DE", "en-US", "es-419", "es-ES", "fi", "fil",
        "fr-FR", "gu", "ha", "hi-IN", "id-ID", "ig", "it-IT", "ja-JP", "kn", "ko-KR",
        "ml", "mr", "nb", "nl", "ny", "om", "pt-BR", "rn", "ru", "rw", "so", "sv",
        "sw", "ta", "te", "th", "tr", "uk", "vi", "wo", "yo", "zh-Hans", "zh-Hant",
    ]

    static func claudeCatalogLocale(for locale: String) -> String {
        let norm = locale
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "_", with: "-")
        guard !norm.isEmpty else { return "en-US" }
        if let exact = claudeCatalogs.first(where: { $0.caseInsensitiveCompare(norm) == .orderedSame }) {
            return exact
        }
        let parts = norm.split(separator: "-").map(String.init)
        let lang = parts.first?.lowercased() ?? "en"
        let region = parts.count >= 2 ? parts[1].uppercased() : ""
        if lang == "zh" {
            if region == "TW" || region == "HK" || region == "MO" || norm.localizedCaseInsensitiveContains("hant") {
                return "zh-Hant"
            }
            return "zh-Hans"
        }
        if lang == "es" && !region.isEmpty && region != "ES" {
            return "es-419"
        }
        if let baseExact = claudeCatalogs.first(where: { $0.caseInsensitiveCompare(lang) == .orderedSame }) {
            return baseExact
        }
        if let prefixed = claudeCatalogs.first(where: { $0.lowercased().hasPrefix(lang + "-") }) {
            return prefixed
        }
        return "en-US"
    }

    static func seedProfile(app: AppInfo, userDataDir: URL, profile: Profile, localPort: Int) {
        let fm = FileManager.default
        let envDir = Paths.envDir(profile.id)
        let shortBase = Paths.shortEnvDir(profile.id)
        let priv: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        try? fm.createDirectory(at: userDataDir, withIntermediateDirectories: true, attributes: priv)
        if profile.useIsolatedTemp {
            _ = Paths.ensureSafeShortDir(shortBase.appendingPathComponent("t", isDirectory: true), base: shortBase)
        }
        if profile.useIsolatedHome {
            let h = envDir.appendingPathComponent("home", isDirectory: true)
            try? fm.createDirectory(at: h, withIntermediateDirectories: true, attributes: priv)
            try? fm.createDirectory(at: h.appendingPathComponent(".gemini", isDirectory: true), withIntermediateDirectories: true, attributes: priv)
        }
        if profile.useIsolatedXDG {
            _ = Paths.ensureSafeShortDir(shortBase.appendingPathComponent("c", isDirectory: true), base: shortBase)
            let xdg = envDir.appendingPathComponent("xdg", isDirectory: true)
            for sub in ["config", "data", "state"] {
                try? fm.createDirectory(at: xdg.appendingPathComponent(sub, isDirectory: true),
                                        withIntermediateDirectories: true, attributes: priv)
            }
        }
        let acceptLanguages = profile.chromiumAcceptLanguages
        let localePrefsPatch: [String: Any] = [
            "intl": [
                "accept_languages": acceptLanguages,
                "selected_languages": acceptLanguages,
            ],
            "spellcheck": [
                "dictionaries": [profile.normalizedLocale],
            ],
        ]
        switch engine(of: app) {
        case .claude:
            if profile.useIsolatedClaudeCode {
                try? fm.createDirectory(at: envDir.appendingPathComponent("claude", isDirectory: true),
                                        withIntermediateDirectories: true, attributes: priv)
            }
            var prefs: [String: Any] = ["remoteToolsDeviceName": profile.effectiveDeviceName]
            if !profile.coworkViaProxy { prefs["secureVmFeaturesEnabled"] = false }
            let cfg = userDataDir.appendingPathComponent("claude_desktop_config.json")
            mergeJSON(at: cfg, patch: ["preferences": prefs])
            if profile.coworkViaProxy { removeKey(at: cfg, path: ["preferences", "secureVmFeaturesEnabled"], ifEquals: false) }
            seedClaudeEgressProxy(profile: profile, userDataDir: userDataDir, localPort: localPort)
            mergeJSON(at: userDataDir.appendingPathComponent("Preferences"), patch: localePrefsPatch)
            mergeJSON(at: userDataDir.appendingPathComponent("config.json"),
                      patch: ["locale": claudeCatalogLocale(for: profile.normalizedLocale)])
        case .codex:
            if profile.useIsolatedCodexHome {
                let codexDir = envDir.appendingPathComponent("codex", isDirectory: true)
                try? fm.createDirectory(at: codexDir, withIntermediateDirectories: true, attributes: priv)
                seedCodexConfigToml(at: codexDir.appendingPathComponent("config.toml"))
            }
            mergeJSON(at: userDataDir.appendingPathComponent("Preferences"), patch: localePrefsPatch)
        case .antigravity:
            let hostDir = envDir.appendingPathComponent("agy-host", isDirectory: true)
            try? fm.createDirectory(at: hostDir, withIntermediateDirectories: true, attributes: priv)
            mergeJSON(at: userDataDir.appendingPathComponent("Preferences"), patch: localePrefsPatch)
        case .chromeBrowser:
            let dir = userDataDir.appendingPathComponent("Default")
            try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
            var chromePatch = localePrefsPatch
            chromePatch["webrtc"] = ["ip_handling_policy": profile.webrtcPolicy.rawValue]
            mergeJSON(at: dir.appendingPathComponent("Preferences"), patch: chromePatch)
        case .electron:
            mergeJSON(at: userDataDir.appendingPathComponent("Preferences"), patch: localePrefsPatch)
        case .nativeUnsupported:
            break
        }
    }

    private static func seedCodexConfigToml(at url: URL) {
        var existing = (try? String(contentsOf: url, encoding: .utf8)) ?? ""
        var linesToPrepend: [String] = []
        if !existing.contains("cli_auth_credentials_store") {
            linesToPrepend.append("cli_auth_credentials_store = \"file\"")
        }
        if !existing.contains("mcp_oauth_credentials_store") {
            linesToPrepend.append("mcp_oauth_credentials_store = \"file\"")
        }
        guard !linesToPrepend.isEmpty else { return }
        let prefix = linesToPrepend.joined(separator: "\n") + "\n"
        existing = prefix + existing
        try? Paths.writePrivate(Data(existing.utf8), to: url)
    }

    static func seedClaudeEgressProxy(profile: Profile, userDataDir: URL? = nil, localPort: Int) {
        let baseConfigDir = userDataDir.map { URL(fileURLWithPath: $0.path + "-3p", isDirectory: true) } ?? profile.configDirectory
        let lib = baseConfigDir.appendingPathComponent("configLibrary", isDirectory: true)
        try? FileManager.default.createDirectory(at: lib, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        let metaURL = lib.appendingPathComponent("_meta.json")
        var meta: [String: Any] = [:]
        if let d = try? Data(contentsOf: metaURL),
           let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any] { meta = o }
        var applied = meta["appliedId"] as? String ?? ""
        if applied.range(of: "^[a-f0-9-]{36}$", options: .regularExpression) == nil {
            applied = profile.id.uuidString.lowercased()
            meta["appliedId"] = applied
            if let out = try? JSONSerialization.data(withJSONObject: meta, options: [.prettyPrinted, .sortedKeys]) {
                try? out.write(to: metaURL, options: .atomic)
            }
        }
        mergeJSON(at: lib.appendingPathComponent("\(applied).json"),
                  patch: ["egressProxyUrl": "http://127.0.0.1:\(localPort)"])
    }

    // MARK: - MCP proxy shims (для Claude local MCP stdio-серверов)

    private static let mcpShimmedTools: [String] = [
        "uv", "uvx", "npx", "npm", "node", "python3", "python",
        "pip", "pip3", "bun", "bunx", "pnpm", "pnpx", "yarn", "deno", "curl", "wget",
    ]

    private static func posixSingleQuote(_ s: String) -> String {
        "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private static func standardToolSearchDirs(baseEnvironment: [String: String], excluding: String) -> [String] {
        let fm = FileManager.default
        let realHome = baseEnvironment["HOME"].flatMap { $0.isEmpty ? nil : $0 } ?? Paths.home.path
        var raw: [String] = []
        if let path = baseEnvironment["PATH"] {
            raw.append(contentsOf: path.split(separator: ":").map(String.init))
        }
        let nvmRoot = URL(fileURLWithPath: realHome).appendingPathComponent(".nvm/versions/node", isDirectory: true)
        if let versions = try? fm.contentsOfDirectory(atPath: nvmRoot.path) {
            for v in versions.sorted().reversed() {
                raw.append(nvmRoot.appendingPathComponent(v).appendingPathComponent("bin").path)
            }
        }
        raw.append(contentsOf: [
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/opt/local/bin",
            "\(realHome)/.local/bin",
            "\(realHome)/.cargo/bin",
            "\(realHome)/go/bin",
            "/usr/local/go/bin",
            "\(realHome)/.bun/bin",
            "\(realHome)/.deno/bin",
            "\(realHome)/Library/pnpm",
            "\(realHome)/bin",
            "\(realHome)/.volta/bin",
            "\(realHome)/.asdf/shims",
            "\(realHome)/.pyenv/shims",
            "\(realHome)/.rbenv/shims",
            "/usr/bin",
            "/bin",
        ])
        var seen: Set<String> = [excluding]
        var result: [String] = []
        for dir in raw where !dir.isEmpty && seen.insert(dir).inserted {
            result.append(dir)
        }
        return result
    }

    private static func resolveRealShell(baseEnvironment: [String: String], shortBase: URL) -> String {
        let fm = FileManager.default
        let prefix = shortBase.path + "/"
        if let cand = baseEnvironment["SHELL"], cand.hasPrefix("/"), !cand.hasPrefix(prefix),
           fm.isExecutableFile(atPath: cand) {
            return cand
        }
        for fallback in ["/bin/zsh", "/bin/bash", "/bin/sh"] where fm.isExecutableFile(atPath: fallback) {
            return fallback
        }
        return "/bin/sh"
    }

    /// Создаёт обёртки вокруг `uv`/`uvx`/`npx`/`node`/`python` и `SHELL`-обёртку для `shellPathWorker.js`,
    /// чтобы локальные MCP-серверы Claude получали `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` (которые Claude вырезает через `PDn()`).
    static func seedMcpProxyShims(profileID: UUID, env: [String: String],
                                   baseEnvironment: [String: String]) -> (shimDir: URL, shellWrapper: URL)? {
        let fm = FileManager.default
        let shortBase = Paths.shortEnvDir(profileID)
        let shimDir = shortBase.appendingPathComponent("b", isDirectory: true)
        let shellDir = shortBase.appendingPathComponent("s", isDirectory: true)
        guard Paths.ensureSafeShortDir(shimDir, base: shortBase),
              Paths.ensureSafeShortDir(shellDir, base: shortBase) else {
            return nil
        }

        let envOrder = [
            "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy",
            "NO_PROXY", "no_proxy", "GLOBAL_AGENT_HTTP_PROXY", "GLOBAL_AGENT_NO_PROXY",
            "NODE_USE_ENV_PROXY", "TZ", "LANG", "LC_ALL", "LANGUAGE",
            "TMPDIR", "CLAUDE_CONFIG_DIR", "CODEX_HOME",
            "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME",
        ]
        var envLines = ["# Persona MCP proxy env (auto-generated)"]
        for key in envOrder {
            if let v = env[key], !v.isEmpty {
                envLines.append("export \(key)=\(posixSingleQuote(v))")
            }
        }
        if let httpProxy = env["HTTP_PROXY"], !httpProxy.isEmpty {
            envLines.append("export npm_config_proxy=\(posixSingleQuote(httpProxy))")
        }
        if let httpsProxy = env["HTTPS_PROXY"], !httpsProxy.isEmpty {
            envLines.append("export npm_config_https_proxy=\(posixSingleQuote(httpsProxy))")
        }
        let envFile = shimDir.appendingPathComponent("_env.sh")
        try? Paths.writePrivate(Data((envLines.joined(separator: "\n") + "\n").utf8), to: envFile)

        let searchDirs = standardToolSearchDirs(baseEnvironment: baseEnvironment, excluding: shimDir.path)
        var resolvedBins: [String: String] = [:]
        for tool in mcpShimmedTools {
            for dir in searchDirs {
                let candidate = URL(fileURLWithPath: dir).appendingPathComponent(tool).path
                var isDir: ObjCBool = false
                if fm.fileExists(atPath: candidate, isDirectory: &isDir), !isDir.boolValue, fm.isExecutableFile(atPath: candidate) {
                    resolvedBins[tool] = candidate
                    break
                }
            }
        }

        if let existing = try? fm.contentsOfDirectory(atPath: shimDir.path) {
            for name in existing where name != "_env.sh" && resolvedBins[name] == nil {
                try? fm.removeItem(at: shimDir.appendingPathComponent(name))
            }
        }

        let quotedShimDir = posixSingleQuote(shimDir.path)
        for (tool, fallback) in resolvedBins {
            let quotedFallback = posixSingleQuote(fallback)
            let script = """
            #!/bin/sh
            SHIM_DIR=\(quotedShimDir)
            FALLBACK=\(quotedFallback)
            SELF="${0##*/}"
            . "$SHIM_DIR/_env.sh"
            CLEAN_PATH=""
            OLD_IFS="$IFS"
            IFS=":"
            set -f
            for d in $PATH; do
              [ -z "$d" ] && continue
              [ "$d" = "$SHIM_DIR" ] && continue
              CLEAN_PATH="${CLEAN_PATH:+${CLEAN_PATH}:}${d}"
            done
            set +f
            IFS="$OLD_IFS"
            REAL_BIN="$(PATH="$CLEAN_PATH" command -v "$SELF" 2>/dev/null || true)"
            if [ -z "$REAL_BIN" ] || [ ! -x "$REAL_BIN" ]; then
              REAL_BIN="$FALLBACK"
            fi
            export PATH="$CLEAN_PATH"
            exec "$REAL_BIN" "$@"
            """
            let target = shimDir.appendingPathComponent(tool)
            try? Paths.writePrivate(Data((script + "\n").utf8), to: target)
            _ = Darwin.chmod(target.path, 0o700)
        }

        let realShell = resolveRealShell(baseEnvironment: baseEnvironment, shortBase: shortBase)
        let shellName = URL(fileURLWithPath: realShell).lastPathComponent
        let shellWrapper = shellDir.appendingPathComponent(shellName)
        if let existing = try? fm.contentsOfDirectory(atPath: shellDir.path) {
            for name in existing where name != shellName {
                try? fm.removeItem(at: shellDir.appendingPathComponent(name))
            }
        }
        let quotedRealShell = posixSingleQuote(realShell)
        let prefixAssignment = shellName == "fish"
            ? #"PREFIX="set -gx PATH '${SHIM_DIR}' \$PATH; ""#
            : #"PREFIX="PATH='${SHIM_DIR}':\"\$PATH\"; export PATH; ""#
        let shellScript = """
        #!/bin/sh
        REAL_SHELL=\(quotedRealShell)
        SHIM_DIR=\(quotedShimDir)
        export SHELL="$REAL_SHELL"
        if [ "${CLAUDE_DESKTOP_RESOLVING_ENVIRONMENT:-}" = "1" ]; then
          \(prefixAssignment)
          if [ "$#" -eq 4 ] && [ "$3" = "-c" ]; then
            exec "$REAL_SHELL" "$1" "$2" "$3" "${PREFIX}$4"
          elif [ "$#" -eq 3 ] && [ "$2" = "-c" ]; then
            exec "$REAL_SHELL" "$1" "$2" "${PREFIX}$3"
          elif [ "$#" -eq 2 ] && [ "$1" = "-c" ]; then
            exec "$REAL_SHELL" "$1" "${PREFIX}$2"
          fi
        fi
        exec "$REAL_SHELL" "$@"
        """
        try? Paths.writePrivate(Data((shellScript + "\n").utf8), to: shellWrapper)
        _ = Darwin.chmod(shellWrapper.path, 0o700)
        return (shimDir, shellWrapper)
    }

    private static func removeKey(at url: URL, path: [String], ifEquals value: Bool) {
        guard let d = try? Data(contentsOf: url),
              var root = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
              path.count == 2, var inner = root[path[0]] as? [String: Any],
              let cur = inner[path[1]] as? Bool, cur == value else { return }
        inner.removeValue(forKey: path[1]); root[path[0]] = inner
        if let out = try? JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted, .sortedKeys]) {
            try? out.write(to: url, options: .atomic)
        }
    }

    static func genericDeviceName(for profile: Profile) -> String {
        profile.effectiveDeviceName
    }

    private static func mergeJSON(at url: URL, patch: [String: Any]) {
        var root: [String: Any] = [:]
        if FileManager.default.fileExists(atPath: url.path) {
            guard let d = try? Data(contentsOf: url) else { return }
            if !d.isEmpty {
                guard let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any] else { return }
                root = obj
            }
        }
        func merge(_ a: [String: Any], _ b: [String: Any]) -> [String: Any] {
            var r = a
            for (k, v) in b {
                if let bv = v as? [String: Any], let av = r[k] as? [String: Any] { r[k] = merge(av, bv) }
                else { r[k] = v }
            }
            return r
        }
        root = merge(root, patch)
        if let out = try? JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted, .sortedKeys]) {
            try? out.write(to: url, options: .atomic)
        }
    }

    // MARK: - User-Agent

    static func resolveUserAgent(profile: Profile, app: AppInfo, versions: EngineVersions) -> String? {
        switch profile.userAgent.mode {
        case .appDefault:
            return nil
        case .custom:
            let s = profile.userAgent.custom.trimmingCharacters(in: .whitespacesAndNewlines)
            return s.isEmpty ? nil : s
        case .preset:
            return presetUserAgent(profile.userAgent.preset, app: app, versions: versions)
        }
    }

    static func presetUserAgent(_ p: UAPreset, app: AppInfo, versions: EngineVersions) -> String {
        let platform: String
        switch p.platform {
        case .keep, .macOS: platform = "Macintosh; Intel Mac OS X 10_15_7"
        case .windows: platform = "Windows NT 10.0; Win64; x64"
        case .linux: platform = "X11; Linux x86_64"
        }
        let chrome = p.chromeVersion.trimmingCharacters(in: .whitespaces).isEmpty
            ? (versions.chrome ?? "0.0.0.0") : p.chromeVersion
        var parts = ["Mozilla/5.0 (\(platform)) AppleWebKit/537.36 (KHTML, like Gecko)"]
        if !p.removeAppToken {
            let token = app.executable.lastPathComponent.replacingOccurrences(of: " ", with: "")
            parts.append("\(token)/\(app.version)")
        }
        parts.append("Chrome/\(chrome)")
        if !p.removeElectronToken, let e = versions.electron { parts.append("Electron/\(e)") }
        parts.append("Safari/537.36")
        return parts.joined(separator: " ")
    }

    // MARK: - Отображение

    func displayCommand() -> String {
        func q(_ s: String) -> String {
            let safe = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-./=:,@%+")
            if s.unicodeScalars.allSatisfy({ safe.contains($0) }) && !s.isEmpty { return s }
            return "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
        }
        let shown = ["TZ", "LANG", "LC_ALL", "LANGUAGE", "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY",
                     "NODE_USE_ENV_PROXY", "CLAUDE_CONFIG_DIR", "CODEX_HOME", "AGY_DESKTOP_HOST_DIR",
                     "HOME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"]
        let envPart = shown.compactMap { k in environment[k].map { "\(k)=\(q($0))" } }.joined(separator: " \\\n  ")
        let argPart = arguments.map(q).joined(separator: " \\\n  ")
        return "\(envPart) \\\n  \(q(executable.path)) \\\n  \(argPart)"
    }
}
