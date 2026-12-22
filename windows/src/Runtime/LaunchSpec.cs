using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Persona.Runtime;

/// <summary>
/// ВСЯ сборка argv/env для запуска целевого приложения — только в этом файле.
/// Отличия от macOS (см. ../docs/RESEARCH.md):
///  - язык: на Windows Chromium берёт локаль из --lang (navigator.language, Intl, Accept-Language) — Cocoa-аргументов нет;
///  - часовой пояс: по умолчанию перехватывается per-process в persona-hook64.dll (GetDynamicTimeZoneInformation/GetGeoInfoW/...) + TZ;
///  - имя компьютера, TEMP, ~/.claude, домашняя папка — подменяются переменными окружения.
/// </summary>
public sealed record LaunchSpec(string Executable, IReadOnlyList<string> Arguments, IReadOnlyDictionary<string, string> Environment)
{
    /// <summary>
    /// Переменные, которые наследуются от окружения Persona, но не должны попадать в приложение профиля.
    /// Словарь окружения на Windows — OrdinalIgnoreCase, поэтому http_proxy / no_proxy и т.п. тоже удаляются.
    /// </summary>
    public static readonly string[] ProxyEnvKeys =
    {
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY", "SOCKS_PROXY",
        "GLOBAL_AGENT_HTTP_PROXY", "GLOBAL_AGENT_NO_PROXY",
        "ELECTRON_RUN_AS_NODE", "NODE_OPTIONS", "TZ", "LANG", "LC_ALL", "LC_CTYPE", "LANGUAGE", "NODE_USE_ENV_PROXY",
        "CLAUDE_CONFIG_DIR", "CLAUDE_USER_DATA_DIR", "CODEX_HOME", "AGY_DESKTOP_HOST_DIR",
        "GH_TOKEN", "GITHUB_TOKEN",
        "PERSONA_SYSTEM_JSON", "PERSONA_SYSTEM_CFG", "PERSONA_HOOK_DEBUG",
    };

    /// <summary>
    /// Префиксы переменных (без учёта регистра), которые тоже не передаются: ключи API, базовые URL и настройки
    /// чужих аккаунтов (OpenAI/Codex, Anthropic/Claude, Google/Gemini/Antigravity) и npm_config_* (в т.ч. прокси npm).
    /// </summary>
    public static readonly string[] StrippedEnvPrefixes =
    {
        "OPENAI_", "CODEX_", "ANTHROPIC_", "CLAUDE", "GEMINI_", "GOOGLE_", "AGY_", "NPM_CONFIG_",
    };

    /// <summary>
    /// Loopback и mDNS мимо прокси для дочерних процессов (Claude Code, MCP, node/python/go/curl).
    /// «::1» — для Node core (NODE_USE_ENV_PROXY), «[::1]» — для undici/EnvHttpProxyAgent, «.localhost» — RFC 6761,
    /// «127.0.0.0/8» — для curl/Go/requests с поддержкой CIDR. Совпадает с неявным bypass Chromium.
    /// </summary>
    public const string NoProxy = "localhost,.localhost,127.0.0.1,127.0.0.0/8,::1,[::1],.local";

    private const string StrictDnsResolverRules = "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost";

    /// <summary>Убрать из окружения унаследованные прокси/ключи/настройки чужих аккаунтов (ProxyEnvKeys + StrippedEnvPrefixes).</summary>
    public static void StripInheritedEnv(Dictionary<string, string> env)
    {
        foreach (var k in ProxyEnvKeys) env.Remove(k);
        var byPrefix = env.Keys
            .Where(k => StrippedEnvPrefixes.Any(p => k.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
            .ToList();
        foreach (var k in byPrefix) env.Remove(k);
    }

    /// <param name="systemJsonPath">Конфиг DLL для этого процесса (браузер профиля — system-browser.json); null — system.json.</param>
    public static LaunchSpec Make(Profile profile, int localPort, string userDataDir, AppInfo app, string? userAgent,
                                  IDictionary<string, string>? baseEnvironment = null, SystemProfile? systemProfile = null,
                                  string? systemJsonPath = null)
    {
        var localProxy = $"http://127.0.0.1:{localPort}";
        var kind = app.Engine;

        // ---- окружение ----
        var env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (baseEnvironment != null) foreach (var kv in baseEnvironment) env[kv.Key] = kv.Value;
        else
            foreach (System.Collections.DictionaryEntry e in System.Environment.GetEnvironmentVariables())
                env[(string)e.Key] = (string?)e.Value ?? "";
        StripInheritedEnv(env);

        env["TZ"] = profile.Timezone;                                   // Node: главный процесс, Claude Code, MCP
        env["LANG"] = env["LC_ALL"] = profile.LocaleUnderscored + ".UTF-8";   // git, bash и прочие unix-инструменты
        env["LANGUAGE"] = profile.GnuLanguage;                          // gettext: «en_GB:en»
        // Для дочерних процессов (агент Claude Code, MCP на node и т.п.); на сам Chromium не влияют.
        // Словарь окружения Windows — OrdinalIgnoreCase: ключи в верхнем регистре покрывают поиск Win32/Node/Python/Go
        // (http_proxy/no_proxy в нижнем регистре — та же переменная), отдельные ключи в нижнем регистре не нужны и не создаются.
        foreach (var k in new[] { "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "GLOBAL_AGENT_HTTP_PROXY", "npm_config_proxy", "npm_config_https_proxy" }) env[k] = localProxy;
        const string noProxy = NoProxy;
        env["NO_PROXY"] = noProxy;
        env["GLOBAL_AGENT_NO_PROXY"] = noProxy;
        env["NODE_USE_ENV_PROXY"] = "1";

        // Имя компьютера: при включённом перехвате подменяется на уровне Win32/NtQueryValueKey, плюс env для скриптов.
        var device = systemProfile?.ComputerName ?? profile.EffectiveDeviceName;
        env["COMPUTERNAME"] = device;
        env["USERDOMAIN"] = device;
        env["USERDOMAIN_ROAMINGPROFILE"] = device;
        env["LOGONSERVER"] = @"\\" + device;
        var needHook = NeedsHook(profile, kind);
        if (needHook)
        {
            env["PERSONA_SYSTEM_JSON"] = systemJsonPath ?? Paths.SystemProfileFile(profile.Id);
            if (systemProfile != null) env["PERSONA_SYSTEM_CFG"] = systemProfile.ToCompactJson();
        }
        ApplySessionAndIdentityEnv(env, profile, needHook ? systemProfile : null);

        var envDir = Paths.EnvDir(profile.Id);
        if (profile.IsolateTemp)
        {
            var tmp = Path.Combine(envDir, "Temp");
            env["TEMP"] = env["TMP"] = tmp;
        }
        if (profile.IsolateClaudeCode && kind == Engine.Claude)
            env["CLAUDE_CONFIG_DIR"] = Path.Combine(envDir, "claude");
        if (kind == Engine.Claude)
        {
            var trimmedUdd = userDataDir.TrimEnd('\\', '/');
            var claudeLocalAppData = string.Equals(Path.GetFileName(trimmedUdd), "Claude", StringComparison.OrdinalIgnoreCase)
                ? Path.GetDirectoryName(trimmedUdd)
                : null;
            env["LOCALAPPDATA"] = !string.IsNullOrEmpty(claudeLocalAppData) ? claudeLocalAppData : Paths.DataDir(profile.Id);
        }
        if (profile.IsolateCodexHome && kind == Engine.Codex)
            env["CODEX_HOME"] = Path.Combine(envDir, "codex");
        if (kind == Engine.Antigravity)
            env["AGY_DESKTOP_HOST_DIR"] = Path.Combine(envDir, "agy-host");
        if (profile.IsolateHome)
        {
            var home = Path.Combine(envDir, "home");
            env["USERPROFILE"] = home;
            env["HOME"] = home;
            env["HOMEDRIVE"] = Path.GetPathRoot(home)!.TrimEnd('\\');
            env["HOMEPATH"] = home[Path.GetPathRoot(home)!.TrimEnd('\\').Length..];
        }

        // ---- аргументы ----
        var args = new List<string>
        {
            $"--user-data-dir={userDataDir}",
            $"--proxy-server={localProxy}",
            // dns-prefetch резолвит имена системным DNS даже при прокси — это DNS-утечка. Отключаем.
            "--dns-prefetch-disable",
            // На Windows --lang задаёт локаль Chromium целиком: navigator.language, Intl, Accept-Language.
            $"--lang={profile.NormalizedLocale}",
        };
        switch (kind)
        {
            case Engine.Claude:
                // Claude отказывается стартовать с --host-resolver-rules и другими debug/network-флагами (RESEARCH §0).
                break;
            case Engine.ChromeBrowser:
                // Без «;q=0.9»: Chromium сам расставляет q-веса по порядку списка.
                args.Add($"--accept-lang={profile.ChromiumAcceptLanguages}");
                if (!string.IsNullOrWhiteSpace(userAgent)) args.Add($"--user-agent={userAgent}");
                if (profile.StrictDns) args.Add(StrictDnsResolverRules);
                args.Add("--no-first-run");
                args.Add("--no-default-browser-check");
                break;
            case Engine.Codex:
            case Engine.Antigravity:
            case Engine.Electron:
                if (profile.StrictDns) args.Add(StrictDnsResolverRules);
                break;
        }
        return new LaunchSpec(app.Executable, args, env);
    }

    /// <summary>Стартовая страница браузера профиля для приложения (вход в аккаунт этого приложения).</summary>
    public static string DefaultBrowserUrl(AppInfo app) => app.Engine switch
    {
        Engine.Claude => "https://claude.ai",
        Engine.Codex => "https://chatgpt.com",
        Engine.Antigravity => "https://accounts.google.com",
        Engine.Electron when app.IsChatGpt => "https://chatgpt.com",
        _ => "https://ipinfo.io",
    };

    /// <summary>Приложения, у которых DLL перехватывает ссылки входа (claude.ai, chatgpt.com, accounts.google.com…).</summary>
    public static bool SupportsAuthLinks(AppInfo app) =>
        app.Engine is Engine.Claude or Engine.Codex or Engine.Antigravity || app.IsChatGpt;

    /// <summary>Каталоги локализации Claude Desktop (как claudeCatalogs в macOS LaunchSpec.swift).</summary>
    private static readonly string[] ClaudeCatalogs =
    {
        "am", "bho", "bn", "da", "de-DE", "en-US", "es-419", "es-ES", "fi", "fil",
        "fr-FR", "gu", "ha", "hi-IN", "id-ID", "ig", "it-IT", "ja-JP", "kn", "ko-KR",
        "ml", "mr", "nb", "nl", "ny", "om", "pt-BR", "rn", "ru", "rw", "so", "sv",
        "sw", "ta", "te", "th", "tr", "uk", "vi", "wo", "yo", "zh-Hans", "zh-Hant",
    };

    /// <summary>Локаль профиля → ближайший каталог Claude Desktop (config.json «locale»): en_GB → en-US, pt-PT → pt-BR, zh-TW → zh-Hant.</summary>
    public static string ClaudeCatalogLocale(string locale)
    {
        var norm = (locale ?? "").Trim().Replace('_', '-');
        if (norm.Length == 0) return "en-US";
        var exact = ClaudeCatalogs.FirstOrDefault(c => string.Equals(c, norm, StringComparison.OrdinalIgnoreCase));
        if (exact != null) return exact;
        var parts = norm.Split('-', StringSplitOptions.RemoveEmptyEntries);
        var lang = parts.Length > 0 ? parts[0].ToLowerInvariant() : "en";
        var region = parts.Length >= 2 ? parts[1].ToUpperInvariant() : "";
        if (lang == "zh")
        {
            if (region is "TW" or "HK" or "MO" || norm.Contains("hant", StringComparison.OrdinalIgnoreCase)) return "zh-Hant";
            return "zh-Hans";
        }
        if (lang == "es" && region.Length > 0 && region != "ES") return "es-419";
        var baseExact = ClaudeCatalogs.FirstOrDefault(c => string.Equals(c, lang, StringComparison.OrdinalIgnoreCase));
        if (baseExact != null) return baseExact;
        var prefixed = ClaudeCatalogs.FirstOrDefault(c => c.StartsWith(lang + "-", StringComparison.OrdinalIgnoreCase));
        if (prefixed != null) return prefixed;
        return "en-US";
    }

    /// <summary>Нужен ли persona-hook64.dll. «Минимальный» пресет — никогда (только прокси и переменные окружения).</summary>
    public static bool NeedsHook(Profile profile, Engine? appEngine = null)
    {
        if (profile.IsolationMode == IsolationPreset.Minimal) return false;
        var cngEngine = appEngine ?? AppInfo.TryLoad(profile.AppPath)?.Engine;
        return profile.SpoofSystemIdentity ||
               profile.TimeZoneMode == TimeZoneMode.PerProcess ||
               profile.StrictDns ||
               profile.SpoofLocaleDll ||
               (profile.IsolateCngKeys && cngEngine == Engine.Claude) ||
               profile.RouteAuthLinks ||
               profile.HideRemoteSession;
    }

    /// <summary>
    /// Переменные сессии/личности, согласованные с перехватами DLL. Общая для LaunchSpec.Make и Cli --exec-hook.
    /// CLIENTNAME (имя реального ПК RDP-клиента) убирается всегда.
    /// </summary>
    public static void ApplySessionAndIdentityEnv(Dictionary<string, string> env, Profile? profile, SystemProfile? sp)
    {
        env.Remove("CLIENTNAME");
        if (sp == null) return;
        if (sp.SpoofIdentity || sp.HideRemoteSession)
        {
            env["SESSIONNAME"] = "Console";          // совпадает с SM_REMOTESESSION=0 из DLL
            env.Remove("USERDNSDOMAIN");             // AD-домен хоста
        }
        if (sp.SpoofIdentity)
        {
            env["USERNAME"] = sp.UserName;           // совпадает с перехваченными GetUserNameW/GetUserNameExW
            var (ident, level, rev) = string.IsNullOrEmpty(sp.CpuIdentifier)
                ? SystemProfile.CpuSignature(sp.CpuModel, sp.CpuVendor)
                : (sp.CpuIdentifier, sp.CpuLevel, sp.CpuRevision);
            env["PROCESSOR_IDENTIFIER"] = ident;
            env["PROCESSOR_LEVEL"] = level;
            env["PROCESSOR_REVISION"] = rev;
            // NUMBER_OF_PROCESSORS / PROCESSOR_ARCHITECTURE остаются реальными: GetSystemInfo и hardwareConcurrency
            // не перехватываются, подмена только в env дала бы внутреннее противоречие.
        }
    }

    /// <summary>Что подменить не получится (показывается в UI).</summary>
    public static List<string> KnownLeaks(AppInfo app, Profile profile)
    {
        var dllFound = HookInjector.Locate() != null;
        var minimal = profile.IsolationMode == IsolationPreset.Minimal;
        var needHook = NeedsHook(profile, app.Engine);
        var hookActive = needHook && dllFound;
        var identityHookReady = !minimal && profile.SpoofSystemIdentity && dllFound;
        var cngHookReady = !minimal && profile.IsolateCngKeys && dllFound;
        var dnsHookReady = !minimal && profile.StrictDns && dllFound;
        var common = new List<string>
        {
            identityHookReady
                ? "Экран, видеокарта (WebGL), CPUID процессора (Chromium base::CPU) и число ядер — от этого компьютера"
                : "Экран, видеокарта (WebGL), CPUID процессора, число ядер, память — от этого компьютера",
            "Пути %USERPROFILE%/%APPDATA% содержат настоящее имя учётной записи Windows (без поломки приложений не подменить)",
        };
        if (minimal)
            common.Insert(0, "Минимальный режим: DLL-перехват выключен — имя ПК, MachineGuid, SMBIOS, язык и пояс Windows, RDP-сессия видны приложению как есть");
        else if (!profile.HideRemoteSession || !hookActive)
            common.Add("RDP: приложение может увидеть удалённую сессию (SM_REMOTESESSION, SESSIONNAME) — включите «Скрыть RDP-сессию»");
        if (profile.TimeZoneMode == TimeZoneMode.EnvOnly)
            common.Insert(0, "Часовой пояс: браузеры Chrome/Edge на Windows игнорируют TZ и видят пояс системы (для них выберите режим с DLL-перехватом)");
        if (!profile.FirewallLock)
            common.Insert(0, "Блокировка выключена: WebRTC/UDP и программы, игнорирующие прокси, выходят в интернет напрямую");
        if (needHook && !dllFound)
        {
            var missingParts = new List<string>();
            if (profile.TimeZoneMode == TimeZoneMode.PerProcess) missingParts.Add("часового пояса");
            if (profile.StrictDns) missingParts.Add("локального DNS");
            if (profile.SpoofLocaleDll && !string.IsNullOrWhiteSpace(profile.Locale)) missingParts.Add("системного языка");
            if (profile.SpoofSystemIdentity) missingParts.Add("MachineGuid/SMBIOS/MAC/os.hostname");
            if (app.Engine == Engine.Claude && profile.IsolateCngKeys) missingParts.Add("ключей CNG/TPM");
            if (profile.HideRemoteSession) missingParts.Add("RDP-сессии");
            if (profile.RouteAuthLinks && SupportsAuthLinks(app)) missingParts.Add("ссылок входа");
            common.Insert(0, $"DLL-перехватчик ({HookInjector.DllName}) не найден — перехват {string.Join(", ", missingParts)} не действует");
        }
        // Копия создаётся и для «Изолированной копии», и для блокировки брандмауэра (RuntimeManager.Start).
        if (profile.IsolatedCopy || profile.FirewallLock)
            common.Add("Автообновление внутри изолированной копии отключено: обновляйте исходное приложение — Persona обновит копию при следующем запуске профиля");
        // DNS-утечка Electron/Chromium без «Строгого DNS» (у Claude — своя строка ниже).
        string? strictDnsLeak = app.Engine != Engine.Claude && !profile.StrictDns
            ? "DNS: без «Строгого DNS» Chromium может разрешать имена через системный DNS — DNS-тесты покажут DNS вашего ПК"
            : null;
        switch (app.Engine)
        {
            case Engine.Claude:
            {
                var list = new List<string>
                {
                    "User-Agent — Claude игнорирует --user-agent",
                };
                list.Insert(0, dnsHookReady && profile.FirewallLock
                    ? "DNS: локальный DNS приложения перенаправляется через прокси профиля (утечек нет, встроенный браузер работает)"
                    : dnsHookReady
                        ? "DNS: без блокировки брандмауэром «Строгий DNS» блокирует локальный DNS (для безопасной работы встроенного браузера включите блокировку брандмауэром)"
                        : "DNS: встроенный браузер Claude проверяет каждый адрес через системный DNS — DNS-тесты покажут DNS вашего ПК (включите «Строгий DNS»)");
                if (!identityHookReady)
                {
                    list.Add("Имя компьютера: Node (os.hostname) и телеметрия берут его у Windows; в настройках Claude и переменных — подменено");
                    list.Add("Идентификатор компьютера Windows (MachineGuid), SMBIOS, MAC и объём памяти — общие для всех профилей");
                }
                if (!cngHookReady)
                    list.Add("Ключи устройства Windows (CNG/TPM): без изоляции CNG аккаунты Claude оставляют ключи device-registry в общем хранилище Windows (включите «Максимальный» режим или изоляцию CNG/TPM)");
                list.Add(hookActive
                    ? "Локальные MCP-серверы (uvx, npx, node, python и встроенный Node-хост) автоматически получают прокси, TZ и локаль профиля даже при очистке окружения приложением; внешние бинарники вне копии не под правилами брандмауэра"
                    : "MCP-серверы и инструменты из системы (node, python, git) не под блокировкой брандмауэра — им передаются переменные прокси, но они могут их игнорировать");
                if (AuthLinksLeak(app, profile, dllFound) is { } authLeak) list.Insert(0, authLeak);
                return list.Concat(common).ToList();
            }
            case Engine.Codex:
            {
                var list = new List<string>
                {
                    profile.IsolateCodexHome
                        ? "Codex CLI: в отдельной CODEX_HOME профиля прописан config.toml с хранением токенов в файле (cli_auth_credentials_store = \"file\") — вход и история не смешиваются с обычным Codex"
                        : "Codex CLI: без отдельной папки Codex (CODEX_HOME) вход, токены и история (%USERPROFILE%\\.codex) общие с обычным Codex и другими профилями",
                    "User-Agent и WebRTC — Electron игнорирует флаги (WebRTC закрывает брандмауэр)",
                    "Инструменты, которые запускает агент Codex (git, node, python, MCP), не под блокировкой брандмауэра — им передаются переменные прокси, но они могут их игнорировать",
                };
                if (!profile.FirewallLock)
                    list.Insert(0, "Без блокировки брандмауэра автообновление Codex и запросы, игнорирующие прокси, идут в интернет напрямую");
                if (strictDnsLeak != null) list.Insert(0, strictDnsLeak);
                if (AuthLinksLeak(app, profile, dllFound) is { } authLeak) list.Insert(0, authLeak);
                return list.Concat(common).ToList();
            }
            case Engine.Antigravity:
            {
                var list = new List<string>
                {
                    "User-Agent — Electron игнорирует --user-agent",
                };
                if (!profile.IsolateHome)
                    list.Insert(0, "Папки %USERPROFILE%\\.gemini\\antigravity* (installation_id, кэш IDE, расширения) общие для всех профилей — чтобы полностью разделить аккаунты Antigravity, включите «Отдельная домашняя папка для фоновых процессов» (режим «Кастомный»)");
                if (!profile.FirewallLock)
                {
                    list.Add("agy-desktop-rtc использует UDP — без блокировки брандмауэра он не ограничен (Electron игнорирует флаги WebRTC)");
                    list.Add("Без блокировки брандмауэра автообновление Antigravity и language server расширений могут выйти в интернет напрямую");
                }
                if (strictDnsLeak != null) list.Insert(0, strictDnsLeak);
                if (AuthLinksLeak(app, profile, dllFound) is { } authLeak) list.Insert(0, authLeak);
                return list.Concat(common).ToList();
            }
            case Engine.ChromeBrowser:
                return new List<string>
                {
                    "Client Hints (Sec-CH-UA) остаются от реальной версии браузера — держите ту же major-версию в UA",
                }.Concat(common).ToList();
            default:
            {
                var list = new List<string>
                {
                    "User-Agent и WebRTC — Electron игнорирует флаги (WebRTC закрывает брандмауэр)",
                };
                if (strictDnsLeak != null) list.Insert(0, strictDnsLeak);
                if (app.IsChatGpt && AuthLinksLeak(app, profile, dllFound) is { } authLeak) list.Insert(0, authLeak);
                return list.Concat(common).ToList();
            }
        }
    }

    /// <summary>Сайты входа приложения — для подсказок в UI.</summary>
    private static string AuthHostsHint(AppInfo app) => app.Engine switch
    {
        Engine.Claude => "claude.ai, accounts.google.com",
        Engine.Codex => "chatgpt.com, auth.openai.com, accounts.google.com",
        Engine.Antigravity => "accounts.google.com",
        _ when app.IsChatGpt => "chatgpt.com, auth.openai.com, accounts.google.com",
        _ => "claude.ai, chatgpt.com, accounts.google.com",
    };

    /// <summary>Состояние перехвата ссылок входа приложения (null — работает или приложение их не поддерживает).</summary>
    private static string? AuthLinksLeak(AppInfo app, Profile profile, bool dllFound)
    {
        if (!SupportsAuthLinks(app)) return null;
        var hosts = AuthHostsHint(app);
        if (profile.IsolationMode == IsolationPreset.Minimal || !profile.RouteAuthLinks)
            return $"Ссылки входа ({hosts}) открываются в системном браузере — без прокси профиля";
        if (!dllFound)
            return $"Ссылки входа: {HookInjector.DllName} не найден — вход ({hosts}) откроется в системном браузере без прокси";
        if (AppInfo.TryLoad(profile.LinkBrowserPath)?.Engine != Engine.ChromeBrowser)
            return $"Ссылки входа: браузер профиля не на Chromium — перехват выключен, вход ({hosts}) откроется в системном браузере без прокси";
        return null;
    }

    /// <summary>Подготовка папки профиля перед запуском (слияние JSON, существующие ключи сохраняются).</summary>
    public static void SeedProfile(AppInfo app, string userDataDir, Profile profile, int localPort)
    {
        Directory.CreateDirectory(userDataDir);
        var envDir = Paths.EnvDir(profile.Id);
        if (profile.IsolateTemp) Directory.CreateDirectory(Path.Combine(envDir, "Temp"));
        if (profile.IsolateHome)
        {
            var home = Path.Combine(envDir, "home");
            Directory.CreateDirectory(home);
            foreach (var sub in new[] { "Desktop", "Documents", "Downloads", "Pictures", "Music", "Videos", ".gemini" })
                Directory.CreateDirectory(Path.Combine(home, sub));
        }

        var acceptLanguages = profile.ChromiumAcceptLanguages;
        // Новый JsonObject на каждый вызов: узел JsonNode может иметь только одного родителя.
        JsonObject LocalePrefs() => new()
        {
            ["intl"] = new JsonObject { ["accept_languages"] = acceptLanguages, ["selected_languages"] = acceptLanguages },
            ["spellcheck"] = new JsonObject { ["dictionaries"] = new JsonArray(profile.NormalizedLocale) },
        };

        switch (app.Engine)
        {
            case Engine.Claude:
            {
                if (profile.IsolateClaudeCode) Directory.CreateDirectory(Path.Combine(envDir, "claude"));
                var coworkDir = Path.Combine(userDataDir, "cowork-user-files");
                Directory.CreateDirectory(coworkDir);
                var prefs = new JsonObject
                {
                    // иначе Claude пишет сюда реальное имя компьютера
                    ["remoteToolsDeviceName"] = profile.EffectiveDeviceName,
                };
                if (!profile.CoworkViaProxy) prefs["secureVmFeaturesEnabled"] = false;
                var cfg = Path.Combine(userDataDir, "claude_desktop_config.json");
                var cfgPatch = new JsonObject { ["preferences"] = prefs };
                if (ShouldIsolateCoworkUserFilesPath(cfg))
                    cfgPatch["coworkUserFilesPath"] = coworkDir;
                MergeJson(cfg, cfgPatch);
                if (profile.CoworkViaProxy) RemoveFalse(cfg, "preferences", "secureVmFeaturesEnabled");
                SeedClaudeEgressProxy(profile, userDataDir, localPort);
                MergeJson(Path.Combine(userDataDir, "Preferences"), LocalePrefs());
                // Язык интерфейса Claude Desktop: только из его каталогов, иначе Claude откатывается к языку Windows.
                MergeJson(Path.Combine(userDataDir, "config.json"), new JsonObject { ["locale"] = ClaudeCatalogLocale(profile.NormalizedLocale) });
                break;
            }
            case Engine.Codex:
            {
                if (profile.IsolateCodexHome)
                {
                    var codexDir = Path.Combine(envDir, "codex");
                    Directory.CreateDirectory(codexDir);
                    SeedCodexConfigToml(Path.Combine(codexDir, "config.toml"));
                }
                MergeJson(Path.Combine(userDataDir, "Preferences"), LocalePrefs());
                break;
            }
            case Engine.Antigravity:
            {
                Directory.CreateDirectory(Path.Combine(envDir, "agy-host"));
                MergeJson(Path.Combine(userDataDir, "Preferences"), LocalePrefs());
                break;
            }
            case Engine.ChromeBrowser:
            {
                var dir = Path.Combine(userDataDir, "Default");
                Directory.CreateDirectory(dir);
                var prefs = LocalePrefs();
                prefs["webrtc"] = new JsonObject { ["ip_handling_policy"] = profile.WebrtcPolicy.ChromiumValue() };
                MergeJson(Path.Combine(dir, "Preferences"), prefs);
                break;
            }
            default:
            {
                MergeJson(Path.Combine(userDataDir, "Preferences"), LocalePrefs());
                break;
            }
        }
    }

    /// <summary>
    /// config.toml в CODEX_HOME профиля: токены Codex CLI и MCP OAuth — в файле внутри папки профиля, а не в общем
    /// хранилище учётных данных Windows (иначе вход смешивается между профилями). Существующие ключи не трогаются.
    /// </summary>
    private static void SeedCodexConfigToml(string path)
    {
        string existing;
        try { existing = File.Exists(path) ? File.ReadAllText(path) : ""; }
        catch { return; }
        var prepend = new List<string>();
        if (!existing.Contains("cli_auth_credentials_store", StringComparison.Ordinal))
            prepend.Add("cli_auth_credentials_store = \"file\"");
        if (!existing.Contains("mcp_oauth_credentials_store", StringComparison.Ordinal))
            prepend.Add("mcp_oauth_credentials_store = \"file\"");
        if (prepend.Count == 0) return;
        try { Paths.WriteAtomic(path, string.Join("\n", prepend) + "\n" + existing); } catch { }
    }

    private static readonly JsonDocumentOptions LooseDocOpts = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };

    private static readonly JsonNodeOptions LooseNodeOpts = new()
    {
        PropertyNameCaseInsensitive = false,
    };

    private static readonly JsonSerializerOptions WriteJsonOpts = new()
    {
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    /// <summary>
    /// Штатная настройка Claude «Proxy server URL» (egressProxyUrl) в локальной конфигурации профиля
    /// (&lt;userDataDir&gt;-3p\configLibrary): Claude закрепляет её как прокси для Claude Code и VM Cowork.
    /// </summary>
    public static void SeedClaudeEgressProxy(Profile profile, int localPort) =>
        SeedClaudeEgressProxy(profile, null, localPort);

    public static void SeedClaudeEgressProxy(Profile profile, string? userDataDir, int localPort)
    {
        var baseConfigDir = string.IsNullOrEmpty(userDataDir) ? Paths.ClaudeConfigDir(profile.Id) : userDataDir + "-3p";
        var lib = Path.Combine(baseConfigDir, "configLibrary");
        Directory.CreateDirectory(lib);
        var metaPath = Path.Combine(lib, "_meta.json");
        JsonObject meta;
        try
        {
            meta = File.Exists(metaPath)
                ? JsonNode.Parse(File.ReadAllText(metaPath), LooseNodeOpts, LooseDocOpts) as JsonObject ?? new JsonObject()
                : new JsonObject();
        }
        catch
        {
            BackupCorruptFile(metaPath);
            meta = new JsonObject();
        }
        var applied = (meta["appliedId"] as JsonValue)?.TryGetValue<string>(out var s) == true ? s : "";
        if (!Regex.IsMatch(applied, "^[a-f0-9-]{36}$"))
        {
            applied = profile.Id.ToString().ToLowerInvariant();
            meta["appliedId"] = applied;
            Paths.WriteAtomic(metaPath, meta.ToJsonString(WriteJsonOpts));
        }
        MergeJson(Path.Combine(lib, applied + ".json"), new JsonObject { ["egressProxyUrl"] = $"http://127.0.0.1:{localPort}" },
                  rewriteOnCorrupt: true);
    }

    private static bool ShouldIsolateCoworkUserFilesPath(string cfgPath)
    {
        try
        {
            if (!File.Exists(cfgPath)) return true;
            var raw = File.ReadAllText(cfgPath);
            if (string.IsNullOrWhiteSpace(raw)) return true;
            if (JsonNode.Parse(raw, LooseNodeOpts, LooseDocOpts) is not JsonObject root) return true;
            if (root["coworkUserFilesPath"] is not JsonValue val || !val.TryGetValue<string>(out var existing) || string.IsNullOrWhiteSpace(existing))
                return true;

            static string NormDir(string p) => Path.GetFullPath(p).TrimEnd('\\', '/');
            var existingNorm = NormDir(existing);
            var homeDefault = NormDir(Path.Combine(Paths.Home, "Claude"));
            if (string.Equals(existingNorm, homeDefault, StringComparison.OrdinalIgnoreCase)) return true;

            var docs = System.Environment.GetFolderPath(System.Environment.SpecialFolder.MyDocuments);
            if (!string.IsNullOrWhiteSpace(docs))
            {
                var docsDefault = NormDir(Path.Combine(docs, "Claude"));
                if (string.Equals(existingNorm, docsDefault, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }
        catch
        {
            return true;
        }
    }

    private static void BackupCorruptFile(string path)
    {
        try
        {
            if (File.Exists(path))
                File.Copy(path, path + $".bak-{DateTime.Now:yyyyMMddHHmmss}", overwrite: false);
        }
        catch { }
    }

    private static void RemoveFalse(string path, string section, string key)
    {
        try
        {
            if (JsonNode.Parse(File.ReadAllText(path), LooseNodeOpts, LooseDocOpts) is not JsonObject root) return;
            if (root[section] is JsonObject inner && inner[key] is JsonValue v && v.TryGetValue<bool>(out var b) && !b)
            {
                inner.Remove(key);
                Paths.WriteAtomic(path, root.ToJsonString(WriteJsonOpts));
            }
        }
        catch { }
    }

    public static void MergeJson(string path, JsonObject patch, bool rewriteOnCorrupt = false)
    {
        JsonObject root = new();
        if (File.Exists(path))
        {
            string raw;
            try { raw = File.ReadAllText(path); } catch { return; }
            if (!string.IsNullOrWhiteSpace(raw))
            {
                try
                {
                    if (JsonNode.Parse(raw, LooseNodeOpts, LooseDocOpts) is not JsonObject obj)
                    {
                        BackupCorruptFile(path);
                        if (!rewriteOnCorrupt) return;
                    }
                    else root = obj;
                }
                catch
                {
                    BackupCorruptFile(path);
                    if (!rewriteOnCorrupt) return;
                }
            }
        }
        Merge(root, patch);
        Paths.WriteAtomic(path, root.ToJsonString(WriteJsonOpts));

        static void Merge(JsonObject a, JsonObject b)
        {
            foreach (var (k, v) in b.ToList())
            {
                if (v is JsonObject bo && a[k] is JsonObject ao) Merge(ao, bo);
                else a[k] = v?.DeepClone();
            }
        }
    }

    // ---------- User-Agent ----------

    /// <summary>UA для --user-agent; null — оставить родной UA приложения.</summary>
    public static string? ResolveUserAgent(Profile profile, AppInfo app, EngineVersions versions) => profile.UserAgent.Mode switch
    {
        UAMode.AppDefault => null,
        UAMode.Custom => string.IsNullOrWhiteSpace(profile.UserAgent.Custom) ? null : profile.UserAgent.Custom.Trim(),
        _ => PresetUserAgent(profile.UserAgent.Preset, app, versions),
    };

    public static string PresetUserAgent(UAPreset p, AppInfo app, EngineVersions versions)
    {
        var platform = p.Platform switch
        {
            UAPlatform.MacOS => "Macintosh; Intel Mac OS X 10_15_7",
            UAPlatform.Linux => "X11; Linux x86_64",
            _ => "Windows NT 10.0; Win64; x64",
        };
        var chrome = string.IsNullOrWhiteSpace(p.ChromeVersion) ? versions.Chrome ?? "0.0.0.0" : p.ChromeVersion.Trim();
        var parts = new List<string> { $"Mozilla/5.0 ({platform}) AppleWebKit/537.36 (KHTML, like Gecko)" };
        if (!p.RemoveAppToken && app.Engine != Engine.ChromeBrowser)
            parts.Add($"{Path.GetFileNameWithoutExtension(app.Executable).Replace(" ", "")}/{app.Version}");
        parts.Add($"Chrome/{chrome}");
        if (!p.RemoveElectronToken && versions.Electron is { } e) parts.Add($"Electron/{e}");
        parts.Add("Safari/537.36");
        return string.Join(" ", parts);
    }

    // ---------- отображение ----------

    /// <summary>Команда для показа в UI (пароль в ней не участвует).</summary>
    public string DisplayCommand()
    {
        var shown = new[]
        {
            "TZ", "LANG", "LANGUAGE", "HTTPS_PROXY", "NO_PROXY", "COMPUTERNAME", "USERNAME", "SESSIONNAME", "TEMP",
            "CLAUDE_CONFIG_DIR", "CODEX_HOME", "AGY_DESKTOP_HOST_DIR", "USERPROFILE",
        };
        var lines = shown.Where(Environment.ContainsKey).Select(k => $"set \"{k}={Environment[k]}\"").ToList();
        lines.Add(Native.CommandLine(Executable, Arguments).Replace(" --", " ^\n  --"));
        return string.Join("\n", lines);
    }
}
