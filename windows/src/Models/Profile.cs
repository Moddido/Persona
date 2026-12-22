using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace Persona.Models;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ProxyType { Socks5, Http }

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum WebRtcPolicy { Default, DefaultPublicAndPrivateInterfaces, DefaultPublicInterfaceOnly, DisableNonProxiedUdp }

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum IPv6Mode { Auto, Block, Allow }

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum UAMode { AppDefault, Custom, Preset }

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum UAPlatform { Keep, Windows, MacOS, Linux }

/// <summary>Реакция монитора на смену страны IP или потерю связи с прокси во время работы.</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ProxyGuardMode { NotifyOnly, StopOnCountryChange, StopOnDropOrCountryChange }

/// <summary>Как подменять часовой пояс. По умолчанию — только внутри процесса через DLL-перехват + TZ.</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum TimeZoneMode
{
    /// <summary>Только для процесса профиля (DLL-перехват Win32/ICU + TZ), часовой пояс Windows не меняется.</summary>
    PerProcess,
    /// <summary>Только переменная TZ (Node/Claude Code). Браузеры Chrome/Edge на Windows увидят пояс Windows.</summary>
    EnvOnly,
    /// <summary>Запасной режим: пока профиль запущен, часовой пояс Windows = пояс профиля (после остановки возвращается).</summary>
    System,
}

/// <summary>Набор настроек изоляции: «Минимальный» — только прокси, «Максимальный» — всё включено, «Кастомный» — вручную.</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum IsolationPreset { Minimal, Maximum, Custom }

public static class EnumTitles
{
    public static string Title(this IsolationPreset p) => p switch
    {
        IsolationPreset.Minimal => "Минимальный",
        IsolationPreset.Maximum => "Максимальный",
        _ => "Кастомный",
    };

    public static string Title(this ProxyType t) => t == ProxyType.Socks5 ? "SOCKS5" : "HTTP";

    public static string ChromiumValue(this WebRtcPolicy p) => p switch
    {
        WebRtcPolicy.Default => "default",
        WebRtcPolicy.DefaultPublicAndPrivateInterfaces => "default_public_and_private_interfaces",
        WebRtcPolicy.DefaultPublicInterfaceOnly => "default_public_interface_only",
        _ => "disable_non_proxied_udp",
    };

    public static string Title(this WebRtcPolicy p) => p switch
    {
        WebRtcPolicy.Default => "default (все интерфейсы)",
        WebRtcPolicy.DefaultPublicAndPrivateInterfaces => "public + private interfaces",
        WebRtcPolicy.DefaultPublicInterfaceOnly => "только public interface",
        _ => "disable_non_proxied_udp (рекомендуется)",
    };

    public static string Title(this IPv6Mode m) => m switch
    {
        IPv6Mode.Auto => "Авто (если у прокси есть IPv6 — через DoH, иначе без DoH)",
        IPv6Mode.Block => "Всегда блокировать",
        _ => "Не ограничивать",
    };

    public static string Title(this UAMode m) => m switch
    {
        UAMode.AppDefault => "По умолчанию (UA самого приложения)",
        UAMode.Custom => "Своя строка",
        _ => "Пресет (правит только выбранные части)",
    };

    public static string Title(this UAPlatform p) => p switch
    {
        UAPlatform.Keep => "Не менять (Windows)",
        UAPlatform.Windows => "Windows 10/11",
        UAPlatform.MacOS => "macOS",
        _ => "Linux",
    };

    public static string Title(this TimeZoneMode m) => m switch
    {
        TimeZoneMode.PerProcess => "Только для приложения (DLL-перехват + TZ, система не меняется — рекомендуется)",
        TimeZoneMode.EnvOnly => "Только переменная TZ (фоновые процессы; Chrome/Edge увидят пояс Windows)",
        _ => "Переключать пояс всей Windows на время работы (запасной режим, tzutil)",
    };

    public static string Title(this ProxyGuardMode m) => m switch
    {
        ProxyGuardMode.NotifyOnly => "Только предупреждать (брандмауэр уже блокирует прямой трафик)",
        ProxyGuardMode.StopOnDropOrCountryChange => "Kill switch при смене страны или потере прокси",
        _ => "Kill switch при смене страны IP (рекомендуется)",
    };
}

public sealed class ProxyConfig
{
    public ProxyType Type { get; set; } = ProxyType.Socks5;
    public string Host { get; set; } = "";
    public int Port { get; set; } = 1080;
    public string Username { get; set; } = "";
    /// <summary>Пароль в памяти. На диске хранится зашифрованным DPAPI (см. ProfileStore).</summary>
    [JsonIgnore] public string Password { get; set; } = "";
    /// <summary>Пароль, зашифрованный DPAPI текущего пользователя Windows (base64).</summary>
    public string? PasswordProtected { get; set; }
    /// <summary>True, если DPAPI не смог расшифровать PasswordProtected при чтении — не затирать шифротекст.</summary>
    [JsonIgnore] public bool PasswordDecryptionFailed { get; set; }

    [JsonIgnore]
    public bool IsComplete => !string.IsNullOrWhiteSpace(Host) && Port is >= 1 and <= 65535;
}

public sealed class UAPreset
{
    public UAPlatform Platform { get; set; } = UAPlatform.Keep;
    public bool RemoveAppToken { get; set; }
    public bool RemoveElectronToken { get; set; }
    /// <summary>Пусто = версия Chrome самого приложения.</summary>
    public string ChromeVersion { get; set; } = "";
}

public sealed class UserAgentSetting
{
    public UAMode Mode { get; set; } = UAMode.AppDefault;
    public string Custom { get; set; } = "";
    public UAPreset Preset { get; set; } = new();
}

public sealed class Profile
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "Новый профиль";
    /// <summary>Папка или .exe приложения. Для Claude — папка установки (%LOCALAPPDATA%\AnthropicClaude).</summary>
    public string AppPath { get; set; } = AppLocator.DefaultClaudePath();
    public ProxyConfig Proxy { get; set; } = new();
    public string Timezone { get; set; } = "America/New_York";
    public string Locale { get; set; } = "en-US";
    public UserAgentSetting UserAgent { get; set; } = new();
    public WebRtcPolicy WebrtcPolicy { get; set; } = WebRtcPolicy.DisableNonProxiedUdp;
    public bool StrictDns { get; set; } = true;
    /// <summary>Claude: Cowork и Claude Code через прокси профиля.</summary>
    public bool CoworkViaProxy { get; set; } = true;
    /// <summary>Часовой пояс и язык по IP прокси при каждом запуске.</summary>
    public bool AutoFromProxy { get; set; } = true;
    public string? DetectedPlace { get; set; }
    /// <summary>Браузер для ссылок профиля (Chromium). Пусто = Microsoft Edge.</summary>
    public string? BrowserPath { get; set; }
    /// <summary>Отдельная копия приложения (жёсткие ссылки NTFS — место почти не занимает).</summary>
    public bool IsolatedCopy { get; set; } = true;
    /// <summary>Блокировать прямые соединения копии (Брандмауэр Windows) — TCP и UDP, IPv4 и IPv6.</summary>
    public bool FirewallLock { get; set; } = true;
    public IPv6Mode Ipv6Mode { get; set; } = IPv6Mode.Auto;
    public bool? Ipv6Detected { get; set; }
    public TimeZoneMode TimeZoneMode { get; set; } = TimeZoneMode.PerProcess;

    // ---- то, что на Windows можно подменить дополнительно ----

    /// <summary>Имя компьютера для приложения (COMPUTERNAME, имя устройства в Claude). Пусто = сгенерировать.</summary>
    public string DeviceName { get; set; } = "";
    /// <summary>Отдельная папка временных файлов (TEMP/TMP).</summary>
    public bool IsolateTemp { get; set; } = true;
    /// <summary>Claude Code: свои настройки и история (~/.claude) на профиль (CLAUDE_CONFIG_DIR).</summary>
    public bool IsolateClaudeCode { get; set; } = true;
    /// <summary>Codex: свои настройки и вход (~/.codex) на профиль (CODEX_HOME).</summary>
    public bool IsolateCodexHome { get; set; } = true;
    /// <summary>Отдельная домашняя папка (USERPROFILE/HOME) для фоновых процессов — Claude Code, git, MCP.</summary>
    public bool IsolateHome { get; set; } = false;
    /// <summary>Ссылки claude:// (вход в аккаунт) — в окно этого профиля, а не в обычный Claude.</summary>
    public bool RouteClaudeLinks { get; set; } = true;
    /// <summary>Перехватывать вызовы Windows (system.json + DLL: имя ПК/юзера, MachineGuid, SMBIOS, CPU/RAM, MAC, сборка).</summary>
    public bool SpoofSystemIdentity { get; set; } = true;
    /// <summary>Следить за прокси и страной IP во время работы.</summary>
    public bool MonitorProxy { get; set; } = true;
    /// <summary>Действие монитора при смене страны IP или потере прокси.</summary>
    public ProxyGuardMode ProxyGuard { get; set; } = ProxyGuardMode.StopOnCountryChange;
    /// <summary>2-буквенный код страны IP при последнем автоопределении.</summary>
    public string? DetectedCountry { get; set; }

    // ---- пресеты изоляции и приложение профиля ----

    /// <summary>Какой набор настроек выбран. Старые профили без поля читаются как «Максимальный» (так они и работали).</summary>
    public IsolationPreset IsolationMode { get; set; } = IsolationPreset.Maximum;
    /// <summary>Ссылки входа (claude.ai, claude.com, anthropic.com, accounts.google.com) — в браузер профиля через его прокси.</summary>
    public bool RouteAuthLinks { get; set; } = true;
    /// <summary>Скрыть RDP-сессию: убрать CLIENTNAME/SESSIONNAME, SM_REMOTESESSION=0, GlassSessionId = текущая сессия.</summary>
    public bool HideRemoteSession { get; set; } = true;
    /// <summary>DLL-перехват языка Windows (локаль, языки интерфейса в Win32/реестре). Отдельно от --lang / LANG.</summary>
    public bool SpoofLocaleDll { get; set; } = true;
    /// <summary>Изолировать ключи устройства Windows CNG/TPM (device-registry-*): отдельный namespace на профиль, очистка при удалении и «Новой машине».</summary>
    public bool IsolateCngKeys { get; set; } = true;
    /// <summary>Флаг совместимости для старых профилей: открывает унаследованные безпрефиксные ключи CNG при NTE_BAD_KEYSET (новые ключи пишутся в namespace профиля; снимается при «Новой машине» или удалении профиля).</summary>
    public bool CngLegacyFallback { get; set; } = false;
    /// <summary>Приложение профиля зафиксировано (новые профили — да; старые можно закрепить из меню).</summary>
    public bool AppLocked { get; set; } = false;
    /// <summary>Пресет приложения: "claude", "chatgpt", "codex", "antigravity", "custom" (null — не выбран, старые профили).</summary>
    public string? AppPresetKind { get; set; }
    /// <summary>Ключ прокси (тип:хост:порт:логин), для которого снят DetectedCountry/DetectedPlace.</summary>
    public string? DetectedProxyKey { get; set; }

    [JsonIgnore]
    public string ProxyKey => $"{Proxy.Type}:{(Proxy.Host ?? "").Trim().ToLowerInvariant()}:{Proxy.Port}:{Proxy.Username}";

    [JsonIgnore]
    public string? ResolvedCountry
    {
        get
        {
            if (IsValidCountryCode(DetectedCountry)) return DetectedCountry!.Trim().ToUpperInvariant();
            var first = DetectedPlace?.Split(',').FirstOrDefault()?.Trim().ToUpperInvariant();
            return IsValidCountryCode(first) ? first : null;
        }
    }

    public static bool IsValidCountryCode(string? code) =>
        code?.Trim() is { Length: 2 } c && char.IsAsciiLetter(c[0]) && char.IsAsciiLetter(c[1]);

    [JsonIgnore] public string LinkBrowserPath => string.IsNullOrWhiteSpace(BrowserPath) ? AppLocator.DefaultBrowserPath() : BrowserPath!;

    /// <summary>Нормализованная локаль (BCP-47): "en_GB" → "en-GB", пустая → "en-US".</summary>
    [JsonIgnore]
    public string NormalizedLocale
    {
        get
        {
            var s = (Locale ?? "").Trim().Replace('_', '-');
            return s.Length > 0 ? s : "en-US";
        }
    }

    /// <summary>Базовый код языка: "en-GB" → "en".</summary>
    [JsonIgnore]
    public string BaseLanguage
    {
        get
        {
            var norm = NormalizedLocale;
            var dash = norm.IndexOf('-');
            var lang = (dash >= 0 ? norm[..dash] : norm).ToLowerInvariant();
            return lang.Length > 0 ? lang : "en";
        }
    }

    /// <summary>en-GB → en_GB</summary>
    [JsonIgnore] public string LocaleUnderscored => NormalizedLocale.Replace('-', '_');

    /// <summary>en-GB → "en-GB,en" (без ;q=0.9 — для Chrome --accept-lang и Preferences).</summary>
    [JsonIgnore]
    public string ChromiumAcceptLanguages =>
        string.Equals(NormalizedLocale, BaseLanguage, StringComparison.OrdinalIgnoreCase)
            ? NormalizedLocale
            : $"{NormalizedLocale},{BaseLanguage}";

    /// <summary>en-GB → "en_GB:en" (для GNU LANGUAGE).</summary>
    [JsonIgnore]
    public string GnuLanguage =>
        string.Equals(LocaleUnderscored, BaseLanguage, StringComparison.OrdinalIgnoreCase)
            ? BaseLanguage
            : $"{LocaleUnderscored}:{BaseLanguage}";

    /// <summary>en-GB → "en-GB,en;q=0.9"</summary>
    [JsonIgnore]
    public string AcceptLanguage =>
        string.Equals(NormalizedLocale, BaseLanguage, StringComparison.OrdinalIgnoreCase)
            ? NormalizedLocale
            : $"{NormalizedLocale},{BaseLanguage};q=0.9";

    /// <summary>Имя устройства, которое видит приложение: заданное или стабильное «DESKTOP-XXXXXXX».</summary>
    [JsonIgnore]
    public string EffectiveDeviceName
    {
        get
        {
            var s = DeviceName.Trim();
            if (s.Length > 0) return s;
            const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789";
            var bytes = Id.ToByteArray();
            var chars = new char[7];
            for (int i = 0; i < 7; i++) chars[i] = alphabet[bytes[i] % alphabet.Length];
            return "DESKTOP-" + new string(chars);
        }
    }

    /// <summary>Применить пресет изоляции. Custom только помечает режим и не трогает отдельные флаги.</summary>
    public void ApplyPreset(IsolationPreset preset)
    {
        switch (preset)
        {
            case IsolationPreset.Minimal:
                IsolationMode = IsolationPreset.Minimal;
                FirewallLock = false;
                IsolatedCopy = false;
                SpoofSystemIdentity = false;
                StrictDns = false;
                TimeZoneMode = TimeZoneMode.EnvOnly;
                SpoofLocaleDll = false;
                IsolateCngKeys = false;
                RouteAuthLinks = false;
                HideRemoteSession = false;
                MonitorProxy = true;
                ProxyGuard = ProxyGuardMode.NotifyOnly;
                Ipv6Mode = IPv6Mode.Auto;
                IsolateTemp = true;
                IsolateCodexHome = true;
                IsolateHome = false;
                break;
            case IsolationPreset.Maximum:
                IsolationMode = IsolationPreset.Maximum;
                FirewallLock = true;
                IsolatedCopy = true;
                StrictDns = true;
                Ipv6Mode = IPv6Mode.Auto;
                AutoFromProxy = true;
                TimeZoneMode = TimeZoneMode.PerProcess;
                SpoofLocaleDll = true;
                IsolateCngKeys = true;
                SpoofSystemIdentity = true;
                HideRemoteSession = true;
                IsolateTemp = true;
                IsolateClaudeCode = true;
                IsolateCodexHome = true;
                RouteClaudeLinks = true;
                RouteAuthLinks = true;
                CoworkViaProxy = true;
                MonitorProxy = true;
                ProxyGuard = ProxyGuardMode.StopOnCountryChange;
                break;
            default:
                IsolationMode = IsolationPreset.Custom;
                break;
        }
    }

    [JsonIgnore] public string DataDirectory => Storage.Paths.DataDir(Id);
    [JsonIgnore] public string ConfigDirectory => Storage.Paths.ConfigDir(Id);

    private static readonly JsonSerializerOptions CloneOptions = new() { WriteIndented = false };

    public Profile Clone()
    {
        var json = JsonSerializer.Serialize(this, CloneOptions);
        var p = JsonSerializer.Deserialize<Profile>(json, CloneOptions)!;
        p.Proxy.Password = Proxy.Password;
        p.Proxy.PasswordDecryptionFailed = Proxy.PasswordDecryptionFailed;
        return p;
    }

    /// <summary>Сериализация для сравнения: без PasswordProtected (шифротекст DPAPI каждый раз разный).</summary>
    private static readonly JsonSerializerOptions ContentKeyOptions = new()
    {
        WriteIndented = false,
        TypeInfoResolver = new DefaultJsonTypeInfoResolver
        {
            Modifiers =
            {
                static ti =>
                {
                    if (ti.Type != typeof(ProxyConfig)) return;
                    foreach (var prop in ti.Properties)
                        if (prop.Name == nameof(ProxyConfig.PasswordProtected)) prop.ShouldSerialize = static (_, _) => false;
                },
            },
        },
    };

    /// <summary>Ключ содержимого (включая пароль в памяти) — без клонирования профиля.</summary>
    public string ContentKey() => JsonSerializer.Serialize(this, ContentKeyOptions) + "\0" + Proxy.Password;

    /// <summary>Сравнение по содержимому (включая пароль) без мутации и без клонирования объектов.</summary>
    public bool SameAs(Profile? other) => other != null && ContentKey() == other.ContentKey();
}
