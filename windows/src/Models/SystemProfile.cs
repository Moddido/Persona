using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Persona.Runtime;
using Persona.Storage;

namespace Persona.Models;

/// <summary>Для какого процесса пишется конфиг DLL: приложение профиля (system.json) или его браузер (system-browser.json).</summary>
public enum LaunchRole { App, Browser }

/// <summary>Куда DLL главного процесса приложения отправляет ссылки входа (только роль App).</summary>
public sealed record AuthRoute(string Exe, string Dir, string Hosts, Guid ProfileId, string Pipe, string PersonaExe);

/// <summary>
/// Поддельная аппаратная/ОС-личность профиля в %LOCALAPPDATA%\Persona\Profiles\&lt;id&gt;-env\system.json.
/// Читается нативной DLL persona-hook64.dll при запуске процесса (и всех дочерних процессов).
/// </summary>
public sealed class SystemProfile
{
    public string ComputerName { get; set; } = "DESKTOP-7K2M9Q4";
    public string UserName { get; set; } = "daniel";
    public string MachineGuid { get; set; } = "";
    public string HwProfileGuid { get; set; } = "";
    public string SmbiosUuid { get; set; } = "";
    public string Manufacturer { get; set; } = "Dell Inc.";
    public string Model { get; set; } = "Latitude 5440";
    public string SerialNumber { get; set; } = "";
    public string BoardProduct { get; set; } = "";
    public string BoardSerial { get; set; } = "";
    public string BiosVendor { get; set; } = "Dell Inc.";
    public string BiosVersion { get; set; } = "1.14.0";
    public string BiosReleaseDate { get; set; } = "04/15/2024";
    public string CpuModel { get; set; } = "13th Gen Intel(R) Core(TM) i7-1365U";
    public string CpuVendor { get; set; } = "GenuineIntel";
    public int MemoryGb { get; set; } = 16;
    public string MacAddress { get; set; } = "";
    public string WindowsProductName { get; set; } = "Windows 11 Pro";
    public string WindowsDisplayVersion { get; set; } = "24H2";
    public string WindowsBuild { get; set; } = "26100";
    public int WindowsUbr { get; set; } = 2033;
    public string WindowsProductId { get; set; } = "";
    public long InstallDateUnix { get; set; }
    public string InstallDateIso { get; set; } = "";

    public bool SpoofIdentity { get; set; } = true;
    public bool SpoofTimezone { get; set; }
    public string? TimezoneIana { get; set; }
    public string? WindowsTimezone { get; set; }
    public string? GeoIso2 { get; set; }

    public bool SpoofLocale { get; set; } = true;
    public string? LocaleName { get; set; }
    public string? PrimaryLanguage { get; set; }
    public int LocaleLcid { get; set; } = 0x0409;

    public bool BlockLocalDns { get; set; }
    public string? DnsBlockExes { get; set; }

    /// <summary>
    /// Порт встроенного локального прокси профиля (127.0.0.1) и секрет его эндпоинта GET /_persona_dns
    /// (заголовок X-Persona-Dns-Token). Только при StrictDns: DLL разрешает имена через прокси (DoH через апстрим)
    /// вместо системного DNS. 0 / null — строгий DNS без исключений (любое имя → WSAHOST_NOT_FOUND).
    /// </summary>
    public int DnsProxyPort { get; set; }
    public string? DnsProxyToken { get; set; }

    /// <summary>Имя exe, который запускает Persona с этим конфигом (только в нём DLL может загрузить user32/shell32).</summary>
    public string? MainExe { get; set; }

    // ---- ссылки входа → браузер профиля (только роль App; в system-browser.json всегда выключено) ----
    public bool RouteAuthLinks { get; set; }
    public string? AuthRouteExe { get; set; }
    public string? AuthRouteDir { get; set; }
    public string? AuthRouteHosts { get; set; }
    public string? ProfileId { get; set; }
    public string? PersonaPipe { get; set; }
    public string? PersonaExe { get; set; }

    // ---- RDP-сессия и подпись CPU ----
    public bool HideRemoteSession { get; set; }
    /// <summary>PROCESSOR_IDENTIFIER и реестр CentralProcessor\N\Identifier, например «Intel64 Family 6 Model 186 Stepping 3, GenuineIntel».</summary>
    public string CpuIdentifier { get; set; } = "";
    public string CpuLevel { get; set; } = "";
    public string CpuRevision { get; set; } = "";

    /// <summary>Префикс namespace для ключей Windows CNG (device-registry-*): p-&lt;32hex&gt;-&lt;epoch4&gt;-.</summary>
    public string? CngKeyPrefix { get; set; }
    /// <summary>Разрешить открытие унаследованных безпрефиксных ключей при NTE_BAD_KEYSET (только для старых профилей до миграции).</summary>
    public bool CngLegacyFallback { get; set; }

    // ---- сохранение прокси/локали/окружения для дочерних процессов (при очистке env внутри Claude/Electron) ----
    public string? PreserveProxyUrl { get; set; }
    public string? PreserveNoProxy { get; set; }
    public string? PreserveTz { get; set; }
    public string? PreserveLang { get; set; }
    public string? PreserveLanguage { get; set; }
    public string? PreserveClaudeConfigDir { get; set; }
    public string? PreserveCodexHome { get; set; }
    public string? PreserveAgyHostDir { get; set; }
    public string? PreserveTempDir { get; set; }

    private sealed record HardwareTemplate(
        string Manufacturer,
        string[] Models,
        string[] BoardProducts,
        string BiosVendor,
        string BiosVersion,
        string BiosDate,
        string CpuModel,
        string CpuVendor,
        byte[] Oui,
        string SerialPrefix);

    private static readonly HardwareTemplate[] Templates =
    {
        new("Dell Inc.",
            new[] { "XPS 13 9340", "Latitude 5440", "Precision 5480" },
            new[] { "0R8V7M", "0N4X9C", "0P2K6D" },
            "Dell Inc.", "1.14.0", "05/14/2024",
            "Intel(R) Core(TM) Ultra 7 155H", "GenuineIntel",
            new byte[] { 0xD4, 0x81, 0xD7 }, "DL"),
        new("LENOVO",
            new[] { "21HM002GUS", "21KC000MUS", "21D20017US" },
            new[] { "21HM002GUS", "21KC000MUS", "21D20017US" },
            "LENOVO", "N3XET50W (1.25 )", "06/20/2024",
            "13th Gen Intel(R) Core(TM) i7-1370P", "GenuineIntel",
            new byte[] { 0x48, 0x2A, 0xE3 }, "PF"),
        new("HP",
            new[] { "HP EliteBook 840 14 inch G10", "HP ProBook 450 15.6 inch G10", "HP ZBook Firefly 14 G10" },
            new[] { "8B41", "8B7C", "8B42" },
            "HP", "V70 Ver. 01.05.04", "07/12/2024",
            "13th Gen Intel(R) Core(TM) i7-1365U", "GenuineIntel",
            new byte[] { 0x3C, 0x52, 0x82 }, "5CD"),
        new("ASUSTeK COMPUTER INC.",
            new[] { "Zenbook UX3405MA", "Vivobook S 14 M5406UA", "ExpertBook B5404CMA" },
            new[] { "UX3405MA", "M5406UA", "B5404CMA" },
            "American Megatrends International, LLC.", "UX3405MA.308", "04/09/2024",
            "AMD Ryzen 7 8845HS w/ Radeon 780M Graphics", "AuthenticAMD",
            new byte[] { 0x04, 0x42, 0x1A }, "S4N"),
        new("Acer",
            new[] { "Swift Go SFG14-73", "Aspire A515-58P", "TravelMate P414-53" },
            new[] { "MTR_Arrow", "RPL_Ganymede", "ADLP_Alder" },
            "Insyde Corp.", "V1.11", "08/02/2024",
            "Intel(R) Core(TM) Ultra 5 125H", "GenuineIntel",
            new byte[] { 0xC8, 0xFF, 0x28 }, "NXK"),
    };

    private static readonly string[] UserNames =
    {
        "alex.clark", "daniel.hayes", "sam.turner", "mark.scott", "ben.reed",
        "david.cole", "nick.parker", "andrew.bell", "paul.wright", "ryan.brooks",
    };

    private static readonly (string Display, string Build, int[] Ubrs)[] WinBuilds =
    {
        ("23H2", "22631", new[] { 3880, 4037, 4169, 4317, 4460 }),
        ("24H2", "26100", new[] { 1742, 2033, 2314, 2605, 2894 }),
    };

    /// <summary>Family/Model/Stepping шаблонных CPU (HardwareTemplate и его RNG-последовательность не трогаем).</summary>
    private static readonly (string Match, bool Amd, int Family, int Model, int Stepping)[] CpuSignatures =
    {
        ("Ultra 7 155H", false, 6, 170, 4),
        ("Ultra 5 125H", false, 6, 170, 4),
        ("i7-1370P", false, 6, 186, 2),
        ("i7-1365U", false, 6, 186, 3),
        ("8845HS", true, 25, 117, 2),
    };

    /// <summary>(PROCESSOR_IDENTIFIER, PROCESSOR_LEVEL, PROCESSOR_REVISION) для модели CPU; неизвестная — по производителю.</summary>
    public static (string Identifier, string Level, string Revision) CpuSignature(string? cpuModel, string? cpuVendor)
    {
        var model = cpuModel ?? "";
        bool? amd = null;
        int family = 0, mdl = 0, stepping = 0;
        foreach (var sig in CpuSignatures)
        {
            if (model.Contains(sig.Match, StringComparison.OrdinalIgnoreCase))
            {
                (amd, family, mdl, stepping) = (sig.Amd, sig.Family, sig.Model, sig.Stepping);
                break;
            }
        }
        if (amd == null)
        {
            var isAmd = string.Equals(cpuVendor, "AuthenticAMD", StringComparison.OrdinalIgnoreCase)
                        || model.Contains("AMD", StringComparison.OrdinalIgnoreCase) || model.Contains("Ryzen", StringComparison.OrdinalIgnoreCase);
            (amd, family, mdl, stepping) = isAmd ? (true, 25, 117, 2) : (false, 6, 186, 3);
        }
        var vendor = amd.Value ? "AuthenticAMD" : "GenuineIntel";
        var arch = amd.Value ? "AMD64" : "Intel64";
        return ($"{arch} Family {family} Model {mdl} Stepping {stepping}, {vendor}",
                family.ToString(CultureInfo.InvariantCulture),
                $"{mdl:x2}{stepping:x2}");
    }

    [JsonIgnore]
    public string Summary => $"{Manufacturer} {Model} · {CpuModel} · {MemoryGb} ГБ · Win11 {WindowsDisplayVersion} ({WindowsBuild}.{WindowsUbr}) · MAC {MacAddress}";

    public static SystemProfile Generate(string computerName, Guid? seed = null)
    {
        byte[] entropy = seed is { } g
            ? SHA256.HashData(g.ToByteArray())
            : RandomNumberGenerator.GetBytes(32);

        int idx = 0;
        uint NextU32()
        {
            if (idx + 4 > entropy.Length)
            {
                entropy = SHA256.HashData(entropy);
                idx = 0;
            }
            var v = BitConverter.ToUInt32(entropy, idx);
            idx += 4;
            return v;
        }

        Guid NextGuid()
        {
            var b = new byte[16];
            for (int i = 0; i < 4; i++)
                BitConverter.TryWriteBytes(b.AsSpan(i * 4, 4), NextU32());
            // .NET Guid(byte[]) stores Data3 (b[6..7]) as little-endian, so version nibble is in b[7].
            b[7] = (byte)((b[7] & 0x0F) | 0x40); // UUID v4
            b[8] = (byte)((b[8] & 0x3F) | 0x80); // RFC 4122 variant
            return new Guid(b);
        }

        string AlphaNum(int len)
        {
            const string chars = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";
            var sb = new StringBuilder(len);
            for (int i = 0; i < len; i++) sb.Append(chars[(int)(NextU32() % (uint)chars.Length)]);
            return sb.ToString();
        }

        string Digits(int len)
        {
            var sb = new StringBuilder(len);
            for (int i = 0; i < len; i++) sb.Append((char)('0' + (int)(NextU32() % 10)));
            return sb.ToString();
        }

        var tpl = Templates[NextU32() % (uint)Templates.Length];
        var modelIdx = (int)(NextU32() % (uint)tpl.Models.Length);
        var model = tpl.Models[modelIdx];
        var board = tpl.BoardProducts[modelIdx % tpl.BoardProducts.Length];
        var serial = tpl.SerialPrefix + AlphaNum(7);
        var boardSerial = AlphaNum(2) + Digits(5) + AlphaNum(4);

        var machineGuid = NextGuid().ToString("D").ToLowerInvariant();
        var hwGuid = "{" + NextGuid().ToString("D").ToLowerInvariant() + "}";
        var smbiosUuid = NextGuid().ToString("D").ToLowerInvariant();
        var user = UserNames[NextU32() % (uint)UserNames.Length];
        var ramGb = (NextU32() % 2 == 0) ? 16 : 32;

        var mac = $"{tpl.Oui[0]:X2}:{tpl.Oui[1]:X2}:{tpl.Oui[2]:X2}:{(byte)(NextU32() & 0xFF):X2}:{(byte)(NextU32() & 0xFF):X2}:{(byte)(NextU32() & 0xFF):X2}";

        var wb = WinBuilds[NextU32() % (uint)WinBuilds.Length];
        var ubr = wb.Ubrs[NextU32() % (uint)wb.Ubrs.Length];
        var prodId = $"00330-{Digits(5)}-{Digits(5)}-AA{Digits(3)}";

        var daysAgo = 120 + (int)(NextU32() % 480);
        var installDt = DateTimeOffset.UtcNow.AddDays(-daysAgo);
        installDt = new DateTimeOffset(installDt.Year, installDt.Month, installDt.Day,
            (int)(NextU32() % 24), (int)(NextU32() % 60), (int)(NextU32() % 60), TimeSpan.Zero);

        return new SystemProfile
        {
            ComputerName = computerName,
            UserName = user,
            MachineGuid = machineGuid,
            HwProfileGuid = hwGuid,
            SmbiosUuid = smbiosUuid,
            Manufacturer = tpl.Manufacturer,
            Model = model,
            SerialNumber = serial,
            BoardProduct = board,
            BoardSerial = boardSerial,
            BiosVendor = tpl.BiosVendor,
            BiosVersion = tpl.BiosVersion,
            BiosReleaseDate = tpl.BiosDate,
            CpuModel = tpl.CpuModel,
            CpuVendor = tpl.CpuVendor,
            MemoryGb = ramGb,
            MacAddress = mac,
            WindowsProductName = "Windows 11 Pro",
            WindowsDisplayVersion = wb.Display,
            WindowsBuild = wb.Build,
            WindowsUbr = ubr,
            WindowsProductId = prodId,
            InstallDateUnix = installDt.ToUnixTimeSeconds(),
            InstallDateIso = installDt.ToString("yyyy-MM-dd"),
        };
    }

    public static SystemProfile? Load(Guid profileId)
    {
        var path = Paths.SystemProfileFile(profileId);
        if (!File.Exists(path)) return null;
        try { return JsonSerializer.Deserialize<SystemProfile>(File.ReadAllText(path), JsonOpts.Options); }
        catch { return null; }
    }

    public static void Save(Guid profileId, SystemProfile sp, string? path = null)
    {
        Paths.WriteAtomic(path ?? Paths.SystemProfileFile(profileId), JsonSerializer.Serialize(sp, JsonOpts.Options));
    }

    public static SystemProfile Ensure(Profile profile)
    {
        var existing = Load(profile.Id);
        if (existing != null)
        {
            if (!string.Equals(existing.ComputerName, profile.EffectiveDeviceName, StringComparison.Ordinal))
            {
                existing.ComputerName = profile.EffectiveDeviceName;
                Save(profile.Id, existing);
            }
            return existing;
        }
        var created = Generate(profile.EffectiveDeviceName, profile.Id);
        Save(profile.Id, created);
        return created;
    }

    public static SystemProfile Regenerate(Profile profile)
    {
        var sp = Generate(profile.EffectiveDeviceName, seed: null);
        Save(profile.Id, sp);
        return sp;
    }

    public static string ResolveGeoIso2ForTimezone(
        string winId, string targetIana, string? detectedCountry, string? localeRegion)
    {
        static string? CleanIso2(string? code) =>
            Profile.IsValidCountryCode(code) ? code!.Trim().ToUpperInvariant() : null;

        bool MapsToTarget(string region) =>
            TimeZoneInfo.TryConvertWindowsIdToIanaId(winId, region, out var mapped) &&
            string.Equals(mapped, targetIana, StringComparison.OrdinalIgnoreCase);

        var det = CleanIso2(detectedCountry);
        if (det != null && MapsToTarget(det)) return det;

        var loc = CleanIso2(localeRegion);
        if (loc != null && MapsToTarget(loc)) return loc;

        var checkedRegions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (det != null) checkedRegions.Add(det);
        if (loc != null) checkedRegions.Add(loc);

        foreach (var cc in CountryMap.Locales.Keys)
        {
            if (checkedRegions.Add(cc) && MapsToTarget(cc)) return cc.ToUpperInvariant();
        }

        foreach (var ci in CultureInfo.GetCultures(CultureTypes.SpecificCultures))
        {
            var parts = ci.Name.Split('-');
            var region = parts.Length >= 2 ? CleanIso2(parts[^1]) : null;
            if (region != null && checkedRegions.Add(region) && MapsToTarget(region))
                return region;
        }

        if (MapsToTarget("001")) return "001";
        return det ?? loc ?? "001";
    }

    public static int ResolveLcid(string locale)
    {
        if (string.IsNullOrWhiteSpace(locale)) return 0x0409;
        try
        {
            var lcid = CultureInfo.GetCultureInfo(locale.Trim()).LCID;
            if (lcid is > 0 and not 0x1000 and not 0x0C00 and not 0x007F)
                return lcid;
        }
        catch { }
        return 0x0409;
    }

    public static string ResolveDnsBlockExes(Profile profile, string? appExecutable)
    {
        var list = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void AddExe(string? p)
        {
            if (string.IsNullOrWhiteSpace(p)) return;
            var leaf = Path.GetFileName(p.Trim());
            if (!string.IsNullOrWhiteSpace(leaf) && seen.Add(leaf))
                list.Add(leaf);
        }
        AddExe(appExecutable);
        try { AddExe(profile.LinkBrowserPath); } catch { }
        if (list.Count == 0) list.Add("claude.exe");
        return string.Join(",", list);
    }

    /// <summary>Тот же формат, что проверяет persona-hook (BuildIdentity): 16–128 символов [A-Za-z0-9_-].</summary>
    public static bool IsValidDnsProxyToken(string? token)
    {
        if (token is null || token.Length is < 16 or > 128) return false;
        foreach (var c in token)
            if (!(char.IsAsciiLetterOrDigit(c) || c == '_' || c == '-')) return false;
        return true;
    }

    public static void ApplyLaunchSettings(
        SystemProfile sp, Profile profile, string? appExecutable = null, bool throwOnUnknownTz = true,
        LaunchRole role = LaunchRole.App, AuthRoute? route = null,
        int dnsProxyPort = 0, string? dnsProxyToken = null,
        int localProxyPort = 0, Engine? appEngine = null)
    {
        sp.ComputerName = profile.EffectiveDeviceName;
        sp.SpoofIdentity = profile.SpoofSystemIdentity;
        sp.HideRemoteSession = profile.HideRemoteSession && profile.IsolationMode != IsolationPreset.Minimal;
        sp.MainExe = string.IsNullOrWhiteSpace(appExecutable) ? null : Path.GetFileName(appExecutable.Trim());
        (sp.CpuIdentifier, sp.CpuLevel, sp.CpuRevision) = CpuSignature(sp.CpuModel, sp.CpuVendor);

        if (role == LaunchRole.App && route != null && profile.RouteAuthLinks && profile.IsolationMode != IsolationPreset.Minimal)
        {
            sp.RouteAuthLinks = true;
            sp.AuthRouteExe = route.Exe;
            sp.AuthRouteDir = route.Dir;
            sp.AuthRouteHosts = route.Hosts;
            sp.ProfileId = route.ProfileId.ToString("D");
            sp.PersonaPipe = route.Pipe;
            sp.PersonaExe = route.PersonaExe;
        }
        else
        {
            sp.RouteAuthLinks = false;
            sp.AuthRouteExe = null;
            sp.AuthRouteDir = null;
            sp.AuthRouteHosts = null;
            sp.ProfileId = profile.Id.ToString("D");
            sp.PersonaPipe = null;
            sp.PersonaExe = null;
        }
        var isClaudeApp = appEngine == Engine.Claude
                          || (appEngine == null && !string.IsNullOrWhiteSpace(appExecutable)
                              && Path.GetFileName(appExecutable.Trim()).Equals("claude.exe", StringComparison.OrdinalIgnoreCase));
        sp.CngKeyPrefix = (role == LaunchRole.App
                           && isClaudeApp
                           && profile.IsolationMode != IsolationPreset.Minimal
                           && profile.IsolateCngKeys)
            ? CngKeys.BuildKeyPrefix(profile.Id, sp.MachineGuid)
            : null;
        sp.CngLegacyFallback = sp.CngKeyPrefix != null && profile.CngLegacyFallback;
        sp.SpoofTimezone = profile.TimeZoneMode == TimeZoneMode.PerProcess;
        if (sp.SpoofTimezone)
        {
            string? winTz = null;
            try { winTz = SystemTimeZone.ToWindowsId(profile.Timezone); }
            catch when (!throwOnUnknownTz) { winTz = null; }

            if (winTz != null)
            {
                sp.TimezoneIana = profile.Timezone;
                sp.WindowsTimezone = winTz;
                sp.GeoIso2 = ResolveGeoIso2ForTimezone(
                    winTz, profile.Timezone, profile.ResolvedCountry, CountryMap.RegionOfLocale(profile.Locale));
            }
            else
            {
                sp.SpoofTimezone = false;
                sp.TimezoneIana = null;
                sp.WindowsTimezone = null;
                sp.GeoIso2 = null;
            }
        }
        else
        {
            sp.TimezoneIana = null;
            sp.WindowsTimezone = null;
            sp.GeoIso2 = null;
        }

        sp.SpoofLocale = profile.SpoofLocaleDll && !string.IsNullOrWhiteSpace(profile.Locale);
        if (sp.SpoofLocale)
        {
            // Windows/BCP-47 форма с дефисом: «en_US» → «en-US» (LocaleName, LCID и основной язык — из неё).
            var loc = profile.Locale.Trim().Replace('_', '-');
            var sep = loc.IndexOf('-');
            sp.LocaleName = loc;
            sp.PrimaryLanguage = sep > 0 ? loc[..sep] : null;
            sp.LocaleLcid = ResolveLcid(loc);
        }
        else
        {
            sp.LocaleName = null;
            sp.PrimaryLanguage = null;
            sp.LocaleLcid = 0x0409;
        }

        sp.BlockLocalDns = profile.StrictDns;
        sp.DnsBlockExes = profile.StrictDns ? ResolveDnsBlockExes(profile, appExecutable) : null;

        if (profile.StrictDns && profile.FirewallLock && dnsProxyPort is > 0 and <= 65535
            && !string.IsNullOrWhiteSpace(dnsProxyToken) && IsValidDnsProxyToken(dnsProxyToken.Trim()))
        {
            sp.DnsProxyPort = dnsProxyPort;
            sp.DnsProxyToken = dnsProxyToken.Trim();
        }
        else
        {
            sp.DnsProxyPort = 0;
            sp.DnsProxyToken = null;
        }

        if (localProxyPort is > 0 and <= 65535)
        {
            sp.PreserveProxyUrl = $"http://127.0.0.1:{localProxyPort}";
            sp.PreserveNoProxy = LaunchSpec.NoProxy;
        }
        else
        {
            sp.PreserveProxyUrl = null;
            sp.PreserveNoProxy = null;
        }
        sp.PreserveTz = string.IsNullOrWhiteSpace(profile.Timezone) ? null : profile.Timezone.Trim();
        sp.PreserveLang = profile.LocaleUnderscored + ".UTF-8";
        sp.PreserveLanguage = profile.GnuLanguage;
        var envDir = Paths.EnvDir(profile.Id);
        sp.PreserveTempDir = profile.IsolateTemp ? Path.Combine(envDir, "Temp") : null;
        sp.PreserveClaudeConfigDir = (role == LaunchRole.App && profile.IsolateClaudeCode && appEngine == Engine.Claude)
            ? Path.Combine(envDir, "claude")
            : null;
        sp.PreserveCodexHome = (role == LaunchRole.App && profile.IsolateCodexHome && appEngine == Engine.Codex)
            ? Path.Combine(envDir, "codex")
            : null;
        sp.PreserveAgyHostDir = (role == LaunchRole.App && appEngine == Engine.Antigravity)
            ? Path.Combine(envDir, "agy-host")
            : null;
    }

    /// <summary>Конфиг приложения профиля: &lt;id&gt;-env\system.json.</summary>
    public static SystemProfile PrepareForLaunch(Profile profile, string? appExecutable = null,
                                                 LaunchRole role = LaunchRole.App, AuthRoute? route = null,
                                                 int dnsProxyPort = 0, string? dnsProxyToken = null,
                                                 int localProxyPort = 0, Engine? appEngine = null)
    {
        var sp = Ensure(profile);
        ApplyLaunchSettings(sp, profile, appExecutable, throwOnUnknownTz: true, role, route,
                            dnsProxyPort, dnsProxyToken, localProxyPort, appEngine);
        Save(profile.Id, sp);
        return sp;
    }

    /// <summary>
    /// Конфиг браузера профиля: пишет ТОЛЬКО &lt;id&gt;-env\system-browser.json. system.json работающего приложения
    /// не трогается (его перечитывают дочерние процессы приложения: dnsBlockExes, маршрут ссылок входа).
    /// </summary>
    public static SystemProfile PrepareForBrowser(Profile profile, string browserExe,
                                                  int dnsProxyPort = 0, string? dnsProxyToken = null,
                                                  int localProxyPort = 0)
    {
        // Та же личность, что у приложения; если system.json ещё нет — детерминированно из Id, без записи system.json.
        var baseSp = Load(profile.Id) ?? Generate(profile.EffectiveDeviceName, profile.Id);
        var clone = JsonSerializer.Deserialize<SystemProfile>(JsonSerializer.Serialize(baseSp, JsonOpts.Options), JsonOpts.Options)
                    ?? Generate(profile.EffectiveDeviceName, profile.Id);
        ApplyLaunchSettings(clone, profile, browserExe, throwOnUnknownTz: false, LaunchRole.Browser, route: null,
                            dnsProxyPort, dnsProxyToken, localProxyPort, appEngine: null);
        clone.RouteAuthLinks = false;
        Save(profile.Id, clone, Paths.SystemBrowserProfileFile(profile.Id));
        return clone;
    }

    public string ToCompactJson() => JsonSerializer.Serialize(this, new JsonSerializerOptions
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false,
    });
}
