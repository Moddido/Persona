using System.Diagnostics;
using System.Globalization;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using Persona.Models;
using Persona.Net.Proxy;

namespace Persona.Net;

/// <summary>Итог живой проверки прокси: рабочий протокол, задержка, выходной IP и то, что будет подменяться в профиле.</summary>
/// <param name="Type">Протокол, с которым прокси реально заработал.</param>
/// <param name="ProtocolSwitched">Тип не был указан явно и определился автоматически (не совпал с исходным предположением).</param>
/// <param name="HandshakeMs">Подключение к прокси + рукопожатие + CONNECT до ipinfo.io:443, мс.</param>
/// <param name="Ipv6">Есть ли у прокси выход в IPv6 (null — проверка не смогла определить).</param>
public sealed record ProxyVerification(ProxyType Type, bool ProtocolSwitched, int HandshakeMs, IPInfo Info, bool? Ipv6, DateTime CheckedAt)
{
    /// <summary>Часовой пояс выхода прокси (только если Windows/ICU его знает).</summary>
    [JsonIgnore]
    public string? Timezone => Info.Timezone is { } tz && CountryMap.IsKnownTimeZone(tz) ? tz : null;

    /// <summary>Язык/локаль, которые Persona подставит для страны выхода.</summary>
    [JsonIgnore]
    public string? SuggestedLocale =>
        Info.Country is { } c && Profile.IsValidCountryCode(c) ? LocaleFor(c.Trim().ToUpperInvariant()) : null;

    private static string LocaleFor(string cc) => CountryMap.LocaleForCountry(cc) ?? CountryMap.FallbackLocale(cc);
}

/// <summary>Неудачная проверка. <see cref="Message"/> никогда не содержит пароль прокси.</summary>
/// <param name="Code">Вид ошибки прокси; null — отмена или ошибка уже после рукопожатия (сервисы IP не ответили).</param>
/// <param name="TriedTypes">Какие протоколы пробовали (для строки без явного типа — оба).</param>
public sealed record ProxyVerifyFailure(ProxyErrorKind? Code, string Message, string? Hint, IReadOnlyList<ProxyType> TriedTypes);

public enum ProxyCheckKind { Idle, Checking, Success, Failure }

public sealed record ProxyCheckState(ProxyCheckKind Kind, ProxyVerification? Verification = null, ProxyVerifyFailure? Failure = null)
{
    public static ProxyCheckState Idle { get; } = new(ProxyCheckKind.Idle);
    public static ProxyCheckState Checking { get; } = new(ProxyCheckKind.Checking);
    public static ProxyCheckState Ok(ProxyVerification v) => new(ProxyCheckKind.Success, Verification: v);
    public static ProxyCheckState Fail(ProxyVerifyFailure f) => new(ProxyCheckKind.Failure, Failure: f);
}

/// <summary>Результат проверки, привязанный к конкретным параметрам прокси (чтобы показывать «устарело» после правки полей).</summary>
public sealed record ProxyCheckRecord(ProxyCheckState State, string ConfigKey)
{
    /// <summary>
    /// Ключ на время жизни процесса (как Hasher в macOS-версии): HMAC-SHA256 пароля со случайным ключом процесса,
    /// поэтому ключ не раскрывает пароль даже словарным перебором, если попадёт в лог. Между запусками не совпадает.
    /// </summary>
    private static readonly byte[] ProcessKey = RandomNumberGenerator.GetBytes(32);

    /// <summary>«Socks5|host|port|user|hmac(пароль)». Пароль в открытом виде в ключ не попадает.</summary>
    public static string Key(ProxyConfig p)
    {
        var passHash = Convert.ToHexStringLower(HMACSHA256.HashData(ProcessKey, Encoding.UTF8.GetBytes(p.Password ?? "")));
        return $"{p.Type}|{(p.Host ?? "").Trim().ToLowerInvariant()}|{p.Port}|{(p.Username ?? "").Trim()}|{passHash}";
    }

    /// <summary>Проверка относится к текущим параметрам прокси.</summary>
    public bool Matches(ProxyConfig p) => ConfigKey == Key(p);
}

/// <summary>
/// Живая проверка прокси: рукопожатие (для строки без схемы — SOCKS5 и HTTP параллельно), затем IP/страна/город/пояс
/// и выход в IPv6 через временный встроенный локальный прокси. Пароль не пишется на диск и не попадает в сообщения.
/// </summary>
public static class ProxyVerifier
{
    /// <summary>Цель рукопожатия — тот же сервис, у которого потом спрашиваем IP.</summary>
    private static readonly ProxyTarget ProbeTarget = new("ipinfo.io", null, 443);

    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(8);
    private static readonly TimeSpan HandshakeTimeout = TimeSpan.FromSeconds(8);
    /// <summary>Общий предел на одного кандидата: DNS хоста прокси + попытки по всем его адресам + рукопожатие.</summary>
    private static readonly TimeSpan ProbeCap = TimeSpan.FromSeconds(30);

    private const string CancelledMessage = "Проверка отменена";

    /// <summary>
    /// Убирает пароль из текста: сам пароль, его URL-кодировки и base64 «логин:пароль» / «:пароль» (Proxy-Authorization).
    /// </summary>
    public static string RedactSecrets(string message, string? password, string? username)
    {
        if (string.IsNullOrEmpty(message) || string.IsNullOrEmpty(password)) return message ?? "";
        var s = message;
        var user = username ?? "";
        if (user.Length > 0)
            s = Replace(s, Convert.ToBase64String(Encoding.UTF8.GetBytes(user + ":" + password)));
        if (user.Length > 0 || Encoding.UTF8.GetByteCount(password) >= 2)
        {
            var colonB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(":" + password));
            if (colonB64.Length >= 6) s = Replace(s, colonB64);
        }
        var escaped = Uri.EscapeDataString(password);
        if (escaped != password) s = Replace(s, escaped);
        var alnumEscaped = PercentEncodeNonAlnum(password);
        if (alnumEscaped != password && alnumEscaped != escaped) s = Replace(s, alnumEscaped);
        return Replace(s, password);

        static string Replace(string text, string secret) =>
            secret.Length == 0 ? text : text.Replace(secret, "***", StringComparison.Ordinal);
    }

    /// <summary>Подсказка, что делать, по виду ошибки прокси (null — подсказки нет, достаточно сообщения).</summary>
    public static string? FriendlyHint(ProxyErrorKind? kind) => kind switch
    {
        ProxyErrorKind.ProxyAuth => "Проверьте логин/пароль прокси или whitelist IP у провайдера.",
        ProxyErrorKind.ProxyRefused => "Порт прокси закрыт — проверьте адрес и порт.",
        ProxyErrorKind.ProxyTimeout => "Прокси не отвечает — проверьте адрес, порт и активность прокси.",
        ProxyErrorKind.ProxyProtocol => "Неверный тип прокси — попробуйте переключить SOCKS5 ↔ HTTP.",
        ProxyErrorKind.ProxyHostDns => "Не удалось найти адрес хоста прокси.",
        ProxyErrorKind.NotAllowed => "Прокси запретил соединение с сервисом проверки — проверьте правила и тариф у провайдера.",
        ProxyErrorKind.TargetUnreachable or ProxyErrorKind.TargetRefused or ProxyErrorKind.TargetTimeout =>
            "Прокси принял подключение, но не смог выйти в интернет — проверьте, что прокси активен.",
        ProxyErrorKind.DnsFailed => "Прокси не смог найти адрес сервиса проверки — попробуйте ещё раз или другой прокси.",
        _ => null,
    };

    /// <summary>
    /// Полная проверка. Никогда не бросает исключений: либо <c>Ok</c>, либо <c>Error</c>.
    /// <paramref name="schemeExplicit"/> = false — тип не был указан в строке: пробуются оба протокола, предпочтение у
    /// <c>proxy.Type</c>, если ответили оба.
    /// </summary>
    public static async Task<(ProxyVerification? Ok, ProxyVerifyFailure? Error)> VerifyAsync(
        ProxyConfig proxy, string password, bool schemeExplicit, CancellationToken ct = default)
    {
        password ??= "";
        var host = (proxy?.Host ?? "").Trim();
        var user = (proxy?.Username ?? "").Trim();
        if (proxy is null || host.Length == 0 || proxy.Port is < 1 or > 65535)
        {
            return (null, new ProxyVerifyFailure(ProxyErrorKind.BadRequest, "Укажите корректный адрес и порт прокси (1–65535).",
                null, Array.Empty<ProxyType>()));
        }
        int port = proxy.Port;
        // Как и Tunnel: без логина пароль не отправляется.
        var upstreamPassword = user.Length > 0 ? password : "";

        var primary = proxy.Type;
        IReadOnlyList<ProxyType> candidates = schemeExplicit
            ? [primary]
            : [primary, primary == ProxyType.Socks5 ? ProxyType.Http : ProxyType.Socks5];

        // 1) Рукопожатие — параллельно для всех кандидатов, чтобы автоопределение типа не удваивало ожидание.
        var probes = await Task.WhenAll(candidates.Select(t =>
            Task.Run(() => ProbeAsync(t, host, port, user, upstreamPassword, ct), CancellationToken.None))).ConfigureAwait(false);

        Probe? working = null;
        foreach (var t in candidates)
        {
            var p = probes.First(x => x.Type == t);
            if (p.Succeeded) { working = p; break; }
        }

        if (working is not { } ok)
        {
            if (ct.IsCancellationRequested) return (null, Cancelled(candidates));

            // Ни один тип не подошёл: показываем самую содержательную ошибку (несовпадение протокола/таймаут — в последнюю очередь).
            Probe? best = null;
            foreach (var t in candidates)
            {
                var p = probes.First(x => x.Type == t);
                if (p.Cancelled) continue;
                if (best is { } b && Rank(p.Kind) <= Rank(b.Kind)) continue;
                best = p;
            }
            var (bestType, bestKind, bestMessage) = best is { } bb
                ? (bb.Type, bb.Kind, bb.Error ?? "прокси не ответил")
                : (primary, (ProxyErrorKind?)ProxyErrorKind.General, "прокси не ответил");
            var typeNote = candidates.Count > 1 ? $" (пробовали SOCKS5 и HTTP; лучший ответ — {bestType.Title()})" : "";
            var safe = Capitalize(RedactSecrets(bestMessage, password, user));
            return (null, new ProxyVerifyFailure(bestKind, safe + typeNote, FriendlyHint(bestKind), candidates));
        }

        if (ct.IsCancellationRequested) return (null, Cancelled(candidates));

        // 2) Выход: IP, страна, город, часовой пояс, провайдер + наличие IPv6 — через временный локальный прокси с рабочим типом.
        var workingType = ok.Type;
        var ms = ok.Ms;
        var srv = new LocalProxyServer(
            new UpstreamOptions(ToKind(workingType), host, port, user, upstreamPassword),
            new LocalProxyOptions
            {
                Ipv6Policy = Ipv6Policy.Allow,
                DnsResolveToken = null,
                StopGrace = TimeSpan.FromMilliseconds(500),
                UpstreamConnectTimeout = ConnectTimeout,
                UpstreamHandshakeTimeout = HandshakeTimeout,
            });
        try
        {
            srv.Start(0);
            var localPort = srv.Port;
            var infoTask = NetCheck.IpInfo(localPort, null, null, ct);
            var v6Task = SafeHasIPv6(localPort, ct);

            IPInfo info;
            try
            {
                info = await infoTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return (null, Cancelled(candidates));
            }
            catch (Exception e)
            {
                // v6Task сам ловит всё (SafeHasIPv6) — его можно не ждать: остановка сервера в finally его завершит.
                var safe = RedactSecrets(e.Message, password, user);
                return (null, new ProxyVerifyFailure(
                    null,
                    $"Прокси подключается ({workingType.Title()}, {ms} мс), но сервисы проверки IP через него не ответили: {safe}",
                    "Прокси может блокировать ipinfo.io / ipapi.co / ifconfig.co или не пускать HTTPS. Попробуйте ещё раз или другой прокси.",
                    candidates));
            }

            var hasV6 = await v6Task.ConfigureAwait(false);
            if (ct.IsCancellationRequested) return (null, Cancelled(candidates));
            return (new ProxyVerification(workingType, workingType != primary, ms, info, hasV6, DateTime.Now), null);
        }
        catch (SocketException e)
        {
            return (null, new ProxyVerifyFailure(null,
                $"Прокси подключается ({workingType.Title()}, {ms} мс), но не удалось открыть временный локальный порт для проверки IP: {e.SocketErrorCode}",
                null, candidates));
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return (null, Cancelled(candidates));
        }
        catch (Exception e)
        {
            return (null, new ProxyVerifyFailure(null,
                $"Прокси подключается ({workingType.Title()}, {ms} мс), но проверка IP не удалась: {RedactSecrets(e.Message, password, user)}",
                null, candidates));
        }
        finally
        {
            await srv.StopAsync().ConfigureAwait(false);
        }
    }

    // ---------- рукопожатие ----------

    private readonly record struct Probe(ProxyType Type, int Ms, ProxyErrorKind? Kind, string? Error, bool Cancelled)
    {
        public bool Succeeded => Error is null && !Cancelled;
    }

    /// <summary>Подключение к прокси + рукопожатие + CONNECT до ipinfo.io:443 (без TLS); сокет сразу закрывается. Не бросает.</summary>
    private static async Task<Probe> ProbeAsync(ProxyType type, string host, int port, string user, string password, CancellationToken ct)
    {
        var connector = new UpstreamConnector(
            new UpstreamOptions(ToKind(type), host, port, user, password),
            new LocalProxyOptions { UpstreamConnectTimeout = ConnectTimeout, UpstreamHandshakeTimeout = HandshakeTimeout });
        using var cap = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cap.CancelAfter(ProbeCap);
        var sw = Stopwatch.StartNew();
        try
        {
            var link = await connector.ConnectAsync(ProbeTarget, cap.Token).ConfigureAwait(false);
            sw.Stop();
            try { link.Socket.Dispose(); } catch { }
            return new Probe(type, Math.Max(1, (int)sw.ElapsedMilliseconds), null, null, false);
        }
        catch (ProxyException e)
        {
            return new Probe(type, 0, e.Kind, e.Message, false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return new Probe(type, 0, null, CancelledMessage, true);
        }
        catch (OperationCanceledException)
        {
            return new Probe(type, 0, ProxyErrorKind.ProxyTimeout,
                $"прокси {host}:{port} не ответил за {ProbeCap.TotalSeconds:0} с", false);
        }
        catch (Exception e)
        {
            return new Probe(type, 0, ProxyErrorKind.General, e.Message, false);
        }
    }

    /// <summary>Чем выше, тем содержательнее ошибка: auth/refused/DNS хоста важнее таймаута и несовпадения протокола.</summary>
    private static int Rank(ProxyErrorKind? kind) => kind switch
    {
        ProxyErrorKind.ProxyProtocol => 0,
        ProxyErrorKind.ProxyTimeout => 1,
        ProxyErrorKind.General or null => 2,
        _ => 3,
    };

    private static async Task<bool?> SafeHasIPv6(int port, CancellationToken ct)
    {
        try { return await NetCheck.HasIPv6(port, ct).ConfigureAwait(false); }
        catch { return null; }
    }

    private static ProxyVerifyFailure Cancelled(IReadOnlyList<ProxyType> tried) => new(null, CancelledMessage, null, tried);

    private static UpstreamKind ToKind(ProxyType t) => t == ProxyType.Socks5 ? UpstreamKind.Socks5 : UpstreamKind.Http;

    private static string Capitalize(string s) =>
        s.Length > 0 && char.IsLower(s[0]) ? char.ToUpperInvariant(s[0]) + s[1..] : s;

    /// <summary>Как Swift addingPercentEncoding(.alphanumerics): всё, кроме ASCII-букв и цифр, — %XX по байтам UTF-8.</summary>
    private static string PercentEncodeNonAlnum(string s)
    {
        var sb = new StringBuilder(s.Length * 3);
        foreach (var b in Encoding.UTF8.GetBytes(s))
        {
            if (b < 0x80 && char.IsAsciiLetterOrDigit((char)b)) sb.Append((char)b);
            else sb.Append('%').Append(b.ToString("X2", CultureInfo.InvariantCulture));
        }
        return sb.ToString();
    }
}

/// <summary>Подписи региона по-русски (не зависят от языка Windows).</summary>
public static class RegionText
{
    private static readonly Dictionary<string, string> LanguageNamesRu = new(StringComparer.OrdinalIgnoreCase)
    {
        ["en"] = "английский", ["de"] = "немецкий", ["fr"] = "французский", ["es"] = "испанский",
        ["it"] = "итальянский", ["pt"] = "португальский", ["nl"] = "нидерландский", ["sv"] = "шведский",
        ["nb"] = "норвежский букмол", ["nn"] = "нюнорск", ["no"] = "норвежский", ["da"] = "датский",
        ["fi"] = "финский", ["is"] = "исландский", ["pl"] = "польский", ["cs"] = "чешский",
        ["sk"] = "словацкий", ["hu"] = "венгерский", ["ro"] = "румынский", ["bg"] = "болгарский",
        ["el"] = "греческий", ["tr"] = "турецкий", ["uk"] = "украинский", ["ru"] = "русский",
        ["be"] = "белорусский", ["kk"] = "казахский", ["lt"] = "литовский", ["lv"] = "латышский",
        ["et"] = "эстонский", ["hr"] = "хорватский", ["sr"] = "сербский", ["sl"] = "словенский",
        ["bs"] = "боснийский", ["mk"] = "македонский", ["sq"] = "албанский", ["mt"] = "мальтийский",
        ["he"] = "иврит", ["ar"] = "арабский", ["fa"] = "персидский", ["ur"] = "урду",
        ["hi"] = "хинди", ["bn"] = "бенгальский", ["ja"] = "японский", ["ko"] = "корейский",
        ["zh"] = "китайский", ["th"] = "тайский", ["vi"] = "вьетнамский", ["id"] = "индонезийский",
        ["ms"] = "малайский", ["fil"] = "филиппинский", ["tl"] = "тагальский", ["ka"] = "грузинский",
        ["hy"] = "армянский", ["az"] = "азербайджанский", ["uz"] = "узбекский", ["ky"] = "киргизский",
        ["tg"] = "таджикский", ["tk"] = "туркменский", ["ga"] = "ирландский", ["cy"] = "валлийский",
        ["ca"] = "каталанский", ["eu"] = "баскский", ["gl"] = "галисийский", ["lb"] = "люксембургский",
        ["af"] = "африкаанс", ["sw"] = "суахили",
    };

    /// <summary>«DE» → «Германия». Не 2 буквы — null.</summary>
    public static string? Country(string? code) =>
        Profile.IsValidCountryCode(code) ? CountryMap.SafeCountryNameRu(code) : null;

    /// <summary>«Германия, Франкфурт» (или то, что известно).</summary>
    public static string? Place(string? countryCode, string? city)
    {
        var parts = new[] { Country(countryCode), city?.Trim() }.Where(s => !string.IsNullOrEmpty(s)).ToArray();
        return parts.Length == 0 ? null : string.Join(", ", parts);
    }

    /// <summary>«de-DE» → «немецкий (Германия)». Неизвестный язык — как есть (обрезанная строка).</summary>
    public static string? Language(string? locale)
    {
        var id = (locale ?? "").Trim();
        if (id.Length == 0) return null;
        var parts = id.Replace('_', '-').Split('-', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0) return id;
        var lang = parts[0];
        if (lang.Length is < 2 or > 3 || !lang.All(char.IsAsciiLetter)) return id;
        string? region = parts.Skip(1).FirstOrDefault(p => p.Length == 2 && p.All(char.IsAsciiLetter));

        string? langName = LanguageNamesRu.TryGetValue(lang, out var ru) ? ru : null;
        if (langName == null)
        {
            try
            {
                var ci = CultureInfo.GetCultureInfo(lang);
                var shown = ci.DisplayName;
                if (string.IsNullOrWhiteSpace(shown) || string.Equals(shown, lang, StringComparison.OrdinalIgnoreCase))
                    return id;
                langName = shown;
            }
            catch (CultureNotFoundException) { return id; }
            catch (ArgumentException) { return id; }
        }
        var regionName = region != null ? CountryMap.SafeCountryNameRu(region) : null;
        return string.IsNullOrEmpty(regionName) ? langName : $"{langName} ({regionName})";
    }

    /// <summary>«Europe/Berlin» → «UTC+01:00» (зимой), «America/New_York» → «UTC−05:00» (минус U+2212, как в macOS).</summary>
    public static string? UtcOffset(string? iana)
    {
        var zone = FindZone(iana);
        if (zone == null) return null;
        var off = zone.GetUtcOffset(DateTime.UtcNow);
        var sign = off < TimeSpan.Zero ? "−" : "+";
        var a = off.Duration();
        return $"UTC{sign}{(int)a.TotalHours:00}:{a.Minutes:00}";
    }

    /// <summary>Текущее время в поясе, «14:32».</summary>
    public static string? LocalTime(string? iana)
    {
        var zone = FindZone(iana);
        if (zone == null) return null;
        try
        {
            return TimeZoneInfo.ConvertTimeFromUtc(DateTime.UtcNow, zone).ToString("HH:mm", CultureInfo.InvariantCulture);
        }
        catch (ArgumentException) { return null; }
    }

    private static TimeZoneInfo? FindZone(string? iana)
    {
        var id = iana?.Trim();
        if (string.IsNullOrEmpty(id)) return null;
        if (id is "UTC" or "Etc/UTC" or "Etc/GMT" or "GMT") return TimeZoneInfo.Utc;
        try
        {
            if (TimeZoneInfo.TryConvertIanaIdToWindowsId(id, out var win)
                && TimeZoneInfo.TryFindSystemTimeZoneById(win, out var byWin))
                return byWin;
            return TimeZoneInfo.TryFindSystemTimeZoneById(id, out var direct) ? direct : null;
        }
        catch { return null; }
    }
}
