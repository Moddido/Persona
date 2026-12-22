using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using Persona.Models;

namespace Persona.Net;

public sealed class IPInfo
{
    [JsonPropertyName("ip")] public string? Ip { get; set; }
    [JsonPropertyName("city")] public string? City { get; set; }
    [JsonPropertyName("region")] public string? Region { get; set; }
    [JsonPropertyName("country")] public string? Country { get; set; }
    [JsonPropertyName("timezone")] public string? Timezone { get; set; }
    [JsonPropertyName("org")] public string? Org { get; set; }
    [JsonIgnore] public int? LatencyMs { get; set; }
    [JsonIgnore] public string? Source { get; set; }
}

internal sealed class IpApiCoResponse
{
    [JsonPropertyName("ip")] public string? Ip { get; set; }
    [JsonPropertyName("city")] public string? City { get; set; }
    [JsonPropertyName("region")] public string? Region { get; set; }
    [JsonPropertyName("country_code")] public string? CountryCode { get; set; }
    [JsonPropertyName("timezone")] public string? Timezone { get; set; }
    [JsonPropertyName("org")] public string? Org { get; set; }
    [JsonPropertyName("error")] public bool? Error { get; set; }
    [JsonPropertyName("reason")] public string? Reason { get; set; }
}

internal sealed class IfConfigCoResponse
{
    [JsonPropertyName("ip")] public string? Ip { get; set; }
    [JsonPropertyName("city")] public string? City { get; set; }
    [JsonPropertyName("region_name")] public string? RegionName { get; set; }
    [JsonPropertyName("country_iso")] public string? CountryIso { get; set; }
    [JsonPropertyName("time_zone")] public string? TimeZone { get; set; }
    [JsonPropertyName("asn_org")] public string? AsnOrg { get; set; }
}

public sealed class PersonaException(string message) : Exception(message);

/// <summary>Все запросы Persona идут ТОЛЬКО через локальный порт sing-box профиля (HTTP-прокси).</summary>
public static class NetCheck
{
    public static HttpClient Client(int port, int timeoutSeconds = 15)
    {
        var handler = new SocketsHttpHandler
        {
            Proxy = new WebProxy($"http://127.0.0.1:{port}") { BypassProxyOnLocal = false },
            UseProxy = true,
            UseCookies = false,
            ConnectTimeout = TimeSpan.FromSeconds(timeoutSeconds),
        };
        var c = new HttpClient(handler, disposeHandler: true) { Timeout = TimeSpan.FromSeconds(timeoutSeconds + 5) };
        c.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0");
        return c;
    }

    /// <summary>Проверка связности и задержки (RTT, мс) через локальный порт.</summary>
    public static async Task<int> HealthLatency(int port, CancellationToken ct = default)
    {
        using var c = Client(port, 10);
        var urls = new[]
        {
            "https://www.gstatic.com/generate_204",
            "https://cp.cloudflare.com/generate_204",
        };
        Exception last = new PersonaException("неожиданный ответ health-check");
        foreach (var raw in urls)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                var sw = Stopwatch.StartNew();
                using var r = await c.GetAsync(raw, ct);
                if (r.StatusCode != HttpStatusCode.NoContent)
                    throw new PersonaException($"неожиданный ответ health-check (HTTP {(int)r.StatusCode})");
                sw.Stop();
                return Math.Max(1, (int)sw.ElapsedMilliseconds);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception e) { last = e; }
        }
        throw last;
    }

    /// <summary>GET https://www.gstatic.com/generate_204 (с фолбэком на Cloudflare) через локальный порт.</summary>
    public static async Task Health(int port, CancellationToken ct = default) => _ = await HealthLatency(port, ct);

    /// <summary>
    /// Есть ли у прокси выход в IPv6: api6.ipify.org доступен только по IPv6 (имя резолвит сам прокси).
    /// Возвращает true (есть IPv6), false (прокси не поддерживает IPv6) или null (таймаут/неопределённая ошибка).
    /// </summary>
    public static async Task<bool?> HasIPv6(int port, CancellationToken ct = default)
    {
        try
        {
            using var c = Client(port, 8);
            using var r = await c.GetAsync("https://api6.ipify.org", ct);
            if (r.IsSuccessStatusCode)
            {
                var s = (await r.Content.ReadAsStringAsync(ct)).Trim();
                if (s.Length == 0) return null;
                return s.Contains(':');
            }
            if (r.StatusCode is HttpStatusCode.BadGateway
                or HttpStatusCode.ServiceUnavailable
                or HttpStatusCode.GatewayTimeout
                or HttpStatusCode.Forbidden)
            {
                return false;
            }
            return null;
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        catch (HttpRequestException ex)
        {
            if (ct.IsCancellationRequested || IsIndeterminate(ex)) return null;
            if (ex.HttpRequestError is HttpRequestError.ProxyTunnelError
                or HttpRequestError.NameResolutionError
                or HttpRequestError.ConnectionError
                or HttpRequestError.ResponseEnded
                || ex.StatusCode is HttpStatusCode.BadGateway
                    or HttpStatusCode.ServiceUnavailable
                    or HttpStatusCode.GatewayTimeout
                    or HttpStatusCode.Forbidden)
            {
                return false;
            }
            return null;
        }
        catch
        {
            return null;
        }
    }

    private static bool IsIndeterminate(Exception ex)
    {
        for (Exception? cur = ex; cur != null; cur = cur.InnerException)
        {
            if (cur is OperationCanceledException or TimeoutException) return true;
            if (cur is SocketException { SocketErrorCode: SocketError.TimedOut or SocketError.ConnectionRefused }) return true;
        }
        return false;
    }

    private static async Task<(T Data, int LatencyMs)> FetchJson<T>(HttpClient client, string url, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.Accept.ParseAdd("application/json");
        using var r = await client.SendAsync(req, ct);
        if (r.StatusCode != HttpStatusCode.OK)
        {
            var host = new Uri(url).Host;
            throw new PersonaException($"{host} вернул ошибку (HTTP {(int)r.StatusCode})");
        }
        var text = await r.Content.ReadAsStringAsync(ct);
        sw.Stop();
        var obj = JsonSerializer.Deserialize<T>(text) ?? throw new PersonaException($"{new Uri(url).Host}: пустой ответ");
        return (obj, Math.Max(1, (int)sw.ElapsedMilliseconds));
    }

    public static async Task<IPInfo> IpInfo(int port, string? preferredSource = null, ISet<string>? excludingSources = null, CancellationToken ct = default)
    {
        using var c = Client(port);
        var order = new List<string> { "ipinfo.io", "ipapi.co", "ifconfig.co" };
        if (!string.IsNullOrEmpty(preferredSource) && order.Remove(preferredSource))
            order.Insert(0, preferredSource);
        if (excludingSources != null)
            order.RemoveAll(excludingSources.Contains);

        var errors = new List<string>();
        foreach (var provider in order)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                switch (provider)
                {
                    case "ipinfo.io":
                    {
                        var (info, ms) = await FetchJson<IPInfo>(c, "https://ipinfo.io/json", ct);
                        if (string.IsNullOrWhiteSpace(info.Ip)) throw new PersonaException("ipinfo.io: пустой IP");
                        if (!Profile.IsValidCountryCode(info.Country)) throw new PersonaException("ipinfo.io: нет страны IP");
                        info.Country = info.Country!.Trim().ToUpperInvariant();
                        info.LatencyMs = ms;
                        info.Source = "ipinfo.io";
                        return info;
                    }
                    case "ipapi.co":
                    {
                        var (raw, ms) = await FetchJson<IpApiCoResponse>(c, "https://ipapi.co/json/", ct);
                        if (raw.Error == true) throw new PersonaException($"ipapi.co: {raw.Reason ?? "ошибка"}");
                        if (string.IsNullOrWhiteSpace(raw.Ip) || !Profile.IsValidCountryCode(raw.CountryCode))
                            throw new PersonaException("ipapi.co: неполный ответ");
                        return new IPInfo
                        {
                            Ip = raw.Ip,
                            City = raw.City,
                            Region = raw.Region,
                            Country = raw.CountryCode!.Trim().ToUpperInvariant(),
                            Timezone = raw.Timezone,
                            Org = raw.Org,
                            LatencyMs = ms,
                            Source = "ipapi.co",
                        };
                    }
                    case "ifconfig.co":
                    {
                        var (raw, ms) = await FetchJson<IfConfigCoResponse>(c, "https://ifconfig.co/json", ct);
                        if (string.IsNullOrWhiteSpace(raw.Ip) || !Profile.IsValidCountryCode(raw.CountryIso))
                            throw new PersonaException("ifconfig.co: неполный ответ");
                        return new IPInfo
                        {
                            Ip = raw.Ip,
                            City = raw.City,
                            Region = raw.RegionName,
                            Country = raw.CountryIso!.Trim().ToUpperInvariant(),
                            Timezone = raw.TimeZone,
                            Org = raw.AsnOrg,
                            LatencyMs = ms,
                            Source = "ifconfig.co",
                        };
                    }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception e) { errors.Add(e.InnerException?.Message ?? e.Message); }
        }
        throw new PersonaException(errors.Count > 0 ? string.Join("; ", errors) : "не удалось определить IP прокси");
    }

    public static Task<IPInfo> IpInfo(int port) => IpInfo(port, null, null, default);

    public static Task<IPInfo> IpInfo(int port, CancellationToken ct) => IpInfo(port, null, null, ct);
}

public sealed class IPCheckResult
{
    public IPInfo? Info { get; init; }
    public string? Error { get; init; }
    public DateTime Date { get; init; } = DateTime.Now;
    public List<string> Warnings { get; init; } = new();

    public static IPCheckResult Evaluate(IPInfo info, Profile profile)
    {
        var w = new List<string>();
        if (info.Timezone is { } tz && tz != profile.Timezone)
        {
            var a = Offset(tz);
            var b = Offset(profile.Timezone);
            w.Add(a != b
                ? $"Таймзона профиля ({profile.Timezone}) не совпадает с таймзоной IP ({tz}) — отличается смещение UTC."
                : $"Таймзона профиля ({profile.Timezone}) называется иначе, чем у IP ({tz}), но смещение совпадает.");
        }
        if (info.Country is { } c && CountryMap.RegionOfLocale(profile.Locale) is { } region && region != c.ToUpperInvariant())
        {
            var rec = CountryMap.LocaleForCountry(c) is { } l ? $" Рекомендуется {l}." : "";
            w.Add($"Язык/локаль профиля ({profile.Locale}) не соответствует стране IP ({c}).{rec}");
        }
        return new IPCheckResult { Info = info, Warnings = w };
    }

    private static TimeSpan? Offset(string iana)
    {
        try { return TimeZoneInfo.FindSystemTimeZoneById(iana).GetUtcOffset(DateTime.UtcNow); }
        catch { return null; }
    }
}
