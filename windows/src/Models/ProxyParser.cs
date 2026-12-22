using System.Globalization;
using System.Net;

namespace Persona.Models;

public sealed record ParsedProxy(ProxyType? Type, string Host, int Port, string Username, string Password);

/// <summary>
/// Разбирает строки вида:
///   scheme://user:pass@host:port
///   scheme://host:port:user:pass
///   host:port:user:pass
///   user:pass@host:port
///   host:port
/// </summary>
public static class ProxyStringParser
{
    public static ParsedProxy? Parse(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var s = raw.Trim();

        ProxyType? type = null;
        var schemeEnd = s.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd >= 0)
        {
            var scheme = s[..schemeEnd].ToLowerInvariant();
            type = scheme switch
            {
                "socks5" or "socks5h" or "socks" => ProxyType.Socks5,
                "http" => ProxyType.Http,
                _ => (ProxyType?)null,
            };
            if (type is null) return null;
            s = s[(schemeEnd + 3)..];
        }
        if (s.EndsWith('/')) s = s[..^1];
        if (s.Length == 0) return null;

        var parts = s.Split(':');

        // [user[:pass]@]host:port — проверяем первым при наличии '@', кроме очевидного host:port:user:pass
        // (IP в parts[0] или валидный хост с точкой и плохим dotless-хвостом после '@' вроде Pa@ss:9999).
        var at = s.LastIndexOf('@');
        if (at >= 0)
        {
            var cred = s[..at];
            var hp = s[(at + 1)..];
            var hpParsed = SplitHostPort(hp);
            var badAtHost = hpParsed is null || (!hpParsed.Value.Host.Contains('.') && !hpParsed.Value.Host.Contains(':'));
            bool looksLikeFourPart = parts.Length >= 4 && IsValidHost(parts[0]) && TryParsePort(parts[1], out _) &&
                (IPAddress.TryParse(parts[0], out _) || (badAtHost && parts[0].Contains('.')));
            if (!looksLikeFourPart && hpParsed is not null)
            {
                var (host, port) = hpParsed.Value;
                string user = cred, pass = "";
                var c = cred.IndexOf(':');
                if (c >= 0) { user = cred[..c]; pass = cred[(c + 1)..]; }
                return new ParsedProxy(type, host, port, Unescape(user), Unescape(pass));
            }
        }

        // [ipv6]:port:user:pass
        if (s.StartsWith('['))
        {
            var close = s.IndexOf(']');
            if (close > 1 && close + 1 < s.Length && s[close + 1] == ':')
            {
                var host = s[1..close];
                var rest = s[(close + 2)..].Split(':');
                if (rest.Length >= 3 && IsValidHost(host, bracketed: true) && TryParsePort(rest[0], out var bp))
                    return new ParsedProxy(type, host, bp, rest[1], string.Join(":", rest[2..]));
            }
        }

        // host:port:user:pass (пароль может содержать ':' и '@')
        if (parts.Length >= 4 && IsValidHost(parts[0]) && TryParsePort(parts[1], out var p4))
        {
            return new ParsedProxy(type, parts[0], p4, parts[2], string.Join(":", parts[3..]));
        }

        var plain = SplitHostPort(s);
        if (plain is null) return null;
        return new ParsedProxy(type, plain.Value.Host, plain.Value.Port, "", "");
    }

    private static string Unescape(string s)
    {
        try { return Uri.UnescapeDataString(s); } catch { return s; }
    }

    private static bool TryParsePort(string s, out int port) =>
        int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out port) && port is >= 1 and <= 65535;

    private static bool IsValidHost(string host, bool bracketed = false)
    {
        if (string.IsNullOrEmpty(host)) return false;
        foreach (var ch in host)
        {
            if (char.IsWhiteSpace(ch) || char.IsControl(ch)) return false;
            if (ch is '/' or '@' or '[' or ']') return false;
            if (!bracketed && ch == ':') return false;
        }
        return true;
    }

    private static (string Host, int Port)? SplitHostPort(string s)
    {
        var c = s.LastIndexOf(':');
        if (c <= 0) return null;
        if (!TryParsePort(s[(c + 1)..], out var port)) return null;
        var rawHost = s[..c];
        bool bracketed = false;
        string host;
        if (rawHost.StartsWith('['))
        {
            if (!rawHost.EndsWith(']') || rawHost.Length <= 2) return null;
            host = rawHost[1..^1];
            bracketed = true;
        }
        else
        {
            host = rawHost;
        }
        if (!IsValidHost(host, bracketed)) return null;
        return (host, port);
    }
}
