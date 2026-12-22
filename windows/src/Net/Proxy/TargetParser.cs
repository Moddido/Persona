using System;
using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Persona.Net.Proxy;

public static class TargetParser
{
    private static readonly IdnMapping Idn = new();

    /// <summary>Parses <c>host:port</c> or <c>[v6]:port</c>. Rejects userinfo, port 0 / &gt;65535, empty or overlong hosts.</summary>
    public static bool TryParseAuthority(ReadOnlySpan<char> s, out ProxyTarget target)
    {
        target = default;
        if (s.IsEmpty || s.IndexOf('@') >= 0) return false;
        if (s[0] == '[')
        {
            int close = s.IndexOf(']');
            if (close < 0) return false;
            var rest = s[(close + 1)..];
            if (rest.Length < 2 || rest[0] != ':' || !TryParsePort(rest[1..], out var p6)) return false;
            var inner = s[1..close];
            if (inner.IndexOf('%') >= 0 || !IPAddress.TryParse(inner, out var a6) || a6.AddressFamily != AddressFamily.InterNetworkV6)
                return false;
            target = new ProxyTarget(null, Normalize(a6), p6);
            return true;
        }
        int colon = s.LastIndexOf(':');
        if (colon <= 0) return false;
        var host = s[..colon];
        if (host.IndexOf(':') >= 0) return false;                // unbracketed IPv6
        if (!TryParsePort(s[(colon + 1)..], out var port)) return false;
        return TryMakeTarget(host, port, out target);
    }

    public static bool TryParsePort(ReadOnlySpan<char> s, out int port)
    {
        port = 0;
        if (s.IsEmpty || s.Length > 5) return false;
        foreach (var c in s)
        {
            if (c is < '0' or > '9') return false;
            port = port * 10 + (c - '0');
        }
        return port is >= 1 and <= 65535;
    }

    /// <summary>
    /// Host from a domain field (SOCKS ATYP 3, HTTP authority). IP literals become <see cref="ProxyTarget.Address"/>;
    /// names are IDN-encoded and lowercased.
    /// </summary>
    public static bool TryMakeTarget(ReadOnlySpan<char> host, int port, out ProxyTarget target)
    {
        target = default;
        if (port is < 1 or > 65535) return false;
        if (host.Length >= 2 && host[0] == '[' && host[^1] == ']') host = host[1..^1];
        if (host.IsEmpty || host.Length > 253 * 4) return false;

        if (host.IndexOf(':') >= 0)
        {
            if (host.IndexOf('%') >= 0 || !IPAddress.TryParse(host, out var v6) || v6.AddressFamily != AddressFamily.InterNetworkV6) return false;
            target = new ProxyTarget(null, Normalize(v6), port);
            return true;
        }
        if (IsDottedQuad(host) && IPAddress.TryParse(host, out var v4))
        {
            target = new ProxyTarget(null, v4, port);
            return true;
        }

        string name;
        bool ascii = true;
        foreach (var c in host) if (c > 0x7F) { ascii = false; break; }
        if (ascii) name = host.ToString();
        else
        {
            try { name = Idn.GetAscii(host.ToString()); }
            catch (ArgumentException) { return false; }
        }
        name = name.ToLowerInvariant();
        if (name.Length == 0 || name.Length > 253) return false;
        foreach (var c in name)
            if (!(c is >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '.' or '_')) return false;
        if (name[0] == '.' || name.Contains("..", StringComparison.Ordinal)) return false;
        target = new ProxyTarget(name, null, port);
        return true;
    }

    public static IPAddress Normalize(IPAddress a) => a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a;

    private static bool IsDottedQuad(ReadOnlySpan<char> s)
    {
        int parts = 0, digits = 0;
        foreach (var c in s)
        {
            if (c == '.')
            {
                if (digits == 0) return false;
                parts++; digits = 0;
            }
            else if (c is >= '0' and <= '9') { if (++digits > 3) return false; }
            else return false;
        }
        return digits > 0 && parts == 3;
    }
}
