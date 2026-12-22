using System;
using System.Collections.Generic;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Persona.Net.Proxy;

/// <summary>
/// HTTP proxy server side: CONNECT, absolute-form <c>http://</c> forwarding (one request per connection), and the
/// token-protected internal <c>GET /_persona_dns?host=…</c> endpoint.
/// </summary>
internal static class InboundHttp
{
    public static readonly byte[] ConnectEstablished = "HTTP/1.1 200 Connection established\r\n\r\n"u8.ToArray();
    public const string DnsPathPrefix = "/_persona_dns?";
    public const string DnsTokenHeader = "X-Persona-Dns-Token";
    private const int MaxHeaderLines = 100;

    public static byte[] ErrorResponse(int code, string reason, string kind) =>
        Encoding.ASCII.GetBytes($"HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\nConnection: close\r\nX-Persona-Error: {kind}\r\n\r\n");

    /// <summary>
    /// Reads and parses the request head. Returns null when the request was rejected (the error has been sent).
    /// For CONNECT the bytes after the head stay in <paramref name="hb"/>; for forwarding, <see cref="InboundRequest.Prelude"/>
    /// is the rewritten head and <paramref name="hb"/> keeps any body bytes already read.
    /// For <see cref="InboundKind.DnsResolve"/> the target is the (validated, lowercased) host name with port 0.
    /// <paramref name="dnsResolveToken"/> null or empty disables <c>/_persona_dns</c> (403).
    /// </summary>
    public static async Task<InboundRequest?> HandshakeAsync(Socket c, HandshakeBuffer hb, int maxHead, CancellationToken ct,
        string? dnsResolveToken = null)
    {
        int headLen;
        try { headLen = await hb.ReadHeadAsync(c, maxHead, ct).ConfigureAwait(false); }
        catch (HeadTooLargeException) { return await Fail(c, 431, "Request Header Fields Too Large", ct).ConfigureAwait(false); }

        var text = Encoding.Latin1.GetString(hb.Span[..(headLen - 4)]);
        var lines = text.Split("\r\n");
        if (lines.Length - 1 > MaxHeaderLines) return await Fail(c, 431, "Request Header Fields Too Large", ct).ConfigureAwait(false);

        var rl = lines[0].Split(' ');
        if (rl.Length != 3 || !IsToken(rl[0]) || rl[1].Length == 0 || rl[2].Length != 8
            || !rl[2].StartsWith("HTTP/1.", StringComparison.Ordinal) || rl[2][7] is not ('0' or '1'))
            return await Fail(c, 400, "Bad Request", ct).ConfigureAwait(false);
        string method = rl[0], uri = rl[1], version = rl[2];

        var headers = new List<(string Name, string Line)>(lines.Length);
        for (int i = 1; i < lines.Length; i++)
        {
            var l = lines[i];
            int colon = l.IndexOf(':');
            if (colon <= 0 || l[0] is ' ' or '\t' || !IsToken(l.AsSpan(0, colon)))
                return await Fail(c, 400, "Bad Request", ct).ConfigureAwait(false);
            headers.Add((l[..colon], l));
        }

        if (method == "CONNECT")
        {
            if (!TargetParser.TryParseAuthority(uri, out var t)) return await Fail(c, 400, "Bad Request", ct).ConfigureAwait(false);
            hb.Consume(headLen);
            return new InboundRequest(t, InboundKind.HttpConnect);
        }

        if (method == "GET" && uri.StartsWith(DnsPathPrefix, StringComparison.Ordinal))
        {
            // Authenticate first: an unauthenticated caller learns nothing about the query rules.
            if (!TokenMatches(headers, dnsResolveToken))
                return await Fail(c, 403, "Forbidden", ct, ProxyErrorKind.NotAllowed).ConfigureAwait(false);
            if (!TryParseDnsQuery(uri.AsSpan(DnsPathPrefix.Length), out var dnsHost))
                return await Fail(c, 400, "Bad Request", ct).ConfigureAwait(false);
            hb.Consume(headLen);
            return new InboundRequest(new ProxyTarget(dnsHost, null, 0), InboundKind.DnsResolve);
        }

        // Absolute-form http:// only. Split by hand: System.Uri would unescape/normalise the path.
        if (!uri.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) return await Fail(c, 400, "Bad Request", ct).ConfigureAwait(false);
        var rest = uri.AsSpan(7);
        int cut = rest.IndexOfAny('/', '?', '#');
        var authority = cut < 0 ? rest : rest[..cut];
        var path = cut < 0 ? "/" : rest[cut..].ToString();
        int hash = path.IndexOf('#');
        if (hash >= 0) path = path[..hash];
        if (path.Length == 0) path = "/";
        else if (path[0] == '?') path = "/" + path;

        bool hasPort = authority.Length > 0 && (authority[0] == '['
            ? authority.IndexOf("]:".AsSpan()) >= 0
            : authority.IndexOf(':') >= 0);
        var withPort = hasPort ? authority.ToString() : authority.ToString() + ":80";
        if (!TargetParser.TryParseAuthority(withPort, out var target)) return await Fail(c, 400, "Bad Request", ct).ConfigureAwait(false);

        // Hop-by-hop: Proxy-Connection, Proxy-Authorization, Keep-Alive, Connection and everything named in Connection.
        var drop = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "Proxy-Connection", "Proxy-Authorization", "Keep-Alive", "Connection" };
        bool hasHost = false, hasUpgrade = false;
        foreach (var (name, line) in headers)
        {
            if (name.Equals("Connection", StringComparison.OrdinalIgnoreCase))
                foreach (var tok in line[(name.Length + 1)..].Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
                    drop.Add(tok);
            else if (name.Equals("Host", StringComparison.OrdinalIgnoreCase)) hasHost = true;
            else if (name.Equals("Upgrade", StringComparison.OrdinalIgnoreCase)) hasUpgrade = true;
        }
        drop.Remove("Upgrade");
        drop.Remove("Host");

        var sb = new StringBuilder(headLen + 64);
        sb.Append(method).Append(' ').Append(path).Append(' ').Append(version).Append("\r\n");     // HTTP/1.0 stays 1.0
        if (!hasHost) sb.Append("Host: ").Append(authority).Append("\r\n");
        foreach (var (name, line) in headers)
            if (!drop.Contains(name)) sb.Append(line).Append("\r\n");
        sb.Append(hasUpgrade ? "Connection: Upgrade\r\n\r\n" : "Connection: close\r\n\r\n");

        hb.Consume(headLen);
        return new InboundRequest(target, InboundKind.HttpForward, Encoding.Latin1.GetBytes(sb.ToString()));
    }

    private static async Task<InboundRequest?> Fail(Socket c, int code, string reason, CancellationToken ct,
        ProxyErrorKind kind = ProxyErrorKind.BadRequest)
    {
        await c.SendAllAsync(ErrorResponse(code, reason, kind.ToString()), ct).ConfigureAwait(false);
        return null;
    }

    /// <summary>Exactly one <c>X-Persona-Dns-Token</c> header, equal to the configured token (constant-time).</summary>
    private static bool TokenMatches(List<(string Name, string Line)> headers, string? expected)
    {
        if (string.IsNullOrEmpty(expected)) return false;
        string? value = null;
        foreach (var (name, line) in headers)
        {
            if (!name.Equals(DnsTokenHeader, StringComparison.OrdinalIgnoreCase)) continue;
            if (value != null) return false;                                     // duplicate header: ambiguous
            value = line[(name.Length + 1)..].Trim(' ', '\t');
        }
        if (value == null) return false;
        return CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(value), Encoding.UTF8.GetBytes(expected));
    }

    /// <summary>
    /// The query must be exactly <c>host=&lt;name&gt;</c>: ASCII letters, digits, '-' and '.', one trailing dot allowed,
    /// 1..253 characters, labels 1..63. No percent-decoding, no other parameters.
    /// </summary>
    internal static bool TryParseDnsQuery(ReadOnlySpan<char> query, out string host)
    {
        host = "";
        if (!query.StartsWith("host=", StringComparison.Ordinal)) return false;
        var name = query[5..];
        if (name.Length > 0 && name[^1] == '.') name = name[..^1];
        if (name.Length is < 1 or > 253) return false;
        int label = 0;
        foreach (var ch in name)
        {
            if (ch == '.')
            {
                if (label == 0) return false;                                     // leading dot or ".."
                label = 0;
            }
            else if (ch is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '-')
            {
                if (++label > 63) return false;
            }
            else return false;                                                    // '&', '%', '#', '=', anything else
        }
        if (label == 0) return false;
        var normalized = name.ToString().ToLowerInvariant();
        if (normalized == "localhost" || normalized.EndsWith(".localhost", StringComparison.Ordinal))
        {
            host = normalized;
            return true;
        }
        if (!normalized.Contains('.') ||
            normalized.EndsWith(".local", StringComparison.Ordinal) ||
            normalized.EndsWith(".internal", StringComparison.Ordinal) ||
            normalized.EndsWith(".lan", StringComparison.Ordinal) ||
            normalized.EndsWith(".home.arpa", StringComparison.Ordinal) ||
            normalized.EndsWith(".localdomain", StringComparison.Ordinal))
            return false;
        host = normalized;
        return true;
    }

    private static bool IsToken(ReadOnlySpan<char> s)
    {
        if (s.IsEmpty) return false;
        foreach (var ch in s)
            if (!(ch is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9'
                  or '!' or '#' or '$' or '%' or '&' or '\'' or '*' or '+' or '-' or '.' or '^' or '_' or '`' or '|' or '~'))
                return false;
        return true;
    }
}
