using System;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Persona.Net.Proxy;

/// <summary>A tunnel through the upstream proxy. <see cref="Leftover"/> holds bytes the upstream sent right after its reply.</summary>
public sealed record UpstreamLink(Socket Socket, byte[]? Leftover);

/// <summary>
/// Opens tunnels through the upstream proxy over a raw <see cref="Socket"/> (never HttpClient, so HTTP_PROXY and the
/// system proxy can't interfere). Only the proxy's own hostname is ever resolved locally.
/// </summary>
public sealed class UpstreamConnector
{
    private static readonly TimeSpan DnsCacheTtl = TimeSpan.FromMinutes(5);

    private readonly UpstreamOptions _up;
    private readonly LocalProxyOptions _o;
    private readonly byte[] _user, _pass;
    private volatile DnsEntry? _dns;

    private sealed record DnsEntry(IPAddress[] Addresses, DateTime ExpiresUtc);

    public UpstreamConnector(UpstreamOptions upstream, LocalProxyOptions options)
    {
        _up = upstream;
        _o = options;
        _user = Encoding.UTF8.GetBytes(upstream.Username ?? "");
        _pass = Encoding.UTF8.GetBytes(upstream.Password ?? "");
    }

    private bool HasAuth => _user.Length > 0;

    public async Task<UpstreamLink> ConnectAsync(ProxyTarget target, CancellationToken ct)
    {
        if (_up.Kind == UpstreamKind.Socks5 && HasAuth && (_user.Length > 255 || _pass.Length > 255))
            throw new ProxyException(ProxyErrorKind.ProxyAuth, "логин или пароль длиннее 255 байт (предел SOCKS5)");

        var sock = await ConnectTcpAsync(ct).ConfigureAwait(false);
        try
        {
            using var hcts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            hcts.CancelAfter(_o.UpstreamHandshakeTimeout);
            try
            {
                var left = _up.Kind == UpstreamKind.Socks5
                    ? await Socks5Async(sock, target, hcts.Token).ConfigureAwait(false)
                    : await HttpConnectAsync(sock, target, hcts.Token).ConfigureAwait(false);
                return new UpstreamLink(sock, left);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                throw new ProxyException(ProxyErrorKind.ProxyTimeout,
                    $"прокси {_up.Host}:{_up.Port} не ответил на рукопожатие за {_o.UpstreamHandshakeTimeout.TotalSeconds:0.#} с");
            }
            catch (HandshakeEofException)
            {
                throw new ProxyException(ProxyErrorKind.ProxyProtocol, "прокси закрыл соединение во время рукопожатия");
            }
            catch (SocketException e) when (e.SocketErrorCode is SocketError.ConnectionReset or SocketError.ConnectionAborted)
            {
                throw new ProxyException(ProxyErrorKind.ProxyProtocol, "прокси сбросил соединение во время рукопожатия");
            }
        }
        catch
        {
            sock.Dispose();
            throw;
        }
    }

    // ---------- TCP ----------

    private async Task<Socket> ConnectTcpAsync(CancellationToken ct)
    {
        var addrs = await ResolveProxyHostAsync(ct).ConfigureAwait(false);
        ProxyException? last = null;
        foreach (var a in addrs)
        {
            ct.ThrowIfCancellationRequested();
            var s = new Socket(a.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(_o.UpstreamConnectTimeout);
            try
            {
                await s.ConnectAsync(new IPEndPoint(a, _up.Port), cts.Token).ConfigureAwait(false);
                SocketUtil.ConfigureKeepAlive(s);
                return s;
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                s.Dispose();
                last = new ProxyException(ProxyErrorKind.ProxyTimeout,
                    $"прокси {_up.Host}:{_up.Port} не ответил за {_o.UpstreamConnectTimeout.TotalSeconds:0.#} с");
            }
            catch (SocketException e)
            {
                s.Dispose();
                last = e.SocketErrorCode == SocketError.ConnectionRefused
                    ? new ProxyException(ProxyErrorKind.ProxyRefused, $"прокси {_up.Host}:{_up.Port} отказал в соединении (порт закрыт)")
                    : new ProxyException(ProxyErrorKind.ProxyTimeout, $"прокси {_up.Host}:{_up.Port} недоступен ({e.SocketErrorCode})");
            }
            catch
            {
                s.Dispose();
                throw;
            }
        }
        _dns = null;     // invalidate on failure
        throw last ?? new ProxyException(ProxyErrorKind.ProxyHostDns, $"не найден адрес прокси {_up.Host}");
    }

    private async Task<IPAddress[]> ResolveProxyHostAsync(CancellationToken ct)
    {
        var host = _up.Host.Trim();
        if (host.StartsWith('[') && host.EndsWith(']')) host = host[1..^1];
        if (IPAddress.TryParse(host, out var ip)) return [TargetParser.Normalize(ip)];
        var cached = _dns;
        if (cached != null && cached.ExpiresUtc > DateTime.UtcNow) return cached.Addresses;
        IPAddress[] all;
        try { all = await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false); }
        catch (SocketException e)
        {
            throw new ProxyException(ProxyErrorKind.ProxyHostDns, $"не найден адрес прокси {host} ({e.SocketErrorCode})");
        }
        catch (ArgumentException)
        {
            throw new ProxyException(ProxyErrorKind.ProxyHostDns, $"некорректный адрес прокси {host}");
        }
        var ordered = all
            .Where(a => a.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
            .Select(TargetParser.Normalize)
            .OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1)
            .ToArray();
        if (ordered.Length == 0) throw new ProxyException(ProxyErrorKind.ProxyHostDns, $"не найден адрес прокси {host}");
        _dns = new DnsEntry(ordered, DateTime.UtcNow + DnsCacheTtl);
        return ordered;
    }

    // ---------- SOCKS5 (RFC 1928 / RFC 1929) ----------

    private async Task<byte[]?> Socks5Async(Socket s, ProxyTarget target, CancellationToken ct)
    {
        using var hb = new HandshakeBuffer(_o.Pool, 512);
        byte[] greeting = HasAuth ? [0x05, 0x02, 0x00, 0x02] : [0x05, 0x01, 0x00];
        await s.SendAllAsync(greeting, ct).ConfigureAwait(false);

        await hb.ReadAtLeastAsync(s, 2, ct).ConfigureAwait(false);
        if (hb[0] != 0x05)
            throw new ProxyException(ProxyErrorKind.ProxyProtocol, hb[0] == (byte)'H'
                ? "прокси ответил по HTTP: это HTTP-прокси, а не SOCKS5"
                : "неожиданный ответ прокси: это не SOCKS5");
        byte method = hb[1];
        hb.Consume(2);
        if (method == 0xFF)
            throw new ProxyException(ProxyErrorKind.ProxyAuth, HasAuth
                ? "прокси не принял способы аутентификации"
                : "прокси требует логин/пароль");
        if (method == 0x02)
        {
            if (!HasAuth) throw new ProxyException(ProxyErrorKind.ProxyAuth, "прокси требует логин/пароль");
            var auth = new byte[3 + _user.Length + _pass.Length];
            auth[0] = 0x01;
            auth[1] = (byte)_user.Length;
            _user.CopyTo(auth, 2);
            auth[2 + _user.Length] = (byte)_pass.Length;
            _pass.CopyTo(auth, 3 + _user.Length);
            await s.SendAllAsync(auth, ct).ConfigureAwait(false);
            Array.Clear(auth);
            await hb.ReadAtLeastAsync(s, 2, ct).ConfigureAwait(false);
            byte ver = hb[0], status = hb[1];
            hb.Consume(2);
            if (ver is not (0x01 or 0x05)) throw new ProxyException(ProxyErrorKind.ProxyProtocol, "неожиданный ответ прокси на логин/пароль");
            if (status != 0) throw new ProxyException(ProxyErrorKind.ProxyAuth, "прокси отклонил логин/пароль");
        }
        else if (method != 0x00)
        {
            throw new ProxyException(ProxyErrorKind.ProxyProtocol, $"прокси выбрал неподдерживаемый метод 0x{method:X2}");
        }

        await s.SendAllAsync(BuildSocksRequest(target), ct).ConfigureAwait(false);

        await hb.ReadAtLeastAsync(s, 4, ct).ConfigureAwait(false);
        if (hb[0] != 0x05) throw new ProxyException(ProxyErrorKind.ProxyProtocol, "неожиданный ответ прокси на CONNECT");
        byte rep = hb[1], atyp = hb[3];
        if (rep != 0)
        {
            var (kind, what) = rep switch
            {
                0x02 => (ProxyErrorKind.NotAllowed, "запрещено правилами прокси"),
                0x03 => (ProxyErrorKind.TargetUnreachable, "сеть недоступна"),
                0x04 => (ProxyErrorKind.TargetUnreachable, "узел недоступен"),
                0x05 => (ProxyErrorKind.TargetRefused, "соединение отклонено"),
                0x06 => (ProxyErrorKind.TargetTimeout, "истёк TTL"),
                _ => (ProxyErrorKind.General, "ошибка прокси"),
            };
            throw new ProxyException(kind, $"SOCKS5 REP {rep}: {what} ({target})");
        }
        // Consume BND.ADDR + BND.PORT completely: ATYP 3 is legal in replies.
        int addrLen;
        switch (atyp)
        {
            case 0x01: addrLen = 4; break;
            case 0x04: addrLen = 16; break;
            case 0x03:
                await hb.ReadAtLeastAsync(s, 5, ct).ConfigureAwait(false);
                addrLen = 1 + hb[4];
                break;
            default: throw new ProxyException(ProxyErrorKind.ProxyProtocol, $"прокси вернул неизвестный ATYP {atyp}");
        }
        int total = 4 + addrLen + 2;
        await hb.ReadAtLeastAsync(s, total, ct).ConfigureAwait(false);
        hb.Consume(total);
        return hb.TakeLeftover();
    }

    internal static byte[] BuildSocksRequest(ProxyTarget t)
    {
        byte[] req;
        int pos;
        if (t.Host != null)
        {
            var name = Encoding.ASCII.GetBytes(t.Host);
            if (name.Length is 0 or > 255) throw new ProxyException(ProxyErrorKind.BadRequest, "слишком длинное имя хоста");
            req = new byte[4 + 1 + name.Length + 2];
            req[3] = 0x03;
            req[4] = (byte)name.Length;
            name.CopyTo(req, 5);
            pos = 5 + name.Length;
        }
        else
        {
            var a = t.Address!.GetAddressBytes();
            req = new byte[4 + a.Length + 2];
            req[3] = a.Length == 4 ? (byte)0x01 : (byte)0x04;
            a.CopyTo(req, 4);
            pos = 4 + a.Length;
        }
        req[0] = 0x05; req[1] = 0x01; req[2] = 0x00;
        req[pos] = (byte)(t.Port >> 8);
        req[pos + 1] = (byte)t.Port;
        return req;
    }

    // ---------- HTTP CONNECT ----------

    private async Task<byte[]?> HttpConnectAsync(Socket s, ProxyTarget target, CancellationToken ct)
    {
        var authority = target.ToString();
        var sb = new StringBuilder(160);
        sb.Append("CONNECT ").Append(authority).Append(" HTTP/1.1\r\n");
        sb.Append("Host: ").Append(authority).Append("\r\n");
        if (HasAuth)
        {
            var cred = new byte[_user.Length + 1 + _pass.Length];
            _user.CopyTo(cred, 0);
            cred[_user.Length] = (byte)':';
            _pass.CopyTo(cred, _user.Length + 1);
            sb.Append("Proxy-Authorization: Basic ").Append(Convert.ToBase64String(cred)).Append("\r\n");
            Array.Clear(cred);
        }
        sb.Append("Proxy-Connection: Keep-Alive\r\n\r\n");
        var head = Encoding.ASCII.GetBytes(sb.ToString());
        sb.Clear();
        await s.SendAllAsync(head, ct).ConfigureAwait(false);
        Array.Clear(head);

        using var hb = new HandshakeBuffer(_o.Pool, 1024);
        // Fail fast on a non-HTTP answer (e.g. a SOCKS5 server replying 05 xx) instead of waiting for \r\n\r\n.
        const int prefixLen = 7;       // "HTTP/1."
        while (true)
        {
            int n = Math.Min(hb.Count, prefixLen);
            if (!hb.Span[..n].SequenceEqual("HTTP/1."u8[..n]))
                throw new ProxyException(ProxyErrorKind.ProxyProtocol, hb[0] == 0x05
                    ? "прокси ответил по SOCKS5: это SOCKS5-прокси, а не HTTP"
                    : "неожиданный ответ прокси: это не HTTP-прокси");
            if (n == prefixLen) break;
            await hb.ReadAtLeastAsync(s, n + 1, ct).ConfigureAwait(false);
        }
        int headLen;
        try { headLen = await hb.ReadHeadAsync(s, 16 * 1024, ct).ConfigureAwait(false); }
        catch (HeadTooLargeException) { throw new ProxyException(ProxyErrorKind.ProxyProtocol, "слишком длинный ответ прокси на CONNECT"); }

        var text = Encoding.Latin1.GetString(hb.Span[..headLen]);
        int eol = text.IndexOf("\r\n", StringComparison.Ordinal);
        var statusLine = text[..eol];
        var parts = statusLine.Split(' ', 3);
        if (parts.Length < 2 || parts[1].Length != 3 || !int.TryParse(parts[1], out var code))
            throw new ProxyException(ProxyErrorKind.ProxyProtocol, "некорректная строка статуса от прокси");
        if (code is >= 200 and < 300)
        {
            hb.Consume(headLen);
            return hb.TakeLeftover();
        }
        var shown = Scrub(statusLine.Length > 120 ? statusLine[..120] : statusLine);
        var kind = code switch
        {
            407 => ProxyErrorKind.ProxyAuth,
            403 => ProxyErrorKind.NotAllowed,
            502 or 503 => ProxyErrorKind.TargetUnreachable,
            504 => ProxyErrorKind.TargetTimeout,
            _ => ProxyErrorKind.General,
        };
        var msg = kind == ProxyErrorKind.ProxyAuth
            ? $"прокси требует другой логин/пароль ({shown})"
            : $"прокси ответил на CONNECT {target}: {shown}";
        throw new ProxyException(kind, msg);
    }

    private string Scrub(string s) =>
        string.IsNullOrEmpty(_up.Password) ? s : s.Replace(_up.Password, "***", StringComparison.Ordinal);
}
