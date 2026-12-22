using System;
using System.Buffers;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

// Platform-neutral in-process proxy. Must not reference Persona.* types (unit-tested on plain net10.0).
namespace Persona.Net.Proxy;

public enum UpstreamKind { Socks5, Http }

/// <summary>Upstream proxy. <see cref="ToString"/> never prints the password.</summary>
public sealed record UpstreamOptions(UpstreamKind Kind, string Host, int Port, string Username, string Password)
{
    public override string ToString() => $"{Kind} {Host}:{Port}";
}

/// <summary>How the proxy treats IPv6. Loopback targets bypass the upstream under every policy.</summary>
public enum Ipv6Policy
{
    /// <summary>Everything goes to the upstream as requested (domains are resolved by the upstream).</summary>
    Allow,
    /// <summary>IPv6 literals are refused; domains still go to the upstream as names (no local DoH).</summary>
    LiteralsOnly,
    /// <summary>IPv6 literals are refused; domains are resolved to A records over DoH through the upstream.</summary>
    DohStrict,
}

public sealed record LocalProxyOptions
{
    /// <summary>Initial IPv6 policy; can be changed live with <see cref="LocalProxyServer.SetIpv6Policy"/>.</summary>
    public Ipv6Policy Ipv6Policy { get; init; } = Ipv6Policy.Allow;
    /// <summary>
    /// Shared secret for the internal <c>GET /_persona_dns?host=…</c> endpoint (header <c>X-Persona-Dns-Token</c>).
    /// Null or empty disables the endpoint (every request to it gets 403).
    /// </summary>
    public string? DnsResolveToken { get; init; }
    /// <summary>How long the DoH resolver waits for the primary server before racing the secondary one.</summary>
    public TimeSpan DnsHedgeDelay { get; init; } = TimeSpan.FromMilliseconds(1200);
    public int MaxConnections { get; init; } = 512;
    public int Backlog { get; init; } = 512;
    public int RelayBufferSize { get; init; } = 16 * 1024;
    public int MaxHttpHead { get; init; } = 64 * 1024;
    public TimeSpan ClientHandshakeTimeout { get; init; } = TimeSpan.FromSeconds(30);
    public TimeSpan UpstreamConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan UpstreamHandshakeTimeout { get; init; } = TimeSpan.FromSeconds(15);
    public TimeSpan StopGrace { get; init; } = TimeSpan.FromSeconds(2);
    public TimeSpan DnsQueryTimeout { get; init; } = TimeSpan.FromSeconds(5);
    public ArrayPool<byte> Pool { get; init; } = ArrayPool<byte>.Shared;
    public Action<string>? Log { get; init; }
    /// <summary>Clock for the DNS cache (tests replace it).</summary>
    public TimeProvider Time { get; init; } = TimeProvider.System;
    /// <summary>
    /// Test hook: replaces the DoH HTTP exchange. Arguments: DoH server IP, wire-format query. Returns the wire-format response.
    /// </summary>
    public Func<IPAddress, ReadOnlyMemory<byte>, CancellationToken, Task<byte[]>>? DnsTransport { get; init; }

    public override string ToString() => $"LocalProxyOptions(Ipv6Policy={Ipv6Policy}, MaxConnections={MaxConnections})";
}

/// <summary>Target of a tunnel: either a domain (<see cref="Host"/>) or an IP (<see cref="Address"/>), never both.</summary>
public readonly record struct ProxyTarget(string? Host, IPAddress? Address, int Port)
{
    public bool IsDomain => Host != null;

    /// <summary>Host part for CONNECT / Host headers: domain, IPv4, or [IPv6].</summary>
    public string HostText => Host ?? (Address!.AddressFamily == AddressFamily.InterNetworkV6 ? "[" + Address + "]" : Address!.ToString());

    public override string ToString() => HostText + ":" + Port;
}

public enum ProxyErrorKind
{
    ProxyHostDns, ProxyRefused, ProxyTimeout, ProxyAuth, ProxyProtocol,
    TargetUnreachable, TargetRefused, TargetTimeout, NotAllowed, DnsFailed, Ipv6Blocked, BadRequest, General,
}

/// <summary>Proxy failure. The message never contains the upstream password.</summary>
public sealed class ProxyException(ProxyErrorKind kind, string message) : Exception(message)
{
    public ProxyErrorKind Kind { get; } = kind;
    /// <summary>The upstream proxy itself is at fault (DNS, refused, timeout, auth, wrong protocol).</summary>
    public bool IsProxyLevel => Kind <= ProxyErrorKind.ProxyProtocol;
    public DateTime TimestampUtc { get; } = DateTime.UtcNow;
}

internal static class ProxyErrorMap
{
    public static byte SocksRep(ProxyErrorKind k) => k switch
    {
        ProxyErrorKind.ProxyTimeout or ProxyErrorKind.TargetTimeout => 0x06,
        ProxyErrorKind.NotAllowed or ProxyErrorKind.Ipv6Blocked => 0x02,
        ProxyErrorKind.TargetUnreachable or ProxyErrorKind.DnsFailed => 0x04,
        ProxyErrorKind.TargetRefused => 0x05,
        _ => 0x01,
    };

    public static (int Code, string Reason) Http(ProxyErrorKind k) => k switch
    {
        ProxyErrorKind.ProxyTimeout or ProxyErrorKind.TargetTimeout => (504, "Gateway Timeout"),
        ProxyErrorKind.NotAllowed or ProxyErrorKind.Ipv6Blocked => (403, "Forbidden"),
        ProxyErrorKind.BadRequest => (400, "Bad Request"),
        _ => (502, "Bad Gateway"),
    };
}

internal static class SocketUtil
{
    public static async ValueTask SendAllAsync(this Socket s, ReadOnlyMemory<byte> data, CancellationToken ct)
    {
        while (!data.IsEmpty)
        {
            int n = await s.SendAsync(data, SocketFlags.None, ct).ConfigureAwait(false);
            if (n <= 0) throw new SocketException((int)SocketError.ConnectionReset);
            data = data[n..];
        }
    }

    /// <summary>TCP keepalive reaps dead peers; tunnels themselves never get an idle timeout.</summary>
    public static void ConfigureKeepAlive(Socket s)
    {
        try { s.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true); } catch { }
        try { s.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, 60); } catch { }
        try { s.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, 10); } catch { }
    }
}
