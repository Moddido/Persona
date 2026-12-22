using System;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Persona.Net.Proxy;

/// <summary><see cref="DnsResolve"/> is the internal <c>GET /_persona_dns</c> endpoint: answered locally, never tunnelled.</summary>
internal enum InboundKind { Socks5, HttpConnect, HttpForward, DnsResolve }

/// <summary>A parsed client request. <see cref="Prelude"/> is sent upstream before the client's leftover bytes.</summary>
internal sealed record InboundRequest(ProxyTarget Target, InboundKind Kind, byte[]? Prelude = null);

/// <summary>SOCKS5 server side (RFC 1928), no authentication, CONNECT only.</summary>
internal static class InboundSocks5
{
    public static readonly byte[] Success = [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    public static readonly byte[] Socks4Reject = [0x00, 0x5B, 0, 0, 0, 0, 0, 0];

    public static byte[] Reply(byte rep) => [0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0];

    /// <summary>
    /// Runs the handshake up to (not including) the final reply. Returns null when the request was rejected
    /// (the rejection has already been sent). Bytes after the request (optimistic data) stay in <paramref name="hb"/>.
    /// </summary>
    public static async Task<InboundRequest?> HandshakeAsync(Socket c, HandshakeBuffer hb, CancellationToken ct)
    {
        await hb.ReadAtLeastAsync(c, 2, ct).ConfigureAwait(false);
        int nm = hb[1];
        await hb.ReadAtLeastAsync(c, 2 + nm, ct).ConfigureAwait(false);
        bool noAuth = hb.Span.Slice(2, nm).IndexOf((byte)0x00) >= 0;
        hb.Consume(2 + nm);
        if (nm == 0 || !noAuth)
        {
            await c.SendAllAsync(new byte[] { 0x05, 0xFF }, ct).ConfigureAwait(false);
            return null;
        }
        await c.SendAllAsync(new byte[] { 0x05, 0x00 }, ct).ConfigureAwait(false);

        await hb.ReadAtLeastAsync(c, 4, ct).ConfigureAwait(false);
        if (hb[0] != 0x05) return null;
        byte cmd = hb[1], atyp = hb[3];
        if (cmd != 0x01)
        {
            await c.SendAllAsync(Reply(0x07), ct).ConfigureAwait(false);
            return null;
        }

        ProxyTarget target;
        int total;
        switch (atyp)
        {
            case 0x01:
            case 0x04:
            {
                int alen = atyp == 0x01 ? 4 : 16;
                total = 4 + alen + 2;
                await hb.ReadAtLeastAsync(c, total, ct).ConfigureAwait(false);
                var addr = TargetParser.Normalize(new IPAddress(hb.Span.Slice(4, alen)));
                int port = (hb[4 + alen] << 8) | hb[5 + alen];
                if (port == 0) return await Reject(c, 0x01, ct).ConfigureAwait(false);
                target = new ProxyTarget(null, addr, port);
                break;
            }
            case 0x03:
            {
                await hb.ReadAtLeastAsync(c, 5, ct).ConfigureAwait(false);
                int len = hb[4];
                if (len == 0) return await Reject(c, 0x01, ct).ConfigureAwait(false);
                total = 5 + len + 2;
                await hb.ReadAtLeastAsync(c, total, ct).ConfigureAwait(false);
                int port = (hb[5 + len] << 8) | hb[6 + len];
                if (port == 0) return await Reject(c, 0x01, ct).ConfigureAwait(false);
                string name;
                try { name = new UTF8Encoding(false, true).GetString(hb.Span.Slice(5, len)); }
                catch (ArgumentException) { return await Reject(c, 0x01, ct).ConfigureAwait(false); }
                if (!TargetParser.TryMakeTarget(name, port, out target)) return await Reject(c, 0x01, ct).ConfigureAwait(false);
                break;
            }
            default:
                return await Reject(c, 0x08, ct).ConfigureAwait(false);
        }
        hb.Consume(total);
        return new InboundRequest(target, InboundKind.Socks5);
    }

    private static async Task<InboundRequest?> Reject(Socket c, byte rep, CancellationToken ct)
    {
        await c.SendAllAsync(Reply(rep), ct).ConfigureAwait(false);
        return null;
    }
}
