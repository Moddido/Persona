using System;
using System.Net;

namespace Persona.Net.Proxy;

/// <summary>
/// Loopback detection for tunnel targets. Loopback never goes through the upstream proxy (the upstream's own
/// loopback is a different machine) and never through DoH.
/// </summary>
internal static class LoopbackTarget
{
    /// <summary>127.0.0.0/8, ::1, ::ffff:127.x.x.x, <c>localhost</c> and <c>*.localhost</c> (RFC 6761).</summary>
    public static bool IsLoopback(ProxyTarget target)
    {
        if (target.Address is { } a)
            return IPAddress.IsLoopback(a) || (a.IsIPv4MappedToIPv6 && IPAddress.IsLoopback(a.MapToIPv4()));
        if (target.Host is { } h)
        {
            var name = h.AsSpan().TrimEnd('.');
            return name.Equals("localhost", StringComparison.OrdinalIgnoreCase)
                || name.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase);
        }
        return false;
    }

    /// <summary>Address to connect to directly: the literal (unmapped), or 127.0.0.1 for a localhost name.</summary>
    public static IPAddress DirectAddress(ProxyTarget target)
    {
        if (target.Address is { } a) return a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a;
        return IPAddress.Loopback;
    }
}
