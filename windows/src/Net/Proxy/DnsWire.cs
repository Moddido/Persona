using System;
using System.Collections.Generic;
using System.Net;

namespace Persona.Net.Proxy;

/// <summary>Minimal DNS wire format: A query (RFC 1035 + RFC 8484 ID=0 + RFC 8467 padding) and a defensive response parser.</summary>
public static class DnsWire
{
    private const int PadBlock = 128;
    private const int MaxPointerHops = 64;

    /// <summary>Builds an A/IN query for <paramref name="host"/>. Throws <see cref="ArgumentException"/> for an invalid name.</summary>
    public static byte[] BuildQueryA(string host)
    {
        var name = host.EndsWith('.') ? host[..^1] : host;
        if (name.Length == 0) throw new ArgumentException("empty host name", nameof(host));
        var labels = name.Split('.');
        int qnameLen = 1;
        foreach (var l in labels)
        {
            if (l.Length is < 1 or > 63) throw new ArgumentException("bad DNS label length", nameof(host));
            foreach (var c in l) if (c > 0x7E || c <= 0x20) throw new ArgumentException("non-ASCII DNS name", nameof(host));
            qnameLen += 1 + l.Length;
        }
        if (qnameLen > 255) throw new ArgumentException("DNS name too long", nameof(host));

        int baseLen = 12 + qnameLen + 4 + 11 + 4;               // header + question + OPT RR + padding option header
        int total = (baseLen + PadBlock - 1) / PadBlock * PadBlock;
        int padLen = total - baseLen;
        var m = new byte[total];
        // header: ID=0, flags RD, QDCOUNT=1, ARCOUNT=1
        m[2] = 0x01; m[3] = 0x00;
        m[5] = 1;
        m[11] = 1;
        int p = 12;
        foreach (var l in labels)
        {
            m[p++] = (byte)l.Length;
            foreach (var c in l) m[p++] = (byte)c;
        }
        m[p++] = 0;
        m[p++] = 0; m[p++] = 1;     // QTYPE A
        m[p++] = 0; m[p++] = 1;     // QCLASS IN
        // OPT pseudo-RR: root name, TYPE 41, UDP size 4096, TTL 0, RDLEN
        m[p++] = 0;
        m[p++] = 0; m[p++] = 41;
        m[p++] = 0x10; m[p++] = 0x00;
        p += 4;
        int rdlen = 4 + padLen;
        m[p++] = (byte)(rdlen >> 8); m[p++] = (byte)rdlen;
        // Padding option (12)
        m[p++] = 0; m[p++] = 12;
        m[p++] = (byte)(padLen >> 8); m[p++] = (byte)padLen;
        return m;
    }

    /// <summary>
    /// Parses a response. Returns false for a malformed message (never throws, never loops).
    /// <paramref name="v4"/> holds every A/IN record of the answer section (CNAME chains are followed implicitly);
    /// <paramref name="minTtl"/> is the minimum TTL over those A records and every CNAME/IN record of the answer
    /// (0 when there are no A records).
    /// </summary>
    public static bool ParseResponse(ReadOnlySpan<byte> msg, out IPAddress[] v4, out uint minTtl, out int rcode)
    {
        v4 = [];
        minTtl = 0;
        rcode = -1;
        if (msg.Length < 12) return false;
        int id = (msg[0] << 8) | msg[1];
        int flags = (msg[2] << 8) | msg[3];
        if (id != 0 || (flags & 0x8000) == 0 || ((flags >> 11) & 0xF) != 0) return false;
        rcode = flags & 0xF;
        int qd = (msg[4] << 8) | msg[5];
        int an = (msg[6] << 8) | msg[7];
        int pos = 12;
        for (int i = 0; i < qd; i++)
        {
            if (!SkipName(msg, ref pos)) return false;
            if (pos + 4 > msg.Length) return false;
            pos += 4;
        }
        if (rcode != 0) return true;

        var list = new List<IPAddress>();
        uint min = uint.MaxValue;
        for (int i = 0; i < an; i++)
        {
            if (!SkipName(msg, ref pos)) return false;
            if (pos + 10 > msg.Length) return false;
            int type = (msg[pos] << 8) | msg[pos + 1];
            int cls = (msg[pos + 2] << 8) | msg[pos + 3];
            uint ttl = (uint)((msg[pos + 4] << 24) | (msg[pos + 5] << 16) | (msg[pos + 6] << 8) | msg[pos + 7]);
            if ((ttl & 0x8000_0000U) != 0) ttl = 0;         // RFC 2181 §8: MSB set means treat as 0
            int rdlen = (msg[pos + 8] << 8) | msg[pos + 9];
            pos += 10;
            if (pos + rdlen > msg.Length) return false;
            if (type == 1 && cls == 1 && rdlen == 4)
            {
                list.Add(new IPAddress(msg.Slice(pos, 4)));
                if (ttl < min) min = ttl;
            }
            else if (type == 5 && cls == 1 && ttl < min)
            {
                min = ttl;                                     // a short-lived CNAME bounds the whole chain
            }
            pos += rdlen;
        }
        v4 = list.ToArray();
        minTtl = list.Count > 0 ? min : 0;
        return true;
    }

    /// <summary>
    /// Skips a (possibly compressed) name at <paramref name="pos"/>, validating the whole chain:
    /// every offset in bounds, pointers strictly backward, at most 64 hops, total length ≤ 255.
    /// </summary>
    private static bool SkipName(ReadOnlySpan<byte> msg, ref int pos)
    {
        int p = pos, end = -1, hops = 0, nameLen = 0;
        while (true)
        {
            if (p >= msg.Length) return false;
            byte b = msg[p];
            if (b == 0)
            {
                if (end < 0) end = p + 1;
                break;
            }
            switch (b & 0xC0)
            {
                case 0xC0:
                {
                    if (p + 1 >= msg.Length) return false;
                    int target = ((b & 0x3F) << 8) | msg[p + 1];
                    if (target < 12 || target >= p || ++hops > MaxPointerHops) return false;   // only strictly backward, never into the header
                    if (end < 0) end = p + 2;
                    p = target;
                    continue;
                }
                case 0x00:
                    nameLen += 1 + b;
                    if (nameLen > 255 || p + 1 + b > msg.Length) return false;
                    p += 1 + b;
                    continue;
                default:
                    return false;                                            // 0x40/0x80: reserved label types
            }
        }
        pos = end;
        return true;
    }
}
