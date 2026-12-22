using System;
using System.Buffers;
using System.IO;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace Persona.Net.Proxy;

/// <summary>The peer closed the connection in the middle of a handshake.</summary>
internal sealed class HandshakeEofException() : IOException("connection closed during handshake");

/// <summary>An HTTP head did not fit into the limit.</summary>
internal sealed class HeadTooLargeException() : IOException("HTTP head too large");

/// <summary>
/// Handshake read buffer over a rented array. Reads never discard bytes: whatever arrives after the handshake
/// (TLS ClientHello from the client, early server data from the upstream) stays in <see cref="Leftover"/>.
/// </summary>
internal sealed class HandshakeBuffer : IDisposable
{
    private readonly ArrayPool<byte> _pool;
    private byte[]? _buf;
    private int _start, _end;

    public HandshakeBuffer(ArrayPool<byte> pool, int initialSize = 512)
    {
        _pool = pool;
        _buf = pool.Rent(initialSize);
    }

    public int Count => _end - _start;
    public byte this[int i] => Buffer[_start + i];
    public ReadOnlySpan<byte> Span => Buffer.AsSpan(_start, Count);
    public ReadOnlyMemory<byte> Leftover => Buffer.AsMemory(_start, Count);

    private byte[] Buffer => _buf ?? throw new ObjectDisposedException(nameof(HandshakeBuffer));

    public void Consume(int n)
    {
        if ((uint)n > (uint)Count) throw new ArgumentOutOfRangeException(nameof(n));
        _start += n;
        if (_start == _end) _start = _end = 0;
    }

    /// <summary>Copy of the unread bytes, or null if there are none.</summary>
    public byte[]? TakeLeftover()
    {
        if (Count == 0) return null;
        var copy = Span.ToArray();
        _start = _end = 0;
        return copy;
    }

    /// <summary>Reads until at least <paramref name="n"/> bytes are buffered (may buffer more).</summary>
    public async ValueTask ReadAtLeastAsync(Socket s, int n, CancellationToken ct)
    {
        while (Count < n)
        {
            EnsureSpace(n);
            var b = Buffer;
            int r = await s.ReceiveAsync(b.AsMemory(_end), SocketFlags.None, ct).ConfigureAwait(false);
            if (r == 0) throw new HandshakeEofException();
            _end += r;
        }
    }

    /// <summary>
    /// Reads until <c>\r\n\r\n</c> is buffered. Returns the head length including the terminator.
    /// Throws <see cref="HeadTooLargeException"/> when <paramref name="maxBytes"/> are buffered without a terminator.
    /// </summary>
    public async ValueTask<int> ReadHeadAsync(Socket s, int maxBytes, CancellationToken ct)
    {
        int scanned = 0;
        while (true)
        {
            int from = Math.Max(0, scanned - 3);
            int idx = Span[from..].IndexOf("\r\n\r\n"u8);
            if (idx >= 0)
            {
                int len = from + idx + 4;
                if (len > maxBytes) throw new HeadTooLargeException();
                return len;
            }
            scanned = Count;
            if (Count >= maxBytes) throw new HeadTooLargeException();
            EnsureSpace(Math.Min(Count + 1024, maxBytes));
            var b = Buffer;
            int room = Math.Min(b.Length - _end, maxBytes - Count);
            int r = await s.ReceiveAsync(b.AsMemory(_end, room), SocketFlags.None, ct).ConfigureAwait(false);
            if (r == 0) throw new HandshakeEofException();
            _end += r;
        }
    }

    /// <summary>Makes room so that <paramref name="need"/> bytes fit from the read position and at least one byte is free.</summary>
    private void EnsureSpace(int need)
    {
        var b = Buffer;
        if (_start + need <= b.Length && _end < b.Length) return;
        int count = Count;
        if (need <= b.Length && count < b.Length)
        {
            b.AsSpan(_start, count).CopyTo(b);     // compact
            _start = 0; _end = count;
            return;
        }
        var nb = _pool.Rent(Math.Max(Math.Max(need, count + 1), b.Length * 2));
        b.AsSpan(_start, count).CopyTo(nb);
        _buf = nb;
        _start = 0; _end = count;
        _pool.Return(b);
    }

    public void Dispose()
    {
        var b = Interlocked.Exchange(ref _buf, null);
        if (b != null) _pool.Return(b);
    }
}
