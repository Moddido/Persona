using System;
using System.Buffers;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace Persona.Net.Proxy;

/// <summary>
/// Bidirectional byte relay. Idle directions hold no buffer (zero-byte read first), a direction never reads again before
/// its write completed (backpressure), EOF is passed on as a half-close, and every rented buffer is returned.
/// </summary>
public static class Relay
{
    public static async Task RunAsync(Socket a, Socket b, ArrayPool<byte> pool, int bufSize, CancellationToken ct)
    {
        var ab = PumpAsync(a, b, pool, bufSize, ct);
        var ba = PumpAsync(b, a, pool, bufSize, ct);
        try
        {
            var first = await Task.WhenAny(ab, ba).ConfigureAwait(false);
            if (!first.IsCompletedSuccessfully) Close(a, b);       // one side failed: unblock the other pump
            // A normal end (half-close) waits for the other direction with no timeout; keepalive reaps dead peers.
            await Task.WhenAll(ab, ba).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
        catch (SocketException) { }
        finally
        {
            Close(a, b);
            // observe both, so nothing ends up as an unobserved task exception
            _ = ab.Exception;
            _ = ba.Exception;
        }
    }

    private static void Close(Socket a, Socket b)
    {
        try { a.Dispose(); } catch { }
        try { b.Dispose(); } catch { }
    }

    private static async Task PumpAsync(Socket from, Socket to, ArrayPool<byte> pool, int size, CancellationToken ct)
    {
        while (true)
        {
            // wait for data without holding a buffer
            await from.ReceiveAsync(Memory<byte>.Empty, SocketFlags.None, ct).ConfigureAwait(false);
            byte[] buf = pool.Rent(size);
            try
            {
                int n = await from.ReceiveAsync(buf.AsMemory(0, size), SocketFlags.None, ct).ConfigureAwait(false);
                if (n == 0)
                {
                    try { to.Shutdown(SocketShutdown.Send); } catch { }
                    return;
                }
                for (int off = 0; off < n;)
                    off += await to.SendAsync(buf.AsMemory(off, n - off), SocketFlags.None, ct).ConfigureAwait(false);
            }
            finally
            {
                pool.Return(buf);
            }
        }
    }
}
