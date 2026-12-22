using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Persona.Net.Proxy;

/// <summary>
/// Loopback HTTP + SOCKS5 proxy (one port, protocol sniffed from the first byte) that tunnels every connection through
/// a single upstream SOCKS5 / HTTP-CONNECT proxy. Handshakes have timeouts; established tunnels never do.
/// Loopback targets (127.0.0.0/8, ::1, localhost) are connected directly under every <see cref="Ipv6Policy"/>.
/// </summary>
public sealed class LocalProxyServer : IAsyncDisposable
{
    private readonly UpstreamOptions _up;
    private readonly LocalProxyOptions _o;
    private readonly UpstreamConnector _connector;
    private readonly object _resolverGate = new();
    private DohResolver? _resolver;           // created lazily (DohStrict or /_persona_dns); written under _resolverGate
    private bool _resolverClosed;             // guarded by _resolverGate
    private int _ipv6Policy;
    private readonly CancellationTokenSource _stopCts = new();
    private readonly SemaphoreSlim _slots;
    private readonly ConcurrentDictionary<long, ConnState> _conns = new();
    private Socket? _listener;
    private Task? _acceptTask;
    private Task? _stopTask;
    private long _nextId;
    private int _started, _stopState, _faultRaised;
    private volatile bool _stopping, _listening;
    private volatile ProxyException? _lastProxyError;

    private sealed class ConnState(Socket client)
    {
        public readonly Socket Client = client;
        public volatile Socket? Upstream;

        public void Close()
        {
            try { Client.Dispose(); } catch { }
            try { Upstream?.Dispose(); } catch { }
        }
    }

    public LocalProxyServer(UpstreamOptions upstream, LocalProxyOptions options)
    {
        _up = upstream;
        _o = options;
        _slots = new SemaphoreSlim(Math.Max(1, options.MaxConnections));
        _connector = new UpstreamConnector(upstream, options);
        _ipv6Policy = (int)options.Ipv6Policy;
        if (options.Ipv6Policy == Ipv6Policy.DohStrict) _resolver = new DohResolver(_connector, options);
    }

    /// <summary>Listening port (valid after <see cref="Start"/>).</summary>
    public int Port { get; private set; }
    public bool IsListening => _listening;
    /// <summary>The latest proxy-level error (auth, refused, timeout, protocol, proxy DNS), with its timestamp.</summary>
    public ProxyException? LastProxyError => _lastProxyError;
    /// <summary>
    /// The accept loop died without a stop request. Argument: (int)SocketError, or -1. Raised once, on the thread pool.
    /// </summary>
    public event Action<int>? Faulted;

    /// <summary>Current IPv6 policy (see <see cref="SetIpv6Policy"/>).</summary>
    public Ipv6Policy Ipv6Policy => (Ipv6Policy)Volatile.Read(ref _ipv6Policy);

    internal int ActiveConnections => _conns.Count;
    /// <summary>The DoH resolver, or null while nothing has needed one (Allow / LiteralsOnly without /_persona_dns).</summary>
    internal DohResolver? Resolver => Volatile.Read(ref _resolver);

    /// <summary>
    /// Switches the IPv6 policy live: new connections use it, established tunnels and the listening port are untouched.
    /// Switching to <see cref="Ipv6Policy.DohStrict"/> creates the resolver if needed.
    /// </summary>
    public void SetIpv6Policy(Ipv6Policy policy)
    {
        if (policy is not (Ipv6Policy.Allow or Ipv6Policy.LiteralsOnly or Ipv6Policy.DohStrict))
            throw new ArgumentOutOfRangeException(nameof(policy));
        int old = Interlocked.Exchange(ref _ipv6Policy, (int)policy);
        if (policy == Ipv6Policy.DohStrict && !_stopping)
            try { GetOrCreateResolver(); } catch (ObjectDisposedException) { }     // lost a race with Stop
        if (old != (int)policy) Log($"IPv6 policy: {(Ipv6Policy)old} → {policy}");
    }

    /// <summary>Drops pooled DoH connections (network change). In-flight lookups finish or retry once. Never throws.</summary>
    public void ResetTransport() => Volatile.Read(ref _resolver)?.ResetTransport();

    private DohResolver GetOrCreateResolver()
    {
        var r = Volatile.Read(ref _resolver);
        if (r != null) return r;
        lock (_resolverGate)
        {
            if (_resolverClosed) throw new ObjectDisposedException(nameof(LocalProxyServer));
            r = _resolver;
            if (r == null)
            {
                r = new DohResolver(_connector, _o);
                Volatile.Write(ref _resolver, r);
            }
            return r;
        }
    }

    private void CloseResolver()
    {
        DohResolver? r;
        lock (_resolverGate)
        {
            _resolverClosed = true;
            r = _resolver;
        }
        r?.Dispose();
    }

    /// <summary>Binds 127.0.0.1:<paramref name="port"/> (0 = any) synchronously. Throws SocketException(AddressAlreadyInUse).</summary>
    public void Start(int port = 0)
    {
        if (Interlocked.Exchange(ref _started, 1) != 0) throw new InvalidOperationException("already started");
        var l = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            l.Bind(new IPEndPoint(IPAddress.Loopback, port));
            l.Listen(_o.Backlog);
        }
        catch
        {
            l.Dispose();
            throw;
        }
        _listener = l;
        Port = ((IPEndPoint)l.LocalEndPoint!).Port;
        _listening = true;
        Log($"listening on 127.0.0.1:{Port} → {_up} (IPv6: {Ipv6Policy})");
        _acceptTask = Task.Run(AcceptLoopAsync);
    }

    /// <summary>Cancel, close the listener, wait up to StopGrace for handlers, then abort the rest.</summary>
    public Task StopAsync()
    {
        if (Interlocked.Exchange(ref _stopState, 1) != 0) return _stopTask ?? Task.CompletedTask;
        return _stopTask = StopCoreAsync();
    }

    private async Task StopCoreAsync()
    {
        BeginStop();
        if (_acceptTask != null)
            try { await _acceptTask.ConfigureAwait(false); } catch { }
        var sw = Stopwatch.StartNew();
        while (!_conns.IsEmpty && sw.Elapsed < _o.StopGrace)
            await Task.Delay(20).ConfigureAwait(false);
        CloseAll();
        CloseResolver();
        Log("stopped");
    }

    /// <summary>Synchronous: cancel, close the listener, dispose every tracked socket.</summary>
    public void Abort()
    {
        Interlocked.Exchange(ref _stopState, 1);
        BeginStop();
        CloseAll();
        CloseResolver();
    }

    public async ValueTask DisposeAsync() => await StopAsync().ConfigureAwait(false);

    private void BeginStop()
    {
        _stopping = true;
        _listening = false;
        try { _stopCts.Cancel(); } catch { }
        try { _listener?.Dispose(); } catch { }
    }

    private void CloseAll()
    {
        foreach (var kv in _conns) kv.Value.Close();
    }

    /// <summary>Test hook: breaks the listener as an external failure would.</summary>
    internal void BreakListenerForTest() => _listener?.Dispose();

    // ---------- accept ----------

    private async Task AcceptLoopAsync()
    {
        var ct = _stopCts.Token;
        try
        {
            while (true)
            {
                // Backpressure at accept: excess clients wait in the kernel backlog instead of being reset.
                await _slots.WaitAsync(ct).ConfigureAwait(false);
                Socket c;
                try
                {
                    c = await _listener!.AcceptAsync(ct).ConfigureAwait(false);
                }
                catch (SocketException e) when (!_stopping && IsTransient(e.SocketErrorCode))
                {
                    _slots.Release();
                    Log($"accept: {e.SocketErrorCode} (transient)");
                    await Task.Delay(100, ct).ConfigureAwait(false);
                    continue;
                }
                catch
                {
                    _slots.Release();
                    throw;
                }
                var id = Interlocked.Increment(ref _nextId);
                var st = new ConnState(c);
                _conns[id] = st;
                if (_stopping) st.Close();
                _ = Task.Run(() => HandleAsync(id, st));
            }
        }
        catch (Exception) when (_stopping)
        {
            // normal shutdown (OperationCanceled / OperationAborted / ObjectDisposed)
        }
        catch (Exception e)
        {
            int code = e is SocketException se ? (int)se.SocketErrorCode : -1;
            Log($"accept loop failed: {e.GetType().Name} {(e as SocketException)?.SocketErrorCode}");
            _listening = false;
            try { _listener?.Dispose(); } catch { }
            CloseAll();
            if (!_stopping && Interlocked.Exchange(ref _faultRaised, 1) == 0)
                ThreadPool.UnsafeQueueUserWorkItem(_ => Faulted?.Invoke(code), null);
        }
    }

    private static bool IsTransient(SocketError e) => e is SocketError.ConnectionReset or SocketError.ConnectionAborted
        or SocketError.NoBufferSpaceAvailable or SocketError.TooManyOpenSockets;

    // ---------- connection ----------

    private async Task HandleAsync(long id, ConnState st)
    {
        var client = st.Client;
        HandshakeBuffer? hb = null;
        try
        {
            client.NoDelay = true;
            SocketUtil.ConfigureKeepAlive(client);
            hb = new HandshakeBuffer(_o.Pool, 1024);

            InboundRequest? req;
            using (var hcts = CancellationTokenSource.CreateLinkedTokenSource(_stopCts.Token))
            {
                hcts.CancelAfter(_o.ClientHandshakeTimeout);
                var ct = hcts.Token;
                await hb.ReadAtLeastAsync(client, 1, ct).ConfigureAwait(false);
                byte first = hb[0];
                if (first == 0x05) req = await InboundSocks5.HandshakeAsync(client, hb, ct).ConfigureAwait(false);
                else if (first == 0x04)
                {
                    await client.SendAllAsync(InboundSocks5.Socks4Reject, ct).ConfigureAwait(false);
                    req = null;
                }
                else if (first is >= (byte)'A' and <= (byte)'Z' or >= (byte)'a' and <= (byte)'z')
                    req = await InboundHttp.HandshakeAsync(client, hb, _o.MaxHttpHead, ct, _o.DnsResolveToken).ConfigureAwait(false);
                else req = null;
            }
            if (req == null)
            {
                await GracefulCloseAsync(client).ConfigureAwait(false);
                return;
            }
            if (req.Kind == InboundKind.DnsResolve)
            {
                await HandleDnsResolveAsync(id, client, req.Target, _stopCts.Token).ConfigureAwait(false);
                return;
            }

            UpstreamLink link;
            try
            {
                link = await ConnectTargetAsync(req.Target, _stopCts.Token).ConfigureAwait(false);
            }
            catch (ProxyException pe)
            {
                if (pe.IsProxyLevel) _lastProxyError = pe;
                Log($"[{id}] {req.Target}: {pe.Kind}: {pe.Message}");
                await SendErrorAsync(client, req.Kind, pe.Kind).ConfigureAwait(false);
                await GracefulCloseAsync(client).ConfigureAwait(false);
                return;
            }
            var up = link.Socket;
            st.Upstream = up;
            if (_stopping) { st.Close(); return; }

            var stop = _stopCts.Token;
            // Order matters: client reply → upstream's early bytes to the client → client's early bytes upstream.
            if (req.Kind == InboundKind.Socks5) await client.SendAllAsync(InboundSocks5.Success, stop).ConfigureAwait(false);
            else if (req.Kind == InboundKind.HttpConnect) await client.SendAllAsync(InboundHttp.ConnectEstablished, stop).ConfigureAwait(false);
            if (link.Leftover is { Length: > 0 } ul) await client.SendAllAsync(ul, stop).ConfigureAwait(false);
            if (req.Prelude is { } pre) await up.SendAllAsync(pre, stop).ConfigureAwait(false);
            if (hb.Count > 0) await up.SendAllAsync(hb.Leftover, stop).ConfigureAwait(false);
            hb.Dispose();
            hb = null;

            await Relay.RunAsync(client, up, _o.Pool, _o.RelayBufferSize, stop).ConfigureAwait(false);
        }
        catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException or SocketException
                                       or HandshakeEofException or IOException)
        {
            // client went away, handshake timed out, or the server is stopping
        }
        catch (Exception e)
        {
            Log($"[{id}] unexpected {e.GetType().Name}: {e.Message}");
        }
        finally
        {
            hb?.Dispose();
            st.Close();
            _conns.TryRemove(id, out _);
            _slots.Release();
        }
    }

    /// <summary>
    /// Answers <c>GET /_persona_dns?host=…</c> (already authenticated) with the host's IPv4 addresses, one per line.
    /// Loopback names answer 127.0.0.1 without DoH. Cancellation / socket errors end up in <see cref="HandleAsync"/>'s
    /// catch, which closes the client quietly.
    /// </summary>
    private async Task HandleDnsResolveAsync(long id, Socket client, ProxyTarget target, CancellationToken stop)
    {
        IPAddress[] addrs;
        try
        {
            if (LoopbackTarget.IsLoopback(target)) addrs = [IPAddress.Loopback];
            else if (TargetParser.TryMakeTarget(target.Host!, 1, out var lit) && lit.Address is { } ip) addrs = [ip];
            else addrs = await GetOrCreateResolver().ResolveAsync(target.Host!, stop).ConfigureAwait(false);
        }
        catch (ProxyException pe)
        {
            if (pe.IsProxyLevel) _lastProxyError = pe;
            Log($"[{id}] dns {target.Host}: {pe.Kind}: {pe.Message}");
            await SendErrorAsync(client, InboundKind.DnsResolve, pe.Kind).ConfigureAwait(false);
            await GracefulCloseAsync(client).ConfigureAwait(false);
            return;
        }

        var body = new StringBuilder(addrs.Length * 16);
        foreach (var a in addrs) body.Append(a).Append('\n');
        var bodyBytes = Encoding.ASCII.GetBytes(body.ToString());
        var head = Encoding.ASCII.GetBytes(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n" +
            $"Content-Length: {bodyBytes.Length}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n");
        byte[] response = [.. head, .. bodyBytes];
        using (var cts = CancellationTokenSource.CreateLinkedTokenSource(stop))
        {
            cts.CancelAfter(TimeSpan.FromSeconds(5));
            await client.SendAllAsync(response, cts.Token).ConfigureAwait(false);
        }
        await GracefulCloseAsync(client).ConfigureAwait(false);
    }

    private async Task<UpstreamLink> ConnectTargetAsync(ProxyTarget target, CancellationToken ct)
    {
        // Loopback is this machine: never the upstream, never DoH, under every policy.
        if (LoopbackTarget.IsLoopback(target)) return await ConnectLoopbackAsync(target, ct).ConfigureAwait(false);

        switch (Ipv6Policy)
        {
            case Ipv6Policy.Allow:
                return await _connector.ConnectAsync(target, ct).ConfigureAwait(false);

            case Ipv6Policy.LiteralsOnly:
                if (target.Address is { AddressFamily: AddressFamily.InterNetworkV6 })
                    throw new ProxyException(ProxyErrorKind.Ipv6Blocked, $"IPv6 заблокирован: {target}");
                return await _connector.ConnectAsync(target, ct).ConfigureAwait(false);   // domains: resolved by the upstream
        }

        // DohStrict
        if (target.Address is { } a)
        {
            if (a.AddressFamily == AddressFamily.InterNetworkV6)
                throw new ProxyException(ProxyErrorKind.Ipv6Blocked, $"IPv6 заблокирован: {target}");
            return await _connector.ConnectAsync(target, ct).ConfigureAwait(false);
        }
        var addrs = await GetOrCreateResolver().ResolveAsync(target.Host!, ct).ConfigureAwait(false);
        int tries = Math.Min(2, addrs.Length);
        for (int i = 0; ; i++)
        {
            try
            {
                return await _connector.ConnectAsync(new ProxyTarget(null, addrs[i], target.Port), ct).ConfigureAwait(false);
            }
            catch (ProxyException e) when (i + 1 < tries && e.Kind is ProxyErrorKind.TargetUnreachable or ProxyErrorKind.TargetRefused)
            {
            }
        }
    }

    /// <summary>
    /// Direct TCP connect to a loopback target. Failures are target-level (refused / timeout / unreachable), so they
    /// never touch <see cref="LastProxyError"/>. A connection back to this proxy's own port is refused.
    /// </summary>
    private async Task<UpstreamLink> ConnectLoopbackAsync(ProxyTarget target, CancellationToken ct)
    {
        var addr = LoopbackTarget.DirectAddress(target);
        if (IPAddress.IsLoopback(addr) && target.Port == Port)
            throw new ProxyException(ProxyErrorKind.NotAllowed, "Loopback self-connection rejected");

        Socket? sock = null;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(_o.UpstreamConnectTimeout);
        try
        {
            sock = new Socket(addr.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            await sock.ConnectAsync(new IPEndPoint(addr, target.Port), cts.Token).ConfigureAwait(false);
            SocketUtil.ConfigureKeepAlive(sock);
            return new UpstreamLink(sock, null);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            sock?.Dispose();
            throw new ProxyException(ProxyErrorKind.TargetTimeout,
                $"{target}: локальный порт не ответил за {_o.UpstreamConnectTimeout.TotalSeconds:0.#} с");
        }
        catch (SocketException e)
        {
            sock?.Dispose();
            var kind = e.SocketErrorCode switch
            {
                SocketError.ConnectionRefused => ProxyErrorKind.TargetRefused,
                SocketError.TimedOut => ProxyErrorKind.TargetTimeout,
                _ => ProxyErrorKind.TargetUnreachable,
            };
            throw new ProxyException(kind, $"{target}: локальный порт недоступен ({e.SocketErrorCode})");
        }
        catch
        {
            sock?.Dispose();
            throw;
        }
    }

    private async Task SendErrorAsync(Socket client, InboundKind kind, ProxyErrorKind err)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(_stopCts.Token);
            cts.CancelAfter(TimeSpan.FromSeconds(5));
            if (kind == InboundKind.Socks5)
                await client.SendAllAsync(InboundSocks5.Reply(ProxyErrorMap.SocksRep(err)), cts.Token).ConfigureAwait(false);
            else
            {
                var (code, reason) = ProxyErrorMap.Http(err);
                await client.SendAllAsync(InboundHttp.ErrorResponse(code, reason, err.ToString()), cts.Token).ConfigureAwait(false);
            }
        }
        catch { }
    }

    /// <summary>
    /// FIN, then drain what the client still sends (bounded), so closing with unread data doesn't turn into an RST
    /// that could destroy the error reply before the client reads it.
    /// </summary>
    private async Task GracefulCloseAsync(Socket s)
    {
        try { s.Shutdown(SocketShutdown.Send); } catch { return; }
        byte[] buf = _o.Pool.Rent(4096);
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(_stopCts.Token);
            cts.CancelAfter(TimeSpan.FromSeconds(1));
            int total = 0;
            while (total < 256 * 1024)
            {
                int n = await s.ReceiveAsync(buf.AsMemory(0, 4096), SocketFlags.None, cts.Token).ConfigureAwait(false);
                if (n == 0) break;
                total += n;
            }
        }
        catch { }
        finally { _o.Pool.Return(buf); }
    }

    private void Log(string msg)
    {
        var log = _o.Log;
        if (log == null) return;
        try { log(msg); } catch { }
    }
}
