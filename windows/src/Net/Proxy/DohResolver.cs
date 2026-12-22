using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace Persona.Net.Proxy;

/// <summary>
/// IPv4-only resolver for <see cref="Ipv6Policy.DohStrict"/>: A records over DoH tunnelled through the upstream proxy.
/// Servers: Cloudflare by IP literal (1.1.1.1, raced against 1.0.0.1 when the first is slow), then cloudflare-dns.com by
/// name (resolved by the upstream) when both IPs fail. Default certificate validation. TTL cache + request coalescing.
/// </summary>
public sealed class DohResolver : IDisposable
{
    private static readonly DohServer[] IpServers =
        [new("1.1.1.1", IPAddress.Parse("1.1.1.1")), new("1.0.0.1", IPAddress.Parse("1.0.0.1"))];
    private static readonly DohServer FallbackServer = new("cloudflare-dns.com", null);
    private const int Capacity = 512;
    private const int MaxBody = 64 * 1024;
    private static readonly TimeSpan MinTtl = TimeSpan.FromSeconds(30), MaxTtl = TimeSpan.FromSeconds(600),
                                     NegativeTtl = TimeSpan.FromSeconds(15);

    private readonly UpstreamConnector _connector;
    private readonly LocalProxyOptions _o;
    private readonly CancellationTokenSource _life = new();
    private readonly ConcurrentDictionary<string, Entry> _cache = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, Lazy<Task<IPAddress[]>>> _inflight = new(StringComparer.Ordinal);
    private readonly object _httpGate = new();
    private HttpHolder? _httpHolder;      // guarded by _httpGate
    private int _httpGen;                 // written under _httpGate
    private volatile bool _disposed;
    private int _queries;

    private sealed record Entry(IPAddress[] Addresses, long ExpiresTimestamp);

    private readonly record struct DohServer(string Host, IPAddress? Ip)
    {
        public override string ToString() => Host;
    }

    /// <summary>Result of one exchange with one server. Never an exception: losers of a race must not go unobserved.</summary>
    private sealed record Outcome(IPAddress[] V4, uint Ttl, int Rcode, ProxyException? Error);

    /// <summary>
    /// An HttpClient plus a reference count: one reference for the resolver's slot, one per in-flight request.
    /// The client is disposed when the last reference goes, so <see cref="ResetTransport"/> never disposes it under
    /// a running request.
    /// </summary>
    internal sealed class HttpHolder(HttpClient client, int generation)
    {
        private int _refs = 1;
        private int _disposed;
        public HttpClient Client { get; } = client;
        public int Generation { get; } = generation;
        internal bool IsDisposed => Volatile.Read(ref _disposed) != 0;
        internal void AddRef() => Interlocked.Increment(ref _refs);

        internal void Release()
        {
            if (Interlocked.Decrement(ref _refs) == 0 && Interlocked.Exchange(ref _disposed, 1) == 0)
                Client.Dispose();
        }
    }

    public DohResolver(UpstreamConnector connector, LocalProxyOptions options)
    {
        _connector = connector;
        _o = options;
    }

    /// <summary>Number of DNS exchanges actually started (tests).</summary>
    internal int QueryCount => Volatile.Read(ref _queries);

    /// <summary>Current HTTP transport generation; bumped by <see cref="ResetTransport"/> (tests).</summary>
    internal int TransportGeneration => Volatile.Read(ref _httpGen);

    public async Task<IPAddress[]> ResolveAsync(string host, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        host = host.ToLowerInvariant();
        if (host.EndsWith('.')) host = host[..^1];
        if (TryCache(host, out var hit)) return hit;

        Lazy<Task<IPAddress[]>>? mine = null;
        mine = new Lazy<Task<IPAddress[]>>(() => QueryAndCacheAsync(host), LazyThreadSafetyMode.ExecutionAndPublication);
        var lazy = _inflight.GetOrAdd(host, mine);
        if (ReferenceEquals(lazy, mine) && TryCache(host, out hit))
        {
            // another query finished between the cache check and GetOrAdd
            _inflight.TryRemove(new(host, mine));
            return hit;
        }
        return await lazy.Value.WaitAsync(ct).ConfigureAwait(false);

        async Task<IPAddress[]> QueryAndCacheAsync(string h)
        {
            try { return await QueryAsync(h).ConfigureAwait(false); }
            finally { _inflight.TryRemove(new(h, mine!)); }
        }
    }

    /// <summary>
    /// Drops the pooled DoH connections (e.g. after a network change). Requests already running finish on the old
    /// client, which is disposed when the last of them completes; one that fails because of the reset is retried once on
    /// the new client. Thread-safe; never throws.
    /// </summary>
    public void ResetTransport()
    {
        HttpHolder? old;
        lock (_httpGate)
        {
            old = _httpHolder;
            _httpHolder = null;
            _httpGen++;
        }
        old?.Release();
    }

    private bool TryCache(string host, out IPAddress[] addrs)
    {
        addrs = [];
        if (!_cache.TryGetValue(host, out var e)) return false;
        if (e.ExpiresTimestamp <= _o.Time.GetTimestamp())
        {
            _cache.TryRemove(new(host, e));
            return false;
        }
        if (e.Addresses.Length == 0) throw new ProxyException(ProxyErrorKind.DnsFailed, $"{host}: домен не существует (NXDOMAIN)");
        addrs = e.Addresses;
        return true;
    }

    private async Task<IPAddress[]> QueryAsync(string host)
    {
        byte[] query;
        try { query = DnsWire.BuildQueryA(host); }
        catch (ArgumentException e) { throw new ProxyException(ProxyErrorKind.DnsFailed, $"{host}: {e.Message}"); }

        var race = CancellationTokenSource.CreateLinkedTokenSource(_life.Token);
        var started = new List<Task<Outcome>>(3);
        Outcome o;
        try
        {
            o = await RaceAsync(host, query, race.Token, started).ConfigureAwait(false);
        }
        finally
        {
            try { race.Cancel(); } catch { }           // stop the slower attempt, if any
            if (started.TrueForAll(t => t.IsCompleted)) race.Dispose();
            else
                _ = Task.WhenAll(started).ContinueWith(static (_, s) => ((CancellationTokenSource)s!).Dispose(), race,
                    CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        }

        if (o.Rcode == 3)
        {
            Store(host, [], NegativeTtl);
            throw new ProxyException(ProxyErrorKind.DnsFailed, $"{host}: домен не существует (NXDOMAIN)");
        }
        if (o.V4.Length == 0) throw new ProxyException(ProxyErrorKind.DnsFailed, $"{host}: нет IPv4-адресов");
        var t = TimeSpan.FromSeconds(o.Ttl);
        Store(host, o.V4, t < MinTtl ? MinTtl : t > MaxTtl ? MaxTtl : t);
        return o.V4;
    }

    /// <summary>
    /// 1.1.1.1 first; if it hasn't answered within <see cref="LocalProxyOptions.DnsHedgeDelay"/> 1.0.0.1 runs alongside
    /// it (and right away if 1.1.1.1 fails sooner). The first valid answer (NOERROR or NXDOMAIN) wins; a proxy-level
    /// error ends the race at once. When both fail, cloudflare-dns.com is tried (real transport only).
    /// </summary>
    private async Task<Outcome> RaceAsync(string host, byte[] query, CancellationToken token, List<Task<Outcome>> started)
    {
        var running = new List<Task<Outcome>>(IpServers.Length);
        ProxyException last = new(ProxyErrorKind.DnsFailed, $"{host}: DoH не ответил");
        int next = 0;

        void Launch(DohServer server)
        {
            var task = AttemptAsync(server, host, query, token);
            started.Add(task);
            running.Add(task);
        }

        Launch(IpServers[next++]);
        Task? hedge = HedgeTimer(token);
        while (running.Count > 0)
        {
            Task done;
            if (hedge != null)
            {
                var waitOn = new List<Task>(running) { hedge };
                done = await Task.WhenAny(waitOn).ConfigureAwait(false);
            }
            else done = await Task.WhenAny(running).ConfigureAwait(false);

            if (ReferenceEquals(done, hedge))
            {
                hedge = null;
                _life.Token.ThrowIfCancellationRequested();
                if (next < IpServers.Length) Launch(IpServers[next++]);       // the primary is slow: race the next one
                continue;
            }

            var task = (Task<Outcome>)done;
            running.Remove(task);
            var o = await task.ConfigureAwait(false);                         // never throws
            if (o.Error == null) return o;
            _life.Token.ThrowIfCancellationRequested();
            if (o.Error.IsProxyLevel) throw o.Error;                          // the upstream itself is broken: no server will help
            last = o.Error;
            if (next < IpServers.Length)
            {
                hedge = null;                                                 // failed fast: fail over right away
                Launch(IpServers[next++]);
            }
        }

        if (_o.DnsTransport == null)
        {
            Launch(FallbackServer);
            var o = await running[0].ConfigureAwait(false);
            if (o.Error == null) return o;
            _life.Token.ThrowIfCancellationRequested();
            throw o.Error;
        }
        throw last;
    }

    private Task? HedgeTimer(CancellationToken token)
    {
        var d = _o.DnsHedgeDelay;
        if (d == Timeout.InfiniteTimeSpan || d > TimeSpan.FromHours(1)) return null;   // no hedging: failover only
        if (d <= TimeSpan.Zero) return Task.CompletedTask;
        return Task.Delay(d, _o.Time, token);
    }

    private async Task<Outcome> AttemptAsync(DohServer server, string host, byte[] query, CancellationToken raceToken)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(raceToken);
            cts.CancelAfter(_o.DnsQueryTimeout);
            Interlocked.Increment(ref _queries);
            var resp = await ExchangeAsync(server, query, cts.Token).ConfigureAwait(false);
            if (!DnsWire.ParseResponse(resp, out var v4, out var ttl, out var rcode))
                return Failed(new ProxyException(ProxyErrorKind.DnsFailed, $"{host}: некорректный ответ DNS от {server}"));
            if (rcode is not (0 or 3))
                return Failed(new ProxyException(ProxyErrorKind.DnsFailed, $"{host}: DNS RCODE {rcode} от {server}"));
            return new Outcome(v4, ttl, rcode, null);
        }
        catch (Exception e)
        {
            return Failed(FindProxyException(e) is { IsProxyLevel: true } pe
                ? pe
                : new ProxyException(ProxyErrorKind.DnsFailed, $"{host}: DoH {server}: {Short(e)}"));
        }

        static Outcome Failed(ProxyException e) => new([], 0, -1, e);
    }

    private void Store(string host, IPAddress[] addrs, TimeSpan ttl)
    {
        long now = _o.Time.GetTimestamp();
        if (_cache.Count >= Capacity && !_cache.ContainsKey(host))
        {
            foreach (var kv in _cache)
                if (kv.Value.ExpiresTimestamp <= now) _cache.TryRemove(kv);
            if (_cache.Count >= Capacity)
                foreach (var kv in _cache.OrderBy(kv => kv.Value.ExpiresTimestamp).Take(_cache.Count / 2).ToList())
                    _cache.TryRemove(kv);
        }
        _cache[host] = new Entry(addrs, now + (long)(ttl.TotalSeconds * _o.Time.TimestampFrequency));
    }

    private async Task<byte[]> ExchangeAsync(DohServer server, byte[] query, CancellationToken ct)
    {
        if (_o.DnsTransport is { } transport)
        {
            if (server.Ip is not { } ip) throw new ProxyException(ProxyErrorKind.NotAllowed, "DoH: тестовый транспорт только для IP");
            return await transport(ip, query, ct).ConfigureAwait(false);
        }

        var holder = AcquireHttp();
        try
        {
            return await HttpExchangeAsync(holder.Client, server, query, ct).ConfigureAwait(false);
        }
        catch (Exception e) when (!ct.IsCancellationRequested && !_disposed
                                  && holder.Generation != Volatile.Read(ref _httpGen)
                                  && FindProxyException(e) is not { IsProxyLevel: true })
        {
            // the transport was reset while this request was running: one retry on the fresh client below
        }
        finally
        {
            holder.Release();
        }

        var fresh = AcquireHttp();
        try { return await HttpExchangeAsync(fresh.Client, server, query, ct).ConfigureAwait(false); }
        finally { fresh.Release(); }
    }

    private static async Task<byte[]> HttpExchangeAsync(HttpClient http, DohServer server, byte[] query, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, $"https://{server.Host}/dns-query")
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
            Content = new ByteArrayContent(query),
        };
        req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));
        using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (resp.StatusCode != HttpStatusCode.OK) throw new IOException($"HTTP {(int)resp.StatusCode}");
        if (resp.Content.Headers.ContentType?.MediaType != "application/dns-message") throw new IOException("не DNS-ответ");
        if (resp.Content.Headers.ContentLength > MaxBody) throw new IOException("слишком большой ответ");
        await using var st = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        var buf = new byte[MaxBody + 1];
        int total = 0;
        while (true)
        {
            int n = await st.ReadAsync(buf.AsMemory(total), ct).ConfigureAwait(false);
            if (n == 0) break;
            total += n;
            if (total > MaxBody) throw new IOException("слишком большой ответ");
        }
        return buf.AsSpan(0, total).ToArray();
    }

    /// <summary>The current client with one extra reference; the caller must <see cref="HttpHolder.Release"/> it.</summary>
    internal HttpHolder AcquireHttp()
    {
        lock (_httpGate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var h = _httpHolder ??= new HttpHolder(CreateHttpClient(), _httpGen);
            h.AddRef();             // safe under the gate: a holder still in the slot has its slot reference
            return h;
        }
    }

    private HttpClient CreateHttpClient() => new(new SocketsHttpHandler
    {
        UseProxy = false,                      // mandatory: never honour HTTP_PROXY / system proxy
        UseCookies = false,
        AllowAutoRedirect = false,
        ConnectTimeout = TimeSpan.FromSeconds(10),
        PooledConnectionIdleTimeout = TimeSpan.FromSeconds(90),
        PooledConnectionLifetime = TimeSpan.FromMinutes(10),
        MaxConnectionsPerServer = 2,
        ConnectCallback = ConnectThroughUpstreamAsync,
    }, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };

    private async ValueTask<Stream> ConnectThroughUpstreamAsync(SocketsHttpConnectionContext ctx, CancellationToken ct)
    {
        var ep = ctx.DnsEndPoint;
        ProxyTarget target;
        if (ep.Port != 443)
            throw new ProxyException(ProxyErrorKind.NotAllowed, "DoH: адрес вне списка разрешённых");
        if (IPAddress.TryParse(ep.Host, out var ip) && Array.Exists(IpServers, s => s.Ip!.Equals(ip)))
            target = new ProxyTarget(null, ip, 443);
        else if (string.Equals(ep.Host, FallbackServer.Host, StringComparison.OrdinalIgnoreCase))
            target = new ProxyTarget(FallbackServer.Host, null, 443);        // resolved by the upstream, never locally
        else
            throw new ProxyException(ProxyErrorKind.NotAllowed, "DoH: адрес вне списка разрешённых");

        var link = await _connector.ConnectAsync(target, ct).ConfigureAwait(false);
        if (link.Leftover is { Length: > 0 })
        {
            link.Socket.Dispose();
            throw new ProxyException(ProxyErrorKind.ProxyProtocol, "прокси прислал неожиданные данные");
        }
        return new NetworkStream(link.Socket, ownsSocket: true);
    }

    private static ProxyException? FindProxyException(Exception? e)
    {
        for (; e != null; e = e.InnerException)
            if (e is ProxyException pe) return pe;
        return null;
    }

    private static string Short(Exception e)
    {
        var m = (e.InnerException ?? e).Message;
        return e is OperationCanceledException ? "таймаут" : m.Length > 120 ? m[..120] : m;
    }

    public void Dispose()
    {
        _disposed = true;
        try { _life.Cancel(); } catch { }
        HttpHolder? h;
        lock (_httpGate)
        {
            h = _httpHolder;
            _httpHolder = null;
            _httpGen++;
        }
        h?.Release();
    }
}
