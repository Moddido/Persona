using System.Text;
using System.Text.RegularExpressions;

namespace Persona.Runtime;

/// <summary>
/// Ссылки входа (claude.ai, accounts.google.com, chatgpt.com, auth.openai.com…), которые приложение профиля открывает через ShellExecute.
/// persona-hook64.dll перехватывает их в главном процессе приложения и передаёт сюда командой
/// «open-browser &lt;guid&gt; &lt;base64url(UTF-8 URL)&gt;» — по каналу владельца сессии или через
/// «Persona.exe --open-browser». Здесь — повторная строгая проверка (fail-closed): что не прошло, не открывается нигде.
/// Список хостов — единый с native/auth_url.h (kDefaultHosts).
/// </summary>
public static class AuthLinks
{
    /// <summary>Точное совпадение хоста, без поддоменов и масок. Те же записи и в том же порядке, что kDefaultHosts в native/auth_url.h.</summary>
    public static readonly IReadOnlyList<string> DefaultHosts = new[]
    {
        "claude.ai", "www.claude.ai",
        "claude.com", "www.claude.com",
        "anthropic.com", "www.anthropic.com",
        "accounts.google.com",
        "chatgpt.com", "www.chatgpt.com",
        "auth.openai.com",
        "openai.com", "www.openai.com",
    };

    public static string HostsCsv => string.Join(",", DefaultHosts);

    public const int MaxUrlChars = 8192;
    public const int MaxB64Chars = 12000;
    public const string CommandPrefix = "open-browser ";

    private static readonly UTF8Encoding StrictUtf8 = new(false, throwOnInvalidBytes: true);

    private static readonly Regex CommandRegex = new(
        @"\Aopen-browser ([0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}) ([A-Za-z0-9_-]{4,12000})\z",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);

    public static bool IsAuthHost(string? host)
    {
        if (string.IsNullOrEmpty(host)) return false;
        var h = host.ToLowerInvariant();
        if (h.EndsWith('.')) h = h[..^1];
        foreach (var allowed in DefaultHosts)
            if (string.Equals(h, allowed, StringComparison.Ordinal)) return true;
        return false;
    }

    /// <summary>
    /// Строгая проверка ссылки входа: абсолютный http/https, без userinfo, без пробелов/управляющих символов,
    /// хост (IDN → ASCII) из списка. canonical — uri.AbsoluteUri: только эта строка уходит в браузер.
    /// </summary>
    public static bool TryNormalize(string? raw, out string canonical)
    {
        canonical = "";
        if (string.IsNullOrEmpty(raw) || raw.Length > MaxUrlChars) return false;
        foreach (var c in raw)
            if (c < '\x21' || c == '\x7F' || c is '"' or '<' or '>' or '`') return false;
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri)) return false;
        if (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp) return false;
        if (!string.IsNullOrEmpty(uri.UserInfo)) return false;
        if (uri.HostNameType != UriHostNameType.Dns) return false;   // IPv4/IPv6/basic — никогда не хосты входа
        string idnHost;
        try { idnHost = uri.IdnHost; } catch { return false; }
        if (!IsAuthHost(idnHost)) return false;
        if (!string.Equals(uri.Host, idnHost, StringComparison.OrdinalIgnoreCase))
        {
            // Юникодный хост (claude。ai, полноширинные буквы) → в браузер уходит только ASCII-форма.
            try { uri = new UriBuilder(uri) { Host = idnHost }.Uri; } catch { return false; }
            if (!string.Equals(uri.Host, uri.IdnHost, StringComparison.OrdinalIgnoreCase) || !IsAuthHost(uri.IdnHost)) return false;
        }
        var abs = uri.AbsoluteUri;
        if (abs.Length > MaxUrlChars) return false;
        foreach (var c in abs)
            if (c < '\x21' || c == '\x7F' || c is '"' or '<' or '>' or '`') return false;
        canonical = abs;
        return true;
    }

    public static string EncodeB64Url(string text) =>
        Convert.ToBase64String(Encoding.UTF8.GetBytes(text)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static bool TryDecodeB64Url(string? b64, out string text)
    {
        text = "";
        if (string.IsNullOrEmpty(b64) || b64.Length > MaxB64Chars || b64.Length % 4 == 1) return false;
        foreach (var c in b64)
            if (!(char.IsAsciiLetterOrDigit(c) || c == '-' || c == '_')) return false;
        var s = b64.Replace('-', '+').Replace('_', '/');
        s += (s.Length % 4) switch { 2 => "==", 3 => "=", _ => "" };
        try
        {
            text = StrictUtf8.GetString(Convert.FromBase64String(s));
            return true;
        }
        catch { text = ""; return false; }
    }

    /// <summary>Команда канала (ASCII, без переводов строк).</summary>
    public static string FormatCommand(Guid profileId, string url) => $"{CommandPrefix}{profileId:D} {EncodeB64Url(url)}";

    public static bool IsCommand(string? line) => line != null && line.StartsWith(CommandPrefix, StringComparison.Ordinal);

    public static bool TryParseCommand(string? cmd, out Guid profileId, out string url)
    {
        profileId = Guid.Empty;
        url = "";
        if (cmd == null || cmd.Length > CommandPrefix.Length + 37 + MaxB64Chars) return false;
        var m = CommandRegex.Match(cmd);
        if (!m.Success || !Guid.TryParseExact(m.Groups[1].Value, "D", out var id)) return false;
        if (!TryDecodeB64Url(m.Groups[2].Value, out var raw) || !TryNormalize(raw, out var canonical)) return false;
        profileId = id;
        url = canonical;
        return true;
    }

    // ---------- ограничение частоты ----------

    private static readonly object RateGate = new();
    private static readonly Dictionary<Guid, List<DateTime>> RecentOpens = new();
    private static readonly Dictionary<Guid, (string Url, DateTime At)> LastOpen = new();

    /// <summary>Не больше 3 открытий на профиль за 10 с; та же ссылка в течение 2 с — дубль (false).</summary>
    public static bool CheckRateLimit(Guid profileId, string? url = null)
    {
        var now = DateTime.UtcNow;
        lock (RateGate)
        {
            if (url != null && LastOpen.TryGetValue(profileId, out var last) &&
                string.Equals(last.Url, url, StringComparison.Ordinal) && now - last.At < TimeSpan.FromSeconds(2))
                return false;
            if (!RecentOpens.TryGetValue(profileId, out var list)) RecentOpens[profileId] = list = new List<DateTime>();
            list.RemoveAll(t => now - t > TimeSpan.FromSeconds(10));
            if (list.Count >= 3) return false;
            list.Add(now);
            if (url != null) LastOpen[profileId] = (url, now);
            return true;
        }
    }

    // ---------- обработка команды владельцем сессии (GUI или CLI-супервизор) ----------

    /// <summary>Клиент канала — приложение этого профиля или Persona.exe (помощник --open-browser).</summary>
    public static bool IsTrustedClient(int clientPid, Guid profileId, string? appExecutable = null, string? clientPath = null)
    {
        var path = !string.IsNullOrEmpty(clientPath) ? clientPath : (clientPid > 0 ? Native.ProcessPath(clientPid) : null);
        if (path == null) return false;
        static bool Same(string a, string? b) => b != null && string.Equals(Path.GetFullPath(a), Path.GetFullPath(b), StringComparison.OrdinalIgnoreCase);
        try
        {
            if (Same(path, Environment.ProcessPath)) return true;
            if (Same(path, appExecutable)) return true;
            if (Same(path, ProcessRegistry.Entry(profileId)?.AppExecutable)) return true;
        }
        catch { }
        return false;
    }

    /// <summary>
    /// Полная обработка строки «open-browser …»: формат → клиент → RuntimeManager.HandleOpenBrowserAsync.
    /// null — открыто (или дубль проигнорирован); иначе текст для уведомления пользователю.
    /// </summary>
    public static async Task<string?> HandleCommandAsync(RuntimeManager runtime, string line, int clientPid,
                                                         Func<Guid, Profile?>? lookupProfile = null, string? clientPath = null)
    {
        if (!TryParseCommand(line, out var id, out var url))
            return "Ссылка входа отклонена: неверная команда или адрес не из списка сайтов входа.";
        if (!IsTrustedClient(clientPid, id, runtime.AppExecutable(id), clientPath))
            return "Ссылка входа отклонена: запрос пришёл не от приложения профиля.";
        try
        {
            await runtime.HandleOpenBrowserAsync(id, url, lookupProfile?.Invoke(id));
            return null;
        }
        catch (Exception e)
        {
            return "Ссылка входа не открыта: " + e.Message;
        }
    }

    // ---------- Persona.exe --open-browser <guid> <b64:…|https://…> ----------

    /// <summary>
    /// Помощник (запускается DLL, если канал недоступен). Не берёт мьютекс GUI, не владеет браузером
    /// (иначе job killOnClose закрыл бы его вместе с помощником) и никогда не открывает системный браузер.
    /// Коды: 0 — передано владельцу; 2 — некому передать; 64 — аргументы; 65 — ссылка отклонена.
    /// </summary>
    public static int RunHelper(string[] args)
    {
        if (args.Length < 3 || !Guid.TryParseExact(args[1], "D", out var id)) return 64;
        string raw;
        var arg = args[2];
        if (arg.StartsWith("b64:", StringComparison.Ordinal))
        {
            if (!TryDecodeB64Url(arg[4..], out raw)) return 65;
        }
        else raw = arg;
        if (!TryNormalize(raw, out var url)) return 65;

        var line = FormatCommand(id, url);
        RegistryEntry? entry = null;
        try { entry = ProcessRegistry.Entry(id); } catch { }
        var cliOwner = entry is { SupervisorKind: "cli" } && ProcessRegistry.IsSupervisorAlive(entry);
        if (cliOwner)
        {
            if (CommandPipe.Send(CommandPipe.CliName(id), line, requireSameExe: true)) return 0;
            if (CommandPipe.Send(CommandPipe.GuiName(), line, attempts: 1, requireSameExe: true)) return 0;
        }
        else
        {
            if (CommandPipe.Send(CommandPipe.GuiName(), line, requireSameExe: true)) return 0;
            if (entry != null && CommandPipe.Send(CommandPipe.CliName(id), line, attempts: 1, requireSameExe: true)) return 0;
        }
        return 2;
    }

    // ---------- самопроверка: Persona.exe --selftest-authlinks ----------

    private enum Expect { Accept, Reject, Either }

    /// <summary>Строгая проверка уже очищенного URL.</summary>
    public static int SelfTest(Action<string> output)
    {
        var vectors = new (string Input, Expect Want, string? Canonical)[]
        {
            ("https://claude.ai/login/app-google-auth?x=1", Expect.Accept, "https://claude.ai/login/app-google-auth?x=1"),
            ("HTTPS://Claude.AI/", Expect.Accept, "https://claude.ai/"),
            ("https://claude.ai:443/x", Expect.Accept, "https://claude.ai/x"),
            ("https://claude.ai./x", Expect.Accept, null),
            ("http://claude.ai/magic-link#t", Expect.Accept, "http://claude.ai/magic-link#t"),
            ("https://www.claude.com", Expect.Accept, "https://www.claude.com/"),
            ("https://anthropic.com/a", Expect.Accept, "https://anthropic.com/a"),
            ("https://accounts.google.com/o/oauth2/v2/auth?client_id=1&state=abc", Expect.Accept, null),
            // OpenAI / ChatGPT OAuth
            ("https://auth.openai.com/authorize?client_id=app_1&response_type=code&state=abc", Expect.Accept,
             "https://auth.openai.com/authorize?client_id=app_1&response_type=code&state=abc"),
            ("https://auth.openai.com/authorize?client_id=app_1&redirect_uri=https%3A%2F%2Fchatgpt.com%2Fapi%2Fauth%2Fcallback%2Fopenai&state=abc", Expect.Accept, null),
            ("HTTPS://Auth.OpenAI.com/log-in", Expect.Accept, "https://auth.openai.com/log-in"),
            ("https://chatgpt.com/auth/login", Expect.Accept, "https://chatgpt.com/auth/login"),
            ("https://chatgpt.com:443/", Expect.Accept, "https://chatgpt.com/"),
            ("https://chatgpt.com./auth/login", Expect.Accept, null),
            ("https://www.chatgpt.com", Expect.Accept, "https://www.chatgpt.com/"),
            ("https://openai.com/", Expect.Accept, "https://openai.com/"),
            ("https://www.openai.com/x", Expect.Accept, "https://www.openai.com/x"),
            ("https://claude.ai\\login", Expect.Either, null),
            ("https://claude%2Eai/", Expect.Either, null),
            ("https://claude\u3002ai/", Expect.Either, "https://claude.ai/"),
            ("\"https://claude.ai/\"", Expect.Reject, null),   // кавычки снимает DLL, сюда приходит чистый URL
            ("https://user@claude.ai/", Expect.Reject, null),
            ("https://user:pass@claude.ai/", Expect.Reject, null),
            ("https://claude.ai:99999/", Expect.Reject, null),
            ("https://claude.ai/a b", Expect.Reject, null),
            ("https://claude.ai/a\nb", Expect.Reject, null),
            ("https://claude.ai/\"x", Expect.Reject, null),
            ("https://claude.ai/<x>", Expect.Reject, null),
            ("https://support.claude.com/en/articles/1", Expect.Reject, null),
            ("https://docs.anthropic.com", Expect.Reject, null),
            ("https://status.anthropic.com", Expect.Reject, null),
            ("https://evilclaude.ai", Expect.Reject, null),
            ("https://claude.ai.evil.com", Expect.Reject, null),
            ("https://claude.ai@evil.com", Expect.Reject, null),
            ("https://evil.com\\@claude.ai", Expect.Reject, null),
            ("https://mail.google.com", Expect.Reject, null),
            ("https://myaccount.google.com", Expect.Reject, null),
            ("https://[::1]/", Expect.Reject, null),
            ("https://127.0.0.1/", Expect.Reject, null),
            ("mailto:x@claude.ai", Expect.Reject, null),
            ("claude://login", Expect.Reject, null),
            (@"C:\x\y.pdf", Expect.Reject, null),
            ("ftp://claude.ai/", Expect.Reject, null),
            ("", Expect.Reject, null),
            // OpenAI / ChatGPT: учётные данные, плохой порт/синтаксис, чужие и соседние домены
            ("https://user@auth.openai.com/authorize", Expect.Reject, null),
            ("https://user:pass@chatgpt.com/", Expect.Reject, null),
            ("https://auth.openai.com:99999/", Expect.Reject, null),
            ("https://chatgpt.com/a b", Expect.Reject, null),
            ("https://auth.openai.com/<x>", Expect.Reject, null),
            ("\"https://chatgpt.com/\"", Expect.Reject, null),
            ("https://evilopenai.com", Expect.Reject, null),
            ("https://evilchatgpt.com/", Expect.Reject, null),
            ("https://chatgpt.com.evil.com", Expect.Reject, null),
            ("https://auth.openai.com.evil.com/", Expect.Reject, null),
            ("https://chatgpt.com@evil.com/", Expect.Reject, null),
            ("https://platform.openai.com", Expect.Reject, null),
            ("https://api.openai.com/v1", Expect.Reject, null),
            ("https://help.openai.com/", Expect.Reject, null),
            ("http://auth.openai.com:8080x/", Expect.Reject, null),
        };

        int failed = 0, total = 0;
        foreach (var (input, want, canonical) in vectors)
        {
            total++;
            var ok = TryNormalize(input, out var got);
            var pass = want switch
            {
                Expect.Accept => ok && (canonical == null || got == canonical),
                Expect.Reject => !ok,
                _ => !ok || (IsAuthHost(new Uri(got).IdnHost) && (canonical == null || got == canonical)),
            };
            if (!pass) failed++;
            output($"{(pass ? "PASS" : "FAIL")}  {(ok ? "accept" : "reject"),-6} (want {want.ToString().ToLowerInvariant(),-6})  {Printable(input)}{(ok ? "  → " + got : "")}");
        }

        // Список хостов совпадает с kDefaultHosts из native/auth_url.h (auth_url_test.cpp сверяет ту же строку).
        total++;
        var hostsOk = HostsCsv == "claude.ai,www.claude.ai,claude.com,www.claude.com,anthropic.com,www.anthropic.com,accounts.google.com,"
                                + "chatgpt.com,www.chatgpt.com,auth.openai.com,openai.com,www.openai.com";
        if (!hostsOk) failed++;
        output($"{(hostsOk ? "PASS" : "FAIL")}  default hosts == native kDefaultHosts");

        // Команда канала: формат → разбор → тот же канонический URL.
        total++;
        var id = Guid.NewGuid();
        var url = "https://claude.ai/login?redirect=%2F&state=\u00e9x";
        var cmdOk = TryNormalize(url, out var canon) && TryParseCommand(FormatCommand(id, canon), out var pid, out var purl)
                    && pid == id && purl == canon
                    && !TryParseCommand("open-browser " + id + " not*base64", out _, out _)
                    && !TryParseCommand("open-browser " + id + " " + EncodeB64Url("https://evil.com/"), out _, out _)
                    && !TryParseCommand("open-browser " + id + " " + EncodeB64Url("https://claude.ai/") + "\nshow", out _, out _)
                    && !TryParseCommand("show", out _, out _);
        if (!cmdOk) failed++;
        output($"{(cmdOk ? "PASS" : "FAIL")}  command round-trip");

        // base64url.
        total++;
        var b64Ok = EncodeB64Url("f") == "Zg" && EncodeB64Url("fo") == "Zm8" && EncodeB64Url("foo") == "Zm9v"
                    && EncodeB64Url("?>?") == "Pz4_" && EncodeB64Url("~~~") == "fn5-"
                    && TryDecodeB64Url("Pz4_", out var q) && q == "?>?"
                    && !TryDecodeB64Url("-_8", out _)   // байты FB FF — не UTF-8
                    && !TryDecodeB64Url("Zg=", out _) && !TryDecodeB64Url("A", out _)
                    && TryDecodeB64Url(EncodeB64Url("https://claude.ai/é"), out var rt) && rt == "https://claude.ai/é";
        if (!b64Ok) failed++;
        output($"{(b64Ok ? "PASS" : "FAIL")}  base64url");

        // Частота: 3 за 10 с, дубль той же ссылки за 2 с.
        total++;
        var rid = Guid.NewGuid();
        var rateOk = CheckRateLimit(rid, "https://claude.ai/a") && !CheckRateLimit(rid, "https://claude.ai/a")
                     && CheckRateLimit(rid, "https://claude.ai/b") && CheckRateLimit(rid, "https://claude.ai/c")
                     && !CheckRateLimit(rid, "https://claude.ai/d");
        if (!rateOk) failed++;
        output($"{(rateOk ? "PASS" : "FAIL")}  rate limit");

        output("");
        output($"{total - failed}/{total} passed");
        output("hosts: " + HostsCsv);
        return failed == 0 ? 0 : 1;
    }

    private static string Printable(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (var c in s)
            sb.Append(c is < ' ' or > '~' ? $"\\u{(int)c:X4}" : c.ToString());
        return sb.ToString();
    }
}
