using System.Runtime.InteropServices;

namespace Persona;

/// <summary>
/// Безголовые команды (для проверки и автоматизации):
///   --selftest &lt;профиль&gt;   поднять локальный прокси, проверить IP через него, вывести страну/город/таймзону
///   --launch &lt;профиль&gt;     запустить профиль и держать супервизор, пока приложение не завершится
///                          (канал Persona.CLI.&lt;SID&gt;.&lt;id&gt; принимает ссылки входа от приложения профиля)
///   --stop &lt;профиль&gt;       остановить профиль, запущенный из любого экземпляра Persona
///   --list                 список профилей и состояние
///   --cleanup              убрать «осиротевшие» сессии
///   --import-profile &lt;файл&gt; --name &lt;имя&gt; [--tz TZ] [--locale L]
///   --exec-hook &lt;system.json&gt; &lt;exe&gt; [арг...]  запустить процесс под persona-hook64.dll
///   --test-hook &lt;профиль&gt;  показать system.json (маршрут ссылок входа, RDP, CPU) и найти DLL
///   --selftest-authlinks   проверить разбор ссылок входа
///   --selftest-cng         проверить изоляцию и очистку ключей Windows CNG/TPM (device-registry-*)
/// Обрабатываются в Program.Main до этого класса (без консоли): --stop-all, --cleanup-for-uninstall, --minimized,
/// --open-profile, --open-url, --open-browser, --install-guard, --uninstall-guard.
/// </summary>
public static class Cli
{
    public static readonly HashSet<string> Commands = new()
    {
        "--selftest", "--launch", "--stop", "--list", "--import-profile", "--cleanup", "--exec-hook", "--test-hook",
        "--selftest-authlinks", "--selftest-cng",
    };

    [DllImport("kernel32.dll")] private static extern bool AttachConsole(int pid);

    public static void Out(string s) => Console.Out.WriteLine(s);
    public static void Err(string s) => Console.Error.WriteLine(s);

    public static int Run(string[] args)
    {
        AttachConsole(-1);   // Persona.exe — оконное приложение; выводим в консоль, из которой его вызвали
        try { Console.OutputEncoding = System.Text.Encoding.UTF8; } catch { }
        Out("");
        return RunAsync(args).GetAwaiter().GetResult();
    }

    private static async Task<int> RunAsync(string[] args)
    {
        var cmd = args[0];
        var rest = args.Skip(1).ToArray();
        var store = new ProfileStore();
        switch (cmd)
        {
            case "--list":
            {
                var entries = ProcessRegistry.All();
                foreach (var p in store.Profiles)
                {
                    var running = entries.Any(e => e.ProfileId == p.Id && ProcessRegistry.IsSupervisorAlive(e));
                    Out($"{(running ? "●" : "○")} {p.Name}  [{p.Proxy.Type.Title()} {p.Proxy.Host}:{p.Proxy.Port}]  {p.Timezone}  {p.Locale}");
                }
                return 0;
            }
            case "--cleanup":
            {
                var cleaned = ProcessRegistry.CleanupOrphans();
                Out("Очищено: " + (cleaned.Count == 0 ? "ничего" : string.Join(", ", cleaned)));
                return 0;
            }
            case "--import-profile":
                return ImportProfile(rest, store);
            case "--exec-hook":
                return ExecHook(rest);
            case "--selftest-authlinks":
                return AuthLinks.SelfTest(Out);
            case "--selftest-cng":
                return CngKeys.SelfTest(Out);
        }
        if (rest.Length == 0 || store.Match(rest[0]) is not { } profile)
        {
            Err("Профиль не найден: " + (rest.FirstOrDefault() ?? "(не указан)"));
            return 64;
        }
        return cmd switch
        {
            "--selftest" => await SelfTest(profile),
            "--launch" => await Launch(profile),
            "--stop" => await Stop(profile),
            "--test-hook" => TestHook(profile),
            _ => 64,
        };
    }

    private static string? Value(string flag, string[] args)
    {
        var i = Array.IndexOf(args, flag);
        return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
    }

    private static int ImportProfile(string[] args, ProfileStore store)
    {
        if (args.Length == 0 || args[0].StartsWith("--") || !File.Exists(args[0])
            || ProxyStringParser.Parse(File.ReadAllText(args[0])) is not { } parsed)
        {
            Err("Не удалось прочитать/разобрать файл прокси");
            return 65;
        }
        var name = Value("--name", args) ?? "Imported";
        var profile = store.Match(name) ?? new Profile();
        profile.Name = name;
        profile.Proxy = new ProxyConfig
        {
            Type = parsed.Type ?? ProxyType.Socks5, Host = parsed.Host, Port = parsed.Port,
            Username = parsed.Username, Password = parsed.Password,
        };
        if (Value("--tz", args) is { } tz) { profile.Timezone = tz; profile.AutoFromProxy = false; }
        if (Value("--locale", args) is { } l) { profile.Locale = l; profile.AutoFromProxy = false; }
        store.Upsert(profile);
        Out($"Профиль «{name}» сохранён ({profile.Id}).");
        return 0;
    }

    private static async Task<int> SelfTest(Profile profile)
    {
        Out("password: " + (profile.Proxy.Password.Length == 0 ? "не задан" : "задан"));
        try
        {
            var info = await Tunnel.WithEphemeral(profile.Proxy, profile.Proxy.Password, port => NetCheck.IpInfo(port));
            var result = IPCheckResult.Evaluate(info, profile);
            Out($"country={info.Country ?? "?"} city={info.City ?? "?"} timezone={info.Timezone ?? "?"}");
            Out($"profile: timezone={profile.Timezone} locale={profile.Locale}");
            foreach (var w in result.Warnings) Out("WARN: " + w);
            var fw = Firewall.Status();
            Out($"firewall guard: installed={fw.Installed} alive={fw.Alive} version={fw.Version}");
            if (fw.Installed && fw.Alive)
            {
                var pr = Firewall.Probe();
                Out("firewall probe: " + pr.Raw);
            }
            Out(result.Warnings.Count == 0 ? "RESULT: OK" : "RESULT: OK (есть предупреждения)");
            return 0;
        }
        catch (Exception e)
        {
            Err("SELFTEST FAILED: " + e.Message);
            return 1;
        }
    }

    private static async Task<int> Launch(Profile profile)
    {
        var rt = new RuntimeManager("cli");
        rt.Event += (text, _) => Err(text);
        rt.ProfileAutoUpdated += p =>
        {
            new ProfileStore().Patch(p.Id, cur =>
            {
                cur.Timezone = p.Timezone;
                cur.Locale = p.Locale;
                cur.DetectedPlace = p.DetectedPlace;
                cur.DetectedCountry = p.DetectedCountry;
                cur.DetectedProxyKey = p.DetectedProxyKey;
                cur.Ipv6Detected = p.Ipv6Detected;
            });
            Out($"auto-region: {p.DetectedPlace ?? "?"} -> timezone={p.Timezone} locale={p.Locale}");
        };
        rt.CleanupOrphans();
        rt.StartMonitoring();

        var id = profile.Id;
        // Канал супервизора: DLL приложения шлёт сюда «open-browser» (маршрут ссылок входа в system.json).
        // Поднимаем до запуска приложения, чтобы ранний клик «Войти» не потерялся.
        using var pipeCts = new CancellationTokenSource();
        CommandPipe.Serve(CommandPipe.CliName(id), (line, clientPid, clientPath) =>
        {
            if (!AuthLinks.IsCommand(line)) return;
            _ = Task.Run(async () =>
            {
                var error = await AuthLinks.HandleCommandAsync(rt, line, clientPid, gid => gid == id ? profile : null, clientPath);
                Err(error ?? "auth-link: ссылка входа открыта в браузере профиля");
            });
        }, pipeCts.Token);

        try
        {
            await rt.Start(profile);
            if (rt.State(id).Kind != ProfileStateKind.Running)
            {
                Err("Запуск не удался: " + rt.State(id).Message);
                return 1;
            }
            var entry = ProcessRegistry.Entry(id);
            Out($"RUNNING profile={profile.Name} mode={profile.IsolationMode} app-pid={entry?.AppPid ?? 0} port={entry?.Port ?? 0}");
            Out("data-dir=" + (entry?.UserDataDir ?? profile.DataDirectory));

            var stopRequested = new TaskCompletionSource();
            Console.CancelKeyPress += (_, e) => { e.Cancel = true; stopRequested.TrySetResult(); };
            while (rt.State(id).IsActive)
            {
                if (stopRequested.Task.IsCompleted) { await rt.Stop(id); break; }
                await Task.Delay(500);
            }
        }
        finally
        {
            pipeCts.Cancel();
        }
        var final = rt.State(id);
        if (final.Kind == ProfileStateKind.Failed) { Err("Завершено: " + final.Message); return 2; }
        Out("STOPPED profile=" + profile.Name);
        return 0;
    }

    private static async Task<int> Stop(Profile profile)
    {
        if (ProcessRegistry.Entry(profile.Id) is not { } entry)
        {
            Out($"Профиль «{profile.Name}» не запущен");
            return 0;
        }
        if (ProcessRegistry.IsSupervisorAlive(entry))
        {
            File.WriteAllText(Paths.StopRequest(profile.Id), "");
            for (int i = 0; i < 300; i++)
            {
                if (ProcessRegistry.Entry(profile.Id) == null) { Out("STOPPED profile=" + profile.Name); return 0; }
                await Task.Delay(100);
            }
            Err("Супервизор не ответил — принудительная остановка");
        }
        ProcessRegistry.ForceCleanup(entry);
        Out("STOPPED (forced) profile=" + profile.Name);
        return 0;
    }

    private static int ExecHook(string[] args)
    {
        if (args.Length < 2)
        {
            Err("Использование: --exec-hook <system.json> <exe> [args...]");
            return 64;
        }
        var sysJson = Path.GetFullPath(args[0]);
        var exe = args[1];
        var childArgs = args.Skip(2).ToList();
        if (!File.Exists(sysJson)) { Err("Файл system.json не найден: " + sysJson); return 65; }
        var dll = HookInjector.Locate();
        if (dll == null) { Err($"Не найден {HookInjector.DllName}"); return 65; }

        var env = Environment.GetEnvironmentVariables().Cast<System.Collections.DictionaryEntry>()
            .ToDictionary(e => (string)e.Key, e => (string?)e.Value ?? "", StringComparer.OrdinalIgnoreCase);
        env["PERSONA_SYSTEM_JSON"] = sysJson;
        env["PERSONA_SYSTEM_CFG"] = File.ReadAllText(sysJson);
        env.Remove("CLIENTNAME");
        try
        {
            var obj = System.Text.Json.JsonSerializer.Deserialize<SystemProfile>(env["PERSONA_SYSTEM_CFG"], JsonOpts.Options);
            if (obj != null)
            {
                LaunchSpec.ApplySessionAndIdentityEnv(env, null, obj);
                if (obj.SpoofIdentity)
                {
                    env["COMPUTERNAME"] = obj.ComputerName;
                    env["USERDOMAIN"] = obj.ComputerName;
                    env["USERDOMAIN_ROAMINGPROFILE"] = obj.ComputerName;
                    env["LOGONSERVER"] = @"\\" + obj.ComputerName;
                }
                if (obj.SpoofTimezone && !string.IsNullOrWhiteSpace(obj.TimezoneIana) &&
                    Environment.GetEnvironmentVariable("PERSONA_NO_TZ_ENV") != "1")
                {
                    env["TZ"] = obj.TimezoneIana;
                }
                if (!string.IsNullOrWhiteSpace(obj.PreserveProxyUrl) && !env.ContainsKey("HTTP_PROXY"))
                {
                    foreach (var k in new[] { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "GLOBAL_AGENT_HTTP_PROXY", "npm_config_proxy", "npm_config_https_proxy" })
                        env[k] = obj.PreserveProxyUrl;
                    if (!string.IsNullOrWhiteSpace(obj.PreserveNoProxy))
                    {
                        env["NO_PROXY"] = obj.PreserveNoProxy;
                        env["GLOBAL_AGENT_NO_PROXY"] = obj.PreserveNoProxy;
                    }
                    env["NODE_USE_ENV_PROXY"] = "1";
                }
            }
        }
        catch { }

        var logPath = Path.Combine(Path.GetTempPath(), $"persona-exechook-{Guid.NewGuid():N}.log");
        int exitCode = 1;
        var done = new ManualResetEventSlim(false);
        using var jp = JobProcess.Start(exe, childArgs, env, Environment.CurrentDirectory, logPath,
            killOnClose: true, beforeResume: h => HookInjector.Inject(h, dll, sysJson),
            onExited: code => { exitCode = code; done.Set(); });
        if (!jp.IsRunning) done.Set();
        done.Wait(TimeSpan.FromSeconds(120));
        jp.Dispose();
        if (File.Exists(logPath))
        {
            var txt = File.ReadAllText(logPath);
            if (!string.IsNullOrEmpty(txt)) Console.Out.Write(txt);
            try { File.Delete(logPath); } catch { }
        }
        return exitCode;
    }

    private static int TestHook(Profile profile)
    {
        var appExe = AppInfo.TryLoad(profile.AppPath, out var app) ? app!.Executable : null;
        var jsonPath = Paths.SystemProfileFile(profile.Id);
        // Работающее приложение перечитывает system.json (дочерние процессы) — его не переписываем.
        var running = ProcessRegistry.Entry(profile.Id) is { } e && ProcessRegistry.IsSupervisorAlive(e);
        var sp = running ? SystemProfile.Load(profile.Id) ?? SystemProfile.Ensure(profile) : SystemProfile.PrepareForLaunch(profile, appExe, appEngine: app?.Engine);
        Out("system.json: " + jsonPath + (running ? " (профиль запущен — файл не изменялся)" : ""));
        Out($"mode: {profile.IsolationMode} ({profile.IsolationMode.Title()}) needsHook={LaunchSpec.NeedsHook(profile, app?.Engine)}");
        Out("summary: " + sp.Summary);
        Out($"timezone: mode={profile.TimeZoneMode} spoofTz={sp.SpoofTimezone} iana={sp.TimezoneIana ?? "-"} win={sp.WindowsTimezone ?? "-"} geo={sp.GeoIso2 ?? "-"}");
        Out($"locale: spoofLocale={sp.SpoofLocale} locale={sp.LocaleName ?? "-"} primary={sp.PrimaryLanguage ?? "-"} lcid=0x{sp.LocaleLcid:X4}");
        Out($"dns: blockLocalDns={sp.BlockLocalDns} exes={sp.DnsBlockExes ?? "-"}");
        // Токен не печатается: им локальный прокси профиля пускает DLL к /_persona_dns.
        if (sp.DnsProxyPort != 0)
            Out($"dns-proxy: dnsProxyPort={sp.DnsProxyPort} token={(SystemProfile.IsValidDnsProxyToken(sp.DnsProxyToken) ? "задан" : "неверный")}");
        else if (sp.BlockLocalDns && !running)
            Out("dns-proxy: порт и токен DNS через прокси записываются только при запуске профиля (GUI или --launch)");
        Out($"session: hideRemoteSession={sp.HideRemoteSession} mainExe={sp.MainExe ?? "-"} cngKeyPrefix={sp.CngKeyPrefix ?? "-"} cngLegacy={sp.CngLegacyFallback}");
        var cpu = string.IsNullOrEmpty(sp.CpuIdentifier) ? SystemProfile.CpuSignature(sp.CpuModel, sp.CpuVendor) : (sp.CpuIdentifier, sp.CpuLevel, sp.CpuRevision);
        Out($"cpu: {cpu.Item1} level={cpu.Item2} revision={cpu.Item3}");
        Out($"auth-links: profile={profile.RouteAuthLinks} system.json={sp.RouteAuthLinks} exe={sp.AuthRouteExe ?? "-"} dir={sp.AuthRouteDir ?? "-"} pipe={sp.PersonaPipe ?? "-"}");
        if (!running && profile.RouteAuthLinks)
            Out("auth-links: маршрут (канал/exe владельца) записывается только при запуске профиля (GUI или --launch)");
        if (app != null)
            Out($"app: engine={app.Engine} scheme={ClaudeLinks.SchemeFor(app) ?? "-"} authLinks={LaunchSpec.SupportsAuthLinks(app)}");
        if (File.Exists(Paths.SystemBrowserProfileFile(profile.Id)))
            Out("system-browser.json: " + Paths.SystemBrowserProfileFile(profile.Id));
        var dll = HookInjector.Locate();
        if (dll == null) { Err($"Не найден {HookInjector.DllName}"); return 1; }
        Out("dll: " + dll);
        return 0;
    }
}
