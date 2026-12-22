using System.Diagnostics;
using System.Globalization;
using System.Text;

namespace Persona.Runtime;

/// <summary>Короткие служебные команды (tzutil, schtasks, powershell) без окна консоли.</summary>
public static class Proc
{
    public sealed record Result(int Code, string Output);

    private static bool _codePagesRegistered;

    public static Encoding OemEncoding()
    {
        if (!_codePagesRegistered)
        {
            _codePagesRegistered = true;
            Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        }
        try { return Encoding.GetEncoding(CultureInfo.CurrentCulture.TextInfo.OEMCodePage); }
        catch { return Encoding.UTF8; }
    }

    public static Result Run(string exe, IEnumerable<string> args, int timeoutMs = 30000,
                             Encoding? outputEncoding = null, CancellationToken ct = default)
    {
        var enc = outputEncoding ?? Encoding.UTF8;
        var psi = new ProcessStartInfo(exe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = enc,
            StandardErrorEncoding = enc,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi) ?? throw new PersonaException("Не удалось запустить " + exe);
        using var reg = ct.Register(() => { try { p.Kill(entireProcessTree: true); } catch { } });
        var so = p.StandardOutput.ReadToEndAsync();
        var se = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(timeoutMs))
        {
            try { p.Kill(entireProcessTree: true); } catch { }
            Task.WaitAll(new Task[] { so, se }, 1000);
            return new Result(-1, ct.IsCancellationRequested ? "отменено" : "таймаут");
        }
        Task.WaitAll(new Task[] { so, se }, 2000);
        var outStr = so.IsCompletedSuccessfully ? so.Result : "";
        var errStr = se.IsCompletedSuccessfully ? se.Result : "";
        return new Result(p.ExitCode, outStr + errStr);
    }

    public static string System32(string exe) => Path.Combine(Environment.SystemDirectory, exe);
}
