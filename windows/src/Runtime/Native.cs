using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Persona.Runtime;

/// <summary>Win32 API, которых нет в .NET.</summary>
internal static class Native
{
    // ---------- процессы ----------

    public const uint CREATE_SUSPENDED = 0x00000004;
    public const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
    public const uint CREATE_NO_WINDOW = 0x08000000;
    public const uint CREATE_NEW_PROCESS_GROUP = 0x00000200;
    public const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
    public const int STARTF_USESTDHANDLES = 0x00000100;
    public static readonly IntPtr PROC_THREAD_ATTRIBUTE_HANDLE_LIST = (IntPtr)0x00020002;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct STARTUPINFO
    {
        public int cb;
        public string? lpReserved, lpDesktop, lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct STARTUPINFOEX
    {
        public STARTUPINFO StartupInfo;
        public IntPtr lpAttributeList;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool CreateProcessW(string? lpApplicationName, StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, bool bInheritHandles, uint dwCreationFlags,
        IntPtr lpEnvironment, string? lpCurrentDirectory, ref STARTUPINFOEX lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool InitializeProcThreadAttributeList(IntPtr lpAttributeList, int dwAttributeCount, int dwFlags, ref IntPtr lpSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool UpdateProcThreadAttribute(IntPtr lpAttributeList, uint dwFlags, IntPtr Attribute,
        IntPtr lpValue, IntPtr cbSize, IntPtr lpPreviousValue, IntPtr lpReturnSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);

    [DllImport("kernel32.dll", SetLastError = true)] public static extern uint ResumeThread(IntPtr hThread);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool TerminateProcess(IntPtr h, uint code);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool SetHandleInformation(IntPtr h, int mask, int flags);

    public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    public const uint PROCESS_TERMINATE = 0x0001;
    public const uint SYNCHRONIZE = 0x00100000;
    public const uint STILL_ACTIVE = 259;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageNameW(IntPtr h, int flags, StringBuilder name, ref int size);

    /// <summary>Полный путь exe процесса (null — процесса нет или нет доступа).</summary>
    public static string? ProcessPath(int pid)
    {
        var h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(4096);
            int size = sb.Capacity;
            return QueryFullProcessImageNameW(h, 0, sb, ref size) ? sb.ToString(0, size) : null;
        }
        finally { CloseHandle(h); }
    }

    public static bool IsAlive(int pid)
    {
        if (pid <= 0) return false;
        var h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return false;
        try { return GetExitCodeProcess(h, out var code) && code == STILL_ACTIVE; }
        finally { CloseHandle(h); }
    }

    public static void Kill(int pid)
    {
        var h = OpenProcess(PROCESS_TERMINATE, false, pid);
        if (h == IntPtr.Zero) return;
        try { TerminateProcess(h, 1); } finally { CloseHandle(h); }
    }

    // ---------- Job objects + Completion Port ----------

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr CreateJobObjectW(IntPtr attrs, string? name);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool TerminateJobObject(IntPtr job, uint exitCode);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool SetInformationJobObject(IntPtr job, int infoClass, IntPtr info, int size);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool QueryInformationJobObject(IntPtr job, int infoClass, IntPtr info, int size, out int returned);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr CreateIoCompletionPort(IntPtr fileHandle, IntPtr existingPort, UIntPtr completionKey, uint concurrentThreads);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetQueuedCompletionStatus(IntPtr completionPort, out uint bytesTransferred, out UIntPtr completionKey, out IntPtr overlapped, uint ms);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool PostQueuedCompletionStatus(IntPtr completionPort, uint bytesTransferred, UIntPtr completionKey, IntPtr overlapped);

    public const int JobObjectBasicProcessIdList = 3;
    public const int JobObjectAssociateCompletionPortInformation = 7;
    public const int JobObjectExtendedLimitInformation = 9;
    public const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000;
    public const uint JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO = 4;

    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_ASSOCIATE_COMPLETION_PORT
    {
        public IntPtr CompletionKey;
        public IntPtr CompletionPort;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit, PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass, SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct IO_COUNTERS { public ulong a, b, c, d, e, f; }

    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
    }

    /// <summary>PID всех процессов в job (динамически расширяет буфер при >1024 процессов).</summary>
    public static List<int> JobProcessIds(IntPtr job)
    {
        int max = 1024;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            int size = 8 + IntPtr.Size * max;
            var buf = Marshal.AllocHGlobal(size);
            try
            {
                if (!QueryInformationJobObject(job, JobObjectBasicProcessIdList, buf, size, out _))
                {
                    if (Marshal.GetLastWin32Error() == 234 /* ERROR_MORE_DATA */)
                    {
                        int total = Marshal.ReadInt32(buf, 0);
                        max = Math.Max(max * 2, total + 64);
                        continue;
                    }
                    return new();
                }
                int count = Marshal.ReadInt32(buf, 4);
                var list = new List<int>(count);
                for (int i = 0; i < count; i++) list.Add((int)Marshal.ReadIntPtr(buf, 8 + i * IntPtr.Size));
                return list;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        return new();
    }

    // ---------- окна ----------

    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out int pid);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern IntPtr GetWindow(IntPtr hWnd, uint cmd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern bool PostMessageW(IntPtr hWnd, uint msg, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int cmd);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool AllowSetForegroundWindow(int pid);

    public const uint WM_CLOSE = 0x0010;
    public const uint GW_OWNER = 4;
    public const int SW_RESTORE = 9;

    /// <summary>Видимые окна верхнего уровня (без владельца) процессов из набора PID.</summary>
    public static List<IntPtr> TopWindows(ICollection<int> pids, bool visibleOnly = true)
    {
        var result = new List<IntPtr>();
        EnumWindows((h, _) =>
        {
            GetWindowThreadProcessId(h, out var pid);
            if (pids.Contains(pid) && GetWindow(h, GW_OWNER) == IntPtr.Zero && (!visibleOnly || IsWindowVisible(h)))
                result.Add(h);
            return true;
        }, IntPtr.Zero);
        return result;
    }

    // ---------- именованные каналы ----------

    /// <summary>PID процесса-клиента, подключившегося к серверному концу канала.</summary>
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint clientProcessId);

    /// <summary>PID процесса-сервера канала (проверка, что на том конце действительно Persona).</summary>
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint serverProcessId);

    // ---------- память ----------

    [DllImport("kernel32.dll")] public static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool SetProcessWorkingSetSizeEx(IntPtr hProcess, nint min, nint max, uint flags);

    /// <summary>Сбросить рабочий набор процесса (страницы уходят в standby, при обращении возвращаются).</summary>
    public static void TrimWorkingSet()
    {
        try { SetProcessWorkingSetSizeEx(GetCurrentProcess(), -1, -1, 0); } catch { }
    }

    // ---------- файлы ----------

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool CreateHardLinkW(string newFile, string existingFile, IntPtr reserved);

    // ---------- окружение ----------

    /// <summary>Блок окружения для CreateProcess (UTF-16, отсортирован, двойной \0 в конце).</summary>
    public static IntPtr BuildEnvironmentBlock(IDictionary<string, string> env)
    {
        var sb = new StringBuilder();
        foreach (var kv in env.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase))
        {
            if (kv.Key.Length == 0 || kv.Key.Contains('=') || kv.Key.Contains('\0') || kv.Value.Contains('\0')) continue;
            sb.Append(kv.Key).Append('=').Append(kv.Value).Append('\0');
        }
        if (sb.Length == 0) sb.Append('\0');
        sb.Append('\0');
        return Marshal.StringToHGlobalUni(sb.ToString());
    }

    /// <summary>Квотирование одного аргумента по правилам CommandLineToArgvW.</summary>
    public static string QuoteArg(string arg)
    {
        if (arg.Length > 0 && arg.IndexOfAny(new[] { ' ', '\t', '\n', '\v', '"' }) < 0) return arg;
        var sb = new StringBuilder("\"");
        for (int i = 0; i < arg.Length; i++)
        {
            int backslashes = 0;
            while (i < arg.Length && arg[i] == '\\') { backslashes++; i++; }
            if (i == arg.Length) { sb.Append('\\', backslashes * 2); break; }
            if (arg[i] == '"') { sb.Append('\\', backslashes * 2 + 1); sb.Append('"'); }
            else { sb.Append('\\', backslashes); sb.Append(arg[i]); }
        }
        sb.Append('"');
        return sb.ToString();
    }

    public static string CommandLine(string exe, IEnumerable<string> args) =>
        string.Join(" ", new[] { QuoteArg(exe) }.Concat(args.Select(QuoteArg)));

    public static Win32Exception LastError(string what) =>
        new(Marshal.GetLastWin32Error(), what + ": " + new Win32Exception(Marshal.GetLastWin32Error()).Message);
}

/// <summary>
/// Процесс приложения профиля внутри своего Job-объекта с KILL_ON_JOB_CLOSE:
/// отслеживает и главный процесс, и обнуление числа активных процессов (JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO)
/// для поддержки перезапуска Electron / лаунчер-заглушек.
/// </summary>
public sealed class JobProcess : IDisposable
{
    private IntPtr _job;
    private IntPtr _process;
    private IntPtr _iocp;
    private RegisteredWaitHandle? _wait;
    private ProcessWaitHandle? _waitEvent;
    private FileStream? _logStream;
    private volatile int _lastMainExitCode;
    private int _allExitedFired;
    private int _disposed;

    private sealed class ProcessWaitHandle : WaitHandle
    {
        public ProcessWaitHandle(IntPtr h) { SafeWaitHandle = new SafeWaitHandle(h, ownsHandle: false); }
    }

    public int Pid { get; private set; }
    public DateTime StartedAt { get; } = DateTime.Now;
    /// <summary>Вызывается, когда в Job-объекте не осталось ни одного активного процесса (код — код выхода главного процесса).</summary>
    public event Action<int>? Exited;

    private JobProcess() { }

    public static JobProcess Start(string exe, IReadOnlyList<string> args, IDictionary<string, string> env,
                                   string workDir, string? logPath, bool killOnClose = true,
                                   Action<IntPtr>? beforeResume = null, Action<int>? onExited = null)
    {
        var jp = new JobProcess();
        if (onExited != null) jp.Exited += onExited;

        jp._job = Native.CreateJobObjectW(IntPtr.Zero, null);
        if (jp._job == IntPtr.Zero) throw Native.LastError("CreateJobObject");

        var info = new Native.JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
        info.BasicLimitInformation.LimitFlags = killOnClose ? Native.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE : 0;
        unsafe
        {
            if (!Native.SetInformationJobObject(jp._job, Native.JobObjectExtendedLimitInformation, (IntPtr)(&info),
                    Marshal.SizeOf<Native.JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()))
            {
                jp.Dispose();
                throw Native.LastError("SetInformationJobObject");
            }
        }

        // IOCP для JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO (обработка перезапусков Electron без ложного kill switch).
        jp._iocp = Native.CreateIoCompletionPort(new IntPtr(-1), IntPtr.Zero, UIntPtr.Zero, 1);
        if (jp._iocp != IntPtr.Zero)
        {
            var cp = new Native.JOBOBJECT_ASSOCIATE_COMPLETION_PORT { CompletionKey = jp._job, CompletionPort = jp._iocp };
            unsafe
            {
                if (!Native.SetInformationJobObject(jp._job, Native.JobObjectAssociateCompletionPortInformation, (IntPtr)(&cp),
                        Marshal.SizeOf<Native.JOBOBJECT_ASSOCIATE_COMPLETION_PORT>()))
                {
                    Native.CloseHandle(jp._iocp);
                    jp._iocp = IntPtr.Zero;
                }
            }
        }

        var siEx = new Native.STARTUPINFOEX();
        siEx.StartupInfo.cb = Marshal.SizeOf<Native.STARTUPINFOEX>();
        bool inherit = false;
        IntPtr attrList = IntPtr.Zero;
        IntPtr handleArrayPtr = IntPtr.Zero;
        SafeFileHandle? logHandle = null;

        try
        {
            try
            {
                if (logPath != null)
                {
                    var fs = new FileStream(logPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
                    jp._logStream = fs;
                    logHandle = fs.SafeFileHandle;
                    var hRaw = logHandle.DangerousGetHandle();
                    if (Native.SetHandleInformation(hRaw, 1, 1))
                    {
                        siEx.StartupInfo.dwFlags = Native.STARTF_USESTDHANDLES;
                        siEx.StartupInfo.hStdOutput = hRaw;
                        siEx.StartupInfo.hStdError = hRaw;
                        siEx.StartupInfo.hStdInput = IntPtr.Zero;
                        inherit = true;

                        // Разрешаем наследование ТОЛЬКО одного дескриптора лога (предотвращаем утечку чужих pipe Proc.Run).
                        IntPtr listSize = IntPtr.Zero;
                        Native.InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref listSize);
                        if (listSize != IntPtr.Zero)
                        {
                            attrList = Marshal.AllocHGlobal(listSize);
                            if (Native.InitializeProcThreadAttributeList(attrList, 1, 0, ref listSize))
                            {
                                handleArrayPtr = Marshal.AllocHGlobal(IntPtr.Size);
                                Marshal.WriteIntPtr(handleArrayPtr, hRaw);
                                if (Native.UpdateProcThreadAttribute(attrList, 0, Native.PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                        handleArrayPtr, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero))
                                {
                                    siEx.lpAttributeList = attrList;
                                }
                                else
                                {
                                    Native.DeleteProcThreadAttributeList(attrList);
                                    Marshal.FreeHGlobal(attrList); attrList = IntPtr.Zero;
                                }
                            }
                            else
                            {
                                Marshal.FreeHGlobal(attrList); attrList = IntPtr.Zero;
                            }
                        }
                    }
                }

                var envBlock = Native.BuildEnvironmentBlock(env);
                try
                {
                    var cmd = new StringBuilder(Native.CommandLine(exe, args));
                    uint flags = Native.CREATE_SUSPENDED | Native.CREATE_UNICODE_ENVIRONMENT | Native.CREATE_NO_WINDOW;
                    if (siEx.lpAttributeList != IntPtr.Zero) flags |= Native.EXTENDED_STARTUPINFO_PRESENT;

                    if (!Native.CreateProcessW(exe, cmd, IntPtr.Zero, IntPtr.Zero, inherit, flags, envBlock, workDir, ref siEx, out var pi))
                        throw Native.LastError("CreateProcess " + Path.GetFileName(exe));

                    // Сразу снимаем FLAG_INHERIT с лога, чтобы посторонние потоки его не унаследовали
                    if (logHandle != null) Native.SetHandleInformation(logHandle.DangerousGetHandle(), 1, 0);

                    if (!Native.AssignProcessToJobObject(jp._job, pi.hProcess))
                    {
                        var err = Native.LastError("AssignProcessToJobObject");
                        Native.TerminateProcess(pi.hProcess, 1);
                        Native.CloseHandle(pi.hThread);
                        Native.CloseHandle(pi.hProcess);
                        throw err;
                    }
                    try
                    {
                        beforeResume?.Invoke(pi.hProcess);
                    }
                    catch
                    {
                        Native.TerminateProcess(pi.hProcess, 1);
                        Native.CloseHandle(pi.hThread);
                        Native.CloseHandle(pi.hProcess);
                        throw;
                    }
                    Native.ResumeThread(pi.hThread);
                    Native.CloseHandle(pi.hThread);
                    jp._process = pi.hProcess;
                    jp.Pid = pi.dwProcessId;
                }
                finally { Marshal.FreeHGlobal(envBlock); }
            }
            finally
            {
                if (attrList != IntPtr.Zero) { Native.DeleteProcThreadAttributeList(attrList); Marshal.FreeHGlobal(attrList); }
                if (handleArrayPtr != IntPtr.Zero) Marshal.FreeHGlobal(handleArrayPtr);
            }
        }
        catch
        {
            jp.Dispose();
            throw;
        }

        jp._waitEvent = new ProcessWaitHandle(jp._process);
        jp._wait = ThreadPool.RegisterWaitForSingleObject(jp._waitEvent, (_, _) =>
        {
            var ph = Volatile.Read(ref jp._process);
            if (ph != IntPtr.Zero && Native.GetExitCodeProcess(ph, out var code))
                jp._lastMainExitCode = (int)code;
            if (jp._iocp == IntPtr.Zero) jp.FireExitedOnce();
        }, null, Timeout.Infinite, executeOnlyOnce: true);

        if (jp._iocp != IntPtr.Zero)
        {
            var iocp = jp._iocp;
            var t = new Thread(() =>
            {
                while (Native.GetQueuedCompletionStatus(iocp, out var msg, out _, out _, uint.MaxValue))
                {
                    if (msg == Native.JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO)
                    {
                        Thread.Sleep(50); // даём WaitHandle обновить _lastMainExitCode
                        jp.FireExitedOnce();
                        break;
                    }
                    if (msg == 0 && Volatile.Read(ref jp._disposed) == 1) break;
                }
            }) { IsBackground = true, Name = "Persona job monitor" };
            t.Start();
        }
        return jp;
    }

    private void FireExitedOnce()
    {
        if (Interlocked.Exchange(ref _allExitedFired, 1) == 0)
            Exited?.Invoke(_lastMainExitCode);
    }

    public bool IsRunning
    {
        get
        {
            var ph = Volatile.Read(ref _process);
            if (ph != IntPtr.Zero && Native.GetExitCodeProcess(ph, out var c) && c == Native.STILL_ACTIVE) return true;
            var jh = Volatile.Read(ref _job);
            return jh != IntPtr.Zero && Native.JobProcessIds(jh).Count > 0;
        }
    }

    /// <summary>Все процессы приложения (главный + хелперы).</summary>
    public List<int> ProcessIds
    {
        get
        {
            var jh = Volatile.Read(ref _job);
            return jh == IntPtr.Zero ? new() : Native.JobProcessIds(jh);
        }
    }

    /// <summary>Вежливое закрытие: WM_CLOSE всем окнам верхнего уровня.</summary>
    public int RequestClose()
    {
        var wins = Native.TopWindows(ProcessIds, visibleOnly: true);
        foreach (var h in wins) Native.PostMessageW(h, Native.WM_CLOSE, IntPtr.Zero, IntPtr.Zero);
        return wins.Count;
    }

    public void KillAll()
    {
        var jh = Volatile.Read(ref _job);
        if (jh != IntPtr.Zero) Native.TerminateJobObject(jh, 1);
    }

    public bool BringToFront()
    {
        var wins = Native.TopWindows(ProcessIds, visibleOnly: true);
        if (wins.Count == 0)
        {
            // Fallback для приложений, скрывших окно в системный трей
            wins = Native.TopWindows(ProcessIds, visibleOnly: false);
        }
        if (wins.Count == 0) return false;
        foreach (var h in wins)
        {
            Native.ShowWindow(h, Native.IsIconic(h) ? Native.SW_RESTORE : 5 /* SW_SHOW */);
        }
        return Native.SetForegroundWindow(wins[0]);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 1) return;
        var w = Interlocked.Exchange(ref _wait, null);
        if (w != null)
        {
            using var done = new ManualResetEvent(false);
            if (w.Unregister(done)) done.WaitOne(2000);
        }
        Interlocked.Exchange(ref _waitEvent, null)?.Dispose();

        var iocp = Interlocked.Exchange(ref _iocp, IntPtr.Zero);
        if (iocp != IntPtr.Zero)
        {
            Native.PostQueuedCompletionStatus(iocp, 0, UIntPtr.Zero, IntPtr.Zero);
            Native.CloseHandle(iocp);
        }
        var proc = Interlocked.Exchange(ref _process, IntPtr.Zero);
        if (proc != IntPtr.Zero) Native.CloseHandle(proc);
        var job = Interlocked.Exchange(ref _job, IntPtr.Zero);
        if (job != IntPtr.Zero) Native.CloseHandle(job);
        Interlocked.Exchange(ref _logStream, null)?.Dispose();
    }
}
