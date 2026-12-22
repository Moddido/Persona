using System.Buffers.Binary;
using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using System.Text;

namespace Persona.Runtime;

/// <summary>
/// Внедрение нативной DLL persona-hook64.dll в приостановленный x64-процесс до ResumeThread:
///  1. VirtualAllocEx + WriteProcessMemory + CreateRemoteThread(LoadLibraryW)
///  2. Поиск удалённой базы модуля через EnumProcessModulesEx (LIST_MODULES_64BIT, динамический буфер)
///  3. Чтение RVA PersonaInit напрямую из PE-заголовков на диске (без LoadLibraryExW в процессе Persona)
///  4. Регистрация цели в CFG (если доступен SetProcessValidCallTargets) и CreateRemoteThread(PersonaInit)
/// </summary>
public static class HookInjector
{
    public const string DllName = "persona-hook64.dll";

    private const uint MEM_COMMIT = 0x1000;
    private const uint MEM_RESERVE = 0x2000;
    private const uint MEM_RELEASE = 0x8000;
    private const uint PAGE_READWRITE = 0x04;
    private const uint WAIT_OBJECT_0 = 0x00000000;
    private const uint LIST_MODULES_64BIT = 0x02;
    private const ushort IMAGE_FILE_MACHINE_UNKNOWN = 0;
    private const ushort IMAGE_FILE_MACHINE_AMD64 = 0x8664;
    private const ulong CFG_CALL_TARGET_VALID = 0x00000001;

    [StructLayout(LayoutKind.Sequential)]
    private struct CFG_CALL_TARGET_INFO
    {
        public UIntPtr Offset;
        public UIntPtr Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORY_BASIC_INFORMATION
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public ushort PartitionId;
        public UIntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr VirtualAllocEx(IntPtr hProcess, IntPtr lpAddress, nuint dwSize, uint flAllocationType, uint flProtect);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool VirtualFreeEx(IntPtr hProcess, IntPtr lpAddress, nuint dwSize, uint dwFreeType);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern UIntPtr VirtualQueryEx(IntPtr hProcess, IntPtr lpAddress, out MEMORY_BASIC_INFORMATION lpBuffer, UIntPtr dwLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, nuint nSize, out nuint lpNumberOfBytesWritten);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateRemoteThread(IntPtr hProcess, IntPtr lpThreadAttributes, nuint dwStackSize, IntPtr lpStartAddress, IntPtr lpParameter, uint dwCreationFlags, out uint lpThreadId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeThread(IntPtr hThread, out uint lpExitCode);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr GetModuleHandleW(string lpModuleName);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
    private static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsWow64Process2(IntPtr hProcess, out ushort pProcessMachine, out ushort pNativeMachine);

    [DllImport("psapi.dll", SetLastError = true)]
    private static extern bool EnumProcessModulesEx(IntPtr hProcess, [Out] IntPtr[] lphModule, uint cb, out uint lpcbNeeded, uint dwFilterFlag);

    [DllImport("psapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint GetModuleFileNameExW(IntPtr hProcess, IntPtr hModule, StringBuilder lpFilename, uint nSize);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate bool FnSetProcessValidCallTargets(
        IntPtr hProcess, IntPtr virtualAddress, UIntPtr regionSize, uint numberOfOffsets, ref CFG_CALL_TARGET_INFO offsetInfo);

    private static readonly object RvaLock = new();
    private static (string Path, DateTime MtimeUtc, long Length, long InitRva)? _cachedRva;

    public static string? Locate()
    {
        if (Environment.ProcessPath is { } pp && Path.GetDirectoryName(pp) is { Length: > 0 } procDir)
        {
            var besideExe = Path.Combine(procDir, DllName);
            if (File.Exists(besideExe)) return besideExe;
        }

        var baseDirDll = Path.Combine(AppContext.BaseDirectory, DllName);
        if (File.Exists(baseDirDll)) return baseDirDll;

        if (EmbeddedBinaries.EnsureHookDll() is { } embedded) return embedded;

        var vendorDll = Path.Combine(AppContext.BaseDirectory, "vendor", DllName);
        return File.Exists(vendorDll) ? vendorDll : null;
    }

    public static void Inject(IntPtr hProcess, string dllPath, string systemJsonPath)
    {
        if (hProcess == IntPtr.Zero) throw new PersonaException("HookInjector: пустой дескриптор процесса");
        var fullDll = Path.GetFullPath(dllPath);
        if (!File.Exists(fullDll)) throw new PersonaException($"Не найден {DllName}: {fullDll}");

        if (IsWow64Process2(hProcess, out var procMachine, out var nativeMachine))
        {
            if (procMachine != IMAGE_FILE_MACHINE_UNKNOWN || nativeMachine != IMAGE_FILE_MACHINE_AMD64)
                throw new PersonaException($"Поддерживаются только 64-битные x64-приложения (machine={procMachine:X}, native={nativeMachine:X})");
        }

        var initRva = GetPersonaInitRva(fullDll);
        var k32 = GetModuleHandleW("kernel32.dll");
        if (k32 == IntPtr.Zero) throw Native.LastError("GetModuleHandleW(kernel32)");
        var pLoadLibraryW = GetProcAddress(k32, "LoadLibraryW");
        if (pLoadLibraryW == IntPtr.Zero) throw Native.LastError("GetProcAddress(LoadLibraryW)");

        // Шаг 1: LoadLibraryW(fullDll)
        var dllBytes = Encoding.Unicode.GetBytes(fullDll + "\0");
        var remoteDll = VirtualAllocEx(hProcess, IntPtr.Zero, (nuint)dllBytes.Length, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (remoteDll == IntPtr.Zero) throw Native.LastError("VirtualAllocEx(dll)");
        bool freeDll = false;
        try
        {
            if (!WriteProcessMemory(hProcess, remoteDll, dllBytes, (nuint)dllBytes.Length, out _))
            {
                freeDll = true;
                throw Native.LastError("WriteProcessMemory(dll)");
            }

            var t1 = CreateRemoteThread(hProcess, IntPtr.Zero, 0, pLoadLibraryW, remoteDll, 0, out _);
            if (t1 == IntPtr.Zero)
            {
                freeDll = true;
                throw Native.LastError("CreateRemoteThread(LoadLibraryW)");
            }
            try
            {
                var w = Native.WaitForSingleObject(t1, 10000);
                if (w != WAIT_OBJECT_0)
                    throw new PersonaException($"LoadLibraryW в процессе не завершился (wait={w})");
                freeDll = true; // безопасно освобождать только после завершения потока
            }
            finally { Native.CloseHandle(t1); }
        }
        finally
        {
            if (freeDll) VirtualFreeEx(hProcess, remoteDll, 0, MEM_RELEASE);
        }

        // Шаг 2: поиск полной 64-битной базы модуля и вызов PersonaInit(systemJsonPath)
        var remoteBase = FindRemoteModuleBase(hProcess, fullDll);
        if (remoteBase == IntPtr.Zero)
            throw new PersonaException($"LoadLibraryW не загрузил {DllName} в адресное пространство процесса");

        var remoteInit = (IntPtr)((long)remoteBase + initRva);
        AllowRemoteCfgTarget(hProcess, remoteInit);

        var jsonBytes = Encoding.Unicode.GetBytes(Path.GetFullPath(systemJsonPath) + "\0");
        var remoteJson = VirtualAllocEx(hProcess, IntPtr.Zero, (nuint)jsonBytes.Length, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (remoteJson == IntPtr.Zero) throw Native.LastError("VirtualAllocEx(system.json)");
        bool freeJson = false;
        try
        {
            if (!WriteProcessMemory(hProcess, remoteJson, jsonBytes, (nuint)jsonBytes.Length, out _))
            {
                freeJson = true;
                throw Native.LastError("WriteProcessMemory(system.json)");
            }

            var t2 = CreateRemoteThread(hProcess, IntPtr.Zero, 0, remoteInit, remoteJson, 0, out _);
            if (t2 == IntPtr.Zero)
            {
                freeJson = true;
                throw Native.LastError("CreateRemoteThread(PersonaInit)");
            }
            try
            {
                var w = Native.WaitForSingleObject(t2, 10000);
                if (w != WAIT_OBJECT_0)
                    throw new PersonaException($"PersonaInit не завершился (wait={w})");
                freeJson = true;
                if (GetExitCodeThread(t2, out var rc) && rc != 0)
                    throw new PersonaException($"PersonaInit завершился с ошибкой (код {rc})");
            }
            finally { Native.CloseHandle(t2); }
        }
        finally
        {
            if (freeJson) VirtualFreeEx(hProcess, remoteJson, 0, MEM_RELEASE);
        }
    }

    private static void AllowRemoteCfgTarget(IntPtr hProcess, IntPtr targetAddr)
    {
        try
        {
            var kb = GetModuleHandleW("kernelbase.dll");
            if (kb == IntPtr.Zero) return;
            var fnPtr = GetProcAddress(kb, "SetProcessValidCallTargets");
            if (fnPtr == IntPtr.Zero) return;
            if (VirtualQueryEx(hProcess, targetAddr, out var mbi, (UIntPtr)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>()) == UIntPtr.Zero)
                return;
            if (mbi.BaseAddress == IntPtr.Zero || mbi.RegionSize == UIntPtr.Zero) return;
            var fn = Marshal.GetDelegateForFunctionPointer<FnSetProcessValidCallTargets>(fnPtr);
            var info = new CFG_CALL_TARGET_INFO
            {
                Offset = (UIntPtr)(ulong)((long)targetAddr - (long)mbi.BaseAddress),
                Flags = (UIntPtr)CFG_CALL_TARGET_VALID,
            };
            fn(hProcess, mbi.BaseAddress, mbi.RegionSize, 1, ref info);
        }
        catch { /* best-effort CFG registration */ }
    }

    /// <summary>Читает RVA экспорта PersonaInit напрямую из PE-файла на диске без загрузки DLL в память Persona.</summary>
    private static long GetPersonaInitRva(string fullDll)
    {
        var fi = new FileInfo(fullDll);
        var mtime = fi.LastWriteTimeUtc;
        var len = fi.Length;
        lock (RvaLock)
        {
            if (_cachedRva is { } c &&
                string.Equals(c.Path, fullDll, StringComparison.OrdinalIgnoreCase) &&
                c.MtimeUtc == mtime && c.Length == len && c.InitRva > 0)
                return c.InitRva;

            using var fs = new FileStream(fullDll, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var pe = new PEReader(fs);
            var expDir = pe.PEHeaders.PEHeader?.ExportTableDirectory ?? default;
            if (expDir.RelativeVirtualAddress == 0 || expDir.Size < 40)
                throw new PersonaException($"В {DllName} отсутствует таблица экспортов");

            var expReader = pe.GetSectionData(expDir.RelativeVirtualAddress).GetReader();
            if (expReader.Length < 40)
                throw new PersonaException($"Повреждена таблица экспортов в {DllName}");

            var expBytes = expReader.ReadBytes(40);
            uint numFuncs = BinaryPrimitives.ReadUInt32LittleEndian(expBytes.AsSpan(20, 4));
            uint numNames = BinaryPrimitives.ReadUInt32LittleEndian(expBytes.AsSpan(24, 4));
            int addrFuncsRva = BinaryPrimitives.ReadInt32LittleEndian(expBytes.AsSpan(28, 4));
            int addrNamesRva = BinaryPrimitives.ReadInt32LittleEndian(expBytes.AsSpan(32, 4));
            int addrOrdsRva = BinaryPrimitives.ReadInt32LittleEndian(expBytes.AsSpan(36, 4));

            var namesSpan = pe.GetSectionData(addrNamesRva).GetReader().ReadBytes((int)numNames * 4);
            var ordsSpan = pe.GetSectionData(addrOrdsRva).GetReader().ReadBytes((int)numNames * 2);
            var funcsSpan = pe.GetSectionData(addrFuncsRva).GetReader().ReadBytes((int)numFuncs * 4);

            for (int i = 0; i < (int)numNames; i++)
            {
                int nameRva = BinaryPrimitives.ReadInt32LittleEndian(namesSpan.AsSpan(i * 4, 4));
                var nr = pe.GetSectionData(nameRva).GetReader();
                int z = nr.IndexOf((byte)0);
                if (z <= 0) continue;
                var name = Encoding.ASCII.GetString(nr.ReadBytes(z));
                if (!string.Equals(name, "PersonaInit", StringComparison.Ordinal)) continue;

                ushort ordIndex = BinaryPrimitives.ReadUInt16LittleEndian(ordsSpan.AsSpan(i * 2, 2));
                if (ordIndex >= numFuncs) break;
                uint fnRva = BinaryPrimitives.ReadUInt32LittleEndian(funcsSpan.AsSpan(ordIndex * 4, 4));
                if (fnRva == 0) break;
                _cachedRva = (fullDll, mtime, len, fnRva);
                return fnRva;
            }
            throw new PersonaException($"Экспорт PersonaInit не найден в {DllName}");
        }
    }

    private static IntPtr FindRemoteModuleBase(IntPtr hProcess, string fullDll)
    {
        var mods = new IntPtr[512];
        uint needed = 0;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            uint cb = (uint)(mods.Length * IntPtr.Size);
            if (!EnumProcessModulesEx(hProcess, mods, cb, out needed, LIST_MODULES_64BIT))
                return IntPtr.Zero;
            if (needed <= cb) break;
            mods = new IntPtr[Math.Min((int)(needed / (uint)IntPtr.Size) + 64, 4096)];
        }
        int count = Math.Min((int)(needed / (uint)IntPtr.Size), mods.Length);
        var leaf = Path.GetFileName(fullDll);
        var sb = new StringBuilder(4096);
        for (int i = 0; i < count; i++)
        {
            sb.Clear();
            if (GetModuleFileNameExW(hProcess, mods[i], sb, (uint)sb.Capacity) > 0)
            {
                var p = sb.ToString();
                if (string.Equals(p, fullDll, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(Path.GetFileName(p), leaf, StringComparison.OrdinalIgnoreCase))
                    return mods[i];
            }
        }
        return IntPtr.Zero;
    }
}
