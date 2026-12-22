using System.Runtime.InteropServices;
using System.Text;

namespace Persona.Storage;

/// <summary>Шифрование паролей прокси ключом текущего пользователя Windows (DPAPI, CryptProtectData).</summary>
public static class Dpapi
{
    [StructLayout(LayoutKind.Sequential)]
    private struct DATA_BLOB { public int cbData; public IntPtr pbData; }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptProtectData(ref DATA_BLOB pDataIn, string? szDataDescr, IntPtr pOptionalEntropy,
        IntPtr pvReserved, IntPtr pPromptStruct, int dwFlags, out DATA_BLOB pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptUnprotectData(ref DATA_BLOB pDataIn, IntPtr ppszDataDescr, IntPtr pOptionalEntropy,
        IntPtr pvReserved, IntPtr pPromptStruct, int dwFlags, out DATA_BLOB pDataOut);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);

    private const int CRYPTPROTECT_UI_FORBIDDEN = 0x1;

    public static string Protect(string plain)
    {
        if (plain.Length == 0) return "";
        var bytes = Encoding.UTF8.GetBytes(plain);
        var result = Transform(bytes, protect: true);
        return Convert.ToBase64String(result);
    }

    public static bool TryUnprotect(string? b64, out string plain)
    {
        if (string.IsNullOrEmpty(b64)) { plain = ""; return true; }
        try { plain = Encoding.UTF8.GetString(Transform(Convert.FromBase64String(b64), protect: false)); return true; }
        catch { plain = ""; return false; }
    }

    public static string Unprotect(string? b64) => TryUnprotect(b64, out var plain) ? plain : "";

    private static byte[] Transform(byte[] input, bool protect)
    {
        var inHandle = GCHandle.Alloc(input, GCHandleType.Pinned);
        try
        {
            var inBlob = new DATA_BLOB { cbData = input.Length, pbData = inHandle.AddrOfPinnedObject() };
            DATA_BLOB outBlob;
            var ok = protect
                ? CryptProtectData(ref inBlob, "Persona", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CRYPTPROTECT_UI_FORBIDDEN, out outBlob)
                : CryptUnprotectData(ref inBlob, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CRYPTPROTECT_UI_FORBIDDEN, out outBlob);
            if (!ok) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                var output = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, output, 0, outBlob.cbData);
                return output;
            }
            finally { LocalFree(outBlob.pbData); }
        }
        finally { inHandle.Free(); }
    }
}
