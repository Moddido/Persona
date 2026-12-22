using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.RegularExpressions;
using Persona.Storage;

namespace Persona.Runtime;

/// <summary>
/// Профильный namespace и очистка ключей Windows CNG/TPM (<c>device-registry-*</c>), которые Claude Desktop
/// сохраняет через <c>ncrypt.dll</c> в текущем пользователе Windows вне <c>--user-data-dir</c>.
/// </summary>
public static partial class CngKeys
{
    public const string SoftwareKsp = "Microsoft Software Key Storage Provider";
    public const string PlatformCryptoProvider = "Microsoft Platform Crypto Provider";

    private static readonly string[] Providers = { SoftwareKsp, PlatformCryptoProvider };

    private const uint NcryptSilentFlag = 0x00000040u;
    private const uint NcryptOverwriteKeyFlag = 0x00000080u;
    private const int ErrorSuccess = 0;
    private const int NteNoMoreItems = unchecked((int)0x8009002A);
    private const int NteBadFlags = unchecked((int)0x80090009);

    [GeneratedRegex(@"^(?:p-[0-9a-f]{32}|persona-[0-9a-f]{8})-[0-9a-f]{4}-", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PersonaManagedKeyRegex();

    [StructLayout(LayoutKind.Sequential)]
    private struct NCryptKeyName
    {
        public nint pszName;
        public nint pszAlgid;
        public uint dwLegacyKeySpec;
        public uint dwFlags;
    }

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NCryptOpenStorageProvider(
        out nint phProvider,
        string pszProviderName,
        uint dwFlags);

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NCryptEnumKeys(
        nint hProvider,
        string? pszScope,
        out nint ppKeyName,
        ref nint ppEnumState,
        uint dwFlags);

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NCryptOpenKey(
        nint hProvider,
        out nint phKey,
        string pszKeyName,
        uint dwLegacyKeySpec,
        uint dwFlags);

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int NCryptCreatePersistedKey(
        nint hProvider,
        out nint phKey,
        string pszAlgId,
        string? pszKeyName,
        uint dwLegacyKeySpec,
        uint dwFlags);

    [DllImport("ncrypt.dll", ExactSpelling = true)]
    private static extern int NCryptFinalizeKey(nint hKey, uint dwFlags);

    [DllImport("ncrypt.dll", ExactSpelling = true)]
    private static extern int NCryptDeleteKey(nint hKey, uint dwFlags);

    [DllImport("ncrypt.dll", ExactSpelling = true)]
    private static extern int NCryptFreeBuffer(nint pvInput);

    [DllImport("ncrypt.dll", ExactSpelling = true)]
    private static extern int NCryptFreeObject(nint hObject);

    /// <summary>Стабильный префикс всех эпох «Новой машины» данного профиля: <c>p-&lt;32hex&gt;-</c> (полный GUID).</summary>
    public static string ProfileKeyPrefix(Guid id) => $"p-{id:N}-";

    /// <summary>Прежний префикс (8 hex) для очистки ключей от ранних сборок.</summary>
    public static string LegacyProfileKeyPrefix(Guid id) => $"persona-{Paths.Id8(id)}-";

    /// <summary>Префикс активной «машины» профиля (40 символов, меняется при «Новой машине»): <c>p-&lt;32hex&gt;-&lt;epoch4&gt;-</c>.</summary>
    public static string BuildKeyPrefix(Guid id, string? machineGuid)
    {
        Span<char> hex = stackalloc char[4];
        var count = 0;
        if (!string.IsNullOrEmpty(machineGuid))
        {
            foreach (var c in machineGuid)
            {
                if (!Uri.IsHexDigit(c)) continue;
                hex[count++] = char.ToLowerInvariant(c);
                if (count == 4) break;
            }
        }
        while (count < 4) hex[count++] = '0';
        return $"p-{id:N}-{new string(hex)}-";
    }

    /// <summary>Тот же валидатор, что в C++ <c>persona::cngname::IsValidCngPrefix</c> (длина 4..40, <c>[a-z0-9_-]</c>, оканчивается на <c>'-'</c>).</summary>
    public static bool IsValidPrefix(string? prefix)
    {
        if (string.IsNullOrEmpty(prefix) || prefix.Length is < 4 or > 40) return false;
        if (prefix[^1] != '-') return false;
        foreach (var c in prefix)
        {
            if (!((c is >= 'a' and <= 'z') || (c is >= '0' and <= '9') || c is '_' or '-'))
                return false;
        }
        return true;
    }

    public static bool IsPersonaManagedKeyName(string? keyName) =>
        !string.IsNullOrEmpty(keyName) && PersonaManagedKeyRegex().IsMatch(keyName);

    private static void ReadUuidsFromRegistryFile(string path, HashSet<string> target)
    {
        try
        {
            if (!File.Exists(path)) return;
            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return;
            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                if (Guid.TryParse(prop.Name, out var g))
                    target.Add(g.ToString("D"));
            }
        }
        catch { }
    }

    /// <summary>UUID аккаунтов из <c>ant-device-registry.json</c> профиля (для очистки унаследованных безпрефиксных ключей).</summary>
    public static IReadOnlyList<string> ReadLegacyAccountUuids(Guid id)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var dir in new[] { Paths.ClaudeDataDir(id), Paths.DataDir(id) })
            ReadUuidsFromRegistryFile(Path.Combine(dir, "ant-device-registry.json"), seen);
        return seen.ToList();
    }

    internal static bool IsMsixClaudePackageName(string? name) =>
        !string.IsNullOrEmpty(name) &&
        name.Contains("Claude", StringComparison.OrdinalIgnoreCase) &&
        !name.Contains("ClaudeCode", StringComparison.OrdinalIgnoreCase);

    internal static IEnumerable<string> EnumerateMsixClaudeRegistryPaths(string? localAppData)
    {
        if (string.IsNullOrEmpty(localAppData)) yield break;
        var packagesDir = Path.Combine(localAppData, "Packages");
        if (!Directory.Exists(packagesDir)) yield break;
        string[] dirs;
        try { dirs = Directory.GetDirectories(packagesDir); }
        catch { yield break; }
        foreach (var pkgDir in dirs)
        {
            if (IsMsixClaudePackageName(Path.GetFileName(pkgDir)))
                yield return Path.Combine(pkgDir, "LocalCache", "Roaming", "Claude", "ant-device-registry.json");
        }
    }

    internal static void CollectMsixLegacyUuids(string? localAppData, HashSet<string> target)
    {
        foreach (var path in EnumerateMsixClaudeRegistryPaths(localAppData))
            ReadUuidsFromRegistryFile(path, target);
    }

    /// <summary>UUID, которые также используются обычным Claude (<c>%APPDATA%\Claude</c>, Store/MSIX <c>%LOCALAPPDATA%\Packages\*Claude*\LocalCache\Roaming\Claude</c>) или другими профилями Persona.</summary>
    private static HashSet<string> ReadExternallySharedLegacyUuids(Guid excludeProfileId)
    {
        var external = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            if (!string.IsNullOrEmpty(appData))
                ReadUuidsFromRegistryFile(Path.Combine(appData, "Claude", "ant-device-registry.json"), external);
        }
        catch { }

        try { CollectMsixLegacyUuids(Paths.LocalAppData, external); }
        catch { }

        try
        {
            if (Directory.Exists(Paths.ProfilesDir))
            {
                foreach (var dir in Directory.EnumerateDirectories(Paths.ProfilesDir))
                {
                    var leaf = Path.GetFileName(dir);
                    if (!Guid.TryParse(leaf, out var otherId) || otherId == excludeProfileId) continue;
                    ReadUuidsFromRegistryFile(Path.Combine(dir, "Claude", "ant-device-registry.json"), external);
                    ReadUuidsFromRegistryFile(Path.Combine(dir, "ant-device-registry.json"), external);
                }
            }
        }
        catch { }
        return external;
    }

    internal static IReadOnlyList<string> FilterUnsharedLegacyUuids(IEnumerable<string> own, ISet<string> external)
    {
        var extCI = external is HashSet<string> hs && ReferenceEquals(hs.Comparer, StringComparer.OrdinalIgnoreCase)
            ? hs
            : new HashSet<string>(external, StringComparer.OrdinalIgnoreCase);
        return own.Where(u => !extCI.Contains(u)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static bool HasLegacyDeviceRegistry(Guid id) => ReadLegacyAccountUuids(id).Count > 0;

    /// <summary>Удаляет локальный кэш привязки устройства Claude (<c>ant-device-registry.json</c> и <c>ant-device-key-generation.json</c>).</summary>
    public static void DeleteDeviceRegistryCaches(Guid id)
    {
        foreach (var dir in new[] { Paths.ClaudeDataDir(id), Paths.DataDir(id) })
        {
            foreach (var file in new[] { "ant-device-registry.json", "ant-device-key-generation.json" })
            {
                try
                {
                    var p = Path.Combine(dir, file);
                    if (File.Exists(p)) File.Delete(p);
                }
                catch { }
            }
        }
    }

    private static bool MatchesLegacyAccountKey(string keyName, IReadOnlyList<string> uuids)
    {
        foreach (var uuid in uuids)
        {
            var prefix = "device-registry-" + uuid;
            if (keyName.Equals(prefix, StringComparison.OrdinalIgnoreCase) ||
                keyName.StartsWith(prefix + ":", StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static List<(string Name, uint LegacyKeySpec)> EnumerateMatchingKeys(nint hProvider, Func<string, bool> predicate)
    {
        var matches = new List<(string Name, uint LegacyKeySpec)>();
        nint enumState = 0;
        try
        {
            while (true)
            {
                var st = NCryptEnumKeys(hProvider, null, out var pKeyName, ref enumState, 0);
                if (st == NteNoMoreItems || st != ErrorSuccess || pKeyName == 0)
                    break;
                try
                {
                    var info = Marshal.PtrToStructure<NCryptKeyName>(pKeyName);
                    if (info.pszName != 0)
                    {
                        var name = Marshal.PtrToStringUni(info.pszName);
                        if (!string.IsNullOrEmpty(name) && predicate(name))
                            matches.Add((name, info.dwLegacyKeySpec));
                    }
                }
                finally
                {
                    _ = NCryptFreeBuffer(pKeyName);
                }
            }
        }
        finally
        {
            if (enumState != 0) _ = NCryptFreeBuffer(enumState);
        }
        return matches;
    }

    private static int DeleteWhere(Func<string, bool> predicate)
    {
        if (!OperatingSystem.IsWindows()) return 0;
        var deleted = 0;
        foreach (var provider in Providers)
        {
            try
            {
                if (NCryptOpenStorageProvider(out var hProv, provider, 0) != ErrorSuccess || hProv == 0)
                    continue;
                try
                {
                    // Важно: сначала завершить перечисление и освободить enumState, и только потом открывать/удалять ключи.
                    var matches = EnumerateMatchingKeys(hProv, predicate);
                    foreach (var (name, keySpec) in matches)
                    {
                        var stOpen = NCryptOpenKey(hProv, out var hKey, name, keySpec, NcryptSilentFlag);
                        if (stOpen == NteBadFlags) stOpen = NCryptOpenKey(hProv, out hKey, name, keySpec, 0);
                        if (stOpen != ErrorSuccess || hKey == 0) continue;

                        var stDel = NCryptDeleteKey(hKey, NcryptSilentFlag);
                        if (stDel == NteBadFlags) stDel = NCryptDeleteKey(hKey, 0);
                        if (stDel == ErrorSuccess)
                        {
                            // По контракту Win32 CNG: при успешном NCryptDeleteKey дескриптор hKey уже освобождён.
                            deleted++;
                        }
                        else
                        {
                            _ = NCryptFreeObject(hKey);
                        }
                    }
                }
                finally
                {
                    _ = NCryptFreeObject(hProv);
                }
            }
            catch { }
        }
        return deleted;
    }

    /// <summary>Сколько CNG-ключей данного профиля сейчас есть в Software KSP и Platform Crypto Provider.</summary>
    public static int CountForProfile(Guid id)
    {
        if (!OperatingSystem.IsWindows()) return 0;
        var pNew = ProfileKeyPrefix(id);
        var pLegacy = LegacyProfileKeyPrefix(id);
        var total = 0;
        foreach (var provider in Providers)
        {
            try
            {
                if (NCryptOpenStorageProvider(out var hProv, provider, 0) != ErrorSuccess || hProv == 0)
                    continue;
                try
                {
                    total += EnumerateMatchingKeys(hProv, name =>
                        name.StartsWith(pNew, StringComparison.OrdinalIgnoreCase) ||
                        name.StartsWith(pLegacy, StringComparison.OrdinalIgnoreCase)).Count;
                }
                finally
                {
                    _ = NCryptFreeObject(hProv);
                }
            }
            catch { }
        }
        return total;
    }

    /// <summary>
    /// Удаляет все CNG/TPM-ключи текущего пользователя, созданные профилем <paramref name="id"/>
    /// (включая прошлые эпохи «Новой машины» и, при необходимости, неразделяемые с другими профилями/хостом
    /// унаследованные ключи из <c>ant-device-registry.json</c>).
    /// </summary>
    public static int DeleteForProfile(Guid id, bool includeLegacyFromRegistry = false)
    {
        var pNew = ProfileKeyPrefix(id);
        var pLegacy = LegacyProfileKeyPrefix(id);
        var legacyUuids = includeLegacyFromRegistry
            ? FilterUnsharedLegacyUuids(ReadLegacyAccountUuids(id), ReadExternallySharedLegacyUuids(id))
            : Array.Empty<string>();
        return DeleteWhere(name =>
            name.StartsWith(pNew, StringComparison.OrdinalIgnoreCase) ||
            name.StartsWith(pLegacy, StringComparison.OrdinalIgnoreCase) ||
            (legacyUuids.Count > 0 && MatchesLegacyAccountKey(name, legacyUuids)));
    }

    /// <summary>Полная очистка при деинсталляции с удалением данных: сносит все <c>p-*-*</c> / <c>persona-*-*</c> ключи Persona.</summary>
    public static int DeleteAllPersonaKeys() => DeleteWhere(IsPersonaManagedKeyName);

    /// <summary>Проверка генерации префиксов и жизненного цикла CNG-ключа (<c>--selftest-cng</c>).</summary>
    public static int SelfTest(Action<string> log)
    {
        var testId = Guid.NewGuid();
        try
        {
            var p1 = ProfileKeyPrefix(testId);
            var p2 = BuildKeyPrefix(testId, "A1B2C3D4-1111-2222-3333-444455556666");
            var p3 = BuildKeyPrefix(testId, null);
            var p4 = BuildKeyPrefix(testId, "---xyz");

            if (p2.Length != 40 || !IsValidPrefix(p2) || !p2.Equals(p1 + "a1b2-", StringComparison.Ordinal))
            {
                log($"FAIL: BuildKeyPrefix mismatch: got '{p2}' (len={p2.Length}), expected '{p1}a1b2-'");
                return 1;
            }
            if (!IsValidPrefix(p3) || !p3.Equals(p1 + "0000-", StringComparison.Ordinal) || !p4.Equals(p1 + "0000-", StringComparison.Ordinal))
            {
                log($"FAIL: fallback BuildKeyPrefix mismatch: '{p3}' / '{p4}'");
                return 1;
            }
            if (!IsPersonaManagedKeyName(p2 + "device-registry-1") ||
                !IsPersonaManagedKeyName("persona-b59280e7-1a2b-device-registry-1") ||
                IsPersonaManagedKeyName("device-registry-1") ||
                IsPersonaManagedKeyName("MyTlsKey"))
            {
                log("FAIL: IsPersonaManagedKeyName classifier check");
                return 1;
            }
            var unshared = FilterUnsharedLegacyUuids(
                new[] { "11111111-2222-3333-4444-555555555555", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" },
                new HashSet<string>(new[] { "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE" }, StringComparer.OrdinalIgnoreCase));
            if (unshared.Count != 1 || !unshared[0].Equals("11111111-2222-3333-4444-555555555555", StringComparison.OrdinalIgnoreCase))
            {
                log("FAIL: FilterUnsharedLegacyUuids check");
                return 1;
            }
            if (!IsMsixClaudePackageName("Claude_pzs8sxrjxfjjc") ||
                !IsMsixClaudePackageName("AnthropicPBC.Claude_1234") ||
                IsMsixClaudePackageName("AnthropicPBC.ClaudeCode_1234") ||
                IsMsixClaudePackageName("Microsoft.WindowsStore_8wekyb3d8bbwe") ||
                IsMsixClaudePackageName("") ||
                IsMsixClaudePackageName(null))
            {
                log("FAIL: IsMsixClaudePackageName check");
                return 1;
            }
            var msixTmp = Path.Combine(Path.GetTempPath(), "persona-cng-msix-" + testId.ToString("N"));
            try
            {
                var claudePkgDir = Path.Combine(msixTmp, "Packages", "Claude_pzs8sxrjxfjjc", "LocalCache", "Roaming", "Claude");
                var claudeCodePkgDir = Path.Combine(msixTmp, "Packages", "Anthropic.ClaudeCode_test", "LocalCache", "Roaming", "Claude");
                Directory.CreateDirectory(claudePkgDir);
                Directory.CreateDirectory(claudeCodePkgDir);
                File.WriteAllText(Path.Combine(claudePkgDir, "ant-device-registry.json"), "{\"bbbbbbbb-cccc-dddd-eeee-ffffffffffff\":{}}");
                File.WriteAllText(Path.Combine(claudeCodePkgDir, "ant-device-registry.json"), "{\"cccccccc-dddd-eeee-ffff-000000000000\":{}}");
                var msixExt = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                CollectMsixLegacyUuids(msixTmp, msixExt);
                if (!msixExt.Contains("bbbbbbbb-cccc-dddd-eeee-ffffffffffff") ||
                    msixExt.Contains("cccccccc-dddd-eeee-ffff-000000000000"))
                {
                    log("FAIL: CollectMsixLegacyUuids Store/MSIX check");
                    return 1;
                }
                var msixUnshared = FilterUnsharedLegacyUuids(
                    new[] { "11111111-2222-3333-4444-555555555555", "BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF" },
                    msixExt);
                if (msixUnshared.Count != 1 || !msixUnshared[0].Equals("11111111-2222-3333-4444-555555555555", StringComparison.OrdinalIgnoreCase))
                {
                    log("FAIL: MSIX FilterUnsharedLegacyUuids check");
                    return 1;
                }
            }
            finally
            {
                try { if (Directory.Exists(msixTmp)) Directory.Delete(msixTmp, recursive: true); } catch { }
            }
            log($"prefix OK (len={p2.Length}): {p2}");

            if (!OperatingSystem.IsWindows())
            {
                log("SKIP live ncrypt test on non-Windows");
                return 0;
            }

            if (CountForProfile(testId) != 0)
            {
                log("FAIL: initial CountForProfile != 0");
                return 1;
            }

            var fullKeyName = p2 + "device-registry-selftest";
            var stProv = NCryptOpenStorageProvider(out var hProv, SoftwareKsp, 0);
            if (stProv != ErrorSuccess || hProv == 0)
            {
                log($"FAIL: NCryptOpenStorageProvider(SoftwareKsp) -> 0x{stProv:X8}");
                return 1;
            }
            try
            {
                var stCreate = NCryptCreatePersistedKey(hProv, out var hKey, "ECDSA_P256", fullKeyName, 0, NcryptOverwriteKeyFlag);
                if (stCreate != ErrorSuccess || hKey == 0)
                {
                    log($"FAIL: NCryptCreatePersistedKey -> 0x{stCreate:X8}");
                    return 1;
                }
                try
                {
                    var stFin = NCryptFinalizeKey(hKey, NcryptSilentFlag);
                    if (stFin == NteBadFlags) stFin = NCryptFinalizeKey(hKey, 0);
                    if (stFin != ErrorSuccess)
                    {
                        log($"FAIL: NCryptFinalizeKey -> 0x{stFin:X8}");
                        return 1;
                    }
                }
                finally
                {
                    _ = NCryptFreeObject(hKey);
                }
            }
            finally
            {
                _ = NCryptFreeObject(hProv);
            }

            var countAfterCreate = CountForProfile(testId);
            if (countAfterCreate != 1)
            {
                log($"FAIL: CountForProfile after create={countAfterCreate}, expected 1");
                return 1;
            }
            var removed = DeleteForProfile(testId);
            var countAfterDelete = CountForProfile(testId);
            if (removed != 1 || countAfterDelete != 0)
            {
                log($"FAIL: removed={removed}, countAfterDelete={countAfterDelete}");
                return 1;
            }

            log($"CngKeys SelfTest: OK (created=1, deleted={removed}, remaining={countAfterDelete})");
            return 0;
        }
        finally
        {
            DeleteForProfile(testId);
        }
    }
}
