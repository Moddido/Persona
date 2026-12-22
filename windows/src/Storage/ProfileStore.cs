using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using Persona.Models;
using Persona.Runtime;

namespace Persona.Storage;

public static class JsonOpts
{
    public static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };
}

/// <summary>Лёгкая сводка профиля для списков UI (без клонирования профилей и без пароля).</summary>
public sealed record ProfileSummary(
    Guid Id, string Name, string Host, int Port, string? ResolvedCountry, string Timezone,
    string AppPath, string? AppPresetKind, IsolationPreset IsolationMode);

public sealed class ProfileStore
{
    private readonly object _gate = new();
    private List<Profile> _profiles = new();
    private DateTime _loadedMtimeUtc;
    private long _version;

    /// <summary>Растёт при каждом изменении набора профилей в памяти (загрузка, перечитывание с диска, сохранение).</summary>
    public long Version => Interlocked.Read(ref _version);

    private void BumpVersion() => Interlocked.Increment(ref _version);

    public bool LoadFailed { get; private set; }
    public bool BackupVerified { get; private set; }
    public string? LastError { get; private set; }
    public event Action? Changed;

    public ProfileStore() => Load();

    public IReadOnlyList<Profile> Profiles
    {
        get { lock (_gate) return _profiles.Select(p => p.Clone()).ToList(); }
    }

    public void Load()
    {
        lock (_gate)
        {
            try
            {
                Paths.EnsureDirectories();
                if (!File.Exists(Paths.ProfilesFile))
                {
                    _profiles = new();
                    BumpVersion();
                    LoadFailed = false;
                    BackupVerified = false;
                    LastError = null;
                    _loadedMtimeUtc = DateTime.MinValue;
                    return;
                }

                var (list, skipped, error) = TryReadProfilesFromFileLocked(out var mtime);
                _loadedMtimeUtc = mtime;
                if (error != null)
                {
                    HandleCorruptFile(error);
                }
                else
                {
                    _profiles = list;
                    BumpVersion();
                    if (skipped > 0)
                    {
                        HandleCorruptFile($"Не удалось прочитать {skipped} профил(ей) из profiles.json.");
                    }
                    else
                    {
                        LoadFailed = false;
                        BackupVerified = false;
                        LastError = null;
                    }
                }
            }
            catch (Exception e)
            {
                HandleCorruptFile("Не удалось прочитать profiles.json: " + e.Message);
            }
        }
    }

    private static bool HasJsonPropertyCI(JsonElement el, string name)
    {
        foreach (var prop in el.EnumerateObject())
            if (string.Equals(prop.Name, name, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    private (List<Profile> List, int Skipped, string? Error) TryReadProfilesFromFileLocked(out DateTime mtimeUtc)
    {
        mtimeUtc = _loadedMtimeUtc;
        try
        {
            var raw = File.ReadAllText(Paths.ProfilesFile);
            mtimeUtc = File.GetLastWriteTimeUtc(Paths.ProfilesFile);
            using var doc = JsonDocument.Parse(raw, new JsonDocumentOptions
            {
                CommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true,
            });
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
                return (new List<Profile>(), 0, "Ожидался JSON-массив профилей");

            var list = new List<Profile>();
            int skipped = 0;
            foreach (var el in doc.RootElement.EnumerateArray())
            {
                try
                {
                    var p = el.Deserialize<Profile>(JsonOpts.Options);
                    if (p == null) { skipped++; continue; }
                    if (!HasJsonPropertyCI(el, "isolateCngKeys"))
                    {
                        var legacyCustomAllOff = p.IsolationMode == IsolationPreset.Custom
                            && !p.SpoofSystemIdentity
                            && p.TimeZoneMode != TimeZoneMode.PerProcess
                            && !p.StrictDns
                            && !p.SpoofLocaleDll
                            && !p.RouteAuthLinks
                            && !p.HideRemoteSession;
                        if (p.IsolationMode == IsolationPreset.Minimal || legacyCustomAllOff)
                            p.IsolateCngKeys = false;
                        else if (!HasJsonPropertyCI(el, "cngLegacyFallback") && CngKeys.HasLegacyDeviceRegistry(p.Id))
                            p.CngLegacyFallback = true;
                    }
                    if (!Dpapi.TryUnprotect(p.Proxy.PasswordProtected, out var pwd))
                        p.Proxy.PasswordDecryptionFailed = true;
                    p.Proxy.Password = pwd;
                    list.Add(p);
                }
                catch { skipped++; }
            }
            return (list, skipped, null);
        }
        catch (Exception e)
        {
            return (new List<Profile>(), 0, "Не удалось прочитать profiles.json: " + e.Message);
        }
    }

    private void HandleCorruptFile(string reason)
    {
        LoadFailed = true;
        BackupVerified = false;
        string bakMsg;
        try
        {
            if (File.Exists(Paths.ProfilesFile))
            {
                var bak = Paths.ProfilesFile + $".bak-{DateTime.Now:yyyyMMddHHmmss}";
                File.Copy(Paths.ProfilesFile, bak, overwrite: false);
                BackupVerified = File.Exists(bak);
                bakMsg = BackupVerified
                    ? $" Сохранена резервная копия: {Path.GetFileName(bak)}."
                    : " Не удалось подтвердить резервную копию.";
            }
            else
            {
                bakMsg = "";
            }
        }
        catch (Exception be)
        {
            bakMsg = $" Резервная копия не создана ({be.Message}).";
        }
        LastError = reason + bakMsg;
    }

    private void ReloadIfChangedOnDiskLocked()
    {
        if (!File.Exists(Paths.ProfilesFile) || LoadFailed) return;
        var mtime = File.GetLastWriteTimeUtc(Paths.ProfilesFile);
        if (mtime <= _loadedMtimeUtc) return;
        var (list, skipped, error) = TryReadProfilesFromFileLocked(out var newMtime);
        if (error != null)
        {
            HandleCorruptFile(error);
            return;
        }
        _loadedMtimeUtc = newMtime;
        _profiles = list;
        BumpVersion();
        if (skipped > 0)
            HandleCorruptFile($"Не удалось прочитать {skipped} профил(ей) из profiles.json.");
    }

    public void AllowOverwriteAfterConfirm()
    {
        lock (_gate)
        {
            LoadFailed = false;
            BackupVerified = false;
            LastError = null;
        }
        Save();
    }

    private void Save(bool forceOverwriteCorrupt = false)
    {
        lock (_gate)
        {
            if (LoadFailed && !forceOverwriteCorrupt)
            {
                if (LastError == null)
                    LastError = "Сохранение заблокировано: исходный profiles.json повреждён.";
                return;
            }
            try
            {
                var snapshot = new List<Profile>(_profiles.Count);
                foreach (var p in _profiles)
                {
                    var c = p.Clone();
                    if (p.Proxy.Password.Length > 0)
                    {
                        c.Proxy.PasswordProtected = Dpapi.Protect(p.Proxy.Password);
                        c.Proxy.PasswordDecryptionFailed = false;
                        p.Proxy.PasswordProtected = c.Proxy.PasswordProtected;
                        p.Proxy.PasswordDecryptionFailed = false;
                    }
                    else if (p.Proxy.PasswordDecryptionFailed)
                    {
                        // Не затирать исходный шифротекст, если DPAPI не смог его расшифровать
                        c.Proxy.PasswordProtected = p.Proxy.PasswordProtected;
                    }
                    else
                    {
                        c.Proxy.PasswordProtected = null;
                        p.Proxy.PasswordProtected = null;
                    }
                    snapshot.Add(c);
                }
                Paths.WriteAtomic(Paths.ProfilesFile, JsonSerializer.Serialize(snapshot, JsonOpts.Options));
                _loadedMtimeUtc = File.GetLastWriteTimeUtc(Paths.ProfilesFile);
                BumpVersion();
                LoadFailed = false;
                BackupVerified = false;
                LastError = null;
            }
            catch (Exception e)
            {
                LastError = "Не удалось сохранить профили: " + e.Message;
            }
        }
        Changed?.Invoke();
    }

    public Profile? Get(Guid id) { lock (_gate) return GetUnlocked(id)?.Clone(); }

    /// <summary>Внутренний объект профиля — только под _gate и только для чтения.</summary>
    private Profile? GetUnlocked(Guid id)
    {
        foreach (var p in _profiles)
            if (p.Id == id) return p;
        return null;
    }

    /// <summary>Ключ содержимого сохранённого профиля (для «есть несохранённые изменения») — без клонирования.</summary>
    public string? ContentKey(Guid id) { lock (_gate) return GetUnlocked(id)?.ContentKey(); }

    /// <summary>Сводки для списка профилей — без клонирования.</summary>
    public IReadOnlyList<ProfileSummary> Summaries()
    {
        lock (_gate)
        {
            var list = new List<ProfileSummary>(_profiles.Count);
            foreach (var p in _profiles)
                list.Add(new ProfileSummary(p.Id, p.Name, p.Proxy.Host, p.Proxy.Port, p.ResolvedCountry, p.Timezone,
                                            p.AppPath, p.AppPresetKind, p.IsolationMode));
            return list;
        }
    }

    public Profile? Match(string key)
    {
        if (Guid.TryParse(key, out var g) && Get(g) is { } byId) return byId;
        lock (_gate) return _profiles.FirstOrDefault(p => string.Equals(p.Name, key, StringComparison.OrdinalIgnoreCase))?.Clone();
    }

    public void Upsert(Profile profile, bool confirmOverwriteCorrupt = false)
    {
        var copy = profile.Clone();
        lock (_gate)
        {
            ReloadIfChangedOnDiskLocked();
            var i = _profiles.FindIndex(p => p.Id == copy.Id);
            if (i >= 0) _profiles[i] = copy; else _profiles.Add(copy);
            BumpVersion();
        }
        Save(confirmOverwriteCorrupt);
        Shortcut.RefreshIfExists(copy);
    }

    /// <summary>Точечное обновление только вычисляемых/фоновых полей без перезаписи правок пользователя.</summary>
    public Profile? Patch(Guid id, Action<Profile> update)
    {
        Profile? updated = null;
        lock (_gate)
        {
            ReloadIfChangedOnDiskLocked();
            var i = _profiles.FindIndex(p => p.Id == id);
            if (i < 0) return null;
            var copy = _profiles[i].Clone();
            update(copy);
            _profiles[i] = copy;
            BumpVersion();
            updated = copy.Clone();
        }
        Save();
        return updated;
    }

    public Profile? Duplicate(Guid id)
    {
        if (Get(id) is not { } copy) return null;
        copy.Id = Guid.NewGuid();
        copy.Name += " (копия)";
        copy.DeviceName = "";
        copy.DetectedPlace = null;
        copy.DetectedCountry = null;
        copy.DetectedProxyKey = null;
        copy.Ipv6Detected = null;
        copy.CngLegacyFallback = false;
        Upsert(copy);
        return copy;
    }

    public bool Delete(Guid id, bool removeData, bool confirmOverwriteCorrupt = false)
    {
        var includeLegacy = false;
        lock (_gate)
        {
            ReloadIfChangedOnDiskLocked();
            if (LoadFailed && !confirmOverwriteCorrupt)
            {
                if (LastError == null)
                    LastError = "Удаление заблокировано: исходный profiles.json повреждён.";
                return false;
            }
            includeLegacy = _profiles.FirstOrDefault(p => p.Id == id)?.CngLegacyFallback == true;
            if (_profiles.RemoveAll(p => p.Id == id) > 0) BumpVersion();
        }
        Shortcut.Remove(id);
        Save(confirmOverwriteCorrupt);
        if (removeData)
        {
            CngKeys.DeleteForProfile(id, includeLegacyFromRegistry: includeLegacy);
            Paths.TryDelete(Paths.DataDir(id));
            Paths.TryDelete(Paths.ConfigDir(id));
            Paths.TryDelete(Paths.BrowserDir(id));
            Paths.TryDelete(Paths.EnvDir(id));
            AppCopy.Remove(id);
        }
        return true;
    }
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ThemePreference { System, Dark, Light }

/// <summary>Общие настройки Persona (не профили).</summary>
public sealed class AppSettings
{
    /// <summary>Команда обработчика claude:// до того, как Persona его перехватила.</summary>
    public string? OriginalClaudeHandler { get; set; }
    /// <summary>Команда обработчика codex:// до того, как Persona его перехватила.</summary>
    public string? OriginalCodexHandler { get; set; }
    /// <summary>Команда обработчика antigravity:// до того, как Persona его перехватила.</summary>
    public string? OriginalAntigravityHandler { get; set; }
    /// <summary>Часовой пояс Windows (Windows ID) до того, как Persona его сменила. null — Persona пояс не меняла.</summary>
    public string? OriginalWindowsTimeZone { get; set; }
    /// <summary>Сворачивать в область уведомлений при закрытии окна.</summary>
    public bool CloseToTray { get; set; } = true;
    /// <summary>Тёмная тема интерфейса (устаревшее поле; используется как fallback, если ThemeMode == null).</summary>
    public bool DarkTheme { get; set; } = true;
    /// <summary>Выбранный режим темы (System / Dark / Light). null — миграция из DarkTheme.</summary>
    public ThemePreference? ThemeMode { get; set; }
    /// <summary>Эффективный режим темы с учётом обратной совместимости с DarkTheme.</summary>
    [JsonIgnore]
    public ThemePreference EffectiveThemeMode => ThemeMode ?? (DarkTheme ? ThemePreference.Dark : ThemePreference.Light);
    /// <summary>Пройден ли первичный мастер настройки.</summary>
    public bool SetupCompleted { get; set; } = false;

    private static string MutexName => @"Local\Persona.Settings." + (WindowsIdentity.GetCurrent().User?.Value ?? "user");

    private static T WithCrossProcessLock<T>(Func<T> body)
    {
        using var m = new Mutex(false, MutexName);
        bool taken = false;
        try
        {
            try { taken = m.WaitOne(TimeSpan.FromSeconds(10)); }
            catch (AbandonedMutexException) { taken = true; }
            return body();
        }
        finally
        {
            if (taken) try { m.ReleaseMutex(); } catch { }
        }
    }

    private static AppSettings LoadUnlocked()
    {
        try
        {
            if (File.Exists(Paths.SettingsFile))
                return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(Paths.SettingsFile), JsonOpts.Options) ?? new();
        }
        catch { }
        return new AppSettings();
    }

    public static AppSettings Load() => WithCrossProcessLock(LoadUnlocked);

    public static void Update(Action<AppSettings> change) => TryUpdate(change);

    public static bool TryUpdate(Action<AppSettings> change) => WithCrossProcessLock(() =>
    {
        var s = LoadUnlocked();
        change(s);
        try
        {
            Paths.EnsureDirectories();
            Paths.WriteAtomic(Paths.SettingsFile, JsonSerializer.Serialize(s, JsonOpts.Options));
            return true;
        }
        catch { return false; }
    });
}
