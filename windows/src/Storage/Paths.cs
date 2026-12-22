namespace Persona.Storage;

/// <summary>
/// Все файлы Persona — в %LOCALAPPDATA%\Persona (не синхронизируется роумингом):
///   profiles.json           профили (пароли зашифрованы DPAPI)
///   settings.json           общие настройки (исходный обработчик claude://, исходный часовой пояс…)
///   run\                    логи прокси (*.proxy.log) и приложения, реестр запущенных профилей
///   Profiles\&lt;id&gt;\          данные приложения профиля (--user-data-dir)
///   Profiles\&lt;id&gt;-3p\       локальная конфигурация Claude (configLibrary)
///   Profiles\&lt;id&gt;-browser\  браузер для ссылок профиля
///   Profiles\&lt;id&gt;-env\      TEMP, ~/.claude и домашняя папка профиля
///   Apps\&lt;id8&gt;\             копия приложения профиля (путь стабилен — на него ссылаются правила брандмауэра)
///   Apps\_probe\             пробник брандмауэра (жёсткая ссылка на persona-guard.exe)
///   bin\&lt;sha12&gt;\            распакованные встроенные файлы (persona-hook64.dll, persona-guard.exe)
/// </summary>
public static class Paths
{
    public static string LocalAppData => Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
    public static string Home => Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    public static string Support => Path.Combine(LocalAppData, "Persona");
    public static string ProfilesFile => Path.Combine(Support, "profiles.json");
    public static string SettingsFile => Path.Combine(Support, "settings.json");
    public static string RunDir => Path.Combine(Support, "run");
    public static string ProfilesDir => Path.Combine(Support, "Profiles");
    public static string AppsDir => Path.Combine(Support, "Apps");
    public static string BinDir => Path.Combine(Support, "bin");
    public static string RegistryFile => Path.Combine(RunDir, "registry.json");
    public static string RegistryLock => Path.Combine(RunDir, "registry.lock");

    /// <summary>Пробник брандмауэра: жёсткая ссылка на persona-guard.exe внутри Apps (на него тоже ставится правило).</summary>
    public static string ProbeDir => Path.Combine(AppsDir, "_probe");
    public static string ProbeExe => Path.Combine(ProbeDir, "persona-probe.exe");

    public static string Id8(Guid id) => id.ToString("N")[..8];
    public static string DataDir(Guid id) => Path.Combine(ProfilesDir, id.ToString().ToUpperInvariant());
    /// <summary>
    /// Лист user-data-dir для Claude должен называться `Claude` (`basename(userDataDir)` -> `"claude"`),
    /// иначе Claude добавляет к `remoteToolsDeviceName` 24-символьный UUID-суффикс папки профиля.
    /// </summary>
    public static string ClaudeDataDir(Guid id) => Path.Combine(DataDir(id), "Claude");
    public static string ClaudeConfigDir(Guid id) => Path.Combine(DataDir(id), "Claude-3p");

    /// <summary>Переносит старый каталог `Profiles\&lt;UUID&gt;` внутрь `Profiles\&lt;UUID&gt;\Claude` (и `&lt;UUID&gt;-3p` -> `Claude-3p`).</summary>
    public static void MigrateClaudeDataDirIfNeeded(Guid id)
    {
        var root = DataDir(id);
        var target = ClaudeDataDir(id);
        var migrating = Path.Combine(ProfilesDir, id.ToString().ToUpperInvariant() + ".migrating");
        var old3p = ConfigDir(id);
        var new3p = ClaudeConfigDir(id);

        void MigrateLegacy3p()
        {
            if (Directory.Exists(old3p) && !Directory.Exists(new3p))
            {
                try { Directory.Move(old3p, new3p); } catch { }
            }
        }

        if (Directory.Exists(target))
        {
            MigrateLegacy3p();
            return;
        }
        if (Directory.Exists(migrating))
        {
            Directory.CreateDirectory(root);
            Directory.Move(migrating, target);
            MigrateLegacy3p();
            return;
        }
        if (Directory.Exists(root))
        {
            var nonTrivial = Directory.EnumerateFileSystemEntries(root).Any(p =>
            {
                var name = Path.GetFileName(p);
                return !string.Equals(name, "desktop.ini", StringComparison.OrdinalIgnoreCase) &&
                       !string.Equals(name, "Thumbs.db", StringComparison.OrdinalIgnoreCase) &&
                       !string.Equals(name, ".DS_Store", StringComparison.OrdinalIgnoreCase);
            });
            if (nonTrivial)
            {
                Directory.Move(root, migrating);
                try
                {
                    Directory.CreateDirectory(root);
                    Directory.Move(migrating, target);
                }
                catch
                {
                    if (!Directory.Exists(root) && Directory.Exists(migrating))
                    {
                        try { Directory.Move(migrating, root); } catch { }
                    }
                    throw;
                }
                MigrateLegacy3p();
                return;
            }
        }
        Directory.CreateDirectory(root);
        Directory.CreateDirectory(target);
        MigrateLegacy3p();
    }
    public static string ConfigDir(Guid id) => DataDir(id) + "-3p";
    public static string BrowserDir(Guid id) => DataDir(id) + "-browser";
    public static string EnvDir(Guid id) => DataDir(id) + "-env";
    public static string SystemProfileFile(Guid id) => Path.Combine(EnvDir(id), "system.json");
    public static string SystemBrowserProfileFile(Guid id) => Path.Combine(EnvDir(id), "system-browser.json");
    public static string AppCopyDir(Guid id) => Path.Combine(AppsDir, Id8(id));
    public static string ConfigFile(string name) => Path.Combine(RunDir, name + ".json");
    public static string ProxyLog(string name) => Path.Combine(RunDir, name + ".proxy.log");
    public static string AppLog(string name) => Path.Combine(RunDir, name + ".app.log");
    public static string StopRequest(Guid id) => Path.Combine(RunDir, id.ToString().ToUpperInvariant() + ".stop");

    /// <summary>Общая для всех пользователей папка сторожа брандмауэра.</summary>
    public static string ProgramData => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Persona");
    public static string GuardHeartbeat => Path.Combine(ProgramData, "guard.heartbeat");
    public static string GuardLog => Path.Combine(ProgramData, "guard.log");
    /// <summary>
    /// Общая папка установки приложения и сторожа (C:\Program Files\Persona): хранит Persona.exe,
    /// persona-hook64.dll и PersonaGuard.exe. Guard.Uninstall() удаляет только файлы сторожа,
    /// а саму папку — лишь если она осталась пустой.
    /// </summary>
    public static string GuardInstallDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Persona");
    /// <summary>Установленный нативный сторож (persona-guard.exe под именем PersonaGuard.exe).</summary>
    public static string GuardExe => Path.Combine(GuardInstallDir, "PersonaGuard.exe");

    public static void EnsureDirectories()
    {
        foreach (var d in new[] { Support, RunDir, ProfilesDir, AppsDir }) Directory.CreateDirectory(d);
    }

    /// <summary>Пишет файл атомарно (через временный). Папка %LOCALAPPDATA% и так доступна только пользователю.</summary>
    public static void WriteAtomic(string path, byte[] data)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var tmp = path + ".tmp-" + Guid.NewGuid().ToString("N")[..6];
        try
        {
            File.WriteAllBytes(tmp, data);
            File.Move(tmp, path, overwrite: true);
        }
        catch
        {
            TryDelete(tmp);
            throw;
        }
    }

    public static void WriteAtomic(string path, string text) => WriteAtomic(path, System.Text.Encoding.UTF8.GetBytes(text));

    public static void TryDelete(string path)
    {
        try
        {
            if (Directory.Exists(path)) Directory.Delete(path, recursive: true);
            else if (File.Exists(path)) File.Delete(path);
        }
        catch { /* занят — удалится в следующий раз */ }
    }
}
