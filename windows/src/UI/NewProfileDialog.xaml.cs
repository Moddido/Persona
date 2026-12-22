using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Shape = System.Windows.Shapes.Shape;
using ShapePath = System.Windows.Shapes.Path;

namespace Persona.UI;

/// <summary>
/// Новый профиль: приложение (5 плиток, без Edge), название, необязательный прокси и начальный режим защиты.
/// Приложение закрепляется за профилем (AppLocked). Поиск установленных приложений — в фоне, окно открывается сразу.
/// </summary>
public partial class NewProfileDialog : Window
{
    private sealed class Tile
    {
        public string Key = "";
        public string Title = "";
        public Button Button = null!;
        public Image Icon = null!;
        public ShapePath Fallback = null!;
        public TextBlock Sub = null!;
        public PresetApp? Preset;
        public string? PickedPath;
    }

    private static readonly Geometry AppGeometry = Freeze(Geometry.Parse(
        "M4,4 L20,4 A2,2 0 0 1 22,6 L22,18 A2,2 0 0 1 20,20 L4,20 A2,2 0 0 1 2,18 L2,6 A2,2 0 0 1 4,4 Z M2,9 L22,9"));
    private static readonly Geometry FileGeometry = Freeze(Geometry.Parse(
        "M14,2 L6,2 A2,2 0 0 0 4,4 L4,20 A2,2 0 0 0 6,22 L18,22 A2,2 0 0 0 20,20 L20,8 Z M14,2 L14,8 L20,8 M12,18 L12,12 M9,15 L15,15"));

    private readonly Dictionary<string, Tile> _tiles = new();
    private IReadOnlyList<PresetApp>? _detected;
    private string? _pendingKey;
    private string? _key;
    private string? _path;
    private IsolationPreset _mode = IsolationPreset.Maximum;
    private bool _modeTouched;
    private bool _nameEdited;
    private bool _settingName;

    // ---- живая проверка прокси ----
    private CancellationTokenSource? _verifyCts;
    private readonly int _debounceMs = 450;
    /// <summary>Ключ (параметры прокси + явный ли тип) последнего результата: _lastVerification или _lastFailure.</summary>
    private string? _lastConfigKey;
    private ProxyVerification? _lastVerification;
    private ProxyVerifyFailure? _lastFailure;
    private bool _lastExplicit;
    private ProxyCheckKind _checkKind = ProxyCheckKind.Idle;
    /// <summary>Ключ проверки, которая сейчас ждёт паузы в наборе или идёт.</summary>
    private string? _verifyKey;
    private bool _closed;

    public Profile? CreatedProfile { get; private set; }

    public NewProfileDialog()
    {
        InitializeComponent();
        MaxHeight = Math.Max(460, Math.Min(720, SystemParameters.WorkArea.Height - 60));
        SizeChanged += (_, _) =>
        {
            if (!IsLoaded || double.IsNaN(Top)) return;
            var wa = SystemParameters.WorkArea;
            if (Top + ActualHeight > wa.Bottom) Top = Math.Max(wa.Top, wa.Bottom - ActualHeight);
        };
        WindowBackdrop.Apply(this, Theme.IsDark);
        Closed += (_, _) =>
        {
            _closed = true;
            var cts = _verifyCts;
            _verifyCts = null;
            if (cts != null)
            {
                try { cts.Cancel(); } catch (ObjectDisposedException) { }
                cts.Dispose();
            }
        };
        AddTile(AppLocator.KeyClaude, "Claude");
        AddTile(AppLocator.KeyChatGpt, "ChatGPT");
        AddTile(AppLocator.KeyCodex, "Codex");
        AddTile(AppLocator.KeyAntigravity, "Antigravity");
        AddTile(AppLocator.KeyCustom, "Другое .exe");
        _tiles[AppLocator.KeyCustom].Sub.Text = "Выбрать .exe…";
        PathText.Text = "Приложение не выбрано";
        UpdateMode();
        Loaded += async (_, _) => await DetectAsync();
    }

    private static Geometry Freeze(Geometry g)
    {
        g.Freeze();
        return g;
    }

    // ================= плитки =================

    private void AddTile(string key, string title)
    {
        var icon = new Image { Width = 28, Height = 28, Visibility = Visibility.Collapsed };
        RenderOptions.SetBitmapScalingMode(icon, BitmapScalingMode.HighQuality);
        var fallback = new ShapePath
        {
            Data = key == AppLocator.KeyCustom ? FileGeometry : AppGeometry,
            Width = 22, Height = 22, Stretch = Stretch.Uniform, StrokeThickness = 1.6,
            StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round, StrokeLineJoin = PenLineJoin.Round,
            HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center,
        };
        fallback.SetResourceReference(Shape.StrokeProperty, "Muted");
        var iconHost = new Grid { Width = 32, Height = 32, HorizontalAlignment = HorizontalAlignment.Center };
        iconHost.Children.Add(fallback);
        iconHost.Children.Add(icon);
        var titleText = new TextBlock
        {
            Text = title, FontWeight = FontWeights.SemiBold, HorizontalAlignment = HorizontalAlignment.Center,
            Margin = new Thickness(0, 8, 0, 0), TextTrimming = TextTrimming.CharacterEllipsis,
        };
        var sub = new TextBlock
        {
            Text = "Поиск…", FontSize = 11, TextAlignment = TextAlignment.Center, TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 3, 0, 0), MinHeight = 28,
        };
        sub.SetResourceReference(TextBlock.ForegroundProperty, "Muted");
        var panel = new StackPanel();
        panel.Children.Add(iconHost);
        panel.Children.Add(titleText);
        panel.Children.Add(sub);
        var button = new Button { Content = panel, Tag = key };
        button.SetResourceReference(StyleProperty, "Tile");
        button.Click += Tile_Click;
        TilesGrid.Children.Add(button);
        _tiles[key] = new Tile { Key = key, Title = title, Button = button, Icon = icon, Fallback = fallback, Sub = sub };
    }

    private async Task DetectAsync()
    {
        IReadOnlyList<PresetApp> list;
        try { list = await Task.Run(() => AppLocator.DetectPresetApps()); }
        catch { list = Array.Empty<PresetApp>(); }
        _detected = list;
        foreach (var tile in _tiles.Values)
        {
            if (tile.Key == AppLocator.KeyCustom) continue;
            tile.Preset = list.FirstOrDefault(p => p.Key == tile.Key);
            if (tile.PickedPath != null) continue;   // пользователь уже выбрал exe вручную
            var found = tile.Preset?.IsDetected == true;
            tile.Sub.Text = found ? "Найден" : "Не найден — выбрать…";
            tile.Sub.SetResourceReference(TextBlock.ForegroundProperty, found ? "Ok" : "Muted");
            SetTileIcon(tile, tile.Preset?.DetectedExe ?? tile.Preset?.DetectedPath);
        }
        if (_pendingKey != null)
        {
            var k = _pendingKey;
            _pendingKey = null;
            SelectTile(k);
        }
        else if (_key == null && list.FirstOrDefault(p => p.IsDetected) is { } first)
        {
            SelectTile(first.Key);
        }
    }

    private static void SetTileIcon(Tile tile, string? path)
    {
        var img = AppIconHelper.Get(path, small: false);
        tile.Icon.Source = img;
        tile.Icon.Visibility = img != null ? Visibility.Visible : Visibility.Collapsed;
        tile.Fallback.Visibility = img == null ? Visibility.Visible : Visibility.Collapsed;
    }

    private void Tile_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string key }) return;
        if (_detected == null && key != AppLocator.KeyCustom)
        {
            _pendingKey = key;   // поиск ещё идёт — выберем, когда закончится
            return;
        }
        SelectTile(key);
    }

    private void SelectTile(string key)
    {
        if (!_tiles.TryGetValue(key, out var tile)) return;
        string? path;
        if (key != AppLocator.KeyCustom && tile.Preset is { IsDetected: true } preset && tile.PickedPath == null)
        {
            path = preset.DetectedPath;
        }
        else
        {
            // не найден или «Другое .exe»: выбрать файл (повторный клик по выбранной плитке — выбрать заново)
            if (tile.PickedPath == null || _key == key)
            {
                var picked = PickExe(key);
                if (picked == null) return;   // отмена — прежний выбор остаётся
                tile.PickedPath = picked;
                var info = AppInfo.TryLoad(picked);
                tile.Sub.Text = info != null ? Path.GetFileName(info.Executable) : Path.GetFileName(picked);
                tile.Sub.SetResourceReference(TextBlock.ForegroundProperty, "Fg");
                SetTileIcon(tile, info?.Executable ?? picked);
            }
            path = tile.PickedPath;
        }
        if (path == null) return;
        _key = key;
        _path = path;
        foreach (var t in _tiles.Values)
        {
            if (t.Key == key)
            {
                t.Button.SetResourceReference(BorderBrushProperty, "Fg");
                t.Button.SetResourceReference(BackgroundProperty, "SelectedBg");
            }
            else
            {
                t.Button.ClearValue(BorderBrushProperty);
                t.Button.ClearValue(BackgroundProperty);
            }
        }
        var app = AppInfo.TryLoad(path);
        PathText.Text = app != null ? $"{app.DisplayName} {app.Version} · {path}" : path;
        HideError();
        if (!_modeTouched)
        {
            _mode = key == AppLocator.KeyClaude ? IsolationPreset.Maximum : IsolationPreset.Minimal;
            UpdateMode();
        }
        UpdateAutoName();
    }

    private string? PickExe(string key)
    {
        var dlg = new Microsoft.Win32.OpenFileDialog
        {
            Filter = "Приложение (*.exe)|*.exe",
            Title = key switch
            {
                AppLocator.KeyClaude => "Claude: claude.exe (или папка AnthropicClaude → claude.exe)",
                AppLocator.KeyChatGpt => "ChatGPT: ChatGPT.exe",
                AppLocator.KeyCodex => "Codex: Codex.exe",
                AppLocator.KeyAntigravity => "Antigravity: Antigravity.exe",
                _ => "Выберите .exe приложения",
            },
        };
        try
        {
            var squirrel = Path.Combine(Paths.LocalAppData, "AnthropicClaude");
            if (key == AppLocator.KeyClaude && Directory.Exists(squirrel)) dlg.InitialDirectory = squirrel;
        }
        catch { }
        if (dlg.ShowDialog(this) != true) return null;
        var normalized = NormalizeAppPath(dlg.FileName);
        if (AppInfo.TryLoad(normalized) == null)
        {
            ShowError("Не удалось распознать приложение: " + dlg.FileName);
            return null;
        }
        return normalized;
    }

    /// <summary>
    /// claude.exe из установки Squirrel (заглушка или app-X.Y.Z\claude.exe) → папка AnthropicClaude:
    /// после автообновления папка app-* меняется, а корень остаётся.
    /// </summary>
    internal static string NormalizeAppPath(string exe)
    {
        try
        {
            if (!Path.GetFileName(exe).Equals("claude.exe", StringComparison.OrdinalIgnoreCase)) return exe;
            var dir = Path.GetDirectoryName(exe);
            if (dir == null) return exe;
            if (File.Exists(Path.Combine(dir, "Update.exe"))) return dir;
            var parent = Path.GetDirectoryName(dir);
            if (parent != null && Path.GetFileName(dir).StartsWith("app-", StringComparison.OrdinalIgnoreCase)
                && File.Exists(Path.Combine(parent, "Update.exe")))
                return parent;
        }
        catch { }
        return exe;
    }

    /// <summary>Ключ пресета по имени exe (null — не из известных).</summary>
    internal static string? KindFromExe(string? exe)
    {
        var n = Path.GetFileNameWithoutExtension(exe ?? "").ToLowerInvariant();
        return n switch
        {
            "claude" => AppLocator.KeyClaude,
            "chatgpt" => AppLocator.KeyChatGpt,
            "antigravity" => AppLocator.KeyAntigravity,
            _ when n.Contains("codex") => AppLocator.KeyCodex,
            _ => null,
        };
    }

    // ================= название =================

    private void UpdateAutoName()
    {
        if (_nameEdited || _key == null) return;
        var title = _key == AppLocator.KeyCustom
            ? AppInfo.TryLoad(_path)?.DisplayName ?? "Приложение"
            : _tiles[_key].Title;
        var summaries = AppModel.Shared.Store.Summaries();
        var names = new HashSet<string>(summaries.Select(s => s.Name), StringComparer.OrdinalIgnoreCase);
        var n = summaries.Count(s => s.AppPresetKind == _key) + 1;
        while (names.Contains($"{title} · {n}")) n++;
        _settingName = true;
        try { NameBox.Text = $"{title} · {n}"; }
        finally { _settingName = false; }
    }

    private void NameBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_settingName) return;
        _nameEdited = NameBox.Text.Trim().Length > 0;
    }

    // ================= прокси =================

    private const string ParseErrorText = "Строку не удалось разобрать: socks5://логин:пароль@хост:порт или хост:порт:логин:пароль.";

    /// <summary>Временный ProxyConfig из разобранной строки: без схемы — SOCKS5 (как у нового профиля), тип определит проверка.</summary>
    private static ProxyConfig ConfigFrom(ParsedProxy parsed) => new()
    {
        Type = parsed.Type ?? ProxyType.Socks5,
        Host = parsed.Host,
        Port = parsed.Port,
        Username = parsed.Username,
        Password = parsed.Password,
    };

    /// <summary>
    /// Ключ результата: параметры прокси (пароль — только HMAC) + явный ли тип. «host:port» и «socks5://host:port» дают
    /// один ProxyConfig, но для первой строки HTTP допустим (автоопределение), а для второй — нет.
    /// </summary>
    private static string CacheKey(ProxyConfig cfg, bool schemeExplicit) =>
        ProxyCheckRecord.Key(cfg) + (schemeExplicit ? "|explicit" : "|auto");

    private void ProxyBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        var t = ProxyBox.Text.Trim();
        var p = t.Length > 0 ? ProxyStringParser.Parse(t) : null;
        // Правка не изменила параметры (пробел в конце и т. п.) — идущая проверка остаётся.
        if (p != null && _verifyCts != null && _verifyKey == CacheKey(ConfigFrom(p), p.Type != null)) return;
        CancelVerify();
        if (t.Length == 0)
        {
            ProxyFeedback.Visibility = Visibility.Collapsed;
            ProxyVerifyCard.Visibility = Visibility.Collapsed;
            SetCheckKind(ProxyCheckKind.Idle);
            _lastConfigKey = null;
            _lastVerification = null;
            _lastFailure = null;
            return;
        }
        ProxyFeedback.Visibility = Visibility.Visible;
        if (p == null)
        {
            ProxyFeedback.Text = ParseErrorText;
            ProxyFeedback.SetResourceReference(TextBlock.ForegroundProperty, "DangerBrush");
            ProxyVerifyCard.Visibility = Visibility.Collapsed;
            SetCheckKind(ProxyCheckKind.Idle);
            return;
        }
        ProxyFeedback.Text = $"{(p.Type?.Title() ?? "SOCKS5 / HTTP")} · {p.Host}:{p.Port}" +
                             (p.Username.Length > 0 ? $" · логин {p.Username}" : "") +
                             (p.Password.Length > 0 ? " · пароль задан" : "");
        ProxyFeedback.SetResourceReference(TextBlock.ForegroundProperty, "Muted");

        var cfg = ConfigFrom(p);
        var schemeExplicit = p.Type != null;
        var key = CacheKey(cfg, schemeExplicit);
        if (key == _lastConfigKey && _lastVerification != null)
        {
            // тот же прокси уже проверен (например, строку стёрли и вставили снова)
            SetCheckKind(ProxyCheckKind.Success);
            ShowVerification(_lastVerification, _lastExplicit);
            return;
        }
        _ = RunVerifyAsync(cfg, schemeExplicit, key, debounce: true);
    }

    /// <summary>«Проверить»: без ожидания паузы в наборе; идущая проверка отменяется и запускается заново.</summary>
    private void VerifyProxy_Click(object sender, RoutedEventArgs e)
    {
        var t = ProxyBox.Text.Trim();
        if (t.Length == 0)
        {
            ProxyFeedback.Text = "Вставьте строку прокси: socks5://логин:пароль@хост:порт или хост:порт:логин:пароль.";
            ProxyFeedback.SetResourceReference(TextBlock.ForegroundProperty, "Muted");
            ProxyFeedback.Visibility = Visibility.Visible;
            ProxyBox.Focus();
            return;
        }
        var p = ProxyStringParser.Parse(t);
        if (p == null)
        {
            ProxyFeedback.Text = ParseErrorText;
            ProxyFeedback.SetResourceReference(TextBlock.ForegroundProperty, "DangerBrush");
            ProxyFeedback.Visibility = Visibility.Visible;
            ProxyBox.Focus();
            return;
        }
        var cfg = ConfigFrom(p);
        var schemeExplicit = p.Type != null;
        _ = RunVerifyAsync(cfg, schemeExplicit, CacheKey(cfg, schemeExplicit), debounce: false);
    }

    private void CancelVerify()
    {
        var cts = _verifyCts;
        _verifyCts = null;
        _verifyKey = null;
        if (cts == null) return;
        try { cts.Cancel(); } catch (ObjectDisposedException) { }
        // Dispose — в finally RunVerifyAsync, который владеет этим источником.
    }

    private void SetCheckKind(ProxyCheckKind kind)
    {
        _checkKind = kind;
        VerifyProxyButton.ToolTip = _checkKind switch
        {
            ProxyCheckKind.Checking => "Проверка идёт — нажмите, чтобы начать заново",
            ProxyCheckKind.Success or ProxyCheckKind.Failure => "Проверить прокси ещё раз",
            _ => "Проверить прокси сейчас",
        };
    }

    private async Task RunVerifyAsync(ProxyConfig cfg, bool schemeExplicit, string key, bool debounce)
    {
        CancelVerify();
        if (_closed) return;
        var cts = new CancellationTokenSource();
        _verifyCts = cts;
        _verifyKey = key;
        var token = cts.Token;
        SetCheckKind(ProxyCheckKind.Checking);
        ShowChecking(cfg, schemeExplicit);
        try
        {
            if (debounce) await Task.Delay(_debounceMs, token);
            var (ok, error) = await ProxyVerifier.VerifyAsync(cfg, cfg.Password, schemeExplicit, token);
            if (token.IsCancellationRequested || _closed || !ReferenceEquals(_verifyCts, cts)) return;
            _lastConfigKey = key;
            _lastExplicit = schemeExplicit;
            if (ok != null)
            {
                _lastVerification = ok;
                _lastFailure = null;
                SetCheckKind(ProxyCheckKind.Success);
                ShowVerification(ok, schemeExplicit);
            }
            else
            {
                _lastVerification = null;
                _lastFailure = error ?? new ProxyVerifyFailure(null, "Проверка прокси не удалась", null, Array.Empty<ProxyType>());
                SetCheckKind(ProxyCheckKind.Failure);
                ShowFailure(_lastFailure);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            // VerifyAsync не бросает; на всякий случай — без пароля в тексте.
            if (!token.IsCancellationRequested && !_closed && ReferenceEquals(_verifyCts, cts))
            {
                _lastConfigKey = key;
                _lastVerification = null;
                _lastFailure = new ProxyVerifyFailure(null,
                    "Проверка прокси не удалась: " + ProxyVerifier.RedactSecrets(ex.Message, cfg.Password, cfg.Username),
                    null, Array.Empty<ProxyType>());
                SetCheckKind(ProxyCheckKind.Failure);
                ShowFailure(_lastFailure);
            }
        }
        finally
        {
            if (ReferenceEquals(_verifyCts, cts))
            {
                _verifyCts = null;
                _verifyKey = null;
            }
            cts.Dispose();
        }
    }

    // ---- отображение результата ----

    private void SetCardTone(string background, string border, string dot)
    {
        ProxyVerifyCard.SetResourceReference(Border.BackgroundProperty, background);
        ProxyVerifyCard.SetResourceReference(Border.BorderBrushProperty, border);
        ProxyVerifyDot.SetResourceReference(Shape.FillProperty, dot);
    }

    private void ShowChecking(ProxyConfig cfg, bool schemeExplicit)
    {
        ProxyVerifyCard.Visibility = Visibility.Visible;
        SetCardTone("BadgeBg", "Stroke", "Warn");
        ProxyVerifyTitle.Text = schemeExplicit
            ? $"Проверяю прокси ({cfg.Type.Title()})…"
            : "Проверяю прокси (SOCKS5 / HTTP)…";
        ProxyVerifyTitle.SetResourceReference(TextBlock.ForegroundProperty, "Fg");
        ProxyVerifyHint.Visibility = Visibility.Collapsed;
        ProxyVerifyIpv6Pill.Visibility = Visibility.Collapsed;
        ProxySpoofPreview.Visibility = Visibility.Collapsed;
    }

    private void ShowVerification(ProxyVerification ver, bool schemeExplicit)
    {
        ProxyVerifyCard.Visibility = Visibility.Visible;
        SetCardTone("OkBg", "Stroke", "Ok");
        ProxyVerifyTitle.Text = $"Прокси работает · {ver.Type.Title()} · {ver.HandshakeMs} мс" +
                                (schemeExplicit ? "" : " (автоопределён)");
        ProxyVerifyTitle.SetResourceReference(TextBlock.ForegroundProperty, "Fg");
        ProxyVerifyIpv6Text.Text = ver.Ipv6 switch { true => "IPv6: есть", false => "IPv6: нет", _ => "IPv6: ?" };
        ProxyVerifyIpv6Pill.ToolTip = ver.Ipv6 switch
        {
            true => "У прокси есть выход в IPv6",
            false => "У прокси нет IPv6 — в режиме «Авто» IPv6 в профиле отключается",
            _ => "Не удалось определить, есть ли у прокси IPv6",
        };
        ProxyVerifyIpv6Pill.Visibility = Visibility.Visible;

        if (!schemeExplicit && ver.ProtocolSwitched)
        {
            ProxyVerifyHint.Text = $"Тип в строке не указан: прокси ответил по {ver.Type.Title()} — профиль будет создан с этим типом.";
            ProxyVerifyHint.SetResourceReference(TextBlock.ForegroundProperty, "Muted");
            ProxyVerifyHint.Visibility = Visibility.Visible;
        }
        else
        {
            ProxyVerifyHint.Visibility = Visibility.Collapsed;
        }

        var info = ver.Info;
        var ip = string.IsNullOrWhiteSpace(info.Ip) ? "—" : info.Ip!.Trim();
        SpoofIpValue.Text = string.IsNullOrWhiteSpace(info.Org) ? ip : $"{ip} · {info.Org!.Trim()}";

        var place = RegionText.Place(info.Country, info.City) ?? info.Country ?? "не определено";
        if (Profile.IsValidCountryCode(info.Country)) place += $" ({info.Country!.Trim().ToUpperInvariant()})";
        SpoofPlaceValue.Text = place;

        if (ver.Timezone is { } tz)
        {
            var details = new[]
            {
                RegionText.UtcOffset(tz),
                RegionText.LocalTime(tz) is { } now ? "сейчас " + now : null,
            }.Where(s => !string.IsNullOrEmpty(s)).ToArray();
            SpoofTzValue.Text = details.Length > 0 ? $"{tz} ({string.Join(", ", details)})" : tz;
        }
        else
        {
            SpoofTzValue.Text = !string.IsNullOrWhiteSpace(info.Timezone)
                ? $"{info.Timezone!.Trim()} — Windows не знает этот пояс, останется пояс по умолчанию (можно задать после создания)"
                : "не определён — останется пояс по умолчанию (можно задать после создания)";
        }

        SpoofLocaleValue.Text = ver.SuggestedLocale is { } loc
            ? (RegionText.Language(loc) is { } lang && lang != loc ? $"{loc} — {lang}" : loc)
            : "не определены — останется en-US (можно задать после создания)";
        ProxySpoofPreview.Visibility = Visibility.Visible;
    }

    private void ShowFailure(ProxyVerifyFailure failure)
    {
        ProxyVerifyCard.Visibility = Visibility.Visible;
        SetCardTone("DangerBg", "DangerBorder", "DangerBrush");
        ProxyVerifyTitle.Text = failure.Message;
        ProxyVerifyTitle.SetResourceReference(TextBlock.ForegroundProperty, "DangerBrush");
        ProxyVerifyIpv6Pill.Visibility = Visibility.Collapsed;
        ProxySpoofPreview.Visibility = Visibility.Collapsed;
        var hint = failure.Hint is { Length: > 0 } h ? h + " " : "";
        ProxyVerifyHint.Text = hint + "Профиль можно создать и так — прокси можно исправить позже.";
        ProxyVerifyHint.SetResourceReference(TextBlock.ForegroundProperty, "DangerBrush");
        ProxyVerifyHint.Visibility = Visibility.Visible;
    }

    // ================= режим =================

    private void Mode_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string tag } || !Enum.TryParse<IsolationPreset>(tag, out var mode)) return;
        _mode = mode;
        _modeTouched = true;
        UpdateMode();
    }

    private void UpdateMode()
    {
        foreach (var (button, title, mode) in new[]
                 {
                     (ModeMinimalButton, ModeMinimalTitle, IsolationPreset.Minimal),
                     (ModeMaximumButton, ModeMaximumTitle, IsolationPreset.Maximum),
                     (ModeCustomButton, ModeCustomTitle, IsolationPreset.Custom),
                 })
        {
            if (mode == _mode)
            {
                button.SetResourceReference(BackgroundProperty, "SegmentedThumb");
                title.SetResourceReference(TextBlock.ForegroundProperty, "Fg");
            }
            else
            {
                button.ClearValue(BackgroundProperty);
                title.SetResourceReference(TextBlock.ForegroundProperty, "Muted");
            }
        }
        ModeDesc.Text = _mode switch
        {
            IsolationPreset.Minimal => "Встроенный прокси, отдельные данные, TZ и --lang. Без DLL и прав администратора — для Antigravity, Codex, ChatGPT.",
            IsolationPreset.Maximum => "Копия NTFS, Брандмауэр (kill switch), DLL-перехват имени ПК, SMBIOS, ключей CNG/TPM, пояса и языка, строгий DNS, вход в браузере профиля.",
            _ => "Начинает с полной защиты; каждую из настроек можно включить или выключить вручную.",
        };
        // «Максимальный» и «Кастомный» начинают с блокировки прямых соединений: без сторожа запуск откроет мастер защиты.
        GuardNoticeBanner.Visibility = _mode != IsolationPreset.Minimal && !AppModel.Shared.GuardOk
            ? Visibility.Visible : Visibility.Collapsed;
    }

    // ================= создание =================

    private void ShowError(string text)
    {
        ErrorText.Text = text;
        ErrorBanner.Visibility = Visibility.Visible;
    }

    private void HideError() => ErrorBanner.Visibility = Visibility.Collapsed;

    private void Create_Click(object sender, RoutedEventArgs e)
    {
        HideError();
        if (_key == null || _path == null)
        {
            ShowError("Выберите приложение: одну из плиток выше или «Другое .exe».");
            return;
        }
        if (AppInfo.TryLoad(_path) == null)
        {
            ShowError("Приложение не найдено: " + _path + ". Выберите .exe заново.");
            return;
        }
        var name = NameBox.Text.Trim();
        if (name.Length == 0)
        {
            _nameEdited = false;
            UpdateAutoName();
            name = NameBox.Text.Trim();
        }
        var p = new Profile
        {
            Id = Guid.NewGuid(),
            Name = name.Length > 0 ? name : "Профиль",
            AppPath = _path,
            AppPresetKind = _key,
            AppLocked = true,
        };
        p.ApplyPreset(_mode);
        ProxyVerification? verified = null;
        var proxyText = ProxyBox.Text.Trim();
        if (proxyText.Length > 0)
        {
            var parsed = ProxyStringParser.Parse(proxyText);
            if (parsed == null)
            {
                ShowError("Строку прокси не удалось разобрать. Исправьте её или оставьте поле пустым — прокси можно указать позже.");
                ProxyBox.Focus();
                return;
            }
            // Без схемы и без завершённой успешной проверки — SOCKS5 (значение по умолчанию ProxyConfig).
            if (parsed.Type is { } t) p.Proxy.Type = t;
            p.Proxy.Host = parsed.Host;
            p.Proxy.Port = parsed.Port;
            p.Proxy.Username = parsed.Username;
            p.Proxy.Password = parsed.Password;

            // Проверка завершилась успешно именно для этой строки — берём рабочий протокол и регион выхода сразу,
            // чтобы окно профиля показало пояс/язык/место ещё до первого запуска.
            if (_lastVerification is { } ver && _lastConfigKey == CacheKey(ConfigFrom(parsed), parsed.Type != null))
            {
                p.Proxy.Type = ver.Type;           // в т.ч. автоопределённый HTTP для строки без схемы
                CountryMap.Apply(ver.Info, p);     // после Type: DetectedProxyKey = ProxyKey с рабочим типом
                p.Ipv6Detected = ver.Ipv6;
                verified = ver;
            }
        }
        CancelVerify();
        if (verified != null)
        {
            var model = AppModel.Shared;
            model.IpResults[p.Id] = IPCheckResult.Evaluate(verified.Info, p);
            model.ProxyChecks[p.Id] = new ProxyCheckRecord(ProxyCheckState.Ok(verified), ProxyCheckRecord.Key(p.Proxy));
        }
        CreatedProfile = p;
        DialogResult = true;
    }
}
