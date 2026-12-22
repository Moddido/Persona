using System.Windows;
using System.Windows.Controls;
using System.Windows.Media.Animation;
using Ellipse = System.Windows.Shapes.Ellipse;
using Shape = System.Windows.Shapes.Shape;

namespace Persona.UI;

/// <summary>
/// Мастер защиты перед запуском: три живые проверки (сторож брандмауэра + пробник, нативный перехватчик,
/// система/вход/встроенный браузер). Вся работа — вне UI-потока. «Готово» отмечает мастер пройденным
/// (AppSettings.SetupCompleted); для ожидающего профиля с блокировкой прямых соединений — только при проверенной
/// защите, чтобы блокировку нельзя было обойти.
/// </summary>
public partial class SetupDialog : Window
{
    private enum Tone { Idle, Busy, Ok, Warn, Danger }

    private const string HookMissingText =
        "Не найден — DLL-перехват (часовой пояс, язык, личность ПК, встроенный браузер) не будет работать";

    private static AppModel Model => AppModel.Shared;

    private readonly Profile? _pendingProfile;
    private readonly CancellationTokenSource _closing = new();
    private CancellationTokenSource? _runCts;
    private Firewall.GuardStatus? _guardStatus;
    private bool _guardOk;
    private bool _guardChecking;
    private bool _probeFailed;
    private bool _installing;
    private string? _installError;
    private bool _closed;

    public SetupDialog(Profile? pendingProfile = null)
    {
        InitializeComponent();
        MaxHeight = Math.Max(460, Math.Min(720, SystemParameters.WorkArea.Height - 60));
        SizeChanged += (_, _) =>
        {
            if (!IsLoaded || double.IsNaN(Top)) return;
            var wa = SystemParameters.WorkArea;
            if (Top + ActualHeight > wa.Bottom) Top = Math.Max(wa.Top, wa.Bottom - ActualHeight);
        };
        _pendingProfile = pendingProfile;
        WindowBackdrop.Apply(this, Theme.IsDark);
        if (pendingProfile != null)
        {
            IntroText.Text = $"Перед запуском «{pendingProfile.Name}» Persona проверит защиту от утечек, нативный перехватчик " +
                             "и настройки системы. Это нужно один раз — дальше Persona сама проверяет защиту перед каждым запуском.";
            DoneButton.Content = $"Готово и запустить «{ShortName(pendingProfile.Name)}»";
        }
        UpdateFooter();
        Loaded += (_, _) => _ = RunChecksAsync();
        Closed += (_, _) =>
        {
            _closed = true;
            _runCts?.Cancel();
            _closing.Cancel();
        };
    }

    private static string ShortName(string? name)
    {
        var n = string.IsNullOrWhiteSpace(name) ? "профиль" : name.Trim();
        return n.Length <= 28 ? n : n[..27] + "…";
    }

    // ================= проверки =================

    /// <summary>Все проверки заново; идущая проверка (в том числе пробник) отменяется.</summary>
    private async Task RunChecksAsync()
    {
        if (_closed || _installing) return;
        _runCts?.Cancel();
        var cts = CancellationTokenSource.CreateLinkedTokenSource(_closing.Token);
        _runCts = cts;
        var ct = cts.Token;
        try
        {
            await Task.WhenAll(CheckGuardAsync(ct), CheckHookAsync(ct), CheckSystemAsync(ct));
        }
        catch (OperationCanceledException) { }
        finally
        {
            if (ReferenceEquals(_runCts, cts)) _runCts = null;
            cts.Dispose();
        }
    }

    private async Task CheckGuardAsync(CancellationToken ct)
    {
        _guardChecking = true;
        _guardOk = false;
        _probeFailed = false;
        SetPill(GuardPill, GuardDot, GuardPillText, Tone.Busy, "Проверка…");
        SetStatus(GuardStatus, Tone.Busy, "Проверяем сторож PersonaGuard…");
        SetDetail(GuardDetail, null);
        GuardButton.Visibility = Visibility.Collapsed;
        UpdateFooter();
        try
        {
            var st = await Task.Run(() => Firewall.Status(), ct);
            if (ct.IsCancellationRequested) return;
            _guardStatus = st;

            if (!st.Installed)
            {
                ShowGuardProblem("Нужно настроить", "Не настроена",
                    "Без неё профили с блокировкой прямых соединений не запустятся. Профили без блокировки работают и так.",
                    "Настроить защиту");
                return;
            }
            if (!st.Alive)
            {
                var beat = st.LastBeat is { } b ? b.ToLocalTime().ToString("dd.MM HH:mm:ss") : "не было";
                ShowGuardProblem("Не отвечает", "Сторож PersonaGuard не отвечает",
                    $"Последний сигнал сторожа: {beat}. Переустановите защиту — Windows спросит разрешение администратора.",
                    "Переустановить защиту");
                return;
            }
            if (st.Version < Firewall.GuardVersion)
            {
                ShowGuardProblem("Устарела", "Устарела после обновления",
                    $"Установлена версия сторожа {st.Version}, нужна {Firewall.GuardVersion}. Переустановите защиту.",
                    "Переустановить защиту");
                return;
            }

            SetStatus(GuardStatus, Tone.Busy, "Сторож работает. Пробник пытается выйти в интернет напрямую (TCP, UDP, IPv6)…");
            var probe = await Task.Run(() => Firewall.Probe(ct), ct);
            if (ct.IsCancellationRequested) return;
            if (probe.IsHealthy)
            {
                _guardOk = true;
                _installError = null;
                SetPill(GuardPill, GuardDot, GuardPillText, Tone.Ok, "Готово");
                if (probe.Verifiable)
                {
                    SetStatus(GuardStatus, Tone.Ok, "Настроена и проверена (TCP/UDP/IPv6 закрыты)");
                }
                else
                {
                    SetStatus(GuardStatus, Tone.Ok, "Настроена; блокировку проверить не удалось — нет доступа в интернет");
                    SetDetail(GuardDetail, "Сторож работает и правила на месте. Persona повторит проверку перед запуском профиля.");
                }
            }
            else
            {
                ShowGuardDanger("Пробник выявил проблему: " + DescribeProbe(probe));
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception e)
        {
            if (ct.IsCancellationRequested) return;
            ShowGuardDanger(e is PersonaException ? e.Message : "Проверка защиты не выполнилась: " + e.Message);
        }
        finally
        {
            if (!ct.IsCancellationRequested)
            {
                _guardChecking = false;
                UpdateFooter();
            }
        }
    }

    private void ShowGuardProblem(string pill, string status, string detail, string button)
    {
        SetPill(GuardPill, GuardDot, GuardPillText, Tone.Warn, pill);
        SetStatus(GuardStatus, Tone.Warn, status);
        SetDetail(GuardDetail, _installError != null ? detail + "\n" + _installError : detail);
        GuardButton.Content = button;
        GuardButton.Visibility = Visibility.Visible;
    }

    private void ShowGuardDanger(string status)
    {
        _probeFailed = true;
        SetPill(GuardPill, GuardDot, GuardPillText, Tone.Danger, "Проблема");
        SetStatus(GuardStatus, Tone.Danger, status);
        const string detail = "Переустановите защиту. Если не поможет — проверьте, что Брандмауэр Windows включён и его правила не меняет другая программа.";
        SetDetail(GuardDetail, _installError != null ? detail + "\n" + _installError : detail);
        GuardButton.Content = "Переустановить защиту";
        GuardButton.Visibility = Visibility.Visible;
    }

    private static string DescribeProbe(Firewall.ProbeResult p)
    {
        var issues = new List<string>();
        if (!p.LoopbackOpen) issues.Add("локальный прокси недоступен копиям (loopback закрыт)");
        if (!p.TcpBlocked) issues.Add("TCP выходит напрямую");
        if (!p.UdpBlocked) issues.Add("UDP выходит напрямую");
        if (!p.Tcp6Blocked) issues.Add("IPv6 выходит напрямую");
        return issues.Count > 0 ? string.Join("; ", issues) : p.Raw;
    }

    private async Task CheckHookAsync(CancellationToken ct)
    {
        SetPill(HookPill, HookDot, HookPillText, Tone.Busy, "Проверка…");
        SetStatus(HookStatus, Tone.Busy, "Ищем persona-hook64.dll…");
        try
        {
            var path = await Task.Run(() => HookInjector.Locate(), ct);
            if (ct.IsCancellationRequested) return;
            if (path != null)
            {
                SetPill(HookPill, HookDot, HookPillText, Tone.Ok, "Готово");
                SetStatus(HookStatus, Tone.Ok, $"Найден · {path}");
            }
            else
            {
                SetPill(HookPill, HookDot, HookPillText, Tone.Warn, "Не найден");
                SetStatus(HookStatus, Tone.Warn, HookMissingText);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception e)
        {
            if (ct.IsCancellationRequested) return;
            SetPill(HookPill, HookDot, HookPillText, Tone.Warn, "Не найден");
            SetStatus(HookStatus, Tone.Warn, $"{HookMissingText} ({e.Message})");
        }
    }

    private async Task CheckSystemAsync(CancellationToken ct)
    {
        SetPill(SystemPill, SystemDot, SystemPillText, Tone.Busy, "Проверка…");
        SetStatus(SystemStatus, Tone.Busy, "Проверяем настройки часового пояса Windows…");
        SetDetail(SystemDetail, null);
        try
        {
            var autoTz = await Task.Run(() => SystemTimeZone.AutoTimeZoneEnabled, ct);
            if (ct.IsCancellationRequested) return;
            if (autoTz)
            {
                SetPill(SystemPill, SystemDot, SystemPillText, Tone.Warn, "Замечание");
                SetStatus(SystemStatus, Tone.Warn, "В Windows включено «Устанавливать часовой пояс автоматически»");
                SetDetail(SystemDetail,
                    "В запасном режиме пояса «Переключать пояс всей Windows» система может вернуть свой пояс, пока профиль работает. " +
                    "Пояс через DLL-перехват задаётся каждому процессу отдельно и от этой настройки не зависит.");
            }
            else
            {
                SetPill(SystemPill, SystemDot, SystemPillText, Tone.Ok, "Готово");
                SetStatus(SystemStatus, Tone.Ok, "Автоматическая установка часового пояса Windows выключена");
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception e)
        {
            if (ct.IsCancellationRequested) return;
            SetPill(SystemPill, SystemDot, SystemPillText, Tone.Idle, "Не проверено");
            SetStatus(SystemStatus, Tone.Idle, "Не удалось прочитать настройки часового пояса: " + e.Message);
        }
    }

    // ================= действия =================

    private async void GuardButton_Click(object sender, RoutedEventArgs e)
    {
        if (_installing || _closed || Model.FirewallBusy) return;
        _runCts?.Cancel();          // идущая проверка (пробник) больше не нужна
        _installing = true;
        _installError = null;
        GuardButton.IsEnabled = false;
        SetPill(GuardPill, GuardDot, GuardPillText, Tone.Busy, "Настройка…");
        SetStatus(GuardStatus, Tone.Busy, "Настраиваем защиту — подтвердите запрос администратора (UAC)…");
        SetDetail(GuardDetail, null);
        UpdateFooter();
        try
        {
            var st = _guardStatus ?? await Task.Run(() => Firewall.Status());
            // Переустановка поверх: сторож не отвечает, устарел или пробник нашёл утечку.
            var force = st.Installed && (!st.Alive || st.Version < Firewall.GuardVersion || _probeFailed);
            var before = Model.LastEvent;
            await Model.SetupFirewall(force: force);
            if (Model.LastEvent is { } ev && !ReferenceEquals(ev, before) && ev.StartsWith("Защита: ", StringComparison.Ordinal))
                _installError = ev;
            else
            {
                // Сторож пишет первый сигнал через пару секунд после установки — ждём его, а не пугаем «не отвечает».
                for (int i = 0; i < 20 && !_closed; i++)
                {
                    if (await Task.Run(() => Firewall.IsConfigured)) break;
                    await Task.Delay(500);
                }
            }
        }
        catch (Exception ex)
        {
            _installError = "Защита: " + ex.Message;
        }
        finally
        {
            _installing = false;
            GuardButton.IsEnabled = true;
        }
        if (_closed) return;
        _guardStatus = null;
        UpdateFooter();
        await RunChecksAsync();
    }

    private void Recheck_Click(object sender, RoutedEventArgs e) => _ = RunChecksAsync();

    private void Done_Click(object sender, RoutedEventArgs e)
    {
        // Строго: профиль с блокировкой прямых соединений не запускается без проверенной защиты.
        if (_installing || (_pendingProfile?.FirewallLock == true && !_guardOk)) return;
        AppSettings.Update(s => s.SetupCompleted = true);
        DialogResult = true;
    }

    // ================= отображение =================

    private void UpdateFooter()
    {
        var locked = _pendingProfile?.FirewallLock == true;
        DoneButton.IsEnabled = !_installing && (!locked || _guardOk);
        RecheckButton.IsEnabled = !_installing;
        string? hint = null;
        if (locked && !_guardOk)
        {
            var name = ShortName(_pendingProfile!.Name);
            hint = _guardChecking || _installing
                ? $"Профиль «{name}» блокирует прямые соединения — запуск станет доступен после проверки защиты."
                : $"Профиль «{name}» блокирует прямые соединения: запустить его можно только с настроенной и проверенной защитой " +
                  "(или выключите блокировку в настройках профиля).";
        }
        else if (!_guardOk && !_guardChecking && !_installing)
        {
            hint = "Защита не настроена или не прошла проверку: профили с блокировкой прямых соединений не запустятся, пока она не заработает.";
        }
        SetDetail(FooterHint, hint);
    }

    private static void SetPill(Border pill, Ellipse dot, TextBlock label, Tone tone, string text)
    {
        var (fg, bg, border) = tone switch
        {
            Tone.Ok => ("Ok", "OkBg", "Stroke"),
            Tone.Warn => ("Warn", "WarnBg", "Stroke"),
            Tone.Danger => ("DangerBrush", "DangerBg", "DangerBorder"),
            _ => ("Muted", "BadgeBg", "Stroke"),
        };
        pill.SetResourceReference(Border.BackgroundProperty, bg);
        pill.SetResourceReference(Border.BorderBrushProperty, border);
        label.SetResourceReference(TextBlock.ForegroundProperty, fg);
        dot.SetResourceReference(Shape.FillProperty, tone switch
        {
            Tone.Idle => "Idle",
            Tone.Busy => "Muted",
            _ => fg,
        });
        label.Text = text;
        Pulse(dot, tone == Tone.Busy);
    }

    private static void SetStatus(TextBlock status, Tone tone, string text)
    {
        status.SetResourceReference(TextBlock.ForegroundProperty, tone switch
        {
            Tone.Danger => "DangerBrush",
            Tone.Busy or Tone.Idle => "Muted",
            _ => "Fg",
        });
        status.Text = text;
    }

    private static void SetDetail(TextBlock detail, string? text)
    {
        detail.Text = text ?? "";
        detail.Visibility = string.IsNullOrEmpty(text) ? Visibility.Collapsed : Visibility.Visible;
    }

    /// <summary>Индикатор занятости: точка статуса мягко мигает, пока идёт проверка.</summary>
    private static void Pulse(UIElement element, bool on)
    {
        if (!on)
        {
            element.BeginAnimation(OpacityProperty, null);
            element.Opacity = 1;
            return;
        }
        var blink = new DoubleAnimation(1.0, 0.25, TimeSpan.FromMilliseconds(650))
        {
            AutoReverse = true,
            RepeatBehavior = RepeatBehavior.Forever,
        };
        element.BeginAnimation(OpacityProperty, blink);
    }
}
