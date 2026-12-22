using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace Persona.UI;

/// <summary>
/// Обработчик claude:// / codex:// / antigravity:// (Persona.exe --open-url): передаёт ссылку в окно нужного профиля.
/// </summary>
public static class LinkChooser
{
    public static int Route(string url)
    {
        var scheme = SchemeOf(url);
        var title = scheme != null ? ClaudeLinks.AppTitle(scheme) : "Persona";
        try
        {
            if (scheme == null) return 64;
            var running = ClaudeLinks.RunningForScheme(scheme);
            if (running.Count == 0) { ClaudeLinks.ForwardToOriginal(scheme, url); return 0; }
            if (running.Count == 1) { ClaudeLinks.Deliver(running[0], url); return 0; }
            var chosen = Choose(running, title);
            if (chosen != null) ClaudeLinks.Deliver(chosen, url);
            return 0;
        }
        catch (Exception e)
        {
            var caption = scheme != null ? $"Persona: ссылка {scheme}://" : "Persona: ссылка";
            MessageBox.Show(e.Message, caption, MessageBoxButton.OK, MessageBoxImage.Warning);
            return 1;
        }
    }

    /// <summary>Схема ссылки до «:» (без учёта регистра), если Persona её обрабатывает: claude / codex / antigravity.</summary>
    private static string? SchemeOf(string? url)
    {
        if (string.IsNullOrWhiteSpace(url)) return null;
        var colon = url.IndexOf(':');
        if (colon <= 0) return null;
        var scheme = url[..colon].Trim().ToLowerInvariant();
        return ClaudeLinks.IsSupportedScheme(scheme) ? scheme : null;
    }

    /// <summary>
    /// Тёмная ли тема: режим из настроек (System / Dark / Light); для System — как у приложений Windows
    /// (HKCU\...\Themes\Personalize\AppsUseLightTheme = 0 — тёмная). Сам по себе, без помощников других окон.
    /// </summary>
    private static bool ResolveDark()
    {
        try
        {
            var mode = AppSettings.Load().EffectiveThemeMode;
            if (mode == ThemePreference.Dark) return true;
            if (mode == ThemePreference.Light) return false;
            using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            return key?.GetValue("AppsUseLightTheme") is int light ? light == 0 : true;
        }
        catch { return true; }
    }

    /// <summary>Несколько запущенных профилей — спросить, в какой отдать ссылку (по умолчанию последний запущенный).</summary>
    private static RegistryEntry? Choose(List<RegistryEntry> entries, string appTitle)
    {
        var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        var dark = ResolveDark();
        Theme.Apply(app, dark);
        RegistryEntry? result = null;
        var list = new ListBox { Margin = new Thickness(0, 10, 0, 14), MinHeight = 120, MaxHeight = 320 };
        foreach (var e in entries) list.Items.Add(new ListBoxItem { Content = e.ProfileName, Tag = e });
        list.SelectedIndex = 0;
        var ok = new Button { Content = "Открыть", IsDefault = true, MinWidth = 110, Style = (Style)app.FindResource("Primary") };
        var cancel = new Button { Content = "Отмена", IsCancel = true, MinWidth = 96, Margin = new Thickness(0, 0, 8, 0) };
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
        buttons.Children.Add(cancel);
        buttons.Children.Add(ok);
        var hint = new TextBlock
        {
            Text = $"Запущено несколько профилей {appTitle}. Ссылка откроется в окне выбранного профиля.",
            Style = (Style)app.FindResource("Hint"),
        };
        var panel = new StackPanel { Margin = new Thickness(20, 18, 20, 18) };
        panel.Children.Add(new TextBlock { Text = $"В каком профиле открыть ссылку {appTitle}?", FontWeight = FontWeights.SemiBold, FontSize = 15 });
        panel.Children.Add(hint);
        panel.Children.Add(list);
        panel.Children.Add(buttons);
        var w = new Window
        {
            Title = "Persona", Content = panel, Width = 420, SizeToContent = SizeToContent.Height,
            WindowStartupLocation = WindowStartupLocation.CenterScreen, ResizeMode = ResizeMode.NoResize, Topmost = true,
            FontFamily = new FontFamily("Segoe UI Variable Text, Segoe UI"), FontSize = 13,
            Background = (Brush)app.FindResource("Bg"),
            Foreground = (Brush)app.FindResource("Fg"),
        };
        WindowBackdrop.Apply(w, dark);
        ok.Click += (_, _) => { result = (list.SelectedItem as ListBoxItem)?.Tag as RegistryEntry; w.Close(); };
        list.MouseDoubleClick += (_, _) => { result = (list.SelectedItem as ListBoxItem)?.Tag as RegistryEntry; w.Close(); };
        w.Closed += (_, _) => app.Shutdown();
        app.Run(w);
        return result;
    }
}
