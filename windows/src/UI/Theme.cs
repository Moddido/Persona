using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Markup;
using System.Windows.Media;

namespace Persona.UI;

/// <summary>
/// Стили приложения (без App.xaml): монохромная тема в духе CRM — тёмная и светлая.
/// Палитра (кисти) — отдельный словарь, который при переключении темы заменяется целиком; стили разбираются
/// один раз и ссылаются на кисти только через DynamicResource, поэтому смена темы видна сразу во всех окнах.
/// </summary>
public static class Theme
{
    private const string PaletteMarker = "Persona.Theme.Palette";
    private const string StylesMarker = "Persona.Theme.Styles";

    /// <summary>Текущая тема (последний Apply).</summary>
    public static bool IsDark { get; private set; } = true;

    /// <summary>
    /// Выбранный режим темы (последний <see cref="Apply(Application, ThemePreference)"/>). При
    /// <see cref="ThemePreference.System"/> PersonaApp перекрашивает окна, когда пользователь меняет тему Windows.
    /// </summary>
    public static ThemePreference CurrentMode { get; private set; } = ThemePreference.Dark;

    /// <summary>Последний применённый словарь палитры (заменяется при каждом Apply).</summary>
    private static ResourceDictionary? _palette;

    // Ключ, тёмная, светлая
    private static readonly (string Key, string Dark, string Light)[] Tokens =
    {
        ("Bg", "#0B0B0D", "#F3F4F8"),
        ("SidebarBg", "#141417", "#FFFFFF"),
        ("CardBrush", "#16161A", "#FFFFFF"),
        ("InputBg", "#1C1C21", "#F4F5F7"),
        ("HoverBg", "#202026", "#ECEEF2"),
        ("SelectedBg", "#222228", "#F1F2F6"),
        ("Stroke", "#26262C", "#E5E7EB"),
        ("InputStroke", "#2E2E36", "#D8DCE3"),
        ("HoverStroke", "#3A3A44", "#C4C9D2"),
        ("FocusStroke", "#6B6B78", "#8B93A1"),
        ("Fg", "#F4F4F6", "#111318"),
        ("Muted", "#8E8E98", "#6B7280"),
        ("PrimaryBg", "#FFFFFF", "#141416"),
        ("PrimaryHover", "#E8E8EC", "#27272B"),
        ("PrimaryFg", "#111114", "#FFFFFF"),
        ("Ok", "#22C55E", "#16A34A"),
        ("OkBg", "#102418", "#ECFDF3"),
        ("Warn", "#F59E0B", "#D97706"),
        ("WarnBg", "#261E0E", "#FFFBEB"),
        ("DangerBrush", "#EF4444", "#DC2626"),
        ("DangerBg", "#2B1416", "#FEF2F2"),
        ("DangerBorder", "#5C2226", "#FECACA"),
        ("BadgeBg", "#1E1E24", "#F1F2F6"),
        ("SegmentedTrack", "#111114", "#ECEEF2"),
        ("SegmentedThumb", "#23232A", "#FFFFFF"),
        ("MenuBg", "#18181D", "#FFFFFF"),
        ("ScrollThumb", "#34343C", "#CDD1D8"),
        ("ScrollThumbHover", "#4A4A55", "#A9AFB9"),
        ("Idle", "#55555F", "#B4B9C2"),
    };

    /// <summary>Системные кисти (их используют стандартные шаблоны WPF) → токены темы.</summary>
    private static readonly (ResourceKey Key, string Token)[] SystemBrushes =
    {
        (SystemColors.WindowBrushKey, "InputBg"),
        (SystemColors.WindowTextBrushKey, "Fg"),
        (SystemColors.ControlBrushKey, "CardBrush"),
        (SystemColors.ControlTextBrushKey, "Fg"),
        (SystemColors.ControlLightBrushKey, "Stroke"),
        (SystemColors.ControlDarkBrushKey, "InputStroke"),
        (SystemColors.HighlightBrushKey, "SelectedBg"),
        (SystemColors.HighlightTextBrushKey, "Fg"),
        (SystemColors.InactiveSelectionHighlightBrushKey, "SelectedBg"),
        (SystemColors.InactiveSelectionHighlightTextBrushKey, "Fg"),
        (SystemColors.MenuBrushKey, "MenuBg"),
        (SystemColors.MenuTextBrushKey, "Fg"),
        (SystemColors.MenuBarBrushKey, "MenuBg"),
        (SystemColors.MenuHighlightBrushKey, "HoverBg"),
        (SystemColors.GrayTextBrushKey, "Muted"),
        (SystemColors.InfoBrushKey, "MenuBg"),
        (SystemColors.InfoTextBrushKey, "Fg"),
    };

    /// <summary>Тема из настроек (System / Dark / Light; старые настройки — по DarkTheme).</summary>
    public static void Apply(Application app) => Apply(app, AppSettings.Load().EffectiveThemeMode);

    /// <summary>Запомнить режим и применить соответствующую палитру (для System — как у приложений Windows).</summary>
    public static void Apply(Application app, ThemePreference mode)
    {
        CurrentMode = mode;
        Apply(app, ResolveDark(mode));
    }

    /// <summary>Тёмная ли палитра для режима.</summary>
    public static bool ResolveDark(ThemePreference mode) => mode switch
    {
        ThemePreference.System => IsWindowsDarkTheme(),
        ThemePreference.Dark => true,
        ThemePreference.Light => false,
        _ => true,
    };

    /// <summary>
    /// Тема приложений Windows: HKCU\...\Themes\Personalize\AppsUseLightTheme (0 — тёмная, 1 — светлая).
    /// Нет значения или ошибка чтения — тёмная.
    /// </summary>
    public static bool IsWindowsDarkTheme()
    {
        try
        {
            using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            return key?.GetValue("AppsUseLightTheme") is int light
                ? light switch { 0 => true, 1 => false, _ => true }
                : true;
        }
        catch { return true; }
    }

    /// <summary>
    /// Применить палитру (тёмную или светлую). <see cref="CurrentMode"/> не меняет — явный выбор режима
    /// делается через <see cref="Apply(Application, ThemePreference)"/>.
    /// </summary>
    public static void Apply(Application app, bool dark)
    {
        var merged = app.Resources.MergedDictionaries;

        var palette = BuildPalette(dark);
        // убрать прежнюю палитру (отслеживается полем и меткой — на случай другого экземпляра Application)
        for (int i = merged.Count - 1; i >= 0; i--)
            if (ReferenceEquals(merged[i], _palette) || merged[i].Contains(PaletteMarker)) merged.RemoveAt(i);
        merged.Insert(0, palette);
        _palette = palette;

        if (!merged.Any(d => d.Contains(StylesMarker)))
        {
            var styles = (ResourceDictionary)XamlReader.Parse(StylesXaml);
            styles[StylesMarker] = true;
            merged.Add(styles);
        }
        IsDark = dark;
    }

    private static ResourceDictionary BuildPalette(bool dark)
    {
        var dict = new ResourceDictionary { [PaletteMarker] = dark };
        var colors = new Dictionary<string, Color>();
        foreach (var (key, d, l) in Tokens)
        {
            var c = (Color)ColorConverter.ConvertFromString(dark ? d : l);
            colors[key] = c;
            dict[key] = Frozen(c);
        }
        foreach (var (key, token) in SystemBrushes) dict[key] = Frozen(colors[token]);
        return dict;
    }

    private static SolidColorBrush Frozen(Color c)
    {
        var b = new SolidColorBrush(c);
        b.Freeze();
        return b;
    }

    private const string StylesXaml = """
        <ResourceDictionary xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
                            xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">
          <FontFamily x:Key="UiFont">Segoe UI Variable Text, Segoe UI</FontFamily>
          <FontFamily x:Key="MonoFont">Cascadia Mono, Consolas</FontFamily>

          <!-- ================= окна и текст ================= -->

          <Style TargetType="Window">
            <Setter Property="FontFamily" Value="{StaticResource UiFont}"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="Background" Value="{DynamicResource Bg}"/>
            <Setter Property="Foreground" Value="{DynamicResource Fg}"/>
            <Setter Property="UseLayoutRounding" Value="True"/>
          </Style>

          <Style x:Key="Card" TargetType="Border">
            <Setter Property="Background" Value="{DynamicResource CardBrush}"/>
            <Setter Property="BorderBrush" Value="{DynamicResource Stroke}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="CornerRadius" Value="12"/>
            <Setter Property="Padding" Value="18,16"/>
            <Setter Property="Margin" Value="0,0,0,12"/>
          </Style>

          <Style x:Key="CardTitle" TargetType="TextBlock">
            <Setter Property="FontSize" Value="14"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Foreground" Value="{DynamicResource Fg}"/>
            <Setter Property="Margin" Value="0,0,0,8"/>
          </Style>

          <Style x:Key="Hint" TargetType="TextBlock">
            <Setter Property="Foreground" Value="{DynamicResource Muted}"/>
            <Setter Property="FontSize" Value="12"/>
            <Setter Property="TextWrapping" Value="Wrap"/>
            <Setter Property="LineHeight" Value="17"/>
            <Setter Property="Margin" Value="0,4,0,0"/>
          </Style>

          <Style x:Key="Label" TargetType="TextBlock">
            <Setter Property="VerticalAlignment" Value="Center"/>
            <Setter Property="Margin" Value="0,0,12,0"/>
          </Style>

          <Style x:Key="FieldLabel" TargetType="TextBlock">
            <Setter Property="Foreground" Value="{DynamicResource Muted}"/>
            <Setter Property="FontSize" Value="12"/>
            <Setter Property="Margin" Value="0,0,0,5"/>
          </Style>

          <Style x:Key="SectionLabel" TargetType="TextBlock">
            <Setter Property="Foreground" Value="{DynamicResource Muted}"/>
            <Setter Property="FontSize" Value="11"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
          </Style>

          <Style x:Key="Mono" TargetType="TextBlock">
            <Setter Property="FontFamily" Value="{StaticResource MonoFont}"/>
          </Style>

          <Style x:Key="Chip" TargetType="Border">
            <Setter Property="Background" Value="{DynamicResource BadgeBg}"/>
            <Setter Property="BorderBrush" Value="{DynamicResource Stroke}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="CornerRadius" Value="7"/>
            <Setter Property="Padding" Value="8,3"/>
            <Setter Property="Margin" Value="0,0,6,6"/>
            <Setter Property="TextElement.Foreground" Value="{DynamicResource Muted}"/>
            <Setter Property="TextElement.FontSize" Value="12"/>
          </Style>

          <Style x:Key="Pill" TargetType="Border">
            <Setter Property="Background" Value="{DynamicResource BadgeBg}"/>
            <Setter Property="BorderBrush" Value="{DynamicResource Stroke}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="CornerRadius" Value="11"/>
            <Setter Property="Padding" Value="9,3"/>
            <Setter Property="VerticalAlignment" Value="Center"/>
            <Setter Property="TextElement.FontSize" Value="12"/>
          </Style>

          <!-- Векторный значок: тонкая линия со скруглёнными концами -->
          <Style x:Key="Icon" TargetType="Path">
            <Setter Property="Stroke" Value="{DynamicResource Fg}"/>
            <Setter Property="StrokeThickness" Value="1.6"/>
            <Setter Property="StrokeStartLineCap" Value="Round"/>
            <Setter Property="StrokeEndLineCap" Value="Round"/>
            <Setter Property="StrokeLineJoin" Value="Round"/>
            <Setter Property="Stretch" Value="Uniform"/>
            <Setter Property="Width" Value="16"/>
            <Setter Property="Height" Value="16"/>
            <Setter Property="VerticalAlignment" Value="Center"/>
          </Style>

          <!-- ================= поля ввода ================= -->

          <ControlTemplate x:Key="InputError">
            <Border BorderBrush="{DynamicResource DangerBrush}" BorderThickness="1" CornerRadius="8">
              <AdornedElementPlaceholder/>
            </Border>
          </ControlTemplate>

          <Style TargetType="TextBox">
            <Setter Property="Background" Value="{DynamicResource InputBg}"/>
            <Setter Property="Foreground" Value="{DynamicResource Fg}"/>
            <Setter Property="BorderBrush" Value="{DynamicResource InputStroke}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="CaretBrush" Value="{DynamicResource Fg}"/>
            <Setter Property="SelectionBrush" Value="{DynamicResource Muted}"/>
            <Setter Property="SelectionOpacity" Value="0.35"/>
            <Setter Property="Padding" Value="9,6"/>
            <Setter Property="MinHeight" Value="34"/>
            <Setter Property="VerticalContentAlignment" Value="Center"/>
            <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
            <Setter Property="Validation.ErrorTemplate" Value="{StaticResource InputError}"/>
            <Setter Property="Template">
              <Setter.Value>
                <ControlTemplate TargetType="TextBox">
                  <Border x:Name="Bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                          BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="8" SnapsToDevicePixels="True">
                    <Grid>
                      <ScrollViewer x:Name="PART_ContentHost" Margin="{TemplateBinding Padding}" Focusable="False"
                                    HorizontalScrollBarVisibility="Hidden" VerticalScrollBarVisibility="Hidden"
                                    VerticalAlignment="{TemplateBinding VerticalContentAlignment}"/>
                      <TextBlock x:Name="Watermark" Text="{Binding Tag, RelativeSource={RelativeSource TemplatedParent}}"
                                 Margin="{TemplateBinding Padding}" Padding="2,0,0,0" Foreground="{DynamicResource Muted}"
                                 IsHitTestVisible="False" Visibility="Collapsed" TextTrimming="CharacterEllipsis"
                                 VerticalAlignment="{TemplateBinding VerticalContentAlignment}"/>
                    </Grid>
                  </Border>
                  <ControlTemplate.Triggers>
                    <Trigger Property="Text" Value="">
                      <Setter TargetName="Watermark" Property="Visibility" Value="Visible"/>
                    </Trigger>
                    <Trigger Property="IsMouseOver" Value="True">
                      <Setter TargetName="Bd" Property="BorderBrush" Value="{DynamicResource HoverStroke}"/>
                    </Trigger>
                    <Trigger Property="IsKeyboardFocused" Value="True">
                      <Setter TargetName="Bd" Property="BorderBrush" Value="{DynamicResource FocusStroke}"/>
                    </Trigger>
                    <Trigger Property="IsEnabled" Value="False">
                      <Setter Property="Opacity" Value="0.5"/>
                    </Trigger>
                  </ControlTemplate.Triggers>
                </ControlTemplate>
              </Setter.Value>
            </Setter>
          </Style>

          <!-- Название профиля в шапке: без рамки, рамка — при наведении и фокусе -->
          <Style x:Key="TitleBox" TargetType="TextBox" BasedOn="{StaticResource {x:Type TextBox}}">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="BorderBrush" Value="Transparent"/>
            <Setter Property="Padding" Value="4,1"/>
            <Setter Property="MinHeight" Value="0"/>
          </Style>

          <!-- Текст только для чтения, который можно выделить и скопировать -->
          <Style x:Key="PlainBox" TargetType="TextBox" BasedOn="{StaticResource {x:Type TextBox}}">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Padding" Value="0"/>
            <Setter Property="MinHeight" Value="0"/>
            <Setter Property="IsReadOnly" Value="True"/>
            <Setter Property="TextWrapping" Value="Wrap"/>
          </Style>

          <Style x:Key="CodeBox" TargetType="TextBox" BasedOn="{StaticResource {x:Type TextBox}}">
            <Setter Property="FontFamily" Value="{StaticResource MonoFont}"/>
            <Setter Property="FontSize" Value="11.5"/>
            <Setter Property="IsReadOnly" Value="True"/>
            <Setter Property="TextWrapping" Value="Wrap"/>
            <Setter Property="VerticalContentAlignment" Value="Top"/>
            <Setter Property="Padding" Value="10,8"/>
            <Setter Property="Background" Value="{DynamicResource Bg}"/>
            <Setter Property="BorderBrush" Value="{DynamicResource Stroke}"/>
          </Style>

          <Style TargetType="PasswordBox">
            <Setter Property="Background" Value="{DynamicResource InputBg}"/>
            <Setter Property="Foreground" Value="{DynamicResource Fg}"/>
            <Setter Property="BorderBrush" Value="{DynamicResource InputStroke}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="CaretBrush" Value="{DynamicResource Fg}"/>
            <Setter Property="SelectionBrush" Value="{DynamicResource Muted}"/>
            <Setter Property="SelectionOpacity" Value="0.35"/>
            <Setter Property="Padding" Value="9,6"/>
            <Setter Property="MinHeight" Value="34"/>
            <Setter Property="VerticalContentAlignment" Value="Center"/>
            <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
            <Setter Property="Template">
              <Setter.Value>
                <ControlTemplate TargetType="PasswordBox">
                  <Border x:Name="Bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                          BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="8" SnapsToDevicePixels="True">
                    <ScrollViewer x:Name="PART_ContentHost" Margin="{TemplateBinding Padding}" Focusable="False"
                                  HorizontalScrollBarVisibility="Hidden" VerticalScrollBarVisibility="Hidden"
                                  VerticalAlignment="{TemplateBinding VerticalContentAlignment}"/>
                  </Border>
                  <ControlTemplate.Triggers>
                    <Trigger Property="IsMouseOver" Value="True">
                      <Setter TargetName="Bd" Property="BorderBrush" Value="{DynamicResource HoverStroke}"/>
                    </Trigger>
                    <Trigger Property="IsKeyboardFocused" Value="True">
                      <Setter TargetName="Bd" Property="BorderBrush" Value="{DynamicResource FocusStroke}"/>
                    </Trigger>
                    <Trigger Property="IsEnabled" Value="False">
                      <Setter Property="Opacity" Value="0.5"/>
                    </Trigger>
                  </ControlTemplate.Triggers>
                </ControlTemplate>
              </Setter.Value>
            </Setter>
          </Style>

          <!-- ================= ComboBox ================= -->

          <Style x:Key="ComboEditBox" TargetType="TextBox">
            <Setter Property="OverridesDefaultStyle" Value="True"/>
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="Foreground" Value="{DynamicResource Fg}"/>
            <Setter Property="CaretBrush" Value="{DynamicResource Fg}"/>
            <Setter Property="SelectionBrush" Value="{DynamicResource Muted}"/>
            <Setter Property="SelectionOpacity" Value="0.35"/>
            <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
            <Setter Property="Template">
              <Setter.Value>
                <ControlTemplate TargetType="TextBox">
                  <ScrollViewer x:Name="PART_ContentHost" Focusable="False" Background="Transparent"
                                HorizontalScrollBarVisibility="Hidden" VerticalScrollBarVisibility="Hidden"/>
                </ControlTemplate>
              </Setter.Value>
            </Setter>
          </Style>

          <Style x:Key="ComboToggle" TargetType="ToggleButton">
            <Setter Property="OverridesDefaultStyle" Value="True"/>
            <Setter Property="Focusable" Value="False"/>
            <Setter Property="IsTabStop" Value="False"/>
            <Setter Property="ClickMode" Value="Press"/>
            <Setter Property="Template">
              <Setter.Value>
                <ControlTemplate TargetType="ToggleButton">
                  <Border Background="Transparent">
                    <Path x:Name="Arrow" HorizontalAlignment="Right" VerticalAlignment="Center" Margin="0,0,12,0"
                          Data="M 0,0 L 4,4 L 8,0" Stroke="{DynamicResource Muted}" StrokeThickness="1.6"
                          StrokeStartLineCap="Round" StrokeEndLineCap="Round" StrokeLineJoin="Round"/>
                  </Border>
                  <ControlTemplate.Triggers>
                    <Trigger Property="IsChecked" Value="True">
                      <Setter TargetName="Arrow" Property="Data" Value="M 0,4 L 4,0 L 8,4"/>
                    </Trigger>
                  </ControlTemplate.Triggers>
                </ControlTemplate>
              </Setter.Value>
            </Setter>
          </Style>

          <Style TargetType="ComboBox">
            <Setter Property="Background" Value="{DynamicResource InputBg}"/>
            <Setter Property="Foreground" Value="{DynamicResource Fg}"/>
            <Setter Property="BorderBrush" Value="{DynamicResource InputStroke}"/>
            <Setter Property="Padding" Value="10,6,30,6"/>
            <Setter Property="MinHeight" Value="34"/>
            <Setter Property="MaxDropDownHeight" Value="320"/>
            <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
            <Setter Property="ScrollViewer.CanContentScroll" Value="True"/>
            <Setter Property="VirtualizingPanel.IsVirtualizing" Value="True"/>
            <Setter Property="ItemsPanel">
              <Setter.Value>
                <ItemsPanelTemplate>
                  <VirtualizingStackPanel/>
                </ItemsPanelTemplate>
              </Setter.Value>
            </Setter>
            <Setter Property="Template">
              <Setter.Value>
                <ControlTemplate TargetType="ComboBox">
                  <Grid SnapsToDevicePixels="True">
                    <Border x:Name="Bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                            BorderThickness="1" CornerRadius="8"/>
                    <ToggleButton x:Name="Toggle" Style="{StaticResource ComboToggle}"
                                  IsChecked="{Binding IsDropDownOpen, Mode=TwoWay, RelativeSource={RelativeSource TemplatedParent}}"/>
                    <ContentPresenter x:Name="Content" IsHitTestVisible="False" Margin="{TemplateBinding Padding}"
                                      Content="{TemplateBinding SelectionBoxItem}"
                                      ContentTemplate="{TemplateBinding SelectionBoxItemTemplate}"
                                      ContentTemplateSelector="{TemplateBinding ItemTemplateSelector}"
                                      ContentStringFormat="{TemplateBinding SelectionBoxItemStringFormat}"
                                      VerticalAlignment="Center" HorizontalAlignment="Left"/>
                    <TextBox x:Name="PART_EditableTextBox" Style="{StaticResource ComboEditBox}" Margin="{TemplateBinding Padding}"
                             VerticalAlignment="Center" Visibility="Collapsed"
                             IsReadOnly="{Binding IsReadOnly, RelativeSource={RelativeSource TemplatedParent}}"/>
                    <Popup x:Name="PART_Popup" Placement="Bottom" VerticalOffset="4" AllowsTransparency="True" Focusable="False"
                           PopupAnimation="None" IsOpen="{Binding IsDropDownOpen, RelativeSource={RelativeSource TemplatedParent}}">
                      <Border x:Name="DropDown" MinWidth="{Binding ActualWidth, RelativeSource={RelativeSource TemplatedParent}}"
                              MaxHeight="{TemplateBinding MaxDropDownHeight}" Background="{DynamicResource MenuBg}"
                              BorderBrush="{DynamicResource Stroke}" BorderThickness="1" CornerRadius="10" Padding="4">
                        <ScrollViewer SnapsToDevicePixels="True">
                          <ItemsPresenter KeyboardNavigation.DirectionalNavigation="Contained"/>
                        </ScrollViewer>
                      </Border>
                    </Popup>
                  </Grid>
                  <ControlTemplate.Triggers>
                    <Trigger Property="IsMouseOver" Value="True">
                      <Setter TargetName="Bd" Property="BorderBrush" Value="{DynamicResource HoverStroke}"/>
                    </Trigger>
                    <Trigger Property="IsKeyboardFocusWithin" Value="True">
                      <Setter TargetName="Bd" Property="BorderBrush" Value="{DynamicResource FocusStroke}"/>
                    </Trigger>
                    <Trigger Property="IsDropDownOpen" Value="True">
                      <Setter TargetName="Bd" Property="BorderBrush" Value="{DynamicResource FocusStroke}"/>
                    </Trigger>
                    <Trigger Property="IsEditable" Value="True">
                      <Setter TargetName="PART_EditableTextBox" Property="Visibility" Value="Visible"/>
                      <Setter TargetName="Content" Property="Visibility" Value="Hidden"/>
                    </Trigger>
                    <Trigger Property="HasItems" Value="False">
                      <Setter TargetName="DropDown" Property="MinHeight" Value="40"/>
                    </Trigger>
                    <Trigger Property="IsEnabled" Value="False">
                      <Setter Property="Opacity" Value="0.5"/>
                    </Trigger>
                  </ControlTemplate.Triggers>
                </ControlTemplate>
              </Setter.Value>
            </Setter>
          </Style>

          <Style TargetType="ComboBoxItem">
            <Setter Property="Foreground" Value="{DynamicResource Fg}"/>
            <Setter Property="Padding" Value="10,7"/>
            <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
            <Setter Property="Template">
              <Setter.Value>
                <ControlTemplate TargetType="ComboBoxItem">
                  <Border x:Name="Bd" Background="Transparent" CornerRadius="6" Padding="{TemplateBinding Padding}" SnapsToDevicePixels="True">
                    <ContentPresenter/>
                  </Border>
                  <ControlTemplate.Triggers>
                    <Trigger Property="IsSelected" Value="True">
                      <Setter TargetName="Bd" Property="Background" Value="{DynamicResource SelectedBg}"/>
                      <Setter Property="FontWeight" Value="SemiBold"/>
                    </Trigger>
                    <Trigger Property="IsHighlighted" Value="True">
                      <Setter TargetName="Bd" Property="Background" Value="{DynamicResource HoverBg}"/>
                    </Trigger>
                    <Trigger Property="IsEnabled" Value="False">
                      <Setter Property="Opacity" Value="0.45"/>
                    </Trigger>
                  </ControlTemplate.Triggers>
                </ControlTemplate>
              </Setter.Value>
            </Setter>
          </Style>

          <!-- ================= CheckBox ================= -->

          <Style TargetType="CheckBox">
            <Setter Property="Foreground" Value="{DynamicResource Fg}"/>
            <Setter Property="Margin" Value="0,5"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
            <Setter Property="Template">
              <Setter.Value>
                <ControlTemplate TargetType="CheckBox">
                  <Grid Background="Transparent">
                    <Grid.ColumnDefinitions>
                      <ColumnDefinition Width="Auto"/>
                      <ColumnDefinition Width="*"/>
                    </Grid.ColumnDefinitions>
                    <Border x:Name="Box" Width="17" Height="17" CornerRadius="5" VerticalAlignment="Top" Margin="0,1,0,0"
                            Background="{DynamicResource InputBg}" BorderBrush="{DynamicResource InputStroke}" BorderThickness="1">
                      <Path x:Name="Check" Data="M 3,7.5 L 6,10.5 L 12,4.5" Stroke="{DynamicResource PrimaryFg}" StrokeThickness="1.8"
                            StrokeStartLineCap="Round" StrokeEndLineCap="Round" StrokeLineJoin="Round" Visibility="Collapsed"/>
                    </Border>
                    <ContentPresenter Grid.Column="1" Margin="10,0,0,0" VerticalAlignment="Center" RecognizesAccessKey="True">
                      <ContentPresenter.Resources>
                        <Style TargetType="TextBlock">
                          <Setter Property="TextWrapping" Value="Wrap"/>
                        </Style>
                      </ContentPresenter.Resources>
                    </ContentPresenter>
                  </Grid>
                  <ControlTemplate.Triggers>
                    <Trigger Property="IsMouseOver" Value="True">
                      <Setter TargetName="Box" Property="BorderBrush" Value="{DynamicResource HoverStroke}"/>
                    </Trigger>
                    <Trigger Property="IsKeyboardFocused" Value="True">
                      <Setter TargetName="Box" Property="BorderBrush" Value="{DynamicResource FocusStroke}"/>
                    </Trigger>
                    <Trigger Property="IsChecked" Value="True">
                      <Setter TargetName="Box" Property="Background" Value="{DynamicResource PrimaryBg}"/>
                      <Setter TargetName="Box" Property="BorderBrush" Value="{DynamicResource PrimaryBg}"/>
                      <Setter TargetName="Check" Property="Visibility" Value="Visible"/>
                    </Trigger>
                    <Trigger Property="IsEnabled" Value="False">
                      <Setter Property="Opacity" Value="0.45"/>
                    </Trigger>
                  </ControlTemplate.Triggers>
                </ControlTemplate>
              </Setter.Value>
            </Setter>
          </Style>

          <!-- ================= кнопки ================= -->

          <Style TargetType="Button">
            <Setter Property="Background" Value="{DynamicResource InputBg}"/>
            <Setter Property="BorderBrush" Value="{DynamicResource InputStroke}"/>
            <Setter Property="Foreground" Value="{DynamicResource Fg}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Padding" Value="14,6"/>
            <Setter Property="MinHeight" Value="34"/>
            <Setter Property="FontWeight" Value="Medium"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
            <Setter Property="HorizontalContentAlignment" Value="Center"/>
            <Setter Property="VerticalContentAlignment" Value="Center"/>
            <Setter Property="Template">
              <Setter.Value>
                <ControlTemplate TargetType="Button">
                  <Border x:Name="Bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                          BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="8" Padding="{TemplateBinding Padding}"
                          SnapsToDevicePixels="True">
                    <ContentPresenter HorizontalAlignment="{TemplateBinding HorizontalContentAlignment}"
                                      VerticalAlignment="{TemplateBinding VerticalContentAlignment}" RecognizesAccessKey="True"/>
                  </Border>
                  <ControlTemplate.Triggers>
                    <Trigger Property="IsEnabled" Value="False">
                      <Setter Property="Opacity" Value="0.45"/>
                    </Trigger>
                  </ControlTemplate.Triggers>
                </ControlTemplate>
              </Setter.Value>
            </Setter>
            <Style.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter Property="Background" Value="{DynamicResource HoverBg}"/>
                <Setter Property="BorderBrush" Value="{DynamicResource HoverStroke}"/>
              </Trigger>
              <Trigger Property="IsPressed" Value="True">
                <Setter Property="Background" Value="{DynamicResource SelectedBg}"/>
              </Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True">
                <Setter Property="BorderBrush" Value="{DynamicResource FocusStroke}"/>
              </Trigger>
            </Style.Triggers>
          </Style>

          <Style x:Key="Secondary" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}"/>

          <Style x:Key="Small" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
            <Setter Property="Padding" Value="10,3"/>
            <Setter Property="MinHeight" Value="28"/>
            <Setter Property="FontSize" Value="12"/>
          </Style>

          <Style x:Key="Primary" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
            <Setter Property="Background" Value="{DynamicResource PrimaryBg}"/>
            <Setter Property="BorderBrush" Value="{DynamicResource PrimaryBg}"/>
            <Setter Property="Foreground" Value="{DynamicResource PrimaryFg}"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Style.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter Property="Background" Value="{DynamicResource PrimaryHover}"/>
                <Setter Property="BorderBrush" Value="{DynamicResource PrimaryHover}"/>
              </Trigger>
              <Trigger Property="IsPressed" Value="True">
                <Setter Property="Background" Value="{DynamicResource PrimaryHover}"/>
              </Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True">
                <Setter Property="BorderBrush" Value="{DynamicResource FocusStroke}"/>
              </Trigger>
            </Style.Triggers>
          </Style>

          <Style x:Key="Ghost" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="BorderBrush" Value="Transparent"/>
            <Style.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter Property="Background" Value="{DynamicResource HoverBg}"/>
                <Setter Property="BorderBrush" Value="Transparent"/>
              </Trigger>
            </Style.Triggers>
          </Style>

          <Style x:Key="Danger" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
            <Setter Property="Background" Value="{DynamicResource DangerBg}"/>
            <Setter Property="BorderBrush" Value="{DynamicResource DangerBorder}"/>
            <Setter Property="Foreground" Value="{DynamicResource DangerBrush}"/>
            <Style.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter Property="Background" Value="{DynamicResource DangerBg}"/>
                <Setter Property="BorderBrush" Value="{DynamicResource DangerBrush}"/>
              </Trigger>
            </Style.Triggers>
          </Style>

          <Style x:Key="DangerGhost" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="BorderBrush" Value="Transparent"/>
            <Setter Property="Foreground" Value="{DynamicResource DangerBrush}"/>
            <Style.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter Property="Background" Value="{DynamicResource DangerBg}"/>
                <Setter Property="BorderBrush" Value="Transparent"/>
              </Trigger>
            </Style.Triggers>
          </Style>

          <Style x:Key="IconSquare" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
            <Setter Property="Width" Value="32"/>
            <Setter Property="Height" Value="32"/>
            <Setter Property="MinHeight" Value="0"/>
            <Setter Property="Padding" Value="0"/>
          </Style>

          <!-- Сегмент капсулы режимов: фон рисует скользящий бегунок под кнопками -->
          <Style x:Key="Segment" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="BorderBrush" Value="Transparent"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Padding" Value="8,7"/>
            <Style.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter Property="Background" Value="Transparent"/>
                <Setter Property="BorderBrush" Value="Transparent"/>
              </Trigger>
              <Trigger Property="IsPressed" Value="True">
                <Setter Property="Background" Value="Transparent"/>
              </Trigger>
            </Style.Triggers>
          </Style>

          <!-- Плитка приложения в окне нового профиля -->
          <Style x:Key="Tile" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
            <Setter Property="Background" Value="{DynamicResource CardBrush}"/>
            <Setter Property="BorderBrush" Value="{DynamicResource Stroke}"/>
            <Setter Property="Padding" Value="8,12"/>
            <Setter Property="Margin" Value="0,0,8,0"/>
            <Setter Property="HorizontalContentAlignment" Value="Stretch"/>
            <Setter Property="VerticalContentAlignment" Value="Top"/>
            <Setter Property="FontWeight" Value="Normal"/>
          </Style>

          <Style x:Key="GhostToggle" TargetType="ToggleButton">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="BorderBrush" Value="{DynamicResource InputStroke}"/>
            <Setter Property="Foreground" Value="{DynamicResource Fg}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="Padding" Value="12,6"/>
            <Setter Property="MinHeight" Value="34"/>
            <Setter Property="FontWeight" Value="Medium"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
            <Setter Property="Template">
              <Setter.Value>
                <ControlTemplate TargetType="ToggleButton">
                  <Border Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                          BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="8" Padding="{TemplateBinding Padding}"
                          SnapsToDevicePixels="True">
                    <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                  </Border>
                  <ControlTemplate.Triggers>
                    <Trigger Property="IsEnabled" Value="False">
                      <Setter Property="Opacity" Value="0.45"/>
                    </Trigger>
                  </ControlTemplate.Triggers>
                </ControlTemplate>
              </Setter.Value>
            </Setter>
            <Style.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter Property="Background" Value="{DynamicResource HoverBg}"/>
              </Trigger>
              <Trigger Property="IsChecked" Value="True">
                <Setter Property="Background" Value="{DynamicResource SelectedBg}"/>
                <Setter Property="BorderBrush" Value="{DynamicResource HoverStroke}"/>
              </Trigger>
            </Style.Triggers>
          </Style>

          <!-- Кнопка-глаз внутри поля пароля -->
          <Style x:Key="EyeToggle" TargetType="ToggleButton">
            <Setter Property="Foreground" Value="{DynamicResource Muted}"/>
            <Setter Property="Width" Value="30"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Focusable" Value="False"/>
            <Setter Property="Template">
              <Setter.Value>
                <ControlTemplate TargetType="ToggleButton">
                  <Border Background="Transparent">
                    <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                  </Border>
                </ControlTemplate>
              </Setter.Value>
            </Setter>
            <Style.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter Property="Foreground" Value="{DynamicResource Fg}"/>
              </Trigger>
            </Style.Triggers>
          </Style>

          <!-- ================= вкладки ================= -->

          <Style TargetType="TabControl">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Padding" Value="0"/>
            <Setter Property="Foreground" Value="{DynamicResource Fg}"/>
            <Setter Property="Template">
              <Setter.Value>
                <ControlTemplate TargetType="TabControl">
                  <DockPanel KeyboardNavigation.TabNavigation="Local">
                    <Border DockPanel.Dock="Top" BorderBrush="{DynamicResource Stroke}" BorderThickness="0,0,0,1">
                      <TabPanel x:Name="HeaderPanel" IsItemsHost="True" Background="Transparent" KeyboardNavigation.TabIndex="1"/>
                    </Border>
                    <ContentPresenter x:Name="PART_SelectedContentHost" ContentSource="SelectedContent" Margin="{TemplateBinding Padding}"/>
                  </DockPanel>
                </ControlTemplate>
              </Setter.Value>
            </Setter>
          </Style>

          <Style TargetType="TabItem">
            <Setter Property="OverridesDefaultStyle" Value="True"/>
            <Setter Property="Foreground" Value="{DynamicResource Muted}"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Padding" Value="0,10"/>
            <Setter Property="Margin" Value="0"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
            <Setter Property="Template">
              <Setter.Value>
                <ControlTemplate TargetType="TabItem">
                  <Border Background="Transparent" Padding="0,0,24,0">
                    <Grid Background="Transparent">
                      <ContentPresenter ContentSource="Header" Margin="{TemplateBinding Padding}" HorizontalAlignment="Left" VerticalAlignment="Center"/>
                      <Border x:Name="Underline" Height="2" VerticalAlignment="Bottom" CornerRadius="1"
                              Background="{DynamicResource Fg}" Visibility="Hidden"/>
                    </Grid>
                  </Border>
                  <ControlTemplate.Triggers>
                    <Trigger Property="IsMouseOver" Value="True">
                      <Setter Property="Foreground" Value="{DynamicResource Fg}"/>
                    </Trigger>
                    <Trigger Property="IsSelected" Value="True">
                      <Setter Property="Foreground" Value="{DynamicResource Fg}"/>
                      <Setter TargetName="Underline" Property="Visibility" Value="Visible"/>
                    </Trigger>
                  </ControlTemplate.Triggers>
                </ControlTemplate>
              </Setter.Value>
            </Setter>
          </Style>

          <!-- ================= меню ================= -->

          <Style TargetType="ContextMenu">
            <Setter Property="OverridesDefaultStyle" Value="True"/>
            <Setter Property="SnapsToDevicePixels" Value="True"/>
            <Setter Property="HasDropShadow" Value="False"/>
            <Setter Property="Foreground" Value="{DynamicResource Fg}"/>
            <Setter Property="FontFamily" Value="{StaticResource UiFont}"/>
            <Setter Property="FontSize" Value="13"/>
            <Setter Property="Template">
              <Setter.Value>
                <ControlTemplate TargetType="ContextMenu">
                  <Border Background="{DynamicResource MenuBg}" BorderBrush="{DynamicResource Stroke}" BorderThickness="1"
                          CornerRadius="10" Padding="5" MinWidth="250">
                    <StackPanel IsItemsHost="True" KeyboardNavigation.DirectionalNavigation="Cycle"/>
                  </Border>
                </ControlTemplate>
              </Setter.Value>
            </Setter>
          </Style>

          <Style TargetType="MenuItem">
            <Setter Property="Foreground" Value="{DynamicResource Fg}"/>
            <Setter Property="Padding" Value="10,7"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
              <Setter.Value>
                <ControlTemplate TargetType="MenuItem">
                  <Border x:Name="Bd" Background="Transparent" CornerRadius="6" Padding="{TemplateBinding Padding}" SnapsToDevicePixels="True">
                    <ContentPresenter ContentSource="Header" RecognizesAccessKey="True" VerticalAlignment="Center"/>
                  </Border>
                  <ControlTemplate.Triggers>
                    <Trigger Property="IsHighlighted" Value="True">
                      <Setter TargetName="Bd" Property="Background" Value="{DynamicResource HoverBg}"/>
                    </Trigger>
                    <Trigger Property="IsEnabled" Value="False">
                      <Setter Property="Opacity" Value="0.45"/>
                    </Trigger>
                  </ControlTemplate.Triggers>
                </ControlTemplate>
              </Setter.Value>
            </Setter>
          </Style>

          <Style x:Key="{x:Static MenuItem.SeparatorStyleKey}" TargetType="Separator">
            <Setter Property="Template">
              <Setter.Value>
                <ControlTemplate TargetType="Separator">
                  <Border Height="1" Margin="6,4" Background="{DynamicResource Stroke}"/>
                </ControlTemplate>
              </Setter.Value>
            </Setter>
          </Style>

          <!-- ================= Expander ================= -->

          <Style x:Key="ExpanderHeaderToggle" TargetType="ToggleButton">
            <Setter Property="OverridesDefaultStyle" Value="True"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
            <Setter Property="Template">
              <Setter.Value>
                <ControlTemplate TargetType="ToggleButton">
                  <Border x:Name="Bd" Background="Transparent" CornerRadius="9" Padding="12,11">
                    <DockPanel>
                      <Path x:Name="Chevron" DockPanel.Dock="Right" Data="M 0,0 L 4,4 L 8,0" Stroke="{DynamicResource Muted}"
                            StrokeThickness="1.6" StrokeStartLineCap="Round" StrokeEndLineCap="Round" StrokeLineJoin="Round"
                            VerticalAlignment="Center" Margin="8,0,2,0" RenderTransformOrigin="0.5,0.5">
                        <Path.RenderTransform>
                          <RotateTransform Angle="-90"/>
                        </Path.RenderTransform>
                      </Path>
                      <ContentPresenter VerticalAlignment="Center"/>
                    </DockPanel>
                  </Border>
                  <ControlTemplate.Triggers>
                    <Trigger Property="IsMouseOver" Value="True">
                      <Setter TargetName="Bd" Property="Background" Value="{DynamicResource HoverBg}"/>
                    </Trigger>
                    <Trigger Property="IsChecked" Value="True">
                      <Setter TargetName="Chevron" Property="RenderTransform">
                        <Setter.Value>
                          <RotateTransform Angle="0"/>
                        </Setter.Value>
                      </Setter>
                    </Trigger>
                  </ControlTemplate.Triggers>
                </ControlTemplate>
              </Setter.Value>
            </Setter>
          </Style>

          <Style TargetType="Expander">
            <Setter Property="Foreground" Value="{DynamicResource Fg}"/>
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="BorderBrush" Value="{DynamicResource Stroke}"/>
            <Setter Property="Margin" Value="0,0,0,8"/>
            <Setter Property="Template">
              <Setter.Value>
                <ControlTemplate TargetType="Expander">
                  <Border Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1"
                          CornerRadius="10" SnapsToDevicePixels="True">
                    <DockPanel>
                      <ToggleButton DockPanel.Dock="Top" Style="{StaticResource ExpanderHeaderToggle}" FontWeight="SemiBold"
                                    Foreground="{TemplateBinding Foreground}"
                                    Content="{TemplateBinding Header}" ContentTemplate="{TemplateBinding HeaderTemplate}"
                                    IsChecked="{Binding IsExpanded, Mode=TwoWay, RelativeSource={RelativeSource TemplatedParent}}"/>
                      <ContentPresenter x:Name="ExpandSite" Visibility="Collapsed" Margin="14,2,14,14"/>
                    </DockPanel>
                  </Border>
                  <ControlTemplate.Triggers>
                    <Trigger Property="IsExpanded" Value="True">
                      <Setter TargetName="ExpandSite" Property="Visibility" Value="Visible"/>
                    </Trigger>
                  </ControlTemplate.Triggers>
                </ControlTemplate>
              </Setter.Value>
            </Setter>
          </Style>

          <!-- ================= ScrollBar ================= -->

          <Style x:Key="ScrollThumbStyle" TargetType="Thumb">
            <Setter Property="OverridesDefaultStyle" Value="True"/>
            <Setter Property="IsTabStop" Value="False"/>
            <Setter Property="Template">
              <Setter.Value>
                <ControlTemplate TargetType="Thumb">
                  <Border x:Name="T" Background="{DynamicResource ScrollThumb}" CornerRadius="3"/>
                  <ControlTemplate.Triggers>
                    <Trigger Property="IsMouseOver" Value="True">
                      <Setter TargetName="T" Property="Background" Value="{DynamicResource ScrollThumbHover}"/>
                    </Trigger>
                    <Trigger Property="IsDragging" Value="True">
                      <Setter TargetName="T" Property="Background" Value="{DynamicResource ScrollThumbHover}"/>
                    </Trigger>
                  </ControlTemplate.Triggers>
                </ControlTemplate>
              </Setter.Value>
            </Setter>
          </Style>

          <Style x:Key="ScrollPageButton" TargetType="RepeatButton">
            <Setter Property="OverridesDefaultStyle" Value="True"/>
            <Setter Property="Focusable" Value="False"/>
            <Setter Property="IsTabStop" Value="False"/>
            <Setter Property="Template">
              <Setter.Value>
                <ControlTemplate TargetType="RepeatButton">
                  <Border Background="Transparent"/>
                </ControlTemplate>
              </Setter.Value>
            </Setter>
          </Style>

          <ControlTemplate x:Key="VScrollTemplate" TargetType="ScrollBar">
            <Grid Background="Transparent">
              <Track x:Name="PART_Track" IsDirectionReversed="True" Margin="2">
                <Track.DecreaseRepeatButton>
                  <RepeatButton Style="{StaticResource ScrollPageButton}" Command="ScrollBar.PageUpCommand"/>
                </Track.DecreaseRepeatButton>
                <Track.Thumb>
                  <Thumb Style="{StaticResource ScrollThumbStyle}"/>
                </Track.Thumb>
                <Track.IncreaseRepeatButton>
                  <RepeatButton Style="{StaticResource ScrollPageButton}" Command="ScrollBar.PageDownCommand"/>
                </Track.IncreaseRepeatButton>
              </Track>
            </Grid>
          </ControlTemplate>

          <ControlTemplate x:Key="HScrollTemplate" TargetType="ScrollBar">
            <Grid Background="Transparent">
              <Track x:Name="PART_Track" IsDirectionReversed="False" Margin="2">
                <Track.DecreaseRepeatButton>
                  <RepeatButton Style="{StaticResource ScrollPageButton}" Command="ScrollBar.PageLeftCommand"/>
                </Track.DecreaseRepeatButton>
                <Track.Thumb>
                  <Thumb Style="{StaticResource ScrollThumbStyle}"/>
                </Track.Thumb>
                <Track.IncreaseRepeatButton>
                  <RepeatButton Style="{StaticResource ScrollPageButton}" Command="ScrollBar.PageRightCommand"/>
                </Track.IncreaseRepeatButton>
              </Track>
            </Grid>
          </ControlTemplate>

          <Style TargetType="ScrollBar">
            <Setter Property="OverridesDefaultStyle" Value="True"/>
            <Setter Property="SnapsToDevicePixels" Value="True"/>
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="Width" Value="10"/>
            <Setter Property="MinWidth" Value="10"/>
            <Setter Property="Template" Value="{StaticResource VScrollTemplate}"/>
            <Style.Triggers>
              <Trigger Property="Orientation" Value="Horizontal">
                <Setter Property="Width" Value="Auto"/>
                <Setter Property="MinWidth" Value="0"/>
                <Setter Property="Height" Value="10"/>
                <Setter Property="MinHeight" Value="10"/>
                <Setter Property="Template" Value="{StaticResource HScrollTemplate}"/>
              </Trigger>
            </Style.Triggers>
          </Style>

          <!-- ================= подсказки и списки ================= -->

          <Style TargetType="ToolTip">
            <Setter Property="OverridesDefaultStyle" Value="True"/>
            <Setter Property="HasDropShadow" Value="False"/>
            <Setter Property="Foreground" Value="{DynamicResource Fg}"/>
            <Setter Property="FontFamily" Value="{StaticResource UiFont}"/>
            <Setter Property="FontSize" Value="12"/>
            <Setter Property="Template">
              <Setter.Value>
                <ControlTemplate TargetType="ToolTip">
                  <Border Background="{DynamicResource MenuBg}" BorderBrush="{DynamicResource Stroke}" BorderThickness="1"
                          CornerRadius="7" Padding="9,6" MaxWidth="480">
                    <ContentPresenter>
                      <ContentPresenter.Resources>
                        <Style TargetType="TextBlock">
                          <Setter Property="TextWrapping" Value="Wrap"/>
                        </Style>
                      </ContentPresenter.Resources>
                    </ContentPresenter>
                  </Border>
                </ControlTemplate>
              </Setter.Value>
            </Setter>
          </Style>

          <Style TargetType="ListBox">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="Foreground" Value="{DynamicResource Fg}"/>
            <Setter Property="ScrollViewer.HorizontalScrollBarVisibility" Value="Disabled"/>
          </Style>

          <Style TargetType="ListBoxItem">
            <Setter Property="Foreground" Value="{DynamicResource Fg}"/>
            <Setter Property="Padding" Value="10,9"/>
            <Setter Property="Margin" Value="0,1"/>
            <Setter Property="HorizontalContentAlignment" Value="Stretch"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
            <Setter Property="Template">
              <Setter.Value>
                <ControlTemplate TargetType="ListBoxItem">
                  <Border x:Name="Bd" Background="Transparent" BorderBrush="Transparent" BorderThickness="1" CornerRadius="9"
                          Padding="{TemplateBinding Padding}" SnapsToDevicePixels="True">
                    <ContentPresenter HorizontalAlignment="{TemplateBinding HorizontalContentAlignment}"/>
                  </Border>
                  <ControlTemplate.Triggers>
                    <Trigger Property="IsMouseOver" Value="True">
                      <Setter TargetName="Bd" Property="Background" Value="{DynamicResource HoverBg}"/>
                    </Trigger>
                    <Trigger Property="IsSelected" Value="True">
                      <Setter TargetName="Bd" Property="Background" Value="{DynamicResource SelectedBg}"/>
                      <Setter TargetName="Bd" Property="BorderBrush" Value="{DynamicResource Stroke}"/>
                    </Trigger>
                  </ControlTemplate.Triggers>
                </ControlTemplate>
              </Setter.Value>
            </Setter>
          </Style>
        </ResourceDictionary>
        """;
}

/// <summary>Значение перечисления → русское название (для ComboBox).</summary>
public sealed class EnumTitleConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        ProxyType v => v.Title(),
        WebRtcPolicy v => v.Title(),
        IPv6Mode v => v.Title(),
        UAMode v => v.Title(),
        UAPlatform v => v.Title(),
        TimeZoneMode v => v.Title(),
        ProxyGuardMode v => v.Title(),
        IsolationPreset v => v.Title(),
        null => "",
        _ => value.ToString() ?? "",
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}
