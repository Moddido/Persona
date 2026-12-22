using System.Globalization;
using Persona.Net;

namespace Persona.Models;

/// <summary>Страна выхода прокси → локаль. Часовой пояс берётся из ответа ipinfo.</summary>
public static class CountryMap
{
    public static readonly Dictionary<string, string> Locales = new()
    {
        ["GB"] = "en-GB", ["US"] = "en-US", ["CA"] = "en-CA", ["AU"] = "en-AU", ["NZ"] = "en-NZ", ["IE"] = "en-IE",
        ["ZA"] = "en-ZA", ["IN"] = "en-IN", ["SG"] = "en-SG",
        ["DE"] = "de-DE", ["AT"] = "de-AT", ["CH"] = "de-CH",
        ["FR"] = "fr-FR", ["BE"] = "fr-BE", ["LU"] = "fr-LU",
        ["ES"] = "es-ES", ["MX"] = "es-MX", ["AR"] = "es-AR", ["CL"] = "es-CL", ["CO"] = "es-CO", ["PE"] = "es-PE",
        ["IT"] = "it-IT", ["PT"] = "pt-PT", ["BR"] = "pt-BR",
        ["NL"] = "nl-NL", ["SE"] = "sv-SE", ["NO"] = "nb-NO", ["DK"] = "da-DK", ["FI"] = "fi-FI", ["IS"] = "is-IS",
        ["PL"] = "pl-PL", ["CZ"] = "cs-CZ", ["SK"] = "sk-SK", ["HU"] = "hu-HU", ["RO"] = "ro-RO", ["BG"] = "bg-BG",
        ["GR"] = "el-GR", ["TR"] = "tr-TR", ["UA"] = "uk-UA", ["RU"] = "ru-RU", ["BY"] = "ru-BY", ["KZ"] = "ru-KZ",
        ["LT"] = "lt-LT", ["LV"] = "lv-LV", ["EE"] = "et-EE", ["HR"] = "hr-HR", ["RS"] = "sr-RS", ["SI"] = "sl-SI",
        ["IL"] = "he-IL", ["AE"] = "ar-AE", ["SA"] = "ar-SA", ["EG"] = "ar-EG",
        ["JP"] = "ja-JP", ["KR"] = "ko-KR", ["CN"] = "zh-CN", ["TW"] = "zh-TW", ["HK"] = "zh-HK",
        ["TH"] = "th-TH", ["VN"] = "vi-VN", ["ID"] = "id-ID", ["MY"] = "ms-MY", ["PH"] = "en-PH",
    };

    public static string? LocaleForCountry(string code) =>
        Locales.TryGetValue(code.ToUpperInvariant(), out var l) ? l : null;

    private static readonly Dictionary<string, string> CountryNamesRu = new(StringComparer.OrdinalIgnoreCase)
    {
        ["GB"] = "Великобритания", ["US"] = "США", ["CA"] = "Канада", ["AU"] = "Австралия",
        ["NZ"] = "Новая Зеландия", ["IE"] = "Ирландия", ["ZA"] = "ЮАР", ["IN"] = "Индия",
        ["SG"] = "Сингапур", ["DE"] = "Германия", ["AT"] = "Австрия", ["CH"] = "Швейцария",
        ["FR"] = "Франция", ["BE"] = "Бельгия", ["LU"] = "Люксембург", ["ES"] = "Испания",
        ["MX"] = "Мексика", ["AR"] = "Аргентина", ["CL"] = "Чили", ["CO"] = "Колумбия",
        ["PE"] = "Перу", ["IT"] = "Италия", ["PT"] = "Португалия", ["BR"] = "Бразилия",
        ["NL"] = "Нидерланды", ["SE"] = "Швеция", ["NO"] = "Норвегия", ["DK"] = "Дания",
        ["FI"] = "Финляндия", ["IS"] = "Исландия", ["PL"] = "Польша", ["CZ"] = "Чехия",
        ["SK"] = "Словакия", ["HU"] = "Венгрия", ["RO"] = "Румыния", ["BG"] = "Болгария",
        ["GR"] = "Греция", ["TR"] = "Турция", ["UA"] = "Украина", ["RU"] = "Россия",
        ["BY"] = "Беларусь", ["KZ"] = "Казахстан", ["LT"] = "Литва", ["LV"] = "Латвия",
        ["EE"] = "Эстония", ["HR"] = "Хорватия", ["RS"] = "Сербия", ["SI"] = "Словения",
        ["IL"] = "Израиль", ["AE"] = "ОАЭ", ["SA"] = "Саудовская Аравия", ["EG"] = "Египет",
        ["JP"] = "Япония", ["KR"] = "Южная Корея", ["CN"] = "Китай", ["TW"] = "Тайвань",
        ["HK"] = "Гонконг", ["TH"] = "Таиланд", ["VN"] = "Вьетнам", ["ID"] = "Индонезия",
        ["MY"] = "Малайзия", ["PH"] = "Филиппины", ["MD"] = "Молдова", ["GE"] = "Грузия",
        ["AM"] = "Армения", ["AZ"] = "Азербайджан", ["UZ"] = "Узбекистан", ["KG"] = "Кыргызстан",
        ["CY"] = "Кипр", ["MT"] = "Мальта", ["AL"] = "Албания", ["BA"] = "Босния и Герцеговина",
        ["ME"] = "Черногория", ["MK"] = "Северная Македония", ["PK"] = "Пакистан",
        ["NG"] = "Нигерия", ["KE"] = "Кения",
    };

    /// <summary>Надёжное русское название страны по ISO-коду (без зависимости от системного языка Windows).</summary>
    public static string? SafeCountryNameRu(string? code)
    {
        if (string.IsNullOrWhiteSpace(code)) return null;
        var cc = code.Trim().ToUpperInvariant();
        if (CountryNamesRu.TryGetValue(cc, out var ru)) return ru;
        try
        {
            var name = new RegionInfo(cc).DisplayName;
            if (!string.IsNullOrWhiteSpace(name)) return name;
        }
        catch { }
        return cc;
    }

    public static bool IsKnownTimeZone(string iana) =>
        TimeZoneInfo.TryConvertIanaIdToWindowsId(iana, out _) || iana is "UTC" or "Etc/UTC";

    /// <summary>Применяет данные о выходе прокси к профилю. Возвращает список применённого.</summary>
    public static List<string> Apply(IPInfo info, Profile profile)
    {
        var changed = new List<string>();
        if (info.Timezone is { } tz && IsKnownTimeZone(tz))
        {
            profile.Timezone = tz;
            changed.Add(tz);
        }
        if (info.Country is { } c && Profile.IsValidCountryCode(c))
        {
            var cc = c.Trim().ToUpperInvariant();
            var loc = LocaleForCountry(cc) ?? FallbackLocale(cc);
            profile.Locale = loc;
            profile.DetectedCountry = cc;
            changed.Add(loc);
        }
        var place = string.Join(", ", new[] { info.Country, info.City }.Where(s => !string.IsNullOrEmpty(s)));
        if (place.Length > 0) profile.DetectedPlace = place;
        if (changed.Count > 0 || place.Length > 0) profile.DetectedProxyKey = profile.ProxyKey;
        return changed;
    }

    public static string FallbackLocale(string cc)
    {
        var match = CultureInfo.GetCultures(CultureTypes.SpecificCultures)
            .Select(ci => ci.Name)
            .Where(n => n.EndsWith("-" + cc, StringComparison.OrdinalIgnoreCase) && n.Split('-').Length == 2)
            .OrderBy(n => n, StringComparer.Ordinal)
            .FirstOrDefault();
        return match ?? "en-US";
    }

    public static IReadOnlyList<string> CommonLocales => Locales.Values.Distinct().OrderBy(s => s).ToList();

    public static string? RegionOfLocale(string locale)
    {
        var parts = locale.Split('-', '_');
        return parts.Length >= 2 ? parts[1].ToUpperInvariant() : null;
    }

    /// <summary>IANA-пояса для выпадающего списка (из базы ICU/Windows).</summary>
    public static IReadOnlyList<string> AllTimeZones()
    {
        var set = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var tz in TimeZoneInfo.GetSystemTimeZones())
        {
            if (TimeZoneInfo.TryConvertWindowsIdToIanaId(tz.Id, out var iana)) set.Add(iana);
        }
        foreach (var extra in new[] { "Europe/London", "Europe/Berlin", "Europe/Paris", "Europe/Amsterdam", "Europe/Warsaw",
                                      "America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles",
                                      "Asia/Tokyo", "Asia/Singapore", "Australia/Sydney", "UTC" })
            set.Add(extra);
        return set.ToList();
    }
}
