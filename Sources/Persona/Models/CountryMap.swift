import Foundation

/// Небольшая карта «страна выхода прокси → локаль». Таймзону берём из ответа ipinfo.
enum CountryMap {
    static let locales: [String: String] = [
        "GB": "en-GB", "US": "en-US", "CA": "en-CA", "AU": "en-AU", "NZ": "en-NZ", "IE": "en-IE",
        "ZA": "en-ZA", "IN": "en-IN", "SG": "en-SG",
        "DE": "de-DE", "AT": "de-AT", "CH": "de-CH",
        "FR": "fr-FR", "BE": "fr-BE", "LU": "fr-LU",
        "ES": "es-ES", "MX": "es-MX", "AR": "es-AR", "CL": "es-CL", "CO": "es-CO", "PE": "es-PE",
        "IT": "it-IT", "PT": "pt-PT", "BR": "pt-BR",
        "NL": "nl-NL", "SE": "sv-SE", "NO": "nb-NO", "DK": "da-DK", "FI": "fi-FI", "IS": "is-IS",
        "PL": "pl-PL", "CZ": "cs-CZ", "SK": "sk-SK", "HU": "hu-HU", "RO": "ro-RO", "BG": "bg-BG",
        "GR": "el-GR", "TR": "tr-TR", "UA": "uk-UA", "RU": "ru-RU", "BY": "ru-BY", "KZ": "ru-KZ",
        "LT": "lt-LT", "LV": "lv-LV", "EE": "et-EE", "HR": "hr-HR", "RS": "sr-RS", "SI": "sl-SI",
        "IL": "he-IL", "AE": "ar-AE", "SA": "ar-SA", "EG": "ar-EG",
        "JP": "ja-JP", "KR": "ko-KR", "CN": "zh-CN", "TW": "zh-TW", "HK": "zh-HK",
        "TH": "th-TH", "VN": "vi-VN", "ID": "id-ID", "MY": "ms-MY", "PH": "en-PH",
    ]

    static func locale(forCountry code: String) -> String? { locales[code.uppercased()] }

    /// Применяет данные о выходе прокси к профилю: таймзона из ipinfo, язык по стране.
    /// Для страны вне карты язык берётся из Foundation (основной язык региона), иначе en-US.
    static func apply(_ info: IPInfo, to profile: inout Profile) -> [String] {
        var changed: [String] = []
        if let tz = info.timezone, TimeZone(identifier: tz) != nil {
            if profile.timezone != tz { profile.timezone = tz }
            changed.append(tz)
        }
        if let cc = info.country?.uppercased() {
            let loc = locale(forCountry: cc) ?? fallbackLocale(country: cc)
            if profile.locale != loc { profile.locale = loc }
            changed.append(loc)
        }
        let place = [info.country, info.city].compactMap { $0 }.joined(separator: ", ")
        if !place.isEmpty { profile.detectedPlace = place }
        return changed
    }

    static func fallbackLocale(country cc: String) -> String {
        let ids = Locale.availableIdentifiers.filter { $0.hasSuffix("_" + cc) && $0.split(separator: "_").count == 2 }
        if let best = ids.sorted().first { return best.replacingOccurrences(of: "_", with: "-") }
        return "en-US"
    }

    /// Часто используемые локали для выпадающего списка.
    static var commonLocales: [String] { Array(Set(locales.values)).sorted() }

    static func region(ofLocale locale: String) -> String? {
        let parts = locale.split(whereSeparator: { $0 == "-" || $0 == "_" })
        return parts.count >= 2 ? String(parts.last!).uppercased() : nil
    }
}
