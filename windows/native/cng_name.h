#pragma once

#include <string>
#include <string_view>

namespace persona::cngname {

namespace detail {

inline wchar_t AsciiLowerW(wchar_t c) {
    return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + (L'a' - L'A')) : c;
}

inline bool IStartsWithW(std::wstring_view text, std::wstring_view prefix) {
    if (prefix.empty() || text.size() < prefix.size()) return false;
    for (size_t i = 0; i < prefix.size(); ++i) {
        if (AsciiLowerW(text[i]) != AsciiLowerW(prefix[i])) return false;
    }
    return true;
}

inline bool IsHexCharW(wchar_t c) {
    return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F');
}

inline bool IsHexSpanW(std::wstring_view s) {
    for (wchar_t c : s) {
        if (!IsHexCharW(c)) return false;
    }
    return true;
}

} // namespace detail

inline constexpr std::wstring_view kClaudeDeviceRegistryPrefix = L"device-registry-";
inline constexpr size_t kMinCngPrefixLen = 4;
inline constexpr size_t kMaxCngPrefixLen = 40;
inline constexpr size_t kMaxCngKeyNameLen = 255;

enum class RewriteStatus {
    PassThrough,
    Rewritten,
    RejectTooLong,
};

/// <summary>Validates a Persona CNG namespace prefix: 4..40 chars in [a-z0-9_-], ending with '-'.</summary>
inline bool IsValidCngPrefix(std::wstring_view prefix) {
    if (prefix.size() < kMinCngPrefixLen || prefix.size() > kMaxCngPrefixLen) return false;
    if (prefix.back() != L'-') return false;
    for (wchar_t c : prefix) {
        const bool ok = (c >= L'a' && c <= L'z') || (c >= L'0' && c <= L'9') || c == L'_' || c == L'-';
        if (!ok) return false;
    }
    return true;
}

/// <summary>
/// Classifies and rewrites Claude DeviceRegistry CNG key names ("device-registry-*", case-insensitive)
/// into the profile-scoped namespace. Rejects over-long (> 255 wchar_t) Claude key names fail-closed.
/// Leaves all non-Claude keys untouched (PassThrough). Aliasing-safe if keyName points into out.
/// </summary>
inline RewriteStatus RewriteCngKeyNameEx(std::wstring_view prefix, const wchar_t* keyName, std::wstring& out) {
    if (!IsValidCngPrefix(prefix) || keyName == nullptr || keyName[0] == L'\0') {
        out.clear();
        return RewriteStatus::PassThrough;
    }

    const std::wstring_view name(keyName);
    if (!detail::IStartsWithW(name, kClaudeDeviceRegistryPrefix) || detail::IStartsWithW(name, prefix)) {
        out.clear();
        return RewriteStatus::PassThrough;
    }
    if (prefix.size() + name.size() > kMaxCngKeyNameLen) {
        out.clear();
        return RewriteStatus::RejectTooLong;
    }

    std::wstring result;
    result.reserve(prefix.size() + name.size());
    result.assign(prefix);
    result.append(name);
    out = std::move(result);
    return RewriteStatus::Rewritten;
}

inline bool RewriteCngKeyName(std::wstring_view prefix, const wchar_t* keyName, std::wstring& out) {
    return RewriteCngKeyNameEx(prefix, keyName, out) == RewriteStatus::Rewritten;
}

/// <summary>
/// Strips the Persona CNG namespace prefix from a key name returned by NCryptGetProperty(NCRYPT_NAME_PROPERTY)
/// or NCryptEnumKeys, only when the remainder begins with "device-registry-". Aliasing-safe.
/// </summary>
inline bool StripCngKeyPrefix(std::wstring_view prefix, std::wstring_view keyName, std::wstring& out) {
    if (!IsValidCngPrefix(prefix) || keyName.size() <= prefix.size() || !detail::IStartsWithW(keyName, prefix)) {
        out.clear();
        return false;
    }

    const std::wstring_view rest = keyName.substr(prefix.size());
    if (!detail::IStartsWithW(rest, kClaudeDeviceRegistryPrefix)) {
        out.clear();
        return false;
    }

    std::wstring result(rest);
    out = std::move(result);
    return true;
}

/// <summary>
/// True when keyName carries Persona's current ("p-&lt;32hex&gt;-&lt;4hex&gt;-") or legacy ("persona-&lt;8hex&gt;-&lt;4hex&gt;-") prefix.
/// </summary>
inline bool IsPersonaScopedKeyName(std::wstring_view keyName) {
    if (keyName.size() >= 40 &&
        (keyName[0] == L'p' || keyName[0] == L'P') &&
        keyName[1] == L'-' &&
        detail::IsHexSpanW(keyName.substr(2, 32)) &&
        keyName[34] == L'-' &&
        detail::IsHexSpanW(keyName.substr(35, 4)) &&
        keyName[39] == L'-') {
        return true;
    }
    if (keyName.size() >= 22 &&
        detail::IStartsWithW(keyName, L"persona-") &&
        detail::IsHexSpanW(keyName.substr(8, 8)) &&
        keyName[16] == L'-' &&
        detail::IsHexSpanW(keyName.substr(17, 4)) &&
        keyName[21] == L'-') {
        return true;
    }
    return false;
}

/// <summary>
/// True if NCryptEnumKeys should suppress keyName from the active profile: hides foreign Persona profiles'
/// keys and, unless allowLegacyUnprefixed is set, unprefixed host "device-registry-*" keys.
/// </summary>
inline bool ShouldHideEnumeratedCngKey(std::wstring_view ownPrefix, std::wstring_view keyName, bool allowLegacyUnprefixed) {
    if (!IsValidCngPrefix(ownPrefix) || keyName.empty()) return false;
    if (detail::IStartsWithW(keyName, ownPrefix)) return false;
    if (IsPersonaScopedKeyName(keyName)) return true;
    if (!allowLegacyUnprefixed && detail::IStartsWithW(keyName, kClaudeDeviceRegistryPrefix)) return true;
    return false;
}

} // namespace persona::cngname
