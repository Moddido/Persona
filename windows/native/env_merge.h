#pragma once

// Pure-ASCII, C++17 header-only helper for merging Persona environment variables
// into Windows CreateProcess Unicode / ANSI environment blocks.
// Portable across MSVC and clang++ for unit testing.

#include <algorithm>
#include <cstddef>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace persona::envmerge {

constexpr size_t kMaxEnvChars = 1024 * 1024;
constexpr size_t kMaxEnvEntries = 16384;

struct EnvRuleW {
    std::wstring key;
    std::wstring value;
    bool force = true;
};

struct EnvRuleA {
    std::string key;
    std::string value;
    bool force = true;
};

namespace detail {

template <typename CharT>
constexpr unsigned int ToUpperOrdinal(CharT ch) noexcept {
    if constexpr (std::is_same_v<CharT, char>) {
        const unsigned char u = static_cast<unsigned char>(ch);
        return (u >= 'a' && u <= 'z') ? static_cast<unsigned int>(u - 'a' + 'A') : static_cast<unsigned int>(u);
    } else {
        const unsigned int u = static_cast<unsigned int>(static_cast<std::make_unsigned_t<CharT>>(ch));
        return (u >= static_cast<unsigned int>('a') && u <= static_cast<unsigned int>('z'))
                   ? (u - static_cast<unsigned int>('a') + static_cast<unsigned int>('A'))
                   : u;
    }
}

template <typename CharT>
int CompareCIImpl(std::basic_string_view<CharT> a, std::basic_string_view<CharT> b) noexcept {
    const size_t n = a.size() < b.size() ? a.size() : b.size();
    for (size_t i = 0; i < n; ++i) {
        const unsigned int ca = ToUpperOrdinal(a[i]);
        const unsigned int cb = ToUpperOrdinal(b[i]);
        if (ca < cb) return -1;
        if (ca > cb) return 1;
    }
    if (a.size() < b.size()) return -1;
    if (a.size() > b.size()) return 1;
    return 0;
}

template <typename CharT>
bool EqualsCIImpl(std::basic_string_view<CharT> a, std::basic_string_view<CharT> b) noexcept {
    return a.size() == b.size() && CompareCIImpl(a, b) == 0;
}

template <typename CharT>
std::basic_string_view<CharT> KeyOfImpl(std::basic_string_view<CharT> entry) noexcept {
    if (entry.empty()) return {};
    // Drive working directory entries like "=C:=C:\\Work" start with '='.
    const size_t start = (entry.size() > 1 && entry[0] == static_cast<CharT>('=')) ? 1 : 0;
    const size_t eq = entry.find(static_cast<CharT>('='), start);
    if (eq == std::basic_string_view<CharT>::npos || eq == 0) return {};
    return entry.substr(0, eq);
}

template <typename CharT, typename RuleT>
bool IsValidRule(const RuleT& rule) noexcept {
    if (rule.key.empty() || rule.value.empty()) return false;
    for (CharT c : rule.key) {
        if (c == static_cast<CharT>('=') || c == static_cast<CharT>('\0')) return false;
    }
    for (CharT c : rule.value) {
        if (c == static_cast<CharT>('\0')) return false;
    }
    return true;
}

template <typename CharT, typename RuleT>
std::vector<CharT> MergeEnvBlockImpl(const CharT* srcBlock, const std::vector<RuleT>& rules) {
    if (!srcBlock || rules.empty()) return {};

    std::vector<std::basic_string<CharT>> entries;
    size_t pos = 0;
    bool terminated = false;

    while (pos < kMaxEnvChars) {
        if (srcBlock[pos] == static_cast<CharT>('\0')) {
            terminated = true;
            break;
        }
        if (entries.size() >= kMaxEnvEntries) {
            return {};
        }
        const size_t start = pos;
        while (pos < kMaxEnvChars && srcBlock[pos] != static_cast<CharT>('\0')) {
            ++pos;
        }
        if (pos >= kMaxEnvChars) {
            return {};
        }
        entries.emplace_back(srcBlock + start, pos - start);
        ++pos; // consume entry NUL
    }

    if (!terminated) {
        return {};
    }

    bool appliedAny = false;
    for (const auto& rule : rules) {
        if (!IsValidRule<CharT>(rule)) continue;
        appliedAny = true;
        const std::basic_string_view<CharT> ruleKey(rule.key);

        if (rule.force) {
            entries.erase(
                std::remove_if(entries.begin(), entries.end(), [&](const std::basic_string<CharT>& e) {
                    const auto k = KeyOfImpl<CharT>(e);
                    return !k.empty() && EqualsCIImpl(k, ruleKey);
                }),
                entries.end());
            std::basic_string<CharT> combined;
            combined.reserve(rule.key.size() + 1 + rule.value.size());
            combined.append(rule.key);
            combined.push_back(static_cast<CharT>('='));
            combined.append(rule.value);
            entries.push_back(std::move(combined));
        } else {
            const bool exists = std::any_of(entries.begin(), entries.end(), [&](const std::basic_string<CharT>& e) {
                const auto k = KeyOfImpl<CharT>(e);
                return !k.empty() && EqualsCIImpl(k, ruleKey);
            });
            if (!exists) {
                std::basic_string<CharT> combined;
                combined.reserve(rule.key.size() + 1 + rule.value.size());
                combined.append(rule.key);
                combined.push_back(static_cast<CharT>('='));
                combined.append(rule.value);
                entries.push_back(std::move(combined));
            }
        }
    }

    if (!appliedAny) return {};

    std::stable_sort(entries.begin(), entries.end(), [](const std::basic_string<CharT>& a, const std::basic_string<CharT>& b) {
        return CompareCIImpl(KeyOfImpl<CharT>(a), KeyOfImpl<CharT>(b)) < 0;
    });

    size_t totalChars = 1; // trailing block NUL
    for (const auto& e : entries) {
        totalChars += e.size() + 1;
    }
    if (entries.empty()) {
        totalChars = 2; // "\0\0"
    }
    if (totalChars > kMaxEnvChars) {
        return {};
    }

    std::vector<CharT> out;
    out.reserve(totalChars);
    if (entries.empty()) {
        out.push_back(static_cast<CharT>('\0'));
        out.push_back(static_cast<CharT>('\0'));
        return out;
    }
    for (const auto& e : entries) {
        out.insert(out.end(), e.begin(), e.end());
        out.push_back(static_cast<CharT>('\0'));
    }
    out.push_back(static_cast<CharT>('\0'));
    return out;
}

} // namespace detail

inline int CompareEnvKeyCI(std::wstring_view a, std::wstring_view b) noexcept {
    return detail::CompareCIImpl(a, b);
}

inline int CompareEnvKeyCI(std::string_view a, std::string_view b) noexcept {
    return detail::CompareCIImpl(a, b);
}

inline std::wstring_view KeyOf(std::wstring_view entry) noexcept {
    return detail::KeyOfImpl(entry);
}

inline std::string_view KeyOf(std::string_view entry) noexcept {
    return detail::KeyOfImpl(entry);
}

inline std::vector<wchar_t> MergeUnicodeEnvBlock(const wchar_t* srcBlock, const std::vector<EnvRuleW>& rules) {
    return detail::MergeEnvBlockImpl<wchar_t>(srcBlock, rules);
}

inline std::vector<char> MergeAnsiEnvBlock(const char* srcBlock, const std::vector<EnvRuleA>& rules) {
    return detail::MergeEnvBlockImpl<char>(srcBlock, rules);
}

} // namespace persona::envmerge
