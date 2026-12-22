// auth_url.h — classifier for sign-in URLs that must open in the profile's proxied browser.
//
// Pure functions, header-only, no extra DLL dependencies (IdnToAscii is resolved at runtime from
// kernel32/normaliz). The rules mirror WHATWG/Chromium URL parsing for special schemes so that the
// decision matches what the system browser would actually open. The C# side (AuthLinks.cs) shares
// the same host allowlist.
//
//   NotAuth     — not an auth URL: let the system handle it as before.
//   Auth        — exact allowlisted host: deliver to Persona, never to the system browser.
//   AuthBlocked — allowlisted host but suspicious (userinfo, bad port, control chars, too long):
//                 open nothing (fail-closed).
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cwchar>
#include <string>
#include <string_view>
#include <vector>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace persona {
namespace authurl {

enum class Kind { NotAuth = 0, Auth = 1, AuthBlocked = 2 };

constexpr size_t kMaxUrlChars = 8192;

// Exact-match allowlist (no suffix / wildcard matching). Keep in sync with AuthLinks.DefaultHosts
// (same entries, same order).
inline constexpr const wchar_t* kDefaultHosts[] = {
    L"claude.ai", L"www.claude.ai",
    L"claude.com", L"www.claude.com",
    L"anthropic.com", L"www.anthropic.com",
    L"accounts.google.com",
    L"chatgpt.com", L"www.chatgpt.com",
    L"auth.openai.com",
    L"openai.com", L"www.openai.com",
};

inline const char* KindName(Kind k) {
    switch (k) {
        case Kind::Auth: return "Auth";
        case Kind::AuthBlocked: return "AuthBlocked";
        default: return "NotAuth";
    }
}

namespace detail {

inline bool IsC0OrSpace(wchar_t c) { return static_cast<uint32_t>(c) <= 0x20U; }

inline wchar_t LowerAscii(wchar_t c) {
    return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + 32) : c;
}

inline bool EqualsAsciiICase(std::wstring_view a, std::wstring_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (LowerAscii(a[i]) != LowerAscii(b[i])) return false;
    }
    return true;
}

inline int HexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

inline void AppendUtf8(std::string& out, uint32_t cp) {
    if (cp < 0x80U) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800U) {
        out.push_back(static_cast<char>(0xC0U | (cp >> 6)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp < 0x10000U) {
        out.push_back(static_cast<char>(0xE0U | (cp >> 12)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else {
        out.push_back(static_cast<char>(0xF0U | (cp >> 18)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 12) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    }
}

inline void AppendWide(std::wstring& out, uint32_t cp) {
    if (sizeof(wchar_t) == 2 && cp >= 0x10000U) {
        cp -= 0x10000U;
        out.push_back(static_cast<wchar_t>(0xD800U + (cp >> 10)));
        out.push_back(static_cast<wchar_t>(0xDC00U + (cp & 0x3FFU)));
    } else {
        out.push_back(static_cast<wchar_t>(cp));
    }
}

// Strict UTF-16/UTF-32 → UTF-8 (fails on lone surrogates).
inline bool WideToUtf8(std::wstring_view w, std::string& out) {
    out.clear();
    out.reserve(w.size());
    for (size_t i = 0; i < w.size(); ++i) {
        uint32_t c = static_cast<uint32_t>(w[i]);
        if (sizeof(wchar_t) == 2 && c >= 0xD800U && c <= 0xDBFFU) {
            if (i + 1 >= w.size()) return false;
            uint32_t lo = static_cast<uint32_t>(w[i + 1]);
            if (lo < 0xDC00U || lo > 0xDFFFU) return false;
            c = 0x10000U + ((c - 0xD800U) << 10) + (lo - 0xDC00U);
            ++i;
        } else if (c >= 0xD800U && c <= 0xDFFFU) {
            return false;
        } else if (c > 0x10FFFFU) {
            return false;
        }
        AppendUtf8(out, c);
    }
    return true;
}

// Strict UTF-8 → wide (fails on malformed / overlong / surrogate sequences).
inline bool Utf8ToWide(const std::string& s, std::wstring& out) {
    out.clear();
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        const uint32_t b0 = static_cast<unsigned char>(s[i]);
        uint32_t cp = 0;
        size_t extra = 0;
        uint32_t minCp = 0;
        if (b0 < 0x80U) { cp = b0; extra = 0; minCp = 0; }
        else if ((b0 & 0xE0U) == 0xC0U) { cp = b0 & 0x1FU; extra = 1; minCp = 0x80U; }
        else if ((b0 & 0xF0U) == 0xE0U) { cp = b0 & 0x0FU; extra = 2; minCp = 0x800U; }
        else if ((b0 & 0xF8U) == 0xF0U) { cp = b0 & 0x07U; extra = 3; minCp = 0x10000U; }
        else return false;
        if (i + extra >= s.size()) return false;
        for (size_t k = 1; k <= extra; ++k) {
            const uint32_t b = static_cast<unsigned char>(s[i + k]);
            if ((b & 0xC0U) != 0x80U) return false;
            cp = (cp << 6) | (b & 0x3FU);
        }
        if (cp < minCp || cp > 0x10FFFFU || (cp >= 0xD800U && cp <= 0xDFFFU)) return false;
        AppendWide(out, cp);
        i += extra + 1;
    }
    return true;
}

// Minimal portable mapping used when IdnToAscii is unavailable or fails: ideographic / fullwidth /
// halfwidth full stops → '.', fullwidth ASCII → ASCII. Anything else non-ASCII → failure.
inline bool SimpleIdnFallback(std::wstring_view in, std::wstring& out) {
    out.clear();
    out.reserve(in.size());
    for (wchar_t ch : in) {
        const uint32_t c = static_cast<uint32_t>(ch);
        if (c < 0x80U) { out.push_back(ch); continue; }
        if (c == 0x3002U || c == 0xFF0EU || c == 0xFF61U) { out.push_back(L'.'); continue; }
        if (c >= 0xFF01U && c <= 0xFF5EU) { out.push_back(static_cast<wchar_t>(c - 0xFEE0U)); continue; }
        return false;
    }
    return true;
}

#if defined(_WIN32)
using FnIdnToAscii = int(WINAPI*)(DWORD, LPCWSTR, int, LPWSTR, int);

// Thread-safe (also called from the getaddrinfo hooks on arbitrary threads). Constant-initialized
// atomics: no static-init guard, no exit-time destructor. Concurrent first calls resolve the same
// pointer, so the race is benign.
inline FnIdnToAscii ResolveIdnToAscii() {
    static std::atomic<FnIdnToAscii> cached{nullptr};
    static std::atomic<bool> resolved{false};
    if (resolved.load(std::memory_order_acquire)) return cached.load(std::memory_order_relaxed);
    HMODULE h = GetModuleHandleW(L"kernel32.dll");
    FARPROC p = h ? GetProcAddress(h, "IdnToAscii") : nullptr;
    if (!p) {
        HMODULE n = GetModuleHandleW(L"normaliz.dll");
        if (!n) n = LoadLibraryW(L"normaliz.dll");
        p = n ? GetProcAddress(n, "IdnToAscii") : nullptr;
    }
    FnIdnToAscii fn = reinterpret_cast<FnIdnToAscii>(p);
    cached.store(fn, std::memory_order_relaxed);
    resolved.store(true, std::memory_order_release);
    return fn;
}
#endif

inline bool HostToAscii(const std::wstring& in, std::wstring& out) {
#if defined(_WIN32)
    if (FnIdnToAscii fn = ResolveIdnToAscii()) {
        wchar_t buf[512];
        const int n = fn(0, in.c_str(), static_cast<int>(in.size()), buf, static_cast<int>(sizeof(buf) / sizeof(buf[0])));
        if (n > 0) {
            out.assign(buf, static_cast<size_t>(n));
            return true;
        }
    }
#endif
    return SimpleIdnFallback(in, out);
}

// Percent-decode, UTF-8 decode, IDNA → ASCII, lowercase, strip one trailing dot.
inline bool NormalizeHost(std::wstring_view raw, std::wstring& out) {
    out.clear();
    if (raw.empty() || raw.size() > 512) return false;
    std::string bytes;
    if (!WideToUtf8(raw, bytes)) return false;
    std::string dec;
    dec.reserve(bytes.size());
    for (size_t i = 0; i < bytes.size(); ++i) {
        if (bytes[i] == '%') {
            if (i + 2 >= bytes.size()) return false;
            const int hi = HexVal(bytes[i + 1]);
            const int lo = HexVal(bytes[i + 2]);
            if (hi < 0 || lo < 0) return false;   // '%' is a forbidden host code point → browser fails too
            dec.push_back(static_cast<char>((hi << 4) | lo));
            i += 2;
        } else {
            dec.push_back(bytes[i]);
        }
    }
    std::wstring w;
    if (!Utf8ToWide(dec, w)) return false;
    bool nonAscii = false;
    for (wchar_t c : w) {
        if (static_cast<uint32_t>(c) >= 0x80U) { nonAscii = true; break; }
    }
    if (nonAscii) {
        if (!HostToAscii(w, out)) return false;
    } else {
        out = w;
    }
    for (wchar_t& c : out) c = LowerAscii(c);
    if (!out.empty() && out.back() == L'.') out.pop_back();
    return !out.empty();
}

inline bool IsAllowedHost(std::wstring_view host, const std::vector<std::wstring>* hosts) {
    if (hosts && !hosts->empty()) {
        for (const auto& h : *hosts) {
            if (EqualsAsciiICase(host, h)) return true;
        }
        return false;
    }
    for (const wchar_t* h : kDefaultHosts) {
        if (EqualsAsciiICase(host, h)) return true;
    }
    return false;
}

// Valid WHATWG port: empty, or ASCII digits with value ≤ 65535 (leading zeros allowed).
inline bool IsValidPort(std::wstring_view p) {
    uint32_t v = 0;
    for (wchar_t c : p) {
        if (c < L'0' || c > L'9') return false;
        v = v * 10U + static_cast<uint32_t>(c - L'0');
        if (v > 65535U) return false;
    }
    return true;
}

inline bool IsForbiddenUrlChar(wchar_t c) {
    const uint32_t u = static_cast<uint32_t>(c);
    return u < 0x21U || u == 0x7FU || c == L'"' || c == L'<' || c == L'>' || c == L'`';
}

} // namespace detail

// Classifies a ShellExecute "file" argument.
//   raw      — the string as passed to ShellExecute (may be wrapped in one pair of quotes).
//   hosts    — allowlist (lowercase ASCII); null or empty → kDefaultHosts.
//   urlOut   — on Auth: the trimmed, unquoted URL to deliver (unchanged otherwise).
//   hostOut  — on Auth/AuthBlocked: the normalized host (for logging; never log the full URL).
inline Kind Classify(const wchar_t* raw, const std::vector<std::wstring>* hosts,
                     std::wstring* urlOut = nullptr, std::wstring* hostOut = nullptr) {
    using namespace detail;
    if (!raw) return Kind::NotAuth;

    // Bounded length scan: huge inputs are never auth URLs we deliver, but still must not leak.
    size_t len = 0;
    while (len <= kMaxUrlChars * 4 && raw[len] != L'\0') ++len;
    std::wstring_view v(raw, len);

    // 1. Trim C0/space, strip one pair of surrounding quotes (Electron quotes the URL).
    while (!v.empty() && IsC0OrSpace(v.front())) v.remove_prefix(1);
    while (!v.empty() && IsC0OrSpace(v.back())) v.remove_suffix(1);
    if (v.size() >= 2 && v.front() == L'"' && v.back() == L'"') {
        v = v.substr(1, v.size() - 2);
        while (!v.empty() && IsC0OrSpace(v.front())) v.remove_prefix(1);
        while (!v.empty() && IsC0OrSpace(v.back())) v.remove_suffix(1);
    }
    const std::wstring_view url = v;

    // WHATWG removes ASCII tab / LF / CR anywhere before parsing.
    std::wstring s;
    s.reserve(url.size());
    for (wchar_t c : url) {
        if (c != L'\t' && c != L'\n' && c != L'\r') s.push_back(c);
    }

    // 2. Scheme: http / https only (fast path for mailto:, claude:, file paths, …).
    const size_t colon = s.find(L':');
    if (colon == std::wstring::npos || colon == 0 || colon > 5) return Kind::NotAuth;
    const std::wstring_view scheme(s.data(), colon);
    if (!EqualsAsciiICase(scheme, L"http") && !EqualsAsciiICase(scheme, L"https")) return Kind::NotAuth;

    // 3. Special scheme: any run of '/' or '\' is skipped, authority ends at / ? # or '\'.
    size_t p = colon + 1;
    while (p < s.size() && (s[p] == L'/' || s[p] == L'\\')) ++p;
    size_t end = p;
    while (end < s.size() && s[end] != L'/' && s[end] != L'?' && s[end] != L'#' && s[end] != L'\\') ++end;
    const std::wstring_view authority(s.data() + p, end - p);

    // 4. Userinfo: host is after the LAST '@'.
    const size_t at = authority.rfind(L'@');
    const bool hasUserinfo = at != std::wstring_view::npos;
    const std::wstring_view hostPort = hasUserinfo ? authority.substr(at + 1) : authority;

    // 5. IPv6 literal → never an auth host. Port split at the first ':'.
    if (hostPort.empty() || hostPort.front() == L'[') return Kind::NotAuth;
    const size_t pc = hostPort.find(L':');
    const std::wstring_view hostRaw = hostPort.substr(0, pc);
    const bool portOk = pc == std::wstring_view::npos || IsValidPort(hostPort.substr(pc + 1));

    // 6–7. Normalize host and match the allowlist exactly.
    std::wstring host;
    if (!NormalizeHost(hostRaw, host)) return Kind::NotAuth;
    if (!IsAllowedHost(host, hosts)) return Kind::NotAuth;
    if (hostOut) *hostOut = host;
    if (hasUserinfo || !portOk) return Kind::AuthBlocked;

    // 8. Sanity check of the URL we would deliver.
    if (url.size() > kMaxUrlChars) return Kind::AuthBlocked;
    for (wchar_t c : url) {
        if (IsForbiddenUrlChar(c)) return Kind::AuthBlocked;
    }
    if (urlOut) urlOut->assign(url.data(), url.size());
    return Kind::Auth;
}

// Splits a comma-separated host list (from system.json) into lowercase entries.
inline std::vector<std::wstring> ParseHostList(std::wstring_view csv) {
    std::vector<std::wstring> out;
    size_t start = 0;
    while (start <= csv.size()) {
        size_t comma = csv.find(L',', start);
        std::wstring_view item = comma == std::wstring_view::npos ? csv.substr(start) : csv.substr(start, comma - start);
        while (!item.empty() && detail::IsC0OrSpace(item.front())) item.remove_prefix(1);
        while (!item.empty() && detail::IsC0OrSpace(item.back())) item.remove_suffix(1);
        if (!item.empty() && item.size() <= 253) {
            std::wstring h(item);
            bool ok = true;
            for (wchar_t& c : h) {
                c = detail::LowerAscii(c);
                const bool valid = (c >= L'a' && c <= L'z') || (c >= L'0' && c <= L'9') || c == L'-' || c == L'.';
                if (!valid) { ok = false; break; }
            }
            if (ok) out.push_back(std::move(h));
        }
        if (comma == std::wstring_view::npos) break;
        start = comma + 1;
    }
    return out;
}

// base64url without padding over UTF-8 bytes; charset [A-Za-z0-9_-].
inline std::string Base64UrlEncode(const std::string& bytes) {
    static const char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve((bytes.size() + 2) / 3 * 4);
    size_t i = 0;
    while (i + 3 <= bytes.size()) {
        const uint32_t n = (static_cast<uint32_t>(static_cast<unsigned char>(bytes[i])) << 16) |
                           (static_cast<uint32_t>(static_cast<unsigned char>(bytes[i + 1])) << 8) |
                           static_cast<uint32_t>(static_cast<unsigned char>(bytes[i + 2]));
        out.push_back(kAlphabet[(n >> 18) & 63U]);
        out.push_back(kAlphabet[(n >> 12) & 63U]);
        out.push_back(kAlphabet[(n >> 6) & 63U]);
        out.push_back(kAlphabet[n & 63U]);
        i += 3;
    }
    const size_t rem = bytes.size() - i;
    if (rem == 1) {
        const uint32_t n = static_cast<uint32_t>(static_cast<unsigned char>(bytes[i])) << 16;
        out.push_back(kAlphabet[(n >> 18) & 63U]);
        out.push_back(kAlphabet[(n >> 12) & 63U]);
    } else if (rem == 2) {
        const uint32_t n = (static_cast<uint32_t>(static_cast<unsigned char>(bytes[i])) << 16) |
                           (static_cast<uint32_t>(static_cast<unsigned char>(bytes[i + 1])) << 8);
        out.push_back(kAlphabet[(n >> 18) & 63U]);
        out.push_back(kAlphabet[(n >> 12) & 63U]);
        out.push_back(kAlphabet[(n >> 6) & 63U]);
    }
    return out;
}

} // namespace authurl
} // namespace persona
