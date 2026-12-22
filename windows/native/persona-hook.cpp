#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#ifndef _WINSOCK_DEPRECATED_NO_WARNINGS
#define _WINSOCK_DEPRECATED_NO_WARNINGS
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <timezoneapi.h>
#include <winnls.h>
#include <windns.h>
#include <iphlpapi.h>
#include <security.h>
#include <psapi.h>
#include <shellapi.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

#include "minhook/include/MinHook.h"
#include "smbios.h"
#include "auth_url.h"
#include "cng_name.h"
#include "env_merge.h"

#pragma comment(lib, "kernel32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "psapi.lib")

namespace {

// -----------------------------------------------------------------------------
// Minimal NT & CFG declarations
// -----------------------------------------------------------------------------

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((LONG)0x00000000L)
#endif
#ifndef STATUS_DATATYPE_MISALIGNMENT
#define STATUS_DATATYPE_MISALIGNMENT ((LONG)0x80000002L)
#endif
#ifndef STATUS_BUFFER_OVERFLOW
#define STATUS_BUFFER_OVERFLOW ((LONG)0x80000005L)
#endif
#ifndef STATUS_NOT_IMPLEMENTED
#define STATUS_NOT_IMPLEMENTED ((LONG)0xC0000002L)
#endif
#ifndef STATUS_BUFFER_TOO_SMALL
#define STATUS_BUFFER_TOO_SMALL ((LONG)0xC0000023L)
#endif

struct NT_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
};

struct KV_BASIC_INFO {
    ULONG TitleIndex;
    ULONG Type;
    ULONG NameLength;
    WCHAR Name[1];
};

struct KV_FULL_INFO {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataOffset;
    ULONG DataLength;
    ULONG NameLength;
    WCHAR Name[1];
};

struct KV_PARTIAL_INFO {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataLength;
    UCHAR Data[1];
};

struct KV_PARTIAL_INFO_ALIGN64 {
    ULONG Type;
    ULONG DataLength;
    UCHAR Data[1];
};

struct OBJ_NAME_INFO {
    NT_UNICODE_STRING Name;
};

struct PERSONA_CFG_CALL_TARGET {
    ULONG_PTR Offset;
    ULONG_PTR Flags;
};
constexpr ULONG_PTR kCfgCallTargetValid = 0x00000001ULL;

using FnNtQueryValueKey = LONG(NTAPI*)(
    HANDLE KeyHandle,
    NT_UNICODE_STRING* ValueName,
    ULONG KeyValueInformationClass,
    PVOID KeyValueInformation,
    ULONG Length,
    PULONG ResultLength
);

using FnNtQueryObject = LONG(NTAPI*)(
    HANDLE Handle,
    ULONG ObjectInformationClass,
    PVOID ObjectInformation,
    ULONG ObjectInformationLength,
    PULONG ReturnLength
);

using FnIsWow64Process2 = BOOL(WINAPI*)(
    HANDLE hProcess,
    USHORT* pProcessMachine,
    USHORT* pNativeMachine
);

using FnSetProcessValidCallTargets = BOOL(WINAPI*)(
    HANDLE hProcess,
    PVOID VirtualAddress,
    SIZE_T RegionSize,
    ULONG NumberOfOffsets,
    PERSONA_CFG_CALL_TARGET* OffsetInformation
);

// -----------------------------------------------------------------------------
// Immortal globals (no exit-time C++ destructors while hooks stay armed)
// -----------------------------------------------------------------------------

HMODULE g_hModule = nullptr;
wchar_t g_dllPath[4096] = {};
std::atomic<bool> g_initialized{false};
std::atomic<bool> g_debugEnabled{false};
wchar_t g_debugLogPath[4096] = {};
DWORD g_initRva = 0;

FnNtQueryObject             g_ntQueryObject             = nullptr;
FnIsWow64Process2           g_isWow64Process2           = nullptr;
FnSetProcessValidCallTargets g_setProcessValidCallTargets = nullptr;

struct SystemIdentity {
    bool         spoofIdentity = true;
    bool         spoofTimezone = false;
    bool         hasValidTz = false;

    std::string  computerNameUtf8;
    std::wstring computerNameW;
    std::string  computerNameAcp;
    std::wstring netbiosNameW;
    std::string  netbiosNameAcp;

    std::wstring userNameW;
    std::string  userNameAcp;
    std::wstring samUserW;
    std::string  samUserAcp;

    std::wstring machineGuidW;
    std::wstring machineIdBracedW;
    std::wstring hwProfileGuidW;
    uint8_t      smbiosUuid[16]{};

    std::string  manufacturerUtf8;
    std::wstring manufacturerW;
    std::string  modelUtf8;
    std::wstring modelW;
    std::string  serialNumberUtf8;
    std::wstring serialNumberW;
    std::string  boardProductUtf8;
    std::wstring boardProductW;
    std::string  boardSerialUtf8;
    std::wstring boardSerialW;
    std::string  biosVendorUtf8;
    std::wstring biosVendorW;
    std::string  biosVersionUtf8;
    std::wstring biosVersionW;
    std::string  biosReleaseDateUtf8;
    std::wstring biosReleaseDateW;

    std::string  cpuModelUtf8;
    std::wstring cpuModelW;
    std::string  cpuVendorUtf8;
    std::wstring cpuVendorW;

    uint32_t     memoryGb = 16;
    uint8_t      macBytes[6]{};
    bool         hasMac = false;

    std::wstring winProductNameW;
    std::wstring winDisplayVersionW;
    std::wstring winBuildW;
    uint32_t     winUbr = 0;
    std::wstring winProductIdW;
    uint32_t     installDateUnix = 0;
    uint64_t     installTimeFileTime = 0;

    std::vector<uint8_t> smbiosRaw;

    std::wstring timezoneIanaW;
    std::wstring windowsTimezoneW;
    std::wstring geoIso2W;
    GEOID        effectiveGeoId = 244; // US fallback when host geo ID is unavailable
    DYNAMIC_TIME_ZONE_INFORMATION dtzi{};
    TIME_ZONE_INFORMATION         tzi{};
    std::wstring tzStdNameW;
    std::wstring tzDltNameW;
    std::wstring tzKeyNameW;

    bool         spoofLocale = false;
    std::wstring localeNameW;
    std::wstring primaryLangW;
    LCID         localeLcid = 0x0409;
    LANGID       localeLangId = 0x0409;
    std::vector<wchar_t> muiLangNameMultiW;
    ULONG        muiLangNameCount = 0;
    std::vector<wchar_t> muiLangIdMultiW;
    ULONG        muiLangIdCount = 0;

    bool         blockLocalDns = false;
    std::vector<std::wstring> dnsBlockExesW;
    bool         currentProcessBlocksDns = false;
    // Authenticated name resolution through Persona's local proxy (GET /_persona_dns on 127.0.0.1).
    // 0 / empty → strict DNS stays fail-closed for every non-literal name.
    uint32_t     dnsProxyPort = 0;
    std::string  dnsProxyTokenA;           // [A-Za-z0-9_-]{16,128}

    // Leaf of the exe Persona launched for this config (app or profile browser): the only process
    // where user32/shell32 may be loaded eagerly by HookExport.
    std::wstring mainExeW;

    // Auth-URL routing (App role only; always false in system-browser.json).
    bool         routeAuthLinks = false;
    std::wstring authRouteExeW;            // leaf, e.g. claude.exe
    std::wstring authRouteDirW;            // install dir, normalized with a trailing '\'
    std::vector<std::wstring> authHostsW;  // empty → persona::authurl::kDefaultHosts
    std::wstring profileIdW;               // 36-char GUID
    std::wstring personaPipeW;             // \\.\pipe\Persona.*
    std::wstring personaExeW;              // absolute path to Persona.exe of the session owner
    std::string  personaExeAcp;
    bool         currentProcessRoutesAuth = false;

    // Preserved environment rules applied to CreateProcess* child blocks (survives Electron/Claude PDn() stripping).
    std::vector<persona::envmerge::EnvRuleW> preserveEnvW;
    std::vector<persona::envmerge::EnvRuleA> preserveEnvA;

    // RDP / session normalization and CPU registry identifier.
    bool         hideRemoteSession = false;
    std::wstring cpuIdentifierW;

    // Profile-scoped Windows CNG key namespace prefix for Claude DeviceRegistry ("p-<32hex>-<epoch4>-").
    std::wstring cngKeyPrefixW;
    bool         cngLegacyFallback = false;
};

// Published once with release semantics and intentionally never destroyed on ExitProcess.
std::atomic<const SystemIdentity*> g_idPtr{nullptr};
std::atomic<const wchar_t*>        g_jsonPathPtr{nullptr};

inline const SystemIdentity* GetIdentity() {
    return g_idPtr.load(std::memory_order_acquire);
}

// -----------------------------------------------------------------------------
// Helpers
// -----------------------------------------------------------------------------

void DebugLog(const char* fmt, ...) {
    if (!g_debugEnabled.load(std::memory_order_relaxed) || g_debugLogPath[0] == 0) return;

    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = std::vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    if (n <= 0) return;

    char line[1152];
    int total = std::snprintf(line, sizeof(line), "[pid=%lu] %s\r\n", GetCurrentProcessId(), msg);
    if (total <= 0) return;
    if (total >= static_cast<int>(sizeof(line))) total = static_cast<int>(sizeof(line) - 1);

    HANDLE h = CreateFileW(g_debugLogPath, FILE_APPEND_DATA,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(h, line, static_cast<DWORD>(total), &written, nullptr);
        CloseHandle(h);
    }
}

std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), needed);
    return out;
}

std::string WideToAcp(const std::wstring& w) {
    if (w.empty()) return {};
    int needed = WideCharToMultiByte(CP_ACP, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_ACP, 0, w.data(), static_cast<int>(w.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

bool IEqualsW(std::wstring_view a, std::wstring_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        wchar_t ca = a[i];
        wchar_t cb = b[i];
        if (ca >= L'a' && ca <= L'z') ca -= 32;
        if (cb >= L'a' && cb <= L'z') cb -= 32;
        if (ca != cb) return false;
    }
    return true;
}

bool IStartsWithW(std::wstring_view s, std::wstring_view prefix) {
    return s.size() >= prefix.size() && IEqualsW(s.substr(0, prefix.size()), prefix);
}

// Full Unicode case-insensitive ordinal comparison (paths may contain non-ASCII user names).
bool IEqualsOrdinalW(std::wstring_view a, std::wstring_view b) {
    if (a.size() != b.size()) return false;
    if (a.empty()) return true;
    if (a.size() > 0x7FFFFFFF) return false;
    return CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(), static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
}

bool IStartsWithOrdinalW(std::wstring_view s, std::wstring_view prefix) {
    return !prefix.empty() && s.size() >= prefix.size() && IEqualsOrdinalW(s.substr(0, prefix.size()), prefix);
}

bool ContainsAsciiICase(const char* hay, const char* needle) {
    if (!hay || !needle) return false;
    size_t nlen = std::strlen(needle);
    if (nlen == 0) return true;
    for (const char* p = hay; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               std::tolower(static_cast<unsigned char>(p[i])) == std::tolower(static_cast<unsigned char>(needle[i]))) {
            ++i;
        }
        if (i == nlen) return true;
    }
    return false;
}

bool ContainsWideICase(const wchar_t* hay, const wchar_t* needle) {
    if (!hay || !needle) return false;
    size_t nlen = std::wcslen(needle);
    if (nlen == 0) return true;
    for (const wchar_t* p = hay; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i]) {
            wchar_t a = p[i];
            wchar_t b = needle[i];
            if (a >= L'A' && a <= L'Z') a += 32;
            if (b >= L'A' && b <= L'Z') b += 32;
            if (a != b) break;
            ++i;
        }
        if (i == nlen) return true;
    }
    return false;
}

bool ParseHexByte(const char* p, uint8_t& out) {
    auto hexVal = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    int hi = hexVal(p[0]);
    int lo = hexVal(p[1]);
    if (hi < 0 || lo < 0) return false;
    out = static_cast<uint8_t>((hi << 4) | lo);
    return true;
}

bool ParseMac(const std::string& macStr, uint8_t out[6]) {
    std::string hex;
    hex.reserve(12);
    for (char c : macStr) {
        if (std::isxdigit(static_cast<unsigned char>(c))) hex.push_back(c);
    }
    if (hex.size() != 12) return false;
    for (int i = 0; i < 6; ++i) {
        if (!ParseHexByte(&hex[static_cast<size_t>(i * 2)], out[i])) return false;
    }
    return true;
}

bool ParseUuidSmbios(const std::string& uuidStr, uint8_t out[16]) {
    std::string hex;
    hex.reserve(32);
    for (char c : uuidStr) {
        if (std::isxdigit(static_cast<unsigned char>(c))) hex.push_back(c);
    }
    if (hex.size() != 32) return false;
    uint8_t b[16]{};
    for (int i = 0; i < 16; ++i) {
        if (!ParseHexByte(&hex[static_cast<size_t>(i * 2)], b[i])) return false;
    }
    out[0] = b[3]; out[1] = b[2]; out[2] = b[1]; out[3] = b[0];
    out[4] = b[5]; out[5] = b[4];
    out[6] = b[7]; out[7] = b[6];
    std::memcpy(&out[8], &b[8], 8);
    return true;
}

std::string ToUpperAscii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return s;
}

std::string ToLowerAscii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

template <typename Fn, typename... Args>
__declspec(guard(nocf)) __declspec(noinline)
auto CallNocf(Fn fn, Args... args) -> decltype(fn(args...)) {
    return fn(args...);
}

void AllowCfgCallTarget(HANDLE hProcess, void* address) {
    if (!g_setProcessValidCallTargets || !address || !hProcess) return;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQueryEx(hProcess, address, &mbi, sizeof(mbi)) == 0) return;
    if (!mbi.BaseAddress || mbi.RegionSize == 0) return;
    PERSONA_CFG_CALL_TARGET target{};
    target.Offset = reinterpret_cast<ULONG_PTR>(address) - reinterpret_cast<ULONG_PTR>(mbi.BaseAddress);
    target.Flags = kCfgCallTargetValid;
    CallNocf(g_setProcessValidCallTargets, hProcess, mbi.BaseAddress, mbi.RegionSize, 1UL, &target);
}

// -----------------------------------------------------------------------------
// Compact zero-dependency JSON parser for flat system.json
// -----------------------------------------------------------------------------

class SimpleJsonParser {
public:
    explicit SimpleJsonParser(std::string_view src) : s_(src) {
        if (s_.size() >= 3 &&
            static_cast<unsigned char>(s_[0]) == 0xEF &&
            static_cast<unsigned char>(s_[1]) == 0xBB &&
            static_cast<unsigned char>(s_[2]) == 0xBF) {
            pos_ = 3;
        }
    }

    bool ParseObject(std::vector<std::pair<std::string, std::string>>& kvs) {
        SkipWs();
        if (!Consume('{')) return false;
        SkipWs();
        if (Peek() == '}') { ++pos_; return true; }
        while (pos_ < s_.size()) {
            SkipWs();
            std::string key;
            if (!ParseString(key)) return false;
            SkipWs();
            if (!Consume(':')) return false;
            SkipWs();
            std::string val;
            if (!ParsePrimitiveAsString(val)) return false;
            kvs.emplace_back(std::move(key), std::move(val));
            SkipWs();
            if (Consume(',')) continue;
            if (Consume('}')) return true;
            return false;
        }
        return false;
    }

private:
    std::string_view s_;
    size_t pos_ = 0;

    char Peek() const { return pos_ < s_.size() ? s_[pos_] : '\0'; }
    void SkipWs() {
        while (pos_ < s_.size() && (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\r' || s_[pos_] == '\n')) ++pos_;
    }
    bool Consume(char c) {
        if (Peek() == c) { ++pos_; return true; }
        return false;
    }

    static void AppendUtf8(std::string& out, uint32_t cp) {
        if (cp <= 0x7F) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0x10FFFF) {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    bool ParseHex4(uint32_t& out) {
        if (pos_ + 4 > s_.size()) return false;
        uint32_t v = 0;
        for (int i = 0; i < 4; ++i) {
            char c = s_[pos_++];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') v |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= static_cast<uint32_t>(c - 'A' + 10);
            else return false;
        }
        out = v;
        return true;
    }

    bool ParseString(std::string& out) {
        if (!Consume('"')) return false;
        out.clear();
        while (pos_ < s_.size()) {
            char c = s_[pos_++];
            if (c == '"') return true;
            if (c == '\\') {
                if (pos_ >= s_.size()) return false;
                char e = s_[pos_++];
                switch (e) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        uint32_t cp = 0;
                        if (!ParseHex4(cp)) return false;
                        if (cp >= 0xD800 && cp <= 0xDBFF && pos_ + 2 <= s_.size() && s_[pos_] == '\\' && s_[pos_ + 1] == 'u') {
                            pos_ += 2;
                            uint32_t low = 0;
                            if (ParseHex4(low) && low >= 0xDC00 && low <= 0xDFFF) {
                                cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                            }
                        }
                        AppendUtf8(out, cp);
                        break;
                    }
                    default: out.push_back(e); break;
                }
            } else {
                out.push_back(c);
            }
        }
        return false;
    }

    bool ParsePrimitiveAsString(std::string& out) {
        char c = Peek();
        if (c == '"') return ParseString(out);
        if (c == '{' || c == '[') {
            char open = c, close = (c == '{' ? '}' : ']');
            int depth = 0;
            size_t start = pos_;
            while (pos_ < s_.size()) {
                char cur = s_[pos_++];
                if (cur == '"') {
                    --pos_;
                    std::string tmp;
                    if (!ParseString(tmp)) return false;
                } else if (cur == open) {
                    ++depth;
                } else if (cur == close) {
                    if (--depth == 0) {
                        out.assign(s_.substr(start, pos_ - start));
                        return true;
                    }
                }
            }
            return false;
        }
        size_t start = pos_;
        while (pos_ < s_.size() && s_[pos_] != ',' && s_[pos_] != '}' && s_[pos_] != ']' &&
               s_[pos_] != ' ' && s_[pos_] != '\t' && s_[pos_] != '\r' && s_[pos_] != '\n') {
            ++pos_;
        }
        if (pos_ == start) return false;
        out.assign(s_.substr(start, pos_ - start));
        if (out == "null") out.clear();
        return true;
    }
};

std::string ReadEnvA(const wchar_t* name) {
    DWORD len = GetEnvironmentVariableW(name, nullptr, 0);
    if (len <= 1) return {};
    std::wstring w(len, L'\0');
    DWORD got = GetEnvironmentVariableW(name, w.data(), len);
    if (got == 0 || got >= len) return {};
    w.resize(got);
    int u8 = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (u8 <= 0) return {};
    std::string out(static_cast<size_t>(u8), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), u8, nullptr, nullptr);
    return out;
}

std::wstring ReadEnvW(const wchar_t* name) {
    DWORD len = GetEnvironmentVariableW(name, nullptr, 0);
    if (len <= 1) return {};
    std::wstring w(len, L'\0');
    DWORD got = GetEnvironmentVariableW(name, w.data(), len);
    if (got == 0 || got >= len) return {};
    w.resize(got);
    return w;
}

bool LoadJsonBytes(std::wstring& pathW, std::string& jsonBytes) {
    if (!pathW.empty()) {
        HANDLE h = CreateFileW(pathW.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER sz{};
            if (GetFileSizeEx(h, &sz) && sz.QuadPart > 0 && sz.QuadPart <= 1024 * 1024) {
                jsonBytes.resize(static_cast<size_t>(sz.QuadPart));
                DWORD read = 0;
                BOOL ok = ReadFile(h, jsonBytes.data(), static_cast<DWORD>(sz.QuadPart), &read, nullptr);
                CloseHandle(h);
                if (ok && read > 0) {
                    jsonBytes.resize(read);
                    return true;
                }
            } else {
                CloseHandle(h);
            }
        }
    }
    jsonBytes = ReadEnvA(L"PERSONA_SYSTEM_CFG");
    if (jsonBytes.empty()) return false;
    // If parent had no file path on disk (only inline env), materialize once to temp so children with custom env can load it.
    if (pathW.empty()) {
        wchar_t tmpDir[MAX_PATH]{};
        if (GetTempPathW(MAX_PATH, tmpDir) > 0) {
            wchar_t tmpFile[MAX_PATH]{};
            std::swprintf(tmpFile, MAX_PATH, L"%spersona-sys-%lu.json", tmpDir, GetCurrentProcessId());
            HANDLE h = CreateFileW(tmpFile, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (h != INVALID_HANDLE_VALUE) {
                DWORD written = 0;
                WriteFile(h, jsonBytes.data(), static_cast<DWORD>(jsonBytes.size()), &written, nullptr);
                CloseHandle(h);
                pathW = tmpFile;
            }
        }
    }
    return true;
}

struct RegTziFormat {
    LONG Bias;
    LONG StandardBias;
    LONG DaylightBias;
    SYSTEMTIME StandardDate;
    SYSTEMTIME DaylightDate;
};
static_assert(sizeof(RegTziFormat) == 44, "REG_TZI_FORMAT must be 44 bytes");

bool LoadWindowsTimeZoneFromRegistry(
    const std::wstring& winTzName,
    DYNAMIC_TIME_ZONE_INFORMATION& outDtzi,
    TIME_ZONE_INFORMATION& outTzi
) {
    if (winTzName.empty()) return false;
    std::wstring subKey = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones\\" + winTzName;
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subKey.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return false;
    }

    RegTziFormat regTzi{};
    DWORD tziType = 0;
    DWORD tziCb = sizeof(regTzi);
    bool gotTzi = (RegQueryValueExW(hKey, L"TZI", nullptr, &tziType, reinterpret_cast<LPBYTE>(&regTzi), &tziCb) == ERROR_SUCCESS &&
                   tziType == REG_BINARY && tziCb == sizeof(regTzi));
    if (!gotTzi) {
        RegCloseKey(hKey);
        return false;
    }

    SYSTEMTIME nowUtc{};
    GetSystemTime(&nowUtc);
    HKEY hDyn = nullptr;
    if (RegOpenKeyExW(hKey, L"Dynamic DST", 0, KEY_READ, &hDyn) == ERROR_SUCCESS) {
        wchar_t yearBuf[16]{};
        std::swprintf(yearBuf, 16, L"%u", static_cast<unsigned>(nowUtc.wYear));
        RegTziFormat dynTzi{};
        DWORD dynType = 0;
        DWORD dynCb = sizeof(dynTzi);
        if (RegQueryValueExW(hDyn, yearBuf, nullptr, &dynType, reinterpret_cast<LPBYTE>(&dynTzi), &dynCb) == ERROR_SUCCESS &&
            dynType == REG_BINARY && dynCb == sizeof(dynTzi)) {
            regTzi = dynTzi;
        }
        RegCloseKey(hDyn);
    }

    auto readRegStr = [&](const wchar_t* valName, wchar_t* dst, DWORD dstChars) {
        DWORD type = 0;
        DWORD cb = (dstChars - 1) * sizeof(wchar_t);
        if (RegQueryValueExW(hKey, valName, nullptr, &type, reinterpret_cast<LPBYTE>(dst), &cb) == ERROR_SUCCESS &&
            (type == REG_SZ || type == REG_EXPAND_SZ) && cb >= sizeof(wchar_t)) {
            DWORD chars = cb / sizeof(wchar_t);
            if (chars >= dstChars) chars = dstChars - 1;
            dst[chars] = L'\0';
            return true;
        }
        dst[0] = L'\0';
        return false;
    };

    wchar_t stdBuf[64]{};
    wchar_t dltBuf[64]{};
    if (!readRegStr(L"Std", stdBuf, 64)) wcsncpy_s(stdBuf, 64, winTzName.c_str(), _TRUNCATE);
    if (!readRegStr(L"Dlt", dltBuf, 64)) wcsncpy_s(dltBuf, 64, stdBuf, _TRUNCATE);
    RegCloseKey(hKey);

    std::memset(&outDtzi, 0, sizeof(outDtzi));
    outDtzi.Bias = regTzi.Bias;
    outDtzi.StandardBias = regTzi.StandardBias;
    outDtzi.DaylightBias = regTzi.DaylightBias;
    outDtzi.StandardDate = regTzi.StandardDate;
    outDtzi.DaylightDate = regTzi.DaylightDate;
    wcsncpy_s(outDtzi.StandardName, 32, stdBuf, _TRUNCATE);
    wcsncpy_s(outDtzi.DaylightName, 32, dltBuf, _TRUNCATE);
    wcsncpy_s(outDtzi.TimeZoneKeyName, 128, winTzName.c_str(), _TRUNCATE);
    outDtzi.DynamicDaylightTimeDisabled = FALSE; // Required so Chromium/ICU honors TimeZoneKeyName.

    std::memset(&outTzi, 0, sizeof(outTzi));
    outTzi.Bias = outDtzi.Bias;
    outTzi.StandardBias = outDtzi.StandardBias;
    outTzi.DaylightBias = outDtzi.DaylightBias;
    outTzi.StandardDate = outDtzi.StandardDate;
    outTzi.DaylightDate = outDtzi.DaylightDate;
    std::memcpy(outTzi.StandardName, outDtzi.StandardName, sizeof(outTzi.StandardName));
    std::memcpy(outTzi.DaylightName, outDtzi.DaylightName, sizeof(outTzi.DaylightName));
    return true;
}

int DaysInMonth(WORD year, WORD month) {
    static constexpr int kDays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (month < 1 || month > 12) return 30;
    if (month == 2 && ((year % 4 == 0 && year % 100 != 0) || (year % 400 == 0))) return 29;
    return kDays[month - 1];
}

bool ResolveTransitionUtcFileTime(
    WORD year,
    const SYSTEMTIME& rule,
    LONG localToUtcBiasMinutes,
    uint64_t& outUtc100ns
) {
    if (rule.wMonth == 0 || rule.wMonth > 12) return false;
    SYSTEMTIME st{};
    if (rule.wYear != 0) {
        st = rule;
    } else {
        SYSTEMTIME first{ year, rule.wMonth, 0, 1, 0, 0, 0, 0 };
        FILETIME ftFirst{};
        if (!SystemTimeToFileTime(&first, &ftFirst) || !FileTimeToSystemTime(&ftFirst, &first)) return false;
        int delta = (static_cast<int>(rule.wDayOfWeek) - static_cast<int>(first.wDayOfWeek) + 7) % 7;
        int day = 1 + delta + (static_cast<int>(rule.wDay) - 1) * 7;
        int dim = DaysInMonth(year, rule.wMonth);
        while (day > dim) day -= 7;
        if (day < 1) day = 1;
        st = SYSTEMTIME{ year, rule.wMonth, rule.wDayOfWeek, static_cast<WORD>(day),
                         rule.wHour, rule.wMinute, rule.wSecond, rule.wMilliseconds };
    }
    FILETIME ft{};
    if (!SystemTimeToFileTime(&st, &ft)) return false;
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    int64_t utc100ns = static_cast<int64_t>(uli.QuadPart) + static_cast<int64_t>(localToUtcBiasMinutes) * 600000000LL;
    if (utc100ns < 0) return false;
    outUtc100ns = static_cast<uint64_t>(utc100ns);
    return true;
}

DWORD ComputeTimeZoneIdNow(const SystemIdentity* id, LONG& outActiveBiasMinutes) {
    outActiveBiasMinutes = id->dtzi.Bias + id->dtzi.StandardBias;
    if (id->dtzi.StandardDate.wMonth == 0 || id->dtzi.DaylightDate.wMonth == 0) {
        return TIME_ZONE_ID_UNKNOWN;
    }
    FILETIME nowFt{};
    GetSystemTimeAsFileTime(&nowFt);
    SYSTEMTIME nowSt{};
    if (!FileTimeToSystemTime(&nowFt, &nowSt)) return TIME_ZONE_ID_STANDARD;

    uint64_t dstStartUtc = 0;
    uint64_t stdStartUtc = 0;
    if (!ResolveTransitionUtcFileTime(nowSt.wYear, id->dtzi.DaylightDate, id->dtzi.Bias + id->dtzi.StandardBias, dstStartUtc) ||
        !ResolveTransitionUtcFileTime(nowSt.wYear, id->dtzi.StandardDate, id->dtzi.Bias + id->dtzi.DaylightBias, stdStartUtc)) {
        return TIME_ZONE_ID_STANDARD;
    }

    ULARGE_INTEGER nowUli{};
    nowUli.LowPart = nowFt.dwLowDateTime;
    nowUli.HighPart = nowFt.dwHighDateTime;
    const uint64_t nowUtc100ns = nowUli.QuadPart;
    const bool isDst = (dstStartUtc < stdStartUtc)
        ? (nowUtc100ns >= dstStartUtc && nowUtc100ns < stdStartUtc)
        : (nowUtc100ns >= dstStartUtc || nowUtc100ns < stdStartUtc);
    if (isDst) {
        outActiveBiasMinutes = id->dtzi.Bias + id->dtzi.DaylightBias;
        return TIME_ZONE_ID_DAYLIGHT;
    }
    outActiveBiasMinutes = id->dtzi.Bias + id->dtzi.StandardBias;
    return TIME_ZONE_ID_STANDARD;
}

SystemIdentity* BuildIdentity(const std::string& jsonBytes) {
    std::vector<std::pair<std::string, std::string>> kvs;
    SimpleJsonParser parser(jsonBytes);
    if (!parser.ParseObject(kvs)) return nullptr;

    auto findStr = [&](const char* k) -> std::string {
        for (const auto& kv : kvs) {
            if (ToLowerAscii(kv.first) == ToLowerAscii(k)) return kv.second;
        }
        return {};
    };
    auto findBool = [&](const char* k, bool defVal) -> bool {
        std::string s = ToLowerAscii(findStr(k));
        if (s == "true" || s == "1") return true;
        if (s == "false" || s == "0") return false;
        return defVal;
    };
    auto findU32 = [&](const char* k, uint32_t defVal) -> uint32_t {
        std::string s = findStr(k);
        if (s.empty()) return defVal;
        char* end = nullptr;
        unsigned long v = std::strtoul(s.c_str(), &end, 10);
        return (end != s.c_str() && v > 0) ? static_cast<uint32_t>(v) : defVal;
    };

    auto* id = new SystemIdentity();
    id->spoofIdentity = findBool("spoofIdentity", true);
    id->spoofTimezone = findBool("spoofTimezone", false);
    id->timezoneIanaW = Utf8ToWide(findStr("timezoneIana"));
    id->windowsTimezoneW = Utf8ToWide(findStr("windowsTimezone"));

    std::string geo = ToUpperAscii(findStr("geoIso2"));
    if (geo == "001" || (geo.size() == 2 && geo[0] >= 'A' && geo[0] <= 'Z' && geo[1] >= 'A' && geo[1] <= 'Z')) {
        id->geoIso2W = Utf8ToWide(geo);
    }

    if (id->spoofTimezone && !id->windowsTimezoneW.empty()) {
        id->hasValidTz = LoadWindowsTimeZoneFromRegistry(id->windowsTimezoneW, id->dtzi, id->tzi);
        if (id->hasValidTz) {
            id->tzStdNameW = id->dtzi.StandardName;
            id->tzDltNameW = id->dtzi.DaylightName;
            id->tzKeyNameW = id->dtzi.TimeZoneKeyName;
            GEOID hostGeo = GetUserGeoID(GEOCLASS_NATION);
            id->effectiveGeoId = (hostGeo != GEOID_NOT_AVAILABLE) ? hostGeo : 244;
        } else {
            DebugLog("LoadWindowsTimeZoneFromRegistry failed for %ls", id->windowsTimezoneW.c_str());
        }
    }

    id->spoofLocale = findBool("spoofLocale", false);
    id->localeNameW = Utf8ToWide(findStr("localeName"));
    id->primaryLangW = Utf8ToWide(findStr("primaryLanguage"));
    if (id->primaryLangW.empty() && !id->localeNameW.empty()) {
        size_t sep = id->localeNameW.find_first_of(L"-_");
        if (sep != std::wstring::npos && sep > 0) {
            id->primaryLangW = id->localeNameW.substr(0, sep);
        }
    }
    uint32_t lcid = findU32("localeLcid", 0x0409U);
    id->localeLcid = static_cast<LCID>(lcid);
    id->localeLangId = static_cast<LANGID>(lcid & 0xFFFFU);
    if (id->localeNameW.empty()) {
        id->spoofLocale = false;
    } else {
        id->muiLangNameMultiW.clear();
        id->muiLangNameMultiW.insert(id->muiLangNameMultiW.end(), id->localeNameW.begin(), id->localeNameW.end());
        id->muiLangNameMultiW.push_back(L'\0');
        id->muiLangNameCount = 1;
        if (!id->primaryLangW.empty() && !IEqualsW(id->primaryLangW, id->localeNameW)) {
            id->muiLangNameMultiW.insert(id->muiLangNameMultiW.end(), id->primaryLangW.begin(), id->primaryLangW.end());
            id->muiLangNameMultiW.push_back(L'\0');
            id->muiLangNameCount = 2;
        }
        id->muiLangNameMultiW.push_back(L'\0');

        wchar_t idHex[8]{};
        std::swprintf(idHex, 8, L"%04X", static_cast<unsigned>(id->localeLangId));
        for (int i = 0; idHex[i] != L'\0'; ++i) id->muiLangIdMultiW.push_back(idHex[i]);
        id->muiLangIdMultiW.push_back(L'\0');
        id->muiLangIdMultiW.push_back(L'\0');
        id->muiLangIdCount = 1;
    }

    id->blockLocalDns = findBool("blockLocalDns", false);
    std::string dnsExesRaw = findStr("dnsBlockExes");
    if (dnsExesRaw.empty()) dnsExesRaw = findStr("dnsBlockExe");
    size_t startPos = 0;
    while (startPos <= dnsExesRaw.size()) {
        size_t comma = dnsExesRaw.find(',', startPos);
        std::string item = (comma == std::string::npos)
            ? dnsExesRaw.substr(startPos)
            : dnsExesRaw.substr(startPos, comma - startPos);
        size_t l = 0;
        while (l < item.size() && std::isspace(static_cast<unsigned char>(item[l]))) ++l;
        size_t r = item.size();
        while (r > l && std::isspace(static_cast<unsigned char>(item[r - 1]))) --r;
        if (r > l) {
            std::wstring w = Utf8ToWide(ToLowerAscii(item.substr(l, r - l)));
            if (!w.empty()) id->dnsBlockExesW.push_back(std::move(w));
        }
        if (comma == std::string::npos) break;
        startPos = comma + 1;
    }
    {
        const uint32_t dp = findU32("dnsProxyPort", 0);
        std::string tok = findStr("dnsProxyToken");
        bool okTok = tok.size() >= 16 && tok.size() <= 128;
        for (char c : tok) {
            const bool valid = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
            if (!valid) { okTok = false; break; }
        }
        if (dp >= 1 && dp <= 65535 && okTok) {
            id->dnsProxyPort = dp;
            id->dnsProxyTokenA = std::move(tok);
        }
    }

    std::string comp = findStr("computerName");
    if (comp.empty()) comp = "DESKTOP-PERSONA";
    std::string user = findStr("userName");
    if (user.empty()) user = "user";

    id->computerNameUtf8 = comp;
    id->computerNameW = Utf8ToWide(comp);
    if (id->computerNameW.empty()) id->computerNameW = L"DESKTOP-PERSONA";
    id->computerNameAcp = WideToAcp(id->computerNameW);

    id->netbiosNameW = id->computerNameW.substr(0, std::min<size_t>(15, id->computerNameW.size()));
    id->netbiosNameAcp = WideToAcp(id->netbiosNameW);

    id->userNameW = Utf8ToWide(user);
    if (id->userNameW.empty()) id->userNameW = L"user";
    id->userNameAcp = WideToAcp(id->userNameW);

    id->samUserW = id->netbiosNameW + L"\\" + id->userNameW;
    id->samUserAcp = WideToAcp(id->samUserW);

    std::string mguid = ToLowerAscii(findStr("machineGuid"));
    if (mguid.empty()) mguid = "9c1f2e48-7a11-4b8d-8e5a-1a2b3c4d5e6f";
    id->machineGuidW = Utf8ToWide(mguid);
    id->machineIdBracedW = L"{" + Utf8ToWide(ToUpperAscii(mguid)) + L"}";

    std::string hwguid = findStr("hwProfileGuid");
    if (hwguid.empty()) hwguid = "{" + mguid + "}";
    else if (hwguid.front() != '{') hwguid = "{" + hwguid + "}";
    id->hwProfileGuidW = Utf8ToWide(hwguid);

    std::string suuid = findStr("smbiosUuid");
    if (suuid.empty()) suuid = mguid;
    if (!ParseUuidSmbios(suuid, id->smbiosUuid)) {
        ParseUuidSmbios("9c1f2e48-7a11-4b8d-8e5a-1a2b3c4d5e6f", id->smbiosUuid);
    }

    id->manufacturerUtf8 = findStr("manufacturer");
    if (id->manufacturerUtf8.empty()) id->manufacturerUtf8 = "Dell Inc.";
    id->manufacturerW = Utf8ToWide(id->manufacturerUtf8);

    id->modelUtf8 = findStr("model");
    if (id->modelUtf8.empty()) id->modelUtf8 = "Latitude 5440";
    id->modelW = Utf8ToWide(id->modelUtf8);

    id->serialNumberUtf8 = findStr("serialNumber");
    if (id->serialNumberUtf8.empty()) id->serialNumberUtf8 = "8K4P2X3";
    id->serialNumberW = Utf8ToWide(id->serialNumberUtf8);

    id->boardProductUtf8 = findStr("boardProduct");
    if (id->boardProductUtf8.empty()) id->boardProductUtf8 = "0R8V7M";
    id->boardProductW = Utf8ToWide(id->boardProductUtf8);

    id->boardSerialUtf8 = findStr("boardSerial");
    if (id->boardSerialUtf8.empty()) id->boardSerialUtf8 = id->serialNumberUtf8;
    id->boardSerialW = Utf8ToWide(id->boardSerialUtf8);

    id->biosVendorUtf8 = findStr("biosVendor");
    if (id->biosVendorUtf8.empty()) id->biosVendorUtf8 = id->manufacturerUtf8;
    id->biosVendorW = Utf8ToWide(id->biosVendorUtf8);

    id->biosVersionUtf8 = findStr("biosVersion");
    if (id->biosVersionUtf8.empty()) id->biosVersionUtf8 = "1.14.0";
    id->biosVersionW = Utf8ToWide(id->biosVersionUtf8);

    id->biosReleaseDateUtf8 = findStr("biosReleaseDate");
    if (id->biosReleaseDateUtf8.empty()) id->biosReleaseDateUtf8 = "04/15/2024";
    id->biosReleaseDateW = Utf8ToWide(id->biosReleaseDateUtf8);

    id->cpuModelUtf8 = findStr("cpuModel");
    if (id->cpuModelUtf8.empty()) id->cpuModelUtf8 = "13th Gen Intel(R) Core(TM) i7-1365U";
    id->cpuModelW = Utf8ToWide(id->cpuModelUtf8);

    id->cpuVendorUtf8 = findStr("cpuVendor");
    if (id->cpuVendorUtf8.empty()) {
        id->cpuVendorUtf8 = (ContainsAsciiICase(id->cpuModelUtf8.c_str(), "amd") || ContainsAsciiICase(id->cpuModelUtf8.c_str(), "ryzen"))
            ? "AuthenticAMD" : "GenuineIntel";
    }
    id->cpuVendorW = Utf8ToWide(id->cpuVendorUtf8);

    id->memoryGb = findU32("memoryGb", 16);
    if (id->memoryGb < 4) id->memoryGb = 16;

    std::string macStr = findStr("macAddress");
    id->hasMac = ParseMac(macStr, id->macBytes);

    std::string wp = findStr("windowsProductName");
    id->winProductNameW = Utf8ToWide(wp.empty() ? "Windows 11 Pro" : wp);

    std::string dv = findStr("windowsDisplayVersion");
    id->winDisplayVersionW = Utf8ToWide(dv.empty() ? "24H2" : dv);

    std::string wb = findStr("windowsBuild");
    id->winBuildW = Utf8ToWide(wb.empty() ? "26100" : wb);

    id->winUbr = findU32("windowsUbr", 2033);

    std::string pid = findStr("windowsProductId");
    id->winProductIdW = Utf8ToWide(pid.empty() ? "00330-80000-00000-AA123" : pid);

    id->installDateUnix = findU32("installDateUnix", 1715000000U);
    if (id->installDateUnix == 0) id->installDateUnix = 1715000000U;
    id->installTimeFileTime = (static_cast<uint64_t>(id->installDateUnix) + 11644473600ULL) * 10000000ULL;

    // ---- process gating, auth-URL routing, remote session ----
    id->mainExeW = Utf8ToWide(findStr("mainExe"));
    id->routeAuthLinks = findBool("routeAuthLinks", false);
    id->authRouteExeW = Utf8ToWide(findStr("authRouteExe"));
    {
        std::wstring dirW = Utf8ToWide(findStr("authRouteDir"));
        for (wchar_t& c : dirW) {
            if (c == L'/') c = L'\\';
        }
        if (!dirW.empty() && dirW.back() != L'\\') dirW.push_back(L'\\');
        // Must be an absolute drive path (C:\...); anything else disables routing.
        if (dirW.size() >= 3 && dirW[1] == L':' && dirW[2] == L'\\') id->authRouteDirW = dirW;
    }
    id->authHostsW = persona::authurl::ParseHostList(Utf8ToWide(findStr("authRouteHosts")));
    {
        std::wstring guidW = Utf8ToWide(findStr("profileId"));
        bool okGuid = guidW.size() == 36;
        for (size_t i = 0; okGuid && i < guidW.size(); ++i) {
            const wchar_t c = guidW[i];
            const bool hex = (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F');
            okGuid = (i == 8 || i == 13 || i == 18 || i == 23) ? c == L'-' : hex;
        }
        if (okGuid) id->profileIdW = guidW;
    }
    {
        std::wstring pipeW = Utf8ToWide(findStr("personaPipe"));
        bool okPipe = IStartsWithW(pipeW, L"\\\\.\\pipe\\Persona.") && pipeW.size() < 256;
        for (wchar_t c : pipeW) {
            if (c <= L' ' || c == L'"' || c == L'/') okPipe = false;
        }
        if (okPipe) id->personaPipeW = pipeW;
    }
    {
        std::wstring exeW = Utf8ToWide(findStr("personaExe"));
        bool okExe = exeW.size() >= 7 && exeW.size() < 1024 &&
                     ((exeW[1] == L':' && exeW[2] == L'\\') || IStartsWithW(exeW, L"\\\\")) &&
                     IEqualsW(std::wstring_view(exeW).substr(exeW.size() - 4), L".exe");
        for (wchar_t c : exeW) {
            if (c < L' ' || c == L'"') okExe = false;
        }
        if (okExe) {
            id->personaExeW = exeW;
            id->personaExeAcp = WideToAcp(exeW);
        }
    }
    id->hideRemoteSession = findBool("hideRemoteSession", false);
    id->cpuIdentifierW = Utf8ToWide(findStr("cpuIdentifier"));
    {
        std::wstring cngW = Utf8ToWide(findStr("cngKeyPrefix"));
        if (persona::cngname::IsValidCngPrefix(cngW)) {
            id->cngKeyPrefixW = std::move(cngW);
            id->cngLegacyFallback = findBool("cngLegacyFallback", false);
        }
    }

    {
        auto addPreserveRule = [&](const wchar_t* keyW, const char* keyA, const std::string& valUtf8, bool force) {
            if (valUtf8.empty()) return;
            std::wstring valW = Utf8ToWide(valUtf8);
            if (valW.empty()) return;
            id->preserveEnvW.push_back(persona::envmerge::EnvRuleW{ keyW, valW, force });
            std::string valA = WideToAcp(valW);
            if (!valA.empty()) {
                id->preserveEnvA.push_back(persona::envmerge::EnvRuleA{ keyA, std::move(valA), force });
            }
        };

        std::string pProxy = findStr("preserveProxyUrl");
        bool okProxy = pProxy.size() > 17 && pProxy.size() <= 64 && pProxy.rfind("http://127.0.0.1:", 0) == 0;
        for (char c : pProxy) {
            const bool okChar = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                                c == '.' || c == ':' || c == '/' || c == '-';
            if (!okChar) { okProxy = false; break; }
        }
        if (okProxy) {
            const char* portStart = pProxy.c_str() + 17;
            char* portEnd = nullptr;
            unsigned long portVal = std::strtoul(portStart, &portEnd, 10);
            if (portEnd == portStart || *portEnd != '\0' || portVal == 0 || portVal > 65535) okProxy = false;
        }
        if (okProxy) {
            addPreserveRule(L"HTTP_PROXY", "HTTP_PROXY", pProxy, true);
            addPreserveRule(L"HTTPS_PROXY", "HTTPS_PROXY", pProxy, true);
            addPreserveRule(L"ALL_PROXY", "ALL_PROXY", pProxy, true);
            addPreserveRule(L"GLOBAL_AGENT_HTTP_PROXY", "GLOBAL_AGENT_HTTP_PROXY", pProxy, true);
            addPreserveRule(L"npm_config_proxy", "npm_config_proxy", pProxy, true);
            addPreserveRule(L"npm_config_https_proxy", "npm_config_https_proxy", pProxy, true);
            addPreserveRule(L"NODE_USE_ENV_PROXY", "NODE_USE_ENV_PROXY", "1", true);
            std::string pNoProxy = findStr("preserveNoProxy");
            if (!pNoProxy.empty()) {
                addPreserveRule(L"NO_PROXY", "NO_PROXY", pNoProxy, true);
                addPreserveRule(L"GLOBAL_AGENT_NO_PROXY", "GLOBAL_AGENT_NO_PROXY", pNoProxy, true);
            }
        }
        addPreserveRule(L"TZ", "TZ", findStr("preserveTz"), false);
        {
            std::string pLang = findStr("preserveLang");
            addPreserveRule(L"LANG", "LANG", pLang, false);
            addPreserveRule(L"LC_ALL", "LC_ALL", pLang, false);
        }
        addPreserveRule(L"LANGUAGE", "LANGUAGE", findStr("preserveLanguage"), false);
        addPreserveRule(L"CLAUDE_CONFIG_DIR", "CLAUDE_CONFIG_DIR", findStr("preserveClaudeConfigDir"), false);
        addPreserveRule(L"CODEX_HOME", "CODEX_HOME", findStr("preserveCodexHome"), false);
        addPreserveRule(L"AGY_DESKTOP_HOST_DIR", "AGY_DESKTOP_HOST_DIR", findStr("preserveAgyHostDir"), false);
        {
            std::string pTemp = findStr("preserveTempDir");
            addPreserveRule(L"TEMP", "TEMP", pTemp, false);
            addPreserveRule(L"TMP", "TMP", pTemp, false);
        }
    }

    persona::SmbiosFields sf;
    sf.biosVendor = id->biosVendorUtf8;
    sf.biosVersion = id->biosVersionUtf8;
    sf.biosReleaseDate = id->biosReleaseDateUtf8;
    sf.manufacturer = id->manufacturerUtf8;
    sf.model = id->modelUtf8;
    sf.serialNumber = id->serialNumberUtf8;
    std::memcpy(sf.smbiosUuid, id->smbiosUuid, 16);
    sf.boardProduct = id->boardProductUtf8;
    sf.boardSerial = id->boardSerialUtf8;
    sf.cpuVendor = id->cpuVendorUtf8;
    sf.cpuModel = id->cpuModelUtf8;
    id->smbiosRaw = persona::BuildRawSmbios(sf);

    return id;
}

// -----------------------------------------------------------------------------
// Target classification & stack-only normalization for NtQueryValueKey
// -----------------------------------------------------------------------------

enum class RegValTarget {
    None,
    MachineGuid,
    MachineId,
    HwProfileGuid,
    ProcessorNameString,
    VendorIdentifier,
    SystemManufacturer,
    SystemProductName,
    BaseBoardManufacturer,
    BaseBoardProduct,
    BiosVendor,
    BiosVersion,
    BiosReleaseDate,
    CurrentBuild,
    CurrentBuildNumber,
    Ubr,
    DisplayVersion,
    ProductName,
    ProductId,
    InstallDate,
    InstallTime,
    RegisteredOwner,
    ComputerName,
    Hostname,
    NvHostname,
    TzKeyName,
    TzStandardName,
    TzDaylightName,
    TzBias,
    TzActiveTimeBias,
    TzDynamicDstDisabled,
    CpuIdentifier,
    GlassSessionId,
};

RegValTarget ClassifyValueName(std::wstring_view name) {
    if (name.empty()) return RegValTarget::None;
    switch (name.size()) {
        case 3:
            if (IEqualsW(name, L"UBR")) return RegValTarget::Ubr;
            break;
        case 4:
            if (IEqualsW(name, L"Bias")) return RegValTarget::TzBias;
            break;
        case 8:
            if (IEqualsW(name, L"Hostname")) return RegValTarget::Hostname;
            break;
        case 9:
            if (IEqualsW(name, L"MachineId")) return RegValTarget::MachineId;
            if (IEqualsW(name, L"ProductId")) return RegValTarget::ProductId;
            break;
        case 10:
            if (IEqualsW(name, L"BIOSVendor")) return RegValTarget::BiosVendor;
            if (IEqualsW(name, L"Identifier")) return RegValTarget::CpuIdentifier;
            break;
        case 11:
            if (IEqualsW(name, L"MachineGuid")) return RegValTarget::MachineGuid;
            if (IEqualsW(name, L"ProductName")) return RegValTarget::ProductName;
            if (IEqualsW(name, L"InstallDate")) return RegValTarget::InstallDate;
            if (IEqualsW(name, L"InstallTime")) return RegValTarget::InstallTime;
            if (IEqualsW(name, L"NV Hostname")) return RegValTarget::NvHostname;
            if (IEqualsW(name, L"BIOSVersion")) return RegValTarget::BiosVersion;
            break;
        case 12:
            if (IEqualsW(name, L"CurrentBuild")) return RegValTarget::CurrentBuild;
            if (IEqualsW(name, L"ComputerName")) return RegValTarget::ComputerName;
            if (IEqualsW(name, L"StandardName")) return RegValTarget::TzStandardName;
            if (IEqualsW(name, L"DaylightName")) return RegValTarget::TzDaylightName;
            break;
        case 13:
            if (IEqualsW(name, L"HwProfileGuid")) return RegValTarget::HwProfileGuid;
            break;
        case 14:
            if (IEqualsW(name, L"DisplayVersion")) return RegValTarget::DisplayVersion;
            if (IEqualsW(name, L"ActiveTimeBias")) return RegValTarget::TzActiveTimeBias;
            if (IEqualsW(name, L"GlassSessionId")) return RegValTarget::GlassSessionId;
            break;
        case 15:
            if (IEqualsW(name, L"BIOSReleaseDate")) return RegValTarget::BiosReleaseDate;
            if (IEqualsW(name, L"RegisteredOwner")) return RegValTarget::RegisteredOwner;
            if (IEqualsW(name, L"TimeZoneKeyName")) return RegValTarget::TzKeyName;
            break;
        case 16:
            if (IEqualsW(name, L"VendorIdentifier")) return RegValTarget::VendorIdentifier;
            if (IEqualsW(name, L"BaseBoardProduct")) return RegValTarget::BaseBoardProduct;
            break;
        case 17:
            if (IEqualsW(name, L"SystemProductName")) return RegValTarget::SystemProductName;
            break;
        case 18:
            if (IEqualsW(name, L"CurrentBuildNumber")) return RegValTarget::CurrentBuildNumber;
            if (IEqualsW(name, L"SystemManufacturer")) return RegValTarget::SystemManufacturer;
            break;
        case 19:
            if (IEqualsW(name, L"ProcessorNameString")) return RegValTarget::ProcessorNameString;
            break;
        case 21:
            if (IEqualsW(name, L"BaseBoardManufacturer")) return RegValTarget::BaseBoardManufacturer;
            break;
        case 27:
            if (IEqualsW(name, L"DynamicDaylightTimeDisabled")) return RegValTarget::TzDynamicDstDisabled;
            break;
        default:
            break;
    }
    return RegValTarget::None;
}

inline bool IsDigitW(wchar_t c) { return c >= L'0' && c <= L'9'; }

bool GetNormalizedKeyPath(HANDLE keyHandle, wchar_t (&outBuf)[1024], std::wstring_view& outView) {
    if (!g_ntQueryObject || !keyHandle) return false;
    alignas(8) uint8_t objBuf[1024]{};
    ULONG retLen = 0;
    if (CallNocf(g_ntQueryObject, keyHandle, 1UL /*ObjectNameInformation*/, static_cast<PVOID>(objBuf), static_cast<ULONG>(sizeof(objBuf)), &retLen) != STATUS_SUCCESS) return false;
    const auto* oni = reinterpret_cast<const OBJ_NAME_INFO*>(objBuf);
    if (!oni->Name.Buffer || oni->Name.Length == 0) return false;

    std::wstring_view full(oni->Name.Buffer, oni->Name.Length / sizeof(wchar_t));
    constexpr std::wstring_view machPrefix = L"\\REGISTRY\\MACHINE\\";
    if (!IStartsWithW(full, machPrefix)) return false;

    std::wstring_view rest = full.substr(machPrefix.size());

    // Canonicalize SOFTWARE\WOW6432Node\... -> SOFTWARE\...
    constexpr std::wstring_view wowPrefix = L"SOFTWARE\\WOW6432NODE\\";
    if (IStartsWithW(rest, wowPrefix)) {
        constexpr std::wstring_view swHead = L"SOFTWARE\\";
        std::wstring_view tail = rest.substr(wowPrefix.size());
        if (swHead.size() + tail.size() >= sizeof(outBuf) / sizeof(wchar_t)) return false;
        std::memcpy(outBuf, swHead.data(), swHead.size() * sizeof(wchar_t));
        std::memcpy(outBuf + swHead.size(), tail.data(), tail.size() * sizeof(wchar_t));
        outView = std::wstring_view(outBuf, swHead.size() + tail.size());
        return true;
    }

    // Canonicalize SYSTEM\ControlSetNNN\... -> SYSTEM\CurrentControlSet\...
    constexpr std::wstring_view csHead = L"SYSTEM\\CONTROLSET";
    if (rest.size() > csHead.size() + 4 && IStartsWithW(rest, csHead) &&
        IsDigitW(rest[csHead.size()]) && IsDigitW(rest[csHead.size() + 1]) &&
        IsDigitW(rest[csHead.size() + 2]) && rest[csHead.size() + 3] == L'\\') {
        constexpr std::wstring_view ccsHead = L"SYSTEM\\CURRENTCONTROLSET\\";
        std::wstring_view tail = rest.substr(csHead.size() + 4);
        if (ccsHead.size() + tail.size() >= sizeof(outBuf) / sizeof(wchar_t)) return false;
        std::memcpy(outBuf, ccsHead.data(), ccsHead.size() * sizeof(wchar_t));
        std::memcpy(outBuf + ccsHead.size(), tail.data(), tail.size() * sizeof(wchar_t));
        outView = std::wstring_view(outBuf, ccsHead.size() + tail.size());
        return true;
    }

    if (rest.size() >= sizeof(outBuf) / sizeof(wchar_t)) return false;
    std::memcpy(outBuf, rest.data(), rest.size() * sizeof(wchar_t));
    outView = std::wstring_view(outBuf, rest.size());
    return true;
}

LONG WriteSynthRegValue(
    NT_UNICODE_STRING* valueName,
    ULONG infoClass,
    PVOID infoBuf,
    ULONG bufLen,
    PULONG resultLen,
    ULONG regType,
    const void* data,
    ULONG dataLen
) {
    if (bufLen > 0 && infoBuf != nullptr) {
        const uintptr_t addr = reinterpret_cast<uintptr_t>(infoBuf);
        if ((infoClass == 3 || infoClass == 4) && (addr & 7U) != 0) {
            return STATUS_DATATYPE_MISALIGNMENT;
        }
        if (infoClass <= 2 && (addr & 3U) != 0) {
            return STATUS_DATATYPE_MISALIGNMENT;
        }
    }

    if (infoClass == 0 /* KeyValueBasicInformation */) {
        const ULONG hdrFixed = static_cast<ULONG>(offsetof(KV_BASIC_INFO, Name));
        const ULONG nameBytes = valueName ? valueName->Length : 0;
        const ULONG needed = hdrFixed + nameBytes;
        if (resultLen) *resultLen = needed;
        if (!infoBuf || bufLen < hdrFixed) return STATUS_BUFFER_TOO_SMALL;

        std::memset(infoBuf, 0, std::min(bufLen, hdrFixed));
        auto* p = reinterpret_cast<KV_BASIC_INFO*>(infoBuf);
        p->TitleIndex = 0;
        p->Type = regType;
        p->NameLength = nameBytes;

        if (nameBytes > 0 && valueName && valueName->Buffer) {
            ULONG copyName = std::min(nameBytes, bufLen - hdrFixed);
            if (copyName > 0) std::memcpy(p->Name, valueName->Buffer, copyName);
        }
        return (bufLen < needed) ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
    }

    if (infoClass == 2 /* KeyValuePartialInformation */) {
        const ULONG hdr = static_cast<ULONG>(offsetof(KV_PARTIAL_INFO, Data));
        const ULONG needed = hdr + dataLen;
        if (resultLen) *resultLen = needed;
        if (!infoBuf || bufLen < hdr) return STATUS_BUFFER_TOO_SMALL;
        auto* p = reinterpret_cast<KV_PARTIAL_INFO*>(infoBuf);
        p->TitleIndex = 0;
        p->Type = regType;
        p->DataLength = dataLen;
        if (bufLen < needed) {
            ULONG copy = bufLen - hdr;
            if (copy > 0) std::memcpy(p->Data, data, copy);
            return STATUS_BUFFER_OVERFLOW;
        }
        std::memcpy(p->Data, data, dataLen);
        return STATUS_SUCCESS;
    }

    if (infoClass == 4 /* KeyValuePartialInformationAlign64 */) {
        const ULONG hdr = static_cast<ULONG>(offsetof(KV_PARTIAL_INFO_ALIGN64, Data));
        const ULONG needed = hdr + dataLen;
        if (resultLen) *resultLen = needed;
        if (!infoBuf || bufLen < hdr) return STATUS_BUFFER_TOO_SMALL;
        auto* p = reinterpret_cast<KV_PARTIAL_INFO_ALIGN64*>(infoBuf);
        p->Type = regType;
        p->DataLength = dataLen;
        if (bufLen < needed) {
            ULONG copy = bufLen - hdr;
            if (copy > 0) std::memcpy(p->Data, data, copy);
            return STATUS_BUFFER_OVERFLOW;
        }
        std::memcpy(p->Data, data, dataLen);
        return STATUS_SUCCESS;
    }

    if (infoClass == 1 /* KeyValueFullInformation */ || infoClass == 3 /* KeyValueFullInformationAlign64 */) {
        const ULONG hdrFixed = static_cast<ULONG>(offsetof(KV_FULL_INFO, Name)); // 20 bytes
        const ULONG nameBytes = valueName ? valueName->Length : 0;
        const ULONG hdrRaw = hdrFixed + nameBytes;
        const ULONG dataOff = (hdrRaw + 7U) & ~7U; // 8-byte aligned on x64
        const ULONG needed = dataOff + dataLen;
        if (resultLen) *resultLen = needed;
        if (!infoBuf || bufLen < hdrFixed) return STATUS_BUFFER_TOO_SMALL;

        std::memset(infoBuf, 0, std::min(bufLen, dataOff));
        auto* p = reinterpret_cast<KV_FULL_INFO*>(infoBuf);
        p->TitleIndex = 0;
        p->Type = regType;
        p->DataOffset = dataOff;
        p->DataLength = dataLen;
        p->NameLength = nameBytes;

        if (nameBytes > 0 && valueName && valueName->Buffer) {
            ULONG copyName = std::min(nameBytes, bufLen - hdrFixed);
            if (copyName > 0) std::memcpy(p->Name, valueName->Buffer, copyName);
        }

        if (bufLen < needed) {
            if (bufLen > dataOff) {
                ULONG copyData = bufLen - dataOff;
                if (copyData > 0) std::memcpy(reinterpret_cast<uint8_t*>(infoBuf) + dataOff, data, copyData);
            }
            return STATUS_BUFFER_OVERFLOW;
        }
        std::memcpy(reinterpret_cast<uint8_t*>(infoBuf) + dataOff, data, dataLen);
        return STATUS_SUCCESS;
    }

    return STATUS_NOT_IMPLEMENTED;
}

LONG WriteSynthRegSz(NT_UNICODE_STRING* vn, ULONG cls, PVOID buf, ULONG len, PULONG resLen, const std::wstring& s) {
    return WriteSynthRegValue(vn, cls, buf, len, resLen, REG_SZ, s.c_str(), static_cast<ULONG>((s.size() + 1) * sizeof(wchar_t)));
}

LONG WriteSynthRegDword(NT_UNICODE_STRING* vn, ULONG cls, PVOID buf, ULONG len, PULONG resLen, uint32_t v) {
    return WriteSynthRegValue(vn, cls, buf, len, resLen, REG_DWORD, &v, sizeof(v));
}

LONG WriteSynthRegQword(NT_UNICODE_STRING* vn, ULONG cls, PVOID buf, ULONG len, PULONG resLen, uint64_t v) {
    return WriteSynthRegValue(vn, cls, buf, len, resLen, REG_QWORD, &v, sizeof(v));
}

struct ScopedDepth {
    int& d;
    explicit ScopedDepth(int& x) : d(x) { ++d; }
    ~ScopedDepth() { --d; }
};

// -----------------------------------------------------------------------------
// Hooks
// -----------------------------------------------------------------------------

FnNtQueryValueKey Orig_NtQueryValueKey = nullptr;

LONG NTAPI Hook_NtQueryValueKey(
    HANDLE KeyHandle,
    NT_UNICODE_STRING* ValueName,
    ULONG KeyValueInformationClass,
    PVOID KeyValueInformation,
    ULONG Length,
    PULONG ResultLength
) {
    static thread_local int t_depth = 0;
    const SystemIdentity* id = GetIdentity();
    if (!id || t_depth > 0 || !ValueName || !ValueName->Buffer || ValueName->Length == 0 ||
        KeyValueInformationClass > 4) {
        return CallNocf(Orig_NtQueryValueKey, KeyHandle, ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength);
    }

    std::wstring_view vname(ValueName->Buffer, ValueName->Length / sizeof(wchar_t));
    RegValTarget target = ClassifyValueName(vname);
    if (target == RegValTarget::None) {
        return CallNocf(Orig_NtQueryValueKey, KeyHandle, ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength);
    }

    wchar_t pathBuf[1024];
    std::wstring_view keyPath;
    bool gotPath = false;
    {
        ScopedDepth sd(t_depth);
        gotPath = GetNormalizedKeyPath(KeyHandle, pathBuf, keyPath);
    }
    if (!gotPath) {
        return CallNocf(Orig_NtQueryValueKey, KeyHandle, ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength);
    }

    switch (target) {
        case RegValTarget::MachineGuid:
            if (id->spoofIdentity && IEqualsW(keyPath, L"SOFTWARE\\MICROSOFT\\CRYPTOGRAPHY"))
                return WriteSynthRegSz(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->machineGuidW);
            break;
        case RegValTarget::MachineId:
            if (id->spoofIdentity && IEqualsW(keyPath, L"SOFTWARE\\MICROSOFT\\SQMCLIENT"))
                return WriteSynthRegSz(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->machineIdBracedW);
            break;
        case RegValTarget::HwProfileGuid:
            if (id->spoofIdentity && IStartsWithW(keyPath, L"SYSTEM\\CURRENTCONTROLSET\\CONTROL\\IDCONFIGDB\\HARDWARE PROFILES\\"))
                return WriteSynthRegSz(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->hwProfileGuidW);
            break;
        case RegValTarget::ProcessorNameString:
            if (id->spoofIdentity && IStartsWithW(keyPath, L"HARDWARE\\DESCRIPTION\\SYSTEM\\CENTRALPROCESSOR\\"))
                return WriteSynthRegSz(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->cpuModelW);
            break;
        case RegValTarget::VendorIdentifier:
            if (id->spoofIdentity && IStartsWithW(keyPath, L"HARDWARE\\DESCRIPTION\\SYSTEM\\CENTRALPROCESSOR\\"))
                return WriteSynthRegSz(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->cpuVendorW);
            break;
        case RegValTarget::SystemManufacturer:
            if (id->spoofIdentity && IEqualsW(keyPath, L"HARDWARE\\DESCRIPTION\\SYSTEM\\BIOS"))
                return WriteSynthRegSz(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->manufacturerW);
            break;
        case RegValTarget::SystemProductName:
            if (id->spoofIdentity && IEqualsW(keyPath, L"HARDWARE\\DESCRIPTION\\SYSTEM\\BIOS"))
                return WriteSynthRegSz(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->modelW);
            break;
        case RegValTarget::BaseBoardManufacturer:
            if (id->spoofIdentity && IEqualsW(keyPath, L"HARDWARE\\DESCRIPTION\\SYSTEM\\BIOS"))
                return WriteSynthRegSz(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->manufacturerW);
            break;
        case RegValTarget::BaseBoardProduct:
            if (id->spoofIdentity && IEqualsW(keyPath, L"HARDWARE\\DESCRIPTION\\SYSTEM\\BIOS"))
                return WriteSynthRegSz(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->boardProductW);
            break;
        case RegValTarget::BiosVendor:
            if (id->spoofIdentity && IEqualsW(keyPath, L"HARDWARE\\DESCRIPTION\\SYSTEM\\BIOS"))
                return WriteSynthRegSz(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->biosVendorW);
            break;
        case RegValTarget::BiosVersion:
            if (id->spoofIdentity && IEqualsW(keyPath, L"HARDWARE\\DESCRIPTION\\SYSTEM\\BIOS"))
                return WriteSynthRegSz(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->biosVersionW);
            break;
        case RegValTarget::BiosReleaseDate:
            if (id->spoofIdentity && IEqualsW(keyPath, L"HARDWARE\\DESCRIPTION\\SYSTEM\\BIOS"))
                return WriteSynthRegSz(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->biosReleaseDateW);
            break;
        case RegValTarget::CurrentBuild:
        case RegValTarget::CurrentBuildNumber:
            if (id->spoofIdentity && IEqualsW(keyPath, L"SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION"))
                return WriteSynthRegSz(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->winBuildW);
            break;
        case RegValTarget::Ubr:
            if (id->spoofIdentity && IEqualsW(keyPath, L"SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION"))
                return WriteSynthRegDword(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->winUbr);
            break;
        case RegValTarget::DisplayVersion:
            if (id->spoofIdentity && IEqualsW(keyPath, L"SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION"))
                return WriteSynthRegSz(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->winDisplayVersionW);
            break;
        case RegValTarget::ProductName:
            if (id->spoofIdentity && IEqualsW(keyPath, L"SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION"))
                return WriteSynthRegSz(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->winProductNameW);
            break;
        case RegValTarget::ProductId:
            if (id->spoofIdentity && IEqualsW(keyPath, L"SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION"))
                return WriteSynthRegSz(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->winProductIdW);
            break;
        case RegValTarget::InstallDate:
            if (id->spoofIdentity && IEqualsW(keyPath, L"SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION"))
                return WriteSynthRegDword(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->installDateUnix);
            break;
        case RegValTarget::InstallTime:
            if (id->spoofIdentity && IEqualsW(keyPath, L"SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION"))
                return WriteSynthRegQword(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->installTimeFileTime);
            break;
        case RegValTarget::RegisteredOwner:
            if (id->spoofIdentity && IEqualsW(keyPath, L"SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION"))
                return WriteSynthRegSz(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->userNameW);
            break;
        case RegValTarget::ComputerName:
            if (id->spoofIdentity &&
                (IEqualsW(keyPath, L"SYSTEM\\CURRENTCONTROLSET\\CONTROL\\COMPUTERNAME\\COMPUTERNAME") ||
                 IEqualsW(keyPath, L"SYSTEM\\CURRENTCONTROLSET\\CONTROL\\COMPUTERNAME\\ACTIVECOMPUTERNAME")))
                return WriteSynthRegSz(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->netbiosNameW);
            break;
        case RegValTarget::Hostname:
        case RegValTarget::NvHostname:
            if (id->spoofIdentity && IEqualsW(keyPath, L"SYSTEM\\CURRENTCONTROLSET\\SERVICES\\TCPIP\\PARAMETERS"))
                return WriteSynthRegSz(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->computerNameW);
            break;
        case RegValTarget::TzKeyName:
            if (id->spoofTimezone && id->hasValidTz && IEqualsW(keyPath, L"SYSTEM\\CURRENTCONTROLSET\\CONTROL\\TIMEZONEINFORMATION"))
                return WriteSynthRegSz(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->tzKeyNameW);
            break;
        case RegValTarget::TzStandardName:
            if (id->spoofTimezone && id->hasValidTz && IEqualsW(keyPath, L"SYSTEM\\CURRENTCONTROLSET\\CONTROL\\TIMEZONEINFORMATION"))
                return WriteSynthRegSz(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->tzStdNameW);
            break;
        case RegValTarget::TzDaylightName:
            if (id->spoofTimezone && id->hasValidTz && IEqualsW(keyPath, L"SYSTEM\\CURRENTCONTROLSET\\CONTROL\\TIMEZONEINFORMATION"))
                return WriteSynthRegSz(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->tzDltNameW);
            break;
        case RegValTarget::TzBias:
            if (id->spoofTimezone && id->hasValidTz && IEqualsW(keyPath, L"SYSTEM\\CURRENTCONTROLSET\\CONTROL\\TIMEZONEINFORMATION"))
                return WriteSynthRegDword(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, static_cast<uint32_t>(id->dtzi.Bias));
            break;
        case RegValTarget::TzActiveTimeBias:
            if (id->spoofTimezone && id->hasValidTz && IEqualsW(keyPath, L"SYSTEM\\CURRENTCONTROLSET\\CONTROL\\TIMEZONEINFORMATION")) {
                LONG activeBias = 0;
                ComputeTimeZoneIdNow(id, activeBias);
                return WriteSynthRegDword(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, static_cast<uint32_t>(activeBias));
            }
            break;
        case RegValTarget::TzDynamicDstDisabled:
            if (id->spoofTimezone && id->hasValidTz && IEqualsW(keyPath, L"SYSTEM\\CURRENTCONTROLSET\\CONTROL\\TIMEZONEINFORMATION"))
                return WriteSynthRegDword(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, 0U);
            break;
        case RegValTarget::CpuIdentifier:
            // HARDWARE\DESCRIPTION\System\CentralProcessor\N\Identifier — keeps registry, PROCESSOR_IDENTIFIER and
            // ProcessorNameString consistent. The prefix excludes HARDWARE\DESCRIPTION\System\Identifier.
            if (id->spoofIdentity && !id->cpuIdentifierW.empty() &&
                IStartsWithW(keyPath, L"HARDWARE\\DESCRIPTION\\SYSTEM\\CENTRALPROCESSOR\\"))
                return WriteSynthRegSz(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength, id->cpuIdentifierW);
            break;
        case RegValTarget::GlassSessionId:
            // Chromium base::win::IsCurrentSessionRemote(): session != GlassSessionId → "remote".
            if (id->hideRemoteSession && IEqualsW(keyPath, L"SYSTEM\\CURRENTCONTROLSET\\CONTROL\\TERMINAL SERVER")) {
                DWORD sessionId = 0;
                if (ProcessIdToSessionId(GetCurrentProcessId(), &sessionId))
                    return WriteSynthRegDword(ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength,
                                              static_cast<uint32_t>(sessionId));
            }
            break;
        case RegValTarget::None:
            break;
    }

    return CallNocf(Orig_NtQueryValueKey, KeyHandle, ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength);
}

// ---- Computer name & hostname ----

using FnGetComputerNameW = BOOL(WINAPI*)(LPWSTR, LPDWORD);
using FnGetComputerNameA = BOOL(WINAPI*)(LPSTR, LPDWORD);
using FnGetComputerNameExW = BOOL(WINAPI*)(COMPUTER_NAME_FORMAT, LPWSTR, LPDWORD);
using FnGetComputerNameExA = BOOL(WINAPI*)(COMPUTER_NAME_FORMAT, LPSTR, LPDWORD);
using FnGethostname = int(WSAAPI*)(char*, int);
using FnGetHostNameW = int(WSAAPI*)(PWSTR, int);

FnGetComputerNameW   Orig_GetComputerNameW   = nullptr;
FnGetComputerNameA   Orig_GetComputerNameA   = nullptr;
FnGetComputerNameExW Orig_GetComputerNameExW = nullptr;
FnGetComputerNameExA Orig_GetComputerNameExA = nullptr;
FnGethostname        Orig_gethostname        = nullptr;
FnGetHostNameW       Orig_GetHostNameW       = nullptr;

BOOL CopyStringOutW(const std::wstring& src, LPWSTR dst, LPDWORD sizeInOut, DWORD tooSmallErr) {
    if (!sizeInOut) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD neededWithNull = static_cast<DWORD>(src.size() + 1);
    if (!dst || *sizeInOut < neededWithNull) {
        *sizeInOut = neededWithNull;
        SetLastError(tooSmallErr);
        return FALSE;
    }
    std::memcpy(dst, src.c_str(), neededWithNull * sizeof(wchar_t));
    *sizeInOut = static_cast<DWORD>(src.size());
    return TRUE;
}

BOOL CopyStringOutA(const std::string& src, LPSTR dst, LPDWORD sizeInOut, DWORD tooSmallErr) {
    if (!sizeInOut) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD neededWithNull = static_cast<DWORD>(src.size() + 1);
    if (!dst || *sizeInOut < neededWithNull) {
        *sizeInOut = neededWithNull;
        SetLastError(tooSmallErr);
        return FALSE;
    }
    std::memcpy(dst, src.c_str(), neededWithNull);
    *sizeInOut = static_cast<DWORD>(src.size());
    return TRUE;
}

BOOL WINAPI Hook_GetComputerNameW(LPWSTR lpBuffer, LPDWORD nSize) {
    const auto* id = GetIdentity();
    if (!id || !id->spoofIdentity) return CallNocf(Orig_GetComputerNameW, lpBuffer, nSize);
    return CopyStringOutW(id->netbiosNameW, lpBuffer, nSize, ERROR_BUFFER_OVERFLOW);
}

BOOL WINAPI Hook_GetComputerNameA(LPSTR lpBuffer, LPDWORD nSize) {
    const auto* id = GetIdentity();
    if (!id || !id->spoofIdentity) return CallNocf(Orig_GetComputerNameA, lpBuffer, nSize);
    return CopyStringOutA(id->netbiosNameAcp, lpBuffer, nSize, ERROR_BUFFER_OVERFLOW);
}

BOOL WINAPI Hook_GetComputerNameExW(COMPUTER_NAME_FORMAT NameType, LPWSTR lpBuffer, LPDWORD nSize) {
    const auto* id = GetIdentity();
    if (!id || !id->spoofIdentity) return CallNocf(Orig_GetComputerNameExW, NameType, lpBuffer, nSize);

    unsigned fmt = static_cast<unsigned>(NameType);
    if (fmt == ComputerNameDnsDomain || fmt == ComputerNamePhysicalDnsDomain) {
        static const std::wstring* const kEmptyW = new std::wstring();
        return CopyStringOutW(*kEmptyW, lpBuffer, nSize, ERROR_MORE_DATA);
    }
    if (fmt == ComputerNameNetBIOS || fmt == ComputerNamePhysicalNetBIOS) {
        return CopyStringOutW(id->netbiosNameW, lpBuffer, nSize, ERROR_MORE_DATA);
    }
    if (fmt < static_cast<unsigned>(ComputerNameMax)) {
        return CopyStringOutW(id->computerNameW, lpBuffer, nSize, ERROR_MORE_DATA);
    }
    return CallNocf(Orig_GetComputerNameExW, NameType, lpBuffer, nSize);
}

BOOL WINAPI Hook_GetComputerNameExA(COMPUTER_NAME_FORMAT NameType, LPSTR lpBuffer, LPDWORD nSize) {
    const auto* id = GetIdentity();
    if (!id || !id->spoofIdentity) return CallNocf(Orig_GetComputerNameExA, NameType, lpBuffer, nSize);

    unsigned fmt = static_cast<unsigned>(NameType);
    if (fmt == ComputerNameDnsDomain || fmt == ComputerNamePhysicalDnsDomain) {
        static const std::string* const kEmptyA = new std::string();
        return CopyStringOutA(*kEmptyA, lpBuffer, nSize, ERROR_MORE_DATA);
    }
    if (fmt == ComputerNameNetBIOS || fmt == ComputerNamePhysicalNetBIOS) {
        return CopyStringOutA(id->netbiosNameAcp, lpBuffer, nSize, ERROR_MORE_DATA);
    }
    if (fmt < static_cast<unsigned>(ComputerNameMax)) {
        return CopyStringOutA(id->computerNameAcp, lpBuffer, nSize, ERROR_MORE_DATA);
    }
    return CallNocf(Orig_GetComputerNameExA, NameType, lpBuffer, nSize);
}

int WSAAPI Hook_gethostname(char* name, int namelen) {
    const auto* id = GetIdentity();
    if (!id || !id->spoofIdentity) return CallNocf(Orig_gethostname, name, namelen);
    if (!name || namelen < static_cast<int>(id->computerNameAcp.size() + 1)) {
        WSASetLastError(WSAEFAULT);
        return SOCKET_ERROR;
    }
    std::memcpy(name, id->computerNameAcp.c_str(), id->computerNameAcp.size() + 1);
    return 0;
}

int WSAAPI Hook_GetHostNameW(PWSTR name, int namelen) {
    const auto* id = GetIdentity();
    if (!id || !id->spoofIdentity) return CallNocf(Orig_GetHostNameW, name, namelen);
    if (!name || namelen < static_cast<int>(id->computerNameW.size() + 1)) {
        WSASetLastError(WSAEFAULT);
        return SOCKET_ERROR;
    }
    std::memcpy(name, id->computerNameW.c_str(), (id->computerNameW.size() + 1) * sizeof(wchar_t));
    return 0;
}

// ---- Username ----

using FnGetUserNameW = BOOL(WINAPI*)(LPWSTR, LPDWORD);
using FnGetUserNameA = BOOL(WINAPI*)(LPSTR, LPDWORD);
using FnGetUserNameExW = BOOLEAN(SEC_ENTRY*)(EXTENDED_NAME_FORMAT, LPWSTR, PULONG);
using FnGetUserNameExA = BOOLEAN(SEC_ENTRY*)(EXTENDED_NAME_FORMAT, LPSTR, PULONG);

FnGetUserNameW   Orig_GetUserNameW   = nullptr;
FnGetUserNameA   Orig_GetUserNameA   = nullptr;
FnGetUserNameExW Orig_GetUserNameExW = nullptr;
FnGetUserNameExA Orig_GetUserNameExA = nullptr;

BOOL WINAPI Hook_GetUserNameW(LPWSTR lpBuffer, LPDWORD pcbBuffer) {
    const auto* id = GetIdentity();
    if (!id || !id->spoofIdentity) return CallNocf(Orig_GetUserNameW, lpBuffer, pcbBuffer);
    if (!pcbBuffer) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD needed = static_cast<DWORD>(id->userNameW.size() + 1);
    if (!lpBuffer || *pcbBuffer < needed) {
        *pcbBuffer = needed;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    std::memcpy(lpBuffer, id->userNameW.c_str(), needed * sizeof(wchar_t));
    *pcbBuffer = needed; // GetUserName includes null terminator in *pcbBuffer
    return TRUE;
}

BOOL WINAPI Hook_GetUserNameA(LPSTR lpBuffer, LPDWORD pcbBuffer) {
    const auto* id = GetIdentity();
    if (!id || !id->spoofIdentity) return CallNocf(Orig_GetUserNameA, lpBuffer, pcbBuffer);
    if (!pcbBuffer) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD needed = static_cast<DWORD>(id->userNameAcp.size() + 1);
    if (!lpBuffer || *pcbBuffer < needed) {
        *pcbBuffer = needed;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    std::memcpy(lpBuffer, id->userNameAcp.c_str(), needed);
    *pcbBuffer = needed;
    return TRUE;
}

BOOLEAN SEC_ENTRY Hook_GetUserNameExW(EXTENDED_NAME_FORMAT NameFormat, LPWSTR lpNameBuffer, PULONG nSize) {
    const auto* id = GetIdentity();
    if (!id || !id->spoofIdentity) return CallNocf(Orig_GetUserNameExW, NameFormat, lpNameBuffer, nSize);
    if (NameFormat == NameSamCompatible) {
        return CopyStringOutW(id->samUserW, lpNameBuffer, nSize, ERROR_MORE_DATA) ? TRUE : FALSE;
    }
    if (NameFormat == NameDisplay || NameFormat == NameGivenName) {
        return CopyStringOutW(id->userNameW, lpNameBuffer, nSize, ERROR_MORE_DATA) ? TRUE : FALSE;
    }
    // Local workgroup machine: domain-only formats are unmapped (never leak real AD/Entra identity).
    SetLastError(ERROR_NONE_MAPPED);
    return FALSE;
}

BOOLEAN SEC_ENTRY Hook_GetUserNameExA(EXTENDED_NAME_FORMAT NameFormat, LPSTR lpNameBuffer, PULONG nSize) {
    const auto* id = GetIdentity();
    if (!id || !id->spoofIdentity) return CallNocf(Orig_GetUserNameExA, NameFormat, lpNameBuffer, nSize);
    if (NameFormat == NameSamCompatible) {
        return CopyStringOutA(id->samUserAcp, lpNameBuffer, nSize, ERROR_MORE_DATA) ? TRUE : FALSE;
    }
    if (NameFormat == NameDisplay || NameFormat == NameGivenName) {
        return CopyStringOutA(id->userNameAcp, lpNameBuffer, nSize, ERROR_MORE_DATA) ? TRUE : FALSE;
    }
    SetLastError(ERROR_NONE_MAPPED);
    return FALSE;
}

// ---- Memory ----

using FnGlobalMemoryStatusEx = BOOL(WINAPI*)(LPMEMORYSTATUSEX);
using FnGetPhysicallyInstalledSystemMemory = BOOL(WINAPI*)(PULONGLONG);

FnGlobalMemoryStatusEx               Orig_GlobalMemoryStatusEx               = nullptr;
FnGetPhysicallyInstalledSystemMemory Orig_GetPhysicallyInstalledSystemMemory = nullptr;

BOOL WINAPI Hook_GlobalMemoryStatusEx(LPMEMORYSTATUSEX lpBuffer) {
    if (!CallNocf(Orig_GlobalMemoryStatusEx, lpBuffer)) return FALSE;
    const auto* id = GetIdentity();
    if (!id || !id->spoofIdentity || !lpBuffer) return TRUE;
    const uint64_t origTotal = lpBuffer->ullTotalPhys;
    const uint64_t fakeTotal = static_cast<uint64_t>(id->memoryGb) * 1024ULL * 1024ULL * 1024ULL;
    double ratio = (origTotal > 0) ? (static_cast<double>(fakeTotal) / static_cast<double>(origTotal)) : 1.0;
    if (ratio <= 0.0) ratio = 1.0;

    uint64_t availRatio = (origTotal > 0)
        ? static_cast<uint64_t>((static_cast<double>(lpBuffer->ullAvailPhys) / static_cast<double>(origTotal)) * static_cast<double>(fakeTotal))
        : (fakeTotal / 2);
    if (availRatio > fakeTotal) availRatio = fakeTotal;

    uint64_t scaledTotalPf = static_cast<uint64_t>(static_cast<double>(lpBuffer->ullTotalPageFile) * ratio);
    if (scaledTotalPf < fakeTotal) scaledTotalPf = fakeTotal;
    uint64_t scaledAvailPf = static_cast<uint64_t>(static_cast<double>(lpBuffer->ullAvailPageFile) * ratio);
    if (scaledAvailPf > scaledTotalPf) scaledAvailPf = scaledTotalPf;

    lpBuffer->ullTotalPhys = fakeTotal;
    lpBuffer->ullAvailPhys = availRatio;
    lpBuffer->ullTotalPageFile = scaledTotalPf;
    lpBuffer->ullAvailPageFile = scaledAvailPf;
    return TRUE;
}

BOOL WINAPI Hook_GetPhysicallyInstalledSystemMemory(PULONGLONG TotalMemoryInKilobytes) {
    const auto* id = GetIdentity();
    if (!id || !id->spoofIdentity) return CallNocf(Orig_GetPhysicallyInstalledSystemMemory, TotalMemoryInKilobytes);
    if (!TotalMemoryInKilobytes) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *TotalMemoryInKilobytes = static_cast<uint64_t>(id->memoryGb) * 1024ULL * 1024ULL;
    return TRUE;
}

// ---- MAC Address ----

using FnGetAdaptersAddresses = ULONG(WINAPI*)(ULONG, ULONG, PVOID, PIP_ADAPTER_ADDRESSES, PULONG);
using FnGetAdaptersInfo = ULONG(WINAPI*)(PIP_ADAPTER_INFO, PULONG);

FnGetAdaptersAddresses Orig_GetAdaptersAddresses = nullptr;
FnGetAdaptersInfo      Orig_GetAdaptersInfo      = nullptr;

inline void WriteAdapterMac(const SystemIdentity* id, uint32_t ifIndex, uint32_t primaryIndex, uint8_t dst[6]) {
    std::memcpy(dst, id->macBytes, 6);
    if (ifIndex != primaryIndex) {
        uint8_t tag = static_cast<uint8_t>(((ifIndex * 37U) & 0xFEU) | 0x01U);
        dst[5] ^= tag;
    }
}

ULONG WINAPI Hook_GetAdaptersAddresses(
    ULONG Family, ULONG Flags, PVOID Reserved,
    PIP_ADAPTER_ADDRESSES AdapterAddresses, PULONG SizePointer
) {
    ULONG ret = CallNocf(Orig_GetAdaptersAddresses, Family, Flags, Reserved, AdapterAddresses, SizePointer);
    const auto* id = GetIdentity();
    if (ret == ERROR_SUCCESS && AdapterAddresses && id && id->spoofIdentity && id->hasMac) {
        uint32_t primaryIdx = UINT32_MAX;
        for (auto* cur = AdapterAddresses; cur != nullptr; cur = cur->Next) {
            if (cur->IfType != IF_TYPE_SOFTWARE_LOOPBACK && cur->PhysicalAddressLength == 6) {
                if (cur->IfIndex < primaryIdx) primaryIdx = cur->IfIndex;
            }
        }
        for (auto* cur = AdapterAddresses; cur != nullptr; cur = cur->Next) {
            if (cur->IfType != IF_TYPE_SOFTWARE_LOOPBACK && cur->PhysicalAddressLength == 6) {
                WriteAdapterMac(id, cur->IfIndex, primaryIdx, cur->PhysicalAddress);
            }
        }
    }
    return ret;
}

ULONG WINAPI Hook_GetAdaptersInfo(PIP_ADAPTER_INFO AdapterInfo, PULONG SizePointer) {
    ULONG ret = CallNocf(Orig_GetAdaptersInfo, AdapterInfo, SizePointer);
    const auto* id = GetIdentity();
    if (ret == ERROR_SUCCESS && AdapterInfo && id && id->spoofIdentity && id->hasMac) {
        uint32_t primaryIdx = UINT32_MAX;
        for (auto* cur = AdapterInfo; cur != nullptr; cur = cur->Next) {
            if (cur->Type != MIB_IF_TYPE_LOOPBACK && cur->AddressLength == 6) {
                if (static_cast<uint32_t>(cur->Index) < primaryIdx) primaryIdx = static_cast<uint32_t>(cur->Index);
            }
        }
        for (auto* cur = AdapterInfo; cur != nullptr; cur = cur->Next) {
            if (cur->Type != MIB_IF_TYPE_LOOPBACK && cur->AddressLength == 6) {
                WriteAdapterMac(id, static_cast<uint32_t>(cur->Index), primaryIdx, cur->Address);
            }
        }
    }
    return ret;
}

// ---- SMBIOS ----

using FnGetSystemFirmwareTable = UINT(WINAPI*)(DWORD, DWORD, PVOID, DWORD);
FnGetSystemFirmwareTable Orig_GetSystemFirmwareTable = nullptr;

UINT WINAPI Hook_GetSystemFirmwareTable(
    DWORD FirmwareTableProviderSignature,
    DWORD FirmwareTableID,
    PVOID pFirmwareTableBuffer,
    DWORD BufferSize
) {
    const auto* id = GetIdentity();
    if (id && id->spoofIdentity && FirmwareTableProviderSignature == 0x52534D42U /* 'RSMB' */ && FirmwareTableID == 0 && !id->smbiosRaw.empty()) {
        const UINT needed = static_cast<UINT>(id->smbiosRaw.size());
        if (!pFirmwareTableBuffer || BufferSize < needed) {
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
            return needed;
        }
        std::memcpy(pFirmwareTableBuffer, id->smbiosRaw.data(), needed);
        return needed;
    }
    return CallNocf(Orig_GetSystemFirmwareTable, FirmwareTableProviderSignature, FirmwareTableID, pFirmwareTableBuffer, BufferSize);
}

// ---- TimeZone & Geo ----

using FnGetDynamicTimeZoneInformation = DWORD(WINAPI*)(PDYNAMIC_TIME_ZONE_INFORMATION);
using FnGetTimeZoneInformation = DWORD(WINAPI*)(LPTIME_ZONE_INFORMATION);
using FnGetTimeZoneInformationForYear = BOOL(WINAPI*)(USHORT, PDYNAMIC_TIME_ZONE_INFORMATION, LPTIME_ZONE_INFORMATION);
using FnSystemTimeToTzSpecificLocalTime = BOOL(WINAPI*)(const TIME_ZONE_INFORMATION*, const SYSTEMTIME*, LPSYSTEMTIME);
using FnTzSpecificLocalTimeToSystemTime = BOOL(WINAPI*)(const TIME_ZONE_INFORMATION*, const SYSTEMTIME*, LPSYSTEMTIME);
using FnSystemTimeToTzSpecificLocalTimeEx = BOOL(WINAPI*)(const DYNAMIC_TIME_ZONE_INFORMATION*, const SYSTEMTIME*, LPSYSTEMTIME);
using FnTzSpecificLocalTimeToSystemTimeEx = BOOL(WINAPI*)(const DYNAMIC_TIME_ZONE_INFORMATION*, const SYSTEMTIME*, LPSYSTEMTIME);
using FnGetLocalTime = VOID(WINAPI*)(LPSYSTEMTIME);
using FnFileTimeToLocalFileTime = BOOL(WINAPI*)(const FILETIME*, LPFILETIME);
using FnLocalFileTimeToFileTime = BOOL(WINAPI*)(const FILETIME*, LPFILETIME);
using FnGetUserGeoID = GEOID(WINAPI*)(GEOCLASS);
using FnGetGeoInfoW = int(WINAPI*)(GEOID, GEOTYPE, LPWSTR, int, LANGID);
using FnGetUserDefaultGeoName = int(WINAPI*)(LPWSTR, int);

FnGetDynamicTimeZoneInformation       Orig_GetDynamicTimeZoneInformation       = nullptr;
FnGetTimeZoneInformation              Orig_GetTimeZoneInformation              = nullptr;
FnGetTimeZoneInformationForYear       Orig_GetTimeZoneInformationForYear       = nullptr;
FnSystemTimeToTzSpecificLocalTime     Orig_SystemTimeToTzSpecificLocalTime     = nullptr;
FnTzSpecificLocalTimeToSystemTime     Orig_TzSpecificLocalTimeToSystemTime     = nullptr;
FnSystemTimeToTzSpecificLocalTimeEx   Orig_SystemTimeToTzSpecificLocalTimeEx   = nullptr;
FnTzSpecificLocalTimeToSystemTimeEx   Orig_TzSpecificLocalTimeToSystemTimeEx   = nullptr;
FnGetLocalTime                        Orig_GetLocalTime                        = nullptr;
FnFileTimeToLocalFileTime             Orig_FileTimeToLocalFileTime             = nullptr;
FnLocalFileTimeToFileTime             Orig_LocalFileTimeToFileTime             = nullptr;
FnGetUserGeoID                        Orig_GetUserGeoID_KB                     = nullptr;
FnGetUserGeoID                        Orig_GetUserGeoID_K32                    = nullptr;
FnGetGeoInfoW                         Orig_GetGeoInfoW_KB                      = nullptr;
FnGetGeoInfoW                         Orig_GetGeoInfoW_K32                     = nullptr;
FnGetUserDefaultGeoName               Orig_GetUserDefaultGeoName_KB            = nullptr;
FnGetUserDefaultGeoName               Orig_GetUserDefaultGeoName_K32           = nullptr;

thread_local int t_tzDepth = 0;

DWORD WINAPI Hook_GetDynamicTimeZoneInformation(PDYNAMIC_TIME_ZONE_INFORMATION pTimeZoneInformation) {
    const auto* id = GetIdentity();
    if (!pTimeZoneInformation || !id || !id->spoofTimezone || !id->hasValidTz) {
        return CallNocf(Orig_GetDynamicTimeZoneInformation, pTimeZoneInformation);
    }
    *pTimeZoneInformation = id->dtzi;
    LONG activeBias = 0;
    return ComputeTimeZoneIdNow(id, activeBias);
}

DWORD WINAPI Hook_GetTimeZoneInformation(LPTIME_ZONE_INFORMATION lpTimeZoneInformation) {
    const auto* id = GetIdentity();
    if (!lpTimeZoneInformation || !id || !id->spoofTimezone || !id->hasValidTz) {
        return CallNocf(Orig_GetTimeZoneInformation, lpTimeZoneInformation);
    }
    *lpTimeZoneInformation = id->tzi;
    LONG activeBias = 0;
    return ComputeTimeZoneIdNow(id, activeBias);
}

BOOL WINAPI Hook_GetTimeZoneInformationForYear(
    USHORT wYear,
    PDYNAMIC_TIME_ZONE_INFORMATION pdtzi,
    LPTIME_ZONE_INFORMATION ptzi
) {
    const auto* id = GetIdentity();
    if (t_tzDepth == 0 && pdtzi == nullptr && id && id->spoofTimezone && id->hasValidTz) {
        ScopedDepth sd(t_tzDepth);
        DYNAMIC_TIME_ZONE_INFORMATION copy = id->dtzi;
        return CallNocf(Orig_GetTimeZoneInformationForYear, wYear, &copy, ptzi);
    }
    return CallNocf(Orig_GetTimeZoneInformationForYear, wYear, pdtzi, ptzi);
}

BOOL WINAPI Hook_SystemTimeToTzSpecificLocalTime(
    const TIME_ZONE_INFORMATION* lpTimeZoneInformation,
    const SYSTEMTIME* lpUniversalTime,
    LPSYSTEMTIME lpLocalTime
) {
    const auto* id = GetIdentity();
    if (t_tzDepth == 0 && lpTimeZoneInformation == nullptr && id && id->spoofTimezone && id->hasValidTz) {
        ScopedDepth sd(t_tzDepth);
        return CallNocf(Orig_SystemTimeToTzSpecificLocalTime, &id->tzi, lpUniversalTime, lpLocalTime);
    }
    return CallNocf(Orig_SystemTimeToTzSpecificLocalTime, lpTimeZoneInformation, lpUniversalTime, lpLocalTime);
}

BOOL WINAPI Hook_TzSpecificLocalTimeToSystemTime(
    const TIME_ZONE_INFORMATION* lpTimeZoneInformation,
    const SYSTEMTIME* lpLocalTime,
    LPSYSTEMTIME lpUniversalTime
) {
    const auto* id = GetIdentity();
    if (t_tzDepth == 0 && lpTimeZoneInformation == nullptr && id && id->spoofTimezone && id->hasValidTz) {
        ScopedDepth sd(t_tzDepth);
        return CallNocf(Orig_TzSpecificLocalTimeToSystemTime, &id->tzi, lpLocalTime, lpUniversalTime);
    }
    return CallNocf(Orig_TzSpecificLocalTimeToSystemTime, lpTimeZoneInformation, lpLocalTime, lpUniversalTime);
}

BOOL WINAPI Hook_SystemTimeToTzSpecificLocalTimeEx(
    const DYNAMIC_TIME_ZONE_INFORMATION* lpTimeZoneInformation,
    const SYSTEMTIME* lpUniversalTime,
    LPSYSTEMTIME lpLocalTime
) {
    const auto* id = GetIdentity();
    if (t_tzDepth == 0 && lpTimeZoneInformation == nullptr && id && id->spoofTimezone && id->hasValidTz) {
        ScopedDepth sd(t_tzDepth);
        return CallNocf(Orig_SystemTimeToTzSpecificLocalTimeEx, &id->dtzi, lpUniversalTime, lpLocalTime);
    }
    return CallNocf(Orig_SystemTimeToTzSpecificLocalTimeEx, lpTimeZoneInformation, lpUniversalTime, lpLocalTime);
}

BOOL WINAPI Hook_TzSpecificLocalTimeToSystemTimeEx(
    const DYNAMIC_TIME_ZONE_INFORMATION* lpTimeZoneInformation,
    const SYSTEMTIME* lpLocalTime,
    LPSYSTEMTIME lpUniversalTime
) {
    const auto* id = GetIdentity();
    if (t_tzDepth == 0 && lpTimeZoneInformation == nullptr && id && id->spoofTimezone && id->hasValidTz) {
        ScopedDepth sd(t_tzDepth);
        return CallNocf(Orig_TzSpecificLocalTimeToSystemTimeEx, &id->dtzi, lpLocalTime, lpUniversalTime);
    }
    return CallNocf(Orig_TzSpecificLocalTimeToSystemTimeEx, lpTimeZoneInformation, lpLocalTime, lpUniversalTime);
}

VOID WINAPI Hook_GetLocalTime(LPSYSTEMTIME lpSystemTime) {
    const auto* id = GetIdentity();
    if (t_tzDepth == 0 && lpSystemTime && id && id->spoofTimezone && id->hasValidTz) {
        ScopedDepth sd(t_tzDepth);
        SYSTEMTIME utc{};
        GetSystemTime(&utc);
        if (Orig_SystemTimeToTzSpecificLocalTimeEx &&
            CallNocf(Orig_SystemTimeToTzSpecificLocalTimeEx, &id->dtzi, &utc, lpSystemTime)) {
            return;
        }
        if (Orig_SystemTimeToTzSpecificLocalTime &&
            CallNocf(Orig_SystemTimeToTzSpecificLocalTime, &id->tzi, &utc, lpSystemTime)) {
            return;
        }
        FILETIME ft{};
        if (SystemTimeToFileTime(&utc, &ft)) {
            LONG activeBias = 0;
            ComputeTimeZoneIdNow(id, activeBias);
            ULARGE_INTEGER uli{};
            uli.LowPart = ft.dwLowDateTime;
            uli.HighPart = ft.dwHighDateTime;
            int64_t local100ns = static_cast<int64_t>(uli.QuadPart) - static_cast<int64_t>(activeBias) * 600000000LL;
            if (local100ns >= 0) {
                uli.QuadPart = static_cast<uint64_t>(local100ns);
                ft.dwLowDateTime = uli.LowPart;
                ft.dwHighDateTime = uli.HighPart;
                if (FileTimeToSystemTime(&ft, lpSystemTime)) return;
            }
        }
    }
    CallNocf(Orig_GetLocalTime, lpSystemTime);
}

BOOL WINAPI Hook_FileTimeToLocalFileTime(const FILETIME* lpFileTime, LPFILETIME lpLocalFileTime) {
    const auto* id = GetIdentity();
    if (lpFileTime && lpLocalFileTime && id && id->spoofTimezone && id->hasValidTz) {
        LONG activeBias = 0;
        ComputeTimeZoneIdNow(id, activeBias);
        ULARGE_INTEGER uli{};
        uli.LowPart = lpFileTime->dwLowDateTime;
        uli.HighPart = lpFileTime->dwHighDateTime;
        int64_t local = static_cast<int64_t>(uli.QuadPart) - static_cast<int64_t>(activeBias) * 600000000LL;
        if (local < 0) local = 0;
        uli.QuadPart = static_cast<uint64_t>(local);
        lpLocalFileTime->dwLowDateTime = uli.LowPart;
        lpLocalFileTime->dwHighDateTime = uli.HighPart;
        return TRUE;
    }
    return CallNocf(Orig_FileTimeToLocalFileTime, lpFileTime, lpLocalFileTime);
}

BOOL WINAPI Hook_LocalFileTimeToFileTime(const FILETIME* lpLocalFileTime, LPFILETIME lpFileTime) {
    const auto* id = GetIdentity();
    if (lpLocalFileTime && lpFileTime && id && id->spoofTimezone && id->hasValidTz) {
        LONG activeBias = 0;
        ComputeTimeZoneIdNow(id, activeBias);
        ULARGE_INTEGER uli{};
        uli.LowPart = lpLocalFileTime->dwLowDateTime;
        uli.HighPart = lpLocalFileTime->dwHighDateTime;
        int64_t utc = static_cast<int64_t>(uli.QuadPart) + static_cast<int64_t>(activeBias) * 600000000LL;
        if (utc < 0) utc = 0;
        uli.QuadPart = static_cast<uint64_t>(utc);
        lpFileTime->dwLowDateTime = uli.LowPart;
        lpFileTime->dwHighDateTime = uli.HighPart;
        return TRUE;
    }
    return CallNocf(Orig_LocalFileTimeToFileTime, lpLocalFileTime, lpFileTime);
}

GEOID HandleGetUserGeoID(GEOCLASS GeoClass, FnGetUserGeoID orig) {
    const auto* id = GetIdentity();
    if (GeoClass == GEOCLASS_NATION && id && id->spoofTimezone && id->hasValidTz && !id->geoIso2W.empty()) {
        return id->effectiveGeoId;
    }
    return CallNocf(orig, GeoClass);
}

GEOID WINAPI Hook_GetUserGeoID_KB(GEOCLASS GeoClass) {
    return HandleGetUserGeoID(GeoClass, Orig_GetUserGeoID_KB);
}

GEOID WINAPI Hook_GetUserGeoID_K32(GEOCLASS GeoClass) {
    return HandleGetUserGeoID(GeoClass, Orig_GetUserGeoID_K32);
}

int HandleGetGeoInfoW(GEOID Location, GEOTYPE GeoType, LPWSTR lpGeoData, int cchData, LANGID LangId, FnGetGeoInfoW orig) {
    const auto* id = GetIdentity();
    if (GeoType == GEO_ISO2 && id && id->spoofTimezone && id->hasValidTz &&
        !id->geoIso2W.empty() && Location == id->effectiveGeoId) {
        if (id->geoIso2W == L"001") {
            SetLastError(ERROR_INVALID_PARAMETER);
            return 0;
        }
        int needed = static_cast<int>(id->geoIso2W.size() + 1);
        if (cchData == 0) return needed;
        if (!lpGeoData || cchData < needed) {
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        std::memcpy(lpGeoData, id->geoIso2W.c_str(), static_cast<size_t>(needed) * sizeof(wchar_t));
        return needed;
    }
    return CallNocf(orig, Location, GeoType, lpGeoData, cchData, LangId);
}

int WINAPI Hook_GetGeoInfoW_KB(GEOID Location, GEOTYPE GeoType, LPWSTR lpGeoData, int cchData, LANGID LangId) {
    return HandleGetGeoInfoW(Location, GeoType, lpGeoData, cchData, LangId, Orig_GetGeoInfoW_KB);
}

int WINAPI Hook_GetGeoInfoW_K32(GEOID Location, GEOTYPE GeoType, LPWSTR lpGeoData, int cchData, LANGID LangId) {
    return HandleGetGeoInfoW(Location, GeoType, lpGeoData, cchData, LangId, Orig_GetGeoInfoW_K32);
}

int HandleGetUserDefaultGeoName(LPWSTR geoName, int geoNameCount, FnGetUserDefaultGeoName orig) {
    const auto* id = GetIdentity();
    if (id && id->spoofTimezone && id->hasValidTz && !id->geoIso2W.empty()) {
        int needed = static_cast<int>(id->geoIso2W.size() + 1);
        if (geoNameCount == 0) return needed;
        if (!geoName || geoNameCount < needed) {
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        std::memcpy(geoName, id->geoIso2W.c_str(), static_cast<size_t>(needed) * sizeof(wchar_t));
        return needed;
    }
    return CallNocf(orig, geoName, geoNameCount);
}

int WINAPI Hook_GetUserDefaultGeoName_KB(LPWSTR geoName, int geoNameCount) {
    return HandleGetUserDefaultGeoName(geoName, geoNameCount, Orig_GetUserDefaultGeoName_KB);
}

int WINAPI Hook_GetUserDefaultGeoName_K32(LPWSTR geoName, int geoNameCount) {
    return HandleGetUserDefaultGeoName(geoName, geoNameCount, Orig_GetUserDefaultGeoName_K32);
}

// ---- Locale & UI Languages ----

using FnGetUserPreferredUILanguages = BOOL(WINAPI*)(DWORD, PULONG, PZZWSTR, PULONG);
using FnGetSystemPreferredUILanguages = BOOL(WINAPI*)(DWORD, PULONG, PZZWSTR, PULONG);
using FnGetThreadPreferredUILanguages = BOOL(WINAPI*)(DWORD, PULONG, PZZWSTR, PULONG);
using FnGetUserDefaultLocaleName = int(WINAPI*)(LPWSTR, int);
using FnGetSystemDefaultLocaleName = int(WINAPI*)(LPWSTR, int);
using FnGetUserDefaultUILanguage = LANGID(WINAPI*)();
using FnGetSystemDefaultUILanguage = LANGID(WINAPI*)();
using FnGetUserDefaultLCID = LCID(WINAPI*)();
using FnGetSystemDefaultLCID = LCID(WINAPI*)();

FnGetUserPreferredUILanguages   Orig_GetUserPreferredUILanguages   = nullptr;
FnGetSystemPreferredUILanguages Orig_GetSystemPreferredUILanguages = nullptr;
FnGetThreadPreferredUILanguages Orig_GetThreadPreferredUILanguages = nullptr;
FnGetUserDefaultLocaleName      Orig_GetUserDefaultLocaleName      = nullptr;
FnGetSystemDefaultLocaleName    Orig_GetSystemDefaultLocaleName    = nullptr;
FnGetUserDefaultUILanguage      Orig_GetUserDefaultUILanguage      = nullptr;
FnGetSystemDefaultUILanguage    Orig_GetSystemDefaultUILanguage    = nullptr;
FnGetUserDefaultLCID            Orig_GetUserDefaultLCID            = nullptr;
FnGetSystemDefaultLCID          Orig_GetSystemDefaultLCID          = nullptr;

BOOL WriteMuiPreferredLanguages(
    const SystemIdentity* id,
    DWORD dwFlags,
    PULONG pulNumLanguages,
    PZZWSTR pwszLanguagesBuffer,
    PULONG pcchLanguagesBuffer
) {
    if (!pulNumLanguages || !pcchLanguagesBuffer) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    const bool useId = (dwFlags & MUI_LANGUAGE_ID) != 0;
    const auto& buf = useId ? id->muiLangIdMultiW : id->muiLangNameMultiW;
    const ULONG count = useId ? id->muiLangIdCount : id->muiLangNameCount;
    const ULONG totalChars = static_cast<ULONG>(buf.size());

    if (pwszLanguagesBuffer == nullptr) {
        if (*pcchLanguagesBuffer != 0) {
            SetLastError(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        *pulNumLanguages = count;
        *pcchLanguagesBuffer = totalChars;
        return TRUE;
    }
    if (*pcchLanguagesBuffer < totalChars) {
        *pulNumLanguages = count;
        *pcchLanguagesBuffer = totalChars;
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    std::memcpy(pwszLanguagesBuffer, buf.data(), totalChars * sizeof(wchar_t));
    *pulNumLanguages = count;
    *pcchLanguagesBuffer = totalChars;
    return TRUE;
}

BOOL WINAPI Hook_GetUserPreferredUILanguages(
    DWORD dwFlags, PULONG pulNumLanguages, PZZWSTR pwszLanguagesBuffer, PULONG pcchLanguagesBuffer
) {
    const auto* id = GetIdentity();
    if (id && id->spoofLocale) {
        return WriteMuiPreferredLanguages(id, dwFlags, pulNumLanguages, pwszLanguagesBuffer, pcchLanguagesBuffer);
    }
    return CallNocf(Orig_GetUserPreferredUILanguages, dwFlags, pulNumLanguages, pwszLanguagesBuffer, pcchLanguagesBuffer);
}

BOOL WINAPI Hook_GetSystemPreferredUILanguages(
    DWORD dwFlags, PULONG pulNumLanguages, PZZWSTR pwszLanguagesBuffer, PULONG pcchLanguagesBuffer
) {
    const auto* id = GetIdentity();
    if (id && id->spoofLocale) {
        return WriteMuiPreferredLanguages(id, dwFlags, pulNumLanguages, pwszLanguagesBuffer, pcchLanguagesBuffer);
    }
    return CallNocf(Orig_GetSystemPreferredUILanguages, dwFlags, pulNumLanguages, pwszLanguagesBuffer, pcchLanguagesBuffer);
}

BOOL WINAPI Hook_GetThreadPreferredUILanguages(
    DWORD dwFlags, PULONG pulNumLanguages, PZZWSTR pwszLanguagesBuffer, PULONG pcchLanguagesBuffer
) {
    const auto* id = GetIdentity();
    if (id && id->spoofLocale) {
        return WriteMuiPreferredLanguages(id, dwFlags, pulNumLanguages, pwszLanguagesBuffer, pcchLanguagesBuffer);
    }
    return CallNocf(Orig_GetThreadPreferredUILanguages, dwFlags, pulNumLanguages, pwszLanguagesBuffer, pcchLanguagesBuffer);
}

int WriteLocaleNameOut(const std::wstring& src, LPWSTR lpLocaleName, int cchLocaleName) {
    if (cchLocaleName < 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    const int needed = static_cast<int>(src.size() + 1);
    if (cchLocaleName == 0) return needed;
    if (!lpLocaleName || cchLocaleName < needed) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    std::memcpy(lpLocaleName, src.c_str(), static_cast<size_t>(needed) * sizeof(wchar_t));
    return needed;
}

int WINAPI Hook_GetUserDefaultLocaleName(LPWSTR lpLocaleName, int cchLocaleName) {
    const auto* id = GetIdentity();
    if (id && id->spoofLocale) {
        return WriteLocaleNameOut(id->localeNameW, lpLocaleName, cchLocaleName);
    }
    return CallNocf(Orig_GetUserDefaultLocaleName, lpLocaleName, cchLocaleName);
}

int WINAPI Hook_GetSystemDefaultLocaleName(LPWSTR lpLocaleName, int cchLocaleName) {
    const auto* id = GetIdentity();
    if (id && id->spoofLocale) {
        return WriteLocaleNameOut(id->localeNameW, lpLocaleName, cchLocaleName);
    }
    return CallNocf(Orig_GetSystemDefaultLocaleName, lpLocaleName, cchLocaleName);
}

LANGID WINAPI Hook_GetUserDefaultUILanguage() {
    const auto* id = GetIdentity();
    if (id && id->spoofLocale) return id->localeLangId;
    return CallNocf(Orig_GetUserDefaultUILanguage);
}

LANGID WINAPI Hook_GetSystemDefaultUILanguage() {
    const auto* id = GetIdentity();
    if (id && id->spoofLocale) return id->localeLangId;
    return CallNocf(Orig_GetSystemDefaultUILanguage);
}

LCID WINAPI Hook_GetUserDefaultLCID() {
    const auto* id = GetIdentity();
    if (id && id->spoofLocale) return id->localeLcid;
    return CallNocf(Orig_GetUserDefaultLCID);
}

LCID WINAPI Hook_GetSystemDefaultLCID() {
    const auto* id = GetIdentity();
    if (id && id->spoofLocale) return id->localeLcid;
    return CallNocf(Orig_GetSystemDefaultLCID);
}

// ---- Local DNS leak block ----

bool IsAllowedDnsNameW(const wchar_t* name) {
    if (!name || name[0] == L'\0') return true;
    std::wstring s(name);
    if (!s.empty() && s.back() == L'.') s.pop_back();
    if (s.empty()) return true;

    if (IEqualsW(s, L"localhost") || IEqualsW(s, L"ip6-localhost") ||
        IEqualsW(s, L"loopback") || IEqualsW(s, L"1.0.0.127.in-addr.arpa")) {
        return true;
    }
    constexpr std::wstring_view dotLocalhost = L".localhost";
    if (s.size() > dotLocalhost.size() &&
        IEqualsW(std::wstring_view(s).substr(s.size() - dotLocalhost.size()), dotLocalhost)) {
        return true;
    }

    if (s.size() >= 2 && s.front() == L'[' && s.back() == L']') {
        s = s.substr(1, s.size() - 2);
    }
    size_t pct = s.find(L'%');
    if (pct != std::wstring::npos) s.resize(pct);

    IN_ADDR v4{};
    if (InetPtonW(AF_INET, s.c_str(), &v4) == 1) return true;
    IN6_ADDR v6{};
    if (InetPtonW(AF_INET6, s.c_str(), &v6) == 1) return true;
    return false;
}

bool IsAllowedDnsNameA(const char* name) {
    if (!name || name[0] == '\0') return true;
    std::string s = ToLowerAscii(name);
    if (!s.empty() && s.back() == '.') s.pop_back();
    if (s.empty()) return true;

    if (s == "localhost" || s == "ip6-localhost" || s == "loopback" || s == "1.0.0.127.in-addr.arpa") {
        return true;
    }
    constexpr std::string_view dotLocalhost = ".localhost";
    if (s.size() > dotLocalhost.size() &&
        std::string_view(s).substr(s.size() - dotLocalhost.size()) == dotLocalhost) {
        return true;
    }

    if (s.size() >= 2 && s.front() == '[' && s.back() == ']') {
        s = s.substr(1, s.size() - 2);
    }
    size_t pct = s.find('%');
    if (pct != std::string::npos) s.resize(pct);

    IN_ADDR v4{};
    if (inet_pton(AF_INET, s.c_str(), &v4) == 1) return true;
    IN6_ADDR v6{};
    if (inet_pton(AF_INET6, s.c_str(), &v6) == 1) return true;
    return false;
}

// ---- Proxied DNS: authenticated GET /_persona_dns on Persona's local proxy ----
//
// Strict DNS used to fail every non-literal name in the gated processes. Claude Desktop's built-in
// browser runs an SSRF/reachability dns.lookup inside claude.exe before it navigates, so it could not
// open anything. Now such a name is resolved by Persona's local proxy (DoH through the profile's
// upstream, never the OS resolver) and the original API is called again with the IPv4 literal +
// AI_NUMERICHOST: ws2_32 builds the result with its own allocator, so FreeAddrInfo*/FreeAddrInfoEx*
// and overlapped GetAddrInfoEx* semantics stay native. Any failure → WSAHOST_NOT_FOUND (fail-closed).
// Raw DnsQuery* APIs stay fail-closed: record-level queries cannot be answered from an A lookup.

// > 0 while this thread runs the original API with a numeric literal: nested calls (ws2_32 may route
// getaddrinfo → GetAddrInfoW internally, through our detour) pass straight through.
thread_local int t_dnsDepth = 0;
// > 0 while this thread talks to the local proxy: a nested name lookup (e.g. from a Winsock LSP) is
// never proxied again and never handed to the OS resolver — it fails closed.
thread_local int t_dnsProxyDepth = 0;

constexpr size_t kMaxDnsHostChars = 253;
constexpr size_t kMaxDnsRawChars = 1024;
constexpr DWORD kDnsProxyConnectTimeoutMs = 4500;
constexpr DWORD kDnsProxyRecvTimeoutMs = 12000;
// ADDRINFOEX hints flagged AI_EXTENDED may be a larger ADDRINFOEX2..6 owned by the caller; copying the
// base struct would make ws2_32 read past our copy, so such requests are not retried (fail-closed).
constexpr unsigned kAiExtendedFlag = 0x80000000U;
// Strip AI_ADDRCONFIG (0x0400) | AI_FQDN (0x20000) when retrying with AI_NUMERICHOST so ws2_32 never
// rejects numeric retries (e.g. ::ffff:a.b.c.d without IPv6 route or reverse FQDN lookup).
constexpr int kStripNumericRetryFlags = 0x00000400 | 0x00020000;

bool IsAsciiSpace(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

bool EndsWithAscii(std::string_view s, std::string_view suffix) {
    return s.size() >= suffix.size() && s.substr(s.size() - suffix.size()) == suffix;
}

bool IsLocalOnlyDnsHost(std::string_view h) {
    if (h.find('.') == std::string_view::npos) return true;   // single-label hostname (wpad, real hostname, etc.)
    return h == "localhost" ||
           EndsWithAscii(h, ".localhost") ||
           EndsWithAscii(h, ".local") ||
           EndsWithAscii(h, ".internal") ||
           EndsWithAscii(h, ".lan") ||
           EndsWithAscii(h, ".home.arpa") ||
           EndsWithAscii(h, ".localdomain");
}

// Lowercase LDH host for the proxy query: [a-z0-9.-], 1..253 chars, labels ≤ 63, no "..", no leading or
// trailing '-' / '.', and not a single-label or local-only suffix. Surrounding ASCII whitespace and one
// trailing root dot are dropped. out must hold kMaxDnsHostChars + 1 chars.
bool SanitizeDnsHost(const char* raw, char* out) {
    if (!raw || !out) return false;
    const size_t rawLen = strnlen(raw, kMaxDnsRawChars);
    if (rawLen >= kMaxDnsRawChars) return false;
    size_t b = 0;
    size_t e = rawLen;
    while (b < e && IsAsciiSpace(raw[b])) ++b;
    while (e > b && IsAsciiSpace(raw[e - 1])) --e;
    if (e > b && raw[e - 1] == '.') --e;
    const size_t n = e - b;
    if (n == 0 || n > kMaxDnsHostChars) return false;
    size_t label = 0;
    for (size_t i = 0; i < n; ++i) {
        char c = raw[b + i];
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        const bool ldh = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.';
        if (!ldh) return false;
        if (c == '.') {
            if (label == 0) return false;   // leading '.' or ".."
            label = 0;
        } else if (++label > 63) {
            return false;
        }
        out[i] = c;
    }
    out[n] = '\0';
    if (out[0] == '-' || out[n - 1] == '-' || out[n - 1] == '.') return false;
    return !IsLocalOnlyDnsHost(std::string_view(out, n));
}

// Length of the HTTP head including the blank line, or 0 while it is incomplete.
size_t HttpHeadLength(const char* buf, size_t len) {
    for (size_t i = 0; i + 3 < len; ++i) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') return i + 4;
    }
    return 0;
}

// Content-Length of a complete head: -1 when absent, -2 when present but invalid / > 64 KiB.
long long HttpContentLength(const char* head, size_t headLen) {
    static const char kName[] = "\r\ncontent-length:";
    constexpr size_t kNameLen = sizeof(kName) - 1;
    for (size_t i = 0; i + kNameLen <= headLen; ++i) {
        size_t k = 0;
        while (k < kNameLen && std::tolower(static_cast<unsigned char>(head[i + k])) == kName[k]) ++k;
        if (k != kNameLen) continue;
        size_t p = i + kNameLen;
        while (p < headLen && (head[p] == ' ' || head[p] == '\t')) ++p;
        long long v = 0;
        bool any = false;
        while (p < headLen && head[p] >= '0' && head[p] <= '9') {
            v = v * 10 + (head[p] - '0');
            if (v > 65536) return -2;
            any = true;
            ++p;
        }
        return any ? v : -2;
    }
    return -1;
}

// "HTTP/1.x 200 …\r\n…\r\n\r\n<IPv4>[\r\n…]" → outIp. The body's first line (≤ 45 chars) must be a
// dotted-quad IPv4 literal; anything else (non-200, truncated body, IPv6, garbage) → false.
bool ParseDnsProxyResponse(const char* resp, size_t len, char outIp[64]) {
    outIp[0] = '\0';
    if (len < 13) return false;
    if (std::memcmp(resp, "HTTP/1.1 200", 12) != 0 && std::memcmp(resp, "HTTP/1.0 200", 12) != 0) return false;
    if (resp[12] != ' ' && resp[12] != '\r') return false;
    const size_t headLen = HttpHeadLength(resp, len);
    if (headLen == 0) return false;
    size_t bodyEnd = len;
    const long long cl = HttpContentLength(resp, headLen);
    if (cl == -2) return false;
    if (cl >= 0) {
        if (static_cast<unsigned long long>(cl) > static_cast<unsigned long long>(len - headLen)) return false;
        bodyEnd = headLen + static_cast<size_t>(cl);
    }
    size_t p = headLen;
    while (p < bodyEnd && (resp[p] == '\r' || resp[p] == '\n' || resp[p] == ' ' || resp[p] == '\t')) ++p;
    size_t q = p;
    while (q < bodyEnd && resp[q] != '\r' && resp[q] != '\n') ++q;
    while (q > p && (resp[q - 1] == ' ' || resp[q - 1] == '\t')) --q;
    const size_t n = q - p;
    if (n == 0 || n > 45) return false;
    char ip[46];
    std::memcpy(ip, resp + p, n);
    ip[n] = '\0';
    IN_ADDR v4{};
    if (inet_pton(AF_INET, ip, &v4) != 1) return false;
    std::memcpy(outIp, ip, n + 1);
    return true;
}

// Resolves hostRaw (ASCII) to an IPv4 literal through 127.0.0.1:<dnsProxyPort>/_persona_dns.
// Uses only socket/connect/send/recv on a raw sockaddr_in (connect is not hooked; no name lookups), so
// it cannot recurse into the getaddrinfo detours. Winsock is already initialized here: we are only
// reached from getaddrinfo-family calls, which themselves require WSAStartup.
bool ResolveHostViaLocalProxy(const SystemIdentity* id, const char* hostRaw, char outIp[64]) {
    if (!outIp) return false;
    outIp[0] = '\0';
    if (!id || id->dnsProxyPort == 0 || id->dnsProxyPort > 65535 || id->dnsProxyTokenA.empty()) return false;
    if (t_dnsProxyDepth > 0) return false;
    char host[kMaxDnsHostChars + 1];
    if (!SanitizeDnsHost(hostRaw, host)) return false;

    char req[640];
    const int reqLen = std::snprintf(req, sizeof(req),
        "GET /_persona_dns?host=%s HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Persona-Dns-Token: %s\r\nConnection: close\r\n\r\n",
        host, id->dnsProxyTokenA.c_str());
    if (reqLen <= 0 || reqLen >= static_cast<int>(sizeof(req))) return false;

    ScopedDepth guard(t_dnsProxyDepth);
    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) return false;

    const DWORD sndTimeoutMs = kDnsProxyConnectTimeoutMs;
    const DWORD rcvTimeoutMs = kDnsProxyRecvTimeoutMs;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&rcvTimeoutMs), static_cast<int>(sizeof(rcvTimeoutMs)));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&sndTimeoutMs), static_cast<int>(sizeof(sndTimeoutMs)));
    const BOOL noDelay = TRUE;
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&noDelay), static_cast<int>(sizeof(noDelay)));

    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(static_cast<u_short>(id->dnsProxyPort));
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    char resp[1024];
    size_t got = 0;
    bool ok = connect(sock, reinterpret_cast<const sockaddr*>(&sa), static_cast<int>(sizeof(sa))) == 0;
    for (int sent = 0; ok && sent < reqLen;) {
        const int r = send(sock, req + sent, reqLen - sent, 0);
        if (r <= 0) ok = false;
        else sent += r;
    }
    // Read until EOF (Connection: close) or until Content-Length bytes of body arrived. A full buffer
    // without either, an error or the 4.5 s timeout → no answer.
    bool complete = false;
    while (ok && got < sizeof(resp)) {
        const int r = recv(sock, resp + got, static_cast<int>(sizeof(resp) - got), 0);
        if (r == 0) { complete = true; break; }
        if (r < 0) { ok = false; break; }
        got += static_cast<size_t>(r);
        const size_t headLen = HttpHeadLength(resp, got);
        if (headLen != 0) {
            const long long cl = HttpContentLength(resp, headLen);
            if (cl >= 0 && static_cast<unsigned long long>(got - headLen) >= static_cast<unsigned long long>(cl)) {
                complete = true;
                break;
            }
        }
    }
    closesocket(sock);
    if (!ok || !complete) return false;
    return ParseDnsProxyResponse(resp, got, outIp);
}

// Wide host → ASCII host. Pure ASCII is narrowed as is; anything else goes through IdnToAscii resolved
// at runtime (kernel32, else normaliz.dll via GetModuleHandleW/LoadLibraryW — no normaliz.lib import).
bool WideHostToAscii(const wchar_t* w, std::string& out) {
    out.clear();
    if (!w || w[0] == L'\0') return false;
    const size_t len = wcsnlen(w, kMaxDnsRawChars);
    if (len >= kMaxDnsRawChars) return false;
    bool ascii = true;
    for (size_t i = 0; i < len; ++i) {
        if (static_cast<uint32_t>(w[i]) >= 0x80U) { ascii = false; break; }
    }
    if (ascii) {
        out.reserve(len);
        for (size_t i = 0; i < len; ++i) out.push_back(static_cast<char>(w[i]));
        return true;
    }
    const persona::authurl::detail::FnIdnToAscii idn = persona::authurl::detail::ResolveIdnToAscii();
    if (!idn) return false;
    wchar_t buf[512];
    const int n = CallNocf(idn, 0UL, w, static_cast<int>(len), static_cast<LPWSTR>(buf),
                           static_cast<int>(sizeof(buf) / sizeof(buf[0])));
    if (n <= 0 || n > static_cast<int>(sizeof(buf) / sizeof(buf[0]))) return false;
    out.reserve(static_cast<size_t>(n));
    for (int i = 0; i < n; ++i) {
        const uint32_t c = static_cast<uint32_t>(buf[i]);
        if (c == 0 || c >= 0x80U) { out.clear(); return false; }
        out.push_back(static_cast<char>(c));
    }
    return true;
}

// ANSI (CP_ACP) host → ASCII host; non-ASCII names are widened and IDNA-encoded like the W APIs.
bool AnsiHostToAscii(const char* a, std::string& out) {
    out.clear();
    if (!a || a[0] == '\0') return false;
    const size_t len = strnlen(a, kMaxDnsRawChars);
    if (len >= kMaxDnsRawChars) return false;
    bool ascii = true;
    for (size_t i = 0; i < len; ++i) {
        if (static_cast<unsigned char>(a[i]) >= 0x80U) { ascii = false; break; }
    }
    if (ascii) {
        out.assign(a, len);
        return true;
    }
    wchar_t w[kMaxDnsRawChars];
    const int n = MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, a, static_cast<int>(len), w,
                                      static_cast<int>(kMaxDnsRawChars - 1));
    if (n <= 0) return false;
    w[n] = L'\0';
    return WideHostToAscii(w, out);
}

// Family of the numeric retry: AF_INET (no hints, AF_UNSPEC, AF_INET), or AF_INET6 when the caller
// accepts IPv4-mapped answers (AI_V4MAPPED). 0 → an IPv4 answer cannot serve it (pure AF_INET6, other).
int ProxiedDnsFamily(bool haveHints, int family, int flags) {
    if (!haveHints || family == AF_UNSPEC || family == AF_INET) return AF_INET;
    if (family == AF_INET6 && (flags & AI_V4MAPPED) != 0) return AF_INET6;
    return 0;
}

// Proxy lookup + literal for the retry: "a.b.c.d", or "::ffff:a.b.c.d" for AF_INET6 (an IPv6 literal is
// always parsed numerically under AF_INET6, independent of how ws2_32 treats AI_V4MAPPED for literals).
bool ProxiedDnsLiteral(const SystemIdentity* id, const std::string& asciiHost, int family, char lit[64]) {
    char ip[64];
    if (!ResolveHostViaLocalProxy(id, asciiHost.c_str(), ip)) return false;
    const int n = (family == AF_INET6) ? std::snprintf(lit, 64, "::ffff:%s", ip) : std::snprintf(lit, 64, "%s", ip);
    return n > 0 && n < 64;
}

void AsciiLiteralToWide(const char* lit, wchar_t out[64]) {
    size_t i = 0;
    for (; i < 63 && lit[i] != '\0'; ++i) out[i] = static_cast<wchar_t>(static_cast<unsigned char>(lit[i]));
    out[i] = L'\0';
}

// Name + hints of a GetAddrInfoEx* retry. Synchronous calls keep it on the stack; overlapped calls keep
// it on the process heap, freed unless ws2_32 returned WSA_IO_PENDING (it may read hints until it
// completes; the block, < 300 bytes, then stays allocated).
struct ProxiedExCtxW { wchar_t name[64]; ADDRINFOEXW hints; };
struct ProxiedExCtxA { char name[64]; ADDRINFOEXA hints; };

using FnGetaddrinfo = INT(WSAAPI*)(PCSTR, PCSTR, const ADDRINFOA*, PADDRINFOA*);
using FnGetAddrInfoW = INT(WSAAPI*)(PCWSTR, PCWSTR, const ADDRINFOW*, PADDRINFOW*);
using FnGetAddrInfoExW = INT(WSAAPI*)(PCWSTR, PCWSTR, DWORD, LPGUID, const ADDRINFOEXW*, PADDRINFOEXW*, timeval*, LPOVERLAPPED, LPLOOKUPSERVICE_COMPLETION_ROUTINE, LPHANDLE);
using FnGetAddrInfoExA = INT(WSAAPI*)(PCSTR, PCSTR, DWORD, LPGUID, const ADDRINFOEXA*, PADDRINFOEXA*, timeval*, LPOVERLAPPED, LPLOOKUPSERVICE_COMPLETION_ROUTINE, LPHANDLE);
using FnDnsQueryW = DNS_STATUS(WINAPI*)(PCWSTR, WORD, DWORD, PVOID, PDNS_RECORD*, PVOID*);
using FnDnsQueryA = DNS_STATUS(WINAPI*)(PCSTR, WORD, DWORD, PVOID, PDNS_RECORD*, PVOID*);
using FnDnsQueryUTF8 = DNS_STATUS(WINAPI*)(PCSTR, WORD, DWORD, PVOID, PDNS_RECORD*, PVOID*);
using FnDnsQueryEx = DNS_STATUS(WINAPI*)(PDNS_QUERY_REQUEST, PDNS_QUERY_RESULT, PDNS_QUERY_CANCEL);

FnGetaddrinfo    Orig_getaddrinfo    = nullptr;
FnGetAddrInfoW   Orig_GetAddrInfoW   = nullptr;
FnGetAddrInfoExW Orig_GetAddrInfoExW = nullptr;
FnGetAddrInfoExA Orig_GetAddrInfoExA = nullptr;
FnDnsQueryW      Orig_DnsQuery_W     = nullptr;
FnDnsQueryA      Orig_DnsQuery_A     = nullptr;
FnDnsQueryUTF8   Orig_DnsQuery_UTF8  = nullptr;
FnDnsQueryEx     Orig_DnsQueryEx     = nullptr;

INT WSAAPI Hook_getaddrinfo(
    PCSTR pNodeName, PCSTR pServiceName, const ADDRINFOA* pHints, PADDRINFOA* ppResult
) {
    if (t_dnsDepth > 0) return CallNocf(Orig_getaddrinfo, pNodeName, pServiceName, pHints, ppResult);
    const auto* id = GetIdentity();
    if (id && id->currentProcessBlocksDns && !(pHints && (pHints->ai_flags & AI_NUMERICHOST)) &&
        !IsAllowedDnsNameA(pNodeName)) {
        const int fam = ProxiedDnsFamily(pHints != nullptr, pHints ? pHints->ai_family : AF_UNSPEC, pHints ? pHints->ai_flags : 0);
        std::string host;
        char lit[64];
        if (fam != 0 && AnsiHostToAscii(pNodeName, host) && ProxiedDnsLiteral(id, host, fam, lit)) {
            ADDRINFOA localHints{};
            if (pHints) localHints = *pHints;
            localHints.ai_flags = (localHints.ai_flags & ~kStripNumericRetryFlags) | AI_NUMERICHOST;
            if (localHints.ai_family == AF_UNSPEC) localHints.ai_family = AF_INET;
            DebugLog("DNS proxied (getaddrinfo): %s -> %s", host.c_str(), lit);
            ScopedDepth sd(t_dnsDepth);
            return CallNocf(Orig_getaddrinfo, static_cast<PCSTR>(lit), pServiceName,
                            static_cast<const ADDRINFOA*>(&localHints), ppResult);
        }
        DebugLog("DNS blocked (getaddrinfo): %s", pNodeName ? pNodeName : "");
        if (ppResult) *ppResult = nullptr;
        WSASetLastError(WSAHOST_NOT_FOUND);
        return WSAHOST_NOT_FOUND;
    }
    return CallNocf(Orig_getaddrinfo, pNodeName, pServiceName, pHints, ppResult);
}

INT WSAAPI Hook_GetAddrInfoW(
    PCWSTR pNodeName, PCWSTR pServiceName, const ADDRINFOW* pHints, PADDRINFOW* ppResult
) {
    if (t_dnsDepth > 0) return CallNocf(Orig_GetAddrInfoW, pNodeName, pServiceName, pHints, ppResult);
    const auto* id = GetIdentity();
    if (id && id->currentProcessBlocksDns && !(pHints && (pHints->ai_flags & AI_NUMERICHOST)) &&
        !IsAllowedDnsNameW(pNodeName)) {
        const int fam = ProxiedDnsFamily(pHints != nullptr, pHints ? pHints->ai_family : AF_UNSPEC, pHints ? pHints->ai_flags : 0);
        std::string host;
        char lit[64];
        if (fam != 0 && WideHostToAscii(pNodeName, host) && ProxiedDnsLiteral(id, host, fam, lit)) {
            wchar_t litW[64];
            AsciiLiteralToWide(lit, litW);
            ADDRINFOW localHints{};
            if (pHints) localHints = *pHints;
            localHints.ai_flags = (localHints.ai_flags & ~kStripNumericRetryFlags) | AI_NUMERICHOST;
            if (localHints.ai_family == AF_UNSPEC) localHints.ai_family = AF_INET;
            DebugLog("DNS proxied (GetAddrInfoW): %s -> %s", host.c_str(), lit);
            ScopedDepth sd(t_dnsDepth);
            return CallNocf(Orig_GetAddrInfoW, static_cast<PCWSTR>(litW), pServiceName,
                            static_cast<const ADDRINFOW*>(&localHints), ppResult);
        }
        DebugLog("DNS blocked (GetAddrInfoW): %ls", pNodeName ? pNodeName : L"");
        if (ppResult) *ppResult = nullptr;
        WSASetLastError(WSAHOST_NOT_FOUND);
        return WSAHOST_NOT_FOUND;
    }
    return CallNocf(Orig_GetAddrInfoW, pNodeName, pServiceName, pHints, ppResult);
}

INT WSAAPI Hook_GetAddrInfoExW(
    PCWSTR pName, PCWSTR pServiceName, DWORD dwNameSpace, LPGUID lpNspId,
    const ADDRINFOEXW* hints, PADDRINFOEXW* ppResult, timeval* timeout,
    LPOVERLAPPED lpOverlapped, LPLOOKUPSERVICE_COMPLETION_ROUTINE lpCompletionRoutine, LPHANDLE lpHandle
) {
    if (t_dnsDepth > 0) {
        return CallNocf(Orig_GetAddrInfoExW, pName, pServiceName, dwNameSpace, lpNspId,
                        hints, ppResult, timeout, lpOverlapped, lpCompletionRoutine, lpHandle);
    }
    const auto* id = GetIdentity();
    if (id && id->currentProcessBlocksDns && !(hints && (hints->ai_flags & AI_NUMERICHOST)) &&
        !IsAllowedDnsNameW(pName)) {
        const bool extended = hints && (static_cast<unsigned>(hints->ai_flags) & kAiExtendedFlag) != 0;
        const int fam = extended ? 0 : ProxiedDnsFamily(hints != nullptr, hints ? hints->ai_family : AF_UNSPEC, hints ? hints->ai_flags : 0);
        std::string host;
        char lit[64];
        if (fam != 0 && WideHostToAscii(pName, host) && ProxiedDnsLiteral(id, host, fam, lit)) {
            ProxiedExCtxW stackCtx{};
            ProxiedExCtxW* ctx = &stackCtx;
            if (lpOverlapped) {
                ctx = static_cast<ProxiedExCtxW*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(ProxiedExCtxW)));
            }
            if (ctx) {
                AsciiLiteralToWide(lit, ctx->name);
                if (hints) ctx->hints = *hints;
                ctx->hints.ai_flags = (ctx->hints.ai_flags & ~kStripNumericRetryFlags) | AI_NUMERICHOST;
                if (ctx->hints.ai_family == AF_UNSPEC) ctx->hints.ai_family = AF_INET;
                DebugLog("DNS proxied (GetAddrInfoExW%s): %s -> %s", lpOverlapped ? ", overlapped" : "", host.c_str(), lit);
                INT rc = WSAHOST_NOT_FOUND;
                {
                    ScopedDepth sd(t_dnsDepth);
                    rc = CallNocf(Orig_GetAddrInfoExW, static_cast<PCWSTR>(ctx->name), pServiceName, dwNameSpace, lpNspId,
                                  static_cast<const ADDRINFOEXW*>(&ctx->hints), ppResult, timeout,
                                  lpOverlapped, lpCompletionRoutine, lpHandle);
                }
                if (ctx != &stackCtx && rc != WSA_IO_PENDING) {
                    const int err = WSAGetLastError();
                    HeapFree(GetProcessHeap(), 0, ctx);
                    WSASetLastError(err);
                }
                return rc;
            }
        }
        DebugLog("DNS blocked (GetAddrInfoExW): %ls", pName ? pName : L"");
        if (ppResult) *ppResult = nullptr;
        WSASetLastError(WSAHOST_NOT_FOUND);
        return WSAHOST_NOT_FOUND;
    }
    return CallNocf(Orig_GetAddrInfoExW, pName, pServiceName, dwNameSpace, lpNspId,
                    hints, ppResult, timeout, lpOverlapped, lpCompletionRoutine, lpHandle);
}

INT WSAAPI Hook_GetAddrInfoExA(
    PCSTR pName, PCSTR pServiceName, DWORD dwNameSpace, LPGUID lpNspId,
    const ADDRINFOEXA* hints, PADDRINFOEXA* ppResult, timeval* timeout,
    LPOVERLAPPED lpOverlapped, LPLOOKUPSERVICE_COMPLETION_ROUTINE lpCompletionRoutine, LPHANDLE lpHandle
) {
    if (t_dnsDepth > 0) {
        return CallNocf(Orig_GetAddrInfoExA, pName, pServiceName, dwNameSpace, lpNspId,
                        hints, ppResult, timeout, lpOverlapped, lpCompletionRoutine, lpHandle);
    }
    const auto* id = GetIdentity();
    if (id && id->currentProcessBlocksDns && !(hints && (hints->ai_flags & AI_NUMERICHOST)) &&
        !IsAllowedDnsNameA(pName)) {
        const bool extended = hints && (static_cast<unsigned>(hints->ai_flags) & kAiExtendedFlag) != 0;
        const int fam = extended ? 0 : ProxiedDnsFamily(hints != nullptr, hints ? hints->ai_family : AF_UNSPEC, hints ? hints->ai_flags : 0);
        std::string host;
        char lit[64];
        if (fam != 0 && AnsiHostToAscii(pName, host) && ProxiedDnsLiteral(id, host, fam, lit)) {
            ProxiedExCtxA stackCtx{};
            ProxiedExCtxA* ctx = &stackCtx;
            if (lpOverlapped) {
                ctx = static_cast<ProxiedExCtxA*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(ProxiedExCtxA)));
            }
            if (ctx) {
                std::snprintf(ctx->name, sizeof(ctx->name), "%s", lit);
                if (hints) ctx->hints = *hints;
                ctx->hints.ai_flags = (ctx->hints.ai_flags & ~kStripNumericRetryFlags) | AI_NUMERICHOST;
                if (ctx->hints.ai_family == AF_UNSPEC) ctx->hints.ai_family = AF_INET;
                DebugLog("DNS proxied (GetAddrInfoExA%s): %s -> %s", lpOverlapped ? ", overlapped" : "", host.c_str(), lit);
                INT rc = WSAHOST_NOT_FOUND;
                {
                    ScopedDepth sd(t_dnsDepth);
                    rc = CallNocf(Orig_GetAddrInfoExA, static_cast<PCSTR>(ctx->name), pServiceName, dwNameSpace, lpNspId,
                                  static_cast<const ADDRINFOEXA*>(&ctx->hints), ppResult, timeout,
                                  lpOverlapped, lpCompletionRoutine, lpHandle);
                }
                if (ctx != &stackCtx && rc != WSA_IO_PENDING) {
                    const int err = WSAGetLastError();
                    HeapFree(GetProcessHeap(), 0, ctx);
                    WSASetLastError(err);
                }
                return rc;
            }
        }
        DebugLog("DNS blocked (GetAddrInfoExA): %s", pName ? pName : "");
        if (ppResult) *ppResult = nullptr;
        WSASetLastError(WSAHOST_NOT_FOUND);
        return WSAHOST_NOT_FOUND;
    }
    return CallNocf(Orig_GetAddrInfoExA, pName, pServiceName, dwNameSpace, lpNspId,
                    hints, ppResult, timeout, lpOverlapped, lpCompletionRoutine, lpHandle);
}

DNS_STATUS WINAPI Hook_DnsQuery_W(
    PCWSTR pszName, WORD wType, DWORD Options, PVOID pExtra, PDNS_RECORD* ppQueryResults, PVOID* pReserved
) {
    const auto* id = GetIdentity();
    if (id && id->currentProcessBlocksDns && !IsAllowedDnsNameW(pszName)) {
        DebugLog("DNS blocked (DnsQuery_W): %ls", pszName ? pszName : L"");
        if (ppQueryResults) *ppQueryResults = nullptr;
        return DNS_ERROR_RCODE_NAME_ERROR;
    }
    return CallNocf(Orig_DnsQuery_W, pszName, wType, Options, pExtra, ppQueryResults, pReserved);
}

DNS_STATUS WINAPI Hook_DnsQuery_A(
    PCSTR pszName, WORD wType, DWORD Options, PVOID pExtra, PDNS_RECORD* ppQueryResults, PVOID* pReserved
) {
    const auto* id = GetIdentity();
    if (id && id->currentProcessBlocksDns && !IsAllowedDnsNameA(pszName)) {
        DebugLog("DNS blocked (DnsQuery_A): %s", pszName ? pszName : "");
        if (ppQueryResults) *ppQueryResults = nullptr;
        return DNS_ERROR_RCODE_NAME_ERROR;
    }
    return CallNocf(Orig_DnsQuery_A, pszName, wType, Options, pExtra, ppQueryResults, pReserved);
}

DNS_STATUS WINAPI Hook_DnsQuery_UTF8(
    PCSTR pszName, WORD wType, DWORD Options, PVOID pExtra, PDNS_RECORD* ppQueryResults, PVOID* pReserved
) {
    const auto* id = GetIdentity();
    if (id && id->currentProcessBlocksDns && !IsAllowedDnsNameA(pszName)) {
        DebugLog("DNS blocked (DnsQuery_UTF8): %s", pszName ? pszName : "");
        if (ppQueryResults) *ppQueryResults = nullptr;
        return DNS_ERROR_RCODE_NAME_ERROR;
    }
    return CallNocf(Orig_DnsQuery_UTF8, pszName, wType, Options, pExtra, ppQueryResults, pReserved);
}

DNS_STATUS WINAPI Hook_DnsQueryEx(
    PDNS_QUERY_REQUEST pQueryRequest, PDNS_QUERY_RESULT pQueryResults, PDNS_QUERY_CANCEL pCancelHandle
) {
    const auto* id = GetIdentity();
    if (id && id->currentProcessBlocksDns && pQueryRequest && !IsAllowedDnsNameW(pQueryRequest->QueryName)) {
        DebugLog("DNS blocked (DnsQueryEx): %ls", pQueryRequest->QueryName ? pQueryRequest->QueryName : L"");
        if (pQueryResults) {
            pQueryResults->QueryStatus = DNS_ERROR_RCODE_NAME_ERROR;
            pQueryResults->pQueryRecords = nullptr;
        }
        return DNS_ERROR_RCODE_NAME_ERROR;
    }
    return CallNocf(Orig_DnsQueryEx, pQueryRequest, pQueryResults, pCancelHandle);
}

// ---- Child-process propagation ----

using FnCreateProcessW = BOOL(WINAPI*)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
using FnCreateProcessA = BOOL(WINAPI*)(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION);
using FnCreateProcessAsUserW = BOOL(WINAPI*)(HANDLE, LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);

FnCreateProcessW       Orig_CreateProcessW       = nullptr;
FnCreateProcessA       Orig_CreateProcessA       = nullptr;
FnCreateProcessAsUserW Orig_CreateProcessAsUserW = nullptr;

bool IsUnsandboxedNetworkServiceW(LPCWSTR cmdLine) {
    return ContainsWideICase(cmdLine, L"--utility-sub-type=network.mojom.NetworkService") &&
           ContainsWideICase(cmdLine, L"--service-sandbox-type=none");
}

bool IsUnsandboxedNetworkServiceA(LPCSTR cmdLine) {
    return ContainsAsciiICase(cmdLine, "--utility-sub-type=network.mojom.NetworkService") &&
           ContainsAsciiICase(cmdLine, "--service-sandbox-type=none");
}

bool ShouldSkipCommandLineW(LPCWSTR appName, LPCWSTR cmdLine, DWORD flags) {
    if ((flags & 0x00040000U /* CREATE_PROTECTED_PROCESS */) != 0) return true;
    const auto* id = GetIdentity();
    if (id && id->blockLocalDns && IsUnsandboxedNetworkServiceW(cmdLine)) return false;
    if ((flags & CREATE_SUSPENDED) != 0) return true;
    static const wchar_t* const kSkipCmd[] = {
        L"--type=renderer", L"--type=gpu-process", L"--type=utility",
        L"--type=crashpad-handler", L"--type=ppapi", L"--type=zygote",
        L"--type=broker", L"--type=network", L"--type=plugin", L"--type=sandbox-ipc",
        L"conhost.exe", L"openconsole.exe", L"werfault.exe", L"werfaultsecure.exe", L"consent.exe"
    };
    for (const wchar_t* s : kSkipCmd) {
        if (ContainsWideICase(cmdLine, s) || ContainsWideICase(appName, s)) return true;
    }
    return false;
}

bool ShouldSkipCommandLineA(LPCSTR appName, LPCSTR cmdLine, DWORD flags) {
    if ((flags & 0x00040000U /* CREATE_PROTECTED_PROCESS */) != 0) return true;
    const auto* id = GetIdentity();
    if (id && id->blockLocalDns && IsUnsandboxedNetworkServiceA(cmdLine)) return false;
    if ((flags & CREATE_SUSPENDED) != 0) return true;
    static const char* const kSkipCmd[] = {
        "--type=renderer", "--type=gpu-process", "--type=utility",
        "--type=crashpad-handler", "--type=ppapi", "--type=zygote",
        "--type=broker", "--type=network", "--type=plugin", "--type=sandbox-ipc",
        "conhost.exe", "openconsole.exe", "werfault.exe", "werfaultsecure.exe", "consent.exe"
    };
    for (const char* s : kSkipCmd) {
        if (ContainsAsciiICase(cmdLine, s) || ContainsAsciiICase(appName, s)) return true;
    }
    return false;
}

bool IsRestrictedOrAppContainerToken(HANDLE hToken) {
    if (!hToken) return false;
    if (IsTokenRestricted(hToken)) return true;
    DWORD isAppContainer = 0;
    DWORD retLen = 0;
    if (GetTokenInformation(hToken, TokenIsAppContainer, &isAppContainer, sizeof(isAppContainer), &retLen) && isAppContainer != 0) {
        return true;
    }
    return false;
}

uintptr_t FindRemoteModuleBase(HANDLE hProcess, const wchar_t* modulePath) {
    const wchar_t* leaf = std::wcsrchr(modulePath, L'\\');
    leaf = leaf ? (leaf + 1) : modulePath;

    std::vector<HMODULE> mods(512);
    DWORD needed = 0;
    for (int attempt = 0; attempt < 3; ++attempt) {
        DWORD cb = static_cast<DWORD>(mods.size() * sizeof(HMODULE));
        if (!EnumProcessModulesEx(hProcess, mods.data(), cb, &needed, LIST_MODULES_64BIT)) return 0;
        if (needed <= cb) break;
        mods.resize(std::min<size_t>(needed / sizeof(HMODULE) + 64, 4096));
    }

    DWORD count = static_cast<DWORD>(std::min<size_t>(needed / sizeof(HMODULE), mods.size()));
    std::vector<wchar_t> pathBuf(4096);
    for (DWORD i = 0; i < count; ++i) {
        if (GetModuleFileNameExW(hProcess, mods[i], pathBuf.data(), static_cast<DWORD>(pathBuf.size())) > 0) {
            if (_wcsicmp(pathBuf.data(), modulePath) == 0) return reinterpret_cast<uintptr_t>(mods[i]);
            const wchar_t* bleaf = std::wcsrchr(pathBuf.data(), L'\\');
            bleaf = bleaf ? (bleaf + 1) : pathBuf.data();
            if (_wcsicmp(bleaf, leaf) == 0) return reinterpret_cast<uintptr_t>(mods[i]);
        }
    }
    return 0;
}

void TryInjectChild(HANDLE hProcess) {
    const wchar_t* jsonPath = g_jsonPathPtr.load(std::memory_order_acquire);
    if (!hProcess || g_dllPath[0] == 0 || g_initRva == 0) return;

    if (g_isWow64Process2) {
        USHORT procMachine = 0, nativeMachine = 0;
        if (!CallNocf(g_isWow64Process2, hProcess, &procMachine, &nativeMachine)) return;
        if (procMachine != IMAGE_FILE_MACHINE_UNKNOWN || nativeMachine != IMAGE_FILE_MACHINE_AMD64) return;
    }

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (!k32) return;
    auto pLoadLibraryW = reinterpret_cast<LPTHREAD_START_ROUTINE>(GetProcAddress(k32, "LoadLibraryW"));
    if (!pLoadLibraryW) return;

    const SIZE_T dllBytes = (std::wcslen(g_dllPath) + 1) * sizeof(wchar_t);
    LPVOID remoteDllStr = VirtualAllocEx(hProcess, nullptr, dllBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remoteDllStr) return;

    if (!WriteProcessMemory(hProcess, remoteDllStr, g_dllPath, dllBytes, nullptr)) {
        VirtualFreeEx(hProcess, remoteDllStr, 0, MEM_RELEASE);
        return;
    }

    HANDLE t1 = CreateRemoteThread(hProcess, nullptr, 0, pLoadLibraryW, remoteDllStr, 0, nullptr);
    if (!t1) {
        VirtualFreeEx(hProcess, remoteDllStr, 0, MEM_RELEASE);
        return;
    }
    DWORD w1 = WaitForSingleObject(t1, 8000);
    CloseHandle(t1);
    if (w1 != WAIT_OBJECT_0) {
        // Leave remoteDllStr allocated if thread timed out to prevent remote UAF.
        DebugLog("TryInjectChild: LoadLibraryW wait=%lu", w1);
        return;
    }
    VirtualFreeEx(hProcess, remoteDllStr, 0, MEM_RELEASE);

    uintptr_t remoteBase = FindRemoteModuleBase(hProcess, g_dllPath);
    if (!remoteBase) return;

    LPVOID remoteCfgStr = nullptr;
    if (jsonPath && jsonPath[0] != 0) {
        const SIZE_T cfgBytes = (std::wcslen(jsonPath) + 1) * sizeof(wchar_t);
        remoteCfgStr = VirtualAllocEx(hProcess, nullptr, cfgBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (remoteCfgStr && !WriteProcessMemory(hProcess, remoteCfgStr, jsonPath, cfgBytes, nullptr)) {
            VirtualFreeEx(hProcess, remoteCfgStr, 0, MEM_RELEASE);
            remoteCfgStr = nullptr;
        }
    }

    void* remoteInitAddr = reinterpret_cast<void*>(remoteBase + g_initRva);
    AllowCfgCallTarget(hProcess, remoteInitAddr);

    auto remoteInit = reinterpret_cast<LPTHREAD_START_ROUTINE>(remoteInitAddr);
    HANDLE t2 = CreateRemoteThread(hProcess, nullptr, 0, remoteInit, remoteCfgStr, 0, nullptr);
    if (t2) {
        DWORD w2 = WaitForSingleObject(t2, 8000);
        DWORD rc = 999;
        if (w2 == WAIT_OBJECT_0) {
            GetExitCodeThread(t2, &rc);
            if (remoteCfgStr) VirtualFreeEx(hProcess, remoteCfgStr, 0, MEM_RELEASE);
            DebugLog("TryInjectChild: PersonaInit rc=%lu", rc);
        } else {
            DebugLog("TryInjectChild: PersonaInit wait=%lu", w2);
        }
        CloseHandle(t2);
    } else if (remoteCfgStr) {
        VirtualFreeEx(hProcess, remoteCfgStr, 0, MEM_RELEASE);
    }
}

thread_local int t_cpDepth = 0;

bool ShouldSkipEnvRestoreW(LPCWSTR appName, LPCWSTR cmdLine, DWORD flags, const SystemIdentity* id) {
    if ((flags & 0x00040000U /* CREATE_PROTECTED_PROCESS */) != 0) return true;
    static const wchar_t* const kSkipEnv[] = {
        L"conhost.exe", L"openconsole.exe", L"werfault.exe", L"werfaultsecure.exe", L"consent.exe"
    };
    for (const wchar_t* s : kSkipEnv) {
        if (ContainsWideICase(cmdLine, s) || ContainsWideICase(appName, s)) return true;
    }
    if (id && !id->personaExeW.empty()) {
        if ((appName && IEqualsOrdinalW(appName, id->personaExeW)) ||
            ContainsWideICase(cmdLine, id->personaExeW.c_str())) {
            return true;
        }
    }
    return false;
}

bool ShouldSkipEnvRestoreA(LPCSTR appName, LPCSTR cmdLine, DWORD flags, const SystemIdentity* id) {
    if ((flags & 0x00040000U /* CREATE_PROTECTED_PROCESS */) != 0) return true;
    static const char* const kSkipEnv[] = {
        "conhost.exe", "openconsole.exe", "werfault.exe", "werfaultsecure.exe", "consent.exe"
    };
    for (const char* s : kSkipEnv) {
        if (ContainsAsciiICase(cmdLine, s) || ContainsAsciiICase(appName, s)) return true;
    }
    if (id && !id->personaExeAcp.empty()) {
        if ((appName && _stricmp(appName, id->personaExeAcp.c_str()) == 0) ||
            ContainsAsciiICase(cmdLine, id->personaExeAcp.c_str())) {
            return true;
        }
    }
    return false;
}

LPVOID PrepareMergedEnvW(
    LPCWSTR appName, LPCWSTR cmdLine, DWORD flags, LPVOID lpEnvironment,
    std::vector<wchar_t>& outW, std::vector<char>& outA
) {
    if (!lpEnvironment) return nullptr;
    const SystemIdentity* id = GetIdentity();
    if (!id || id->preserveEnvW.empty() || ShouldSkipEnvRestoreW(appName, cmdLine, flags, id)) {
        return lpEnvironment;
    }
    if ((flags & CREATE_UNICODE_ENVIRONMENT) != 0) {
        outW = persona::envmerge::MergeUnicodeEnvBlock(static_cast<const wchar_t*>(lpEnvironment), id->preserveEnvW);
        return outW.empty() ? lpEnvironment : static_cast<LPVOID>(outW.data());
    }
    outA = persona::envmerge::MergeAnsiEnvBlock(static_cast<const char*>(lpEnvironment), id->preserveEnvA);
    return outA.empty() ? lpEnvironment : static_cast<LPVOID>(outA.data());
}

LPVOID PrepareMergedEnvA(
    LPCSTR appName, LPCSTR cmdLine, DWORD flags, LPVOID lpEnvironment,
    std::vector<wchar_t>& outW, std::vector<char>& outA
) {
    if (!lpEnvironment) return nullptr;
    const SystemIdentity* id = GetIdentity();
    if (!id || id->preserveEnvW.empty() || ShouldSkipEnvRestoreA(appName, cmdLine, flags, id)) {
        return lpEnvironment;
    }
    if ((flags & CREATE_UNICODE_ENVIRONMENT) != 0) {
        outW = persona::envmerge::MergeUnicodeEnvBlock(static_cast<const wchar_t*>(lpEnvironment), id->preserveEnvW);
        return outW.empty() ? lpEnvironment : static_cast<LPVOID>(outW.data());
    }
    outA = persona::envmerge::MergeAnsiEnvBlock(static_cast<const char*>(lpEnvironment), id->preserveEnvA);
    return outA.empty() ? lpEnvironment : static_cast<LPVOID>(outA.data());
}

BOOL WINAPI Hook_CreateProcessW(
    LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
    LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo, LPPROCESS_INFORMATION lpProcessInformation
) {
    std::vector<wchar_t> mergedEnvW;
    std::vector<char> mergedEnvA;
    LPVOID effectiveEnv = (t_cpDepth == 0)
        ? PrepareMergedEnvW(lpApplicationName, lpCommandLine, dwCreationFlags, lpEnvironment, mergedEnvW, mergedEnvA)
        : lpEnvironment;
    if (t_cpDepth > 0 || !lpProcessInformation || ShouldSkipCommandLineW(lpApplicationName, lpCommandLine, dwCreationFlags)) {
        return CallNocf(Orig_CreateProcessW, lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
                        bInheritHandles, dwCreationFlags, effectiveEnv, lpCurrentDirectory,
                        lpStartupInfo, lpProcessInformation);
    }
    ScopedDepth guard(t_cpDepth);
    const bool callerSuspended = (dwCreationFlags & CREATE_SUSPENDED) != 0;
    BOOL ok = CallNocf(Orig_CreateProcessW, lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
                       bInheritHandles, dwCreationFlags | CREATE_SUSPENDED, effectiveEnv,
                       lpCurrentDirectory, lpStartupInfo, lpProcessInformation);
    if (ok) {
        DWORD savedErr = GetLastError();
        TryInjectChild(lpProcessInformation->hProcess);
        if (!callerSuspended) ResumeThread(lpProcessInformation->hThread);
        SetLastError(savedErr);
    }
    return ok;
}

BOOL WINAPI Hook_CreateProcessA(
    LPCSTR lpApplicationName, LPSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
    LPCSTR lpCurrentDirectory, LPSTARTUPINFOA lpStartupInfo, LPPROCESS_INFORMATION lpProcessInformation
) {
    std::vector<wchar_t> mergedEnvW;
    std::vector<char> mergedEnvA;
    LPVOID effectiveEnv = (t_cpDepth == 0)
        ? PrepareMergedEnvA(lpApplicationName, lpCommandLine, dwCreationFlags, lpEnvironment, mergedEnvW, mergedEnvA)
        : lpEnvironment;
    if (t_cpDepth > 0 || !lpProcessInformation || ShouldSkipCommandLineA(lpApplicationName, lpCommandLine, dwCreationFlags)) {
        return CallNocf(Orig_CreateProcessA, lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
                        bInheritHandles, dwCreationFlags, effectiveEnv, lpCurrentDirectory,
                        lpStartupInfo, lpProcessInformation);
    }
    ScopedDepth guard(t_cpDepth);
    const bool callerSuspended = (dwCreationFlags & CREATE_SUSPENDED) != 0;
    BOOL ok = CallNocf(Orig_CreateProcessA, lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
                       bInheritHandles, dwCreationFlags | CREATE_SUSPENDED, effectiveEnv,
                       lpCurrentDirectory, lpStartupInfo, lpProcessInformation);
    if (ok) {
        DWORD savedErr = GetLastError();
        TryInjectChild(lpProcessInformation->hProcess);
        if (!callerSuspended) ResumeThread(lpProcessInformation->hThread);
        SetLastError(savedErr);
    }
    return ok;
}

BOOL WINAPI Hook_CreateProcessAsUserW(
    HANDLE hToken, LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
    LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
    BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
    LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo, LPPROCESS_INFORMATION lpProcessInformation
) {
    std::vector<wchar_t> mergedEnvW;
    std::vector<char> mergedEnvA;
    LPVOID effectiveEnv = (t_cpDepth == 0)
        ? PrepareMergedEnvW(lpApplicationName, lpCommandLine, dwCreationFlags, lpEnvironment, mergedEnvW, mergedEnvA)
        : lpEnvironment;
    if (t_cpDepth > 0 || !lpProcessInformation ||
        ShouldSkipCommandLineW(lpApplicationName, lpCommandLine, dwCreationFlags) ||
        IsRestrictedOrAppContainerToken(hToken)) {
        return CallNocf(Orig_CreateProcessAsUserW, hToken, lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
                        bInheritHandles, dwCreationFlags, effectiveEnv, lpCurrentDirectory,
                        lpStartupInfo, lpProcessInformation);
    }
    ScopedDepth guard(t_cpDepth);
    const bool callerSuspended = (dwCreationFlags & CREATE_SUSPENDED) != 0;
    BOOL ok = CallNocf(Orig_CreateProcessAsUserW, hToken, lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
                       bInheritHandles, dwCreationFlags | CREATE_SUSPENDED, effectiveEnv,
                       lpCurrentDirectory, lpStartupInfo, lpProcessInformation);
    if (ok) {
        DWORD savedErr = GetLastError();
        TryInjectChild(lpProcessInformation->hProcess);
        if (!callerSuspended) ResumeThread(lpProcessInformation->hThread);
        SetLastError(savedErr);
    }
    return ok;
}

// ---- Remote session normalization (SM_REMOTESESSION, console session id) ----

using FnGetSystemMetrics = int(WINAPI*)(int);
using FnGetSystemMetricsForDpi = int(WINAPI*)(int, UINT);
using FnWTSGetActiveConsoleSessionId = DWORD(WINAPI*)();

FnGetSystemMetrics             Orig_GetSystemMetrics             = nullptr;
FnGetSystemMetricsForDpi       Orig_GetSystemMetricsForDpi       = nullptr;
FnWTSGetActiveConsoleSessionId Orig_WTSGetActiveConsoleSessionId = nullptr;

constexpr int kSmRemoteSession = 0x1000;   // SM_REMOTESESSION
constexpr int kSmRemoteControl = 0x2001;   // SM_REMOTECONTROL

int WINAPI Hook_GetSystemMetrics(int nIndex) {
    // Hot path (every layout/paint): compare the index first; no locks, no allocations.
    if (nIndex == kSmRemoteSession || nIndex == kSmRemoteControl) {
        const SystemIdentity* id = GetIdentity();
        if (id && id->hideRemoteSession) return 0;
    }
    return CallNocf(Orig_GetSystemMetrics, nIndex);
}

int WINAPI Hook_GetSystemMetricsForDpi(int nIndex, UINT dpi) {
    if (nIndex == kSmRemoteSession || nIndex == kSmRemoteControl) {
        const SystemIdentity* id = GetIdentity();
        if (id && id->hideRemoteSession) return 0;
    }
    return CallNocf(Orig_GetSystemMetricsForDpi, nIndex, dpi);
}

DWORD WINAPI Hook_WTSGetActiveConsoleSessionId() {
    const SystemIdentity* id = GetIdentity();
    if (id && id->hideRemoteSession) {
        DWORD sessionId = 0;
        if (ProcessIdToSessionId(GetCurrentProcessId(), &sessionId)) return sessionId;
    }
    return CallNocf(Orig_WTSGetActiveConsoleSessionId);
}

// ---- Auth-URL routing: ShellExecute(W|ExW) in the app's main process → Persona ----
//
// Sign-in URLs (persona::authurl allowlist) never reach the system browser: they are delivered to the
// session owner (Persona GUI or CLI supervisor) over its named pipe, or via `Persona.exe --open-browser`.
// If neither works the call fails (fail-closed). Full URLs are never logged (OAuth state / magic links).

using FnShellExecuteW = HINSTANCE(WINAPI*)(HWND, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, INT);
using FnShellExecuteExW = BOOL(WINAPI*)(SHELLEXECUTEINFOW*);
using FnAllowSetForegroundWindow = BOOL(WINAPI*)(DWORD);
using FnCreateEnvironmentBlock = BOOL(WINAPI*)(LPVOID*, HANDLE, BOOL);
using FnDestroyEnvironmentBlock = BOOL(WINAPI*)(LPVOID);

FnShellExecuteW   Orig_ShellExecuteW   = nullptr;
FnShellExecuteExW Orig_ShellExecuteExW = nullptr;

thread_local int t_seDepth = 0;

constexpr size_t kMaxAuthB64 = 12000;   // AuthLinks.TryParseCommand limit

bool IsOpenVerbW(LPCWSTR verb) {
    return !verb || verb[0] == L'\0' || IEqualsW(verb, L"open");
}

bool VerifyPipeServer(HANDLE hPipe, const SystemIdentity* id, ULONG& serverPid) {
    serverPid = 0;
    if (id->personaExeW.empty()) return false;
    if (!GetNamedPipeServerProcessId(hPipe, &serverPid) || serverPid == 0) return false;
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, serverPid);
    if (!hProc) return false;
    wchar_t image[4096]{};
    DWORD len = static_cast<DWORD>(sizeof(image) / sizeof(image[0]));
    const BOOL ok = QueryFullProcessImageNameW(hProc, 0, image, &len);
    CloseHandle(hProc);
    return ok && len > 0 && IEqualsOrdinalW(std::wstring_view(image, len), id->personaExeW);
}

void AllowForegroundFor(DWORD pid) {
    // user32 is already loaded in the gated main process; never load it here.
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (!u32) return;
    auto fn = reinterpret_cast<FnAllowSetForegroundWindow>(GetProcAddress(u32, "AllowSetForegroundWindow"));
    if (fn) fn(pid);
}

bool DeliverViaPipe(const SystemIdentity* id, const std::string& line) {
    if (id->personaPipeW.empty()) return false;
    for (int attempt = 0; attempt < 3; ++attempt) {
        HANDLE h = CreateFileW(id->personaPipeW.c_str(), GENERIC_WRITE | FILE_READ_ATTRIBUTES, 0, nullptr, OPEN_EXISTING,
                               SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            const DWORD err = GetLastError();
            if (err == ERROR_PIPE_BUSY) { WaitNamedPipeW(id->personaPipeW.c_str(), 500); continue; }
            if (err == ERROR_FILE_NOT_FOUND) { Sleep(150); continue; }   // server re-create gap
            DebugLog("AuthRoute: pipe open err=%lu", err);
            return false;
        }
        ULONG serverPid = 0;
        if (!VerifyPipeServer(h, id, serverPid)) {
            DebugLog("AuthRoute: pipe server rejected (pid=%lu)", serverPid);
            CloseHandle(h);
            return false;   // anti-squat: never retry against an unknown server
        }
        AllowForegroundFor(serverPid);
        DWORD written = 0;
        const BOOL ok = WriteFile(h, line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
        if (ok) FlushFileBuffers(h);
        CloseHandle(h);
        return ok && written == static_cast<DWORD>(line.size());
    }
    return false;
}

bool SpawnPersonaHelper(const SystemIdentity* id, const std::string& b64) {
    if (id->personaExeW.empty()) return false;
    // All tokens are validated charsets (GUID, [A-Za-z0-9_-]) → no quoting issues.
    std::wstring cmd = L"\"" + id->personaExeW + L"\" --open-browser " + id->profileIdW + L" b64:" + Utf8ToWide(b64);
    std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
    cmdBuf.push_back(L'\0');

    // Clean user environment: the helper must not inherit the profile's USERPROFILE/TZ/PERSONA_*/proxy env.
    LPVOID envBlock = nullptr;
    FnDestroyEnvironmentBlock destroyEnv = nullptr;
    HMODULE userenv = GetModuleHandleW(L"userenv.dll");
    if (!userenv) userenv = LoadLibraryExW(L"userenv.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (userenv) {
        auto createEnv = reinterpret_cast<FnCreateEnvironmentBlock>(GetProcAddress(userenv, "CreateEnvironmentBlock"));
        destroyEnv = reinterpret_cast<FnDestroyEnvironmentBlock>(GetProcAddress(userenv, "DestroyEnvironmentBlock"));
        HANDLE token = nullptr;
        if (createEnv && OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &token)) {
            if (!createEnv(&envBlock, token, FALSE)) envBlock = nullptr;
            CloseHandle(token);
        }
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    const DWORD flags = CREATE_NO_WINDOW | (envBlock ? CREATE_UNICODE_ENVIRONMENT : 0U);
    BOOL ok = FALSE;
    {
        ScopedDepth guard(t_cpDepth);   // Persona.exe must never get persona-hook injected
        if (Orig_CreateProcessW) {
            ok = CallNocf(Orig_CreateProcessW, id->personaExeW.c_str(), cmdBuf.data(), nullptr, nullptr, FALSE,
                          flags, envBlock, nullptr, &si, &pi);
        } else {
            ok = CreateProcessW(id->personaExeW.c_str(), cmdBuf.data(), nullptr, nullptr, FALSE,
                                flags, envBlock, nullptr, &si, &pi);
        }
    }
    const DWORD err = ok ? ERROR_SUCCESS : GetLastError();
    if (envBlock && destroyEnv) destroyEnv(envBlock);
    if (ok) {
        AllowForegroundFor(pi.dwProcessId);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else {
        DebugLog("AuthRoute: helper spawn err=%lu", err);
    }
    return ok != FALSE;
}

bool DeliverToPersona(const SystemIdentity* id, const std::wstring& url, const std::wstring& host) {
    std::string u8;
    if (!persona::authurl::detail::WideToUtf8(url, u8)) return false;
    const std::string b64 = persona::authurl::Base64UrlEncode(u8);
    if (b64.size() < 4 || b64.size() > kMaxAuthB64) {
        DebugLog("AuthRoute: host=%ls url too long", host.c_str());
        return false;
    }
    std::string guid;
    for (wchar_t c : id->profileIdW) guid.push_back(static_cast<char>(c));   // validated ASCII
    const std::string line = "open-browser " + guid + " " + b64 + "\n";

    const char* via = "pipe";
    bool ok = DeliverViaPipe(id, line);
    if (!ok) {
        via = "helper";
        ok = SpawnPersonaHelper(id, b64);
    }
    DebugLog("AuthRoute: host=%ls via=%s ok=%d", host.c_str(), via, ok ? 1 : 0);
    return ok;
}

enum class RouteDecision { PassThrough, Routed, Blocked };

RouteDecision DecideShellExecute(const SystemIdentity* id, LPCWSTR verb, LPCWSTR file) {
    std::wstring url;
    std::wstring host;
    switch (persona::authurl::Classify(file, &id->authHostsW, &url, &host)) {
        case persona::authurl::Kind::Auth:
            if (!IsOpenVerbW(verb)) {
                DebugLog("AuthRoute: host=%ls non-open verb blocked", host.c_str());
                return RouteDecision::Blocked;
            }
            return DeliverToPersona(id, url, host) ? RouteDecision::Routed : RouteDecision::Blocked;
        case persona::authurl::Kind::AuthBlocked:
            DebugLog("AuthRoute: host=%ls blocked (suspicious URL)", host.c_str());
            return RouteDecision::Blocked;
        case persona::authurl::Kind::NotAuth:
        default:
            return RouteDecision::PassThrough;
    }
}

HINSTANCE WINAPI Hook_ShellExecuteW(HWND hwnd, LPCWSTR lpOperation, LPCWSTR lpFile, LPCWSTR lpParameters,
                                    LPCWSTR lpDirectory, INT nShowCmd) {
    const SystemIdentity* id = GetIdentity();
    if (t_seDepth > 0 || !id || !id->currentProcessRoutesAuth || !lpFile) {
        return CallNocf(Orig_ShellExecuteW, hwnd, lpOperation, lpFile, lpParameters, lpDirectory, nShowCmd);
    }
    ScopedDepth guard(t_seDepth);   // ShellExecuteW → ShellExecuteExW: only the outermost call decides
    switch (DecideShellExecute(id, lpOperation, lpFile)) {
        case RouteDecision::Routed:
            SetLastError(ERROR_SUCCESS);
            return reinterpret_cast<HINSTANCE>(static_cast<INT_PTR>(42));
        case RouteDecision::Blocked:
            SetLastError(ERROR_ACCESS_DENIED);
            return reinterpret_cast<HINSTANCE>(static_cast<INT_PTR>(SE_ERR_ACCESSDENIED));
        case RouteDecision::PassThrough:
        default:
            return CallNocf(Orig_ShellExecuteW, hwnd, lpOperation, lpFile, lpParameters, lpDirectory, nShowCmd);
    }
}

BOOL WINAPI Hook_ShellExecuteExW(SHELLEXECUTEINFOW* pExecInfo) {
    const SystemIdentity* id = GetIdentity();
    if (t_seDepth > 0 || !id || !id->currentProcessRoutesAuth || !pExecInfo ||
        pExecInfo->cbSize < sizeof(SHELLEXECUTEINFOW) || !pExecInfo->lpFile) {
        return CallNocf(Orig_ShellExecuteExW, pExecInfo);
    }
    ScopedDepth guard(t_seDepth);
    switch (DecideShellExecute(id, pExecInfo->lpVerb, pExecInfo->lpFile)) {
        case RouteDecision::Routed:
            pExecInfo->hInstApp = reinterpret_cast<HINSTANCE>(static_cast<INT_PTR>(42));
            if ((pExecInfo->fMask & SEE_MASK_NOCLOSEPROCESS) != 0) pExecInfo->hProcess = nullptr;
            SetLastError(ERROR_SUCCESS);
            return TRUE;
        case RouteDecision::Blocked:
            pExecInfo->hInstApp = reinterpret_cast<HINSTANCE>(static_cast<INT_PTR>(SE_ERR_ACCESSDENIED));
            if ((pExecInfo->fMask & SEE_MASK_NOCLOSEPROCESS) != 0) pExecInfo->hProcess = nullptr;
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        case RouteDecision::PassThrough:
        default:
            return CallNocf(Orig_ShellExecuteExW, pExecInfo);
    }
}

// ---- Windows CNG (ncrypt.dll) namespace isolation for Claude DeviceRegistry ----

using PersonaSecurityStatus = LONG;
using PersonaNcryptHandle = ULONG_PTR;
constexpr PersonaSecurityStatus kPersonaNteBadKeyset = static_cast<PersonaSecurityStatus>(0x80090016L);
constexpr PersonaSecurityStatus kPersonaNteInvalidParameter = static_cast<PersonaSecurityStatus>(0x80090027L);
constexpr PersonaSecurityStatus kPersonaNteBufferTooSmall = static_cast<PersonaSecurityStatus>(0x80090028L);

struct PersonaNCryptKeyName {
    LPWSTR pszName;
    LPWSTR pszAlgid;
    DWORD  dwLegacyKeySpec;
    DWORD  dwFlags;
};

using FnNCryptOpenKey = PersonaSecurityStatus(WINAPI*)(
    PersonaNcryptHandle hProvider,
    PersonaNcryptHandle* phKey,
    LPCWSTR pszKeyName,
    DWORD dwLegacyKeySpec,
    DWORD dwFlags
);
using FnNCryptCreatePersistedKey = PersonaSecurityStatus(WINAPI*)(
    PersonaNcryptHandle hProvider,
    PersonaNcryptHandle* phKey,
    LPCWSTR pszAlgId,
    LPCWSTR pszKeyName,
    DWORD dwLegacyKeySpec,
    DWORD dwFlags
);
using FnNCryptGetProperty = PersonaSecurityStatus(WINAPI*)(
    PersonaNcryptHandle hObject,
    LPCWSTR pszProperty,
    PBYTE pbOutput,
    DWORD cbOutput,
    DWORD* pcbResult,
    DWORD dwFlags
);
using FnNCryptEnumKeys = PersonaSecurityStatus(WINAPI*)(
    PersonaNcryptHandle hProvider,
    LPCWSTR pszScope,
    PersonaNCryptKeyName** ppKeyName,
    PVOID* ppEnumState,
    DWORD dwFlags
);
using FnNCryptFreeBuffer = PersonaSecurityStatus(WINAPI*)(PVOID pvInput);

FnNCryptOpenKey            Orig_NCryptOpenKey            = nullptr;
FnNCryptCreatePersistedKey Orig_NCryptCreatePersistedKey = nullptr;
FnNCryptGetProperty        Orig_NCryptGetProperty        = nullptr;
FnNCryptEnumKeys           Orig_NCryptEnumKeys           = nullptr;
FnNCryptFreeBuffer         g_ncryptFreeBuffer            = nullptr;

thread_local int t_inCngGetProp = 0;

PersonaSecurityStatus WINAPI Hook_NCryptOpenKey(
    PersonaNcryptHandle hProvider,
    PersonaNcryptHandle* phKey,
    LPCWSTR pszKeyName,
    DWORD dwLegacyKeySpec,
    DWORD dwFlags
) {
    const SystemIdentity* id = GetIdentity();
    if (id && !id->cngKeyPrefixW.empty() && pszKeyName) {
        std::wstring rewritten;
        switch (persona::cngname::RewriteCngKeyNameEx(id->cngKeyPrefixW, pszKeyName, rewritten)) {
            case persona::cngname::RewriteStatus::RejectTooLong:
                DebugLog("CNG OpenKey rejected (name too long)");
                return kPersonaNteInvalidParameter;
            case persona::cngname::RewriteStatus::Rewritten: {
                DebugLog("CNG OpenKey rewrite: %ls -> %ls", pszKeyName, rewritten.c_str());
                PersonaSecurityStatus st = CallNocf(
                    Orig_NCryptOpenKey, hProvider, phKey, rewritten.c_str(), dwLegacyKeySpec, dwFlags);
                if (st == kPersonaNteBadKeyset && id->cngLegacyFallback) {
                    DebugLog("CNG OpenKey legacy fallback: %ls", pszKeyName);
                    st = CallNocf(Orig_NCryptOpenKey, hProvider, phKey, pszKeyName, dwLegacyKeySpec, dwFlags);
                }
                return st;
            }
            case persona::cngname::RewriteStatus::PassThrough:
            default:
                break;
        }
    }
    return CallNocf(Orig_NCryptOpenKey, hProvider, phKey, pszKeyName, dwLegacyKeySpec, dwFlags);
}

PersonaSecurityStatus WINAPI Hook_NCryptCreatePersistedKey(
    PersonaNcryptHandle hProvider,
    PersonaNcryptHandle* phKey,
    LPCWSTR pszAlgId,
    LPCWSTR pszKeyName,
    DWORD dwLegacyKeySpec,
    DWORD dwFlags
) {
    const SystemIdentity* id = GetIdentity();
    if (id && !id->cngKeyPrefixW.empty() && pszKeyName) {
        std::wstring rewritten;
        switch (persona::cngname::RewriteCngKeyNameEx(id->cngKeyPrefixW, pszKeyName, rewritten)) {
            case persona::cngname::RewriteStatus::RejectTooLong:
                DebugLog("CNG CreatePersistedKey rejected (name too long)");
                return kPersonaNteInvalidParameter;
            case persona::cngname::RewriteStatus::Rewritten:
                DebugLog("CNG CreatePersistedKey rewrite: %ls -> %ls", pszKeyName, rewritten.c_str());
                return CallNocf(Orig_NCryptCreatePersistedKey, hProvider, phKey, pszAlgId, rewritten.c_str(), dwLegacyKeySpec, dwFlags);
            case persona::cngname::RewriteStatus::PassThrough:
            default:
                break;
        }
    }
    return CallNocf(Orig_NCryptCreatePersistedKey, hProvider, phKey, pszAlgId, pszKeyName, dwLegacyKeySpec, dwFlags);
}

PersonaSecurityStatus WINAPI Hook_NCryptGetProperty(
    PersonaNcryptHandle hObject,
    LPCWSTR pszProperty,
    PBYTE pbOutput,
    DWORD cbOutput,
    DWORD* pcbResult,
    DWORD dwFlags
) {
    const SystemIdentity* id = GetIdentity();
    if (t_inCngGetProp == 0 && id && !id->cngKeyPrefixW.empty() &&
        pszProperty && IEqualsW(pszProperty, L"Name") && pcbResult != nullptr) {
        ScopedDepth guard(t_inCngGetProp);
        wchar_t tmp[512]{};
        DWORD actualBytes = 0;
        const PersonaSecurityStatus st = CallNocf(
            Orig_NCryptGetProperty, hObject, pszProperty,
            reinterpret_cast<PBYTE>(tmp), static_cast<DWORD>(sizeof(tmp) - sizeof(wchar_t)),
            &actualBytes, dwFlags);
        if (st == 0 && actualBytes >= sizeof(wchar_t) && actualBytes <= sizeof(tmp) - sizeof(wchar_t)) {
            size_t len = actualBytes / sizeof(wchar_t);
            while (len > 0 && tmp[len - 1] == L'\0') --len;
            std::wstring stripped;
            if (persona::cngname::StripCngKeyPrefix(id->cngKeyPrefixW, std::wstring_view(tmp, len), stripped)) {
                const DWORD needed = static_cast<DWORD>((stripped.size() + 1) * sizeof(wchar_t));
                *pcbResult = needed;
                if (pbOutput == nullptr) return 0;
                if (cbOutput < needed) return kPersonaNteBufferTooSmall;
                std::memcpy(pbOutput, stripped.c_str(), needed);
                return 0;
            }
        }
    }
    return CallNocf(Orig_NCryptGetProperty, hObject, pszProperty, pbOutput, cbOutput, pcbResult, dwFlags);
}

PersonaSecurityStatus WINAPI Hook_NCryptEnumKeys(
    PersonaNcryptHandle hProvider,
    LPCWSTR pszScope,
    PersonaNCryptKeyName** ppKeyName,
    PVOID* ppEnumState,
    DWORD dwFlags
) {
    const SystemIdentity* id = GetIdentity();
    if (!id || id->cngKeyPrefixW.empty()) {
        return CallNocf(Orig_NCryptEnumKeys, hProvider, pszScope, ppKeyName, ppEnumState, dwFlags);
    }
    for (;;) {
        const PersonaSecurityStatus st = CallNocf(
            Orig_NCryptEnumKeys, hProvider, pszScope, ppKeyName, ppEnumState, dwFlags);
        if (st != 0 || !ppKeyName || !*ppKeyName || !(*ppKeyName)->pszName) {
            return st;
        }
        const std::wstring_view name((*ppKeyName)->pszName);
        std::wstring stripped;
        if (persona::cngname::StripCngKeyPrefix(id->cngKeyPrefixW, name, stripped)) {
            std::wmemmove((*ppKeyName)->pszName, stripped.c_str(), stripped.size() + 1);
            return 0;
        }
        if (persona::cngname::ShouldHideEnumeratedCngKey(id->cngKeyPrefixW, name, id->cngLegacyFallback) &&
            g_ncryptFreeBuffer != nullptr) {
            CallNocf(g_ncryptFreeBuffer, static_cast<PVOID>(*ppKeyName));
            *ppKeyName = nullptr;
            continue;
        }
        return 0;
    }
}

void HookExportImpl(
    std::unordered_set<void*>& hookedAddresses,
    const wchar_t* modPrimary, const wchar_t* modFallback,
    const char* fnName, void* detour, void** origOut, bool allowLoad
) {
    auto tryModule = [&](const wchar_t* modName) -> bool {
        if (!modName) return false;
        HMODULE h = GetModuleHandleW(modName);
        if (!h && allowLoad) h = LoadLibraryExW(modName, nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!h) return false;
        void* addr = reinterpret_cast<void*>(GetProcAddress(h, fnName));
        if (!addr) return false;
        if (hookedAddresses.count(addr)) return true;
        MH_STATUS st = MH_CreateHook(addr, detour, origOut);
        if (st == MH_OK) {
            hookedAddresses.insert(addr);
            if (origOut && *origOut) AllowCfgCallTarget(GetCurrentProcess(), *origOut);
            if (g_debugEnabled.load(std::memory_order_relaxed)) {
                // Owning module of the final implementation (GetProcAddress follows forwarders).
                HMODULE owner = nullptr;
                wchar_t ownerPath[MAX_PATH]{};
                if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                       static_cast<LPCWSTR>(addr), &owner) && owner) {
                    GetModuleFileNameW(owner, ownerPath, MAX_PATH);
                }
                DebugLog("Hooked %ls!%s @ %p (impl in %ls)", modName, fnName, addr, ownerPath);
            }
            return true;
        }
        DebugLog("MH_CreateHook failed %ls!%s status=%d", modName, fnName, static_cast<int>(st));
        return false;
    };

    if (!tryModule(modPrimary) && modFallback) {
        tryModule(modFallback);
    }
}

// May LoadLibraryW the module (only for modules that are safe to load in this process).
void HookExport(
    std::unordered_set<void*>& hookedAddresses,
    const wchar_t* modPrimary, const wchar_t* modFallback,
    const char* fnName, void* detour, void** origOut
) {
    HookExportImpl(hookedAddresses, modPrimary, modFallback, fnName, detour, origOut, true);
}

// Hooks only if the module is already loaded: never forces user32 & co. into processes that did not load it.
void HookExportIfLoaded(
    std::unordered_set<void*>& hookedAddresses,
    const wchar_t* modPrimary, const wchar_t* modFallback,
    const char* fnName, void* detour, void** origOut
) {
    HookExportImpl(hookedAddresses, modPrimary, modFallback, fnName, detour, origOut, false);
}

} // namespace

extern "C" __declspec(dllexport) DWORD WINAPI PersonaInit(LPVOID lpParam) {
    if (g_initialized.exchange(true)) return 0;

    if (ReadEnvW(L"PERSONA_HOOK_DEBUG") == L"1") {
        g_debugEnabled.store(true, std::memory_order_relaxed);
        std::wstring localApp = ReadEnvW(L"LOCALAPPDATA");
        if (!localApp.empty()) {
            std::wstring runDir = localApp + L"\\Persona\\run";
            CreateDirectoryW((localApp + L"\\Persona").c_str(), nullptr);
            CreateDirectoryW(runDir.c_str(), nullptr);
            std::wstring lp = runDir + L"\\hook.log";
            wcsncpy_s(g_debugLogPath, lp.c_str(), _TRUNCATE);
        }
        DebugLog("PersonaInit enter (lpParam=%p)", lpParam);
    }

    std::wstring jsonPathW;
    if (lpParam) {
        const wchar_t* passed = reinterpret_cast<const wchar_t*>(lpParam);
        if (passed[0] != L'\0') {
            jsonPathW = passed;
            SetEnvironmentVariableW(L"PERSONA_SYSTEM_JSON", jsonPathW.c_str());
        }
    }
    if (jsonPathW.empty()) {
        jsonPathW = ReadEnvW(L"PERSONA_SYSTEM_JSON");
    }

    std::string jsonBytes;
    if (!LoadJsonBytes(jsonPathW, jsonBytes)) {
        DebugLog("Failed to load system.json");
        return 1;
    }

    if (!jsonPathW.empty()) {
        auto* permPath = new wchar_t[jsonPathW.size() + 1];
        std::memcpy(permPath, jsonPathW.c_str(), (jsonPathW.size() + 1) * sizeof(wchar_t));
        g_jsonPathPtr.store(permPath, std::memory_order_release);
    }

    SystemIdentity* identity = BuildIdentity(jsonBytes);
    if (!identity) {
        DebugLog("Failed to parse system.json");
        return 1;
    }
    if (!identity->preserveEnvW.empty() && !jsonPathW.empty()) {
        identity->preserveEnvW.push_back(persona::envmerge::EnvRuleW{ L"PERSONA_SYSTEM_JSON", jsonPathW, true });
        std::string jsonPathA = WideToAcp(jsonPathW);
        if (!jsonPathA.empty()) {
            identity->preserveEnvA.push_back(persona::envmerge::EnvRuleA{ "PERSONA_SYSTEM_JSON", std::move(jsonPathA), true });
        }
    }
    g_idPtr.store(identity, std::memory_order_release);

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll) g_ntQueryObject = reinterpret_cast<FnNtQueryObject>(GetProcAddress(ntdll, "NtQueryObject"));
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (k32) g_isWow64Process2 = reinterpret_cast<FnIsWow64Process2>(GetProcAddress(k32, "IsWow64Process2"));
    HMODULE kbase = GetModuleHandleW(L"kernelbase.dll");
    if (kbase) g_setProcessValidCallTargets = reinterpret_cast<FnSetProcessValidCallTargets>(GetProcAddress(kbase, "SetProcessValidCallTargets"));

    if (g_hModule) {
        auto selfInit = reinterpret_cast<uintptr_t>(&PersonaInit);
        auto selfBase = reinterpret_cast<uintptr_t>(g_hModule);
        if (selfInit >= selfBase) g_initRva = static_cast<DWORD>(selfInit - selfBase);
    }

    wchar_t curExePath[4096]{};
    DWORD curExeLen = GetModuleFileNameW(nullptr, curExePath, 4096);
    const wchar_t* curExeLeaf = curExePath;
    if (curExeLen > 0 && curExeLen < 4096) {
        const wchar_t* slash = std::wcsrchr(curExePath, L'\\');
        if (slash) curExeLeaf = slash + 1;
    } else {
        curExePath[0] = L'\0';
        curExeLeaf = L"";
    }
    if (identity->blockLocalDns && curExeLeaf[0] != L'\0') {
        for (const auto& pattern : identity->dnsBlockExesW) {
            if (IEqualsW(curExeLeaf, pattern)) {
                identity->currentProcessBlocksDns = true;
                break;
            }
        }
    }

    // Chromium children (renderer/gpu/utility…) are normally not injected; never route or load DLLs there.
    const bool isChromiumChild = ContainsWideICase(GetCommandLineW(), L"--type=");
    // The process Persona launched itself (app or profile browser main process): safe to load user32/shell32.
    const bool isMainProcess = !isChromiumChild && curExeLeaf[0] != L'\0' &&
                               !identity->mainExeW.empty() && IEqualsW(curExeLeaf, identity->mainExeW);
    // Auth routing ONLY in the app's main process inside its install dir (excludes the Claude Code CLI
    // under %APPDATA%\Claude\claude-code\…\claude.exe and the profile browser).
    const bool wantAuthRoute = identity->routeAuthLinks && !isChromiumChild &&
                               !identity->profileIdW.empty() &&
                               (!identity->personaPipeW.empty() || !identity->personaExeW.empty()) &&
                               !identity->authRouteExeW.empty() && !identity->authRouteDirW.empty() &&
                               curExeLeaf[0] != L'\0' && IEqualsW(curExeLeaf, identity->authRouteExeW) &&
                               IStartsWithOrdinalW(curExePath, identity->authRouteDirW);
    identity->currentProcessRoutesAuth = wantAuthRoute;
    const bool wantRemote = identity->hideRemoteSession;

    const bool wantId = identity->spoofIdentity;
    const bool wantTz = identity->spoofTimezone && identity->hasValidTz;
    const bool wantLocale = identity->spoofLocale;
    const bool wantDns = identity->currentProcessBlocksDns;
    const bool wantCng = !identity->cngKeyPrefixW.empty() && !isChromiumChild;
    const bool wantProp = wantId || wantTz || wantLocale || identity->blockLocalDns ||
                          identity->hideRemoteSession || identity->routeAuthLinks ||
                          !identity->preserveEnvW.empty() || wantCng;
    if (!wantId && !wantTz && !wantLocale && !wantDns && !wantProp && !wantAuthRoute && !wantRemote && !wantCng) {
        DebugLog("PersonaInit: all hook groups disabled; skipping hooks");
        return 0;
    }

    if (MH_Initialize() != MH_OK) {
        DebugLog("MH_Initialize failed");
        return 2;
    }

    std::unordered_set<void*> hookedAddresses;

    // Registry (identity keys, TimeZoneInformation, GlassSessionId)
    if (wantId || wantTz || wantRemote) {
        HookExport(hookedAddresses, L"ntdll.dll", nullptr, "NtQueryValueKey",
                   reinterpret_cast<void*>(&Hook_NtQueryValueKey), reinterpret_cast<void**>(&Orig_NtQueryValueKey));
    }

    if (wantId) {
        // ComputerName & Hostname
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "GetComputerNameW",
                   reinterpret_cast<void*>(&Hook_GetComputerNameW), reinterpret_cast<void**>(&Orig_GetComputerNameW));
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "GetComputerNameA",
                   reinterpret_cast<void*>(&Hook_GetComputerNameA), reinterpret_cast<void**>(&Orig_GetComputerNameA));
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "GetComputerNameExW",
                   reinterpret_cast<void*>(&Hook_GetComputerNameExW), reinterpret_cast<void**>(&Orig_GetComputerNameExW));
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "GetComputerNameExA",
                   reinterpret_cast<void*>(&Hook_GetComputerNameExA), reinterpret_cast<void**>(&Orig_GetComputerNameExA));
        HookExport(hookedAddresses, L"ws2_32.dll", nullptr, "gethostname",
                   reinterpret_cast<void*>(&Hook_gethostname), reinterpret_cast<void**>(&Orig_gethostname));
        HookExport(hookedAddresses, L"ws2_32.dll", nullptr, "GetHostNameW",
                   reinterpret_cast<void*>(&Hook_GetHostNameW), reinterpret_cast<void**>(&Orig_GetHostNameW));

        // Username
        HookExport(hookedAddresses, L"advapi32.dll", nullptr, "GetUserNameW",
                   reinterpret_cast<void*>(&Hook_GetUserNameW), reinterpret_cast<void**>(&Orig_GetUserNameW));
        HookExport(hookedAddresses, L"advapi32.dll", nullptr, "GetUserNameA",
                   reinterpret_cast<void*>(&Hook_GetUserNameA), reinterpret_cast<void**>(&Orig_GetUserNameA));
        HookExport(hookedAddresses, L"sspicli.dll", L"secur32.dll", "GetUserNameExW",
                   reinterpret_cast<void*>(&Hook_GetUserNameExW), reinterpret_cast<void**>(&Orig_GetUserNameExW));
        HookExport(hookedAddresses, L"sspicli.dll", L"secur32.dll", "GetUserNameExA",
                   reinterpret_cast<void*>(&Hook_GetUserNameExA), reinterpret_cast<void**>(&Orig_GetUserNameExA));

        // Memory
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "GlobalMemoryStatusEx",
                   reinterpret_cast<void*>(&Hook_GlobalMemoryStatusEx), reinterpret_cast<void**>(&Orig_GlobalMemoryStatusEx));
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "GetPhysicallyInstalledSystemMemory",
                   reinterpret_cast<void*>(&Hook_GetPhysicallyInstalledSystemMemory), reinterpret_cast<void**>(&Orig_GetPhysicallyInstalledSystemMemory));

        // MAC addresses
        HookExport(hookedAddresses, L"iphlpapi.dll", nullptr, "GetAdaptersAddresses",
                   reinterpret_cast<void*>(&Hook_GetAdaptersAddresses), reinterpret_cast<void**>(&Orig_GetAdaptersAddresses));
        HookExport(hookedAddresses, L"iphlpapi.dll", nullptr, "GetAdaptersInfo",
                   reinterpret_cast<void*>(&Hook_GetAdaptersInfo), reinterpret_cast<void**>(&Orig_GetAdaptersInfo));

        // SMBIOS
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "GetSystemFirmwareTable",
                   reinterpret_cast<void*>(&Hook_GetSystemFirmwareTable), reinterpret_cast<void**>(&Orig_GetSystemFirmwareTable));
    }

    if (wantTz) {
        // TimeZone & Geo
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "GetDynamicTimeZoneInformation",
                   reinterpret_cast<void*>(&Hook_GetDynamicTimeZoneInformation), reinterpret_cast<void**>(&Orig_GetDynamicTimeZoneInformation));
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "GetTimeZoneInformation",
                   reinterpret_cast<void*>(&Hook_GetTimeZoneInformation), reinterpret_cast<void**>(&Orig_GetTimeZoneInformation));
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "GetTimeZoneInformationForYear",
                   reinterpret_cast<void*>(&Hook_GetTimeZoneInformationForYear), reinterpret_cast<void**>(&Orig_GetTimeZoneInformationForYear));
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "SystemTimeToTzSpecificLocalTime",
                   reinterpret_cast<void*>(&Hook_SystemTimeToTzSpecificLocalTime), reinterpret_cast<void**>(&Orig_SystemTimeToTzSpecificLocalTime));
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "TzSpecificLocalTimeToSystemTime",
                   reinterpret_cast<void*>(&Hook_TzSpecificLocalTimeToSystemTime), reinterpret_cast<void**>(&Orig_TzSpecificLocalTimeToSystemTime));
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "SystemTimeToTzSpecificLocalTimeEx",
                   reinterpret_cast<void*>(&Hook_SystemTimeToTzSpecificLocalTimeEx), reinterpret_cast<void**>(&Orig_SystemTimeToTzSpecificLocalTimeEx));
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "TzSpecificLocalTimeToSystemTimeEx",
                   reinterpret_cast<void*>(&Hook_TzSpecificLocalTimeToSystemTimeEx), reinterpret_cast<void**>(&Orig_TzSpecificLocalTimeToSystemTimeEx));
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "GetLocalTime",
                   reinterpret_cast<void*>(&Hook_GetLocalTime), reinterpret_cast<void**>(&Orig_GetLocalTime));
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "FileTimeToLocalFileTime",
                   reinterpret_cast<void*>(&Hook_FileTimeToLocalFileTime), reinterpret_cast<void**>(&Orig_FileTimeToLocalFileTime));
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "LocalFileTimeToFileTime",
                   reinterpret_cast<void*>(&Hook_LocalFileTimeToFileTime), reinterpret_cast<void**>(&Orig_LocalFileTimeToFileTime));
        HookExport(hookedAddresses, L"kernelbase.dll", nullptr, "GetUserGeoID",
                   reinterpret_cast<void*>(&Hook_GetUserGeoID_KB), reinterpret_cast<void**>(&Orig_GetUserGeoID_KB));
        HookExport(hookedAddresses, L"kernel32.dll", nullptr, "GetUserGeoID",
                   reinterpret_cast<void*>(&Hook_GetUserGeoID_K32), reinterpret_cast<void**>(&Orig_GetUserGeoID_K32));
        HookExport(hookedAddresses, L"kernelbase.dll", nullptr, "GetGeoInfoW",
                   reinterpret_cast<void*>(&Hook_GetGeoInfoW_KB), reinterpret_cast<void**>(&Orig_GetGeoInfoW_KB));
        HookExport(hookedAddresses, L"kernel32.dll", nullptr, "GetGeoInfoW",
                   reinterpret_cast<void*>(&Hook_GetGeoInfoW_K32), reinterpret_cast<void**>(&Orig_GetGeoInfoW_K32));
        HookExport(hookedAddresses, L"kernelbase.dll", nullptr, "GetUserDefaultGeoName",
                   reinterpret_cast<void*>(&Hook_GetUserDefaultGeoName_KB), reinterpret_cast<void**>(&Orig_GetUserDefaultGeoName_KB));
        HookExport(hookedAddresses, L"kernel32.dll", nullptr, "GetUserDefaultGeoName",
                   reinterpret_cast<void*>(&Hook_GetUserDefaultGeoName_K32), reinterpret_cast<void**>(&Orig_GetUserDefaultGeoName_K32));
    }

    if (wantLocale) {
        // System Locale & Available UI Languages (k32 thunks jump into kernelbase)
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "GetUserPreferredUILanguages",
                   reinterpret_cast<void*>(&Hook_GetUserPreferredUILanguages), reinterpret_cast<void**>(&Orig_GetUserPreferredUILanguages));
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "GetSystemPreferredUILanguages",
                   reinterpret_cast<void*>(&Hook_GetSystemPreferredUILanguages), reinterpret_cast<void**>(&Orig_GetSystemPreferredUILanguages));
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "GetThreadPreferredUILanguages",
                   reinterpret_cast<void*>(&Hook_GetThreadPreferredUILanguages), reinterpret_cast<void**>(&Orig_GetThreadPreferredUILanguages));
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "GetUserDefaultLocaleName",
                   reinterpret_cast<void*>(&Hook_GetUserDefaultLocaleName), reinterpret_cast<void**>(&Orig_GetUserDefaultLocaleName));
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "GetSystemDefaultLocaleName",
                   reinterpret_cast<void*>(&Hook_GetSystemDefaultLocaleName), reinterpret_cast<void**>(&Orig_GetSystemDefaultLocaleName));
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "GetUserDefaultUILanguage",
                   reinterpret_cast<void*>(&Hook_GetUserDefaultUILanguage), reinterpret_cast<void**>(&Orig_GetUserDefaultUILanguage));
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "GetSystemDefaultUILanguage",
                   reinterpret_cast<void*>(&Hook_GetSystemDefaultUILanguage), reinterpret_cast<void**>(&Orig_GetSystemDefaultUILanguage));
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "GetUserDefaultLCID",
                   reinterpret_cast<void*>(&Hook_GetUserDefaultLCID), reinterpret_cast<void**>(&Orig_GetUserDefaultLCID));
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "GetSystemDefaultLCID",
                   reinterpret_cast<void*>(&Hook_GetSystemDefaultLCID), reinterpret_cast<void**>(&Orig_GetSystemDefaultLCID));
    }

    if (wantDns) {
        // Block non-local OS DNS resolution inside target Chromium/Electron processes
        HookExport(hookedAddresses, L"ws2_32.dll", nullptr, "getaddrinfo",
                   reinterpret_cast<void*>(&Hook_getaddrinfo), reinterpret_cast<void**>(&Orig_getaddrinfo));
        HookExport(hookedAddresses, L"ws2_32.dll", nullptr, "GetAddrInfoW",
                   reinterpret_cast<void*>(&Hook_GetAddrInfoW), reinterpret_cast<void**>(&Orig_GetAddrInfoW));
        HookExport(hookedAddresses, L"ws2_32.dll", nullptr, "GetAddrInfoExW",
                   reinterpret_cast<void*>(&Hook_GetAddrInfoExW), reinterpret_cast<void**>(&Orig_GetAddrInfoExW));
        HookExport(hookedAddresses, L"ws2_32.dll", nullptr, "GetAddrInfoExA",
                   reinterpret_cast<void*>(&Hook_GetAddrInfoExA), reinterpret_cast<void**>(&Orig_GetAddrInfoExA));
        HookExport(hookedAddresses, L"dnsapi.dll", nullptr, "DnsQuery_W",
                   reinterpret_cast<void*>(&Hook_DnsQuery_W), reinterpret_cast<void**>(&Orig_DnsQuery_W));
        HookExport(hookedAddresses, L"dnsapi.dll", nullptr, "DnsQuery_A",
                   reinterpret_cast<void*>(&Hook_DnsQuery_A), reinterpret_cast<void**>(&Orig_DnsQuery_A));
        HookExport(hookedAddresses, L"dnsapi.dll", nullptr, "DnsQuery_UTF8",
                   reinterpret_cast<void*>(&Hook_DnsQuery_UTF8), reinterpret_cast<void**>(&Orig_DnsQuery_UTF8));
        HookExport(hookedAddresses, L"dnsapi.dll", nullptr, "DnsQueryEx",
                   reinterpret_cast<void*>(&Hook_DnsQueryEx), reinterpret_cast<void**>(&Orig_DnsQueryEx));
    }

    if (wantRemote) {
        // user32: eager load only in the process Persona launched; elsewhere hook only if already loaded.
        if (isMainProcess) {
            HookExport(hookedAddresses, L"user32.dll", nullptr, "GetSystemMetrics",
                       reinterpret_cast<void*>(&Hook_GetSystemMetrics), reinterpret_cast<void**>(&Orig_GetSystemMetrics));
            HookExport(hookedAddresses, L"user32.dll", nullptr, "GetSystemMetricsForDpi",
                       reinterpret_cast<void*>(&Hook_GetSystemMetricsForDpi), reinterpret_cast<void**>(&Orig_GetSystemMetricsForDpi));
        } else {
            HookExportIfLoaded(hookedAddresses, L"user32.dll", nullptr, "GetSystemMetrics",
                               reinterpret_cast<void*>(&Hook_GetSystemMetrics), reinterpret_cast<void**>(&Orig_GetSystemMetrics));
            HookExportIfLoaded(hookedAddresses, L"user32.dll", nullptr, "GetSystemMetricsForDpi",
                               reinterpret_cast<void*>(&Hook_GetSystemMetricsForDpi), reinterpret_cast<void**>(&Orig_GetSystemMetricsForDpi));
        }
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "WTSGetActiveConsoleSessionId",
                   reinterpret_cast<void*>(&Hook_WTSGetActiveConsoleSessionId), reinterpret_cast<void**>(&Orig_WTSGetActiveConsoleSessionId));
    }

    if (wantAuthRoute) {
        // shell32 is delay-loaded by Electron: loading it here is acceptable only in this gated main process.
        HookExport(hookedAddresses, L"shell32.dll", nullptr, "ShellExecuteExW",
                   reinterpret_cast<void*>(&Hook_ShellExecuteExW), reinterpret_cast<void**>(&Orig_ShellExecuteExW));
        HookExport(hookedAddresses, L"shell32.dll", nullptr, "ShellExecuteW",
                   reinterpret_cast<void*>(&Hook_ShellExecuteW), reinterpret_cast<void**>(&Orig_ShellExecuteW));
    }

    if (wantCng) {
        // Isolate Claude DeviceRegistry CNG keys (device-registry-*): eager System32 load only in the main app (or direct test host).
        auto hookCngFn = (isMainProcess || identity->mainExeW.empty()) ? &HookExport : &HookExportIfLoaded;
        hookCngFn(hookedAddresses, L"ncrypt.dll", nullptr, "NCryptOpenKey",
                  reinterpret_cast<void*>(&Hook_NCryptOpenKey), reinterpret_cast<void**>(&Orig_NCryptOpenKey));
        hookCngFn(hookedAddresses, L"ncrypt.dll", nullptr, "NCryptCreatePersistedKey",
                  reinterpret_cast<void*>(&Hook_NCryptCreatePersistedKey), reinterpret_cast<void**>(&Orig_NCryptCreatePersistedKey));
        hookCngFn(hookedAddresses, L"ncrypt.dll", nullptr, "NCryptGetProperty",
                  reinterpret_cast<void*>(&Hook_NCryptGetProperty), reinterpret_cast<void**>(&Orig_NCryptGetProperty));
        HMODULE hNcrypt = GetModuleHandleW(L"ncrypt.dll");
        if (hNcrypt) {
            g_ncryptFreeBuffer = reinterpret_cast<FnNCryptFreeBuffer>(GetProcAddress(hNcrypt, "NCryptFreeBuffer"));
            if (g_ncryptFreeBuffer) AllowCfgCallTarget(GetCurrentProcess(), reinterpret_cast<void*>(g_ncryptFreeBuffer));
            HookExportIfLoaded(hookedAddresses, L"ncrypt.dll", nullptr, "NCryptEnumKeys",
                               reinterpret_cast<void*>(&Hook_NCryptEnumKeys), reinterpret_cast<void**>(&Orig_NCryptEnumKeys));
        }
    }

    // Child process propagation
    if (wantProp) {
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "CreateProcessW",
                   reinterpret_cast<void*>(&Hook_CreateProcessW), reinterpret_cast<void**>(&Orig_CreateProcessW));
        HookExport(hookedAddresses, L"kernelbase.dll", L"kernel32.dll", "CreateProcessA",
                   reinterpret_cast<void*>(&Hook_CreateProcessA), reinterpret_cast<void**>(&Orig_CreateProcessA));
        HookExport(hookedAddresses, L"kernelbase.dll", L"advapi32.dll", "CreateProcessAsUserW",
                   reinterpret_cast<void*>(&Hook_CreateProcessAsUserW), reinterpret_cast<void**>(&Orig_CreateProcessAsUserW));
    }

    if (MH_EnableHook(MH_ALL_HOOKS) != MH_OK) {
        DebugLog("MH_EnableHook failed");
        return 3;
    }

    DebugLog("PersonaInit complete: exe=%ls main=%d wantId=%d wantTz=%d wantLocale=%d wantDns=%d dnsProxy=%d wantAuth=%d wantRemote=%d wantCng=%d cngLegacy=%d locale=%ls lcid=0x%04X winTz=%ls geo=%ls",
             curExeLeaf, isMainProcess ? 1 : 0,
             wantId ? 1 : 0, wantTz ? 1 : 0, wantLocale ? 1 : 0, wantDns ? 1 : 0,
             (wantDns && identity->dnsProxyPort != 0) ? 1 : 0, wantAuthRoute ? 1 : 0, wantRemote ? 1 : 0,
             wantCng ? 1 : 0, identity->cngLegacyFallback ? 1 : 0,
             identity->localeNameW.c_str(), static_cast<unsigned>(identity->localeLcid),
             identity->windowsTimezoneW.c_str(), identity->geoIso2W.c_str());
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID /*lpReserved*/) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_hModule = hModule;
        DWORD n = GetModuleFileNameW(hModule, g_dllPath, static_cast<DWORD>(sizeof(g_dllPath) / sizeof(wchar_t)));
        if (n >= sizeof(g_dllPath) / sizeof(wchar_t)) g_dllPath[0] = 0;
    }
    return TRUE;
}
