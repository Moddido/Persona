// persona-guard.exe — нативный сторож брандмауэра Persona (v2).
//
//   --guard            задача «Persona\Guard» от SYSTEM: следит за %LOCALAPPDATA%\Persona\{Apps,Profiles} всех
//                      пользователей (IOCP + ReadDirectoryChangesW) и держит блокирующие правила Брандмауэра Windows.
//   --sync-once        одна полная синхронизация правил (вызывает Guard.Install с правами администратора).
//                      Печатает «rules +A -R ~F exe=N roots=K fw=on|off». Код: 0 ok, 2 служба MpsSvc недоступна,
//                      3 ошибка COM/прочее, 5 нет прав администратора.
//   --probe <port>     пробник (Apps\_probe\persona-probe.exe — жёсткая ссылка на этот exe): печатает
//                      «tcp=… tcp6=… udp=… lo=…».
//   --version          «persona-guard 2».
//   --rule-name <path> имя правила для пути — должно совпадать с C# Firewall.RuleName.
//
// Сборка: build.ps1 (MSVC x64, /MT, /SUBSYSTEM:WINDOWS /ENTRY:wmainCRTStartup — окна консоли нет никогда).

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <knownfolders.h>
#include <netfw.h>
#include <wrl/client.h>

#include <algorithm>
#include <cstdarg>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <list>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#pragma comment(lib, "kernel32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "uuid.lib")  // FOLDERID_ProgramData (статические данные, не DLL)

using Microsoft::WRL::ComPtr;

namespace {

// ============================================================================================================
// Константы (должны совпадать с C#: src/Runtime/Firewall.cs)
// ============================================================================================================

constexpr int kGuardVersion = 2;
constexpr wchar_t kGroup[] = L"Persona";
constexpr wchar_t kRemoteNonLoopback[] =
    L"0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255,::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
constexpr wchar_t kDescription[] =
    L"Persona: приложение профиля выходит в интернет только через локальный прокси профиля";
constexpr wchar_t kRulePrefix[] = L"Persona: block ";

// Папки кэша Chromium и т.п., в которые не заходим. ЗЕРКАЛО Firewall.SkipDirNames (src/Runtime/Firewall.cs):
// меняете здесь — меняйте и там.
constexpr const wchar_t* kSkipDirNames[] = {
    L"Cache",          L"Code Cache",      L"GPUCache",          L"GPUPersistentCache",
    L"DawnGraphiteCache", L"DawnWebGPUCache", L"GraphiteDawnCache",
    L"Service Worker", L"blob_storage",    L"Crashpad",          L"Temp",
};

// Только SYSTEM и Администраторы.
constexpr wchar_t kMutexSddl[] = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)";
// C:\ProgramData\Persona, если её создаёт сторож: как в C# Guard.PrepareProgramData (SYSTEM/BA — полный, Users — чтение).
constexpr wchar_t kDataDirSddl[] = L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
constexpr wchar_t kDataDirSddlNoOwner[] = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

constexpr ULONGLONG kDebounceMs = 300;
constexpr ULONGLONG kDebounceCapMs = 2000;
constexpr ULONGLONG kPeriodicMs = 30000;
constexpr ULONGLONG kRateLimitMs = 10 * 60 * 1000;
constexpr LONGLONG kLogMaxBytes = 512 * 1024;
constexpr DWORD kWatchBufBytes = 64 * 1024;

// NTSTATUS в OVERLAPPED::Internal
constexpr LONG kStatusNotifyCleanup = 0x0000010B;

// ============================================================================================================
// RAII
// ============================================================================================================

class UniqueHandle {
public:
    UniqueHandle() = default;
    explicit UniqueHandle(HANDLE h) : h_(h) {}
    ~UniqueHandle() { reset(); }
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& o) noexcept : h_(o.release()) {}
    UniqueHandle& operator=(UniqueHandle&& o) noexcept {
        if (this != &o) reset(o.release());
        return *this;
    }
    HANDLE get() const { return h_; }
    bool valid() const { return h_ != nullptr && h_ != INVALID_HANDLE_VALUE; }
    HANDLE release() {
        HANDLE h = h_;
        h_ = nullptr;
        return h;
    }
    void reset(HANDLE h = nullptr) {
        if (valid()) CloseHandle(h_);
        h_ = h;
    }

private:
    HANDLE h_ = nullptr;
};

class Bstr {
public:
    Bstr() = default;
    explicit Bstr(const wchar_t* s) : b_(SysAllocString(s)) {}
    explicit Bstr(const std::wstring& s) : b_(SysAllocStringLen(s.data(), static_cast<UINT>(s.size()))) {}
    ~Bstr() { SysFreeString(b_); }
    Bstr(const Bstr&) = delete;
    Bstr& operator=(const Bstr&) = delete;
    BSTR get() const { return b_; }
    BSTR* out() {
        SysFreeString(b_);
        b_ = nullptr;
        return &b_;
    }
    bool null() const { return b_ == nullptr; }
    std::wstring str() const { return b_ ? std::wstring(b_, SysStringLen(b_)) : std::wstring(); }

private:
    BSTR b_ = nullptr;
};

class SecAttrs {
public:
    explicit SecAttrs(const wchar_t* sddl) {
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd_, nullptr)) {
            sa_.nLength = sizeof sa_;
            sa_.lpSecurityDescriptor = sd_;
            sa_.bInheritHandle = FALSE;
        }
    }
    ~SecAttrs() {
        if (sd_) LocalFree(sd_);
    }
    SecAttrs(const SecAttrs&) = delete;
    SecAttrs& operator=(const SecAttrs&) = delete;
    SECURITY_ATTRIBUTES* get() { return sd_ ? &sa_ : nullptr; }

private:
    SECURITY_ATTRIBUTES sa_{};
    PSECURITY_DESCRIPTOR sd_ = nullptr;
};

// ============================================================================================================
// Строки
// ============================================================================================================

std::wstring Fmt(const wchar_t* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = _vscwprintf(fmt, ap);
    va_end(ap);
    if (n <= 0) return {};
    std::wstring s(static_cast<size_t>(n) + 1, L'\0');
    va_start(ap, fmt);
    _vsnwprintf_s(s.data(), s.size(), _TRUNCATE, fmt, ap);
    va_end(ap);
    s.resize(static_cast<size_t>(n));
    return s;
}

bool EqI(std::wstring_view a, std::wstring_view b) {
    if (a.size() != b.size()) return false;
    if (a.empty()) return true;
    return CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(), static_cast<int>(b.size()), TRUE) ==
           CSTR_EQUAL;
}

bool StartsWithI(std::wstring_view s, std::wstring_view prefix) {
    return s.size() >= prefix.size() && EqI(s.substr(0, prefix.size()), prefix);
}

bool EndsWithI(std::wstring_view s, std::wstring_view suffix) {
    return s.size() >= suffix.size() && EqI(s.substr(s.size() - suffix.size()), suffix);
}

// path == root или path начинается с root + '\'
bool IsSameOrUnder(std::wstring_view path, std::wstring_view root) {
    if (EqI(path, root)) return true;
    return path.size() > root.size() && path[root.size()] == L'\\' && EqI(path.substr(0, root.size()), root);
}

// Ближе всего к C# ToLowerInvariant (CharLowerW зависит от языка пользователя — турецкая İ).
std::wstring Lower(std::wstring_view s) {
    if (s.empty()) return {};
    int n = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, s.data(), static_cast<int>(s.size()), nullptr, 0,
                          nullptr, nullptr, 0);
    if (n <= 0) return std::wstring(s);
    std::wstring out(static_cast<size_t>(n), L'\0');
    n = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, s.data(), static_cast<int>(s.size()), out.data(), n,
                      nullptr, nullptr, 0);
    if (n <= 0) return std::wstring(s);
    out.resize(static_cast<size_t>(n));
    return out;
}

std::string Utf8(std::wstring_view s) {
    if (s.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n, nullptr, nullptr);
    return out;
}

std::wstring StripLongPrefix(std::wstring_view p) {
    if (StartsWithI(p, L"\\\\?\\UNC\\")) return L"\\\\" + std::wstring(p.substr(8));
    if (p.substr(0, 4) == L"\\\\?\\") return std::wstring(p.substr(4));
    return std::wstring(p);
}

void TrimTrailingSlashes(std::wstring& s) {
    while (!s.empty() && s.back() == L'\\') s.pop_back();
}

// Для Win32-вызовов: длинные пути через \\?\ (хэшируем и храним — без префикса).
std::wstring LongPath(const std::wstring& p) {
    if (p.size() >= 4 && p.compare(0, 4, L"\\\\?\\") == 0) return p;
    if (p.size() >= 2 && p[0] == L'\\' && p[1] == L'\\') return L"\\\\?\\UNC\\" + p.substr(2);
    if (p.size() == 2 && p[1] == L':') return L"\\\\?\\" + p + L"\\";
    return L"\\\\?\\" + p;
}

bool IsSkipDir(std::wstring_view name) {
    for (const wchar_t* s : kSkipDirNames)
        if (EqI(name, s)) return true;
    return false;
}

// Событие по относительному пути внутри корня: не внутри папок кэша и не внутри временных копий
// приложения (.tmp-*\…, .old-*\…). Само переименование .tmp-* → <id8> и удаление .old-* — проходят.
bool RelevantPath(std::wstring_view rel) {
    size_t start = 0;
    bool first = true;
    for (;;) {
        size_t end = rel.find(L'\\', start);
        bool last = end == std::wstring_view::npos;
        if (last) end = rel.size();
        std::wstring_view comp = rel.substr(start, end - start);
        if (!last || !EndsWithI(comp, L".exe")) {
            if (IsSkipDir(comp)) return false;
        }
        if (first && !last && (StartsWithI(comp, L".tmp-") || StartsWithI(comp, L".old-"))) return false;
        first = false;
        if (last) break;
        start = end + 1;
    }
    return true;
}

// ============================================================================================================
// Вывод в stdout (работает под Proc.Run с перенаправлением; без консоли — молча ничего)
// ============================================================================================================

void Out(const std::string& s) {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (h == nullptr || h == INVALID_HANDLE_VALUE || s.empty()) return;
    DWORD written = 0;
    WriteFile(h, s.data(), static_cast<DWORD>(s.size()), &written, nullptr);
    FlushFileBuffers(h);
}

void OutW(const std::wstring& s) { Out(Utf8(s)); }

// ============================================================================================================
// Файлы и пути: защита от ссылок (junction / symlink / hardlink)
// ============================================================================================================

bool IsReparseHandle(HANDLE h) {
    FILE_ATTRIBUTE_TAG_INFO ti{};
    if (!GetFileInformationByHandleEx(h, FileAttributeTagInfo, &ti, sizeof ti)) return true;
    return (ti.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

std::optional<std::wstring> FinalPathOf(HANDLE h) {
    std::wstring buf(1024, L'\0');
    for (int attempt = 0; attempt < 3; ++attempt) {
        DWORD n = GetFinalPathNameByHandleW(h, buf.data(), static_cast<DWORD>(buf.size()),
                                            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (n == 0) return std::nullopt;
        if (n < buf.size()) {
            buf.resize(n);
            std::wstring s = StripLongPrefix(buf);
            TrimTrailingSlashes(s);
            return s;
        }
        buf.assign(static_cast<size_t>(n) + 1, L'\0');
    }
    return std::nullopt;
}

HANDLE OpenDirRaw(const std::wstring& path, DWORD access, DWORD extraFlags) {
    return CreateFileW(LongPath(path).c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                       OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | extraFlags, nullptr);
}

// Каждый сегмент от корня диска до листа существует и не является точкой повторного анализа (как C#-цикл до C:\).
bool NoReparseSegments(const std::wstring& path) {
    if (path.size() < 2 || path[1] != L':') return false;  // только локальные пути X:\…
    std::wstring cur = path.substr(0, 2) + L"\\";
    auto check = [](const std::wstring& p) {
        DWORD a = GetFileAttributesW(LongPath(p).c_str());
        return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    };
    if (!check(cur)) return false;
    size_t pos = 2;
    while (pos < path.size()) {
        size_t start = path[pos] == L'\\' ? pos + 1 : pos;
        if (start >= path.size()) break;
        size_t end = path.find(L'\\', start);
        if (end == std::wstring::npos) end = path.size();
        if (end > start) {
            if (cur.back() != L'\\') cur += L'\\';
            cur.append(path, start, end - start);
            if (!check(cur)) return false;
        }
        pos = end;
    }
    return true;
}

// Папка path — настоящая папка (без ссылок на пути) внутри root. Возвращает её итоговый путь.
std::optional<std::wstring> IsSafeDirectoryUnder(const std::wstring& path, const std::wstring& root) {
    if (!NoReparseSegments(path) || !NoReparseSegments(root)) return std::nullopt;
    UniqueHandle hp(OpenDirRaw(path, 0, 0));
    if (!hp.valid() || IsReparseHandle(hp.get())) return std::nullopt;
    UniqueHandle hr(OpenDirRaw(root, 0, 0));
    if (!hr.valid() || IsReparseHandle(hr.get())) return std::nullopt;
    BY_HANDLE_FILE_INFORMATION bi{};
    if (!GetFileInformationByHandle(hp.get(), &bi) || !(bi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
        return std::nullopt;
    auto fp = FinalPathOf(hp.get());
    auto fr = FinalPathOf(hr.get());
    if (!fp || !fr) return std::nullopt;
    if (!IsSameOrUnder(*fp, *fr)) return std::nullopt;
    return fp;
}

// Существующий обычный файл без ссылок на пути (для правил, которых нет в желаемом наборе).
bool ExistsPlainFile(const std::wstring& path) {
    if (!NoReparseSegments(path)) return false;
    DWORD a = GetFileAttributesW(LongPath(path).c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0;
}

// Файл без ссылок: не точка повторного анализа и не жёсткая ссылка на чужой файл.
UniqueHandle OpenSafeFile(const std::wstring& path, DWORD access, DWORD disposition) {
    for (int attempt = 0; attempt < 3; ++attempt) {
        UniqueHandle h(CreateFileW(path.c_str(), access | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   nullptr, disposition, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                                   nullptr));
        if (!h.valid()) {
            if (GetLastError() == ERROR_SHARING_VIOLATION) {
                Sleep(20);
                continue;
            }
            return {};
        }
        FILE_ATTRIBUTE_TAG_INFO ti{};
        BY_HANDLE_FILE_INFORMATION bi{};
        if (!GetFileInformationByHandleEx(h.get(), FileAttributeTagInfo, &ti, sizeof ti) ||
            (ti.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) ||
            !GetFileInformationByHandle(h.get(), &bi) || bi.nNumberOfLinks > 1)
            return {};
        return h;
    }
    return {};
}

// ============================================================================================================
// C:\ProgramData\Persona: журнал и пульс
// ============================================================================================================

std::wstring g_dataDir;

bool EnsureDataDir() {
    if (g_dataDir.empty()) {
        PWSTR pd = nullptr;
        if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramData, KF_FLAG_DEFAULT, nullptr, &pd)) || !pd) {
            if (pd) CoTaskMemFree(pd);
            return false;
        }
        g_dataDir = std::wstring(pd) + L"\\Persona";
        CoTaskMemFree(pd);
    }
    DWORD a = GetFileAttributesW(g_dataDir.c_str());
    if (a == INVALID_FILE_ATTRIBUTES) {
        SecAttrs sa(kDataDirSddl);
        if (!CreateDirectoryW(g_dataDir.c_str(), sa.get()) && GetLastError() != ERROR_ALREADY_EXISTS) {
            SecAttrs sa2(kDataDirSddlNoOwner);
            CreateDirectoryW(g_dataDir.c_str(), sa2.get());
        }
        a = GetFileAttributesW(g_dataDir.c_str());
    }
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) && !(a & FILE_ATTRIBUTE_REPARSE_POINT);
}

// Формат как у C# Guard.Log: «yyyy-MM-dd HH:mm:ss строка».
void Log(const std::wstring& line) {
    if (!EnsureDataDir()) return;
    const std::wstring path = g_dataDir + L"\\guard.log";
    SYSTEMTIME t{};
    GetLocalTime(&t);
    std::wstring full = Fmt(L"%04u-%02u-%02u %02u:%02u:%02u ", static_cast<unsigned>(t.wYear),
                            static_cast<unsigned>(t.wMonth), static_cast<unsigned>(t.wDay),
                            static_cast<unsigned>(t.wHour), static_cast<unsigned>(t.wMinute),
                            static_cast<unsigned>(t.wSecond)) +
                        line + L"\n";
    const std::string bytes = Utf8(full);
    for (int attempt = 0; attempt < 2; ++attempt) {
        UniqueHandle h = OpenSafeFile(path, FILE_APPEND_DATA, OPEN_ALWAYS);
        if (!h.valid()) return;
        LARGE_INTEGER size{};
        if (attempt == 0 && GetFileSizeEx(h.get(), &size) && size.QuadPart > kLogMaxBytes) {
            h.reset();
            MoveFileExW(path.c_str(), (path + L".1").c_str(), MOVEFILE_REPLACE_EXISTING);
            continue;
        }
        DWORD written = 0;
        WriteFile(h.get(), bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr);
        return;
    }
}

// Повторяющиеся ошибки — не чаще раза в 10 минут (иначе сломанная служба брандмауэра забьёт 512 КБ за часы).
void LogRateLimited(const std::wstring& line) {
    static std::unordered_map<std::wstring, ULONGLONG> seen;
    const ULONGLONG now = GetTickCount64();
    auto it = seen.find(line);
    if (it != seen.end() && now - it->second < kRateLimitMs) return;
    if (seen.size() > 256) seen.clear();
    seen[line] = now;
    Log(line);
}

void LogOnce(const std::wstring& line) {
    static std::unordered_set<std::wstring> seen;
    if (seen.size() > 1024) seen.clear();
    if (seen.insert(line).second) Log(line);
}

// version=2\nat=2026-12-05T15:33:28.1234567Z\n — через .tmp + MoveFileEx, чтобы C# не прочитал половину файла.
bool WriteHeartbeat() {
    if (!EnsureDataDir()) return false;
    const std::wstring hb = g_dataDir + L"\\guard.heartbeat";
    const std::wstring tmp = hb + L".tmp";
    DeleteFileW(tmp.c_str());  // удаляет само имя (ссылку), не цель
    UniqueHandle h(CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH,
                               nullptr));
    if (!h.valid()) {
        LogRateLimited(Fmt(L"heartbeat: не создать %ls (ошибка %lu)", tmp.c_str(), GetLastError()));
        return false;
    }
    FILETIME ft{};
    GetSystemTimePreciseAsFileTime(&ft);
    SYSTEMTIME s{};
    FileTimeToSystemTime(&ft, &s);
    const ULONGLONG ticks = (static_cast<ULONGLONG>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    char buf[128];
    int n = sprintf_s(buf, "version=%d\nat=%04u-%02u-%02uT%02u:%02u:%02u.%07lluZ\n", kGuardVersion,
                      static_cast<unsigned>(s.wYear), static_cast<unsigned>(s.wMonth), static_cast<unsigned>(s.wDay),
                      static_cast<unsigned>(s.wHour), static_cast<unsigned>(s.wMinute),
                      static_cast<unsigned>(s.wSecond), ticks % 10000000ULL);
    DWORD written = 0;
    bool ok = n > 0 && WriteFile(h.get(), buf, static_cast<DWORD>(n), &written, nullptr) &&
              written == static_cast<DWORD>(n);
    h.reset();
    if (ok) {
        ok = false;
        for (int attempt = 0; attempt < 5 && !ok; ++attempt) {  // C# может держать файл открытым на чтение
            ok = MoveFileExW(tmp.c_str(), hb.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE;
            if (!ok) Sleep(50);
        }
    }
    if (!ok) {
        LogRateLimited(Fmt(L"heartbeat: не записан (ошибка %lu)", GetLastError()));
        DeleteFileW(tmp.c_str());
    }
    return ok;
}

// ============================================================================================================
// Права, мьютексы
// ============================================================================================================

bool IsElevated() {
    HANDLE raw = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw)) return false;
    UniqueHandle token(raw);
    TOKEN_ELEVATION elev{};
    DWORD cb = 0;
    if (GetTokenInformation(token.get(), TokenElevation, &elev, sizeof elev, &cb) && elev.TokenIsElevated) return true;
    alignas(8) BYTE buf[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    if (GetTokenInformation(token.get(), TokenUser, buf, sizeof buf, &cb)) {
        auto* tu = reinterpret_cast<TOKEN_USER*>(buf);
        if (IsWellKnownSid(tu->User.Sid, WinLocalSystemSid)) return true;
    }
    return false;
}

// Владелец объекта ядра — SYSTEM или Администраторы (а не пользователь, занявший имя Global\…).
bool TrustedOwner(HANDLE h) {
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetSecurityInfo(h, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr, nullptr, &sd) !=
        ERROR_SUCCESS)
        return false;
    bool ok = owner && (IsWellKnownSid(owner, WinLocalSystemSid) || IsWellKnownSid(owner, WinBuiltinAdministratorsSid));
    if (sd) LocalFree(sd);
    return ok;
}

UniqueHandle g_instanceMutex;
UniqueHandle g_syncMutex;
bool g_syncTrusted = false;

void InitSyncMutex() {
    SecAttrs sa(kMutexSddl);
    HANDLE h = CreateMutexW(sa.get(), FALSE, L"Global\\PersonaGuard.Sync");
    DWORD err = GetLastError();
    g_syncMutex.reset(h);
    g_syncTrusted = h != nullptr && (err != ERROR_ALREADY_EXISTS || TrustedOwner(h));
}

// ============================================================================================================
// Имя правила: как C# Firewall.RuleName = "Persona: block " + HEX(SHA1(UTF8(Normalize(path))))[..16]
// ============================================================================================================

// C# Normalize: Path.GetFullPath(path).TrimEnd('\\').ToLowerInvariant()
std::wstring NormalizePath(const std::wstring& input) {
    std::wstring s = StripLongPrefix(input);
    if (s.empty()) return {};
    DWORD n = GetFullPathNameW(s.c_str(), 0, nullptr, nullptr);
    if (n == 0) return {};
    std::wstring full(n, L'\0');
    n = GetFullPathNameW(s.c_str(), n, full.data(), nullptr);
    if (n == 0 || n >= full.size()) return {};
    full.resize(n);
    TrimTrailingSlashes(full);
    return Lower(full);
}

BCRYPT_ALG_HANDLE Sha1Provider() {
    static BCRYPT_ALG_HANDLE h = nullptr;
    static bool tried = false;
    if (!tried) {
        tried = true;
        if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA1_ALGORITHM, nullptr, 0))) h = nullptr;
    }
    return h;
}

std::wstring RuleNameFromNorm(const std::wstring& norm) {
    const std::string bytes = Utf8(norm);
    UCHAR digest[20] = {};
    BCRYPT_ALG_HANDLE alg = Sha1Provider();
    if (!alg || !BCRYPT_SUCCESS(BCryptHash(alg, nullptr, 0,
                                           reinterpret_cast<PUCHAR>(const_cast<char*>(bytes.data())),
                                           static_cast<ULONG>(bytes.size()), digest, sizeof digest)))
        return {};
    static const wchar_t hex[] = L"0123456789ABCDEF";  // Convert.ToHexString — заглавные
    std::wstring name = kRulePrefix;
    for (int i = 0; i < 8; ++i) {  // первые 16 hex-символов
        name += hex[digest[i] >> 4];
        name += hex[digest[i] & 0xF];
    }
    return name;
}

// ============================================================================================================
// Корни: %USERPROFILE%\AppData\Local\Persona\{Apps,Profiles} всех пользователей
// ============================================================================================================

struct Root {
    std::wstring path;  // итоговый путь (GetFinalPathNameByHandleW, без \\?\)
    std::wstring home;  // итоговый путь домашней папки
};

struct RootSet {
    std::vector<Root> roots;
    std::vector<std::wstring> personaDirs;  // …\AppData\Local\Persona (неглубокое наблюдение за Apps/Profiles)
};

void ReplaceAllI(std::wstring& s, std::wstring_view what, const std::wstring& with) {
    for (size_t pos = 0; pos + what.size() <= s.size();) {
        if (EqI(std::wstring_view(s).substr(pos, what.size()), what)) {
            s.replace(pos, what.size(), with);
            pos += with.size();
        } else {
            ++pos;
        }
    }
}

// Раскрываем только %SystemDrive%/%SystemRoot% — по системной папке Windows, не по окружению процесса
// (у --sync-once окружение пользователя, его можно подменить через HKCU\Environment).
std::wstring ExpandProfilePath(std::wstring s) {
    wchar_t win[MAX_PATH] = {};
    UINT n = GetSystemWindowsDirectoryW(win, MAX_PATH);
    if (n < 3 || n >= MAX_PATH) return {};
    const std::wstring sysRoot(win, n);
    const std::wstring sysDrive(win, 2);
    ReplaceAllI(s, L"%SystemDrive%", sysDrive);
    ReplaceAllI(s, L"%SystemRoot%", sysRoot);
    if (s.find(L'%') != std::wstring::npos) return {};
    TrimTrailingSlashes(s);
    return s;
}

RootSet DiscoverRoots() {
    RootSet rs;
    HKEY list = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList", 0,
                      KEY_READ | KEY_WOW64_64KEY, &list) != ERROR_SUCCESS)
        return rs;
    for (DWORD i = 0;; ++i) {
        wchar_t sid[256];
        DWORD cch = 256;
        LONG r = RegEnumKeyExW(list, i, sid, &cch, nullptr, nullptr, nullptr, nullptr);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r != ERROR_SUCCESS) continue;
        std::wstring_view sv(sid, cch);
        // S-1-5-18/19/20 сюда не попадают; только локальные/доменные и Entra ID пользователи
        if (!(sv.substr(0, 9) == L"S-1-5-21-" || sv.substr(0, 9) == L"S-1-12-1-")) continue;
        std::vector<wchar_t> raw(1024);
        DWORD cb = static_cast<DWORD>(raw.size() * sizeof(wchar_t));
        LONG g = RegGetValueW(list, sid, L"ProfileImagePath", RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
                              nullptr, raw.data(), &cb);
        if (g == ERROR_MORE_DATA) {
            raw.assign(cb / sizeof(wchar_t) + 2, L'\0');
            cb = static_cast<DWORD>(raw.size() * sizeof(wchar_t));
            g = RegGetValueW(list, sid, L"ProfileImagePath", RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
                             nullptr, raw.data(), &cb);
        }
        if (g != ERROR_SUCCESS) continue;
        std::wstring home = ExpandProfilePath(std::wstring(raw.data()));
        if (home.empty()) continue;
        auto homeFinal = IsSafeDirectoryUnder(home, home);
        if (!homeFinal) continue;
        const std::wstring persona = *homeFinal + L"\\AppData\\Local\\Persona";
        if (GetFileAttributesW(LongPath(persona).c_str()) == INVALID_FILE_ATTRIBUTES) continue;
        auto personaFinal = IsSafeDirectoryUnder(persona, *homeFinal);
        if (!personaFinal) {
            LogRateLimited(L"пропущена небезопасная папка (ссылка): " + persona);
            continue;
        }
        rs.personaDirs.push_back(*personaFinal);
        for (const wchar_t* sub : {L"Apps", L"Profiles"}) {
            const std::wstring p = *personaFinal + L"\\" + sub;
            if (GetFileAttributesW(LongPath(p).c_str()) == INVALID_FILE_ATTRIBUTES) continue;
            auto f = IsSafeDirectoryUnder(p, *homeFinal);
            if (f)
                rs.roots.push_back(Root{*f, *homeFinal});
            else
                LogRateLimited(L"пропущена небезопасная папка (ссылка): " + p);
        }
    }
    RegCloseKey(list);
    return rs;
}

// ============================================================================================================
// Перечисление .exe — через дескриптор папки (подменённая после проверки папка не обходится)
// ============================================================================================================

struct Exe {
    std::wstring path;    // итоговый путь, исходный регистр
    std::wstring parent;  // папка exe
    std::wstring root;    // корень (Apps / Profiles)
};

void CollectExes(const Root& root, std::vector<Exe>& out) {
    std::vector<std::wstring> stack{root.path};
    std::vector<ULONGLONG> buf(64 * 1024 / sizeof(ULONGLONG));  // выравнивание 8
    const DWORD bufBytes = static_cast<DWORD>(buf.size() * sizeof(ULONGLONG));
    while (!stack.empty()) {
        std::wstring dir = std::move(stack.back());
        stack.pop_back();
        UniqueHandle h(OpenDirRaw(dir, FILE_LIST_DIRECTORY, 0));
        if (!h.valid() || IsReparseHandle(h.get())) continue;
        auto fin = FinalPathOf(h.get());
        if (!fin || !EqI(*fin, dir)) continue;
        FILE_INFO_BY_HANDLE_CLASS cls = FileFullDirectoryRestartInfo;
        for (;;) {
            if (!GetFileInformationByHandleEx(h.get(), cls, buf.data(), bufBytes)) break;  // ERROR_NO_MORE_FILES
            cls = FileFullDirectoryInfo;
            const BYTE* p = reinterpret_cast<const BYTE*>(buf.data());
            const BYTE* end = p + bufBytes;
            for (;;) {
                const auto* fi = reinterpret_cast<const FILE_FULL_DIR_INFO*>(p);
                const size_t len = fi->FileNameLength / sizeof(wchar_t);
                if (reinterpret_cast<const BYTE*>(fi->FileName) + fi->FileNameLength > end) break;
                std::wstring_view name(fi->FileName, len);
                if (name != L"." && name != L".." && !(fi->FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
                    if (fi->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                        if (!IsSkipDir(name)) stack.push_back(dir + L"\\" + std::wstring(name));
                    } else if (EndsWithI(name, L".exe")) {
                        out.push_back(Exe{dir + L"\\" + std::wstring(name), dir, root.path});
                    }
                }
                if (fi->NextEntryOffset == 0) break;
                p += fi->NextEntryOffset;
                if (p >= end) break;
            }
        }
    }
}

// ============================================================================================================
// Синхронизация правил (COM INetFwPolicy2)
// ============================================================================================================

struct SyncStats {
    int added = 0;
    int removed = 0;
    int fixed = 0;
    size_t exeCount = 0;
    size_t rootCount = 0;
    bool fwOn = true;
};

struct Existing {
    ComPtr<INetFwRule> rule;
    std::wstring name;
    std::wstring norm;
    bool hasApp = false;
};

struct Want {
    std::wstring name;
    std::wstring path;
    std::wstring parent;
    std::wstring root;
};

std::vector<std::wstring> g_remoteAccepted{kRemoteNonLoopback};
bool g_learnedServerRemote = false;

void AcceptRemote(const std::wstring& s) {
    if (s.empty()) return;
    for (const auto& a : g_remoteAccepted)
        if (EqI(a, s)) return;
    g_remoteAccepted.push_back(s);
}

bool RemoteOk(const std::wstring& s) {
    for (const auto& a : g_remoteAccepted)
        if (EqI(a, s)) return true;
    return false;
}

// FirewallAPI может канонизировать строку адресов уже на клиенте — узнаём это до первой проверки правил.
void LearnLocalCanonicalRemote() {
    ComPtr<INetFwRule> r;
    if (FAILED(CoCreateInstance(__uuidof(NetFwRule), nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&r)))) return;
    if (FAILED(r->put_RemoteAddresses(Bstr(kRemoteNonLoopback).get()))) return;
    Bstr back;
    if (SUCCEEDED(r->get_RemoteAddresses(back.out()))) AcceptRemote(back.str());
}

bool IsServiceDown(HRESULT hr) {
    return hr == HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE) || hr == HRESULT_FROM_WIN32(ERROR_SERVICE_DISABLED) ||
           hr == HRESULT_FROM_WIN32(ERROR_SERVICE_NOT_ACTIVE) || hr == HRESULT_FROM_WIN32(EPT_S_NOT_REGISTERED) ||
           hr == HRESULT_FROM_WIN32(RPC_S_CALL_FAILED);
}

std::wstring DescribeHr(HRESULT hr) {
    if (IsServiceDown(hr))
        return Fmt(L"брандмауэр Windows недоступен (служба MpsSvc, 0x%08lX)", static_cast<unsigned long>(hr));
    if (hr == HRESULT_FROM_WIN32(WAIT_TIMEOUT)) return L"sync: не дождались Global\\PersonaGuard.Sync";
    return Fmt(L"sync: ошибка 0x%08lX", static_cast<unsigned long>(hr));
}

HRESULT ReadFirewallOn(INetFwPolicy2* pol, bool& on) {
    long types = 0;
    HRESULT hr = pol->get_CurrentProfileTypes(&types);
    if (FAILED(hr)) return hr;
    if (types == 0) types = NET_FW_PROFILE2_DOMAIN | NET_FW_PROFILE2_PRIVATE | NET_FW_PROFILE2_PUBLIC;
    on = true;
    for (NET_FW_PROFILE_TYPE2 p : {NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC}) {
        if (!(types & p)) continue;
        VARIANT_BOOL en = VARIANT_FALSE;
        hr = pol->get_FirewallEnabled(p, &en);
        if (FAILED(hr)) return hr;
        if (en != VARIANT_TRUE) on = false;
    }
    return S_OK;
}

void ReadOneRule(IDispatch* disp, std::vector<Existing>& out) {
    ComPtr<INetFwRule> r;
    if (FAILED(disp->QueryInterface(IID_PPV_ARGS(&r)))) return;
    Bstr grouping;
    if (FAILED(r->get_Grouping(grouping.out())) || grouping.null() || wcscmp(grouping.get(), kGroup) != 0) return;
    Bstr name, app;
    if (FAILED(r->get_Name(name.out()))) return;
    Existing e;
    e.rule = r;
    e.name = name.str();
    if (SUCCEEDED(r->get_ApplicationName(app.out())) && !app.null() && SysStringLen(app.get()) > 0) {
        std::wstring a = app.str();
        if (a.find(L'%') != std::wstring::npos) {
            DWORD n = ExpandEnvironmentStringsW(a.c_str(), nullptr, 0);
            if (n > 0) {
                std::wstring x(n, L'\0');
                n = ExpandEnvironmentStringsW(a.c_str(), x.data(), n);
                if (n > 0) {
                    x.resize(n - 1);
                    a = x;
                }
            }
        }
        e.norm = NormalizePath(a);
        e.hasApp = !e.norm.empty();
    }
    out.push_back(std::move(e));
}

HRESULT ReadPersonaRules(INetFwRules* rules, std::vector<Existing>& out) {
    ComPtr<IUnknown> unk;
    HRESULT hr = rules->get__NewEnum(&unk);
    if (FAILED(hr)) return hr;
    ComPtr<IEnumVARIANT> en;
    hr = unk.As(&en);
    if (FAILED(hr)) return hr;
    VARIANT vars[64];
    for (;;) {
        for (auto& v : vars) VariantInit(&v);
        ULONG n = 0;
        hr = en->Next(64, vars, &n);
        if (FAILED(hr)) return hr;
        for (ULONG i = 0; i < n && i < 64; ++i) {
            if (vars[i].vt == VT_DISPATCH && vars[i].pdispVal) ReadOneRule(vars[i].pdispVal, out);
            VariantClear(&vars[i]);
        }
        if (hr == S_FALSE || n == 0) break;
    }
    return S_OK;
}

bool RuleIsCorrect(INetFwRule* r) {
    VARIANT_BOOL enabled = VARIANT_FALSE;
    NET_FW_ACTION action = NET_FW_ACTION_ALLOW;
    NET_FW_RULE_DIRECTION dir = NET_FW_RULE_DIR_IN;
    long protocol = 0, profiles = 0;
    Bstr ifTypes, remote;
    if (FAILED(r->get_Enabled(&enabled)) || FAILED(r->get_Action(&action)) || FAILED(r->get_Direction(&dir)) ||
        FAILED(r->get_Protocol(&protocol)) || FAILED(r->get_Profiles(&profiles)) ||
        FAILED(r->get_InterfaceTypes(ifTypes.out())) || FAILED(r->get_RemoteAddresses(remote.out())))
        return true;  // прочитать нельзя — не «чиним» по кругу
    return enabled == VARIANT_TRUE && action == NET_FW_ACTION_BLOCK && dir == NET_FW_RULE_DIR_OUT &&
           protocol == NET_FW_IP_PROTOCOL_ANY && (profiles & NET_FW_PROFILE2_ALL) == NET_FW_PROFILE2_ALL &&
           EqI(ifTypes.str(), L"All") && RemoteOk(remote.str());
}

// Правило из policy->Rules «живое»: put_* сразу записывается. Без удаления/повторного добавления — без окна без правила.
HRESULT RepairRule(INetFwRule* r) {
    HRESULT hr;
    if (FAILED(hr = r->put_Protocol(NET_FW_IP_PROTOCOL_ANY))) return hr;
    if (FAILED(hr = r->put_Direction(NET_FW_RULE_DIR_OUT))) return hr;
    if (FAILED(hr = r->put_Action(NET_FW_ACTION_BLOCK))) return hr;
    if (FAILED(hr = r->put_RemoteAddresses(Bstr(kRemoteNonLoopback).get()))) return hr;
    if (FAILED(hr = r->put_Profiles(NET_FW_PROFILE2_ALL))) return hr;
    if (FAILED(hr = r->put_InterfaceTypes(Bstr(L"All").get()))) return hr;
    if (FAILED(hr = r->put_Enabled(VARIANT_TRUE))) return hr;
    Bstr back;
    if (SUCCEEDED(r->get_RemoteAddresses(back.out()))) AcceptRemote(back.str());
    return S_OK;
}

// Не больше 3 починок одного пути в час.
bool RepairAllowed(const std::wstring& norm) {
    static std::unordered_map<std::wstring, std::vector<ULONGLONG>> history;
    const ULONGLONG now = GetTickCount64();
    auto& h = history[norm];
    h.erase(std::remove_if(h.begin(), h.end(), [now](ULONGLONG t) { return now - t > 3600 * 1000ULL; }), h.end());
    if (h.size() >= 3) {
        LogRateLimited(L"правило чинится слишком часто, пропуск: " + norm);
        return false;
    }
    h.push_back(now);
    return true;
}

HRESULT AddRule(INetFwRules* rules, const std::wstring& name, const std::wstring& norm) {
    ComPtr<INetFwRule> r;
    HRESULT hr = CoCreateInstance(__uuidof(NetFwRule), nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&r));
    if (FAILED(hr)) return hr;
    if (FAILED(hr = r->put_Name(Bstr(name).get()))) return hr;
    if (FAILED(hr = r->put_Description(Bstr(kDescription).get()))) return hr;
    if (FAILED(hr = r->put_Grouping(Bstr(kGroup).get()))) return hr;
    if (FAILED(hr = r->put_ApplicationName(Bstr(norm).get()))) return hr;
    if (FAILED(hr = r->put_Protocol(NET_FW_IP_PROTOCOL_ANY))) return hr;  // до любых портов (портов нет)
    if (FAILED(hr = r->put_Direction(NET_FW_RULE_DIR_OUT))) return hr;
    if (FAILED(hr = r->put_Action(NET_FW_ACTION_BLOCK))) return hr;
    if (FAILED(hr = r->put_RemoteAddresses(Bstr(kRemoteNonLoopback).get()))) return hr;
    if (FAILED(hr = r->put_Profiles(NET_FW_PROFILE2_ALL))) return hr;
    if (FAILED(hr = r->put_InterfaceTypes(Bstr(L"All").get()))) return hr;
    if (FAILED(hr = r->put_Enabled(VARIANT_TRUE))) return hr;
    if (FAILED(hr = rules->Add(r.Get()))) return hr;
    if (!g_learnedServerRemote) {
        // MpsSvc может вернуть строку адресов в каноническом виде — запоминаем, иначе каждое правило «чинилось» бы
        ComPtr<INetFwRule> back;
        if (SUCCEEDED(rules->Item(Bstr(name).get(), &back)) && back) {
            Bstr ra;
            if (SUCCEEDED(back->get_RemoteAddresses(ra.out()))) {
                AcceptRemote(ra.str());
                g_learnedServerRemote = true;
            }
        }
    }
    return S_OK;
}

HRESULT SyncOnce(const RootSet& rs, SyncStats& st) {
    // Желаемый набор: нормализованный путь → правило
    std::vector<Exe> exes;
    for (const auto& root : rs.roots) CollectExes(root, exes);
    std::unordered_map<std::wstring, Want> desired;
    for (auto& e : exes) {
        std::wstring norm = NormalizePath(e.path);
        if (norm.empty() || desired.count(norm)) continue;
        std::wstring name = RuleNameFromNorm(norm);
        if (name.empty()) return E_FAIL;
        desired.emplace(std::move(norm), Want{std::move(name), e.path, e.parent, e.root});
    }
    st.exeCount = desired.size();
    st.rootCount = rs.roots.size();

    // Новый объект политики на каждый проход: переживает перезапуск MpsSvc
    ComPtr<INetFwPolicy2> pol;
    HRESULT hr = CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&pol));
    if (FAILED(hr)) return hr;
    if (FAILED(hr = ReadFirewallOn(pol.Get(), st.fwOn))) return hr;
    ComPtr<INetFwRules> rules;
    if (FAILED(hr = pol->get_Rules(&rules))) return hr;
    std::vector<Existing> mine;
    if (FAILED(hr = ReadPersonaRules(rules.Get(), mine))) return hr;

    // Разбор: оставить / устаревшие
    std::unordered_map<std::wstring, size_t> keep;  // norm → индекс в mine
    std::vector<size_t> stale;
    for (size_t i = 0; i < mine.size(); ++i) {
        Existing& e = mine[i];
        if (!e.hasApp) {
            stale.push_back(i);
            continue;
        }
        auto it = keep.find(e.norm);
        if (it != keep.end()) {
            const Existing& k = mine[it->second];
            if (EqI(k.name, e.name)) {
                // Remove(name) снял бы оба — оставляем как есть
                LogOnce(L"дубликат правила с тем же именем оставлен: " + e.name);
                continue;
            }
            const std::wstring canonical = RuleNameFromNorm(e.norm);
            if (EqI(e.name, canonical) && !EqI(k.name, canonical)) {
                stale.push_back(it->second);
                it->second = i;
            } else {
                stale.push_back(i);
            }
            continue;
        }
        // Правило на файл, которого нет в наших папках, оставляем, пока файл существует (закрыто по умолчанию)
        if (!desired.count(e.norm) && !ExistsPlainFile(e.norm)) {
            stale.push_back(i);
            continue;
        }
        keep.emplace(e.norm, i);
    }

    std::unordered_set<std::wstring> keptNames;
    for (const auto& kv : keep) keptNames.insert(Lower(mine[kv.second].name));

    std::unordered_set<std::wstring> removedNames;
    for (size_t i : stale) {
        const std::wstring key = Lower(mine[i].name);
        if (keptNames.count(key)) {
            LogOnce(L"устаревшее правило не удалено (имя совпадает с нужным): " + mine[i].name);
            continue;
        }
        if (!removedNames.insert(key).second) continue;
        hr = rules->Remove(Bstr(mine[i].name).get());
        if (SUCCEEDED(hr)) {
            ++st.removed;
        } else {
            if (IsServiceDown(hr)) return hr;
            LogRateLimited(Fmt(L"не удалить правило %ls: 0x%08lX", mine[i].name.c_str(), static_cast<unsigned long>(hr)));
        }
    }

    // Починка на месте
    for (const auto& kv : keep) {
        Existing& e = mine[kv.second];
        if (RuleIsCorrect(e.rule.Get())) continue;
        if (!RepairAllowed(kv.first)) continue;
        hr = RepairRule(e.rule.Get());
        if (SUCCEEDED(hr)) {
            ++st.fixed;
        } else {
            if (IsServiceDown(hr)) return hr;
            LogRateLimited(Fmt(L"не починить правило %ls: 0x%08lX", e.name.c_str(), static_cast<unsigned long>(hr)));
        }
    }

    // Добавление
    std::vector<const Want*> added;
    for (const auto& kv : desired) {
        if (keep.count(kv.first)) continue;
        hr = AddRule(rules.Get(), kv.second.name, kv.first);
        if (SUCCEEDED(hr)) {
            ++st.added;
            added.push_back(&kv.second);
        } else {
            if (IsServiceDown(hr)) return hr;
            LogRateLimited(Fmt(L"не добавить правило для %ls: 0x%08lX", kv.first.c_str(), static_cast<unsigned long>(hr)));
        }
    }

    // Гонка: MpsSvc разрешает путь приложения в момент добавления. Если папку успели подменить ссылкой —
    // правило могло лечь на чужой exe. Перепроверяем и снимаем.
    for (const Want* w : added) {
        auto fin = IsSafeDirectoryUnder(w->parent, w->root);
        DWORD a = GetFileAttributesW(LongPath(w->path).c_str());
        bool ok = fin && EqI(*fin, w->parent) && a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_REPARSE_POINT);
        if (!ok) {
            if (SUCCEEDED(rules->Remove(Bstr(w->name).get()))) --st.added;
            Log(L"race: " + w->path);
        }
    }
    return S_OK;
}

HRESULT SyncLocked(const RootSet& rs, SyncStats& st, DWORD waitMs) {
    bool held = false;
    if (g_syncMutex.valid() && g_syncTrusted) {
        DWORD w = WaitForSingleObject(g_syncMutex.get(), waitMs);
        if (w == WAIT_OBJECT_0 || w == WAIT_ABANDONED)
            held = true;
        else
            return HRESULT_FROM_WIN32(WAIT_TIMEOUT);
    } else {
        // Имя занято не администратором — синхронизируемся без блокировки (дубликаты с тем же именем безвредны)
        LogRateLimited(L"Global\\PersonaGuard.Sync занят не администратором — синхронизация без блокировки");
    }
    HRESULT hr;
    try {
        hr = SyncOnce(rs, st);
    } catch (...) {
        hr = E_OUTOFMEMORY;
    }
    if (held) ReleaseMutex(g_syncMutex.get());
    return hr;
}

void ReportFirewallState(bool on) {
    static int last = -1;
    const int cur = on ? 1 : 0;
    if (cur == last) return;
    if (!on)
        Log(L"warning: брандмауэр Windows выключен для активного профиля сети (fw=off) — правила не действуют");
    else if (last == 0)
        Log(L"брандмауэр Windows снова включён (fw=on)");
    last = cur;
}

// ============================================================================================================
// --guard: IOCP + ReadDirectoryChangesW
// ============================================================================================================

enum class Kind { Files, Dirs, Persona };

struct Watch {
    UniqueHandle dir;
    OVERLAPPED ov{};
    alignas(8) BYTE buf[kWatchBufBytes];
    std::wstring path;
    Kind kind = Kind::Files;
    bool closing = false;
    bool armed = false;
};

struct GuardState {
    UniqueHandle iocp;
    std::list<Watch> watches;  // адреса стабильны: ключ завершения = Watch*
    RootSet roots;
    bool pending = false;
    bool rootsDirty = false;
    ULONGLONG lastEvent = 0;
    ULONGLONG pendingSince = 0;
};

bool Arm(Watch& w) {
    ZeroMemory(&w.ov, sizeof w.ov);
    const DWORD filter = w.kind == Kind::Files ? FILE_NOTIFY_CHANGE_FILE_NAME : FILE_NOTIFY_CHANGE_DIR_NAME;
    const BOOL recursive = w.kind == Kind::Persona ? FALSE : TRUE;
    w.armed = ReadDirectoryChangesW(w.dir.get(), w.buf, kWatchBufBytes, recursive, filter, nullptr, &w.ov, nullptr) !=
              FALSE;
    return w.armed;
}

void EraseWatch(GuardState& gs, Watch* w) {
    for (auto it = gs.watches.begin(); it != gs.watches.end(); ++it) {
        if (&*it == w) {
            gs.watches.erase(it);  // дескриптор закрывается, буфер освобождается — I/O уже не висит
            return;
        }
    }
}

// Буфер освобождаем только после пакета завершения отменённой операции (иначе ядро пишет в освобождённую память).
void CloseWatch(GuardState& gs, Watch* w) {
    if (w->armed) {
        w->closing = true;
        CancelIoEx(w->dir.get(), &w->ov);  // ERROR_NOT_FOUND — пакет уже в очереди, всё равно придёт
    } else {
        EraseWatch(gs, w);
    }
}

bool AddWatch(GuardState& gs, const std::wstring& path, Kind kind) {
    UniqueHandle h(OpenDirRaw(path, FILE_LIST_DIRECTORY, FILE_FLAG_OVERLAPPED));
    if (!h.valid() || IsReparseHandle(h.get())) return false;
    auto fin = FinalPathOf(h.get());
    if (!fin || !EqI(*fin, path)) return false;
    gs.watches.emplace_back();
    Watch& w = gs.watches.back();
    w.dir = std::move(h);
    w.path = path;
    w.kind = kind;
    if (!CreateIoCompletionPort(w.dir.get(), gs.iocp.get(), reinterpret_cast<ULONG_PTR>(&w), 0) || !Arm(w)) {
        gs.watches.pop_back();
        return false;
    }
    return true;
}

void MarkPending(GuardState& gs, ULONGLONG now) {
    if (!gs.pending) gs.pendingSince = now;
    gs.pending = true;
    gs.lastEvent = now;
}

bool EventsMatch(const Watch& w, DWORD bytes) {
    const BYTE* p = w.buf;
    const BYTE* end = w.buf + std::min<DWORD>(bytes, kWatchBufBytes);
    for (;;) {
        if (p + offsetof(FILE_NOTIFY_INFORMATION, FileName) > end) break;
        const auto* fi = reinterpret_cast<const FILE_NOTIFY_INFORMATION*>(p);
        if (reinterpret_cast<const BYTE*>(fi->FileName) + fi->FileNameLength > end) break;
        // FileName не завершается нулём, длина — в байтах
        std::wstring_view name(fi->FileName, fi->FileNameLength / sizeof(wchar_t));
        bool hit = false;
        switch (w.kind) {
            case Kind::Files:
                hit = EndsWithI(name, L".exe") && RelevantPath(name);
                break;
            case Kind::Dirs:
                hit = RelevantPath(name);
                break;
            case Kind::Persona:
                hit = EqI(name, L"Apps") || EqI(name, L"Profiles");
                break;
        }
        if (hit) return true;
        if (fi->NextEntryOffset == 0) break;
        p += fi->NextEntryOffset;
    }
    return false;
}

void HandleCompletion(GuardState& gs, const OVERLAPPED_ENTRY& e, ULONGLONG now) {
    auto* w = reinterpret_cast<Watch*>(e.lpCompletionKey);
    if (!w) return;
    w->armed = false;
    if (w->closing) {
        EraseWatch(gs, w);
        return;
    }
    const LONG status = e.lpOverlapped ? static_cast<LONG>(e.lpOverlapped->Internal) : 0;
    if (status < 0 || status == kStatusNotifyCleanup) {
        // папку удалили / доступ отозван — наблюдение снимаем, корни пересчитаем
        EraseWatch(gs, w);
        gs.rootsDirty = true;
        MarkPending(gs, now);
        return;
    }
    bool hit;
    if (e.dwNumberOfBytesTransferred == 0)
        hit = true;  // переполнение буфера (STATUS_NOTIFY_ENUM_DIR) — полный проход
    else
        hit = EventsMatch(*w, e.dwNumberOfBytesTransferred);
    if (hit) {
        if (w->kind == Kind::Persona) gs.rootsDirty = true;
        MarkPending(gs, now);
    }
    if (!Arm(*w)) {  // перевзводим до следующего ожидания
        EraseWatch(gs, w);
        gs.rootsDirty = true;
        MarkPending(gs, now);
    }
}

void RefreshRoots(GuardState& gs) {
    RootSet next = DiscoverRoots();
    gs.rootsDirty = false;

    for (const auto& r : next.roots) {
        bool had = false;
        for (const auto& o : gs.roots.roots)
            if (EqI(o.path, r.path)) had = true;
        if (!had) Log(L"корень: + " + r.path);
    }
    for (const auto& o : gs.roots.roots) {
        bool still = false;
        for (const auto& r : next.roots)
            if (EqI(o.path, r.path)) still = true;
        if (!still) Log(L"корень: - " + o.path);
    }
    gs.roots = std::move(next);

    std::vector<std::pair<std::wstring, Kind>> want;
    for (const auto& r : gs.roots.roots) {
        want.emplace_back(r.path, Kind::Files);
        want.emplace_back(r.path, Kind::Dirs);
    }
    for (const auto& p : gs.roots.personaDirs) want.emplace_back(p, Kind::Persona);

    for (auto it = gs.watches.begin(); it != gs.watches.end();) {
        Watch* w = &*it;
        ++it;  // до возможного удаления
        if (w->closing) continue;
        bool keep = false;
        for (const auto& [p, k] : want)
            if (k == w->kind && EqI(p, w->path)) keep = true;
        if (!keep) CloseWatch(gs, w);
    }
    for (const auto& [p, k] : want) {
        bool have = false;
        for (const auto& w : gs.watches)
            if (!w.closing && w.kind == k && EqI(w.path, p)) have = true;
        if (!have && !AddWatch(gs, p, k)) LogRateLimited(L"не удалось наблюдать за " + p);
    }
}

void SyncAndBeat(GuardState& gs) {
    SyncStats st;
    HRESULT hr = SyncLocked(gs.roots, st, 60000);
    if (FAILED(hr)) {
        LogRateLimited(DescribeHr(hr));
        return;  // пульса нет — UI считает сторожа мёртвым и не запускает профиль (закрыто по умолчанию)
    }
    ReportFirewallState(st.fwOn);
    if (st.added || st.removed || st.fixed)
        Log(Fmt(L"rules: +%d -%d ~%d (всего exe: %zu)", st.added, st.removed, st.fixed, st.exeCount));
    WriteHeartbeat();
}

int RunGuard() {
    if (!IsElevated()) return 5;

    {
        SecAttrs sa(kMutexSddl);
        HANDLE m = CreateMutexW(sa.get(), TRUE, L"Global\\PersonaGuard");
        DWORD err = GetLastError();
        g_instanceMutex.reset(m);
        if (!m) {
            Log(Fmt(L"Global\\PersonaGuard недоступен (ошибка %lu) — имя занято? продолжаем", err));
        } else if (err == ERROR_ALREADY_EXISTS) {
            if (TrustedOwner(m)) return 0;  // уже работает другой сторож
            Log(L"Global\\PersonaGuard занят не администратором — продолжаем");
        }
    }

    if (!EnsureDataDir()) return 3;
    Log(Fmt(L"guard started v%d pid=%lu", kGuardVersion, GetCurrentProcessId()));

    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(hr)) {
        Log(Fmt(L"CoInitializeEx: 0x%08lX", static_cast<unsigned long>(hr)));
        return 3;
    }
    InitSyncMutex();
    LearnLocalCanonicalRemote();

    GuardState gs;
    gs.iocp.reset(CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1));
    if (!gs.iocp.valid()) {
        Log(Fmt(L"CreateIoCompletionPort: ошибка %lu", GetLastError()));
        return 3;
    }

    ULONGLONG nextPeriodic = GetTickCount64();  // первый проход сразу
    OVERLAPPED_ENTRY entries[64];
    for (;;) {
        ULONGLONG now = GetTickCount64();
        ULONGLONG due = nextPeriodic;
        if (gs.pending) due = std::min(due, std::min(gs.lastEvent + kDebounceMs, gs.pendingSince + kDebounceCapMs));
        const DWORD timeout = due > now ? static_cast<DWORD>(std::min<ULONGLONG>(due - now, kPeriodicMs)) : 0;

        ULONG n = 0;
        if (!GetQueuedCompletionStatusEx(gs.iocp.get(), entries, 64, &n, timeout, FALSE)) n = 0;
        now = GetTickCount64();
        for (ULONG i = 0; i < n; ++i) HandleCompletion(gs, entries[i], now);

        if (now >= nextPeriodic) {
            RefreshRoots(gs);  // ProfileList заново: новые корни — наблюдать, пропавшие — закрыть
            SyncAndBeat(gs);
            gs.pending = false;
            nextPeriodic = GetTickCount64() + kPeriodicMs;
        } else if (gs.pending &&
                   (now - gs.lastEvent >= kDebounceMs || now - gs.pendingSince >= kDebounceCapMs)) {
            // 300 мс тишины, но не дольше 2 с от первого события — постоянный поток событий не задержит проход
            gs.pending = false;
            if (gs.rootsDirty) RefreshRoots(gs);
            SyncAndBeat(gs);
        }
    }
}

// ============================================================================================================
// --sync-once
// ============================================================================================================

int RunSyncOnce() {
    if (!IsElevated()) {
        Out("persona-guard: нужны права администратора\n");
        return 5;
    }
    EnsureDataDir();
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(hr)) {
        OutW(Fmt(L"CoInitializeEx: 0x%08lX\n", static_cast<unsigned long>(hr)));
        return 3;
    }
    InitSyncMutex();  // Global\PersonaGuard не берём — только блокировку синхронизации
    LearnLocalCanonicalRemote();
    const RootSet rs = DiscoverRoots();
    SyncStats st;
    hr = SyncLocked(rs, st, 45000);
    if (FAILED(hr)) {
        const std::wstring msg = DescribeHr(hr);
        Log(L"sync-once: " + msg);
        OutW(msg + L"\n");
        CoUninitialize();
        return IsServiceDown(hr) ? 2 : 3;
    }
    if (st.added || st.removed || st.fixed)
        Log(Fmt(L"rules: +%d -%d ~%d (всего exe: %zu)", st.added, st.removed, st.fixed, st.exeCount));
    if (!st.fwOn) Log(L"warning: брандмауэр Windows выключен для активного профиля сети (fw=off) — правила не действуют");
    OutW(Fmt(L"rules +%d -%d ~%d exe=%zu roots=%zu fw=%ls\n", st.added, st.removed, st.fixed, st.exeCount,
             st.rootCount, st.fwOn ? L"on" : L"off"));
    CoUninitialize();
    return 0;
}

// ============================================================================================================
// --probe <port>
// ============================================================================================================

std::string ClassifyWsa(int err) {
    if (err == WSAEACCES) return "blocked";  // так блокировку отдаёт брандмауэр
    if (err == WSAENETUNREACH || err == WSAEHOSTUNREACH || err == WSAEAFNOSUPPORT) return "unreachable";
    return "error:" + std::to_string(err);
}

std::string ProbeTcp(const sockaddr* addr, int addrLen, int af) {
    SOCKET s = WSASocketW(af, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_NO_HANDLE_INHERIT);
    if (s == INVALID_SOCKET) return ClassifyWsa(WSAGetLastError());
    u_long nonBlocking = 1;
    ioctlsocket(s, FIONBIO, &nonBlocking);
    std::string res;
    if (connect(s, addr, addrLen) == 0) {
        res = "open";
    } else {
        int err = WSAGetLastError();
        if (err != WSAEWOULDBLOCK) {
            res = ClassifyWsa(err);
        } else {
            fd_set wr, ex;
            FD_ZERO(&wr);
            FD_ZERO(&ex);
            FD_SET(s, &wr);
            FD_SET(s, &ex);
            timeval tv{4, 0};
            int r = select(0, nullptr, &wr, &ex, &tv);
            if (r == 0) {
                res = "timeout";
            } else if (r == SOCKET_ERROR) {
                res = ClassifyWsa(WSAGetLastError());
            } else if (FD_ISSET(s, &ex)) {
                int soErr = 0;
                int len = sizeof soErr;
                getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &len);
                res = ClassifyWsa(soErr);
            } else {
                res = "open";
            }
        }
    }
    closesocket(s);
    return res;
}

std::string ProbeUdp() {
    SOCKET s = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_NO_HANDLE_INHERIT);
    if (s == INVALID_SOCKET) return ClassifyWsa(WSAGetLastError());
    u_long nonBlocking = 1;
    ioctlsocket(s, FIONBIO, &nonBlocking);
    // DNS-запрос example.com A, id 0x1234 (29 байт) — как в прежнем C# пробнике
    static const unsigned char q[] = {0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm',
                                      'p',  'l',  'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1};
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(53);
    to.sin_addr.s_addr = htonl(0x01010101);  // 1.1.1.1
    std::string res;
    if (sendto(s, reinterpret_cast<const char*>(q), sizeof q, 0, reinterpret_cast<const sockaddr*>(&to), sizeof to) ==
        SOCKET_ERROR) {
        int err = WSAGetLastError();
        res = err == WSAEACCES ? "blocked" : err == WSAEWOULDBLOCK ? "noreply" : "error:" + std::to_string(err);
    } else {
        // Неблокирующий select вместо SO_RCVTIMEO: при сбросе пакета WFP на непривязанном сокете
        // блокирующий recvfrom() на non-overlapped WSASocket может зависать без таймаута.
        fd_set rd, ex;
        FD_ZERO(&rd);
        FD_ZERO(&ex);
        FD_SET(s, &rd);
        FD_SET(s, &ex);
        timeval tv{1, 500000};
        int sr = select(0, &rd, nullptr, &ex, &tv);
        if (sr == 0) {
            res = "noreply";
        } else if (sr == SOCKET_ERROR) {
            res = ClassifyWsa(WSAGetLastError());
        } else if (FD_ISSET(s, &ex)) {
            int soErr = 0;
            int len = sizeof soErr;
            getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &len);
            res = soErr == WSAEACCES ? "blocked" : "error:" + std::to_string(soErr);
        } else {
            char buf[512];
            sockaddr_in from{};
            int fromLen = sizeof from;
            if (recvfrom(s, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&from), &fromLen) != SOCKET_ERROR) {
                res = "open";
            } else {
                int err = WSAGetLastError();
                res = err == WSAETIMEDOUT || err == WSAEWOULDBLOCK ? "noreply"
                    : err == WSAEACCES                             ? "blocked"
                                                                   : "error:" + std::to_string(err);
            }
        }
    }
    closesocket(s);
    return res;
}

int RunProbe(int loopbackPort) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        Out("tcp=error:wsa tcp6=error:wsa udp=error:wsa lo=error:wsa\n");
        return 0;
    }
    sockaddr_in v4{};
    v4.sin_family = AF_INET;
    v4.sin_port = htons(443);
    v4.sin_addr.s_addr = htonl(0x01010101);  // 1.1.1.1

    sockaddr_in6 v6{};
    v6.sin6_family = AF_INET6;
    v6.sin6_port = htons(443);
    static const unsigned char cf6[16] = {0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11};
    memcpy(&v6.sin6_addr, cf6, sizeof cf6);  // 2606:4700:4700::1111

    sockaddr_in lo{};
    lo.sin_family = AF_INET;
    lo.sin_port = htons(static_cast<u_short>(loopbackPort));
    lo.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    const std::string tcp = ProbeTcp(reinterpret_cast<const sockaddr*>(&v4), sizeof v4, AF_INET);
    const std::string tcp6 = ProbeTcp(reinterpret_cast<const sockaddr*>(&v6), sizeof v6, AF_INET6);
    const std::string udp = ProbeUdp();
    const std::string loRes = ProbeTcp(reinterpret_cast<const sockaddr*>(&lo), sizeof lo, AF_INET);
    Out("tcp=" + tcp + " tcp6=" + tcp6 + " udp=" + udp + " lo=" + loRes + "\n");
    WSACleanup();
    return 0;
}

}  // namespace

// ============================================================================================================
// Точка входа
// ============================================================================================================

int wmain(int argc, wchar_t** argv) {
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    HeapSetInformation(nullptr, HeapEnableTerminationOnCorruption, nullptr, 0);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX | SEM_NOGPFAULTERRORBOX);

    if (argc < 2) {
        Out("usage: persona-guard --guard | --sync-once | --probe <port> | --version | --rule-name <path>\n");
        return 64;
    }
    const std::wstring_view mode = argv[1];
    if (mode == L"--version") {
        Out("persona-guard " + std::to_string(kGuardVersion) + "\n");
        return 0;
    }
    if (mode == L"--rule-name") {
        if (argc < 3) return 64;
        const std::wstring name = RuleNameFromNorm(NormalizePath(argv[2]));
        if (name.empty()) return 3;
        OutW(name + L"\n");
        return 0;
    }
    if (mode == L"--probe") {
        int port = 0;
        if (argc > 2) {
            unsigned long v = wcstoul(argv[2], nullptr, 10);
            if (v <= 65535) port = static_cast<int>(v);
        }
        return RunProbe(port);
    }
    if (mode == L"--sync-once") return RunSyncOnce();
    if (mode == L"--guard") return RunGuard();
    Out("persona-guard: неизвестный режим\n");
    return 64;
}
