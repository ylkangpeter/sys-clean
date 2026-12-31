#include "ui/i18n.hpp"
#include "engine/win_utils.hpp"

#include <shellapi.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <shobjidl.h>

#include <algorithm>
#include <cstdio>
#include <cwctype>
#include <unordered_set>

namespace sysclean::util {

namespace {

bool IsGuidChar(wchar_t c) {
    return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F') || c == L'-';
}

bool StripVersionSuffix(std::wstring& s) {
    // Trim trailing version/arch markers like " 2.4.1", " x64", " setup", " v3"
    bool changed = false;
    while (!s.empty()) {
        size_t pos = s.find_last_of(L" _-");
        if (pos == std::wstring::npos || pos + 1 >= s.size()) break;
        std::wstring tail = s.substr(pos + 1);
        bool allVer = true;
        bool hasDigit = false;
        for (wchar_t c : tail) {
            if (iswdigit(c)) {
                hasDigit = true;
            } else if (c != L'.' && c != L'v' && c != L'r') {
                allVer = false;
                break;
            }
        }
        bool isArch = (tail == L"x64" || tail == L"x86" || tail == L"amd64" || tail == L"arm64" ||
                       tail == L"win32" || tail == L"win64" || tail == L"64bit" || tail == L"32bit" ||
                       tail == L"setup" || tail == L"installer" || tail == L"portable" || tail == L"edition");
        if ((allVer && hasDigit) || isArch) {
            s.resize(pos);
            changed = true;
        } else {
            break;
        }
    }
    return changed;
}

} // namespace

std::string WideToUtf8(std::wstring_view wide) {
    if (wide.empty()) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWide(std::string_view utf8) {
    if (utf8.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), needed);
    return out;
}

std::wstring ToLower(std::wstring_view s) {
    std::wstring out(s);
    for (wchar_t& c : out) {
        c = static_cast<wchar_t>(towlower(c));
    }
    return out;
}

std::wstring Trim(std::wstring_view s) {
    size_t start = 0;
    while (start < s.size() && iswspace(s[start])) ++start;
    size_t end = s.size();
    while (end > start && iswspace(s[end - 1])) --end;
    return std::wstring(s.substr(start, end - start));
}

std::wstring ToLowerTrim(std::wstring_view s) {
    return ToLower(Trim(s));
}

std::wstring NormalizeAppToken(std::wstring_view s) {
    std::wstring lower = ToLowerTrim(s);
    // Remove parenthetical metadata like "(64-bit)" or "(User)"
    std::wstring stripped;
    int depth = 0;
    for (wchar_t c : lower) {
        if (c == L'(' || c == L'[') {
            ++depth;
        } else if (c == L')' || c == L']') {
            if (depth > 0) --depth;
        } else if (depth == 0) {
            stripped.push_back(c);
        }
    }
    stripped = Trim(stripped);
    StripVersionSuffix(stripped);
    std::wstring token;
    token.reserve(stripped.size());
    for (wchar_t c : stripped) {
        if (iswalnum(c) || c >= 0x4E00) {
            token.push_back(c);
        }
    }
    return token;
}

bool StartsWithI(std::wstring_view s, std::wstring_view prefix) {
    if (prefix.size() > s.size()) return false;
    return _wcsnicmp(s.data(), prefix.data(), prefix.size()) == 0;
}

bool EndsWithI(std::wstring_view s, std::wstring_view suffix) {
    if (suffix.size() > s.size()) return false;
    return _wcsnicmp(s.data() + (s.size() - suffix.size()), suffix.data(), suffix.size()) == 0;
}

bool EqualsI(std::wstring_view a, std::wstring_view b) {
    if (a.size() != b.size()) return false;
    return _wcsnicmp(a.data(), b.data(), a.size()) == 0;
}

std::wstring NormalizeSlashes(std::wstring path) {
    for (wchar_t& c : path) {
        if (c == L'/') c = L'\\';
    }
    // Collapse redundant inner backslashes except leading UNC or extended-length prefix
    std::wstring out;
    out.reserve(path.size());
    size_t i = 0;
    if (path.size() >= 4 && path.compare(0, 4, L"\\\\?\\") == 0) {
        out = L"\\\\?\\";
        i = 4;
    } else if (path.size() >= 2 && path[0] == L'\\' && path[1] == L'\\') {
        out = L"\\\\";
        i = 2;
    }
    bool prevSlash = false;
    for (; i < path.size(); ++i) {
        wchar_t c = path[i];
        if (c == L'\\') {
            if (!prevSlash) out.push_back(c);
            prevSlash = true;
        } else {
            out.push_back(c);
            prevSlash = false;
        }
    }
    return out;
}

std::wstring TrimTrailingSlash(std::wstring path) {
    size_t minLen = 3;
    if (StartsWithI(path, L"\\\\?\\") && path.size() >= 7 && iswalpha(path[4]) && path[5] == L':' && path[6] == L'\\') {
        minLen = 7;
    }
    while (path.size() > minLen && (path.back() == L'\\' || path.back() == L'/')) {
        path.pop_back();
    }
    return path;
}

std::wstring JoinPath(const std::wstring& dir, const std::wstring& name) {
    if (dir.empty()) return name;
    if (name.empty()) return dir;
    if (dir.back() == L'\\' || dir.back() == L'/') {
        return dir + name;
    }
    return dir + L'\\' + name;
}

std::wstring GetFileName(const std::wstring& path) {
    std::wstring trimmed = TrimTrailingSlash(NormalizeSlashes(path));
    size_t pos = trimmed.find_last_of(L'\\');
    if (pos == std::wstring::npos) return trimmed;
    return trimmed.substr(pos + 1);
}

std::wstring GetParentDir(const std::wstring& path) {
    std::wstring trimmed = TrimTrailingSlash(NormalizeSlashes(path));
    size_t pos = trimmed.find_last_of(L'\\');
    if (pos == std::wstring::npos) return {};
    if (pos == 2 && trimmed.size() >= 3 && trimmed[1] == L':') {
        return trimmed.substr(0, 3);
    }
    return trimmed.substr(0, pos);
}

std::wstring GetExtensionLower(const std::wstring& path) {
    std::wstring name = GetFileName(path);
    size_t dot = name.find_last_of(L'.');
    if (dot == std::wstring::npos) return {};
    return ToLower(name.substr(dot));
}

std::wstring StripQuotes(std::wstring_view s) {
    std::wstring t = Trim(s);
    if (t.size() >= 2 && t.front() == L'"' && t.back() == L'"') {
        return t.substr(1, t.size() - 2);
    }
    return t;
}

std::wstring ToLongPath(const std::wstring& path) {
    std::wstring norm = NormalizeSlashes(path);
    if (norm.size() >= 4 && norm.compare(0, 4, L"\\\\?\\") == 0) {
        return norm;
    }
    if (norm.size() >= 240 && norm.size() >= 3 && iswalpha(norm[0]) && norm[1] == L':' && norm[2] == L'\\') {
        return L"\\\\?\\" + norm;
    }
    return norm;
}

std::wstring CanonicalKey(const std::wstring& path) {
    std::wstring norm = NormalizeSlashes(path);
    if (StartsWithI(norm, L"\\\\?\\")) {
        norm = norm.substr(4);
    }
    norm = TrimTrailingSlash(std::move(norm));
    return ToLower(norm);
}

std::wstring GetKnownFolder(REFKNOWNFOLDERID rfid) {
    PWSTR raw = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(rfid, KF_FLAG_DEFAULT, nullptr, &raw)) && raw) {
        std::wstring result(raw);
        CoTaskMemFree(raw);
        return TrimTrailingSlash(result);
    }
    return {};
}

std::wstring ExpandEnv(const std::wstring& s) {
    if (s.empty()) return {};
    DWORD needed = ExpandEnvironmentStringsW(s.c_str(), nullptr, 0);
    if (needed == 0) return s;
    std::wstring out(needed, L'\0');
    DWORD written = ExpandEnvironmentStringsW(s.c_str(), out.data(), needed);
    if (written == 0) return s;
    if (!out.empty() && out.back() == L'\0') out.pop_back();
    return out;
}

std::wstring GetEnvVar(const wchar_t* name) {
    DWORD needed = GetEnvironmentVariableW(name, nullptr, 0);
    if (needed == 0) return {};
    std::wstring out(needed, L'\0');
    DWORD written = GetEnvironmentVariableW(name, out.data(), needed);
    if (written == 0) return {};
    out.resize(written);
    return TrimTrailingSlash(out);
}

std::wstring GetWindowsDir() {
    wchar_t buf[MAX_PATH] = {};
    UINT len = GetWindowsDirectoryW(buf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return L"C:\\Windows";
    return TrimTrailingSlash(std::wstring(buf, len));
}

std::wstring GetSystemDriveRoot() {
    std::wstring win = GetWindowsDir();
    if (win.size() >= 3 && iswalpha(win[0]) && win[1] == L':') {
        return win.substr(0, 2) + L"\\";
    }
    return L"C:\\";
}

std::wstring ResolveSystemBinaryPath(const wchar_t* relativePath) {
    if (!relativePath || !*relativePath) return {};
    wchar_t sysBuf[MAX_PATH] = {};
    UINT sysLen = GetSystemDirectoryW(sysBuf, MAX_PATH);
    if (sysLen == 0 || sysLen >= MAX_PATH) return {};
    std::wstring candidate = JoinPath(std::wstring(sysBuf, sysLen), relativePath);
    DWORD attrs = GetFileAttributesW(ToLongPath(candidate).c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) || IsReparsePoint(attrs)) {
        return {};
    }
    return candidate;
}

bool IsSafeWslDistroName(std::wstring_view distro) {
    if (distro.empty() || distro.size() > 128) return false;
    if (distro.front() == L'-') return false;
    for (wchar_t c : distro) {
        bool ok = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
                  (c >= L'0' && c <= L'9') || c == L'.' || c == L'_' || c == L'-';
        if (!ok) return false;
    }
    return true;
}

bool IsOlderThanMinAge(uint64_t newestUnix, uint64_t nowUnix, int64_t minAgeSeconds) {
    if (minAgeSeconds <= 0) return true;
    if (newestUnix == 0 || newestUnix >= nowUnix) return false;
    return static_cast<int64_t>(nowUnix - newestUnix) >= minAgeSeconds;
}

std::wstring FormatBytes(uint64_t bytes) {
    wchar_t buf[64] = {};
    constexpr double KB = 1024.0;
    constexpr double MB = KB * 1024.0;
    constexpr double GB = MB * 1024.0;
    constexpr double TB = GB * 1024.0;
    if (bytes >= static_cast<uint64_t>(TB)) {
        swprintf(buf, 64, L"%.2f TB", static_cast<double>(bytes) / TB);
    } else if (bytes >= static_cast<uint64_t>(GB)) {
        swprintf(buf, 64, L"%.2f GB", static_cast<double>(bytes) / GB);
    } else if (bytes >= static_cast<uint64_t>(MB)) {
        swprintf(buf, 64, L"%.2f MB", static_cast<double>(bytes) / MB);
    } else if (bytes >= static_cast<uint64_t>(KB)) {
        swprintf(buf, 64, L"%.2f KB", static_cast<double>(bytes) / KB);
    } else {
        swprintf(buf, 64, L"%llu B", static_cast<unsigned long long>(bytes));
    }
    return buf;
}

std::wstring FormatCount(size_t count) {
    std::wstring raw = std::to_wstring(count);
    std::wstring out;
    out.reserve(raw.size() + raw.size() / 3);
    size_t len = raw.size();
    for (size_t i = 0; i < len; ++i) {
        if (i > 0 && (len - i) % 3 == 0) out.push_back(L',');
        out.push_back(raw[i]);
    }
    return out;
}

std::wstring FormatTimestampCompact() {
    SYSTEMTIME st = {};
    GetLocalTime(&st);
    wchar_t buf[32] = {};
    swprintf(buf, 32, L"%04d%02d%02d_%02d%02d%02d",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

uint64_t FileTimeToUnixSeconds(const FILETIME& ft) {
    ULARGE_INTEGER uli = {};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    constexpr uint64_t kEpochDiff100ns = 116444736000000000ULL;
    if (uli.QuadPart < kEpochDiff100ns) return 0;
    return (uli.QuadPart - kEpochDiff100ns) / 10000000ULL;
}

uint64_t NowUnixSeconds() {
    FILETIME ft = {};
    GetSystemTimeAsFileTime(&ft);
    return FileTimeToUnixSeconds(ft);
}

int64_t AgeSeconds(const FILETIME& ft) {
    uint64_t now = NowUnixSeconds();
    uint64_t t = FileTimeToUnixSeconds(ft);
    if (t == 0 || t >= now) return 0;
    return static_cast<int64_t>(now - t);
}

uint64_t CombineFileSize(DWORD high, DWORD low) {
    return (static_cast<uint64_t>(high) << 32) | static_cast<uint64_t>(low);
}

bool ReadRegString(HKEY root, const std::wstring& subKey, const wchar_t* valueName, REGSAM wowFlags, std::wstring& out) {
    out.clear();
    HKeyGuard hKey;
    if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_READ | wowFlags, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0;
    DWORD sizeBytes = 0;
    LSTATUS st = RegQueryValueExW(hKey, valueName, nullptr, &type, nullptr, &sizeBytes);
    if (st != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ) || sizeBytes == 0) {
        return false;
    }
    std::vector<wchar_t> buf(sizeBytes / sizeof(wchar_t) + 2, L'\0');
    st = RegQueryValueExW(hKey, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &sizeBytes);
    if (st != ERROR_SUCCESS) return false;
    out.assign(buf.data());
    return true;
}

bool ReadRegDword(HKEY root, const std::wstring& subKey, const wchar_t* valueName, REGSAM wowFlags, DWORD& out) {
    out = 0;
    HKeyGuard hKey;
    if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_READ | wowFlags, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0;
    DWORD sizeBytes = sizeof(DWORD);
    LSTATUS st = RegQueryValueExW(hKey, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(&out), &sizeBytes);
    return st == ERROR_SUCCESS && type == REG_DWORD;
}

bool ParseRegistryPath(const std::wstring& fullPath, HKEY& outRoot, std::wstring& outSubKey) {
    size_t slash = fullPath.find(L'\\');
    if (slash == std::wstring::npos) return false;
    std::wstring hive = ToLower(fullPath.substr(0, slash));
    outSubKey = fullPath.substr(slash + 1);
    if (hive == L"hkcu" || hive == L"hkey_current_user") {
        outRoot = HKEY_CURRENT_USER;
        return true;
    }
    if (hive == L"hklm" || hive == L"hkey_local_machine") {
        outRoot = HKEY_LOCAL_MACHINE;
        return true;
    }
    if (hive == L"hkcr" || hive == L"hkey_classes_root") {
        outRoot = HKEY_CLASSES_ROOT;
        return true;
    }
    if (hive == L"hku" || hive == L"hkey_users") {
        outRoot = HKEY_USERS;
        return true;
    }
    return false;
}

std::wstring HkeyToName(HKEY root) {
    if (root == HKEY_CURRENT_USER) return L"HKEY_CURRENT_USER";
    if (root == HKEY_LOCAL_MACHINE) return L"HKEY_LOCAL_MACHINE";
    if (root == HKEY_CLASSES_ROOT) return L"HKEY_CLASSES_ROOT";
    if (root == HKEY_USERS) return L"HKEY_USERS";
    return L"HKEY_CURRENT_USER";
}

bool RegKeyHasAnyValuesRecursive(HKEY root, const std::wstring& subKey, REGSAM wowFlags, int maxDepth) {
    if (maxDepth < 0) return true; // Conservative: assume non-empty if deeply nested
    HKeyGuard hKey;
    if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_READ | wowFlags, &hKey) != ERROR_SUCCESS) {
        return true; // Conservative on access denied
    }
    DWORD subKeyCount = 0;
    DWORD valueCount = 0;
    if (RegQueryInfoKeyW(hKey, nullptr, nullptr, nullptr, &subKeyCount, nullptr, nullptr,
                         &valueCount, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
        return true;
    }
    if (valueCount > 0) return true;
    if (subKeyCount == 0) return false;
    if (subKeyCount > 64) return true;

    wchar_t nameBuf[256] = {};
    for (DWORD i = 0; i < subKeyCount; ++i) {
        DWORD nameLen = 256;
        if (RegEnumKeyExW(hKey, i, nameBuf, &nameLen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
            std::wstring child = subKey + L"\\" + nameBuf;
            if (RegKeyHasAnyValuesRecursive(root, child, wowFlags, maxDepth - 1)) {
                return true;
            }
        } else {
            return true;
        }
    }
    return false;
}

std::string JsonEscape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

bool IsProtectedDirectoryName(std::wstring_view name) {
    std::wstring low = ToLowerTrim(name);
    if (low.empty()) return true;
    // Skip hidden dot-dirs like .vscode, .cargo, .ssh
    if (low.front() == L'.') return true;
    // Also check GUID-looking system names inside root dirs handled separately
    static const std::unordered_set<std::wstring> kProtected = {
        L"microsoft", L"microsoft shared", L"microsoft.net", L"windows",
        L"windows defender", L"windows defender advanced threat protection",
        L"windows mail", L"windows media player", L"windows nt",
        L"windows photo viewer", L"windows portable devices", L"windows security",
        L"windows sidebar", L"windowsapps", L"windowspowershell", L"powershell",
        L"common files", L"internet explorer", L"msbuild", L"reference assemblies",
        L"dotnet", L"package management", L"package cache", L"packages", L"programs",
        L"temp", L"tmp", L"connecteddevicesplatform", L"comms", L"d3dscache",
        L"diagnostics", L"fontcache", L"publishers", L"peerdistrepub",
        L"placeholdertilelogofolder", L"virtualstore", L"crashdumps", L"cef",
        L"squirrel", L"google", L"mozilla", L"apple", L"intel", L"nvidia",
        L"nvidia corporation", L"amd", L"ati technologies", L"realtek", L"dolby",
        L"synaptics", L"wacom", L"asus", L"lenovo", L"hp", L"dell", L"acer", L"msi",
        L"git", L"ssh", L"gnupg", L"pip", L"npm", L"npm-cache", L"nuget", L"yarn",
        L"pnpm", L"go-build", L"cargo", L"rustup", L"jetbrains", L"code", L"vscode",
        L"sysclean", L"installshield installation information", L"uninstall information",
        L"modifiablewindowsapps", L"software distribution", L"softwaredistribution",
        L"usoshared", L"usoprivate", L"regid.1991-06.com.microsoft",
        L"application data", L"local settings", L"history", L"cache", L"caches",
        L"start menu", L"templates", L"desktop", L"documents", L"system32", L"syswow64",
        L"classes", L"policies", L"wow6432node", L"registeredapplications", L"clients",
        L"odbc", L"netscape", L"appdatalow", L"low", L"elevateddiagnostics",
        L"tencent", L"wechat", L"qq", L"steam", L"valve", L"epic", L"epicgames",
        L"adobe", L"autodesk", L"vmware", L"oracle", L"python", L"nodejs",
        L"docker", L"wsl", L"antigravity", L"anthropic", L"openai", L"cursor",
        L"discord", L"slack", L"notion", L"obsidian", L"telegram desktop"
    };
    if (kProtected.count(low) > 0) return true;
    // Ignore simple guid-like system folder check helper fallback
    size_t guidChars = 0;
    for (wchar_t c : low) {
        if (IsGuidChar(c)) ++guidChars;
    }
    if (low.front() == L'{' && low.back() == L'}' && guidChars + 2 == low.size()) {
        return true;
    }
    return false;
}

} // namespace sysclean::util
