#include "ui/i18n.hpp"
#include "engine/protected_cleanup.hpp"
#include "engine/history.hpp"
#include "engine/win_utils.hpp"

#include <shellapi.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <shobjidl.h>

#include <algorithm>
#include <cstdio>
#include <cwctype>
#include <unordered_set>

#ifndef FOFX_RECYCLEONDELETE
#define FOFX_RECYCLEONDELETE 0x00080000
#endif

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

bool IsFixedLocalPath(const std::wstring& path) {
    if (path.size() < 3) return false;
    if (!iswalpha(path[0]) || path[1] != L':' || (path[2] != L'\\' && path[2] != L'/')) return false;
    wchar_t root[4] = {path[0], L':', L'\\', L'\0'};
    return GetDriveTypeW(root) == DRIVE_FIXED;
}

bool IsReparsePoint(DWORD attrs) {
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

bool IsCloudPlaceholder(DWORD attrs) {
    return attrs != INVALID_FILE_ATTRIBUTES &&
           (attrs & (FILE_ATTRIBUTE_OFFLINE | kFileAttrRecallOnDataAccess | kFileAttrRecallOnOpen)) != 0;
}

bool PathExistsRaw(const std::wstring& path) {
    if (path.empty()) return false;
    DWORD attrs = GetFileAttributesW(ToLongPath(path).c_str());
    return attrs != INVALID_FILE_ATTRIBUTES;
}

bool IsDirectoryRaw(const std::wstring& path) {
    if (path.empty()) return false;
    DWORD attrs = GetFileAttributesW(ToLongPath(path).c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

bool PathExistsWithWow64Check(const std::wstring& path) {
    std::wstring norm = NormalizeSlashes(ExpandEnv(path));
    if (PathExistsRaw(norm)) return true;

    std::wstring lower = ToLower(norm);
    // Check Program Files <-> Program Files (x86)
    size_t pf86Pos = lower.find(L"\\program files (x86)\\");
    if (pf86Pos != std::wstring::npos) {
        std::wstring alt = norm.substr(0, pf86Pos) + L"\\Program Files\\" + norm.substr(pf86Pos + 21);
        if (PathExistsRaw(alt)) return true;
    } else {
        size_t pfPos = lower.find(L"\\program files\\");
        if (pfPos != std::wstring::npos) {
            std::wstring alt = norm.substr(0, pfPos) + L"\\Program Files (x86)\\" + norm.substr(pfPos + 15);
            if (PathExistsRaw(alt)) return true;
        }
    }

    // Check SysWOW64 <-> System32
    size_t wowPos = lower.find(L"\\syswow64\\");
    if (wowPos != std::wstring::npos) {
        std::wstring alt = norm.substr(0, wowPos) + L"\\System32\\" + norm.substr(wowPos + 10);
        if (PathExistsRaw(alt)) return true;
    } else {
        size_t sys32Pos = lower.find(L"\\system32\\");
        if (sys32Pos != std::wstring::npos) {
            std::wstring alt = norm.substr(0, sys32Pos) + L"\\SysWOW64\\" + norm.substr(sys32Pos + 10);
            if (PathExistsRaw(alt)) return true;
        }
    }
    return false;
}

bool IsFileUnlockedForDelete(const std::wstring& path) {
    std::wstring lp = ToLongPath(path);
    DWORD attrs = GetFileAttributesW(lp.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) ||
        IsReparsePoint(attrs) || IsCloudPlaceholder(attrs)) {
        return false;
    }
    HANDLE h = CreateFileW(
        lp.c_str(),
        DELETE | GENERIC_READ,
        0,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | 0x00100000 /* FILE_FLAG_OPEN_NO_RECALL */,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    CloseHandle(h);
    return true;
}

namespace {

uint64_t FileTimeToRaw(const FILETIME& ft) {
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
}

uint64_t CombineFileIndex(DWORD high, DWORD low) {
    return (static_cast<uint64_t>(high) << 32) | low;
}

bool IsIdentityEligibleAction(ItemActionKind kind) {
    return kind == ItemActionKind::RemoveFile ||
           kind == ItemActionKind::DeleteDirectoryTree ||
           kind == ItemActionKind::ClearDirectoryContents;
}

bool QueryFileIdentityRaw(
    const std::wstring& path,
    bool expectDir,
    BY_HANDLE_FILE_INFORMATION& outInfo) {
    if (path.empty()) return false;
    DWORD flags = FILE_FLAG_OPEN_REPARSE_POINT | 0x00100000 /* FILE_FLAG_OPEN_NO_RECALL */;
    if (expectDir) flags |= FILE_FLAG_BACKUP_SEMANTICS;
    HANDLE h = CreateFileW(
        ToLongPath(path).c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        flags,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    BOOL ok = GetFileInformationByHandle(h, &outInfo);
    CloseHandle(h);
    if (!ok) return false;
    if (IsReparsePoint(outInfo.dwFileAttributes) || IsCloudPlaceholder(outInfo.dwFileAttributes)) {
        return false;
    }
    bool isDir = (outInfo.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    return isDir == expectDir;
}

// Capture each object with its own handle. Never descend through a link, or
// accept a partial enumeration as a snapshot authorizing recursive cleanup.
bool ReadIdentity(CleanItem& item) {
    BY_HANDLE_FILE_INFORMATION info{};
    const bool directory = item.actionKind != ItemActionKind::RemoveFile;
    if (!QueryFileIdentityRaw(item.path, directory, info)) return false;
    item.volumeSerial = info.dwVolumeSerialNumber;
    item.fileIndex = CombineFileIndex(info.nFileIndexHigh, info.nFileIndexLow);
    item.creationTimeRaw = FileTimeToRaw(info.ftCreationTime);
    item.writeTimeRaw = FileTimeToRaw(info.ftLastWriteTime);
    if (!directory) {
        item.sizeBytes = CombineFileSize(info.nFileSizeHigh, info.nFileSizeLow);
        item.lastModifiedUnix = FileTimeToUnixSeconds(info.ftLastWriteTime);
    }
    return item.fileIndex != 0;
}

bool MatchesIdentity(const CleanItem& item) {
    CleanItem current;
    current.path = item.path;
    current.actionKind = item.actionKind;
    return ReadIdentity(current) && current.volumeSerial == item.volumeSerial &&
        current.fileIndex == item.fileIndex && current.creationTimeRaw == item.creationTimeRaw &&
        current.writeTimeRaw == item.writeTimeRaw &&
        (item.actionKind != ItemActionKind::RemoveFile || current.sizeBytes == item.sizeBytes);
}

bool CaptureIdentity(CleanItem& item, const std::atomic<bool>* cancel, unsigned depth, size_t& remaining) {
    if ((cancel && cancel->load()) || depth > 17 || !remaining || !ReadIdentity(item)) return false;
    --remaining;
    if (item.actionKind != ItemActionKind::RemoveFile) {
        auto children = std::make_shared<std::vector<CleanItem>>();
        WIN32_FIND_DATAW fd{};
        FindGuard find(FindFirstFileW(JoinPath(ToLongPath(item.path), L"*").c_str(), &fd));
        if (!find.valid()) return false;
        uint64_t bytes = 0, newest = 0;
        do {
            if (cancel && cancel->load()) return false;
            if (!wcscmp(fd.cFileName,L".") || !wcscmp(fd.cFileName,L"..")) continue;
            if (IsReparsePoint(fd.dwFileAttributes) || IsCloudPlaceholder(fd.dwFileAttributes)) {
                // Only a retained root can safely omit a direct child.
                if (item.actionKind != ItemActionKind::ClearDirectoryContents) return false;
                ++item.excludedChildren;
                continue;
            }
            auto& child = children->emplace_back();
            child.path = JoinPath(item.path, fd.cFileName);
            child.actionKind = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                ? ItemActionKind::DeleteDirectoryTree : ItemActionKind::RemoveFile;
            if (!CaptureIdentity(child, cancel, depth+1, remaining)) return false;
            bytes += child.sizeBytes;
            newest = (std::max)(newest, child.lastModifiedUnix);
        } while (FindNextFileW(find, &fd));
        if (GetLastError() != ERROR_NO_MORE_FILES || !MatchesIdentity(item)) return false;
        if (item.sizeBytes && item.sizeBytes != bytes) return false;
        item.sizeBytes = bytes;
        item.lastModifiedUnix = newest;
        std::sort(children->begin(), children->end(), [](const auto& a,const auto& b){return a.path < b.path;});
        item.children = std::move(children);
    }
    item.hasIdentity = true;
    return true;
}
} // namespace

bool PopulateCleanItemIdentity(CleanItem& item, const std::atomic<bool>* cancel) {
    item.hasIdentity = false;
    item.children.reset();
    item.excludedChildren = 0;
    size_t remaining = 60001;
    const auto measuredBytes = item.sizeBytes, measuredTime = item.lastModifiedUnix;
    if (!IsIdentityEligibleAction(item.actionKind) || !CaptureIdentity(item,cancel,0,remaining)) return false;
    if ((measuredBytes && measuredBytes != item.sizeBytes) ||
        (measuredTime && item.lastModifiedUnix && measuredTime != item.lastModifiedUnix)) {
        item.hasIdentity = false;
        return false;
    }
    return true;
}

bool VerifyCleanItemIdentity(const CleanItem& item, const std::atomic<bool>* cancel) {
    if (!IsIdentityEligibleAction(item.actionKind)) return true;
    if (!item.hasIdentity || (cancel && cancel->load()) || !MatchesIdentity(item)) return false;
    if (item.actionKind == ItemActionKind::RemoveFile) return true;
    if (!item.children) return false;
    WIN32_FIND_DATAW fd{};
    FindGuard find(FindFirstFileW(JoinPath(ToLongPath(item.path), L"*").c_str(), &fd));
    if (!find.valid()) return false;
    size_t count = 0, excluded = 0;
    const auto& children = *item.children;
    do {
        if (cancel && cancel->load()) return false;
        if (!wcscmp(fd.cFileName,L".") || !wcscmp(fd.cFileName,L"..")) continue;
        if (IsReparsePoint(fd.dwFileAttributes) || IsCloudPlaceholder(fd.dwFileAttributes)) {
            ++excluded;
            continue;
        }
        const auto path = JoinPath(item.path,fd.cFileName);
        auto child = std::lower_bound(children.begin(), children.end(), path,
            [](const auto& entry,const auto& name){return entry.path < name;});
        if (child == children.end() || child->path != path || !VerifyCleanItemIdentity(*child,cancel)) return false;
        ++count;
    } while (FindNextFileW(find,&fd));
    return GetLastError() == ERROR_NO_MORE_FILES && count == children.size() &&
        excluded == item.excludedChildren && MatchesIdentity(item);
}

bool IsSystemHostBinary(const std::wstring& exePath) {
    std::wstring name = ToLower(GetFileName(exePath));
    static const std::unordered_set<std::wstring> kHosts = {
        L"msiexec.exe", L"rundll32.exe", L"cmd.exe", L"powershell.exe", L"pwsh.exe",
        L"wscript.exe", L"cscript.exe", L"regsvr32.exe", L"explorer.exe", L"svchost.exe",
        L"dllhost.exe", L"conhost.exe", L"mshta.exe", L"control.exe", L"mmc.exe",
        L"schtasks.exe", L"sc.exe", L"reg.exe", L"dism.exe", L"sfc.exe",
        L"wuauclt.exe", L"sihost.exe", L"taskhostw.exe", L"ctfmon.exe", L"dwm.exe",
        L"winlogon.exe", L"services.exe", L"lsass.exe", L"csrss.exe", L"smss.exe",
        L"runtimebroker.exe", L"securityhealthsystray.exe", L"winget.exe"
    };
    return kHosts.count(name) > 0;
}

std::wstring ExtractExecutableFromCommand(const std::wstring& cmdLine) {
    std::wstring cmd = Trim(ExpandEnv(cmdLine));
    if (cmd.empty()) return {};

    std::wstring candidate;
    if (cmd.front() == L'"') {
        size_t closeQ = cmd.find(L'"', 1);
        if (closeQ == std::wstring::npos) return {};
        candidate = cmd.substr(1, closeQ - 1);
    } else {
        // Handle unquoted paths containing spaces by finding ".exe"
        std::wstring lower = ToLower(cmd);
        size_t exePos = lower.find(L".exe");
        if (exePos != std::wstring::npos) {
            size_t endPos = exePos + 4;
            // Ensure boundary after .exe
            if (endPos == cmd.size() || iswspace(cmd[endPos]) || cmd[endPos] == L',' || cmd[endPos] == L'"') {
                candidate = cmd.substr(0, endPos);
            }
        }
        if (candidate.empty()) {
            size_t sp = cmd.find(L' ');
            candidate = (sp == std::wstring::npos) ? cmd : cmd.substr(0, sp);
        }
    }

    candidate = Trim(StripQuotes(candidate));
    if (candidate.size() >= 4 && StartsWithI(candidate, L"\\??\\")) {
        candidate = candidate.substr(4);
    }
    if (StartsWithI(candidate, L"System32\\")) {
        candidate = JoinPath(GetWindowsDir(), candidate);
    }
    if (StartsWithI(candidate, L"SysWOW64\\")) {
        candidate = JoinPath(GetWindowsDir(), candidate);
    }
    if (IsSystemHostBinary(candidate)) return {};

    // Reject URLs or bare filenames without drive letter
    if (!IsFixedLocalPath(candidate)) return {};
    return NormalizeSlashes(candidate);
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

namespace {

void MeasureTreeImpl(
    const std::wstring& dirPath,
    const std::atomic<bool>& cancelFlag,
    int depth,
    int maxDepth,
    size_t maxFiles,
    TreeStats& stats) {
    if (depth > maxDepth || cancelFlag.load(std::memory_order_relaxed)) {
        if (depth > maxDepth) stats.hitLimit = true;
        return;
    }
    if (stats.fileCount >= maxFiles) {
        stats.hitLimit = true;
        return;
    }

    std::wstring search = JoinPath(ToLongPath(dirPath), L"*");
    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH));
    if (!fg.valid()) return;

    do {
        if (cancelFlag.load(std::memory_order_relaxed)) return;
        const wchar_t* name = wfd.cFileName;
        if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) {
            continue;
        }
        if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes)) {
            continue;
        }
        std::wstring full = JoinPath(dirPath, name);
        if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            ++stats.dirCount;
            MeasureTreeImpl(full, cancelFlag, depth + 1, maxDepth, maxFiles, stats);
        } else {
            ++stats.fileCount;
            stats.totalBytes += CombineFileSize(wfd.nFileSizeHigh, wfd.nFileSizeLow);
            uint64_t ts = FileTimeToUnixSeconds(wfd.ftLastWriteTime);
            if (ts > stats.newestWriteUnix) stats.newestWriteUnix = ts;

            std::wstring ext = GetExtensionLower(name);
            if (ext == L".exe" || ext == L".sys" || ext == L".msi") {
                stats.hasStrongExecutable = true;
                stats.hasExecutable = true;
            } else if (ext == L".dll" || ext == L".ocx" || ext == L".cpl" || ext == L".scr") {
                stats.hasExecutable = true;
            }
            if (stats.fileCount >= maxFiles) {
                stats.hitLimit = true;
                return;
            }
        }
    } while (FindNextFileW(fg, &wfd));
}

} // namespace

TreeStats MeasureDirectoryTree(
    const std::wstring& dirPath,
    const std::atomic<bool>& cancelFlag,
    int maxDepth,
    size_t maxFiles) {
    TreeStats stats;
    DWORD attrs = GetFileAttributesW(ToLongPath(dirPath).c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || IsReparsePoint(attrs) || !(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        return stats;
    }
    MeasureTreeImpl(dirPath, cancelFlag, 0, maxDepth, maxFiles, stats);
    return stats;
}

bool DeleteScannedEntry(const CleanItem& item, DeleteStats& stats, size_t& changed) {
    // Check the same handle we mark for deletion. Never reopen by name after
    // verification. Directory writes are expected while removing our children.
    const bool dir = item.actionKind == ItemActionKind::DeleteDirectoryTree;
    if (!item.hasIdentity || (!dir && item.actionKind != ItemActionKind::RemoveFile)) {
        ++changed;
        return false;
    }
    const auto path = ToLongPath(item.path);
    const DWORD attrs = GetFileAttributesW(path.c_str());
    DWORD access = FILE_READ_ATTRIBUTES | DELETE;
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY)) access |= FILE_WRITE_ATTRIBUTES;
    HANDLE handle = CreateFileW(path.c_str(), access, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | (dir ? FILE_FLAG_BACKUP_SEMANTICS : 0), nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) ++changed;
        else if (error == ERROR_ACCESS_DENIED || error == ERROR_SHARING_VIOLATION || error == ERROR_LOCK_VIOLATION)
            ++stats.skippedLocked;
        else ++stats.errors;
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    const bool matches = GetFileInformationByHandle(handle,&info) &&
        !IsReparsePoint(info.dwFileAttributes) && !IsCloudPlaceholder(info.dwFileAttributes) &&
        bool(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == dir && info.dwVolumeSerialNumber == item.volumeSerial &&
        CombineFileIndex(info.nFileIndexHigh,info.nFileIndexLow) == item.fileIndex &&
        FileTimeToRaw(info.ftCreationTime) == item.creationTimeRaw &&
        (dir || (FileTimeToRaw(info.ftLastWriteTime) == item.writeTimeRaw &&
                 CombineFileSize(info.nFileSizeHigh,info.nFileSizeLow) == item.sizeBytes));
    if (!matches) {
        CloseHandle(handle);
        ++changed;
        return false;
    }
    FILE_BASIC_INFO basic{};
    bool cleared = false;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_READONLY) {
        basic.FileAttributes = info.dwFileAttributes & ~FILE_ATTRIBUTE_READONLY;
        if (!basic.FileAttributes) basic.FileAttributes = FILE_ATTRIBUTE_NORMAL;
        cleared = SetFileInformationByHandle(handle,FileBasicInfo,&basic,sizeof basic);
    }
    FILE_DISPOSITION_INFO disposition{TRUE};
    bool removed = SetFileInformationByHandle(handle,FileDispositionInfo,&disposition,sizeof disposition);
    if (!removed && cleared) {
        basic.FileAttributes = info.dwFileAttributes;
        if (!SetFileInformationByHandle(handle,FileBasicInfo,&basic,sizeof basic)) ++stats.errors;
    }
    CloseHandle(handle);
    if (!removed) ++stats.skippedLocked;
    else if (!dir) { ++stats.filesDeleted; stats.bytesDeleted += item.sizeBytes; }
    return removed;
}

bool DeleteSingleFileFast(const std::wstring& path, DeleteStats& stats) {
    std::wstring lp = ToLongPath(path);
    DWORD attrs = GetFileAttributesW(lp.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED || err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION) {
            ++stats.skippedLocked;
        } else if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND) {
            ++stats.errors;
        }
        return false;
    }
    if (IsReparsePoint(attrs) || IsCloudPlaceholder(attrs)) {
        ++stats.skippedLocked;
        return false;
    }

    WIN32_FILE_ATTRIBUTE_DATA fad = {};
    uint64_t fileSize = 0;
    if (GetFileAttributesExW(lp.c_str(), GetFileExInfoStandard, &fad)) {
        fileSize = CombineFileSize(fad.nFileSizeHigh, fad.nFileSizeLow);
    }

    if (DeleteFileW(lp.c_str())) {
        stats.bytesDeleted += fileSize;
        ++stats.filesDeleted;
        return true;
    }
    DWORD err = GetLastError();
    if (err == ERROR_ACCESS_DENIED && (attrs & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_HIDDEN))) {
        SetFileAttributesW(lp.c_str(), FILE_ATTRIBUTE_NORMAL);
        if (DeleteFileW(lp.c_str())) {
            stats.bytesDeleted += fileSize;
            ++stats.filesDeleted;
            return true;
        }
        err = GetLastError();
        SetFileAttributesW(lp.c_str(), attrs);
    }
    if (err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION || err == ERROR_ACCESS_DENIED) {
        ++stats.skippedLocked;
    } else {
        ++stats.errors;
    }
    return false;
}

namespace {

void DeleteDirectoryContentsFastImpl(
    const std::wstring& dirPath,
    const std::atomic<bool>& cancelFlag,
    DeleteStats& stats,
    bool removeRootDir,
    const std::function<void(const std::wstring& currentPath, uint64_t deltaBytes)>& onTick,
    size_t& lastTickOps,
    ULONGLONG& lastTickMs,
    uint64_t& lastTickBytes,
    std::wstring& lastTickPath) {
    auto maybeTick = [&](const std::wstring& path) {
        if (!onTick) return;
        size_t ops = stats.filesDeleted + stats.skippedLocked + stats.errors;
        ULONGLONG nowMs = GetTickCount64();
        lastTickPath = path;
        if ((ops - lastTickOps) >= 32 || (nowMs - lastTickMs) >= 150) {
            onTick(lastTickPath, lastTickBytes);
            lastTickOps = ops;
            lastTickBytes = 0;
            lastTickMs = nowMs;
        }
    };

    std::wstring lpDir = ToLongPath(dirPath);
    DWORD rootAttrs = GetFileAttributesW(lpDir.c_str());
    if (rootAttrs == INVALID_FILE_ATTRIBUTES) {
        DWORD rootErr = GetLastError();
        if (rootErr == ERROR_ACCESS_DENIED || rootErr == ERROR_SHARING_VIOLATION || rootErr == ERROR_LOCK_VIOLATION) {
            ++stats.skippedLocked;
        } else if (rootErr != ERROR_FILE_NOT_FOUND && rootErr != ERROR_PATH_NOT_FOUND) {
            ++stats.errors;
        }
        return;
    }
    // Never descend into a junction/symlink or cloud placeholder!
    if (IsCloudPlaceholder(rootAttrs)) {
        ++stats.skippedLocked;
        return;
    }
    if (IsReparsePoint(rootAttrs)) {
        if (removeRootDir) {
            RemoveDirectoryW(lpDir.c_str());
        }
        return;
    }
    if (!(rootAttrs & FILE_ATTRIBUTE_DIRECTORY)) {
        uint64_t before = stats.bytesDeleted;
        DeleteSingleFileFast(dirPath, stats);
        lastTickBytes += (stats.bytesDeleted - before);
        maybeTick(dirPath);
        return;
    }

    maybeTick(dirPath);

    std::wstring search = JoinPath(lpDir, L"*");
    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH));
    if (fg.valid()) {
        do {
            if (cancelFlag.load(std::memory_order_relaxed)) break;
            const wchar_t* name = wfd.cFileName;
            if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) {
                continue;
            }
            if (IsCloudPlaceholder(wfd.dwFileAttributes)) {
                ++stats.skippedLocked;
                maybeTick(JoinPath(dirPath, name));
                continue;
            }
            std::wstring child = JoinPath(dirPath, name);
            if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (IsReparsePoint(wfd.dwFileAttributes)) {
                    // Remove the junction link itself without touching target contents
                    RemoveDirectoryW(ToLongPath(child).c_str());
                } else {
                    DeleteDirectoryContentsFastImpl(child, cancelFlag, stats, true, onTick, lastTickOps, lastTickMs, lastTickBytes, lastTickPath);
                }
            } else if (IsReparsePoint(wfd.dwFileAttributes)) {
                ++stats.skippedLocked;
                maybeTick(child);
            } else {
                uint64_t before = stats.bytesDeleted;
                DeleteSingleFileFast(child, stats);
                lastTickBytes += (stats.bytesDeleted - before);
                maybeTick(child);
            }
        } while (FindNextFileW(fg, &wfd));
        if (!cancelFlag.load(std::memory_order_relaxed)) {
            DWORD enumErr = GetLastError();
            if (enumErr != ERROR_NO_MORE_FILES && enumErr != ERROR_SUCCESS) {
                if (enumErr == ERROR_ACCESS_DENIED || enumErr == ERROR_SHARING_VIOLATION || enumErr == ERROR_LOCK_VIOLATION) {
                    ++stats.skippedLocked;
                } else {
                    ++stats.errors;
                }
            }
        }
    } else {
        DWORD enumErr = GetLastError();
        if (enumErr == ERROR_ACCESS_DENIED || enumErr == ERROR_SHARING_VIOLATION || enumErr == ERROR_LOCK_VIOLATION) {
            ++stats.skippedLocked;
        } else if (enumErr != ERROR_FILE_NOT_FOUND && enumErr != ERROR_PATH_NOT_FOUND) {
            ++stats.errors;
        }
    }

    if (removeRootDir && !cancelFlag.load(std::memory_order_relaxed)) {
        if (rootAttrs & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_SYSTEM)) {
            SetFileAttributesW(lpDir.c_str(), rootAttrs & ~(FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_SYSTEM));
        }
        if (!RemoveDirectoryW(lpDir.c_str())) {
            DWORD err = GetLastError();
            if (rootAttrs & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_SYSTEM))
                SetFileAttributesW(lpDir.c_str(), rootAttrs);
            if (err == ERROR_DIR_NOT_EMPTY || err == ERROR_SHARING_VIOLATION || err == ERROR_ACCESS_DENIED) {
                ++stats.skippedLocked;
            }
        }
    }
}

} // namespace

bool DeleteDirectoryContentsFast(
    const std::wstring& dirPath,
    const std::atomic<bool>& cancelFlag,
    DeleteStats& stats,
    bool removeRootDir,
    const std::function<void(const std::wstring& currentPath, uint64_t deltaBytes)>& onTick) {
    size_t lastTickOps = stats.filesDeleted + stats.skippedLocked + stats.errors;
    ULONGLONG lastTickMs = GetTickCount64();
    uint64_t lastTickBytes = 0;
    std::wstring lastTickPath = dirPath;
    DeleteDirectoryContentsFastImpl(dirPath, cancelFlag, stats, removeRootDir, onTick, lastTickOps, lastTickMs, lastTickBytes, lastTickPath);
    if (onTick && (lastTickBytes > 0 || (stats.filesDeleted + stats.skippedLocked + stats.errors) > lastTickOps)) {
        onTick(lastTickPath, lastTickBytes);
    }
    return true;
}

namespace {

thread_local RecycleExecutorFn* g_threadRecycleOverride = nullptr;

bool IsCancelHresult(HRESULT hr) {
    return hr == E_ABORT ||
           hr == HRESULT_FROM_WIN32(ERROR_CANCELLED) ||
           hr == static_cast<HRESULT>(0x80270000L); // COPYENGINE_E_USER_CANCELLED
}

RecycleItemStatus ClassifyRecycleFailure(HRESULT hr) {
    if (IsCancelHresult(hr)) {
        return RecycleItemStatus::Cancelled;
    }
    if (hr == HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED) ||
        hr == HRESULT_FROM_WIN32(ERROR_FILENAME_EXCED_RANGE) ||
        hr == CO_E_PATHTOOLONG ||
        (static_cast<uint32_t>(hr) >= 0x80270030U && static_cast<uint32_t>(hr) <= 0x8027003FU)) {
        return RecycleItemStatus::SkippedUnsupported;
    }
    if (hr == HRESULT_FROM_WIN32(ERROR_SHARING_VIOLATION) ||
        hr == HRESULT_FROM_WIN32(ERROR_LOCK_VIOLATION) ||
        hr == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED) ||
        hr == E_ACCESSDENIED ||
        hr == static_cast<HRESULT>(0x80270004L) || // COPYENGINE_E_SHARING_VIOLATION_SRC
        hr == static_cast<HRESULT>(0x8027000AL)) { // COPYENGINE_E_ACCESS_DENIED_SRC
        return RecycleItemStatus::SkippedLocked;
    }
    return RecycleItemStatus::Failed;
}

} // namespace

RecycleProgressSink::RecycleProgressSink(size_t itemIndex, const std::atomic<bool>& cancelFlag, VerifyFn verifyFn)
    : itemIndex_(itemIndex), cancelFlag_(cancelFlag), verifyFn_(std::move(verifyFn)) {}

HRESULT STDMETHODCALLTYPE RecycleProgressSink::QueryInterface(REFIID riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (riid == IID_IUnknown || riid == IID_IFileOperationProgressSink) {
        *ppv = static_cast<IFileOperationProgressSink*>(this);
        AddRef();
        return S_OK;
    }
    *ppv = nullptr;
    return E_NOINTERFACE;
}

ULONG STDMETHODCALLTYPE RecycleProgressSink::AddRef() {
    return static_cast<ULONG>(InterlockedIncrement(&refCount_));
}

ULONG STDMETHODCALLTYPE RecycleProgressSink::Release() {
    ULONG rc = static_cast<ULONG>(InterlockedDecrement(&refCount_));
    if (rc == 0) delete this;
    return rc;
}

HRESULT STDMETHODCALLTYPE RecycleProgressSink::StartOperations() { return S_OK; }
HRESULT STDMETHODCALLTYPE RecycleProgressSink::FinishOperations(HRESULT) { return S_OK; }
HRESULT STDMETHODCALLTYPE RecycleProgressSink::PreRenameItem(DWORD, IShellItem*, LPCWSTR) { return S_OK; }
HRESULT STDMETHODCALLTYPE RecycleProgressSink::PostRenameItem(DWORD, IShellItem*, LPCWSTR, HRESULT, IShellItem*) { return S_OK; }
HRESULT STDMETHODCALLTYPE RecycleProgressSink::PreMoveItem(DWORD, IShellItem*, IShellItem*, LPCWSTR) { return S_OK; }
HRESULT STDMETHODCALLTYPE RecycleProgressSink::PostMoveItem(DWORD, IShellItem*, IShellItem*, LPCWSTR, HRESULT, IShellItem*) { return S_OK; }
HRESULT STDMETHODCALLTYPE RecycleProgressSink::PreCopyItem(DWORD, IShellItem*, IShellItem*, LPCWSTR) { return S_OK; }
HRESULT STDMETHODCALLTYPE RecycleProgressSink::PostCopyItem(DWORD, IShellItem*, IShellItem*, LPCWSTR, HRESULT, IShellItem*) { return S_OK; }

HRESULT STDMETHODCALLTYPE RecycleProgressSink::PreDeleteItem(DWORD dwFlags, IShellItem*) {
    if (cancelFlag_.load(std::memory_order_relaxed)) {
        return HRESULT_FROM_WIN32(ERROR_CANCELLED);
    }
    if ((dwFlags & TSF_DELETE_RECYCLE_IF_POSSIBLE) == 0) {
        if (itemIndex_ != SIZE_MAX && verifyFn_) {
            verifyFn_(itemIndex_, HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED), false);
        }
        return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
    }
    return S_OK;
}

HRESULT STDMETHODCALLTYPE RecycleProgressSink::PostDeleteItem(DWORD, IShellItem*, HRESULT hrDelete, IShellItem* psiNewlyCreated) {
    if (itemIndex_ != SIZE_MAX && verifyFn_) {
        bool verified = SUCCEEDED(hrDelete) && (psiNewlyCreated != nullptr);
        HRESULT effectiveHr = verified ? hrDelete : (FAILED(hrDelete) ? hrDelete : E_FAIL);
        verifyFn_(itemIndex_, effectiveHr, verified);
    }
    return S_OK;
}

HRESULT STDMETHODCALLTYPE RecycleProgressSink::PreNewItem(DWORD, IShellItem*, LPCWSTR) { return S_OK; }
HRESULT STDMETHODCALLTYPE RecycleProgressSink::PostNewItem(DWORD, IShellItem*, LPCWSTR, LPCWSTR, DWORD, HRESULT, IShellItem*) { return S_OK; }

HRESULT STDMETHODCALLTYPE RecycleProgressSink::UpdateProgress(UINT, UINT) {
    if (cancelFlag_.load(std::memory_order_relaxed)) {
        return HRESULT_FROM_WIN32(ERROR_CANCELLED);
    }
    return S_OK;
}

HRESULT STDMETHODCALLTYPE RecycleProgressSink::ResetTimer() { return S_OK; }
HRESULT STDMETHODCALLTYPE RecycleProgressSink::PauseTimer() { return S_OK; }
HRESULT STDMETHODCALLTYPE RecycleProgressSink::ResumeTimer() { return S_OK; }

namespace {

HRESULT ExecuteIFileOperationRecycle(
    const std::vector<std::wstring>& paths,
    const std::atomic<bool>& cancelFlag,
    const std::function<void(size_t index, HRESULT hr, bool verifiedRecycled)>& onItemVerified) {
    if (paths.empty()) return S_OK;
    if (cancelFlag.load(std::memory_order_relaxed)) {
        return HRESULT_FROM_WIN32(ERROR_CANCELLED);
    }

    ComGuard com(COINIT_APARTMENTTHREADED);
    IFileOperation* pfo = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_FileOperation, nullptr, CLSCTX_ALL, IID_IFileOperation, reinterpret_cast<void**>(&pfo));
    if (FAILED(hr) || !pfo) {
        return FAILED(hr) ? hr : E_FAIL;
    }

    DWORD opFlags = FOF_ALLOWUNDO | FOFX_RECYCLEONDELETE | FOF_WANTNUKEWARNING | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT;
    hr = pfo->SetOperationFlags(opFlags);
    if (FAILED(hr)) {
        pfo->Release();
        return hr;
    }

    auto* globalSink = new RecycleProgressSink(SIZE_MAX, cancelFlag, nullptr);
    DWORD cookie = 0;
    bool advised = SUCCEEDED(pfo->Advise(globalSink, &cookie));

    std::vector<bool> itemSettled(paths.size(), false);
    size_t queued = 0;
    for (size_t i = 0; i < paths.size(); ++i) {
        if (cancelFlag.load(std::memory_order_relaxed)) {
            onItemVerified(i, HRESULT_FROM_WIN32(ERROR_CANCELLED), false);
            itemSettled[i] = true;
            continue;
        }
        IShellItem* psi = nullptr;
        HRESULT hrItem = SHCreateItemFromParsingName(paths[i].c_str(), nullptr, IID_IShellItem, reinterpret_cast<void**>(&psi));
        if (FAILED(hrItem) || !psi) {
            onItemVerified(i, FAILED(hrItem) ? hrItem : E_FAIL, false);
            itemSettled[i] = true;
            continue;
        }
        auto* itemSink = new RecycleProgressSink(i, cancelFlag, [&](size_t idx, HRESULT itemHr, bool verified) {
            if (!itemSettled[idx]) {
                itemSettled[idx] = true;
                onItemVerified(idx, itemHr, verified);
            }
        });
        HRESULT hrDel = pfo->DeleteItem(psi, itemSink);
        itemSink->Release();
        psi->Release();
        if (FAILED(hrDel)) {
            if (!itemSettled[i]) {
                itemSettled[i] = true;
                onItemVerified(i, hrDel, false);
            }
        } else {
            ++queued;
        }
    }

    HRESULT hrPerform = S_OK;
    if (queued > 0) {
        hrPerform = pfo->PerformOperations();
        BOOL aborted = FALSE;
        pfo->GetAnyOperationsAborted(&aborted);
        bool wasCancelled = cancelFlag.load(std::memory_order_relaxed) || IsCancelHresult(hrPerform);
        for (size_t i = 0; i < paths.size(); ++i) {
            if (!itemSettled[i]) {
                itemSettled[i] = true;
                HRESULT fallbackHr = wasCancelled
                                         ? HRESULT_FROM_WIN32(ERROR_CANCELLED)
                                         : (FAILED(hrPerform) ? hrPerform : E_FAIL);
                onItemVerified(i, fallbackHr, false);
            }
        }
    }

    if (advised) pfo->Unadvise(cookie);
    globalSink->Release();
    pfo->Release();
    return hrPerform;
}

} // namespace

ScopedRecycleExecutorOverride::ScopedRecycleExecutorOverride(RecycleExecutorFn fn)
    : fn_(std::move(fn)), prev_(g_threadRecycleOverride) {
    g_threadRecycleOverride = fn_ ? &fn_ : nullptr;
}

ScopedRecycleExecutorOverride::~ScopedRecycleExecutorOverride() {
    g_threadRecycleOverride = static_cast<RecycleExecutorFn*>(prev_);
}

bool IsPathSupportedForRecycleBin(
    const std::wstring& path,
    std::wstring& outShellPath,
    RecycleItemStatus& outReason,
    bool checkExistence) {
    outShellPath.clear();
    std::wstring norm = TrimTrailingSlash(NormalizeSlashes(path));
    if (norm.empty()) {
        outReason = RecycleItemStatus::SkippedUnsupported;
        return false;
    }

    std::wstring stripped = StartsWithI(norm, L"\\\\?\\") ? norm.substr(4) : norm;
    if (stripped.empty() || !IsFixedLocalPath(stripped) || stripped.size() >= MAX_PATH - 4) {
        outReason = RecycleItemStatus::SkippedUnsupported;
        return false;
    }

    DWORD attrs = GetFileAttributesW(ToLongPath(stripped).c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        if (IsReparsePoint(attrs) || IsCloudPlaceholder(attrs)) {
            outReason = RecycleItemStatus::SkippedUnsupported;
            return false;
        }
    } else if (checkExistence) {
        outReason = RecycleItemStatus::Failed;
        return false;
    }

    outShellPath = std::move(stripped);
    return true;
}

RecycleBatchResult RecycleItems(
    const std::vector<RecycleRequest>& requests,
    const std::atomic<bool>& cancelFlag,
    const RecycleExecutorFn& executor,
    const std::function<void(const std::wstring& path, uint64_t deltaRecycledBytes)>& onProgress) {
    RecycleBatchResult result;
    result.items.resize(requests.size());
    if (cancelFlag.load(std::memory_order_relaxed)) {
        result.cancelled = true;
    }

    const RecycleExecutorFn* activeExec = executor ? &executor : g_threadRecycleOverride;
    bool hasMockExecutor = (activeExec != nullptr && static_cast<bool>(*activeExec));

    std::vector<size_t> supportedIndices;
    std::vector<std::wstring> supportedPaths;
    supportedIndices.reserve(requests.size());
    supportedPaths.reserve(requests.size());

    for (size_t i = 0; i < requests.size(); ++i) {
        result.items[i].path = requests[i].path;
        if (cancelFlag.load(std::memory_order_relaxed)) {
            result.items[i].status = RecycleItemStatus::Cancelled;
            result.items[i].hr = HRESULT_FROM_WIN32(ERROR_CANCELLED);
            result.cancelled = true;
            continue;
        }

        std::wstring shellPath;
        RecycleItemStatus reason = RecycleItemStatus::Failed;
        if (!IsPathSupportedForRecycleBin(requests[i].path, shellPath, reason, !hasMockExecutor)) {
            result.items[i].status = reason;
            result.items[i].hr = (reason == RecycleItemStatus::SkippedUnsupported)
                                     ? HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED)
                                     : HRESULT_FROM_WIN32(GetLastError());
            if (reason == RecycleItemStatus::SkippedUnsupported) {
                ++result.itemsSkippedUnsupported;
            } else {
                ++result.errorsCount;
            }
            continue;
        }

        supportedIndices.push_back(i);
        supportedPaths.push_back(std::move(shellPath));
    }

    constexpr size_t kChunkSize = 64;
    for (size_t offset = 0; offset < supportedPaths.size(); offset += kChunkSize) {
        size_t count = std::min(kChunkSize, supportedPaths.size() - offset);
        if (cancelFlag.load(std::memory_order_relaxed) || result.cancelled) {
            result.cancelled = true;
            for (size_t k = offset; k < supportedPaths.size(); ++k) {
                size_t origIdx = supportedIndices[k];
                result.items[origIdx].status = RecycleItemStatus::Cancelled;
                result.items[origIdx].hr = HRESULT_FROM_WIN32(ERROR_CANCELLED);
            }
            break;
        }

        // Revalidate after queueing, immediately before each Shell submission.
        std::vector<std::wstring> chunkPaths;
        std::vector<size_t> chunkIndices;
        for (size_t k = offset; k < offset + count; ++k) {
            size_t index = supportedIndices[k];
            const auto* scanned = requests[index].scanned;
            if (scanned && (scanned->path != requests[index].path ||
                            !VerifyCleanItemIdentity(*scanned, &cancelFlag))) {
                auto& skipped = result.items[index];
                if (cancelFlag.load()) {
                    skipped.status = RecycleItemStatus::Cancelled;
                    result.cancelled = true;
                } else {
                    skipped.status = RecycleItemStatus::SkippedChanged;
                    ++result.itemsSkippedChanged;
                }
                continue;
            }
            chunkIndices.push_back(index);
            chunkPaths.push_back(supportedPaths[k]);
        }
        count = chunkPaths.size();
        if (!count) continue;
        std::vector<bool> chunkReported(count, false);

        auto onVerified = [&](size_t localIdx, HRESULT hr, bool verifiedRecycled) {
            if (localIdx >= count || chunkReported[localIdx]) return;
            chunkReported[localIdx] = true;
            size_t origIdx = chunkIndices[localIdx];
            auto& itemRes = result.items[origIdx];
            itemRes.hr = hr;

            if (verifiedRecycled && SUCCEEDED(hr)) {
                itemRes.status = RecycleItemStatus::Recycled;
                itemRes.bytesRecycled = requests[origIdx].estimatedBytes;
                result.bytesRecycled += itemRes.bytesRecycled;
                ++result.itemsRecycled;
                if (onProgress) {
                    onProgress(itemRes.path, itemRes.bytesRecycled);
                }
            } else {
                itemRes.status = ClassifyRecycleFailure(hr);
                if (itemRes.status == RecycleItemStatus::Cancelled) {
                    result.cancelled = true;
                } else if (itemRes.status == RecycleItemStatus::SkippedUnsupported) {
                    ++result.itemsSkippedUnsupported;
                } else if (itemRes.status == RecycleItemStatus::SkippedLocked) {
                    ++result.itemsSkippedLocked;
                } else {
                    ++result.errorsCount;
                }
            }
        };

        HRESULT hrBatch = hasMockExecutor
                              ? (*activeExec)(chunkPaths, cancelFlag, onVerified)
                              : ExecuteIFileOperationRecycle(chunkPaths, cancelFlag, onVerified);

        bool chunkCancelled = cancelFlag.load(std::memory_order_relaxed) || IsCancelHresult(hrBatch) || result.cancelled;
        if (chunkCancelled) result.cancelled = true;

        for (size_t k = 0; k < count; ++k) {
            if (!chunkReported[k]) {
                onVerified(k, chunkCancelled ? HRESULT_FROM_WIN32(ERROR_CANCELLED) : (FAILED(hrBatch) ? hrBatch : E_FAIL), false);
            }
        }

        if (result.cancelled) {
            for (size_t k = offset + count; k < supportedPaths.size(); ++k) {
                size_t origIdx = supportedIndices[k];
                result.items[origIdx].status = RecycleItemStatus::Cancelled;
                result.items[origIdx].hr = HRESULT_FROM_WIN32(ERROR_CANCELLED);
            }
            break;
        }
    }

    return result;
}

RecycleBatchResult RecycleDirectoryImmediateChildren(
    const std::wstring& rootDir,
    const std::atomic<bool>& cancelFlag,
    const RecycleExecutorFn& executor,
    const std::function<void(const std::wstring& path, uint64_t deltaRecycledBytes)>& onProgress) {
    RecycleBatchResult out;
    if (cancelFlag.load(std::memory_order_relaxed)) {
        out.cancelled = true;
        return out;
    }

    std::wstring normRoot = TrimTrailingSlash(NormalizeSlashes(rootDir));
    std::wstring strippedRoot = StartsWithI(normRoot, L"\\\\?\\") ? normRoot.substr(4) : normRoot;

    DWORD rootAttrs = GetFileAttributesW(ToLongPath(normRoot).c_str());
    if (rootAttrs == INVALID_FILE_ATTRIBUTES) {
        DWORD err = GetLastError();
        RecycleItemResult r;
        r.path = rootDir;
        r.hr = HRESULT_FROM_WIN32(err);
        if (err == ERROR_ACCESS_DENIED || err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION) {
            r.status = RecycleItemStatus::SkippedLocked;
            ++out.itemsSkippedLocked;
        } else {
            r.status = RecycleItemStatus::Failed;
            ++out.errorsCount;
        }
        out.items.push_back(std::move(r));
        return out;
    }

    if (IsReparsePoint(rootAttrs) || IsCloudPlaceholder(rootAttrs) ||
        !(rootAttrs & FILE_ATTRIBUTE_DIRECTORY) || !IsFixedLocalPath(strippedRoot)) {
        RecycleItemResult r;
        r.path = rootDir;
        r.status = RecycleItemStatus::SkippedUnsupported;
        r.hr = HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
        out.items.push_back(std::move(r));
        ++out.itemsSkippedUnsupported;
        return out;
    }

    std::vector<RecycleRequest> children;
    std::vector<RecycleItemResult> preSkipped;
    std::vector<RecycleItemResult> enumErrors;
    bool enumCancelled = false;

    std::wstring search = JoinPath(ToLongPath(normRoot), L"*");
    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH));
    if (!fg.valid()) {
        DWORD err = GetLastError();
        RecycleItemResult r;
        r.path = rootDir;
        r.hr = HRESULT_FROM_WIN32(err);
        if (err == ERROR_ACCESS_DENIED || err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION) {
            r.status = RecycleItemStatus::SkippedLocked;
            ++out.itemsSkippedLocked;
        } else {
            r.status = RecycleItemStatus::Failed;
            ++out.errorsCount;
        }
        out.items.push_back(std::move(r));
        return out;
    }

    do {
        if (cancelFlag.load(std::memory_order_relaxed)) {
            enumCancelled = true;
            break;
        }
        const wchar_t* name = wfd.cFileName;
        if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) {
            continue;
        }
        std::wstring child = JoinPath(strippedRoot, name);
        if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes)) {
            RecycleItemResult r;
            r.path = child;
            r.status = RecycleItemStatus::SkippedUnsupported;
            r.hr = HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
            preSkipped.push_back(std::move(r));
            continue;
        }

        uint64_t estBytes = 0;
        if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            estBytes = MeasureDirectoryTree(child, cancelFlag, 10, 20000).totalBytes;
            if (cancelFlag.load(std::memory_order_relaxed)) {
                enumCancelled = true;
                break;
            }
        } else {
            estBytes = CombineFileSize(wfd.nFileSizeHigh, wfd.nFileSizeLow);
        }
        children.push_back({std::move(child), estBytes});
    } while (FindNextFileW(fg, &wfd));

    if (!enumCancelled) {
        DWORD enumErr = GetLastError();
        if (enumErr != ERROR_NO_MORE_FILES && enumErr != ERROR_SUCCESS) {
            RecycleItemResult r;
            r.path = rootDir;
            r.hr = HRESULT_FROM_WIN32(enumErr);
            r.status = (enumErr == ERROR_ACCESS_DENIED || enumErr == ERROR_SHARING_VIOLATION || enumErr == ERROR_LOCK_VIOLATION)
                           ? RecycleItemStatus::SkippedLocked
                           : RecycleItemStatus::Failed;
            enumErrors.push_back(std::move(r));
        }
    }

    if (enumCancelled || cancelFlag.load(std::memory_order_relaxed)) {
        out.cancelled = true;
        for (const auto& ch : children) {
            RecycleItemResult r;
            r.path = ch.path;
            r.status = RecycleItemStatus::Cancelled;
            r.hr = HRESULT_FROM_WIN32(ERROR_CANCELLED);
            out.items.push_back(std::move(r));
        }
    } else {
        out = RecycleItems(children, cancelFlag, executor, onProgress);
    }

    for (auto& er : enumErrors) {
        if (er.status == RecycleItemStatus::SkippedLocked) {
            ++out.itemsSkippedLocked;
        } else {
            ++out.errorsCount;
        }
        out.items.push_back(std::move(er));
    }
    for (auto& sk : preSkipped) {
        ++out.itemsSkippedUnsupported;
        out.items.push_back(std::move(sk));
    }
    return out;
}

DuplicateRecycleResult RecycleDuplicateSelections(
    DupScanReport& report,
    const std::atomic<bool>& cancelFlag,
    const RecycleExecutorFn& executor) {
    DuplicateRecycleResult out;
    auto countSelected=[&]() {
        size_t n=0;
        for (const auto& g : report.duplicateGroups) for (const auto& f : g.files)
            if (f.selected) ++n;
        return n;
    };
    // Engine-level fail-closed boundary. A size-only group or incomplete
    // historical scan never authorizes a Shell operation, even if a caller
    // manually sets selected flags.
    if (report.metadataOnly || !report.complete || !report.policyAvailable) {
        out.itemsSkippedUnsupported=countSelected();
        return out;
    }

    ProtectionPolicy policy;
    std::wstring policyError;
    if (!policy.Load(policyError)) {
        out.errorsCount += countSelected();
        return out;
    }

    std::vector<std::vector<bool>> verifiedRemoved(report.duplicateGroups.size());
    std::unordered_set<std::wstring> processedPaths;
    for (size_t gi=0;gi<report.duplicateGroups.size();++gi) {
        auto& group=report.duplicateGroups[gi];
        verifiedRemoved[gi].assign(group.files.size(),false);
        if (cancelFlag.load()) { out.cancelled=true; break; }
        for (size_t fi=0;fi<group.files.size();++fi) {
            const auto& target=group.files[fi];
            if (!target.selected) continue;
            if (cancelFlag.load()) { out.cancelled=true; break; }
            if (!group.contentVerified || target.isOriginal || target.isProgramAsset ||
                target.cleanupProtected || !processedPaths.insert(CanonicalKey(target.path)).second) {
                ++out.itemsSkippedUnsupported; continue;
            }
            // Recheck a real, distinct, unselected survivor immediately
            // before each attempted recycle. Never accept only a historical
            // oldest-path marker or a hard link to the selected object.
            bool survivor=false;
            for (size_t si=0;si<group.files.size();++si) {
                const auto& keep=group.files[si];
                if (si==fi || verifiedRemoved[gi][si] || keep.selected ||
                    keep.fileIndex==target.fileIndex || !keep.fileIndex) continue;
                if (ValidateDuplicateMemberForCleanup(report,group,keep)) { survivor=true; break; }
            }
            if (!survivor) { ++out.itemsSkippedUnsupported; continue; }

            if (policy.Blocks(target.path) || !ValidateDuplicateMemberForCleanup(report,group,target)) {
                ++out.itemsSkippedUnsupported; continue;
            }
            // Evaluate one target at a time; don't leave later targets in a
            // stale queued batch. IFileOperation still uses a name, so this
            // is preflight and not an atomic guarantee against same-user races.
            RecycleBatchResult batch=RecycleItems({{target.path,group.fileSizeBytes}},cancelFlag,executor);
            out.bytesRecycled+=batch.bytesRecycled;
            out.itemsRecycled+=batch.itemsRecycled;
            out.itemsSkippedLocked+=batch.itemsSkippedLocked;
            out.itemsSkippedUnsupported+=batch.itemsSkippedUnsupported;
            out.errorsCount+=batch.errorsCount;
            out.cancelled=out.cancelled||batch.cancelled;
            if (!batch.items.empty() && batch.items.front().status==RecycleItemStatus::Recycled)
                verifiedRemoved[gi][fi]=true;
            if (out.cancelled) break;
        }
        if (out.cancelled) break;
    }

    for (size_t gi=0;gi<report.duplicateGroups.size();++gi) {
        if (verifiedRemoved[gi].empty()) continue;
        auto& files=report.duplicateGroups[gi].files;
        std::vector<DuplicateFileItem> kept;
        kept.reserve(files.size());
        for (size_t fi=0;fi<files.size();++fi) if (!verifiedRemoved[gi][fi])
            kept.push_back(std::move(files[fi]));
        files=std::move(kept);
    }
    report.duplicateGroups.erase(
        std::remove_if(report.duplicateGroups.begin(),report.duplicateGroups.end(),
            [](const DuplicateGroup& g){ return g.files.size()<2; }),report.duplicateGroups.end());
    return out;
}

bool QueryRecycleBinStats(uint64_t& outBytes, uint64_t& outItems) {
    outBytes = 0;
    outItems = 0;
    DWORD drives = GetLogicalDrives();
    bool anyQueried = false;
    for (int i = 0; i < 26; ++i) {
        if (!(drives & (1U << i))) continue;
        wchar_t root[4] = {static_cast<wchar_t>(L'A' + i), L':', L'\\', L'\0'};
        if (GetDriveTypeW(root) != DRIVE_FIXED) continue;
        SHQUERYRBINFO info = {};
        info.cbSize = sizeof(info);
        if (SUCCEEDED(SHQueryRecycleBinW(root, &info))) {
            outBytes += static_cast<uint64_t>(info.i64Size);
            outItems += static_cast<uint64_t>(info.i64NumItems);
            anyQueried = true;
        }
    }
    return anyQueried;
}

bool EmptyRecycleBinSafe(
    bool useRecycleBinMode,
    uint64_t& outBytesFreed,
    std::wstring& outError,
    const EmptyRecycleBinFn& emptyFn) {
    outBytesFreed = 0;
    outError.clear();
    if (useRecycleBinMode) {
        outError = sysclean::i18n::Text(L"回收站模式下已拒绝清空回收站操作");
        return false;
    }

    if(emptyFn){
        if(SUCCEEDED(emptyFn()))return true;
        outError=sysclean::i18n::Text(L"回收站操作失败");
        return false;
    }
    DWORD drives=GetLogicalDrives();
    if(!drives){outError=sysclean::i18n::Text(L"无法枚举磁盘");return false;}
    bool anyEmptied=false;
    bool anyEmptyFailed=false;
    std::wstring skippedNote;
    for(int i=0;i<26;++i){
        wchar_t root[]={static_cast<wchar_t>(L'A'+i),L':',L'\\',0};
        if(!(drives&(1u<<i))||GetDriveTypeW(root)!=DRIVE_FIXED)continue;
        SHQUERYRBINFO info{};info.cbSize=sizeof(info);
        if(FAILED(SHQueryRecycleBinW(root,&info))){
            skippedNote+=std::wstring(root)+sysclean::i18n::Text(L" 无法查询，已跳过。");
            continue;
        }
        if(!info.i64NumItems&&!info.i64Size)continue;
        auto hr=SHEmptyRecycleBinW(nullptr,root,SHERB_NOCONFIRMATION|SHERB_NOPROGRESSUI|SHERB_NOSOUND);
        if(hr==S_OK){
            outBytesFreed+=info.i64Size;
            anyEmptied=true;
        }else{
            anyEmptyFailed=true;
            outError+=std::wstring(root)+sysclean::i18n::Text(L" 未能清空。");
        }
    }
    if(anyEmptied&&!anyEmptyFailed){
        if(!skippedNote.empty())outError=skippedNote;
        return true;
    }
    if(!skippedNote.empty())outError=skippedNote+outError;
    return !anyEmptyFailed&&outError.empty();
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
