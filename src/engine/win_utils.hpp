#pragma once

#include "sysclean/types.hpp"

#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <knownfolders.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace sysclean::util {

// Cloud placeholder attribute (Windows 10+ OneDrive Files On-Demand)
constexpr DWORD kFileAttrRecallOnDataAccess = 0x00400000;
constexpr DWORD kFileAttrRecallOnOpen = 0x00040000;

std::string WideToUtf8(std::wstring_view wide);
std::wstring Utf8ToWide(std::string_view utf8);

std::wstring ToLower(std::wstring_view s);
std::wstring Trim(std::wstring_view s);
std::wstring ToLowerTrim(std::wstring_view s);
std::wstring NormalizeAppToken(std::wstring_view s);

bool StartsWithI(std::wstring_view s, std::wstring_view prefix);
bool EndsWithI(std::wstring_view s, std::wstring_view suffix);
bool EqualsI(std::wstring_view a, std::wstring_view b);

std::wstring NormalizeSlashes(std::wstring path);
std::wstring TrimTrailingSlash(std::wstring path);
std::wstring JoinPath(const std::wstring& dir, const std::wstring& name);
std::wstring GetFileName(const std::wstring& path);
std::wstring GetParentDir(const std::wstring& path);
std::wstring GetExtensionLower(const std::wstring& path);
std::wstring StripQuotes(std::wstring_view s);
std::wstring ToLongPath(const std::wstring& path);
std::wstring CanonicalKey(const std::wstring& path);

std::wstring GetKnownFolder(REFKNOWNFOLDERID rfid);
std::wstring ExpandEnv(const std::wstring& s);
std::wstring GetEnvVar(const wchar_t* name);
std::wstring GetWindowsDir();
std::wstring GetSystemDriveRoot();

std::wstring FormatBytes(uint64_t bytes);
std::wstring FormatCount(size_t count);
std::wstring FormatTimestampCompact();

uint64_t NowUnixSeconds();
uint64_t FileTimeToUnixSeconds(const FILETIME& ft);
int64_t AgeSeconds(const FILETIME& ft);
uint64_t CombineFileSize(DWORD high, DWORD low);

bool IsFixedLocalPath(const std::wstring& path);
bool IsReparsePoint(DWORD attrs);
bool IsCloudPlaceholder(DWORD attrs);
bool PathExistsRaw(const std::wstring& path);
bool IsDirectoryRaw(const std::wstring& path);
bool PathExistsWithWow64Check(const std::wstring& path);
bool IsFileUnlockedForDelete(const std::wstring& path);

// Extracts an executable path from a command line string (UninstallString / Run / ImagePath).
// Returns empty string for system hosts like msiexec/rundll32/cmd/powershell/regsvr32.
std::wstring ExtractExecutableFromCommand(const std::wstring& cmdLine);
bool IsSystemHostBinary(const std::wstring& exePath);

// Registry helpers
bool ReadRegString(HKEY root, const std::wstring& subKey, const wchar_t* valueName, REGSAM wowFlags, std::wstring& out);
bool ReadRegDword(HKEY root, const std::wstring& subKey, const wchar_t* valueName, REGSAM wowFlags, DWORD& out);
bool ParseRegistryPath(const std::wstring& fullPath, HKEY& outRoot, std::wstring& outSubKey);
std::wstring HkeyToName(HKEY root);
bool RegKeyHasAnyValuesRecursive(HKEY root, const std::wstring& subKey, REGSAM wowFlags, int maxDepth = 8);

// Directory measurement (reparse-point & cloud-placeholder safe)
struct TreeStats {
    uint64_t totalBytes = 0;
    size_t fileCount = 0;
    size_t dirCount = 0;
    uint64_t newestWriteUnix = 0;
    bool hasExecutable = false;       // .exe, .dll, .sys, .ocx, .cpl, .scr, .msi
    bool hasStrongExecutable = false; // .exe, .sys, .msi
    bool hitLimit = false;
};

TreeStats MeasureDirectoryTree(
    const std::wstring& dirPath,
    const std::atomic<bool>& cancelFlag,
    int maxDepth = 16,
    size_t maxFiles = 50000);

// Fast directory contents deletion (never follows reparse points)
struct DeleteStats {
    uint64_t bytesDeleted = 0;
    size_t filesDeleted = 0;
    size_t skippedLocked = 0;
    size_t errors = 0;
};

bool DeleteSingleFileFast(const std::wstring& path, DeleteStats& stats);
bool DeleteDirectoryContentsFast(
    const std::wstring& dirPath,
    const std::atomic<bool>& cancelFlag,
    DeleteStats& stats,
    bool removeRootDir,
    const std::function<void(const std::wstring& currentPath, uint64_t deltaBytes)>& onTick = nullptr);

// JSON serialization helper
std::string JsonEscape(std::string_view s);

// Protected vendor/system directory names (lowercase)
bool IsProtectedDirectoryName(std::wstring_view name);

// Core COM RAII guard
struct ComGuard {
    HRESULT hr = E_FAIL;
    bool initialized = false;
    explicit ComGuard(DWORD coInit = COINIT_APARTMENTTHREADED) {
        hr = CoInitializeEx(nullptr, coInit);
        initialized = (hr == S_OK || hr == S_FALSE);
    }
    ~ComGuard() {
        if (initialized) CoUninitialize();
    }
    ComGuard(const ComGuard&) = delete;
    ComGuard& operator=(const ComGuard&) = delete;
};

// Registry handle RAII
struct HKeyGuard {
    HKEY h = nullptr;
    HKeyGuard() = default;
    explicit HKeyGuard(HKEY k) : h(k) {}
    ~HKeyGuard() {
        if (h) RegCloseKey(h);
    }
    HKeyGuard(const HKeyGuard&) = delete;
    HKeyGuard& operator=(const HKeyGuard&) = delete;
    operator HKEY() const { return h; }
    HKEY* operator&() { return &h; }
};

// FindFirstFile handle RAII
struct FindGuard {
    HANDLE h = INVALID_HANDLE_VALUE;
    explicit FindGuard(HANDLE handle = INVALID_HANDLE_VALUE) : h(handle) {}
    ~FindGuard() {
        if (h != INVALID_HANDLE_VALUE && h != nullptr) FindClose(h);
    }
    FindGuard(const FindGuard&) = delete;
    FindGuard& operator=(const FindGuard&) = delete;
    bool valid() const { return h != INVALID_HANDLE_VALUE && h != nullptr; }
    operator HANDLE() const { return h; }
};

} // namespace sysclean::util
