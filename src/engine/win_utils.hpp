#pragma once

#include "sysclean/dup_finder.hpp"
#include "sysclean/types.hpp"

#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <knownfolders.h>

#ifndef TSF_DELETE_RECYCLE_IF_POSSIBLE
#define TSF_DELETE_RECYCLE_IF_POSSIBLE 0x0080
#endif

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
std::wstring ResolveSystemBinaryPath(const wchar_t* relativePath);
bool IsSafeWslDistroName(std::wstring_view distro);
bool IsOlderThanMinAge(uint64_t newestUnix, uint64_t nowUnix, int64_t minAgeSeconds);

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
bool PopulateCleanItemIdentity(CleanItem& item, const std::atomic<bool>* cancel = nullptr);
bool VerifyCleanItemIdentity(const CleanItem& item, const std::atomic<bool>* cancel = nullptr);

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

bool DeleteScannedEntry(const CleanItem& item, DeleteStats& stats, size_t& changed);
bool DeleteSingleFileFast(const std::wstring& path, DeleteStats& stats);
bool DeleteDirectoryContentsFast(
    const std::wstring& dirPath,
    const std::atomic<bool>& cancelFlag,
    DeleteStats& stats,
    bool removeRootDir,
    const std::function<void(const std::wstring& currentPath, uint64_t deltaBytes)>& onTick = nullptr);

// Shared IFileOperation (FOFX_RECYCLEONDELETE) recycle-bin helpers with per-item sink verification
enum class RecycleItemStatus : int {
    Recycled = 0,
    SkippedUnsupported = 1,
    SkippedLocked = 2,
    Cancelled = 3,
    Failed = 4,
    SkippedChanged = 5
};

struct RecycleRequest {
    std::wstring path;
    uint64_t estimatedBytes = 0;
    const CleanItem* scanned = nullptr; // borrowed for the synchronous RecycleItems call
};

struct RecycleItemResult {
    std::wstring path;
    RecycleItemStatus status = RecycleItemStatus::Failed;
    uint64_t bytesRecycled = 0;
    HRESULT hr = E_FAIL;
};

struct RecycleBatchResult {
    size_t itemsSkippedChanged = 0;
    std::vector<RecycleItemResult> items;
    uint64_t bytesRecycled = 0;
    size_t itemsRecycled = 0;
    size_t itemsSkippedLocked = 0;
    size_t itemsSkippedUnsupported = 0;
    size_t errorsCount = 0;
    bool cancelled = false;
};

using RecycleExecutorFn = std::function<HRESULT(
    const std::vector<std::wstring>& paths,
    const std::atomic<bool>& cancelFlag,
    const std::function<void(size_t index, HRESULT hr, bool verifiedRecycled)>& onItemVerified)>;

class ScopedRecycleExecutorOverride {
public:
    explicit ScopedRecycleExecutorOverride(RecycleExecutorFn fn);
    ~ScopedRecycleExecutorOverride();
    ScopedRecycleExecutorOverride(const ScopedRecycleExecutorOverride&) = delete;
    ScopedRecycleExecutorOverride& operator=(const ScopedRecycleExecutorOverride&) = delete;

private:
    RecycleExecutorFn fn_;
    void* prev_ = nullptr;
};

class RecycleProgressSink final : public IFileOperationProgressSink {
public:
    using VerifyFn = std::function<void(size_t index, HRESULT hr, bool verifiedRecycled)>;

    RecycleProgressSink(size_t itemIndex, const std::atomic<bool>& cancelFlag, VerifyFn verifyFn = nullptr);

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override;
    ULONG STDMETHODCALLTYPE AddRef() override;
    ULONG STDMETHODCALLTYPE Release() override;

    HRESULT STDMETHODCALLTYPE StartOperations() override;
    HRESULT STDMETHODCALLTYPE FinishOperations(HRESULT hrResult) override;
    HRESULT STDMETHODCALLTYPE PreRenameItem(DWORD dwFlags, IShellItem* psiItem, LPCWSTR pszNewName) override;
    HRESULT STDMETHODCALLTYPE PostRenameItem(DWORD dwFlags, IShellItem* psiItem, LPCWSTR pszNewName, HRESULT hrRename, IShellItem* psiNewlyCreated) override;
    HRESULT STDMETHODCALLTYPE PreMoveItem(DWORD dwFlags, IShellItem* psiItem, IShellItem* psiDestinationFolder, LPCWSTR pszNewName) override;
    HRESULT STDMETHODCALLTYPE PostMoveItem(DWORD dwFlags, IShellItem* psiItem, IShellItem* psiDestinationFolder, LPCWSTR pszNewName, HRESULT hrMove, IShellItem* psiNewlyCreated) override;
    HRESULT STDMETHODCALLTYPE PreCopyItem(DWORD dwFlags, IShellItem* psiItem, IShellItem* psiDestinationFolder, LPCWSTR pszNewName) override;
    HRESULT STDMETHODCALLTYPE PostCopyItem(DWORD dwFlags, IShellItem* psiItem, IShellItem* psiDestinationFolder, LPCWSTR pszNewName, HRESULT hrCopy, IShellItem* psiNewlyCreated) override;
    HRESULT STDMETHODCALLTYPE PreDeleteItem(DWORD dwFlags, IShellItem* psiItem) override;
    HRESULT STDMETHODCALLTYPE PostDeleteItem(DWORD dwFlags, IShellItem* psiItem, HRESULT hrDelete, IShellItem* psiNewlyCreated) override;
    HRESULT STDMETHODCALLTYPE PreNewItem(DWORD dwFlags, IShellItem* psiDestinationFolder, LPCWSTR pszNewName) override;
    HRESULT STDMETHODCALLTYPE PostNewItem(DWORD dwFlags, IShellItem* psiDestinationFolder, LPCWSTR pszNewName, LPCWSTR pszTemplateName, DWORD dwFileAttributes, HRESULT hrNew, IShellItem* psiNewItem) override;
    HRESULT STDMETHODCALLTYPE UpdateProgress(UINT iWorkTotal, UINT iWorkSoFar) override;
    HRESULT STDMETHODCALLTYPE ResetTimer() override;
    HRESULT STDMETHODCALLTYPE PauseTimer() override;
    HRESULT STDMETHODCALLTYPE ResumeTimer() override;

private:
    LONG refCount_ = 1;
    size_t itemIndex_ = SIZE_MAX;
    const std::atomic<bool>& cancelFlag_;
    VerifyFn verifyFn_;
};

bool IsPathSupportedForRecycleBin(
    const std::wstring& path,
    std::wstring& outShellPath,
    RecycleItemStatus& outReason,
    bool checkExistence = true);

RecycleBatchResult RecycleItems(
    const std::vector<RecycleRequest>& requests,
    const std::atomic<bool>& cancelFlag,
    const RecycleExecutorFn& executor = nullptr,
    const std::function<void(const std::wstring& path, uint64_t deltaRecycledBytes)>& onProgress = nullptr);

RecycleBatchResult RecycleDirectoryImmediateChildren(
    const std::wstring& rootDir,
    const std::atomic<bool>& cancelFlag,
    const RecycleExecutorFn& executor = nullptr,
    const std::function<void(const std::wstring& path, uint64_t deltaRecycledBytes)>& onProgress = nullptr);

struct DuplicateRecycleResult {
    uint64_t bytesRecycled = 0;
    size_t itemsRecycled = 0;
    size_t itemsSkippedLocked = 0;
    size_t itemsSkippedUnsupported = 0;
    size_t errorsCount = 0;
    bool cancelled = false;
};

DuplicateRecycleResult RecycleDuplicateSelections(
    DupScanReport& report,
    const std::atomic<bool>& cancelFlag,
    const RecycleExecutorFn& executor = nullptr);

using EmptyRecycleBinFn = std::function<HRESULT()>;

bool QueryRecycleBinStats(uint64_t& outBytes, uint64_t& outItems);
bool EmptyRecycleBinSafe(
    bool useRecycleBinMode,
    uint64_t& outBytesFreed,
    std::wstring& outError,
    const EmptyRecycleBinFn& emptyFn = nullptr);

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
