#include "engine/win_utils.hpp"

#include <algorithm>
#include <unordered_set>

namespace sysclean::util {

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

} // namespace sysclean::util
