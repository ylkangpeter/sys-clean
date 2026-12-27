#include "engine/protected_cleanup.hpp"
#include "engine/history.hpp"
#include "sysclean/dup_finder.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <restartmanager.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <map>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace sysclean {

using namespace util;

namespace {

struct VolumeFileId {
    DWORD volSerial = 0;
    uint64_t fileIndex = 0;

    bool operator==(const VolumeFileId& o) const {
        return volSerial == o.volSerial && fileIndex == o.fileIndex;
    }
};

struct VolumeFileIdHash {
    size_t operator()(const VolumeFileId& id) const {
        return std::hash<uint64_t>{}(id.fileIndex ^ (static_cast<uint64_t>(id.volSerial) << 32));
    }
};

struct CandidateFile {
    std::wstring path;
    uint64_t sizeBytes = 0;
    uint64_t lastModifiedUnix = 0;
};

std::string BytesToHex(const BYTE* data, size_t len) {
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out[i * 2] = kHex[(data[i] >> 4) & 0xF];
        out[i * 2 + 1] = kHex[data[i] & 0xF];
    }
    return out;
}

bool GetFileId(HANDLE hFile, VolumeFileId& outId) {
    BY_HANDLE_FILE_INFORMATION info = {};
    if (!GetFileInformationByHandle(hFile, &info)) return false;
    outId.volSerial = info.dwVolumeSerialNumber;
    outId.fileIndex = (static_cast<uint64_t>(info.nFileIndexHigh) << 32) | info.nFileIndexLow;
    return true;
}

bool ComputePartialHash(
    BCRYPT_ALG_HANDLE hAlg,
    const std::wstring& path,
    uint64_t fileSize,
    VolumeFileId& outId,
    std::string& outHex) {
    HANDLE hFile = CreateFileW(
        ToLongPath(path).c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;

    if (!GetFileId(hFile, outId)) {
        CloseHandle(hFile);
        return false;
    }

    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (!BCRYPT_SUCCESS(BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0))) {
        CloseHandle(hFile);
        return false;
    }

    constexpr DWORD kChunk = 64 * 1024;
    std::vector<BYTE> buf(kChunk);
    DWORD readBytes = 0;
    bool ok = ReadFile(hFile, buf.data(), kChunk, &readBytes, nullptr) != FALSE;
    if (ok && readBytes > 0) {
        ok = BCRYPT_SUCCESS(BCryptHashData(hHash, buf.data(), readBytes, 0));
    }

    if (ok && fileSize > kChunk) {
        LARGE_INTEGER tailPos = {};
        tailPos.QuadPart = static_cast<LONGLONG>(fileSize > kChunk ? fileSize - kChunk : 0);
        if (SetFilePointerEx(hFile, tailPos, nullptr, FILE_BEGIN)) {
            if (ReadFile(hFile, buf.data(), kChunk, &readBytes, nullptr) && readBytes > 0) {
                ok = BCRYPT_SUCCESS(BCryptHashData(hHash, buf.data(), readBytes, 0));
            }
        }
    }

    BYTE digest[32] = {};
    if (ok) {
        ok = BCRYPT_SUCCESS(BCryptFinishHash(hHash, digest, 32, 0));
    }
    BCryptDestroyHash(hHash);
    CloseHandle(hFile);

    if (!ok) return false;
    outHex = BytesToHex(digest, 32);
    return true;
}

bool ComputeFullSha256(
    BCRYPT_ALG_HANDLE hAlg,
    const std::wstring& path,
    const std::atomic<bool>& cancelFlag,
    std::string& outHex) {
    HANDLE hFile = CreateFileW(
        ToLongPath(path).c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return false;

    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (!BCRYPT_SUCCESS(BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0))) {
        CloseHandle(hFile);
        return false;
    }

    std::vector<BYTE> buf(256 * 1024);
    bool ok = true;
    while (true) {
        if (cancelFlag.load(std::memory_order_relaxed)) {
            ok = false;
            break;
        }
        DWORD readBytes = 0;
        if (!ReadFile(hFile, buf.data(), static_cast<DWORD>(buf.size()), &readBytes, nullptr)) {
            ok = false;
            break;
        }
        if (readBytes == 0) break;
        if (!BCRYPT_SUCCESS(BCryptHashData(hHash, buf.data(), readBytes, 0))) {
            ok = false;
            break;
        }
    }

    BYTE digest[32] = {};
    if (ok) {
        ok = BCRYPT_SUCCESS(BCryptFinishHash(hHash, digest, 32, 0));
    }
    BCryptDestroyHash(hHash);
    CloseHandle(hFile);
    if (!ok) return false;
    outHex = BytesToHex(digest, 32);
    return true;
}

bool IsProtectedProgramOrRuntimeDir(
    const std::wstring& name,
    bool isSystemRoot,
    bool excludeProgramDirs,
    bool& outCountedAsProgramDir) {
    outCountedAsProgramDir = false;
    std::wstring low = ToLower(name);
    if (low == L"$recycle.bin" || low == L"system volume information" || low == L"recovery" || low == L"config.msi") {
        return true;
    }
    if (isSystemRoot && low == L"windows") {
        outCountedAsProgramDir = true;
        return true;
    }
    if (!excludeProgramDirs) return false;

    static const std::unordered_set<std::wstring> kProtectedDirs = {
        L"windows", L"program files", L"program files (x86)", L"programdata",
        L"windowsapps", L"msocache", L"perflogs", L"appdata", L"node_modules",
        L".git", L".svn", L".hg", L".venv", L"venv", L".conda", L".cargo",
        L".rustup", L".nuget", L".gradle", L".m2", L"__pycache__",
        L".vscode", L".cursor", L".codex"
    };
    if (kProtectedDirs.count(low) > 0) {
        outCountedAsProgramDir = true;
        return true;
    }
    return false;
}

void WalkCandidates(
    const std::wstring& dirPath,
    const std::wstring& rootKey,
    uint64_t minSize,
    bool excludeProgramDirs,
    const std::atomic<bool>& cancelFlag,
    int depth,
    uint64_t& filesScanned,
    uint64_t& protectedDirsSkipped,
    std::unordered_map<uint64_t, std::vector<CandidateFile>>& sizeBuckets,
    std::vector<LargeFileEntry>& allLarge,
    DupProgressCallback& onProgress,
    ULONGLONG& lastEmitMs) {
    if (depth > 24 || cancelFlag.load(std::memory_order_relaxed)) return;

    bool isRoot = (CanonicalKey(dirPath) == rootKey);
    bool isSysDriveRoot = isRoot && EqualsI(NormalizeSlashes(dirPath), GetSystemDriveRoot());

    std::wstring search = JoinPath(ToLongPath(dirPath), L"*");
    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd,
                                  FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH));
    if (!fg.valid()) return;

    do {
        if (cancelFlag.load(std::memory_order_relaxed)) return;
        const wchar_t* name = wfd.cFileName;
        if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) continue;
        if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes)) continue;

        std::wstring full = JoinPath(dirPath, name);
        if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            bool counted = false;
            if (IsProtectedProgramOrRuntimeDir(name, isSysDriveRoot, excludeProgramDirs, counted)) {
                if (counted) ++protectedDirsSkipped;
                continue;
            }
            WalkCandidates(full, rootKey, minSize, excludeProgramDirs, cancelFlag, depth + 1,
                           filesScanned, protectedDirsSkipped, sizeBuckets, allLarge, onProgress, lastEmitMs);
        } else {
            ++filesScanned;
            uint64_t sz = CombineFileSize(wfd.nFileSizeHigh, wfd.nFileSizeLow);
            if (sz >= minSize) {
                uint64_t ts = FileTimeToUnixSeconds(wfd.ftLastWriteTime);
                sizeBuckets[sz].push_back({full, sz, ts});
                allLarge.push_back({full, sz, ts, false});
            }
            if (onProgress) {
                ULONGLONG nowMs = GetTickCount64();
                if (nowMs - lastEmitMs >= 60) {
                    lastEmitMs = nowMs;
                    DupScanProgress p;
                    p.stage = L"阶段 1/3 · 按文件大小筛查候选";
                    p.currentPath = full;
                    p.filesScanned = filesScanned;
                    p.progress01 = 0.25;
                    onProgress(p);
                }
            }
        }
    } while (FindNextFileW(fg, &wfd));
}

bool IsCriticalSystemProcess(uint32_t pid, const std::wstring& imagePath) {
    if (pid <= 4 || pid == GetCurrentProcessId()) return true;
    std::wstring exe = ToLower(GetFileName(imagePath));
    static const std::unordered_set<std::wstring> kCritical = {
        L"csrss.exe", L"smss.exe", L"lsass.exe", L"services.exe",
        L"wininit.exe", L"winlogon.exe", L"svchost.exe", L"dwm.exe",
        L"explorer.exe", L"system", L"fontdrvhost.exe", L"sihost.exe"
    };
    return kCritical.count(exe) > 0;
}

} // namespace

bool IsProgramAssetPath(const std::wstring& fullPath) {
    static const std::unordered_set<std::wstring> kAssetExts = {
        L".dll", L".sys", L".drv", L".ocx", L".winmd", L".pak", L".asar",
        L".pri", L".cat", L".mui", L".pyd", L".rlib", L".tlb", L".lib", L".pdb"
    };
    std::wstring ext = GetExtensionLower(fullPath);
    if (kAssetExts.count(ext) > 0) return true;

    std::wstring low = ToLower(NormalizeSlashes(fullPath));
    static const wchar_t* kMarkers[] = {
        L"\\program files\\",
        L"\\program files (x86)\\",
        L"\\programdata\\",
        L"\\windowsapps\\",
        L"\\node_modules\\",
        L"\\.codex\\",
        L"\\.cargo\\"
    };
    for (const wchar_t* m : kMarkers) {
        if (low.find(m) != std::wstring::npos) return true;
    }
    if (low.find(L"\\appdata\\") != std::wstring::npos &&
        low.find(L"\\appdata\\local\\temp\\") == std::wstring::npos) {
        return true;
    }
    return false;
}

DupScanReport ScanDuplicatesAndLargeFiles(
    const std::wstring& rootPath,
    const DupScanOptions& options,
    std::atomic<bool>& cancelFlag,
    DupProgressCallback onProgress) {
    auto t0 = std::chrono::steady_clock::now();
    DupScanReport report;
    report.rootPath = TrimTrailingSlash(NormalizeSlashes(rootPath));
    if (report.rootPath.size() == 2 && report.rootPath[1] == L':') {
        report.rootPath.push_back(L'\\');
    }

    std::unordered_map<uint64_t, std::vector<CandidateFile>> sizeBuckets;
    std::vector<LargeFileEntry> allLarge;
    ULONGLONG lastEmitMs = 0;

    ProtectionPolicy policy;
    std::wstring error;
    if(!policy.Load(error))return report;
    // Stage 1: Group by exact file size
    WalkCandidates(report.rootPath, CanonicalKey(report.rootPath), options.minFileSizeBytes,
                   options.excludeProgramDirs, cancelFlag, 0, report.totalFilesScanned,
                   report.protectedDirsSkipped, sizeBuckets, allLarge, onProgress, lastEmitMs);

    // Keep top large files
    std::sort(allLarge.begin(), allLarge.end(), [](const LargeFileEntry& a, const LargeFileEntry& b) {
        return a.sizeBytes > b.sizeBytes;
    });
    if (allLarge.size() > options.maxLargeFiles) {
        allLarge.resize(options.maxLargeFiles);
    }
    report.topLargeFiles = std::move(allLarge);

    if (cancelFlag.load()) {
        report.durationSeconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        return report;
    }

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) {
        report.durationSeconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        return report;
    }

    // Count total candidate files in size buckets >= 2
    uint64_t totalCands = 0;
    for (const auto& kv : sizeBuckets) {
        if (kv.second.size() >= 2) totalCands += kv.second.size();
    }

    uint64_t processedCands = 0;
    for (const auto& kv : sizeBuckets) {
        if (cancelFlag.load()) break;
        if (kv.second.size() < 2) continue;

        uint64_t fsize = kv.first;
        // Stage 2: Partial hash (head 64KB + tail 64KB) + NTFS hardlink deduplication
        std::unordered_set<VolumeFileId, VolumeFileIdHash> seenPhysicalIds;
        std::unordered_map<std::string, std::vector<CandidateFile>> partialBuckets;

        for (const auto& cand : kv.second) {
            if (cancelFlag.load()) break;
            ++processedCands;
            VolumeFileId fid;
            std::string pHash;
            if (ComputePartialHash(hAlg, cand.path, fsize, fid, pHash)) {
                if (!seenPhysicalIds.insert(fid).second) {
                    // NTFS hardlink pointing to same inode — skip!
                    ++report.hardlinksSkipped;
                    continue;
                }
                partialBuckets[pHash].push_back(cand);
            }
            if (onProgress) {
                ULONGLONG nowMs = GetTickCount64();
                if (nowMs - lastEmitMs >= 50) {
                    lastEmitMs = nowMs;
                    DupScanProgress p;
                    p.stage = L"阶段 2/3 · 首尾 64KB 指纹快速比对 (自动排除硬链接)";
                    p.currentPath = cand.path;
                    p.filesScanned = report.totalFilesScanned;
                    p.candidateFiles = totalCands;
                    p.hashedFiles = processedCands;
                    p.progress01 = 0.25 + 0.40 * (totalCands > 0 ? static_cast<double>(processedCands) / static_cast<double>(totalCands) : 1.0);
                    onProgress(p);
                }
            }
        }

        // Stage 3: Full streaming SHA-256 verification
        for (const auto& pkv : partialBuckets) {
            if (cancelFlag.load()) break;
            if (pkv.second.size() < 2) continue;

            std::unordered_map<std::string, std::vector<CandidateFile>> exactBuckets;
            for (const auto& cand : pkv.second) {
                if (cancelFlag.load()) break;
                std::string fullHex;
                if (ComputeFullSha256(hAlg, cand.path, cancelFlag, fullHex)) {
                    exactBuckets[fullHex].push_back(cand);
                }
                if (onProgress) {
                    ULONGLONG nowMs = GetTickCount64();
                    if (nowMs - lastEmitMs >= 50) {
                        lastEmitMs = nowMs;
                        DupScanProgress p;
                        p.stage = L"阶段 3/3 · CNG SHA-256 全量精确校验";
                        p.currentPath = cand.path;
                        p.filesScanned = report.totalFilesScanned;
                        p.candidateFiles = totalCands;
                        p.hashedFiles = processedCands;
                        p.progress01 = 0.85;
                        onProgress(p);
                    }
                }
            }

            for (auto& ekv : exactBuckets) {
                if (ekv.second.size() < 2) continue;
                DuplicateGroup grp;
                grp.fileSizeBytes = fsize;
                grp.sha256Hex = ekv.first;
                // Oldest modification time is kept as original by default
                std::sort(ekv.second.begin(), ekv.second.end(), [](const CandidateFile& a, const CandidateFile& b) {
                    return a.lastModifiedUnix < b.lastModifiedUnix;
                });
                for (size_t i = 0; i < ekv.second.size(); ++i) {
                    DuplicateFileItem item;
                    item.path = ekv.second[i].path;
                    item.lastModifiedUnix = ekv.second[i].lastModifiedUnix;
                    item.isOriginal = (i == 0);
                    item.isProgramAsset = IsProgramAssetPath(item.path);
                    item.selected = (i > 0 && !item.isProgramAsset);
                    if(policy.Blocks(item.path)) continue;
                    item.isOriginal=grp.files.empty();
                    item.selected=!item.isOriginal&&!item.isProgramAsset;
                    grp.files.push_back(std::move(item));
                }
                if(grp.files.size()>1) report.duplicateGroups.push_back(std::move(grp));
            }
        }
    }

    BCryptCloseAlgorithmProvider(hAlg, 0);

    std::sort(report.duplicateGroups.begin(), report.duplicateGroups.end(),
              [](const DuplicateGroup& a, const DuplicateGroup& b) {
                  return a.WastedBytes() > b.WastedBytes();
              });
    if (report.duplicateGroups.size() > options.maxDuplicateGroups) {
        report.duplicateGroups.resize(options.maxDuplicateGroups);
    }

    report.durationSeconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    if (onProgress) {
        DupScanProgress p;
        p.stage = cancelFlag.load() ? L"扫描已取消" : L"大文件与重复扫描完成";
        p.filesScanned = report.totalFilesScanned;
        p.progress01 = 1.0;
        onProgress(p);
    }
    return report;
}

std::string DupReportToJson(const DupScanReport& report) {
    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"rootPath\": \"" << JsonEscape(WideToUtf8(report.rootPath)) << "\",\n";
    oss << "  \"totalFilesScanned\": " << report.totalFilesScanned << ",\n";
    oss << "  \"hardlinksSkipped\": " << report.hardlinksSkipped << ",\n";
    oss << "  \"protectedDirsSkipped\": " << report.protectedDirsSkipped << ",\n";
    oss << "  \"durationSeconds\": " << report.durationSeconds << ",\n";
    oss << "  \"totalWastedBytes\": " << report.TotalWastedBytes() << ",\n";
    oss << "  \"largeFileCount\": " << report.topLargeFiles.size() << ",\n";
    oss << "  \"duplicateGroupCount\": " << report.duplicateGroups.size() << ",\n";
    oss << "  \"duplicateGroups\": [\n";
    size_t maxG = std::min<size_t>(report.duplicateGroups.size(), 20);
    for (size_t i = 0; i < maxG; ++i) {
        const auto& g = report.duplicateGroups[i];
        oss << "    { \"sizeBytes\": " << g.fileSizeBytes
            << ", \"wastedBytes\": " << g.WastedBytes()
            << ", \"sha256\": \"" << g.sha256Hex << "\", \"files\": [";
        for (size_t j = 0; j < g.files.size(); ++j) {
            if (j > 0) oss << ", ";
            oss << "\"" << JsonEscape(WideToUtf8(g.files[j].path)) << "\"";
        }
        oss << "] }" << (i + 1 < maxG ? "," : "") << "\n";
    }
    oss << "  ]\n}\n";
    return oss.str();
}

// ---------- Restart Manager Locked-File Inspector ----------

std::vector<LockingProcessInfo> InspectLockingProcesses(const std::wstring& targetPath, std::wstring& outError) {
    outError.clear();
    std::vector<LockingProcessInfo> results;
    if (targetPath.empty() || !PathExistsRaw(targetPath)) {
        outError = L"目标路径不存在: " + targetPath;
        return results;
    }

    std::vector<std::wstring> filesToCheck;
    if (IsDirectoryRaw(targetPath)) {
        std::wstring search = JoinPath(ToLongPath(targetPath), L"*");
        WIN32_FIND_DATAW wfd = {};
        FindGuard fg(FindFirstFileW(search.c_str(), &wfd));
        if (fg.valid()) {
            do {
                if (filesToCheck.size() >= 64) break;
                if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                filesToCheck.push_back(JoinPath(targetPath, wfd.cFileName));
            } while (FindNextFileW(fg, &wfd));
        }
        if (filesToCheck.empty()) {
            outError = L"目录内暂无可直接检测的文件句柄";
            return results;
        }
    } else {
        filesToCheck.push_back(targetPath);
    }

    DWORD session = 0;
    WCHAR sessionKey[CCH_RM_SESSION_KEY + 1] = {};
    DWORD rc = RmStartSession(&session, 0, sessionKey);
    if (rc != ERROR_SUCCESS) {
        outError = L"启动 Restart Manager 会话失败，错误码 " + std::to_wstring(rc);
        return results;
    }

    std::vector<LPCWSTR> ptrs;
    ptrs.reserve(filesToCheck.size());
    for (const auto& f : filesToCheck) ptrs.push_back(f.c_str());

    rc = RmRegisterResources(session, static_cast<UINT>(ptrs.size()), ptrs.data(), 0, nullptr, 0, nullptr);
    if (rc != ERROR_SUCCESS) {
        RmEndSession(session);
        outError = L"注册待检测文件失败，错误码 " + std::to_wstring(rc);
        return results;
    }

    UINT needed = 0;
    UINT count = 0;
    DWORD reasons = 0;
    rc = RmGetList(session, &needed, &count, nullptr, &reasons);
    if (rc == ERROR_MORE_DATA && needed > 0) {
        std::vector<RM_PROCESS_INFO> infos(needed);
        count = needed;
        rc = RmGetList(session, &needed, &count, infos.data(), &reasons);
        if (rc == ERROR_SUCCESS) {
            for (UINT i = 0; i < count; ++i) {
                LockingProcessInfo lpi;
                lpi.pid = infos[i].Process.dwProcessId;
                lpi.appName = infos[i].strAppName;
                lpi.serviceShortName = infos[i].strServiceShortName;

                HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, lpi.pid);
                if (hProc) {
                    FILETIME ftCreate = {}, ftExit = {}, ftKernel = {}, ftUser = {};
                    bool pidMatches = true;
                    if (GetProcessTimes(hProc, &ftCreate, &ftExit, &ftKernel, &ftUser)) {
                        if (CompareFileTime(&ftCreate, &infos[i].Process.ProcessStartTime) != 0) {
                            pidMatches = false;
                        }
                    }
                    if (pidMatches) {
                        wchar_t pathBuf[MAX_PATH] = {};
                        DWORD pathLen = MAX_PATH;
                        if (QueryFullProcessImageNameW(hProc, 0, pathBuf, &pathLen)) {
                            lpi.imagePath.assign(pathBuf, pathLen);
                        }
                    }
                    CloseHandle(hProc);
                    if (!pidMatches) continue;
                }

                lpi.isCriticalSystem = IsCriticalSystemProcess(lpi.pid, lpi.imagePath);
                lpi.canTerminate = !lpi.isCriticalSystem;
                results.push_back(std::move(lpi));
            }
        }
    }

    RmEndSession(session);
    return results;
}

bool TerminateLockingProcess(uint32_t pid, std::wstring& outError) {
    outError.clear();
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, FALSE, pid);
    if (!hProc) {
        outError = L"无法打开进程 (PID " + std::to_wstring(pid) + L")，可能已退出或权限不足";
        return false;
    }
    wchar_t pathBuf[MAX_PATH] = {};
    DWORD pathLen = MAX_PATH;
    std::wstring img;
    if (QueryFullProcessImageNameW(hProc, 0, pathBuf, &pathLen)) {
        img.assign(pathBuf, pathLen);
    }
    if (IsCriticalSystemProcess(pid, img)) {
        CloseHandle(hProc);
        outError = L"出于系统稳定性保护，禁止结束关键系统进程: " + GetFileName(img);
        return false;
    }
    BOOL ok = TerminateProcess(hProc, 1);
    CloseHandle(hProc);
    if (!ok) {
        outError = L"结束进程失败，错误码 " + std::to_wstring(GetLastError());
        return false;
    }
    return true;
}

} // namespace sysclean
