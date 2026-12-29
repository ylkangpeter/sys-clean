#include "ui/i18n.hpp"
#include "engine/protected_cleanup.hpp"
#include "engine/history.hpp"
#include "sysclean/dup_finder.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <restartmanager.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <map>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
#include <utility>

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
    VolumeFileId id;
    uint64_t writeTimeRaw = 0;
    uint64_t creationTimeRaw = 0;
    DWORD attributes = 0;
};

uint64_t RawTime(const FILETIME& t) {
    return (static_cast<uint64_t>(t.dwHighDateTime) << 32) | t.dwLowDateTime;
}
VolumeFileId FileId(const BY_HANDLE_FILE_INFORMATION& i) {
    return {i.dwVolumeSerialNumber,
        (static_cast<uint64_t>(i.nFileIndexHigh) << 32) | i.nFileIndexLow};
}

// No FILE_SHARE_DELETE: pin opened ancestors while using a descendant path.
// No FILE_READ_DATA on files in metadata mode; enumerate through directory
// handles, not a path which could resolve through a replaced junction.
struct PinnedHandle {
    HANDLE h = INVALID_HANDLE_VALUE;
    BY_HANDLE_FILE_INFORMATION info{};
    std::wstring path;
    PinnedHandle() = default;
    PinnedHandle(const PinnedHandle&) = delete;
    PinnedHandle& operator=(const PinnedHandle&) = delete;
    PinnedHandle(PinnedHandle&& o) noexcept
        : h(o.h), info(o.info), path(std::move(o.path)) { o.h = INVALID_HANDLE_VALUE; }
    PinnedHandle& operator=(PinnedHandle&&) = delete;
    ~PinnedHandle() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
};

bool SafeComponent(std::wstring_view name) {
    if (name.empty() || name == L"." || name == L"..") return false;
    for (wchar_t c : name) {
        if (!c || c < 32 || c == L'\\' || c == L'/' || c == L':' ||
            c == L'*' || c == L'?' || c == L'"' || c == L'<' || c == L'>' || c == L'|')
            return false;
    }
    return true;
}

std::wstring ScanPath(std::wstring input) {
    input = TrimTrailingSlash(NormalizeSlashes(std::move(input)));
    if (StartsWithI(input, L"\\\\?\\")) input.erase(0, 4);
    if (input.size() == 2 && input[1] == L':') input.push_back(L'\\');
    if (!IsFixedLocalPath(input) || input.size() > 32760) return {};
    size_t pos = 3;
    while (pos < input.size()) {
        size_t end = input.find(L'\\', pos);
        if (end == std::wstring::npos) end = input.size();
        if (!SafeComponent(std::wstring_view(input).substr(pos, end-pos))) return {};
        pos = end + 1;
    }
    return input;
}

std::wstring ExactWinPath(const std::wstring& path) {
    // Always use extended literal names: Win32 must not strip a trailing dot
    // or space from a filename when we inspect it.
    return L"\\\\?\\" + path;
}

bool OpenDirectory(const std::wstring& path, bool list, PinnedHandle& out, DWORD& error) {
    out.h = CreateFileW(ExactWinPath(path).c_str(),
        FILE_READ_ATTRIBUTES | (list ? FILE_LIST_DIRECTORY : 0),
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL, nullptr);
    if (out.h == INVALID_HANDLE_VALUE) { error=GetLastError(); return false; }
    if (!GetFileInformationByHandle(out.h, &out.info)) { error=GetLastError(); return false; }
    DWORD attrs=out.info.dwFileAttributes;
    if (IsReparsePoint(attrs) || IsCloudPlaceholder(attrs)) {
        error=ERROR_NOT_SUPPORTED; return false;
    }
    if (!(attrs & FILE_ATTRIBUTE_DIRECTORY) || !FileId(out.info).fileIndex) {
        error=ERROR_INVALID_DATA; return false;
    }
    out.path=path;
    return true;
}

bool OpenDirectoryChain(const std::wstring& path, bool listFinal,
    std::vector<PinnedHandle>& chain, DWORD& error, bool& crossVolume) {
    crossVolume=false;
    auto normalized=ScanPath(path);
    if (normalized.empty() || normalized!=path) { error=ERROR_INVALID_NAME; return false; }
    std::wstring current=path.substr(0,3);
    size_t pos=3;
    for (;;) {
        bool final=pos>=path.size();
        PinnedHandle item;
        if (!OpenDirectory(current, final && listFinal, item, error)) return false;
        if (!chain.empty() && item.info.dwVolumeSerialNumber!=chain.front().info.dwVolumeSerialNumber) {
            crossVolume=true; error=ERROR_NOT_SAME_DEVICE; return false;
        }
        chain.push_back(std::move(item));
        if (final) return true;
        size_t end=path.find(L'\\',pos);
        if (end==std::wstring::npos) end=path.size();
        current=JoinPath(current,path.substr(pos,end-pos));
        pos=end+1;
    }
}

bool RootMatches(const std::vector<PinnedHandle>& chain, const DupScanReport& report) {
    for (const auto& p : chain) {
        if (EqualsI(p.path, report.rootPath)) {
            auto id=FileId(p.info);
            return id.volSerial==report.rootVolumeSerial && id.fileIndex==report.rootFileIndex;
        }
    }
    return false;
}

bool CandidateMatches(const BY_HANDLE_FILE_INFORMATION& info, const CandidateFile& candidate) {
    DWORD attrs=info.dwFileAttributes;
    return !(attrs & FILE_ATTRIBUTE_DIRECTORY) && !IsReparsePoint(attrs) && !IsCloudPlaceholder(attrs) &&
        FileId(info)==candidate.id &&
        CombineFileSize(info.nFileSizeHigh,info.nFileSizeLow)==candidate.sizeBytes &&
        RawTime(info.ftLastWriteTime)==candidate.writeTimeRaw &&
        RawTime(info.ftCreationTime)==candidate.creationTimeRaw;
}

bool OpenCandidate(const CandidateFile& candidate, const DupScanReport& report, bool readContent,
    std::vector<PinnedHandle>& chain, PinnedHandle& out, DWORD& error) {
    if (!candidate.id.fileIndex || ScanPath(candidate.path)!=candidate.path) {
        error=ERROR_INVALID_NAME; return false;
    }
    bool crossVolume=false;
    if (!OpenDirectoryChain(GetParentDir(candidate.path),false,chain,error,crossVolume)) return false;
    if (!RootMatches(chain,report)) { error=ERROR_INVALID_DATA; return false; }
    out.h=CreateFileW(ExactWinPath(candidate.path).c_str(),
        readContent ? GENERIC_READ : FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL |
            (readContent ? FILE_FLAG_SEQUENTIAL_SCAN : 0), nullptr);
    if (out.h==INVALID_HANDLE_VALUE) { error=GetLastError(); return false; }
    if (!GetFileInformationByHandle(out.h,&out.info)) { error=GetLastError(); return false; }
    if (!CandidateMatches(out.info,candidate)) { error=ERROR_INVALID_DATA; return false; }
    return true;
}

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

// This function is called only from explicit content mode. Require the same
// recorded file identity, exact size and timestamps both before and after
// reading. Sharing denies writes/deletes while the content is opened.
bool HashCandidate(BCRYPT_ALG_HANDLE algorithm, const CandidateFile& candidate,
    const DupScanReport& report, bool partial, const std::atomic<bool>& cancelFlag,
    const std::chrono::steady_clock::time_point deadline,
    std::string& outHex, bool& openedForContent) {
    openedForContent=false;
    if (cancelFlag.load() || std::chrono::steady_clock::now()>=deadline) return false;
    std::vector<PinnedHandle> chain;
    PinnedHandle file;
    DWORD error=0;
    if (!OpenCandidate(candidate,report,true,chain,file,error)) return false;
    openedForContent=true;
    BCRYPT_HASH_HANDLE hash=nullptr;
    if (!BCRYPT_SUCCESS(BCryptCreateHash(algorithm,&hash,nullptr,0,nullptr,0,0))) return false;
    std::vector<BYTE> buffer(256*1024);
    auto readExactly=[&](uint64_t remaining) {
        while (remaining) {
            if (cancelFlag.load() || std::chrono::steady_clock::now()>=deadline) return false;
            DWORD want=static_cast<DWORD>(std::min<uint64_t>(remaining,buffer.size()));
            DWORD got=0;
            if (!ReadFile(file.h,buffer.data(),want,&got,nullptr) || !got || got>want) return false;
            if (!BCRYPT_SUCCESS(BCryptHashData(hash,buffer.data(),got,0))) return false;
            remaining-=got;
        }
        return true;
    };
    bool ok;
    constexpr uint64_t sample=64*1024;
    if (partial) {
        ok=readExactly(std::min(candidate.sizeBytes,sample));
        if (ok && candidate.sizeBytes>sample) {
            LARGE_INTEGER tail{};
            tail.QuadPart=static_cast<LONGLONG>(candidate.sizeBytes-sample);
            ok=SetFilePointerEx(file.h,tail,nullptr,FILE_BEGIN) && readExactly(sample);
        }
    } else {
        ok=readExactly(candidate.sizeBytes);
        // Verify no unexpected additional bytes on the same opened object.
        DWORD got=0;
        if (ok) ok=ReadFile(file.h,buffer.data(),1,&got,nullptr) && got==0;
    }
    BY_HANDLE_FILE_INFORMATION after{};
    if (ok) ok=GetFileInformationByHandle(file.h,&after) && CandidateMatches(after,candidate);
    BYTE digest[32]{};
    if (ok) ok=BCRYPT_SUCCESS(BCryptFinishHash(hash,digest,sizeof digest,0));
    BCryptDestroyHash(hash);
    if (!ok) return false;
    outHex=BytesToHex(digest,sizeof digest);
    return true;
}

bool IsProtectedProgramOrRuntimeDir(std::wstring_view name) {
    static const std::unordered_set<std::wstring> protectedDirs = {
        L"$recycle.bin", L"system volume information", L"recovery", L"config.msi",
        L"windows", L"boot", L"efi", L"program files", L"program files (x86)", L"programdata",
        L"windowsapps", L"msocache", L"perflogs", L"appdata", L"node_modules",
        L".git", L".svn", L".hg", L".venv", L"venv", L".conda", L".cargo",
        L".rustup", L".nuget", L".gradle", L".m2", L"__pycache__",
        L".vscode", L".cursor", L".codex"
    };
    return protectedDirs.count(ToLower(name))!=0;
}

void CountScanError(DupScanReport& report, DWORD error) {
    if (error==ERROR_ACCESS_DENIED || error==ERROR_SHARING_VIOLATION || error==ERROR_LOCK_VIOLATION)
        ++report.permissionErrors;
    else ++report.scanErrors;
}

struct ScanState {
    const DupScanOptions& options;
    DupScanReport& report;
    const std::atomic<bool>& cancelFlag;
    DupProgressCallback& onProgress;
    std::chrono::steady_clock::time_point deadline;
    uint64_t entries=0;
    uint64_t candidatePathChars=0;
    uint64_t candidateCount=0;
    ULONGLONG lastEmitMs=0;
    std::unordered_map<uint64_t,std::vector<CandidateFile>> sizeBuckets{};
    std::vector<LargeFileEntry> allLarge{};
    bool stopped=false;

    bool Stop() {
        if (cancelFlag.load()) { report.cancelled=true; stopped=true; }
        if (std::chrono::steady_clock::now()>=deadline) { report.truncated=true; stopped=true; }
        return stopped;
    }

    void Emit(const std::wstring& path) {
        if (!onProgress) return;
        ULONGLONG now=GetTickCount64();
        if (now-lastEmitMs<60) return;
        lastEmitMs=now;
        DupScanProgress p;
        p.stage=sysclean::i18n::Text(L"正在扫描文件元数据（不读取内容）");
        p.currentPath=path;
        p.filesScanned=report.totalFilesScanned;
        p.progress01=report.metadataOnly ? 0.75 : 0.25;
        onProgress(p);
    }
};

void WalkCandidates(PinnedHandle& dir, unsigned depth, ScanState& s) {
    if (s.Stop()) return;
    if (depth>std::min(s.options.maxDepth,128u)) { ++s.report.depthSkipped; s.report.truncated=true; return; }
    ++s.report.directoriesScanned;

    // Read directory metadata through the pinned handle. Unlike FindFirstFile
    // on concatenated paths, enumeration cannot wander through a replaced
    // reparse point. The buffer carries file IDs, sizes and timestamps only.
    std::vector<BYTE> buffer(64*1024);
    bool first=true;
    for (;;) {
        if (s.Stop()) return;
        auto infoClass=first ? FileIdBothDirectoryRestartInfo : FileIdBothDirectoryInfo;
        first=false;
        if (!GetFileInformationByHandleEx(dir.h,infoClass,buffer.data(),static_cast<DWORD>(buffer.size()))) {
            DWORD err=GetLastError();
            if (err!=ERROR_NO_MORE_FILES && err!=ERROR_FILE_NOT_FOUND)
                CountScanError(s.report,err);
            return;
        }
        size_t offset=0;
        for (;;) {
            if (s.Stop()) return;
            constexpr size_t header=offsetof(FILE_ID_BOTH_DIR_INFO,FileName);
            if (offset>buffer.size() || buffer.size()-offset<header ||
                offset%alignof(FILE_ID_BOTH_DIR_INFO)!=0) { ++s.report.scanErrors; return; }
            const auto* e=reinterpret_cast<const FILE_ID_BOTH_DIR_INFO*>(buffer.data()+offset);
            size_t nameBytes=e->FileNameLength;
            size_t remaining=buffer.size()-offset;
            if (!nameBytes || nameBytes%sizeof(wchar_t) || nameBytes>remaining-header ||
                (e->NextEntryOffset && (e->NextEntryOffset<header+nameBytes ||
                 e->NextEntryOffset>remaining-header))) { ++s.report.scanErrors; return; }
            std::wstring name(e->FileName,nameBytes/sizeof(wchar_t));
            if (name!=L"." && name!=L"..") {
                if (++s.entries>std::min<uint64_t>(s.options.maxEntries,4000000ULL)) {
                    s.report.truncated=true; s.stopped=true; return;
                }
                std::wstring full=JoinPath(dir.path,name);
                if (!SafeComponent(name) || full.size()>32760) ++s.report.scanErrors;
                else if (IsReparsePoint(e->FileAttributes) || IsCloudPlaceholder(e->FileAttributes))
                    ++s.report.reparseOrCloudSkipped;
                else if (e->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    if (s.options.excludeProgramDirs && IsProtectedProgramOrRuntimeDir(name)) {
                        ++s.report.protectedDirsSkipped;
                    } else if (depth>=std::min(s.options.maxDepth,128u)) {
                        ++s.report.depthSkipped; s.report.truncated=true;
                    } else {
                        PinnedHandle child;
                        DWORD error=0;
                        if (!OpenDirectory(full,true,child,error)) {
                            if (error==ERROR_NOT_SUPPORTED) ++s.report.reparseOrCloudSkipped;
                            else CountScanError(s.report,error);
                        } else if (child.info.dwVolumeSerialNumber!=s.report.rootVolumeSerial) {
                            ++s.report.crossVolumeSkipped;
                        } else if (!e->FileId.QuadPart ||
                            FileId(child.info).fileIndex!=static_cast<uint64_t>(e->FileId.QuadPart)) {
                            ++s.report.scanErrors; // name binding changed or ID unavailable
                        } else {
                            WalkCandidates(child,depth+1,s);
                        }
                    }
                } else if (e->EndOfFile.QuadPart<0) ++s.report.scanErrors;
                else {
                    ++s.report.totalFilesScanned;
                    uint64_t sz=static_cast<uint64_t>(e->EndOfFile.QuadPart);
                    if (sz>=s.options.minFileSizeBytes) {
                        if (s.candidateCount>=std::min<size_t>(s.options.maxCandidates,500000) ||
                            s.candidatePathChars+full.size()>32ULL*1024*1024) {
                            s.report.truncated=true; s.stopped=true; return;
                        }
                        ++s.candidateCount;
                        s.candidatePathChars+=full.size();
                        uint64_t raw=static_cast<uint64_t>(e->LastWriteTime.QuadPart);
                        FILETIME ft{static_cast<DWORD>(raw),static_cast<DWORD>(raw>>32)};
                        uint64_t ts=FileTimeToUnixSeconds(ft);
                        s.sizeBuckets[sz].push_back({full,sz,ts,
                            {dir.info.dwVolumeSerialNumber,static_cast<uint64_t>(e->FileId.QuadPart)},
                            raw,static_cast<uint64_t>(e->CreationTime.QuadPart),e->FileAttributes});
                        s.allLarge.push_back({full,sz,ts,false});
                    }
                }
                s.Emit(full);
            }
            if (!e->NextEntryOffset) break;
            offset+=e->NextEntryOffset;
        }
    }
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
        L".pri", L".cat", L".mui", L".pyd", L".rlib", L".tlb", L".lib", L".pdb",
        L".exe", L".msi", L".msp", L".efi", L".lnk"
    };
    std::wstring ext = GetExtensionLower(fullPath);
    if (kAssetExts.count(ext) > 0) return true;

    std::wstring low = ToLower(NormalizeSlashes(fullPath));
    // Component-wise conservative protection of program/system/runtime trees,
    // regardless of whether analysis was permitted to include their metadata.
    size_t pos=3;
    while (pos<low.size()) {
        size_t end=low.find(L'\\',pos);
        if (end==std::wstring::npos) break;
        auto component=std::wstring_view(low).substr(pos,end-pos);
        // Preserve the prior exception for the actual AppData\\Local\\Temp
        // directory (ordinary user temporary files); nested AppData remains
        // protected. This is also where isolated regression fixtures live.
        bool appTemp=component==L"appdata" &&
            StartsWithI(std::wstring_view(low).substr(pos),L"appdata\\local\\temp\\");
        if (!appTemp && IsProtectedProgramOrRuntimeDir(component)) return true;
        pos=end+1;
    }
    static const std::wstring systemDir=CanonicalKey(GetWindowsDir());
    if (!systemDir.empty() && (low==systemDir || StartsWithI(low,systemDir+L"\\"))) return true;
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

bool ValidateDuplicateMemberForCleanup(const DupScanReport& report,
    const DuplicateGroup& group, const DuplicateFileItem& file) {
    if (report.metadataOnly || !report.complete || !report.policyAvailable ||
        !group.contentVerified || group.sha256Hex.size()!=64 || !file.fileIndex ||
        !report.rootFileIndex || file.volumeSerial!=report.rootVolumeSerial ||
        file.cleanupProtected || file.isProgramAsset || IsProgramAssetPath(file.path)) return false;
    // The Shell recycle API uses ordinary Win32 paths. Do not pass literal
    // NTFS names that the Shell could normalize to a different target.
    if (file.path.size()>=MAX_PATH-4) return false;
    size_t pos=3;
    while (pos<file.path.size()) {
        size_t end=file.path.find(L'\\',pos);
        if (end==std::wstring::npos) end=file.path.size();
        if (end==pos || file.path[end-1]==L'.' || file.path[end-1]==L' ') return false;
        pos=end+1;
    }
    CandidateFile c{file.path,group.fileSizeBytes,file.lastModifiedUnix,
        {file.volumeSerial,file.fileIndex},file.writeTimeRaw,file.creationTimeRaw,0};
    std::vector<PinnedHandle> chain;
    PinnedHandle current;
    DWORD error=0;
    if (!OpenCandidate(c,report,false,chain,current,error)) return false;
    return !(current.info.dwFileAttributes & (FILE_ATTRIBUTE_SYSTEM|FILE_ATTRIBUTE_READONLY));
}

DupScanReport ScanDuplicatesAndLargeFiles(
    const std::wstring& rootPath,
    const DupScanOptions& options,
    std::atomic<bool>& cancelFlag,
    DupProgressCallback onProgress) {
    const auto started=std::chrono::steady_clock::now();
    const auto deadline=started+std::chrono::seconds(std::clamp(options.maxElapsedSeconds,1u,7200u));
    DupScanReport report;
    report.metadataOnly=options.metadataOnly;
    report.rootPath=ScanPath(rootPath);
    auto finish=[&]() {
        report.cancelled=cancelFlag.load();
        if (std::chrono::steady_clock::now()>=deadline) report.truncated=true;
        report.complete=!report.cancelled && !report.truncated && report.errorMessage.empty() &&
            !report.scanErrors && !report.permissionErrors && !report.reparseOrCloudSkipped &&
            !report.depthSkipped && !report.crossVolumeSkipped && !report.contentReadErrors &&
            report.rootFileIndex!=0;
        report.durationSeconds=std::chrono::duration<double>(std::chrono::steady_clock::now()-started).count();
        if (onProgress) {
            DupScanProgress p;
            p.stage=report.cancelled ? sysclean::i18n::Text(L"扫描已取消") :
                !report.complete ? sysclean::i18n::Text(L"扫描结果不完整，请查看跳过与错误统计") :
                report.metadataOnly ? sysclean::i18n::Text(L"元数据候选扫描完成（未读取内容）") : sysclean::i18n::Text(L"大文件与重复扫描完成");
            p.filesScanned=report.totalFilesScanned;
            p.hashedFiles=report.contentFilesRead;
            p.progress01=1.0;
            onProgress(p);
        }
        return std::move(report);
    };
    if (report.rootPath.empty()) {
        report.errorMessage=sysclean::i18n::Text(L"请选择本地固定磁盘上的有效绝对目录");
        return finish();
    }
    if (cancelFlag.load()) return finish();

    std::vector<PinnedHandle> rootChain;
    DWORD error=0;
    bool crossVolume=false;
    if (!OpenDirectoryChain(report.rootPath,true,rootChain,error,crossVolume)) {
        if (crossVolume) ++report.crossVolumeSkipped;
        else if (error==ERROR_NOT_SUPPORTED) ++report.reparseOrCloudSkipped;
        else CountScanError(report,error);
        report.errorMessage=sysclean::i18n::Text(L"无法安全打开扫描根目录（权限、重解析点或卷错误），错误码 ")+std::to_wstring(error);
        return finish();
    }
    auto rootId=FileId(rootChain.back().info);
    report.rootVolumeSerial=rootId.volSerial;
    report.rootFileIndex=rootId.fileIndex;

    // Cleanup protection is orthogonal to metadata visibility. A broken
    // protection file must not hide user data from a read-only space report,
    // and must never authorize contents access or deletion.
    ProtectionPolicy policy;
    std::wstring policyError;
    report.policyAvailable=policy.Load(policyError);
    if (!report.policyAvailable) {
        report.errorMessage=sysclean::i18n::Text(L"无法读取保护策略，仅返回只读元数据候选");
        report.metadataOnly=true;
    }

    ScanState state{options,report,cancelFlag,onProgress,deadline};
    WalkCandidates(rootChain.back(),0,state);

    std::sort(state.allLarge.begin(),state.allLarge.end(),[](const auto& a,const auto& b) {
        return a.sizeBytes!=b.sizeBytes ? a.sizeBytes>b.sizeBytes : a.path<b.path;
    });
    size_t largeLimit=std::min<size_t>(options.maxLargeFiles,100000);
    report.largeResultsLimited=state.allLarge.size()>largeLimit;
    if (report.largeResultsLimited) state.allLarge.resize(largeLimit);
    report.topLargeFiles=std::move(state.allLarge);
    if (state.Stop()) return finish();

    auto isProtected=[&](const CandidateFile& c) {
        return !report.policyAvailable || IsProgramAssetPath(c.path) ||
            (c.attributes & (FILE_ATTRIBUTE_SYSTEM|FILE_ATTRIBUTE_READONLY)) || policy.Blocks(c.path);
    };
    auto makeGroup=[&](uint64_t size, std::vector<CandidateFile>& members,
                       bool verified, const std::string& digest) {
        // Directory metadata can identify hard links without reading file
        // bytes. Unknown (zero) IDs are not deduplicated by guesswork.
        std::unordered_set<VolumeFileId,VolumeFileIdHash> seen;
        std::sort(members.begin(),members.end(),[](const auto& a,const auto& b) {
            return a.lastModifiedUnix!=b.lastModifiedUnix ?
                a.lastModifiedUnix<b.lastModifiedUnix : a.path<b.path;
        });
        DuplicateGroup group;
        group.fileSizeBytes=size;
        group.contentVerified=verified;
        group.sha256Hex=verified ? digest : std::string{};
        for (const auto& c : members) {
            if (c.id.fileIndex && !seen.insert(c.id).second) { ++report.hardlinksSkipped; continue; }
            DuplicateFileItem item;
            item.path=c.path;
            item.lastModifiedUnix=c.lastModifiedUnix;
            item.isOriginal=verified && group.files.empty(); // no original is inferred from size alone
            item.isProgramAsset=IsProgramAssetPath(c.path);
            item.cleanupProtected=!verified || isProtected(c);
            item.selected=false; // all candidates and verified copies start unchecked
            item.volumeSerial=c.id.volSerial;
            item.fileIndex=c.id.fileIndex;
            item.writeTimeRaw=c.writeTimeRaw;
            item.creationTimeRaw=c.creationTimeRaw;
            group.files.push_back(std::move(item));
        }
        if (group.files.size()>1) report.duplicateGroups.push_back(std::move(group));
    };

    BCRYPT_ALG_HANDLE algorithm=nullptr;
    if (!report.metadataOnly &&
        !BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_SHA256_ALGORITHM,nullptr,0))) {
        report.metadataOnly=true;
        report.errorMessage=sysclean::i18n::Text(L"无法初始化内容校验，仅返回只读元数据候选");
        ++report.contentReadErrors;
    }
    if (report.metadataOnly) {
        // Exact equal byte length only. Names/types are hints, never proof.
        // No file content opens, no partial/full hashing, no cleanup targets.
        for (auto& bucket : state.sizeBuckets) {
            if (state.Stop()) break;
            if (bucket.second.size()>1) makeGroup(bucket.first,bucket.second,false,{});
        }
    } else {
        uint64_t total=0, processed=0;
        for (auto& entry : state.sizeBuckets) if (entry.second.size()>1) total+=entry.second.size();
        auto hashProgress=[&](bool full,const std::wstring& path) {
            if (!onProgress) return;
            ULONGLONG now=GetTickCount64();
            if (now-state.lastEmitMs<50) return;
            state.lastEmitMs=now;
            DupScanProgress p;
            p.stage=full ? sysclean::i18n::Text(L"阶段 3/3 · CNG SHA-256 全量精确校验") :
                          sysclean::i18n::Text(L"阶段 2/3 · 首尾 64KB 指纹快速比对 (自动排除硬链接)");
            p.currentPath=path;
            p.filesScanned=report.totalFilesScanned;
            p.candidateFiles=total;
            p.hashedFiles=report.contentFilesRead;
            p.progress01=full ? 0.85 : 0.25+0.40*(total ? static_cast<double>(processed)/total : 1.0);
            onProgress(p);
        };
        for (auto& entry : state.sizeBuckets) {
            if (state.Stop()) break;
            if (entry.second.size()<2) continue;
            std::unordered_set<VolumeFileId,VolumeFileIdHash> seen;
            std::unordered_map<std::string,std::vector<CandidateFile>> partials;
            for (const auto& c : entry.second) {
                if (state.Stop()) break;
                ++processed;
                if (isProtected(c)) { ++report.protectedContentSkipped; continue; }
                if (!c.id.fileIndex) { ++report.contentReadErrors; continue; }
                if (!seen.insert(c.id).second) { ++report.hardlinksSkipped; continue; }
                std::string digest;
                bool opened=false;
                bool ok=HashCandidate(algorithm,c,report,true,cancelFlag,deadline,digest,opened);
                if (opened) ++report.contentFilesRead;
                if (ok) partials[digest].push_back(c);
                else if (!state.Stop()) ++report.contentReadErrors;
                hashProgress(false,c.path);
            }
            for (auto& partial : partials) {
                if (state.Stop()) break;
                if (partial.second.size()<2) continue;
                std::unordered_map<std::string,std::vector<CandidateFile>> exact;
                for (const auto& c : partial.second) {
                    if (state.Stop()) break;
                    std::string digest;
                    bool opened=false;
                    bool ok=HashCandidate(algorithm,c,report,false,cancelFlag,deadline,digest,opened);
                    if (opened) ++report.contentFilesRead;
                    if (ok) exact[digest].push_back(c);
                    else if (!state.Stop()) ++report.contentReadErrors;
                    hashProgress(true,c.path);
                }
                if (state.Stop()) break;
                for (auto& group : exact) if (group.second.size()>1)
                    makeGroup(entry.first,group.second,true,group.first);
            }
        }
        BCryptCloseAlgorithmProvider(algorithm,0);
    }

    std::sort(report.duplicateGroups.begin(),report.duplicateGroups.end(),[](const auto& a,const auto& b) {
        long double potentialA=static_cast<long double>(a.fileSizeBytes)*(a.files.size()-1);
        long double potentialB=static_cast<long double>(b.fileSizeBytes)*(b.files.size()-1);
        if (potentialA!=potentialB) return potentialA>potentialB;
        if (a.fileSizeBytes!=b.fileSizeBytes) return a.fileSizeBytes>b.fileSizeBytes;
        return a.files.front().path<b.files.front().path;
    });
    size_t groupLimit=std::min<size_t>(options.maxDuplicateGroups,100000);
    report.groupsLimited=report.duplicateGroups.size()>groupLimit;
    if (report.groupsLimited) report.duplicateGroups.resize(groupLimit);
    return finish();
}

std::string DupReportToJson(const DupScanReport& report) {
    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"rootPath\": \"" << JsonEscape(WideToUtf8(report.rootPath)) << "\",\n";
    oss << "  \"metadataOnly\": " << (report.metadataOnly ? "true" : "false") << ",\n";
    oss << "  \"complete\": " << (report.complete ? "true" : "false") << ",\n";
    oss << "  \"cancelled\": " << (report.cancelled ? "true" : "false") << ",\n";
    oss << "  \"truncated\": " << (report.truncated ? "true" : "false") << ",\n";
    oss << "  \"policyAvailable\": " << (report.policyAvailable ? "true" : "false") << ",\n";
    oss << "  \"errorMessage\": \"" << JsonEscape(WideToUtf8(report.errorMessage)) << "\",\n";
    oss << "  \"totalFilesScanned\": " << report.totalFilesScanned << ",\n";
    oss << "  \"directoriesScanned\": " << report.directoriesScanned << ",\n";
    oss << "  \"permissionErrors\": " << report.permissionErrors << ",\n";
    oss << "  \"scanErrors\": " << report.scanErrors << ",\n";
    oss << "  \"reparseOrCloudSkipped\": " << report.reparseOrCloudSkipped << ",\n";
    oss << "  \"crossVolumeSkipped\": " << report.crossVolumeSkipped << ",\n";
    oss << "  \"depthSkipped\": " << report.depthSkipped << ",\n";
    oss << "  \"contentFilesRead\": " << report.contentFilesRead << ",\n";
    oss << "  \"contentReadErrors\": " << report.contentReadErrors << ",\n";
    oss << "  \"protectedContentSkipped\": " << report.protectedContentSkipped << ",\n";
    oss << "  \"hardlinksSkipped\": " << report.hardlinksSkipped << ",\n";
    oss << "  \"protectedDirsSkipped\": " << report.protectedDirsSkipped << ",\n";
    oss << "  \"durationSeconds\": " << report.durationSeconds << ",\n";
    oss << "  \"totalWastedBytes\": " << report.TotalWastedBytes() << ",\n";
    oss << "  \"largeFileCount\": " << report.topLargeFiles.size() << ",\n";
    oss << "  \"duplicateGroupCount\": " << report.duplicateGroups.size() << ",\n";
    oss << "  \"largeResultsLimited\": " << (report.largeResultsLimited ? "true" : "false") << ",\n";
    oss << "  \"groupsLimited\": " << (report.groupsLimited ? "true" : "false") << ",\n";
    oss << "  \"largeFiles\": [\n";
    for (size_t i=0;i<report.topLargeFiles.size();++i) {
        const auto& f=report.topLargeFiles[i];
        oss << "    { \"path\": \"" << JsonEscape(WideToUtf8(f.path)) << "\", \"sizeBytes\": "
            << f.sizeBytes << ", \"lastModifiedUnix\": " << f.lastModifiedUnix << " }"
            << (i+1<report.topLargeFiles.size() ? "," : "") << "\n";
    }
    oss << "  ],\n";
    oss << "  \"duplicateGroups\": [\n";
    size_t maxG = report.duplicateGroups.size();
    for (size_t i = 0; i < maxG; ++i) {
        const auto& g = report.duplicateGroups[i];
        oss << "    { \"sizeBytes\": " << g.fileSizeBytes
            << ", \"wastedBytes\": " << g.WastedBytes()
            << ", \"contentVerified\": " << (g.contentVerified ? "true" : "false")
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

namespace {

bool QueryProcessImagePathDynamic(HANDLE hProc, std::wstring& outPath) {
    outPath.clear();
    DWORD cap = 4096;
    while (cap <= 32768) {
        std::wstring buf(cap, L'\0');
        DWORD len = cap;
        if (QueryFullProcessImageNameW(hProc, 0, buf.data(), &len)) {
            buf.resize(len);
            outPath = std::move(buf);
            return true;
        }
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
            return false;
        }
        cap *= 2;
    }
    return false;
}

} // namespace

std::vector<LockingProcessInfo> InspectLockingProcesses(const std::wstring& targetPath, std::wstring& outError) {
    outError.clear();
    std::vector<LockingProcessInfo> results;
    if (targetPath.empty() || !PathExistsRaw(targetPath)) {
        outError = sysclean::i18n::Text(L"目标路径不存在: ") + targetPath;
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
            outError = sysclean::i18n::Text(L"目录内暂无可直接检测的文件句柄");
            return results;
        }
    } else {
        filesToCheck.push_back(targetPath);
    }

    DWORD session = 0;
    WCHAR sessionKey[CCH_RM_SESSION_KEY + 1] = {};
    DWORD rc = RmStartSession(&session, 0, sessionKey);
    if (rc != ERROR_SUCCESS) {
        outError = sysclean::i18n::Text(L"启动 Restart Manager 会话失败，错误码 ") + std::to_wstring(rc);
        return results;
    }

    std::vector<LPCWSTR> ptrs;
    ptrs.reserve(filesToCheck.size());
    for (const auto& f : filesToCheck) ptrs.push_back(f.c_str());

    rc = RmRegisterResources(session, static_cast<UINT>(ptrs.size()), ptrs.data(), 0, nullptr, 0, nullptr);
    if (rc != ERROR_SUCCESS) {
        RmEndSession(session);
        outError = sysclean::i18n::Text(L"注册待检测文件失败，错误码 ") + std::to_wstring(rc);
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
                bool verifiedInfo = false;
                if (hProc) {
                    FILETIME ftCreate = {}, ftExit = {}, ftKernel = {}, ftUser = {};
                    bool pidMatches = true;
                    if (GetProcessTimes(hProc, &ftCreate, &ftExit, &ftKernel, &ftUser)) {
                        if (CompareFileTime(&ftCreate, &infos[i].Process.ProcessStartTime) != 0) {
                            pidMatches = false;
                        } else {
                            lpi.processStartTime = RawTime(ftCreate);
                        }
                    }
                    if (pidMatches) {
                        verifiedInfo = QueryProcessImagePathDynamic(hProc, lpi.imagePath);
                    }
                    CloseHandle(hProc);
                    if (!pidMatches) continue;
                }

                if (!verifiedInfo) {
                    lpi.isCriticalSystem = true;
                    lpi.canTerminate = false;
                } else {
                    lpi.isCriticalSystem = IsCriticalSystemProcess(lpi.pid, lpi.imagePath);
                    lpi.canTerminate = !lpi.isCriticalSystem;
                }
                results.push_back(std::move(lpi));
            }
        }
    }

    RmEndSession(session);
    return results;
}

bool TerminateLockingProcess(uint32_t pid, std::wstring& outError, uint64_t expectedStartTime) {
    outError.clear();
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, FALSE, pid);
    if (!hProc) {
        outError = sysclean::i18n::Text(L"无法打开进程 (PID ") + std::to_wstring(pid) + sysclean::i18n::Text(L")，可能已退出或权限不足");
        return false;
    }
    if (expectedStartTime != 0) {
        FILETIME ftCreate = {}, ftExit = {}, ftKernel = {}, ftUser = {};
        if (!GetProcessTimes(hProc, &ftCreate, &ftExit, &ftKernel, &ftUser) ||
            RawTime(ftCreate) != expectedStartTime) {
            CloseHandle(hProc);
            outError = sysclean::i18n::Text(L"进程身份已变化（PID 可能已被复用），已取消结束操作");
            return false;
        }
    }
    std::wstring img;
    if (!QueryProcessImagePathDynamic(hProc, img)) {
        CloseHandle(hProc);
        outError = sysclean::i18n::Text(L"无法验证进程可执行文件路径，已安全拒绝结束操作");
        return false;
    }
    if (IsCriticalSystemProcess(pid, img)) {
        CloseHandle(hProc);
        outError = sysclean::i18n::Text(L"出于系统稳定性保护，禁止结束关键系统进程: ") + GetFileName(img);
        return false;
    }
    BOOL ok = TerminateProcess(hProc, 1);
    if (!ok) {
        DWORD err = GetLastError();
        CloseHandle(hProc);
        outError = sysclean::i18n::Text(L"结束进程失败，错误码 ") + std::to_wstring(err);
        return false;
    }
    WaitForSingleObject(hProc, 1500);
    CloseHandle(hProc);
    return true;
}

} // namespace sysclean
