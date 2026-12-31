#pragma once

#include "sysclean/dup_finder.hpp"
#include "sysclean/engine.hpp"
#include "sysclean/types.hpp"
#include "engine/installed_index.hpp"
#include "engine/scanners.hpp"
#include "engine/win_utils.hpp"
#include "engine/policy.hpp"

#include <windows.h>
#include <winioctl.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace sysclean {

namespace reg_a_detail {

struct MountPointReparseBuffer {
    DWORD ReparseTag;
    WORD ReparseDataLength;
    WORD Reserved;
    WORD SubstituteNameOffset;
    WORD SubstituteNameLength;
    WORD PrintNameOffset;
    WORD PrintNameLength;
    WCHAR PathBuffer[1];
};

inline bool WriteTestFile(const std::wstring& path, size_t sizeBytes) {
    std::wstring lp = util::ToLongPath(path);
    HANDLE h = CreateFileW(lp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    std::vector<char> data(sizeBytes, 'A');
    DWORD written = 0;
    BOOL ok = data.empty() ? TRUE : WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &written, nullptr);
    CloseHandle(h);
    return ok != FALSE && written == sizeBytes;
}

inline bool CreateDirectoryRecursive(const std::wstring& dir) {
    std::wstring norm = util::TrimTrailingSlash(util::NormalizeSlashes(dir));
    if (norm.empty() || util::IsDirectoryRaw(norm)) return util::IsDirectoryRaw(norm);
    std::wstring parent = util::GetParentDir(norm);
    if (!parent.empty() && parent != norm && !util::IsDirectoryRaw(parent)) {
        if (!CreateDirectoryRecursive(parent)) return false;
    }
    return CreateDirectoryW(util::ToLongPath(norm).c_str(), nullptr) != FALSE || util::IsDirectoryRaw(norm);
}

inline bool CreateTestJunction(const std::wstring& linkDir, const std::wstring& targetDir) {
    if (!CreateDirectoryW(util::ToLongPath(linkDir).c_str(), nullptr)) {
        if (!util::IsDirectoryRaw(linkDir)) return false;
    }
    HANDLE h = CreateFileW(
        util::ToLongPath(linkDir).c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    std::wstring print = util::TrimTrailingSlash(util::NormalizeSlashes(targetDir));
    std::wstring subst = L"\\??\\" + print;

    const WORD substBytes = static_cast<WORD>(subst.size() * sizeof(wchar_t));
    const WORD printBytes = static_cast<WORD>(print.size() * sizeof(wchar_t));
    const WORD printOffset = static_cast<WORD>(substBytes + sizeof(wchar_t));
    const WORD dataLen = static_cast<WORD>(8 + printOffset + printBytes + sizeof(wchar_t));
    const DWORD totalLen = static_cast<DWORD>(8 + dataLen);

    std::vector<BYTE> buf(totalLen, 0);
    auto* rb = reinterpret_cast<MountPointReparseBuffer*>(buf.data());
    rb->ReparseTag = IO_REPARSE_TAG_MOUNT_POINT;
    rb->ReparseDataLength = dataLen;
    rb->Reserved = 0;
    rb->SubstituteNameOffset = 0;
    rb->SubstituteNameLength = substBytes;
    rb->PrintNameOffset = printOffset;
    rb->PrintNameLength = printBytes;
    const DWORD pathOffset = static_cast<DWORD>(offsetof(MountPointReparseBuffer, PathBuffer));
    std::memcpy(buf.data() + pathOffset, subst.c_str(), substBytes);
    std::memcpy(buf.data() + pathOffset + printOffset, print.c_str(), printBytes);

    DWORD retBytes = 0;
    BOOL ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, buf.data(), totalLen, nullptr, 0, &retBytes, nullptr);
    CloseHandle(h);
    return ok != FALSE;
}

inline void RemoveSandboxDir(const std::wstring& dir) {
    if (dir.empty()) return;
    std::atomic<bool> cancel{false};
    util::DeleteStats st;
    util::DeleteDirectoryContentsFast(dir, cancel, st, true);
}

} // namespace reg_a_detail

// Reusable synthetic duplicate regression; policy always isolated from the
// real user's policy and all recycle outcomes use a mock executor.
inline bool RunDuplicateMetadataFixture(std::string& error,const std::wstring& sandbox) {
    using namespace util;
    auto Fail=[&](const std::string& msg){error=msg;return false;};
    return WithSyntheticPolicyForTest(JoinPath(sandbox,L"test_policy.json"),[&]()->bool {
        std::wstring metaRoot=JoinPath(sandbox,L"dup_metadata");
        std::wstring verifyRoot=JoinPath(sandbox,L"dup_verified");
        std::wstring outsideRoot=JoinPath(sandbox,L"dup_outside_sentinel");
        if (!CreateDirectoryW(metaRoot.c_str(),nullptr) ||
            !CreateDirectoryW(verifyRoot.c_str(),nullptr) ||
            !CreateDirectoryW(outsideRoot.c_str(),nullptr))
            return Fail("Case 7: failed to create analysis fixture roots");
        std::vector<std::wstring> metaFiles;
        for (const auto name : {L"Windows",L"Program Files",L"Documents",L"Desktop",L"Downloads",L"Pictures",L"Videos"}) {
            auto dir=JoinPath(metaRoot,name);
            if (!CreateDirectoryW(dir.c_str(),nullptr)) return Fail("Case 7: fixture directory");
            auto file=JoinPath(dir,L"test_file.bin");
            if (!reg_a_detail::WriteTestFile(file,4096)) return Fail("Case 7: fixture file");
            metaFiles.push_back(file);
        }
        auto hidden=JoinPath(metaRoot,L"hidden_file.bin");
        if (!reg_a_detail::WriteTestFile(hidden,4096) ||
            !SetFileAttributesW(hidden.c_str(),FILE_ATTRIBUTE_HIDDEN)) return Fail("Case 7: hidden fixture");
        metaFiles.push_back(hidden);
        auto sentinel=JoinPath(outsideRoot,L"outside.bin");
        auto junction=JoinPath(metaRoot,L"avoid_junction");
        if (!reg_a_detail::WriteTestFile(sentinel,4096) ||
            !reg_a_detail::CreateTestJunction(junction,outsideRoot))
            return Fail("Case 7: junction and sentinel fixtures");
        // A file inaccessible to content readers is still visible from its
        // parent directory metadata. Sharing excludes actual content opens.
        HANDLE locked=CreateFileW(metaFiles[2].c_str(),GENERIC_READ,0,nullptr,
            OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
        if (locked==INVALID_HANDLE_VALUE) return Fail("Case 7: metadata file lock");
        std::atomic<bool> cancel{false};
        DupScanOptions metadata;
        metadata.minFileSizeBytes=1;
        auto candidates=ScanDuplicatesAndLargeFiles(metaRoot,metadata,cancel);
        CloseHandle(locked);
        if (!candidates.metadataOnly || candidates.contentFilesRead!=0 ||
            candidates.complete || candidates.reparseOrCloudSkipped==0 ||
            candidates.topLargeFiles.size()!=metaFiles.size() ||
            candidates.duplicateGroups.size()!=1 ||
            candidates.duplicateGroups[0].files.size()!=metaFiles.size() ||
            candidates.duplicateGroups[0].contentVerified ||
            !candidates.duplicateGroups[0].sha256Hex.empty() ||
            candidates.TotalWastedBytes()!=0)
            return Fail("Case 7: metadata coverage, content isolation or candidate labeling mismatch");
        for (const auto& path : metaFiles) {
            bool found=false;
            for (const auto& f : candidates.topLargeFiles) if (EqualsI(f.path,path)) found=true;
            if (!found) return Fail("Case 7: selected-scope personal/system file omitted");
        }
        for (auto& f : candidates.duplicateGroups[0].files) {
            if (f.selected || f.isOriginal || !f.cleanupProtected)
                return Fail("Case 7: candidate inferred deletion or original status");
            f.selected=true; // forged selection must be rejected independent of GUI
        }
        size_t calls=0;
        RecycleExecutorFn mock=[&](const std::vector<std::wstring>& paths,
            const std::atomic<bool>&,
            const std::function<void(size_t,HRESULT,bool)>& verified)->HRESULT {
            calls+=paths.size();
            for (size_t i=0;i<paths.size();++i) verified(i,S_OK,true);
            return S_OK;
        };
        auto rejected=RecycleDuplicateSelections(candidates,cancel,mock);
        if (calls || rejected.itemsRecycled || rejected.itemsSkippedUnsupported!=metaFiles.size())
            return Fail("Case 7: candidate reached recycle executor");

        auto invalidRoot=ScanDuplicatesAndLargeFiles(junction,metadata,cancel);
        if (invalidRoot.complete || !invalidRoot.reparseOrCloudSkipped || !invalidRoot.topLargeFiles.empty())
            return Fail("Case 7: explicit junction root not rejected");
        DupScanOptions limited=metadata;
        limited.maxEntries=1;
        auto capped=ScanDuplicatesAndLargeFiles(metaRoot,limited,cancel);
        if (capped.complete || !capped.truncated || capped.contentFilesRead)
            return Fail("Case 7: scan resource limit not recorded");

        // Verified fixtures all use identical content within each size group.
        // The mock executor reports recycle status only; it never deletes files.
        auto d1Orig=JoinPath(verifyRoot,L"dup1_a_orig.bin");
        auto d1Ok=JoinPath(verifyRoot,L"dup1_b_ok.bin");
        auto d1Locked=JoinPath(verifyRoot,L"dup1_c_locked.bin");
        auto d2Orig=JoinPath(verifyRoot,L"dup2_a_orig.bin");
        auto d2Ok=JoinPath(verifyRoot,L"dup2_b_ok.bin");
        auto d3Orig=JoinPath(verifyRoot,L"dup3_a_orig.bin");
        auto d3Ok=JoinPath(verifyRoot,L"dup3_b_ok.bin");
        for (const auto& f : {d1Orig,d1Ok,d1Locked})
            if (!reg_a_detail::WriteTestFile(f,4096)) return Fail("Case 7: group 1 fixture");
        for (const auto& f : {d2Orig,d2Ok})
            if (!reg_a_detail::WriteTestFile(f,8192)) return Fail("Case 7: group 2 fixture");
        for (const auto& f : {d3Orig,d3Ok})
            if (!reg_a_detail::WriteTestFile(f,2048)) return Fail("Case 7: group 3 fixture");
        std::wstring longDir=verifyRoot;
        while (longDir.size()<MAX_PATH+10) longDir+=L"\\long_dup_seg";
        auto d2Long=JoinPath(longDir,L"dup2_long.bin");
        if (!reg_a_detail::CreateDirectoryRecursive(longDir) ||
            !reg_a_detail::WriteTestFile(d2Long,8192)) return Fail("Case 7: long fixture");
        // Deterministically set the retained originals to an earlier timestamp.
        for (const auto& f : {d1Orig,d2Orig,d3Orig}) {
            HANDLE h=CreateFileW(ToLongPath(f).c_str(),FILE_WRITE_ATTRIBUTES,0,nullptr,
                OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
            if (h==INVALID_HANDLE_VALUE) return Fail("Case 7: original file timestamp open");
            FILETIME now{};
            GetSystemTimeAsFileTime(&now);
            ULARGE_INTEGER raw{};
            raw.LowPart=now.dwLowDateTime; raw.HighPart=now.dwHighDateTime;
            raw.QuadPart-=60ULL*10000000ULL;
            FILETIME old{raw.LowPart,raw.HighPart};
            BOOL ok=SetFileTime(h,nullptr,nullptr,&old);
            CloseHandle(h);
            if (!ok) return Fail("Case 7: original file timestamp");
        }
        DupScanOptions exact=metadata;
        exact.metadataOnly=false;
        auto verified=ScanDuplicatesAndLargeFiles(verifyRoot,exact,cancel);
        if (verified.metadataOnly || !verified.complete || verified.duplicateGroups.size()!=3 ||
            verified.contentFilesRead<8 || verified.TotalSelectedCount()!=0)
            return Fail("Case 7: exact content verification fixture mismatch");
        for (const auto& g : verified.duplicateGroups)
            if (!g.contentVerified || g.sha256Hex.size()!=64) return Fail("Case 7: unverified exact group");

        // A direct caller selecting every copy cannot bypass survivor checks.
        auto allSelected=verified;
        for (auto& g : allSelected.duplicateGroups) for (auto& f : g.files) f.selected=true;
        calls=0;
        rejected=RecycleDuplicateSelections(allSelected,cancel,mock);
        if (calls || rejected.itemsRecycled) return Fail("Case 7: no-survivor group reached executor");

        // Mutate a previously verified fixture's size; preflight must reject.
        auto stale=verified;
        for (auto& g : stale.duplicateGroups) for (auto& f : g.files)
            if (EqualsI(f.path,d3Ok)) f.selected=true;
        if (!reg_a_detail::WriteTestFile(d3Ok,2049)) return Fail("Case 7: stale fixture mutation");
        calls=0;
        rejected=RecycleDuplicateSelections(stale,cancel,mock);
        if (calls || rejected.itemsRecycled || !rejected.itemsSkippedUnsupported)
            return Fail("Case 7: stale identity/metadata reached executor");
        if (!reg_a_detail::WriteTestFile(d3Ok,2048)) return Fail("Case 7: restore fixture bytes");

        verified=ScanDuplicatesAndLargeFiles(verifyRoot,exact,cancel);
        if (!verified.complete || verified.duplicateGroups.size()!=3)
            return Fail("Case 7: exact rescan fixture");
        for (auto& g : verified.duplicateGroups) for (auto& f : g.files)
            f.selected=!f.isOriginal;
        calls=0;
        DuplicateRecycleResult res=RecycleDuplicateSelections(verified,cancel,
            [&](const std::vector<std::wstring>& paths,
                const std::atomic<bool>&,
                const std::function<void(size_t,HRESULT,bool)>& onItemVerified)->HRESULT {
                calls+=paths.size();
                for (size_t i=0;i<paths.size();++i) {
                    if (EqualsI(paths[i],d1Locked))
                        onItemVerified(i,HRESULT_FROM_WIN32(ERROR_SHARING_VIOLATION),false);
                    else onItemVerified(i,S_OK,true);
                }
                return S_OK;
            });
        if (calls!=4 || res.bytesRecycled!=(4096+8192+2048) ||
            res.itemsRecycled!=3 || res.itemsSkippedLocked!=1 || res.itemsSkippedUnsupported!=1)
            return Fail("Case 7: verified duplicate recycle accounting mismatch");
        if (verified.duplicateGroups.size()!=2)
            return Fail("Case 7: failed groups were not retained");
        bool retainedLocked=false,retainedLong=false;
        for (const auto& g : verified.duplicateGroups) for (const auto& f : g.files) {
            if (f.selected && EqualsI(f.path,d1Locked)) retainedLocked=true;
            if (f.selected && EqualsI(f.path,d2Long)) retainedLong=true;
        }
        if (!retainedLocked || !retainedLong)
            return Fail("Case 7: failed/unsupported selections were not retained");
        return true;
    });
}

inline bool RunRegressionA(std::string& error, const std::wstring& runId) {
    using namespace util;
    error.clear();

    auto Fail = [&](const std::string& msg) -> bool {
        error = msg;
        return false;
    };

    std::wstring tempRoot = GetEnvVar(L"TEMP");
    if (tempRoot.empty()) return Fail("TEMP environment variable is empty");

    std::wstring sandbox = JoinPath(tempRoot, L"SysClean_RegressionA_" + runId);
    if (!CreateDirectoryW(sandbox.c_str(), nullptr)) {
        return Fail("Failed to create sandbox directory");
    }

    struct SandboxGuard {
        std::wstring dir;
        ~SandboxGuard() { reg_a_detail::RemoveSandboxDir(dir); }
    } guard{sandbox};

#include "engine/self_test/regression_A_recycle.inc"
#include "engine/self_test/regression_A_engine.inc"

    return true;
}

} // namespace sysclean
