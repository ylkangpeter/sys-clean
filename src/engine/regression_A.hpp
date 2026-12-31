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

    // -------------------------------------------------------------------------
    // 1. Partial failure + sink verification + JSON separate reporting
    // -------------------------------------------------------------------------
    {
        std::wstring dir1 = JoinPath(sandbox, L"case1_partial");
        if (!reg_a_detail::CreateDirectoryRecursive(dir1)) return Fail("Case 1: mkdir failed");

        std::wstring fOk = JoinPath(dir1, L"ok.tmp");
        std::wstring fLocked = JoinPath(dir1, L"locked.tmp");
        std::wstring fErr = JoinPath(dir1, L"err.tmp");
        std::wstring fUnverified = JoinPath(dir1, L"unverified.tmp");

        if (!reg_a_detail::WriteTestFile(fOk, 16384) ||
            !reg_a_detail::WriteTestFile(fLocked, 32768) ||
            !reg_a_detail::WriteTestFile(fErr, 24576) ||
            !reg_a_detail::WriteTestFile(fUnverified, 8192)) {
            return Fail("Case 1: failed to create test files");
        }

        ScanReport scanRep;
        RuleResult rule;
        rule.id = "regA_partial";
        rule.category = CategoryId::SysTemp;
        rule.name = L"Partial Recycle Test";
        for (const auto& [p, sz] : std::vector<std::pair<std::wstring, uint64_t>>{
                 {fOk, 16384}, {fLocked, 32768}, {fErr, 24576}, {fUnverified, 8192}}) {
            CleanItem it;
            it.path = p;
            it.sizeBytes = sz;
            it.actionKind = ItemActionKind::RemoveFile;
            it.selected = true;
            if (!PopulateCleanItemIdentity(it)) return Fail("Could not snapshot test file");
            rule.items.push_back(std::move(it));
        }
        scanRep.rules.push_back(std::move(rule));

        ScopedRecycleExecutorOverride mockExec([&](
            const std::vector<std::wstring>& paths,
            const std::atomic<bool>&,
            const std::function<void(size_t, HRESULT, bool)>& onItemVerified) -> HRESULT {
            for (size_t i = 0; i < paths.size(); ++i) {
                if (EqualsI(paths[i], fOk)) {
                    DeleteFileW(paths[i].c_str());
                    onItemVerified(i, S_OK, true);
                } else if (EqualsI(paths[i], fLocked)) {
                    onItemVerified(i, HRESULT_FROM_WIN32(ERROR_SHARING_VIOLATION), false);
                } else if (EqualsI(paths[i], fErr)) {
                    onItemVerified(i, E_FAIL, false);
                } else if (EqualsI(paths[i], fUnverified)) {
                    // Simulate missing psiNewlyCreated in PostDeleteItem
                    onItemVerified(i, S_OK, false);
                }
            }
            return S_OK;
        });

        std::atomic<bool> cancel{false};
        CleanOptions opts;
        opts.useRecycleBin = true;
        opts.backupRegistry = false;

        CleanReport rep = Engine().Clean(scanRep, opts, cancel);
        if (rep.bytesFreed != 0 || rep.bytesRecycled != 16384 ||
            rep.itemsRecycled != 1 || rep.itemsCleaned != 0 ||
            rep.itemsSkippedLocked != 1 || rep.errorsCount != 2) {
            return Fail("Case 1: CleanReport counts mismatch: freed=" + std::to_string(rep.bytesFreed) +
                        " recycledBytes=" + std::to_string(rep.bytesRecycled) +
                        " itemsRecycled=" + std::to_string(rep.itemsRecycled) +
                        " locked=" + std::to_string(rep.itemsSkippedLocked) +
                        " errors=" + std::to_string(rep.errorsCount));
        }
        if (PathExistsRaw(fOk) || !PathExistsRaw(fLocked) || !PathExistsRaw(fErr) || !PathExistsRaw(fUnverified)) {
            return Fail("Case 1: unexpected file state after partial recycle");
        }
        const auto& items = scanRep.rules[0].items;
        if (!items[0].cleaned || items[1].cleaned || items[2].cleaned || items[3].cleaned) {
            return Fail("Case 1: cleaned flags mismatch for partial failure");
        }

        std::string json = Engine::ToJson(rep);
        if (json.find("\"bytesFreed\": 0") == std::string::npos ||
            json.find("\"bytesRecycled\": 16384") == std::string::npos ||
            json.find("\"itemsRecycled\": 1") == std::string::npos ||
            json.find("\"itemsSkippedUnsupported\": 0") == std::string::npos) {
            return Fail("Case 1: JSON serialization missing or incorrect recycle fields");
        }
    }

    // -------------------------------------------------------------------------
    // 2. Unsupported/long paths & junctions: never silently permanently delete
    // -------------------------------------------------------------------------
    {
        std::wstring dir2 = JoinPath(sandbox, L"case2_unsupported");
        std::wstring deepDir = dir2;
        while (deepDir.size() < MAX_PATH + 10) {
            deepDir = JoinPath(deepDir, L"nested_long_segment");
        }
        if (!reg_a_detail::CreateDirectoryRecursive(deepDir)) {
            return Fail("Case 2: failed to create deep directory");
        }
        std::wstring longFile = JoinPath(deepDir, L"must_not_nuke.tmp");
        if (!reg_a_detail::WriteTestFile(longFile, 4096)) {
            return Fail("Case 2: failed to create long path file");
        }

        std::wstring outsideDir = JoinPath(sandbox, L"case2_outside");
        std::wstring outsideFile = JoinPath(outsideDir, L"keep.txt");
        if (!reg_a_detail::CreateDirectoryRecursive(outsideDir) ||
            !reg_a_detail::WriteTestFile(outsideFile, 2048)) {
            return Fail("Case 2: failed to create outside target");
        }
        std::wstring juncDir = JoinPath(dir2, L"junc_link");
        if (!reg_a_detail::CreateTestJunction(juncDir, outsideDir)) {
            return Fail("Case 2: failed to create junction");
        }

        ScanReport scanRep;
        RuleResult rule;
        rule.id = "regA_unsupported";
        rule.category = CategoryId::SysTemp;
        rule.name = L"Unsupported Paths Test";

        CleanItem itLong;
        itLong.path = longFile;
        itLong.sizeBytes = 4096;
        itLong.actionKind = ItemActionKind::RemoveFile;
        itLong.selected = true;

        CleanItem itUnc;
        itUnc.path = L"\\\\nonexistent_host\\share\\remote.tmp";
        itUnc.sizeBytes = 8192;
        itUnc.actionKind = ItemActionKind::RemoveFile;
        itUnc.selected = true;

        CleanItem itJunc;
        itJunc.path = juncDir;
        itJunc.sizeBytes = 2048;
        itJunc.actionKind = ItemActionKind::DeleteDirectoryTree;
        itJunc.selected = true;

        rule.items.push_back(itLong);
        rule.items.push_back(itUnc);
        rule.items.push_back(itJunc);
        scanRep.rules.push_back(std::move(rule));

        bool executorCalled = false;
        ScopedRecycleExecutorOverride mockExec([&](
            const std::vector<std::wstring>&,
            const std::atomic<bool>&,
            const std::function<void(size_t, HRESULT, bool)>&) -> HRESULT {
            executorCalled = true;
            return E_UNEXPECTED;
        });

        std::atomic<bool> cancel{false};
        CleanOptions opts;
        opts.useRecycleBin = true;
        opts.backupRegistry = false;

        CleanReport rep = Engine().Clean(scanRep, opts, cancel);
        if (executorCalled) {
            return Fail("Case 2: executor should not be called for pre-rejected unsupported paths");
        }
        if (rep.itemsSkippedUnsupported != 3 || rep.bytesFreed != 0 || rep.bytesRecycled != 0 ||
            rep.itemsRecycled != 0 || rep.itemsCleaned != 0) {
            return Fail("Case 2: unsupported counts mismatch");
        }
        if (!PathExistsRaw(longFile) || !PathExistsRaw(outsideFile)) {
            return Fail("Case 2: permanent deletion fallback occurred on unsupported path or junction");
        }
        for (const auto& it : scanRep.rules[0].items) {
            if (it.cleaned) return Fail("Case 2: unsupported item marked cleaned");
        }
    }

    // -------------------------------------------------------------------------
    // 3. Cancellation: stop mid-batch, no fallback, retain unrecycled items
    // -------------------------------------------------------------------------
    {
        std::wstring dir3 = JoinPath(sandbox, L"case3_cancel");
        if (!reg_a_detail::CreateDirectoryRecursive(dir3)) return Fail("Case 3: mkdir failed");

        std::wstring c1 = JoinPath(dir3, L"c1.tmp");
        std::wstring c2 = JoinPath(dir3, L"c2.tmp");
        std::wstring c3 = JoinPath(dir3, L"c3.tmp");
        if (!reg_a_detail::WriteTestFile(c1, 10240) ||
            !reg_a_detail::WriteTestFile(c2, 10240) ||
            !reg_a_detail::WriteTestFile(c3, 10240)) {
            return Fail("Case 3: failed to create test files");
        }

        ScanReport scanRep;
        RuleResult rule;
        rule.id = "regA_cancel";
        rule.category = CategoryId::SysTemp;
        for (const auto& p : {c1, c2, c3}) {
            CleanItem it;
            it.path = p;
            it.sizeBytes = 10240;
            it.actionKind = ItemActionKind::RemoveFile;
            it.selected = true;
            if (!PopulateCleanItemIdentity(it)) return Fail("Could not snapshot test file");
            rule.items.push_back(std::move(it));
        }
        scanRep.rules.push_back(std::move(rule));

        std::atomic<bool> cancel{false};
        ScopedRecycleExecutorOverride mockExec([&](
            const std::vector<std::wstring>& paths,
            const std::atomic<bool>&,
            const std::function<void(size_t, HRESULT, bool)>& onItemVerified) -> HRESULT {
            if (!paths.empty()) {
                DeleteFileW(paths[0].c_str());
                onItemVerified(0, S_OK, true);
                cancel.store(true);
            }
            return HRESULT_FROM_WIN32(ERROR_CANCELLED);
        });

        uint64_t lastLiveBytes = 0;
        CleanOptions opts;
        opts.useRecycleBin = true;
        opts.backupRegistry = false;

        CleanReport rep = Engine().Clean(
            scanRep, opts, cancel, nullptr,
            [&](const ProgressEvent& ev) { lastLiveBytes = ev.liveBytes; });

        if (rep.bytesFreed != 0 || rep.bytesRecycled != 10240 || rep.itemsRecycled != 1 ||
            rep.itemsCleaned != 0 || lastLiveBytes != 10240) {
            return Fail("Case 3: cancellation report or live progress mismatch");
        }
        if (PathExistsRaw(c1) || !PathExistsRaw(c2) || !PathExistsRaw(c3)) {
            return Fail("Case 3: cancelled items were unexpectedly deleted");
        }
        if (!scanRep.rules[0].items[0].cleaned || scanRep.rules[0].items[1].cleaned || scanRep.rules[0].items[2].cleaned) {
            return Fail("Case 3: cleaned flags mismatch after cancellation");
        }
    }

    // -------------------------------------------------------------------------
    // 4. ClearDirectoryContents: immediate children recycled, root retained, avoid junction descent
    // -------------------------------------------------------------------------
    {
        std::wstring dir4 = JoinPath(sandbox, L"case4_clear");
        std::wstring clearRoot = JoinPath(dir4, L"cache_root");
        std::wstring childSub = JoinPath(clearRoot, L"sub_dir");
        std::wstring outsideDir = JoinPath(dir4, L"outside");
        std::wstring juncChild = JoinPath(clearRoot, L"junc_child");
        std::wstring juncRoot = JoinPath(dir4, L"junc_root");

        if (!reg_a_detail::CreateDirectoryRecursive(childSub) ||
            !reg_a_detail::CreateDirectoryRecursive(outsideDir)) {
            return Fail("Case 4: mkdir failed");
        }
        std::wstring childFile = JoinPath(clearRoot, L"a.bin");
        std::wstring subFile = JoinPath(childSub, L"b.bin");
        std::wstring secretFile = JoinPath(outsideDir, L"secret.txt");
        if (!reg_a_detail::WriteTestFile(childFile, 4096) ||
            !reg_a_detail::WriteTestFile(subFile, 8192) ||
            !reg_a_detail::WriteTestFile(secretFile, 16384)) {
            return Fail("Case 4: file creation failed");
        }
        if (!reg_a_detail::CreateTestJunction(juncChild, outsideDir) ||
            !reg_a_detail::CreateTestJunction(juncRoot, outsideDir)) {
            return Fail("Case 4: junction creation failed");
        }

        // 4a: clearRoot with regular children + child junction
        std::vector<std::wstring> recycledTargets;
        ScopedRecycleExecutorOverride mockExec([&](
            const std::vector<std::wstring>& paths,
            const std::atomic<bool>&,
            const std::function<void(size_t, HRESULT, bool)>& onItemVerified) -> HRESULT {
            std::atomic<bool> dummyCancel{false};
            for (size_t i = 0; i < paths.size(); ++i) {
                recycledTargets.push_back(paths[i]);
                DeleteStats st;
                DeleteDirectoryContentsFast(paths[i], dummyCancel, st, true);
                onItemVerified(i, S_OK, true);
            }
            return S_OK;
        });

        ScanReport scanRep;
        RuleResult rule;
        rule.id = "regA_clear_dir";
        rule.category = CategoryId::AppCaches;
        CleanItem itClear;
        itClear.path = clearRoot;
        itClear.sizeBytes = 12288;
        itClear.actionKind = ItemActionKind::ClearDirectoryContents;
        if (!PopulateCleanItemIdentity(itClear)) return Fail("Cannot capture itClear");
        itClear.selected = true;
        rule.items.push_back(itClear);
        scanRep.rules.push_back(rule);

        std::atomic<bool> cancel{false};
        CleanOptions opts;
        opts.useRecycleBin = true;
        opts.backupRegistry = false;

        CleanReport rep4a = Engine().Clean(scanRep, opts, cancel);
        if (!IsDirectoryRaw(clearRoot)) {
            return Fail("Case 4a: clearRoot should be retained");
        }
        if (PathExistsRaw(childFile) || PathExistsRaw(childSub)) {
            return Fail("Case 4a: immediate children were not recycled");
        }
        if (!PathExistsRaw(secretFile)) {
            return Fail("Case 4a: descended into child junction and deleted outside target");
        }
        if (rep4a.bytesFreed != 0 || rep4a.bytesRecycled != 12288 ||
            rep4a.itemsRecycled != 2 || rep4a.itemsSkippedUnsupported != 1 ||
            scanRep.rules[0].items[0].cleaned) {
            return Fail("Case 4a: ClearDirectoryContents report mismatch");
        }
        if (recycledTargets.size() != 2) {
            return Fail("Case 4a: expected 2 immediate children passed to executor");
        }

        // 4b: root itself is a junction
        recycledTargets.clear();
        ScanReport scanRep4b;
        RuleResult rule4b;
        rule4b.id = "regA_clear_junc_root";
        rule4b.category = CategoryId::AppCaches;
        CleanItem itJuncRoot;
        itJuncRoot.path = juncRoot;
        itJuncRoot.sizeBytes = 16384;
        itJuncRoot.actionKind = ItemActionKind::ClearDirectoryContents;
        itJuncRoot.selected = true;
        rule4b.items.push_back(itJuncRoot);
        scanRep4b.rules.push_back(rule4b);

        CleanReport rep4b = Engine().Clean(scanRep4b, opts, cancel);
        if (!recycledTargets.empty() || !PathExistsRaw(secretFile) ||
            rep4b.itemsSkippedUnsupported != 1 || rep4b.bytesFreed != 0 || rep4b.bytesRecycled != 0) {
            return Fail("Case 4b: junction root should be skipped without descent");
        }

        // 4c: clean directory without junctions
        std::wstring cleanRoot = JoinPath(dir4, L"clean_root");
        reg_a_detail::CreateDirectoryRecursive(cleanRoot);
        std::wstring fA = JoinPath(cleanRoot, L"one.dat");
        std::wstring fB = JoinPath(cleanRoot, L"two.dat");
        if (!reg_a_detail::WriteTestFile(fA, 4096) || !reg_a_detail::WriteTestFile(fB, 4096)) {
            return Fail("Case 4c: failed to create cleanRoot files");
        }
        ScanReport scanRep4c;
        RuleResult rule4c;
        rule4c.id = "regA_clear_clean";
        rule4c.category = CategoryId::AppCaches;
        CleanItem itCleanDir;
        itCleanDir.path = cleanRoot;
        itCleanDir.sizeBytes = 8192;
        itCleanDir.actionKind = ItemActionKind::ClearDirectoryContents;
        if (!PopulateCleanItemIdentity(itCleanDir)) return Fail("Cannot capture itCleanDir");
        itCleanDir.selected = true;
        rule4c.items.push_back(itCleanDir);
        scanRep4c.rules.push_back(rule4c);

        CleanReport rep4c = Engine().Clean(scanRep4c, opts, cancel);
        if (!IsDirectoryRaw(cleanRoot) || PathExistsRaw(fA) || PathExistsRaw(fB) ||
            rep4c.bytesFreed != 0 || rep4c.bytesRecycled != 8192 || rep4c.itemsRecycled != 2 ||
            !scanRep4c.rules[0].items[0].cleaned) {
            return Fail("Case 4c: clean ClearDirectoryContents verification failed");
        }
    }

    // -------------------------------------------------------------------------
    // 5. Dry-run in recycle mode: never count recycled as freed, reject empty-bin
    // -------------------------------------------------------------------------
    {
        ScanReport dryRep;
        RuleResult rule;
        rule.id = "regA_dry";
        rule.category = CategoryId::SysTemp;

        CleanItem itValid;
        itValid.path = JoinPath(sandbox, L"dry_valid.tmp");
        itValid.sizeBytes = 4096;
        itValid.actionKind = ItemActionKind::RemoveFile;
        itValid.selected = true;
        if (!reg_a_detail::WriteTestFile(itValid.path,itValid.sizeBytes) || !PopulateCleanItemIdentity(itValid))
            return Fail("Cannot snapshot dry-run fixture");

        CleanItem itUnc;
        itUnc.path = L"\\\\server\\share\\dry.tmp";
        itUnc.sizeBytes = 8192;
        itUnc.actionKind = ItemActionKind::RemoveFile;
        itUnc.selected = true;

        CleanItem itBin;
        itBin.path = L"RecycleBin://AllFixedDrives";
        itBin.sizeBytes = 16384;
        itBin.actionKind = ItemActionKind::EmptyRecycleBin;
        itBin.selected = true;

        rule.items = {itValid, itUnc, itBin};
        dryRep.rules.push_back(std::move(rule));

        std::atomic<bool> cancel{false};
        CleanOptions opts;
        opts.useRecycleBin = true;
        opts.dryRun = true;
        opts.backupRegistry = false;

        CleanReport rep = Engine().Clean(dryRep, opts, cancel);
        if (rep.bytesFreed != 0 || rep.bytesRecycled != 4096 ||
            rep.itemsRecycled != 1 || rep.itemsSkippedUnsupported != 2 || rep.itemsCleaned != 0) {
            return Fail("Case 5: dry-run recycle accounting mismatch");
        }
    }

    // -------------------------------------------------------------------------
    // 6. No auto-empty in scans + reject empty-bin in recycle mode
    // -------------------------------------------------------------------------
    {
        InstalledSoftwareIndex emptyIdx;
        std::atomic<bool> cancel{false};
        scanners::ScanContext ctx{false, emptyIdx, cancel, nullptr, 0};
        std::vector<RuleResult> sysRules;
        scanners::ScanSystemTemp(ctx, sysRules);
        for (const auto& r : sysRules) {
            if (r.id == "recycle_bin") {
                return Fail("Case 6: ScanSystemTemp still emits recycle_bin rule");
            }
            for (const auto& it : r.items) {
                if (it.actionKind == ItemActionKind::EmptyRecycleBin) {
                    return Fail("Case 6: ScanSystemTemp still emits EmptyRecycleBin action");
                }
            }
        }

        // Engine::Clean rejects EmptyRecycleBin in recycle mode
        ScanReport binRep;
        RuleResult binRule;
        binRule.id = "manual_bin";
        CleanItem itBin;
        itBin.path = L"RecycleBin://AllFixedDrives";
        itBin.sizeBytes = 10000;
        itBin.actionKind = ItemActionKind::EmptyRecycleBin;
        itBin.selected = true;
        binRule.items.push_back(itBin);
        binRep.rules.push_back(std::move(binRule));

        CleanOptions opts;
        opts.useRecycleBin = true;
        opts.backupRegistry = false;
        CleanReport rep = Engine().Clean(binRep, opts, cancel);
        if (rep.itemsSkippedUnsupported != 1 || rep.bytesFreed != 0 || rep.itemsCleaned != 0 ||
            binRep.rules[0].items[0].cleaned) {
            return Fail("Case 6: EmptyRecycleBin was not rejected in recycle mode");
        }

        // EmptyRecycleBinSafe mock test
        bool emptyFnCalled = false;
        uint64_t freed = 0;
        std::wstring err;
        bool okInRecycle = EmptyRecycleBinSafe(true, freed, err, [&]() -> HRESULT {
            emptyFnCalled = true;
            return S_OK;
        });
        if (okInRecycle || emptyFnCalled) {
            return Fail("Case 6: EmptyRecycleBinSafe called emptyFn in recycle mode");
        }

        bool okInPerm = EmptyRecycleBinSafe(false, freed, err, [&]() -> HRESULT {
            emptyFnCalled = true;
            return S_OK;
        });
        if (!okInPerm || !emptyFnCalled) {
            return Fail("Case 6: EmptyRecycleBinSafe failed in non-recycle mode");
        }
    }

    // 7. Duplicate metadata analysis and verified cleanup safety, synthetic only.
    if (!RunDuplicateMetadataFixture(error,sandbox)) return false;

    // -------------------------------------------------------------------------
    // 8. Pre-delete guard: reject missing TSF_DELETE_RECYCLE_IF_POSSIBLE before deletion
    // -------------------------------------------------------------------------
    {
        std::atomic<bool> cancel{false};
        bool cbCalled = false;
        HRESULT cbHr = S_OK;
        bool cbVerified = true;

        auto* sink = new RecycleProgressSink(0, cancel, [&](size_t, HRESULT hr, bool verified) {
            cbCalled = true;
            cbHr = hr;
            cbVerified = verified;
        });

        // Missing TSF_DELETE_RECYCLE_IF_POSSIBLE (e.g. permanent delete fallback on drive without Recycle Bin)
        HRESULT hrMissing = sink->PreDeleteItem(0, nullptr);
        if (SUCCEEDED(hrMissing) || !cbCalled || cbVerified ||
            hrMissing != HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED) ||
            cbHr != HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED)) {
            sink->Release();
            return Fail("Case 8: PreDeleteItem did not reject missing TSF_DELETE_RECYCLE_IF_POSSIBLE");
        }

        // Valid TSF_DELETE_RECYCLE_IF_POSSIBLE passes when not cancelled
        cbCalled = false;
        HRESULT hrOk = sink->PreDeleteItem(TSF_DELETE_RECYCLE_IF_POSSIBLE, nullptr);
        if (FAILED(hrOk) || cbCalled) {
            sink->Release();
            return Fail("Case 8: PreDeleteItem rejected valid TSF_DELETE_RECYCLE_IF_POSSIBLE");
        }

        // PostDeleteItem with null psiNewlyCreated must not verify as recycled
        sink->PostDeleteItem(TSF_DELETE_RECYCLE_IF_POSSIBLE, nullptr, S_OK, nullptr);
        if (!cbCalled || cbVerified) {
            sink->Release();
            return Fail("Case 8: PostDeleteItem verified deletion without psiNewlyCreated");
        }

        // Cancellation rejected in PreDeleteItem
        cancel.store(true);
        HRESULT hrCancel = sink->PreDeleteItem(TSF_DELETE_RECYCLE_IF_POSSIBLE, nullptr);
        sink->Release();
        if (hrCancel != HRESULT_FROM_WIN32(ERROR_CANCELLED)) {
            return Fail("Case 8: PreDeleteItem did not reject when cancelled");
        }

        // Mocked drive-cannot-recycle rejection via ERROR_NOT_SUPPORTED classifies as SkippedUnsupported with zero permanent delete
        std::wstring dir8 = JoinPath(sandbox, L"case8_no_recycle_drive");
        if (!reg_a_detail::CreateDirectoryRecursive(dir8)) return Fail("Case 8: mkdir failed");
        std::wstring f8 = JoinPath(dir8, L"keep_no_nuke.tmp");
        if (!reg_a_detail::WriteTestFile(f8, 2048)) return Fail("Case 8: file creation failed");

        std::atomic<bool> cancel8{false};
        RecycleBatchResult res8 = RecycleItems(
            {{f8, 2048}},
            cancel8,
            [&](const std::vector<std::wstring>&,
                const std::atomic<bool>&,
                const std::function<void(size_t, HRESULT, bool)>& onItemVerified) -> HRESULT {
                onItemVerified(0, HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED), false);
                return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
            });
        if (res8.itemsSkippedUnsupported != 1 || res8.itemsRecycled != 0 || res8.bytesRecycled != 0 || !PathExistsRaw(f8)) {
            return Fail("Case 8: drive-cannot-recycle rejection was not preserved safely");
        }
    }

    // -------------------------------------------------------------------------
    // 9. ClearDirectoryContents / RecycleDirectoryImmediateChildren: enumeration errors & early cancel with 0 children
    // -------------------------------------------------------------------------
    {
        // 9a: Missing/inaccessible root directory must fail, not mark empty success
        std::wstring missingDir = JoinPath(sandbox, L"case9_does_not_exist");
        std::atomic<bool> cancel{false};
        RecycleBatchResult resMissing = RecycleDirectoryImmediateChildren(missingDir, cancel);
        if (resMissing.errorsCount != 1 || resMissing.itemsRecycled != 0) {
            return Fail("Case 9a: missing directory did not propagate enumeration error");
        }

        ScanReport rep9a;
        RuleResult r9a;
        r9a.id = "regA_clear_missing";
        r9a.category = CategoryId::AppCaches;
        CleanItem itMissing;
        itMissing.path = missingDir;
        itMissing.sizeBytes = 1024;
        itMissing.actionKind = ItemActionKind::ClearDirectoryContents;
        itMissing.selected = true;
        r9a.items.push_back(itMissing);
        rep9a.rules.push_back(r9a);

        CleanOptions opts;
        opts.useRecycleBin = true;
        opts.backupRegistry = false;
        CleanReport clean9a = Engine().Clean(rep9a, opts, cancel);
        if (clean9a.errorsCount == 0 || rep9a.rules[0].items[0].cleaned) {
            return Fail("Case 9a: Engine::Clean marked missing ClearDirectoryContents as cleaned");
        }

        // 9b: Empty directory with pre-set cancelFlag must preserve cancelled == true
        std::wstring emptyDir = JoinPath(sandbox, L"case9_empty");
        if (!reg_a_detail::CreateDirectoryRecursive(emptyDir)) return Fail("Case 9b: mkdir failed");
        std::atomic<bool> cancelPre{true};
        RecycleBatchResult resEmptyCancel = RecycleDirectoryImmediateChildren(emptyDir, cancelPre);
        if (!resEmptyCancel.cancelled) {
            return Fail("Case 9b: early cancel state was overwritten on 0-child directory");
        }

        // 9c: Non-empty directory cancelled during enumeration via Engine::Clean preserves selection
        std::wstring nonEmptyDir = JoinPath(sandbox, L"case9_nonempty");
        if (!reg_a_detail::CreateDirectoryRecursive(nonEmptyDir)) return Fail("Case 9c: mkdir failed");
        std::wstring f9c = JoinPath(nonEmptyDir, L"stay.tmp");
        if (!reg_a_detail::WriteTestFile(f9c, 4096)) return Fail("Case 9c: file creation failed");

        ScanReport rep9c;
        RuleResult r9c;
        r9c.id = "regA_clear_cancel";
        r9c.category = CategoryId::AppCaches;
        CleanItem it9c;
        it9c.path = nonEmptyDir;
        it9c.sizeBytes = 4096;
        it9c.actionKind = ItemActionKind::ClearDirectoryContents;
        if (!PopulateCleanItemIdentity(it9c)) return Fail("Cannot capture it9c");
        it9c.selected = true;
        r9c.items.push_back(it9c);
        rep9c.rules.push_back(r9c);

        // Cancel via mock executor on a preceding RemoveFile so ClearDirectoryContents is stopped and stays selected
        std::wstring fPre = JoinPath(sandbox, L"case9_pre.tmp");
        if (!reg_a_detail::WriteTestFile(fPre, 1024)) return Fail("Case 9c: pre file creation failed");
        CleanItem itPre;
        itPre.path = fPre;
        itPre.sizeBytes = 1024;
        itPre.actionKind = ItemActionKind::RemoveFile;
        if (!PopulateCleanItemIdentity(itPre)) return Fail("Cannot capture itPre");
        itPre.selected = true;
        rep9c.rules[0].items.insert(rep9c.rules[0].items.begin(), itPre);

        std::atomic<bool> cancel9c{false};
        ScopedRecycleExecutorOverride mock9c([&](
            const std::vector<std::wstring>&,
            const std::atomic<bool>&,
            const std::function<void(size_t, HRESULT, bool)>& onItemVerified) -> HRESULT {
            onItemVerified(0, static_cast<HRESULT>(0x80270000L), false); // COPYENGINE_E_USER_CANCELLED
            return static_cast<HRESULT>(0x80270000L);
        });
        CleanReport clean9c = Engine().Clean(rep9c, opts, cancel9c);
        if (!rep9c.rules[0].items[0].selected || !rep9c.rules[0].items[1].selected ||
            rep9c.rules[0].items[0].cleaned || rep9c.rules[0].items[1].cleaned ||
            !PathExistsRaw(fPre) || !PathExistsRaw(f9c) || clean9c.itemsRecycled != 0) {
            return Fail("Case 9c: shell cancellation did not preserve selections across items");
        }
    }

    // -------------------------------------------------------------------------
    // 10. Shell cancellation stops later chunks and preserves selections
    // -------------------------------------------------------------------------
    {
        // 10a: RecycleItems stops chunk 2 when chunk 1 reports shell cancellation (cancelFlag stays false)
        std::vector<RecycleRequest> manyReqs;
        for (size_t i = 0; i < 70; ++i) {
            manyReqs.push_back({JoinPath(sandbox, L"chunk_" + std::to_wstring(i) + L".tmp"), 1024});
        }
        std::atomic<bool> cancel10a{false};
        size_t chunkCalls = 0;
        RecycleBatchResult res10a = RecycleItems(
            manyReqs,
            cancel10a,
            [&](const std::vector<std::wstring>& paths,
                const std::atomic<bool>&,
                const std::function<void(size_t, HRESULT, bool)>& onItemVerified) -> HRESULT {
                ++chunkCalls;
                if (paths.size() >= 2) {
                    onItemVerified(0, S_OK, true);
                    onItemVerified(1, S_OK, true);
                }
                return static_cast<HRESULT>(0x80270000L); // COPYENGINE_E_USER_CANCELLED
            });
        if (chunkCalls != 1 || !res10a.cancelled || res10a.itemsRecycled != 2 || res10a.bytesRecycled != 2048 ||
            res10a.items.size() != 70 || res10a.items[69].status != RecycleItemStatus::Cancelled) {
            return Fail("Case 10a: RecycleItems did not stop later chunks on shell cancellation");
        }

        // 10b: Engine::Clean stops later chunks/rules on shell cancellation and preserves unrecycled selections
        ScanReport rep10b;
        RuleResult r1;
        r1.id = "regA_chunk_rule1";
        r1.category = CategoryId::SysTemp;
        for (size_t i = 0; i < 70; ++i) {
            CleanItem it;
            it.path = JoinPath(sandbox, L"eng_chunk_" + std::to_wstring(i) + L".tmp");
            it.sizeBytes = 512;
            it.actionKind = ItemActionKind::RemoveFile;
            if (!reg_a_detail::WriteTestFile(it.path,it.sizeBytes) || !PopulateCleanItemIdentity(it)) return Fail("Cannot capture it");
            it.selected = true;
            r1.items.push_back(std::move(it));
        }
        RuleResult r2;
        r2.id = "regA_chunk_rule2";
        r2.category = CategoryId::AppCaches;
        CleanItem itRule2;
        itRule2.path = JoinPath(sandbox, L"eng_rule2.tmp");
        itRule2.sizeBytes = 2048;
        itRule2.actionKind = ItemActionKind::RemoveFile;
        if (!reg_a_detail::WriteTestFile(itRule2.path,itRule2.sizeBytes) || !PopulateCleanItemIdentity(itRule2)) return Fail("Cannot capture itRule2");
        itRule2.selected = true;
        r2.items.push_back(std::move(itRule2));

        rep10b.rules.push_back(std::move(r1));
        rep10b.rules.push_back(std::move(r2));

        std::atomic<bool> cancel10b{false};
        size_t engineExecCalls = 0;
        ScopedRecycleExecutorOverride mock10b([&](
            const std::vector<std::wstring>& paths,
            const std::atomic<bool>&,
            const std::function<void(size_t, HRESULT, bool)>& onItemVerified) -> HRESULT {
            ++engineExecCalls;
            if (paths.size() >= 2) {
                onItemVerified(0, S_OK, true);
                onItemVerified(1, S_OK, true);
            }
            return HRESULT_FROM_WIN32(ERROR_CANCELLED);
        });

        CleanOptions opts;
        opts.useRecycleBin = true;
        opts.backupRegistry = false;
        CleanReport clean10b = Engine().Clean(rep10b, opts, cancel10b);

        if (engineExecCalls != 1 || !clean10b.cancelled || clean10b.itemsRecycled != 2 || clean10b.bytesRecycled != 1024 || clean10b.bytesFreed != 0) {
            return Fail("Case 10b: Engine::Clean did not stop later chunks on shell cancellation");
        }
        // Items 0..1 cleaned & unselected; items 2..69 & rule 2 item preserved selected & uncleaned
        if (!rep10b.rules[0].items[0].cleaned || rep10b.rules[0].items[0].selected ||
            !rep10b.rules[0].items[1].cleaned || rep10b.rules[0].items[1].selected) {
            return Fail("Case 10b: verified recycled items state mismatch");
        }
        for (size_t i = 2; i < 70; ++i) {
            if (rep10b.rules[0].items[i].cleaned || !rep10b.rules[0].items[i].selected) {
                return Fail("Case 10b: cancelled item lost selection at index " + std::to_string(i));
            }
        }
        if (rep10b.rules[1].items[0].cleaned || !rep10b.rules[1].items[0].selected) {
            return Fail("Case 10b: later rule item lost selection after shell cancellation");
        }
    }

    return true;
}

} // namespace sysclean
