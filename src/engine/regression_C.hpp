#pragma once

#include "sysclean/app_uninstaller.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>
#include <winioctl.h>

#include <atomic>
#include <cstring>
#include <string>
#include <vector>

namespace sysclean {

namespace regc_detail {

inline bool WriteSandboxFile(const std::wstring& path, const char* data = "fixture") {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    DWORD len = static_cast<DWORD>(std::strlen(data));
    BOOL ok = WriteFile(h, data, len, &written, nullptr);
    CloseHandle(h);
    return ok != FALSE && written == len;
}

inline bool CreateNtfsJunction(const std::wstring& linkDir, const std::wstring& targetDir) {
    if (!CreateDirectoryW(linkDir.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) {
        return false;
    }
    HANDLE hDir = CreateFileW(
        linkDir.c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (hDir == INVALID_HANDLE_VALUE) return false;

    std::wstring subName = L"\\??\\" + util::TrimTrailingSlash(util::NormalizeSlashes(targetDir));
    std::wstring printName = util::TrimTrailingSlash(util::NormalizeSlashes(targetDir));

    const USHORT subBytes = static_cast<USHORT>(subName.size() * sizeof(wchar_t));
    const USHORT printBytes = static_cast<USHORT>(printName.size() * sizeof(wchar_t));
    const size_t headerSize = 8 + 8; // ReparseTag(4)+ReparseDataLength(2)+Reserved(2) + SubstituteNameOffset/Len + PrintNameOffset/Len
    const size_t bufSize = headerSize + subBytes + sizeof(wchar_t) + printBytes + sizeof(wchar_t);

    std::vector<BYTE> buf(bufSize, 0);
    DWORD* tagPtr = reinterpret_cast<DWORD*>(buf.data());
    USHORT* lenPtr = reinterpret_cast<USHORT*>(buf.data() + 4);
    USHORT* subOffPtr = reinterpret_cast<USHORT*>(buf.data() + 8);
    USHORT* subLenPtr = reinterpret_cast<USHORT*>(buf.data() + 10);
    USHORT* prtOffPtr = reinterpret_cast<USHORT*>(buf.data() + 12);
    USHORT* prtLenPtr = reinterpret_cast<USHORT*>(buf.data() + 14);

    *tagPtr = IO_REPARSE_TAG_MOUNT_POINT;
    *lenPtr = static_cast<USHORT>(8 + subBytes + sizeof(wchar_t) + printBytes + sizeof(wchar_t));
    *subOffPtr = 0;
    *subLenPtr = subBytes;
    *prtOffPtr = static_cast<USHORT>(subBytes + sizeof(wchar_t));
    *prtLenPtr = printBytes;

    BYTE* pathBuf = buf.data() + headerSize;
    std::memcpy(pathBuf, subName.data(), subBytes);
    std::memcpy(pathBuf + subBytes + sizeof(wchar_t), printName.data(), printBytes);

    DWORD bytesRet = 0;
    BOOL ok = DeviceIoControl(
        hDir,
        FSCTL_SET_REPARSE_POINT,
        buf.data(),
        static_cast<DWORD>(buf.size()),
        nullptr,
        0,
        &bytesRet,
        nullptr);
    CloseHandle(hDir);
    if (!ok) {
        RemoveDirectoryW(linkDir.c_str());
        return false;
    }
    return true;
}

inline InstalledAppInfo MakeSynthWin32(
    const std::wstring& id,
    const std::wstring& name,
    const std::wstring& family,
    const std::wstring& ver,
    const std::wstring& loc,
    const std::wstring& reg,
    bool isWow32 = false) {
    InstalledAppInfo a;
    a.uniqueId = id;
    a.displayName = name;
    a.familyKey = family;
    a.displayVersion = ver;
    a.installLocation = loc;
    a.regPath = reg;
    a.isWow32 = isWow32;
    a.isMachineScope = true;
    a.source = AppSourceKind::Win32Msi;
    return a;
}

} // namespace regc_detail

inline bool RunRegressionC(std::string& error, const std::wstring& runId) {
    error.clear();
    auto fail = [&](const std::string& msg) -> bool {
        error = "[RegressionC] " + msg;
        return false;
    };

    // Reject before starting npm; never touch an installed package in regression tests.
    for (const wchar_t* name : {L"--help", L"-x", L"@scope/-option", L"@scope/.hidden", L"foo & calc"}) {
        InstalledAppInfo app;
        app.source = AppSourceKind::CliPackage;
        app.packageId = name;
        std::atomic<bool> cancel{false};
        if (RunOfficialUninstall(app, cancel).launched) return fail("unsafe npm name launched");
    }
    {
        InstalledAppInfo app;
        app.source = AppSourceKind::CliPackage;
        app.packageId = L"valid-package";
        app.installLocation = L"C:\\not-the-npm-prefix\\other";
        std::atomic<bool> cancel{false};
        if (RunOfficialUninstall(app, cancel).launched) return fail("mismatched npm directory launched");
    }

    std::wstring tempRoot = util::GetEnvVar(L"TEMP");
    if (tempRoot.empty()) return fail("TEMP environment variable is empty");
    std::wstring sandbox = util::JoinPath(tempRoot, L"SysClean_RegC_" + runId);

    struct SandboxGuard {
        std::wstring root;
        std::vector<std::wstring> junctions;
        ~SandboxGuard() {
            for (auto it = junctions.rbegin(); it != junctions.rend(); ++it) {
                RemoveDirectoryW(it->c_str());
            }
            if (!root.empty() && util::IsDirectoryRaw(root)) {
                std::atomic<bool> c{false};
                util::DeleteStats ds;
                util::DeleteDirectoryContentsFast(root, c, ds, true);
            }
        }
    } guard{};

    if (!CreateDirectoryW(sandbox.c_str(), nullptr)) {
        return fail("Failed to create isolated sandbox directory");
    }

    guard.root = sandbox;
    std::wstring vendorDir = util::JoinPath(sandbox, L"VendorA");
    std::wstring appMain = util::JoinPath(vendorDir, L"AppMain");
    std::wstring appChild = util::JoinPath(appMain, L"v2");
    std::wstring appSibling = util::JoinPath(vendorDir, L"AppSibling");
    std::wstring extraDir = util::JoinPath(sandbox, L"SharedExtras");
    std::wstring extraSub = util::JoinPath(extraDir, L"Plugin");
    std::wstring backupDir = util::JoinPath(sandbox, L"Backups");

    for (const auto& d : {vendorDir, appMain, appChild, appSibling, extraDir, extraSub, backupDir}) {
        CreateDirectoryW(d.c_str(), nullptr);
    }

    std::wstring mainExe = util::JoinPath(appMain, L"main.exe");
    std::wstring childExe = util::JoinPath(appChild, L"child.exe");
    std::wstring sibExe = util::JoinPath(appSibling, L"sib.exe");
    std::wstring extraFile = util::JoinPath(extraSub, L"ext.dat");
    if (!regc_detail::WriteSandboxFile(mainExe) ||
        !regc_detail::WriteSandboxFile(childExe) ||
        !regc_detail::WriteSandboxFile(sibExe) ||
        !regc_detail::WriteSandboxFile(extraFile)) {
        return fail("Failed to populate sandbox fixture files");
    }

    std::atomic<bool> cancel{false};

    // 1. Synthetic inventory preflight: same, ancestor, descendant, extraPaths, registry overlap
    {
        auto appA = regc_detail::MakeSynthWin32(
            L"A", L"AppMain", L"win32:app", L"2.0", appMain,
            L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\AppMain");
        auto appB = regc_detail::MakeSynthWin32(
            L"B", L"AppChild", L"win32:app", L"1.0", appChild,
            L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\AppChild");
        auto appSame = regc_detail::MakeSynthWin32(
            L"S", L"AppSameLoc", L"win32:other", L"1.0", appMain,
            L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\AppSameLoc");
        auto appSib = regc_detail::MakeSynthWin32(
            L"SIB", L"AppSibling", L"win32:sib", L"1.0", appSibling,
            L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\AppSibling");
        auto appExtraHolder = regc_detail::MakeSynthWin32(
            L"EH", L"ExtraHolder", L"win32:eh", L"1.0", util::JoinPath(vendorDir, L"EH"),
            L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\EH");
        appExtraHolder.extraPaths.push_back(extraSub);

        auto appExtraConflict = regc_detail::MakeSynthWin32(
            L"EC", L"ExtraConflict", L"win32:ec", L"1.0", util::JoinPath(vendorDir, L"EC"),
            L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\EC");
        appExtraConflict.extraPaths.push_back(extraDir); // ancestor of extraSub!

        std::vector<InstalledAppInfo> inv = {appA, appB, appSame, appSib, appExtraHolder, appExtraConflict};

        // Ancestor conflict (appA contains appB)
        ForcePreflightResult pfAnc = PreflightForceUninstall(appA, inv);
        if (pfAnc.safe || !pfAnc.hasPathConflict) {
            return fail("Expected ancestor installLocation conflict to be blocked");
        }

        // Descendant conflict (appB is inside appA)
        ForcePreflightResult pfDesc = PreflightForceUninstall(appB, inv);
        if (pfDesc.safe || !pfDesc.hasPathConflict) {
            return fail("Expected descendant installLocation conflict to be blocked");
        }

        // Same location conflict
        ForcePreflightResult pfSame = PreflightForceUninstall(appSame, inv);
        if (pfSame.safe || !pfSame.hasPathConflict) {
            return fail("Expected identical installLocation conflict to be blocked");
        }

        // extraPaths ancestor conflict
        ForcePreflightResult pfExtra = PreflightForceUninstall(appExtraConflict, inv);
        if (pfExtra.safe || !pfExtra.hasPathConflict) {
            return fail("Expected extraPaths ancestor conflict to be blocked");
        }

        // Sibling app without conflicts must pass preflight
        ForcePreflightResult pfSib = PreflightForceUninstall(appSib, inv);
        if (!pfSib.safe) {
            return fail("Expected non-conflicting sibling app to pass preflight: " + util::WideToUtf8(pfSib.reason));
        }

        // ForceManualUninstallApp must abort BEFORE side effects on conflict
        ForceUninstallHooks noMutHooks;
        noMutHooks.exportRegistryBackup = [&](const std::vector<CleanItem>&, const std::wstring&, std::wstring&, std::wstring&) {
            return false; // Must NOT even reach backup if preflight failed
        };
        ForceRemoveResult frConf = ForceManualUninstallApp(appA, backupDir, inv, cancel, &noMutHooks);
        if (frConf.succeeded || !frConf.abortedByPreflight || frConf.regBackupAttempted || !util::PathExistsRaw(mainExe)) {
            return fail("Conflicting ForceManualUninstallApp did not abort before backup/side effects");
        }
    }

    // 2. Overlapping registry targets & explicit Wow6432Node backup path
    {
        auto reg64 = regc_detail::MakeSynthWin32(
            L"R64", L"DualApp", L"win32:dual", L"1.0", util::JoinPath(vendorDir, L"Dual64"),
            L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\DualKey", false);
        auto reg32 = regc_detail::MakeSynthWin32(
            L"R32", L"DualApp (x86)", L"win32:dual_x86", L"1.0", util::JoinPath(vendorDir, L"Dual32"),
            L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\DualKey", true);
        auto regOverlap = regc_detail::MakeSynthWin32(
            L"ROV", L"DualOverlap", L"win32:dual2", L"1.0", util::JoinPath(vendorDir, L"DualOv"),
            L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\DualKey", false);
        auto regSubOverlap = regc_detail::MakeSynthWin32(
            L"RSUB", L"DualSub", L"win32:dualsub", L"1.0", util::JoinPath(vendorDir, L"DualSub"),
            L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\DualKey\\Child", false);

        // 64-bit vs 32-bit same key name must NOT falsely collide
        std::vector<InstalledAppInfo> dualInv = {reg64, reg32};
        if (!PreflightForceUninstall(reg32, dualInv).safe) {
            return fail("32-bit HKLM entry falsely collided with 64-bit HKLM entry of same key name");
        }

        // Overlapping same/descendant registry key must fail preflight
        std::vector<InstalledAppInfo> ovInv = {reg64, regOverlap, regSubOverlap};
        ForcePreflightResult pfRegSame = PreflightForceUninstall(regOverlap, ovInv);
        if (pfRegSame.safe || !pfRegSame.hasRegistryConflict) {
            return fail("Expected overlapping registry target to fail preflight");
        }
        ForcePreflightResult pfRegSub = PreflightForceUninstall(regSubOverlap, ovInv);
        if (pfRegSub.safe || !pfRegSub.hasRegistryConflict) {
            return fail("Expected descendant registry target to fail preflight");
        }

        // Verify explicit Wow6432Node is supplied to ExportRegistryBackup for HKLM 32-bit entries
        std::vector<CleanItem> capturedBackupItems;
        ForceUninstallHooks wowHooks;
        wowHooks.skipRealMutations = true;
        wowHooks.exportRegistryBackup = [&](const std::vector<CleanItem>& items, const std::wstring& dir,
                                            std::wstring& outPath, std::wstring&) {
            capturedBackupItems = items;
            outPath = util::JoinPath(dir, L"wow_test.reg");
            return true;
        };
        ForceRemoveResult frWow = ForceManualUninstallApp(reg32, backupDir, dualInv, cancel, &wowHooks);
        if (!frWow.succeeded || capturedBackupItems.empty() ||
            util::ToLower(capturedBackupItems[0].path).find(L"\\wow6432node\\") == std::wstring::npos) {
            return fail("Expected explicit WOW6432Node path in ExportRegistryBackup items for HKLM 32-bit app");
        }
    }

    // 3. Reparse point protection (real NTFS junction if supported + custom safety hook)
    {
        std::wstring juncTarget = util::JoinPath(sandbox, L"JunctionTargetKeep");
        std::wstring juncKeepFile = util::JoinPath(juncTarget, L"precious.dat");
        std::wstring juncLink = util::JoinPath(sandbox, L"JunctionApp");
        CreateDirectoryW(juncTarget.c_str(), nullptr);
        regc_detail::WriteSandboxFile(juncKeepFile, "keep");

        if (regc_detail::CreateNtfsJunction(juncLink, juncTarget)) {
            guard.junctions.push_back(juncLink);

            auto jApp = regc_detail::MakeSynthWin32(L"J1", L"JunctionApp", L"win32:j1", L"1.0", juncLink, L"");
            ForcePreflightResult pfJ = PreflightForceUninstall(jApp, {jApp});
            if (pfJ.safe || !pfJ.hasReparseConflict) {
                return fail("Expected NTFS junction installLocation to fail preflight as reparse point");
            }

            std::wstring underJunc = util::JoinPath(juncLink, L"SubApp");
            auto jAncApp = regc_detail::MakeSynthWin32(L"J2", L"UnderJunction", L"win32:j2", L"1.0", underJunc, L"");
            ForcePreflightResult pfJAnc = PreflightForceUninstall(jAncApp, {jAncApp});
            if (pfJAnc.safe || !pfJAnc.hasReparseConflict) {
                return fail("Expected path under NTFS junction ancestor to fail preflight");
            }

            ForceRemoveResult frJ = ForceManualUninstallApp(jApp, backupDir, {jApp}, cancel);
            if (frJ.succeeded || !frJ.abortedByPreflight || !util::PathExistsRaw(juncKeepFile)) {
                return fail("Junction force uninstall was not aborted or touched target file");
            }
        }

        // Hook-based reparse check (guarantees coverage regardless of filesystem privilege)
        auto hookApp = regc_detail::MakeSynthWin32(
            L"JR", L"ReparseHookApp", L"win32:jr", L"1.0", util::JoinPath(vendorDir, L"AppSibling"), L"");
        ForceUninstallHooks repHooks;
        repHooks.customReparseOrSafetyCheck = [](const std::wstring&, std::wstring& outReason) {
            outReason = L"检测到模拟重解析点";
            return false;
        };
        ForceRemoveResult frHook = ForceManualUninstallApp(hookApp, backupDir, {hookApp}, cancel, &repHooks);
        if (frHook.succeeded || !frHook.abortedByPreflight || !util::PathExistsRaw(sibExe)) {
            return fail("Reparse hook rejection did not abort before side effects");
        }
    }

    // 4. Version guard: newest, tied newest, and unknown versions
    {
        if (HasParseableVersion(L"") || HasParseableVersion(L"   ") ||
            HasParseableVersion(L"?") || HasParseableVersion(L"unknown") ||
            !HasParseableVersion(L"1.0.0") || !HasParseableVersion(L"v0.142.3")) {
            return fail("HasParseableVersion classification mismatch");
        }

        std::wstring fam = L"win32:vguard";
        std::wstring gDir = util::JoinPath(sandbox, L"VGuard");
        CreateDirectoryW(gDir.c_str(), nullptr);
        auto mNewest = regc_detail::MakeSynthWin32(L"V1", L"App 2.0", fam, L"2.0.0", util::JoinPath(gDir, L"2.0.0"), L"");
        auto mTied = regc_detail::MakeSynthWin32(L"V2", L"App 2.0", fam, L"2.0", util::JoinPath(gDir, L"2.0"), L"");
        auto mUnknown = regc_detail::MakeSynthWin32(L"V3", L"App ?", fam, L"unknown", util::JoinPath(gDir, L"unk"), L"");
        auto mOlderOk = regc_detail::MakeSynthWin32(L"V4", L"App 1.0", fam, L"1.0", util::JoinPath(gDir, L"1.0"), L"");
        auto mOlderConflict = regc_detail::MakeSynthWin32(L"V5", L"App 0.9", fam, L"0.9", appMain, L"");
        auto bystander = regc_detail::MakeSynthWin32(L"BY", L"AppChild", L"win32:by", L"1.0", appChild, L"");

        std::vector<InstalledAppInfo> members = {mNewest, mTied, mUnknown, mOlderOk, mOlderConflict};
        std::vector<InstalledAppInfo> fullInv = {mNewest, mTied, mUnknown, mOlderOk, mOlderConflict, bystander};

        BatchOldVersionPlan plan = PlanBatchOldVersionCleanup(members, fullInv);
        if (!plan.hasKnownNewest || plan.newestVersion != L"2.0.0") {
            return fail("Batch plan failed to identify newest version 2.0.0");
        }
        if (plan.roles.size() != 5 ||
            plan.roles[0] != VersionRole::Newest ||
            plan.roles[1] != VersionRole::TiedNewest ||
            plan.roles[2] != VersionRole::Unknown ||
            plan.roles[3] != VersionRole::Older ||
            plan.roles[4] != VersionRole::Older) {
            return fail("Batch plan version role assignment mismatch");
        }
        if (plan.cleanableIndices.size() != 1 || plan.cleanableIndices[0] != 3) {
            return fail("Batch plan did not guard tied/unknown/conflicting versions properly");
        }

        // All-unknown family must yield 0 cleanable items
        auto u1 = regc_detail::MakeSynthWin32(L"U1", L"Unk1", L"win32:u", L"", util::JoinPath(gDir, L"u1"), L"");
        auto u2 = regc_detail::MakeSynthWin32(L"U2", L"Unk2", L"win32:u", L"?", util::JoinPath(gDir, L"u2"), L"");
        BatchOldVersionPlan unkPlan = PlanBatchOldVersionCleanup({u1, u2}, {u1, u2});
        if (!unkPlan.cleanableIndices.empty() || unkPlan.hasKnownNewest) {
            return fail("All-unknown version family should have 0 cleanable items");
        }

        // Lightweight version-only planner must classify roles without filesystem I/O
        BatchOldVersionPlan verOnly = PlanBatchVersionsOnly(members);
        if (verOnly.roles != plan.roles || verOnly.cleanableIndices.size() != 2) {
            return fail("PlanBatchVersionsOnly role/cleanable classification mismatch");
        }

        // Live inventory batch revalidation:
        // 4a. Valid when retained newer version still present and Win32 entry unchanged
        BatchLiveValidationResult lvOk = ValidateBatchTargetInLiveInventory(mOlderOk, {mOlderOk}, fullInv);
        if (!lvOk.valid) {
            return fail("Expected unchanged older Win32 entry with retained newer version to validate");
        }
        // 4b. Reject when retained newer version disappeared from live inventory (mOlderOk becomes newest)
        std::vector<InstalledAppInfo> noNewerInv = {mOlderOk, bystander};
        BatchLiveValidationResult lvNoNewer = ValidateBatchTargetInLiveInventory(mOlderOk, {mOlderOk}, noNewerInv);
        if (lvNoNewer.valid) {
            return fail("Expected batch target without retained newer version in live inventory to be skipped");
        }
        // 4c. Reject stale Win32 entry whose version or installLocation changed in live inventory
        InstalledAppInfo mOlderUpgraded = mOlderOk;
        mOlderUpgraded.displayVersion = L"2.5.0";
        std::vector<InstalledAppInfo> staleInv = {mNewest, mOlderUpgraded, bystander};
        BatchLiveValidationResult lvStale = ValidateBatchTargetInLiveInventory(mOlderOk, {mOlderOk}, staleInv);
        if (lvStale.valid) {
            return fail("Expected stale Win32 entry with changed version in live inventory to be skipped");
        }

        // 4d. PreflightForceUninstall must deny stale single-uninstall Win32 target
        // when live inventory has the same nonempty uniqueId with changed version/extras
        {
            InstalledAppInfo staleTarget = mOlderOk;
            staleTarget.regPath = L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\StaleApp";
            InstalledAppInfo liveChangedVer = staleTarget;
            liveChangedVer.displayVersion = L"3.0.0";
            ForcePreflightResult pfStaleVer = PreflightForceUninstall(staleTarget, {liveChangedVer, bystander});
            if (pfStaleVer.safe) {
                return fail("PreflightForceUninstall allowed stale Win32 target with same uniqueId and changed version");
            }
            ForceUninstallHooks staleNoMutHooks;
            bool staleBackupCalled = false;
            staleNoMutHooks.exportRegistryBackup = [&](const std::vector<CleanItem>&, const std::wstring&,
                                                       std::wstring&, std::wstring&) {
                staleBackupCalled = true;
                return true;
            };
            ForceRemoveResult frStaleVer = ForceManualUninstallApp(staleTarget, backupDir, {liveChangedVer, bystander}, cancel, &staleNoMutHooks);
            if (frStaleVer.succeeded || !frStaleVer.abortedByPreflight || staleBackupCalled) {
                return fail("ForceManualUninstallApp did not abort stale Win32 target with same uniqueId and changed version");
            }
            InstalledAppInfo liveChangedExtra = staleTarget;
            liveChangedExtra.extraPaths.push_back(extraSub);
            ForcePreflightResult pfStaleExtra = PreflightForceUninstall(staleTarget, {liveChangedExtra, bystander});
            if (pfStaleExtra.safe) {
                return fail("PreflightForceUninstall allowed stale Win32 target with same uniqueId and changed extraPaths");
            }
        }

        // Empty uniqueId synthetic entry (self-test style) must not self-conflict when copied into inventory
        InstalledAppInfo emptyIdApp = regc_detail::MakeSynthWin32(
            L"", L"SyntheticEmptyId", L"win32:synth", L"1.0", util::JoinPath(gDir, L"synth"),
            L"HKCU\\Software\\SysClean_RegC_Synthetic\\Uninstall\\Synth");
        ForcePreflightResult pfEmptySelf = PreflightForceUninstall(emptyIdApp, {emptyIdApp});
        if (!pfEmptySelf.safe) {
            return fail("Empty-uniqueId synthetic entry falsely conflicted with its own copy");
        }
    }

    // 5. Registry backup failure & incomplete backup must abort before any deletion
    {
        std::wstring bkpFailDir = util::JoinPath(sandbox, L"BkpFailApp");
        CreateDirectoryW(bkpFailDir.c_str(), nullptr);
        std::wstring bkpFailExe = util::JoinPath(bkpFailDir, L"app.exe");
        if (!regc_detail::WriteSandboxFile(bkpFailExe, "must_survive")) {
            return fail("Failed to create backup-failure fixture file");
        }
        auto bkpApp = regc_detail::MakeSynthWin32(
            L"BF", L"BackupFailApp", L"win32:bf", L"1.0", bkpFailDir,
            L"HKCU\\Software\\SysClean_RegC_Synthetic\\Uninstall\\BackupFailApp");

        ForceUninstallHooks failBackupHooks;
        failBackupHooks.exportRegistryBackup = [](const std::vector<CleanItem>&, const std::wstring&,
                                                  std::wstring&, std::wstring& outErr) {
            outErr = L"simulated disk full";
            return false;
        };
        ForceRemoveResult frFail = ForceManualUninstallApp(bkpApp, backupDir, {bkpApp}, cancel, &failBackupHooks);
        if (frFail.succeeded || !frFail.abortedByBackup || frFail.regBackupSucceeded ||
            frFail.processesTerminated != 0 || !util::PathExistsRaw(bkpFailExe)) {
            return fail("Backup failure did not abort before process termination or file deletion");
        }

        // Empty (<=2 bytes) backup file must also abort
        std::wstring emptyReg = util::JoinPath(backupDir, L"empty_only_bom.reg");
        regc_detail::WriteSandboxFile(emptyReg, "\xFF\xFE");
        ForceUninstallHooks emptyBackupHooks;
        emptyBackupHooks.exportRegistryBackup = [&](const std::vector<CleanItem>&, const std::wstring&,
                                                   std::wstring& outPath, std::wstring&) {
            outPath = emptyReg;
            return true;
        };
        ForceRemoveResult frEmpty = ForceManualUninstallApp(bkpApp, backupDir, {bkpApp}, cancel, &emptyBackupHooks);
        if (frEmpty.succeeded || !frEmpty.abortedByBackup || !util::PathExistsRaw(bkpFailExe)) {
            return fail("Incomplete/empty registry backup file did not abort before deletion");
        }
    }

    // 6. Fake MSIX results: success, non-zero exit, timeout, cancel, still-present, and no manual data/WindowsApps deletion
    {
        std::wstring fakeWinApps = util::JoinPath(sandbox, L"FakeWindowsApps");
        std::wstring fakePkgDir = util::JoinPath(fakeWinApps, L"Contoso.App_1.0.0.0_x64__abc123");
        std::wstring fakePkgFile = util::JoinPath(fakePkgDir, L"AppxManifest.xml");
        std::wstring fakeSharedData = util::JoinPath(sandbox, L"FakeLocalPkgs\\Contoso.App_abc123");
        std::wstring fakeSharedFile = util::JoinPath(fakeSharedData, L"settings.dat");
        CreateDirectoryW(fakeWinApps.c_str(), nullptr);
        CreateDirectoryW(fakePkgDir.c_str(), nullptr);
        CreateDirectoryW(util::JoinPath(sandbox, L"FakeLocalPkgs").c_str(), nullptr);
        CreateDirectoryW(fakeSharedData.c_str(), nullptr);
        regc_detail::WriteSandboxFile(fakePkgFile, "<Package/>");
        regc_detail::WriteSandboxFile(fakeSharedFile, "shared");

        InstalledAppInfo msixApp;
        msixApp.uniqueId = L"MSIX:contoso.app_1.0.0.0_x64__abc123";
        msixApp.source = AppSourceKind::MsixAppx;
        msixApp.displayName = L"Contoso App";
        msixApp.packageId = L"Contoso.App_1.0.0.0_x64__abc123";
        msixApp.displayVersion = L"1.0.0.0";
        msixApp.installLocation = fakePkgDir;
        msixApp.extraPaths.push_back(fakeSharedData);
        msixApp.regPath = L"HKCU\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Packages\\Contoso.App_1.0.0.0_x64__abc123";

        // 6a. Success + absent verified, intended current-user scope (never broadened to allUsers),
        // and no manual deletion of WindowsApps / shared data
        bool observedAllUsers = true;
        ForceUninstallHooks msixOkHooks;
        msixOkHooks.removeMsixPackage = [&](const InstalledAppInfo&, bool allUsers, uint32_t, std::atomic<bool>&) {
            observedAllUsers = allUsers;
            MsixCommandOutcome o;
            o.launched = true;
            o.exitCode = 0;
            o.stillPresentAfter = false;
            return o;
        };
        ForceRemoveResult frMsixOk = ForceManualUninstallApp(msixApp, backupDir, {msixApp}, cancel, &msixOkHooks);
        if (!frMsixOk.succeeded || frMsixOk.regBackupAttempted || observedAllUsers ||
            !util::PathExistsRaw(fakePkgFile) || !util::PathExistsRaw(fakeSharedFile)) {
            return fail("MSIX success failed, broadened scope, or manually touched WindowsApps/shared data/registry");
        }

        // Win32 preflight must protect MSIX extraPaths as another owner's path
        auto win32VsMsixExtra = regc_detail::MakeSynthWin32(
            L"WMX", L"Win32OverlapsMsixExtra", L"win32:wmx", L"1.0", fakeSharedData, L"");
        ForcePreflightResult pfMsixExtra = PreflightForceUninstall(win32VsMsixExtra, {win32VsMsixExtra, msixApp});
        if (pfMsixExtra.safe || !pfMsixExtra.hasPathConflict) {
            return fail("Win32 preflight did not protect MSIX extraPaths from deletion");
        }

        // ScanPostUninstallResidue must never offer manual residue deletion for any MSIX version
        msixApp.siblingVersionCount = 1;
        ScanReport msixResidue = ScanPostUninstallResidue(msixApp, cancel);
        if (!msixResidue.rules.empty()) {
            return fail("ScanPostUninstallResidue should return empty for MSIX");
        }

        // 6b. Timeout must fail
        ForceUninstallHooks msixTimeoutHooks;
        msixTimeoutHooks.msixTimeoutMs = 250;
        msixTimeoutHooks.removeMsixPackage = [](const InstalledAppInfo&, bool, uint32_t, std::atomic<bool>&) {
            MsixCommandOutcome o;
            o.launched = true;
            o.timedOut = true;
            o.exitCode = 1;
            o.stillPresentAfter = true;
            o.errorMessage = L"MSIX 超时";
            return o;
        };
        ForceRemoveResult frTimeout = ForceManualUninstallApp(msixApp, backupDir, {msixApp}, cancel, &msixTimeoutHooks);
        if (frTimeout.succeeded || !frTimeout.timedOut) {
            return fail("MSIX timeout did not fail honestly with timedOut=true");
        }
        OfficialUninstallResult offTimeout = RunOfficialUninstall(msixApp, cancel, &msixTimeoutHooks);
        if (!offTimeout.launched || !offTimeout.timedOut || !offTimeout.stillPresent) {
            return fail("RunOfficialUninstall MSIX timeout state mismatch");
        }

        // 6c. Non-zero exit code must fail
        ForceUninstallHooks msixErrHooks;
        msixErrHooks.removeMsixPackage = [](const InstalledAppInfo&, bool, uint32_t, std::atomic<bool>&) {
            MsixCommandOutcome o;
            o.launched = true;
            o.exitCode = 0x80073CF3;
            o.stillPresentAfter = true;
            return o;
        };
        ForceRemoveResult frErr = ForceManualUninstallApp(msixApp, backupDir, {msixApp}, cancel, &msixErrHooks);
        if (frErr.succeeded) {
            return fail("MSIX non-zero exit code should not succeed");
        }

        // 6d. Exit 0 but package still present must fail verification
        ForceUninstallHooks msixStillHooks;
        msixStillHooks.removeMsixPackage = [](const InstalledAppInfo&, bool, uint32_t, std::atomic<bool>&) {
            MsixCommandOutcome o;
            o.launched = true;
            o.exitCode = 0;
            o.stillPresentAfter = true;
            o.errorMessage = L"完整包仍存在";
            return o;
        };
        ForceRemoveResult frStill = ForceManualUninstallApp(msixApp, backupDir, {msixApp}, cancel, &msixStillHooks);
        if (frStill.succeeded) {
            return fail("MSIX exit=0 while package still present should fail verification");
        }

        // 6e. Cancel must fail with cancelled=true
        ForceUninstallHooks msixCancelHooks;
        msixCancelHooks.removeMsixPackage = [](const InstalledAppInfo&, bool, uint32_t, std::atomic<bool>&) {
            MsixCommandOutcome o;
            o.launched = true;
            o.cancelled = true;
            o.exitCode = 1;
            o.stillPresentAfter = true;
            return o;
        };
        ForceRemoveResult frCan = ForceManualUninstallApp(msixApp, backupDir, {msixApp}, cancel, &msixCancelHooks);
        if (frCan.succeeded || !frCan.cancelled) {
            return fail("MSIX cancel did not report cancelled=true and succeeded=false");
        }
    }

    return true;
}

} // namespace sysclean
