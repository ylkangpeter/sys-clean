#include "engine/development.hpp"
#include "engine/migration.hpp"
#include "ui/i18n.hpp"
#include "ui/pages.hpp"
#include "engine/visual.hpp"
#include "engine/history.hpp"
#include "engine/protected_cleanup.hpp"
#include "sysclean/app_uninstaller.hpp"
#include "sysclean/dup_finder.hpp"
#include "sysclean/engine.hpp"
#include "sysclean/security_audit.hpp"
#include "sysclean/space_diff.hpp"
#include "sysclean/startup_mgr.hpp"
#include "sysclean/wsl_manager.hpp"
#include "engine/installed_index.hpp"
#include "engine/scanners.hpp"
#include "engine/regression_A.hpp"
#include "engine/regression_B.hpp"
#include "engine/regression_C.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>
#include <objbase.h>
#include <sddl.h>
#include <shobjidl.h>

#include <atomic>
#include <chrono>
#include <set>
#include <string>
#include <tuple>
#include <vector>

namespace sysclean {

using namespace util;

namespace {

bool WriteDummyFileWithAge(const std::wstring& path, size_t sizeBytes, int64_t ageSeconds) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    std::vector<char> buf(sizeBytes, 'S');
    DWORD written = 0;
    BOOL ok = WriteFile(h, buf.data(), static_cast<DWORD>(buf.size()), &written, nullptr);

    if (ageSeconds > 0) {
        FILETIME ftNow = {};
        GetSystemTimeAsFileTime(&ftNow);
        ULARGE_INTEGER uli = {};
        uli.LowPart = ftNow.dwLowDateTime;
        uli.HighPart = ftNow.dwHighDateTime;
        uint64_t delta100ns = static_cast<uint64_t>(ageSeconds) * 10000000ULL;
        if (uli.QuadPart > delta100ns) uli.QuadPart -= delta100ns;
        FILETIME ftOld = {};
        ftOld.dwLowDateTime = uli.LowPart;
        ftOld.dwHighDateTime = uli.HighPart;
        SetFileTime(h, &ftOld, &ftOld, &ftOld);
    }
    CloseHandle(h);
    return ok != FALSE;
}

bool CreateShortcut(const std::wstring& lnkPath, const std::wstring& targetPath) {
    IShellLinkW* psl = nullptr;
    if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW, reinterpret_cast<void**>(&psl))) || !psl) {
        return false;
    }
    psl->SetPath(targetPath.c_str());
    IPersistFile* ppf = nullptr;
    bool ok = false;
    if (SUCCEEDED(psl->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(&ppf))) && ppf) {
        ok = SUCCEEDED(ppf->Save(lnkPath.c_str(), TRUE));
        ppf->Release();
    }
    psl->Release();
    return ok;
}

bool ReadFileBytes(const std::wstring& path, std::vector<BYTE>& out) {
    out.clear();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz = {};
    GetFileSizeEx(h, &sz);
    if (sz.QuadPart <= 0 || sz.QuadPart > 16 * 1024 * 1024) {
        CloseHandle(h);
        return false;
    }
    out.resize(static_cast<size_t>(sz.QuadPart));
    DWORD read = 0;
    BOOL ok = ReadFile(h, out.data(), static_cast<DWORD>(out.size()), &read, nullptr);
    CloseHandle(h);
    return ok != FALSE && read == out.size();
}

bool ContainsPath(const std::vector<CleanItem>& items, const std::wstring& targetPath) {
    std::wstring key = CanonicalKey(targetPath);
    for (const auto& it : items) {
        if (CanonicalKey(it.path) == key) return true;
    }
    return false;
}

} // namespace

int RunMetadataSelfTest(std::string* outLog) {
    struct QuietHistory {bool previous=suppressHistoryForTests;QuietHistory(){suppressHistoryForTests=true;}~QuietHistory(){suppressHistoryForTests=previous;}} quiet;
    GUID guid{};wchar_t id[40]{};
    if(FAILED(CoCreateGuid(&guid))||!StringFromGUID2(guid,id,40)){
        if(outLog)*outLog="Metadata self-test could not allocate unique fixture ID";return 1;
    }
    const std::wstring temp=GetEnvVar(L"TEMP");
    const std::wstring sandbox=JoinPath(temp,L"SysClean_MetadataTest_"+std::wstring(id));
    if(temp.empty()||!CreateDirectoryW(sandbox.c_str(),nullptr)){
        if(outLog)*outLog="Metadata self-test could not create private fixture";return 1;
    }
    struct FixtureGuard {std::wstring root;~FixtureGuard(){
        // The junction is created inside our new sandbox; remove it without following it.
        RemoveDirectoryW(ToLongPath(JoinPath(JoinPath(root,L"dup_metadata"),L"avoid_junction")).c_str());
        reg_a_detail::RemoveSandboxDir(root);
    }} guard{sandbox};
    std::string error;
    const bool ok=RunDuplicateMetadataFixture(error,sandbox);
    if(outLog)*outLog=ok?"Metadata self-test passed (synthetic fixtures, metadata-only scope, limits, junctions, explicit hash and mock recycle)":"Metadata self-test failed: "+error;
    return ok?0:1;
}

bool RunWslTransportSelfTest();

int RunIntegrationSelfTest(std::string* outLog) {
    ComGuard com(COINIT_APARTMENTTHREADED);
    std::atomic<bool> cancel{false};
    if (outLog) outLog->clear();
    auto Log = [&](const std::string& line) {
        if (outLog) *outLog += line + "\n";
    };
    auto msiT0 = std::chrono::steady_clock::now();
    size_t msiNonAdmin = scanners::ProbeActiveMsiPackageCount(false, cancel);
    size_t msiAdmin = scanners::ProbeActiveMsiPackageCount(true, cancel);
    double msiSec = std::chrono::duration<double>(std::chrono::steady_clock::now() - msiT0).count();
    Log("[INTEGRATION][PASS] MSI enumeration terminated cleanly in " +
        std::to_string(msiSec) + "s (nonAdmin=" + std::to_string(msiNonAdmin) +
        ", admin=" + std::to_string(msiAdmin) + ")");

    const auto security = RunSecurityAudit(cancel);
    Log("[INTEGRATION][PASS] Read-only security audit (" + std::to_string(security.findings.size()) + " findings)");
    auto distros = ListWslDistros(true);
    bool wslOk = true;
    size_t wslSvcCount = 0;
    size_t wslCustomCount = 0;
    size_t wslCleanCount = 0;
    if (!distros.empty()) {
        if (distros[0].version == 2) {
            wslOk = wslOk && distros[0].vhdxBytes > 0;
        }
        if (distros[0].isRunning) {
            std::vector<std::wstring> extraBoot;
            auto svcs = ListWslStartupServices(distros[0].name, extraBoot, cancel);
            uint64_t dockerBytes = 0;
            auto cleans = ScanWslGarbage(distros[0].name, dockerBytes, cancel);
            wslSvcCount = svcs.size();
            for (const auto& s : svcs) if (s.isUserCustom) ++wslCustomCount;
            wslCleanCount = cleans.size();
            wslOk = wslOk && (distros[0].linuxUsedBytes > 0);
        }
    }
    if (!wslOk) {
        Log("[INTEGRATION][FAIL] WSL probe failed");
        return 10;
    }
    Log("[INTEGRATION][PASS] WSL probe (distros=" +
        std::to_string(distros.size()) + ", svcs=" + std::to_string(wslSvcCount) +
        ", customSvcs=" + std::to_string(wslCustomCount) +
        ", cleanItems=" + std::to_string(wslCleanCount) + ")");

    AppInventoryReport inv = ScanAllInstalledApps(cancel);
    std::set<std::tuple<std::wstring, std::wstring, std::wstring, std::wstring>> seenWin32;
    bool noDupWin32 = true;
    for (const auto& a : inv.apps) {
        if (a.source != AppSourceKind::Win32Msi) continue;
        auto key = std::make_tuple(ToLower(a.displayName), ToLower(a.displayVersion),
                                   CanonicalKey(a.installLocation), ToLower(a.packageId));
        if (!seenWin32.insert(key).second) {
            noDupWin32 = false;
            break;
        }
    }

    bool msixClean = true;
    for (const auto& a : inv.apps) {
        if (a.source != AppSourceKind::MsixAppx) continue;
        if (a.packageId.find(L"_neutral_~_") != std::wstring::npos ||
            StartsWithI(a.installLocation, GetWindowsDir() + L"\\")) {
            msixClean = false;
            break;
        }
    }
    if (!noDupWin32 || !msixClean) {
        Log("[INTEGRATION][FAIL] Duplicate Win32 entries or invalid MSIX inventory");
        return 11;
    }
    Log("[INTEGRATION][PASS] Win32 and MSIX inventory");
    return 0;
}

int RunSelfTest(std::string* outLog) {
    struct SuppressHistory {
        SuppressHistory(){suppressHistoryForTests=true;}
        ~SuppressHistory(){suppressHistoryForTests=false;}
    } quiet;
    std::string log;
    auto Log = [&](const std::string& line) {
        log += line + "\n";
    };

    GUID guid{};
    wchar_t id[40]{};
    if (FAILED(CoCreateGuid(&guid)) || !StringFromGUID2(guid, id, 40)) {
        if (outLog) *outLog = "[SELF-TEST] Cannot allocate a unique sandbox.";
        return 1;
    }
    const std::wstring runId(id);
    std::wstring tempRoot = GetEnvVar(L"TEMP");
    std::wstring sandbox = JoinPath(tempRoot, L"SysClean_SelfTest_" + runId);
    std::wstring regSandbox = L"Software\\SysClean_SelfTest_" + runId;
    std::wstring regOrphan = regSandbox + L"\\OrphanKey";

    if (tempRoot.empty() || !CreateDirectoryW(sandbox.c_str(), nullptr)) {
        if (outLog) *outLog = "[SELF-TEST] Cannot create isolated sandbox.";
        return 1;
    }
    struct CleanupGuard {
        std::wstring dir;
        std::wstring regKey;
        ~CleanupGuard() {
            std::atomic<bool> cancel{false};
            DeleteStats st;
            if (!dir.empty() && IsDirectoryRaw(dir)) {
                DeleteDirectoryContentsFast(dir, cancel, st, true);
            }
            if (!regKey.empty()) {
                RegDeleteTreeW(HKEY_CURRENT_USER, regKey.c_str());
            }
        }
    } guard{sandbox, regSandbox};

    int selfTestRc = 0;
    WithSyntheticPolicyForTest(JoinPath(sandbox, L"selftest_policy.json"), [&]() -> bool {
        auto runAllSuites = [&]() -> int {
    std::atomic<bool> cancel{false};
    ComGuard com(COINIT_APARTMENTTHREADED);

    std::wstring dirTemp = JoinPath(sandbox, L"temp");
    std::wstring dirShortcuts = JoinPath(sandbox, L"shortcuts");
    std::wstring dirApps = JoinPath(sandbox, L"apps");
    std::wstring dirDeadApp = JoinPath(dirApps, L"DeadAppShell");
    std::wstring dirPortable = JoinPath(dirApps, L"PortableActiveApp");
    std::wstring dirBackups = JoinPath(sandbox, L"backups");

    CreateDirectoryW(dirTemp.c_str(), nullptr);
    CreateDirectoryW(dirShortcuts.c_str(), nullptr);
    CreateDirectoryW(dirApps.c_str(), nullptr);
    CreateDirectoryW(dirDeadApp.c_str(), nullptr);
    CreateDirectoryW(dirPortable.c_str(), nullptr);
    CreateDirectoryW(dirBackups.c_str(), nullptr);

    // ---- Suite 1: Temp file age safety ----
    std::wstring oldTmp = JoinPath(dirTemp, L"old.tmp");
    std::wstring freshTmp = JoinPath(dirTemp, L"fresh.tmp");
    if (!WriteDummyFileWithAge(oldTmp, 64 * 1024, 3 * 3600) ||
        !WriteDummyFileWithAge(freshTmp, 32 * 1024, 0)) {
        Log("[SELF-TEST][FAIL] Suite 1: failed to create fixture temp files");
        if (outLog) *outLog = log;
        return 1;
    }

    std::vector<CleanItem> tempItems;
    scanners::CollectStaleTempFiles(dirTemp, 3600, cancel, tempItems);
    if (!ContainsPath(tempItems, oldTmp) || ContainsPath(tempItems, freshTmp)) {
        Log("[SELF-TEST][FAIL] Suite 1: age guard mismatch on temp files");
        if (outLog) *outLog = log;
        return 1;
    }
    Log("[SELF-TEST][PASS] Suite 1: Temp file 1h age safety guard");

    // ---- Suite 2: COM Shortcut Resolution ----
    std::wstring validLnk = JoinPath(dirShortcuts, L"valid.lnk");
    std::wstring brokenLnk = JoinPath(dirShortcuts, L"broken.lnk");
    std::wstring cmdExe = JoinPath(GetWindowsDir(), L"System32\\cmd.exe");
    if (!CreateShortcut(validLnk, cmdExe) ||
        !CreateShortcut(brokenLnk, L"C:\\SysClean_Definitely_Missing_Dir_999\\dead.exe")) {
        Log("[SELF-TEST][FAIL] Suite 2: failed to create fixture .lnk files");
        if (outLog) *outLog = log;
        return 2;
    }

    std::vector<CleanItem> scItems;
    scanners::ScanBrokenShortcutsInDir(dirShortcuts, false, false, cancel, scItems);
    if (!ContainsPath(scItems, brokenLnk) || ContainsPath(scItems, validLnk)) {
        Log("[SELF-TEST][FAIL] Suite 2: broken shortcut detection mismatch");
        if (outLog) *outLog = log;
        return 2;
    }
    Log("[SELF-TEST][PASS] Suite 2: COM shortcut target verifier");

    // ---- Suite 3: Orphan Dir vs Active Portable App ----
    std::wstring leftoverFile = JoinPath(dirDeadApp, L"leftover.log");
    std::wstring portableExe = JoinPath(dirPortable, L"tool.exe");
    if (!WriteDummyFileWithAge(leftoverFile, 4096, 45LL * 86400) ||
        !WriteDummyFileWithAge(portableExe, 4096, 45LL * 86400)) {
        Log("[SELF-TEST][FAIL] Suite 3: failed to create fixture app directories");
        if (outLog) *outLog = log;
        return 3;
    }

    InstalledSoftwareIndex emptyIdx;
    std::vector<CleanItem> orphanItems;
    scanners::DetectDeadProgramDir(dirDeadApp, 7LL * 86400, emptyIdx, cancel, orphanItems);
    scanners::DetectDeadProgramDir(dirPortable, 7LL * 86400, emptyIdx, cancel, orphanItems);
    if (!ContainsPath(orphanItems, dirDeadApp) || ContainsPath(orphanItems, dirPortable)) {
        Log("[SELF-TEST][FAIL] Suite 3: orphan folder vs portable .exe guard mismatch");
        if (outLog) *outLog = log;
        return 3;
    }
    Log("[SELF-TEST][PASS] Suite 3: Dead residue shell vs portable app protection");

    // ---- Suite 4: Automatic UTF-16LE .reg backup & cleanup execution ----
    HKEY hCreated = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, regOrphan.c_str(), 0, nullptr, 0, KEY_WRITE, nullptr, &hCreated, nullptr) != ERROR_SUCCESS) {
        Log("[SELF-TEST][FAIL] Suite 4: failed to create sandbox registry key");
        if (outLog) *outLog = log;
        return 4;
    }
    const wchar_t* testVal = L"hello";
    RegSetValueExW(hCreated, L"TestVal", 0, REG_SZ, reinterpret_cast<const BYTE*>(testVal),
                   static_cast<DWORD>((wcslen(testVal) + 1) * sizeof(wchar_t)));
    RegCloseKey(hCreated);

    ScanReport report;
    report.isAdmin = Engine::IsRunningAsAdmin();

    RuleResult rTemp;
    rTemp.id = "selftest_temp";
    rTemp.items = tempItems;
    for (auto& it : rTemp.items) it.selected = true;
    report.rules.push_back(std::move(rTemp));

    RuleResult rSc;
    rSc.id = "selftest_sc";
    rSc.items = scItems;
    for (auto& it : rSc.items) it.selected = true;
    report.rules.push_back(std::move(rSc));

    RuleResult rOrph;
    rOrph.id = "selftest_orph";
    rOrph.items = orphanItems;
    for (auto& it : rOrph.items) it.selected = true;
    report.rules.push_back(std::move(rOrph));

    RuleResult rReg;
    rReg.id = "selftest_reg";
    CleanItem regItem;
    regItem.path = L"HKCU\\" + regOrphan;
    regItem.actionKind = ItemActionKind::DeleteRegistryKey;
    regItem.selected = true;
    rReg.items.push_back(std::move(regItem));
    report.rules.push_back(std::move(rReg));

    Engine engine;
    CleanOptions opts;
    opts.useRecycleBin = false;
    opts.dryRun = false;
    opts.backupRegistry = true;
    opts.backupDirectory = dirBackups;

    CleanReport cleanRep = engine.Clean(report, opts, cancel);

    // Assert deleted items are gone & preserved items still exist
    bool okFiles = !PathExistsRaw(oldTmp) && PathExistsRaw(freshTmp) &&
                   !PathExistsRaw(brokenLnk) && PathExistsRaw(validLnk) &&
                   !PathExistsRaw(dirDeadApp) && PathExistsRaw(portableExe);

    HKEY hProbe = nullptr;
    bool regDeleted = (RegOpenKeyExW(HKEY_CURRENT_USER, regOrphan.c_str(), 0, KEY_READ, &hProbe) != ERROR_SUCCESS);
    if (hProbe) RegCloseKey(hProbe);

    // Verify UTF-16LE .reg backup file
    std::vector<BYTE> backupBytes;
    bool backupOk = false;
    if (!cleanRep.registryBackupFile.empty() && ReadFileBytes(cleanRep.registryBackupFile, backupBytes)) {
        if (backupBytes.size() > 64 && backupBytes[0] == 0xFF && backupBytes[1] == 0xFE) {
            std::wstring content(reinterpret_cast<const wchar_t*>(backupBytes.data() + 2),
                                 (backupBytes.size() - 2) / sizeof(wchar_t));
            backupOk = (content.find(L"OrphanKey") != std::wstring::npos);
        }
    }

    if (!okFiles || !regDeleted || !backupOk) {
        Log("[SELF-TEST][FAIL] Suite 4: okFiles=" + std::to_string(okFiles) +
            " regDeleted=" + std::to_string(regDeleted) +
            " backupOk=" + std::to_string(backupOk));
        if (outLog) *outLog = log;
        return 4;
    }
    Log("[SELF-TEST][PASS] Suite 4: Clean execution + UTF-16LE .reg backup verified");

    // Suite 5 exercises subprocess I/O without starting a distro.
    if (!RunWslTransportSelfTest()) {
        Log("[SELF-TEST][FAIL] Suite 5: subprocess input, output or timeout");
        return 5;
    }
    Log("[SELF-TEST][PASS] Suite 5: subprocess input, output and timeout");

    // ---- Suite 6: Multi-threaded space snapshot, persistence & hotspot diff ----
    std::wstring spaceRoot = JoinPath(sandbox, L"space_root");
    std::wstring dirAlpha = JoinPath(spaceRoot, L"Alpha");
    std::wstring dirAlphaSub = JoinPath(dirAlpha, L"SubDeep");
    std::wstring dirBeta = JoinPath(spaceRoot, L"Beta");
    std::wstring snapDir = JoinPath(sandbox, L"snapshots");
    CreateDirectoryW(spaceRoot.c_str(), nullptr);
    CreateDirectoryW(dirAlpha.c_str(), nullptr);
    CreateDirectoryW(dirAlphaSub.c_str(), nullptr);
    CreateDirectoryW(dirBeta.c_str(), nullptr);
    CreateDirectoryW(snapDir.c_str(), nullptr);

    std::wstring fSmall = JoinPath(dirAlphaSub, L"small.txt");
    std::wstring fBaseBig = JoinPath(dirAlphaSub, L"base_big.bin");
    std::wstring fBetaDel = JoinPath(dirBeta, L"to_delete.bin");
    std::wstring fGrew = JoinPath(dirAlphaSub, L"grew_fast.bin");

    if (!WriteDummyFileWithAge(fSmall, 4 * 1024, 0) ||
        !WriteDummyFileWithAge(fBaseBig, 100 * 1024, 0) ||
        !WriteDummyFileWithAge(fBetaDel, 120 * 1024, 0)) {
        Log("[SELF-TEST][FAIL] Suite 6: failed to create fixture files");
        if (outLog) *outLog = log;
        return 6;
    }

    SnapshotOptions snapOpts;
    snapOpts.largeFileThresholdBytes = 64ULL * 1024;
    snapOpts.threadCount = 4;

    auto snap1 = CaptureSpaceSnapshot(spaceRoot, snapOpts, cancel);
    std::wstring snapErr;
    if (!SaveSpaceSnapshot(snap1, snapDir, snapErr)) {
        Log("[SELF-TEST][FAIL] Suite 6: SaveSpaceSnapshot(1) failed");
        if (outLog) *outLog = log;
        return 6;
    }
    SpaceSnapshot loadedSnap1;
    if (!LoadSpaceSnapshot(snap1.filePath, loadedSnap1, snapErr) ||
        loadedSnap1.nodes.empty() || loadedSnap1.nodes[0].totalBytes != 224ULL * 1024) {
        Log("[SELF-TEST][FAIL] Suite 6: byte conservation failed on snap1");
        if (outLog) *outLog = log;
        return 6;
    }

    // Mutate: +200 KB in Alpha\SubDeep, -120 KB in Beta
    WriteDummyFileWithAge(fGrew, 200 * 1024, 0);
    DeleteFileW(fBetaDel.c_str());

    auto snap2 = CaptureSpaceSnapshot(spaceRoot, snapOpts, cancel);
    auto diff = DiffSpaceSnapshots(loadedSnap1, snap2);
    if (diff.nodes.empty() ||
        diff.nodes[0].newBytes != 304ULL * 1024 ||
        diff.nodes[0].deltaBytes != 80LL * 1024) {
        Log("[SELF-TEST][FAIL] Suite 6: diff conservation mismatch newBytes=" +
            std::to_string(diff.nodes.empty() ? 0 : diff.nodes[0].newBytes) +
            " delta=" + std::to_string(diff.nodes.empty() ? 0 : diff.nodes[0].deltaBytes));
        if (outLog) *outLog = log;
        return 6;
    }
    if (diff.topGrowthHotspots.empty() ||
        ToLower(diff.topGrowthHotspots[0].relativePath) != L"alpha\\subdeep") {
        Log("[SELF-TEST][FAIL] Suite 6: hotspot root-cause attribution mismatch");
        if (outLog) *outLog = log;
        return 6;
    }
    bool foundAddedFile = false;
    uint32_t subIdx = diff.topGrowthHotspots[0].diffNodeIdx;
    for (uint32_t ci : diff.nodes[subIdx].children) {
        if (EqualsI(diff.nodes[ci].name, L"grew_fast.bin") &&
            diff.nodes[ci].status == DiffStatus::Added &&
            diff.nodes[ci].deltaBytes == 200LL * 1024) {
            foundAddedFile = true;
            break;
        }
    }
    if (!foundAddedFile) {
        Log("[SELF-TEST][FAIL] Suite 6: drill-down missing grew_fast.bin Added node");
        if (outLog) *outLog = log;
        return 6;
    }
    Log("[SELF-TEST][PASS] Suite 6: Multi-threaded space snapshot, binary persistence & hotspot diff");

    // ---- Suite 7: 3-Stage Duplicate Hunter & NTFS Hardlink Exclusion ----
    std::wstring dirDup = JoinPath(sandbox, L"dups");
    CreateDirectoryW(dirDup.c_str(), nullptr);
    std::wstring dupA = JoinPath(dirDup, L"copyA.bin");
    std::wstring dupB = JoinPath(dirDup, L"copyB.bin");
    std::wstring dupHardlink = JoinPath(dirDup, L"hardlinkA.bin");
    std::wstring dupDistinct = JoinPath(dirDup, L"distinct.bin");
    if (!WriteDummyFileWithAge(dupA, 128 * 1024, 3600) ||
        !WriteDummyFileWithAge(dupB, 128 * 1024, 1800) ||
        !WriteDummyFileWithAge(dupDistinct, 128 * 1024, 900)) {
        Log("[SELF-TEST][FAIL] Suite 7: failed to create duplicate fixtures");
        if (outLog) *outLog = log;
        return 7;
    }
    // Flip 1 byte in dupDistinct so size matches (128KB) but SHA-256 differs
    {
        HANDLE hd = CreateFileW(dupDistinct.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hd != INVALID_HANDLE_VALUE) {
            BYTE z = 'Z';
            DWORD w = 0;
            SetFilePointer(hd, 70000, nullptr, FILE_BEGIN);
            WriteFile(hd, &z, 1, &w, nullptr);
            CloseHandle(hd);
        }
    }
    CreateHardLinkW(dupHardlink.c_str(), dupA.c_str(), nullptr);
    DupScanOptions dupOpts;
    dupOpts.metadataOnly = false;
    dupOpts.minFileSizeBytes = 64 * 1024;
    auto dupRep = ScanDuplicatesAndLargeFiles(dirDup, dupOpts, cancel);
    bool dupOk = (dupRep.duplicateGroups.size() == 1 &&
                  dupRep.duplicateGroups[0].files.size() == 2 &&
                  dupRep.hardlinksSkipped >= 1);
    if (!dupOk) {
        Log("[SELF-TEST][FAIL] Suite 7: groups=" + std::to_string(dupRep.duplicateGroups.size()) +
            " hardlinks=" + std::to_string(dupRep.hardlinksSkipped));
        if (outLog) *outLog = log;
        return 7;
    }
    Log("[SELF-TEST][PASS] Suite 7: Duplicate Hunter (CNG SHA-256 + hardlink exclusion)");

    // ---- Suite 8: Restart Manager Locked-File Inspector ----
    std::wstring lockedFile = JoinPath(sandbox, L"locked_probe.dat");
    HANDLE hLock = CreateFileW(lockedFile.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    bool lockOk = false;
    if (hLock != INVALID_HANDLE_VALUE) {
        std::wstring lockErr;
        auto lockers = InspectLockingProcesses(lockedFile, lockErr);
        for (const auto& lp : lockers) {
            if (lp.pid == GetCurrentProcessId()) { lockOk = true; break; }
        }
        CloseHandle(hLock);
    }
    if (!lockOk) {
        Log("[SELF-TEST][FAIL] Suite 8: Restart Manager failed to detect current PID lock");
        if (outLog) *outLog = log;
        return 8;
    }
    Log("[SELF-TEST][PASS] Suite 8: Restart Manager locked-file PID detection");

    // ---- Suite 9: PATH sanitizer ----
    auto pathRes = AnalyzePathString(
        L"C:\\Good\\Bin;C:\\Dead\\Missing;C:\\Good\\Bin;D:\\Ok\\Tools",
        [](const std::wstring& p) { return p.find(L"Dead") == std::wstring::npos; });
    bool pathOk = (pathRes.removedDeadEntries.size() == 1 && pathRes.removedDuplicateEntries.size() == 1);
    if (!pathOk) {
        Log("[SELF-TEST][FAIL] Suite 9: PATH sanitizer");
        return 9;
    }
    Log("[SELF-TEST][PASS] Suite 9: PATH sanitizer");

    // ---- Suite 10: WSL INI roundtrip and ExecStart parsing ----
    std::string sampleIni = "# header comment\r\n[wsl2]\r\nmemory=8GB\r\ncustomKey=keepMe\r\n";
    auto iniDoc = IniDocument::Parse(sampleIni);
    iniDoc.SetValue(L"wsl2", L"memory", L"16GB");
    iniDoc.SetValue(L"experimental", L"sparseVhd", L"true");
    std::string ser = iniDoc.Serialize(false);
    bool iniOk = (ser.find("# header comment") != std::string::npos &&
                  ser.find("memory=16GB") != std::string::npos &&
                  ser.find("customKey=keepMe") != std::string::npos &&
                  ser.find("sparseVhd=true") != std::string::npos &&
                  ser.find("\r\n") == std::string::npos);
    bool execParseOk = (ExtractSystemdExecStartArgv(L"{ path=/bin/foo ; argv[]=/bin/foo --bar=1 ; ignore_errors=no ; start_time=[n/a] }") == L"/bin/foo --bar=1");
    if (!iniOk || !execParseOk) {
        Log("[SELF-TEST][FAIL] Suite 10: WSL configuration or ExecStart parsing");
        return 10;
    }
    Log("[SELF-TEST][PASS] Suite 10: WSL configuration and ExecStart parsing");

    // ---- Suite 11: Dup safety guard + Service DACL SDDL + Force Uninstall sandbox ----
    // 11a: Duplicate Hunter program dir skip & DLL non-auto-selection
    std::wstring dupRoot = JoinPath(sandbox, L"dup_v21");
    std::wstring dupUser = JoinPath(dupRoot, L"user_downloads");
    std::wstring dupLibs = JoinPath(dupUser, L"libs");
    std::wstring dupFakeAppData = JoinPath(dupRoot, L"AppData");
    std::wstring dupFakeAppDataSub = JoinPath(dupFakeAppData, L"Local");
    CreateDirectoryW(dupRoot.c_str(), nullptr);
    CreateDirectoryW(dupUser.c_str(), nullptr);
    CreateDirectoryW(dupLibs.c_str(), nullptr);
    CreateDirectoryW(dupFakeAppData.c_str(), nullptr);
    CreateDirectoryW(dupFakeAppDataSub.c_str(), nullptr);

    std::wstring zip1 = JoinPath(dupUser, L"archive_a.zip");
    std::wstring zip2 = JoinPath(dupUser, L"archive_b.zip");
    std::wstring dll1 = JoinPath(dupLibs, L"common_a.dll");
    std::wstring dll2 = JoinPath(dupLibs, L"common_b.dll");
    std::wstring adFile = JoinPath(dupFakeAppDataSub, L"archive_in_appdata.zip");
    bool s11aFiles = WriteDummyFileWithAge(zip1, 128 * 1024, 3600) &&
                     WriteDummyFileWithAge(zip2, 128 * 1024, 0) &&
                     WriteDummyFileWithAge(adFile, 128 * 1024, 0) &&
                     WriteDummyFileWithAge(dll1, 192 * 1024, 3600) &&
                     WriteDummyFileWithAge(dll2, 192 * 1024, 0);
    // Ensure distinct bytes between zip and dll buckets
    if (s11aFiles) {
        HANDLE h = CreateFileW(dll1.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) { DWORD w = 0; char c = 'D'; WriteFile(h, &c, 1, &w, nullptr); CloseHandle(h); }
        h = CreateFileW(dll2.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) { DWORD w = 0; char c = 'D'; WriteFile(h, &c, 1, &w, nullptr); CloseHandle(h); }
    }
    DupScanOptions dOpts;
    dOpts.metadataOnly = false;
    dOpts.minFileSizeBytes = 64 * 1024;
    dOpts.excludeProgramDirs = true;
    DupScanReport dRep = ScanDuplicatesAndLargeFiles(dupRoot, dOpts, cancel);
    bool zipFound = false, zipAutoSelOk = false, appDataExcluded = true, dllSafeGuard = true;
    for (const auto& g : dRep.duplicateGroups) {
        if (g.sha256Hex.size() != 64) continue;
        for (const auto& f : g.files) {
            if (f.path.find(L"dup_v21\\AppData") != std::wstring::npos) appDataExcluded = false;
            if (f.path.find(L"archive_b.zip") != std::wstring::npos) {
                zipFound = true;
                zipAutoSelOk = (!f.isProgramAsset && !f.selected && g.contentVerified);
            }
            if (f.path.find(L"common_b.dll") != std::wstring::npos) {
                dllSafeGuard = false;
            }
        }
    }
    bool s11aOk = s11aFiles && dRep.protectedDirsSkipped >= 1 && zipFound && zipAutoSelOk && appDataExcluded && dllSafeGuard && dRep.protectedContentSkipped >= 2;

    // 11b: MiService SDDL DENY ACE detection & clean removal in memory
    PSECURITY_DESCRIPTOR pTestSd = nullptr;
    const wchar_t* kMiSddl =
        L"D:P(D;;DCWP;;;SY)(D;;DCWP;;;WD)(D;;DCWP;;;AU)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)";
    bool s11bOk = false;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(kMiSddl, SDDL_REVISION_1, &pTestSd, nullptr) && pTestSd) {
        bool hadDeny = DaclHasServiceConfigDenyAce(pTestSd);
        std::vector<BYTE> cleanedSd;
        bool modified = false;
        bool built = BuildSdWithoutServiceConfigDenyAce(pTestSd, cleanedSd, modified);
        bool stillHasDeny = built ? DaclHasServiceConfigDenyAce(cleanedSd.data()) : true;
        // Inspect actual masks independently of the detector. Unrelated users retain
        // both denials, and every ACE must retain SERVICE_STOP.
        PACL acl = nullptr;
        BOOL present = FALSE, defaulted = FALSE;
        SECURITY_DESCRIPTOR_CONTROL flags = 0;
        DWORD revision = 0;
        s11bOk = hadDeny && built && modified && !stillHasDeny &&
            GetSecurityDescriptorControl(cleanedSd.data(), &flags, &revision) && (flags & SE_DACL_PROTECTED) &&
            GetSecurityDescriptorDacl(cleanedSd.data(), &present, &acl, &defaulted) && present && acl && acl->AceCount == 5;
        for (DWORD i = 0; s11bOk && i < 3; ++i) {
            void* ace = nullptr;
            s11bOk = GetAce(acl, i, &ace) && ace &&
                static_cast<ACCESS_DENIED_ACE*>(ace)->Mask ==
                    (i == 2 ? SERVICE_STOP | SERVICE_CHANGE_CONFIG : SERVICE_STOP);
        }
        LocalFree(pTestSd);
    }

    // 11c: IsSafeDedicatedAppDir + ForceManualUninstallApp sandbox test
    bool dirGuardOk = !IsSafeDedicatedAppDir(L"C:\\") &&
                      !IsSafeDedicatedAppDir(GetWindowsDir()) &&
                      !IsSafeDedicatedAppDir(GetKnownFolder(FOLDERID_ProgramFiles)) &&
                      !IsSafeDedicatedAppDir(GetKnownFolder(FOLDERID_LocalAppData));
    std::wstring fakeVendor = JoinPath(sandbox, L"FakeCodexOld");
    std::wstring fakeVerDir = JoinPath(fakeVendor, L"v0.1");
    std::wstring fakeExe = JoinPath(fakeVerDir, L"codex_old.exe");
    std::wstring fakeShim = JoinPath(sandbox, L"codex_old.cmd");
    CreateDirectoryW(fakeVendor.c_str(), nullptr);
    CreateDirectoryW(fakeVerDir.c_str(), nullptr);
    bool fakeFiles = WriteDummyFileWithAge(fakeExe, 16 * 1024, 3600) &&
                     WriteDummyFileWithAge(fakeShim, 128, 3600);
    if (fakeFiles) SetFileAttributesW(fakeExe.c_str(), FILE_ATTRIBUTE_READONLY);

    std::wstring regFakeAppSub = regSandbox + L"\\Uninstall\\FakeCodexOld";
    HKEY hFakeApp = nullptr;
    bool fakeRegCreated = (RegCreateKeyExW(HKEY_CURRENT_USER, regFakeAppSub.c_str(), 0, nullptr, 0, KEY_WRITE, nullptr, &hFakeApp, nullptr) == ERROR_SUCCESS);
    if (fakeRegCreated) {
        const wchar_t* dn = L"FakeCodexOld";
        RegSetValueExW(hFakeApp, L"DisplayName", 0, REG_SZ, reinterpret_cast<const BYTE*>(dn),
                       static_cast<DWORD>((wcslen(dn) + 1) * sizeof(wchar_t)));
        RegCloseKey(hFakeApp);
    }

    InstalledAppInfo fakeApp;
    fakeApp.displayName = L"FakeCodexOld";
    fakeApp.installLocation = fakeVerDir;
    fakeApp.regPath = L"HKCU\\" + regFakeAppSub;
    fakeApp.extraPaths.push_back(fakeShim);
    ForceRemoveResult fr = ForceManualUninstallApp(fakeApp, dirBackups, {fakeApp}, cancel);
    HKeyGuard checkGone;
    bool regGone = (RegOpenKeyExW(HKEY_CURRENT_USER, regFakeAppSub.c_str(), 0, KEY_READ, &checkGone) != ERROR_SUCCESS);
    bool s11cOk = dirGuardOk && fakeFiles && fakeRegCreated && fr.succeeded &&
                  !PathExistsRaw(fakeVerDir) && !PathExistsRaw(fakeShim) && regGone &&
                  !fr.regBackupFile.empty() && PathExistsRaw(fr.regBackupFile);

    bool verCmpOk = CompareVersionStrings(L"26.1218.5643.0", L"26.1215.8310.0") > 0 &&
                    CompareVersionStrings(L"0.142.3", L"0.142.0-alpha.1") > 0 &&
                    CompareVersionStrings(L"0.130.0", L"0.130.0-alpha.5") > 0 &&
                    CompareVersionStrings(L"1.2.0", L"1.2.0") == 0;
    if (!s11aOk || !s11bOk || !s11cOk || !verCmpOk) {
        Log("[SELF-TEST][FAIL] Suite 11: s11a=" + std::to_string(s11aOk) +
            " (prot=" + std::to_string(dRep.protectedDirsSkipped) +
            " zip=" + std::to_string(zipFound) +
            " zipSel=" + std::to_string(zipAutoSelOk) +
            " adExcl=" + std::to_string(appDataExcluded) +
            " dllGuard=" + std::to_string(dllSafeGuard) + ")" +
            " s11b=" + std::to_string(s11bOk) +
            " s11c=" + std::to_string(s11cOk) +
            " (dirGuard=" + std::to_string(dirGuardOk) +
            " frOk=" + std::to_string(fr.succeeded) +
            " regGone=" + std::to_string(regGone) +
            " bkp=" + std::to_string(!fr.regBackupFile.empty()) + ")" +
            " verCmpOk=" + std::to_string(verCmpOk));
        if (outLog) *outLog = log;
        return 11;
    }
    Log("[SELF-TEST][PASS] Suite 11: Dup safety guard + Service SDDL DACL + Force Uninstall sandbox + Version comparison");

    // Suite 12: Clean progress transition (MSI -> SystemCommand heartbeat) + locked-dir tick
    std::wstring progDir = JoinPath(sandbox, L"progress_test");
    std::wstring msiA = JoinPath(progDir, L"a.msi");
    std::wstring msiB = JoinPath(progDir, L"b.msi");
    std::wstring lockedDir = JoinPath(progDir, L"locked_dir");
    std::wstring progLockedFile = JoinPath(lockedDir, L"locked.dat");
    CreateDirectoryW(progDir.c_str(), nullptr);
    CreateDirectoryW(lockedDir.c_str(), nullptr);
    bool progFilesOk = WriteDummyFileWithAge(msiA, 4096, 3600) &&
                       WriteDummyFileWithAge(msiB, 4096, 3600) &&
                       WriteDummyFileWithAge(progLockedFile, 4096, 3600);

    ScanReport progRep;
    {
        RuleResult rMsi;
        rMsi.id = "orphan_msi_cache";
        rMsi.category = CategoryId::WinDeep;
        rMsi.name = L"孤立 Windows\\Installer 安装包";
        rMsi.risk = RiskLevel::Moderate;
        CleanItem itA;
        itA.path = msiA;
        itA.sizeBytes = 4096;
        itA.actionKind = ItemActionKind::RemoveFile;
        itA.selected = true;
        CleanItem itB;
        itB.path = msiB;
        itB.sizeBytes = 4096;
        itB.actionKind = ItemActionKind::RemoveFile;
        itB.selected = true;
        progFilesOk = progFilesOk && PopulateCleanItemIdentity(itA) && PopulateCleanItemIdentity(itB);
        rMsi.items.push_back(itA);
        rMsi.items.push_back(itB);
        progRep.rules.push_back(std::move(rMsi));

        RuleResult rDism;
        rDism.id = "winsxs_cleanup";
        rDism.category = CategoryId::WinDeep;
        rDism.name = L"WinSxS 旧组件存储清理 (DISM)";
        rDism.risk = RiskLevel::DeepSystem;
        CleanItem itCmd;
        itCmd.path = L"ping.exe -n 3 127.0.0.1";
        itCmd.sizeBytes = 0;
        itCmd.actionKind = ItemActionKind::RunSystemCommand;
        itCmd.selected = true;
        rDism.items.push_back(itCmd);
        progRep.rules.push_back(std::move(rDism));
    }

    CleanOptions progOpts;
    progOpts.useRecycleBin = false;
    progOpts.backupRegistry = false;
    std::vector<ProgressEvent> events;
    CleanReport progClean = Engine().Clean(
        progRep, progOpts, cancel, nullptr,
        [&](const ProgressEvent& ev) {
            events.push_back(ev);
        });

    bool sawDismEvent = false;
    bool sawHeartbeat = false;
    for (const auto& ev : events) {
        if (ev.phase.find(L"DISM") != std::wstring::npos &&
            ev.currentTarget.find(L"ping") != std::wstring::npos) {
            sawDismEvent = true;
        }
        if (ev.currentTarget.find(L"已运行") != std::wstring::npos) {
            sawHeartbeat = true;
        }
    }

    HANDLE hProgLock = CreateFileW(
        progLockedFile.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    DeleteStats lockDelStats;
    size_t lockTickCount = 0;
    if (hProgLock != INVALID_HANDLE_VALUE) {
        DeleteDirectoryContentsFast(
            lockedDir, cancel, lockDelStats, true,
            [&](const std::wstring&, uint64_t) {
                ++lockTickCount;
            });
        CloseHandle(hProgLock);
    }

    bool s12Ok = progFilesOk &&
                 !PathExistsRaw(msiA) &&
                 !PathExistsRaw(msiB) &&
                 progClean.errorsCount == 0 &&
                 progClean.itemsCleaned == 3 &&
                 sawDismEvent &&
                 sawHeartbeat &&
                 hProgLock != INVALID_HANDLE_VALUE &&
                 lockDelStats.skippedLocked >= 1 &&
                 lockTickCount >= 1;

    if (!s12Ok) {
        Log("[SELF-TEST][FAIL] Suite 12: files=" + std::to_string(progFilesOk) +
            " errors=" + std::to_string(progClean.errorsCount) +
            " cleaned=" + std::to_string(progClean.itemsCleaned) +
            " sawDism=" + std::to_string(sawDismEvent) +
            " sawHeartbeat=" + std::to_string(sawHeartbeat) +
            " lockHandle=" + std::to_string(hProgLock != INVALID_HANDLE_VALUE) +
            " skippedLocked=" + std::to_string(lockDelStats.skippedLocked) +
            " lockTick=" + std::to_string(lockTickCount));
        if (outLog) *outLog = log;
        return 12;
    }

    Log("[SELF-TEST][PASS] Suite 12: Clean progress transition (MSI -> SystemCommand heartbeat) + locked-dir tick");
    struct Regression {
        const char* name;
        bool (*run)(std::string&, const std::wstring&);
    };
    const Regression regressions[] = {
        {"Recycle safety and duplicate accounting", RunRegressionA},
        {"Category validation and registry backups", RunRegressionB},
        {"Uninstall safety and MSIX verification", RunRegressionC},
    };
    int suite = 13;
    for (const auto& test : regressions) {
        std::string error;
        bool passed = test.run(error, runId);
        Log(std::string("[SELF-TEST]") + (passed ? "[PASS]" : "[FAIL]") +
            " Suite " + std::to_string(suite) + ": " + test.name +
            (error.empty() ? "" : " - " + error));
        if (!passed) {
            if (outLog) *outLog = log;
            return suite;
        }
        ++suite;
    }
    {
        const auto dir=JoinPath(sandbox,L"protected");
        const auto nested=JoinPath(dir,L"nested");
        const auto keep=JoinPath(nested,L"keep.txt");
        const auto remove=JoinPath(nested,L"remove.txt");
        ProtectionPolicy policy;
        policy.entries.push_back({ProtectKind::File,keep,L"",true});
        RuleResult rule;
        CleanItem item;
        item.path=dir;
        item.actionKind=ItemActionKind::DeleteDirectoryTree;
        item.selected=true;
        rule.items.push_back(item);
        size_t skipped=0;
        std::atomic<bool> stop{false};
        bool ready=CreateDirectoryW(dir.c_str(),nullptr)&&CreateDirectoryW(nested.c_str(),nullptr)
            &&WriteDummyFileWithAge(keep,12,60)&&WriteDummyFileWithAge(remove,16,60);
        ready = ready && PopulateCleanItemIdentity(rule.items.front());
        FilterProtected(rule,policy,skipped,stop,true);
        bool ok=ready&&skipped==1&&rule.items.size()==1&&rule.items.front().path==remove
            &&rule.items.front().selected&&rule.items.front().sizeBytes==16;
        Log(std::string("[SELF-TEST]")+(ok?"[PASS]":"[FAIL]")+" Suite "+std::to_string(suite)+": Nested whitelist");
        if(!ok){if(outLog)*outLog=log;return suite;}
        ++suite;
    }
    struct ModuleTest {const char* name;bool (*run)(std::string&);};
    const ModuleTest modules[]={
        {"Protection policy and custom rules",TestPolicy},
        {"Treemap and growth analysis",TestVisual},
        {"Developer tools and WSL fixtures",TestDevelopment},
        {"Migration with isolated settings",TestMigration},
        {"Settings UI",ui::TestSettingsUI},
        {"History UI",ui::TestHistoryUI},
        {"Treemap UI",ui::TestVisualUI},
        {"Developer UI",ui::TestDevUI},
        {"History and isolated registry recovery",TestHistory},
    };
    int failedSuite=0;
    for(auto& t:modules){
        std::string error;
        bool ok=t.run(error);
        Log(std::string("[SELF-TEST]")+(ok?"[PASS]":"[FAIL]")+" Suite "+std::to_string(suite)+": "+t.name+" "+error);
        if(!ok&&!failedSuite)failedSuite=suite;
        ++suite;
    }
    if(failedSuite){return failedSuite;}

    // ---- Security & Stabilization Regression Suite (P0/P1 invariants) ----
    {
        std::string secErr;
        auto secFail = [&](const std::string& msg) {
            secErr = msg;
            return false;
        };
        auto runSecChecks = [&]() -> bool {
            // 1. Version parser: app-X.Y.Z & overflow safety
            if (!(CompareVersionStrings(L"app-2.0.0", L"1.0.0") > 0)) return secFail("CompareVersionStrings(app-2.0.0, 1.0.0)");
            if (!(CompareVersionStrings(L"app-3.0.0", L"app-1.0.0") > 0)) return secFail("CompareVersionStrings(app-3.0.0, app-1.0.0)");
            if (!(CompareVersionStrings(L"app-1.0.0", L"1.0.0") == 0)) return secFail("CompareVersionStrings(app-1.0.0, 1.0.0)");
            if (HasParseableVersion(L"9999999999999999999999999999.0")) return secFail("overflow version should be unparseable");

            // 2. Age guard boundary (unknown=0, current=now, future>now)
            const uint64_t nowU = 1700000000ULL;
            if (IsOlderThanMinAge(0, nowU, 3600)) return secFail("newest==0 must not pass age guard");
            if (IsOlderThanMinAge(nowU, nowU, 3600)) return secFail("newest==now must not pass age guard");
            if (IsOlderThanMinAge(nowU + 60, nowU, 3600)) return secFail("future timestamp must not pass age guard");
            if (!IsOlderThanMinAge(nowU - 3600, nowU, 3600)) return secFail("expired timestamp should pass age guard");

            // 3. WSL distro strict allowlist
            if (IsSafeWslDistroName(L"") || IsSafeWslDistroName(L"-e") || IsSafeWslDistroName(L"--exec") ||
                IsSafeWslDistroName(L"Ubuntu;id") || IsSafeWslDistroName(L"Ubuntu 24")) {
                return secFail("IsSafeWslDistroName accepted unsafe distro name");
            }
            if (!IsSafeWslDistroName(L"Ubuntu-24.04") || !IsSafeWslDistroName(L"Debian_12.1")) {
                return secFail("IsSafeWslDistroName rejected valid distro name");
            }

            // 4. CanonicalKey extended-length root preservation
            if (CanonicalKey(L"\\\\?\\C:\\") != L"c:\\") return secFail("CanonicalKey corrupted extended-length root");

            // 5. Corrupt .scsnap header (huge rootPathUtf8Len) & cyclic graph rejection
            {
                struct RawSnapHdr {
                    uint32_t magic;
                    uint32_t version;
                    uint64_t ts;
                    uint64_t thr;
                    uint32_t rootLen;
                    uint32_t nodeCount;
                    uint64_t poolBytes;
                };
                std::wstring badSnap1 = JoinPath(sandbox, L"bad_rootlen.scsnap");
                RawSnapHdr h1 = {0x504E5353u, 1u, nowU, 1024u, 0xFFFFFFFFu, 1u, 0u};
                HANDLE hf = CreateFileW(badSnap1.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (hf != INVALID_HANDLE_VALUE) {
                    DWORD w = 0;
                    WriteFile(hf, &h1, sizeof(h1), &w, nullptr);
                    CloseHandle(hf);
                }
                SpaceSnapshot loaded;
                std::wstring loadErr;
                if (LoadSpaceSnapshot(badSnap1, loaded, loadErr)) return secFail("LoadSpaceSnapshot accepted 0xFFFFFFFF rootPathUtf8Len");

                // Cyclic parent/child graph
                std::wstring badSnap2 = JoinPath(sandbox, L"bad_cycle.scsnap");
                RawSnapHdr h2 = {0x504E5353u, 1u, nowU, 1024u, 3u, 2u, 2u};
                SnapNode n0{};
                n0.parentIdx = kInvalidNode;
                n0.firstChildIdx = 1;
                n0.nextSiblingIdx = kInvalidNode;
                n0.nameOffset = 0;
                n0.nameLen = 1;
                n0.flags = 1;
                SnapNode n1{};
                n1.parentIdx = 0;
                n1.firstChildIdx = 0; // cycle back to root!
                n1.nextSiblingIdx = kInvalidNode;
                n1.nameOffset = 1;
                n1.nameLen = 1;
                n1.flags = 1;
                hf = CreateFileW(badSnap2.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (hf != INVALID_HANDLE_VALUE) {
                    DWORD w = 0;
                    WriteFile(hf, &h2, sizeof(h2), &w, nullptr);
                    WriteFile(hf, "C:\\", 3, &w, nullptr);
                    WriteFile(hf, &n0, sizeof(n0), &w, nullptr);
                    WriteFile(hf, &n1, sizeof(n1), &w, nullptr);
                    WriteFile(hf, "ab", 2, &w, nullptr);
                    CloseHandle(hf);
                }
                if (LoadSpaceSnapshot(badSnap2, loaded, loadErr)) return secFail("LoadSpaceSnapshot accepted cyclic SnapNode graph");
            }

            // 6. 8.3 short-path ProtectionPolicy matching (when volume has 8.3 names enabled)
            {
                std::wstring longDir = JoinPath(sandbox, L"Long Folder Name Policy Test");
                if (CreateDirectoryW(longDir.c_str(), nullptr)) {
                    std::wstring inner = JoinPath(longDir, L"secret.dat");
                    WriteDummyFileWithAge(inner, 64, 3600);
                    wchar_t shortBuf[MAX_PATH] = {};
                    DWORD slen = GetShortPathNameW(inner.c_str(), shortBuf, MAX_PATH);
                    if (slen > 0 && slen < MAX_PATH && std::wstring(shortBuf).find(L'~') != std::wstring::npos) {
                        ProtectionPolicy pol;
                        pol.entries.push_back({ProtectKind::Directory, longDir, L"", true});
                        if (!pol.Blocks(std::wstring(shortBuf), false)) {
                            return secFail("ProtectionPolicy missed 8.3 short path under protected long directory");
                        }
                    }
                }
            }

            // 7. CSV formula injection with leading space + newline
            {
                HistoryRecord rec;
                rec.timestampUnix = nowU;
                rec.timestampLocal = L"2026-01-01 00:00:00";
                rec.action = L"test";
                rec.target = L" \n=CMD|' /C calc'!A0";
                rec.status = L"ok";
                std::wstring csvPath = JoinPath(sandbox, L"csv_inject.csv");
                std::wstring csvErr;
                if (!OperationHistory::ExportCsv({rec}, csvPath, csvErr)) return secFail("ExportCsv failed");
                std::vector<BYTE> bytes;
                if (!ReadFileBytes(csvPath, bytes)) return secFail("ReadFileBytes(csv) failed");
                std::string csvStr(reinterpret_cast<const char*>(bytes.data()), bytes.size());
                if (csvStr.find("\"'  =CMD") == std::string::npos) return secFail("CSV formula with space+newline was not neutralized");
            }

            // 8. .reg import rejects REG_LINK and unterminated REG_SZ
            {
                std::wstring regBadDir = JoinPath(sandbox, L"reg_bad");
                CreateDirectoryW(regBadDir.c_str(), nullptr);
                auto writeUtf16 = [](const std::wstring& p, const std::wstring& txt) {
                    HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                    if (h == INVALID_HANDLE_VALUE) return false;
                    DWORD w = 0;
                    const uint16_t bom = 0xFEFF;
                    WriteFile(h, &bom, sizeof(bom), &w, nullptr);
                    WriteFile(h, txt.data(), static_cast<DWORD>(txt.size() * sizeof(wchar_t)), &w, nullptr);
                    CloseHandle(h);
                    return true;
                };
                BackupManager bm(regBadDir, JoinPath(sandbox, L"reg_bad_hist"));
                std::wstring regLinkFile = JoinPath(regBadDir, L"bad_link.reg");
                writeUtf16(regLinkFile, L"Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\SysCleanTestLink]\r\n\"SymbolicLinkValue\"=hex(6):41,00,00,00\r\n");
                BackupFileInfo insp;
                std::wstring inspErr;
                if (bm.InspectFile(regLinkFile, insp, inspErr) && insp.parseError.empty() && !insp.hasUnsafeDirectives) {
                    return secFail("BackupManager accepted REG_LINK hex(6)");
                }

                std::wstring regUntermFile = JoinPath(regBadDir, L"bad_unterm.reg");
                writeUtf16(regUntermFile, L"Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\SysCleanTestUnterm]\r\n\"Val\"=hex(1):41,00\r\n");
                insp = {};
                inspErr.clear();
                if (bm.InspectFile(regUntermFile, insp, inspErr) && insp.parseError.empty()) {
                    return secFail("BackupManager accepted unterminated REG_SZ hex(1)");
                }
            }

            // 9. RunSystemCommand rejects non-allowlisted arbitrary commands
            {
                ScanReport badCmdRep;
                RuleResult badRule;
                badRule.id = "bad_cmd";
                badRule.category = CategoryId::WinDeep;
                badRule.name = L"Bad";
                CleanItem badItem;
                badItem.path = L"cmd.exe /c echo should_not_run";
                badItem.actionKind = ItemActionKind::RunSystemCommand;
                badItem.selected = true;
                badRule.items.push_back(badItem);
                badCmdRep.rules.push_back(badRule);
                CleanOptions co;
                co.backupRegistry = false;
                CleanReport cr = Engine().Clean(badCmdRep, co, cancel, nullptr);
                if (cr.itemsCleaned != 0 || cr.errorsCount == 0) return secFail("RunSystemCommand did not reject arbitrary cmd.exe command");
            }

            // 10. File/directory identity re-verification on modification between scan and clean (P0-1)
            {
                std::wstring idDir = JoinPath(sandbox, L"identity_test");
                CreateDirectoryW(idDir.c_str(), nullptr);
                std::wstring targetTmp = JoinPath(idDir, L"changed.tmp");
                if (!WriteDummyFileWithAge(targetTmp, 4096, 3 * 3600)) {
                    return secFail("identity test: failed to create fixture file");
                }
                std::vector<CleanItem> scanned;
                scanners::CollectStaleTempFiles(idDir, 3600, cancel, scanned);
                if (scanned.size() != 1 || !scanned[0].hasIdentity) {
                    return secFail("identity test: expected 1 scanned item with identity populated");
                }
                // Replace file contents with new user data
                const std::string newData = "NEW_USER_DATA";
                HANDLE hw = CreateFileW(targetTmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (hw == INVALID_HANDLE_VALUE) return secFail("identity test: failed to replace file");
                DWORD written = 0;
                WriteFile(hw, newData.data(), static_cast<DWORD>(newData.size()), &written, nullptr);
                CloseHandle(hw);

                ScanReport idRep;
                RuleResult idRule;
                idRule.id = "identity_rule";
                idRule.category = CategoryId::SysTemp;
                idRule.name = L"Identity";
                scanned[0].selected = true;
                idRule.items = scanned;
                idRep.rules.push_back(std::move(idRule));

                CleanOptions idOpts;
                idOpts.backupRegistry = false;
                CleanReport idClean = Engine().Clean(idRep, idOpts, cancel, nullptr);
                std::vector<BYTE> readBack;
                bool preserved = PathExistsRaw(targetTmp) && ReadFileBytes(targetTmp, readBack) &&
                                 std::string(reinterpret_cast<const char*>(readBack.data()), readBack.size()) == newData;
                std::string idJson = Engine::ToJson(idClean);
                if (idClean.itemsSkippedChanged != 1 || !preserved ||
                    idJson.find("\"itemsSkippedChanged\": 1") == std::string::npos ||
                    idJson.find("\"bytesEstimatedFreed\": 0") == std::string::npos ||
                    idJson.find("\"itemsSkippedProtectedAtClean\": 0") == std::string::npos) {
                    return secFail("identity test: modified file was not skipped or JSON fields missing");
                }
            }

            // 11. Restore original read-only attribute when DeleteSingleFileFast fails (P1-1)
            {
                std::wstring roFile = JoinPath(sandbox, L"ro_locked.dat");
                if (!WriteDummyFileWithAge(roFile, 256, 3600)) {
                    return secFail("readonly restore test: failed to create file");
                }
                if (!SetFileAttributesW(roFile.c_str(), FILE_ATTRIBUTE_READONLY)) {
                    return secFail("readonly restore test: failed to set readonly attribute");
                }
                HANDLE hRoLock = CreateFileW(roFile.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (hRoLock == INVALID_HANDLE_VALUE) {
                    return secFail("readonly restore test: failed to lock file");
                }
                DeleteStats roStats;
                bool deleted = DeleteSingleFileFast(roFile, roStats);
                DWORD afterAttrs = GetFileAttributesW(ToLongPath(roFile).c_str());
                CloseHandle(hRoLock);
                SetFileAttributesW(roFile.c_str(), FILE_ATTRIBUTE_NORMAL);
                if (deleted || roStats.skippedLocked == 0 ||
                    afterAttrs == INVALID_FILE_ATTRIBUTES || (afterAttrs & FILE_ATTRIBUTE_READONLY) == 0) {
                    return secFail("readonly restore test: FILE_ATTRIBUTE_READONLY was not restored after delete failure");
                }
            }

            // 12. Clean-stage protection skip tracked separately (P1-3)
            {
                std::wstring protFile = JoinPath(sandbox, L"clean_stage_protected.tmp");
                if (!WriteDummyFileWithAge(protFile, 512, 3 * 3600)) {
                    return secFail("clean-stage protection test: failed to create file");
                }
                bool protOk = WithSyntheticPolicyForTest(JoinPath(sandbox, L"clean_prot_policy.json"), [&]() -> bool {
                    ProtectionPolicy pol;
                    pol.entries.push_back({ProtectKind::File, protFile, L"", true});
                    std::wstring err;
                    if (!pol.Save(err)) return false;

                    ScanReport pRep;
                    RuleResult pRule;
                    pRule.id = "prot_rule";
                    pRule.category = CategoryId::SysTemp;
                    pRule.name = L"Protected";
                    CleanItem pItem;
                    pItem.path = protFile;
                    pItem.sizeBytes = 512;
                    pItem.actionKind = ItemActionKind::RemoveFile;
                    pItem.selected = true;
                    pRule.items.push_back(std::move(pItem));
                    pRep.rules.push_back(std::move(pRule));

                    CleanOptions pOpts;
                    pOpts.backupRegistry = false;
                    CleanReport pClean = Engine().Clean(pRep, pOpts, cancel, nullptr);
                    std::string pJson = Engine::ToJson(pClean);
                    return pClean.itemsSkippedProtectedAtClean == 1 &&
                           pClean.itemsSkippedProtected == 1 &&
                           PathExistsRaw(protFile) &&
                           pJson.find("\"itemsSkippedProtectedAtClean\": 1") != std::string::npos;
                });
                if (!protOk) {
                    return secFail("clean-stage protection test: itemsSkippedProtectedAtClean mismatch");
                }
            }

            // Exercise both execution paths without allowing a real Shell recycle.
            {
                const auto root = JoinPath(sandbox,L"snapshot_tree");
                const auto nested = JoinPath(root,L"nested");
                const auto existing = JoinPath(nested,L"old.tmp");
                const auto added = JoinPath(nested,L"new.tmp");
                if (!CreateDirectoryW(root.c_str(),nullptr) || !CreateDirectoryW(nested.c_str(),nullptr) ||
                    !WriteDummyFileWithAge(existing,512,7200)) return secFail("tree fixture failed");
                if (!MeasureDirectoryTree(root,cancel,0,100).hitLimit ||
                    !MeasureDirectoryTree(root,cancel,10,1).hitLimit) return secFail("tree limits ignored");
                bool submitted = false;
                ScopedRecycleExecutorOverride mock([&](const auto&,const auto&,const auto&){
                    submitted = true;
                    return E_FAIL;
                });
                auto run = [&](CleanItem item, bool recycle) {
                    ScanReport report;
                    item.selected = true;
                    report.rules.emplace_back().items.push_back(std::move(item));
                    CleanOptions options;
                    options.useRecycleBin = recycle;
                    return Engine().Clean(report,options,cancel);
                };
                CleanItem file;
                file.path = existing;
                if (VerifyCleanItemIdentity(file) || run(file,false).itemsSkippedChanged != 1 ||
                    !PathExistsRaw(existing)) return secFail("missing identity accepted");
                for (auto kind : {ItemActionKind::ClearDirectoryContents, ItemActionKind::DeleteDirectoryTree}) {
                    CleanItem tree;
                    tree.path = root;
                    tree.actionKind = kind;
                    if (!PopulateCleanItemIdentity(tree) || !VerifyCleanItemIdentity(tree) ||
                        !WriteDummyFileWithAge(added,64,30)) return secFail("tree snapshot failed");
                    for (bool recycle : {true,false}) {
                        if (run(tree,recycle).itemsSkippedChanged != 1 || !PathExistsRaw(added) ||
                            !PathExistsRaw(existing) || submitted) return secFail("new descendant not protected");
                    }
                    if (!DeleteFileW(added.c_str())) return secFail("cannot reset snapshot test");
                }
                CleanItem tree;
                tree.actionKind = ItemActionKind::ClearDirectoryContents;
                tree.path = root;
                if (!PopulateCleanItemIdentity(tree) || !PopulateCleanItemIdentity(file) ||
                    !WriteDummyFileWithAge(existing,513,10) || run(tree,false).itemsSkippedChanged != 1 ||
                    !PathExistsRaw(existing)) return secFail("changed nested file not protected");
                DeleteStats deletion;
                size_t changed = 0;
                if (DeleteScannedEntry(file,deletion,changed) || changed != 1 || !PathExistsRaw(existing))
                    return secFail("handle identity mismatch ignored");
                auto batch = RecycleItems({{file.path,file.sizeBytes,&file}},cancel);
                if (submitted || batch.itemsSkippedChanged != 1) return secFail("stale batch submitted");
                if (!SetFileAttributesW(existing.c_str(),FILE_ATTRIBUTE_READONLY))
                    return secFail("cannot set nested readonly fixture");
                tree = {};
                tree.path = root;
                tree.actionKind = ItemActionKind::ClearDirectoryContents;
                if (!PopulateCleanItemIdentity(tree) || run(tree,false).itemsCleaned != 1 ||
                    !IsDirectoryRaw(root) || PathExistsRaw(nested)) return secFail("verified tree not cleaned");
            }

            // 13. i18n catalog self-test
            {
                std::string i18nDiag;
                if (!i18n::SelfTest(i18nDiag)) return secFail(i18nDiag);
            }
            return true;
        };
        bool secOk = runSecChecks();
        Log(std::string("[SELF-TEST]") + (secOk ? "[PASS]" : "[FAIL]") +
            " Suite " + std::to_string(suite) + ": Security & stabilization regressions" +
            (secErr.empty() ? "" : " - " + secErr));
        if (!secOk) return suite;
        ++suite;
    }

    Log("[SELF-TEST] ALL "+std::to_string(suite-1)+" SUITES PASSED");
    return 0;
        };
        selfTestRc = runAllSuites();
        return selfTestRc == 0;
    });
    if (outLog) *outLog = log;
    return selfTestRc;
}

} // namespace sysclean
