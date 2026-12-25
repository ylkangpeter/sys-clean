#include "sysclean/dup_finder.hpp"
#include "sysclean/engine.hpp"
#include "sysclean/security_audit.hpp"
#include "sysclean/space_diff.hpp"
#include "sysclean/startup_mgr.hpp"
#include "sysclean/wsl_manager.hpp"
#include "engine/installed_index.hpp"
#include "engine/scanners.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>
#include <objbase.h>
#include <shobjidl.h>

#include <atomic>
#include <chrono>
#include <string>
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

int RunSelfTest(std::string* outLog) {
    std::string log;
    auto Log = [&](const std::string& line) {
        log += line + "\n";
    };

    DWORD pid = GetCurrentProcessId();
    std::wstring tempRoot = GetEnvVar(L"TEMP");
    std::wstring sandbox = JoinPath(tempRoot, L"SysClean_SelfTest_" + std::to_wstring(pid));
    std::wstring regSandbox = L"Software\\SysClean_SelfTest_" + std::to_wstring(pid);
    std::wstring regOrphan = regSandbox + L"\\OrphanKey";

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

    std::atomic<bool> cancel{false};
    ComGuard com(COINIT_APARTMENTTHREADED);

    std::wstring dirTemp = JoinPath(sandbox, L"temp");
    std::wstring dirShortcuts = JoinPath(sandbox, L"shortcuts");
    std::wstring dirApps = JoinPath(sandbox, L"apps");
    std::wstring dirDeadApp = JoinPath(dirApps, L"DeadAppShell");
    std::wstring dirPortable = JoinPath(dirApps, L"PortableActiveApp");
    std::wstring dirBackups = JoinPath(sandbox, L"backups");

    CreateDirectoryW(sandbox.c_str(), nullptr);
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

    // ---- Suite 5: Non-admin & admin MSI enumeration termination regression ----
    auto msiT0 = std::chrono::steady_clock::now();
    size_t msiNonAdmin = scanners::ProbeActiveMsiPackageCount(false, cancel);
    size_t msiAdmin = scanners::ProbeActiveMsiPackageCount(true, cancel);
    double msiSec = std::chrono::duration<double>(std::chrono::steady_clock::now() - msiT0).count();
    if (msiSec > 15.0) {
        Log("[SELF-TEST][FAIL] Suite 5: MSI enumeration took too long (" + std::to_string(msiSec) + "s)");
        if (outLog) *outLog = log;
        return 5;
    }
    Log("[SELF-TEST][PASS] Suite 5: MSI enumeration terminated cleanly in " +
        std::to_string(msiSec) + "s (nonAdmin=" + std::to_string(msiNonAdmin) +
        ", admin=" + std::to_string(msiAdmin) + ")");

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

    // ---- Suite 9: PATH Sanitizer & Live Read-Only Security Audit ----
    auto pathRes = AnalyzePathString(
        L"C:\\Good\\Bin;C:\\Dead\\Missing;C:\\Good\\Bin;D:\\Ok\\Tools",
        [](const std::wstring& p) { return p.find(L"Dead") == std::wstring::npos; });
    bool pathOk = (pathRes.removedDeadEntries.size() == 1 && pathRes.removedDuplicateEntries.size() == 1);
    auto secT0 = std::chrono::steady_clock::now();
    auto secRep = RunSecurityAudit(cancel);
    double secDur = std::chrono::duration<double>(std::chrono::steady_clock::now() - secT0).count();
    if (!pathOk || secDur > 15.0) {
        Log("[SELF-TEST][FAIL] Suite 9: pathOk=" + std::to_string(pathOk) + " secDur=" + std::to_string(secDur));
        if (outLog) *outLog = log;
        return 9;
    }
    Log("[SELF-TEST][PASS] Suite 9: PATH sanitizer & Security Audit (" + std::to_string(secRep.findings.size()) + " findings in " + std::to_string(secDur) + "s)");

    // ---- Suite 10: WSL INI Roundtrip & Live Distro Read-Only Probe ----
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
    auto distros = ListWslDistros(true);
    bool wslOk = iniOk;
    size_t wslSvcCount = 0;
    size_t wslCleanCount = 0;
    if (!distros.empty()) {
        wslOk = wslOk && distros[0].vhdxBytes > 0;
        if (distros[0].isRunning) {
            std::vector<std::wstring> extraBoot;
            auto svcs = ListWslStartupServices(distros[0].name, extraBoot, cancel);
            uint64_t dockerBytes = 0;
            auto cleans = ScanWslGarbage(distros[0].name, dockerBytes, cancel);
            wslSvcCount = svcs.size();
            wslCleanCount = cleans.size();
            wslOk = wslOk && (distros[0].linuxUsedBytes > 0) && (wslSvcCount > 0);
        }
    }
    if (!wslOk) {
        Log("[SELF-TEST][FAIL] Suite 10: iniOk=" + std::to_string(iniOk) +
            " distros=" + std::to_string(distros.size()) +
            " linuxUsed=" + std::to_string(distros.empty() ? 0 : distros[0].linuxUsedBytes) +
            " svcs=" + std::to_string(wslSvcCount));
        if (outLog) *outLog = log;
        return 10;
    }
    Log("[SELF-TEST][PASS] Suite 10: WSL INI roundtrip & live probe (distros=" +
        std::to_string(distros.size()) + ", svcs=" + std::to_string(wslSvcCount) +
        ", cleanItems=" + std::to_string(wslCleanCount) + ")");
    Log("[SELF-TEST] ALL 10 SUITES PASSED");
    if (outLog) *outLog = log;
    return 0;
}

} // namespace sysclean
