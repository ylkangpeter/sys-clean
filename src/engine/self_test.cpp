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

#include "engine/self_test/self_test_core.inc"
#include "engine/self_test/self_test_security.inc"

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
