#include "sysclean/app_uninstaller.hpp"
#include "sysclean/dup_finder.hpp"
#include "sysclean/engine.hpp"
#include "sysclean/security_audit.hpp"
#include "sysclean/space_diff.hpp"
#include "sysclean/startup_mgr.hpp"
#include "sysclean/wsl_manager.hpp"
#include "engine/win_utils.hpp"
#include "ui/main_window.hpp"

#include <windows.h>
#include <shellapi.h>

#include <atomic>
#include <set>
#include <sstream>
#include <string>
#include <string_view>

namespace {

void WriteCliUtf8(std::string_view text) {
    if (text.empty()) return;
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    bool attached = false;
    if (hOut == nullptr || hOut == INVALID_HANDLE_VALUE || GetFileType(hOut) == FILE_TYPE_UNKNOWN) {
        if (AttachConsole(ATTACH_PARENT_PROCESS)) {
            hOut = CreateFileW(L"CONOUT$", GENERIC_WRITE, FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
            attached = (hOut != INVALID_HANDLE_VALUE);
        }
    }
    if (hOut && hOut != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(hOut, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
        if (attached) {
            CloseHandle(hOut);
        }
    }
}

std::string BuildHumanScanTable(const sysclean::ScanReport& rep) {
    std::ostringstream oss;
    oss << "SysClean Deep Scan Report\n";
    oss << "Admin: " << (rep.isAdmin ? "Yes" : "No")
        << " | Duration: " << rep.durationSeconds << "s"
        << " | Discovered: " << sysclean::util::WideToUtf8(sysclean::util::FormatBytes(rep.TotalDiscoveredBytes()))
        << " (" << rep.TotalDiscoveredItems() << " items)\n\n";
    for (int i = 0; i < static_cast<int>(sysclean::CategoryId::Count); ++i) {
        auto id = static_cast<sysclean::CategoryId>(i);
        const auto& meta = sysclean::GetCategoryMeta(id);
        oss << "  [" << meta.slug << "] "
            << sysclean::util::WideToUtf8(meta.title) << ": "
            << sysclean::util::WideToUtf8(sysclean::util::FormatBytes(rep.CategoryTotalBytes(id)))
            << " (" << rep.CategoryItemCount(id) << " items)\n";
    }
    oss << "\nRules:\n";
    for (const auto& r : rep.rules) {
        oss << "  - " << r.id
            << " | " << sysclean::util::WideToUtf8(sysclean::util::FormatBytes(r.TotalBytes()))
            << " | " << r.items.size() << " items"
            << (r.lockedByPrivilege ? " [ADMIN REQUIRED]" : "")
            << "\n";
    }
    return oss.str();
}

const char* kHelpText =
    "SysClean - Windows Native Deep System Cleaner (C++20 / Win32 / Direct2D)\n\n"
    "Usage:\n"
    "  SysClean.exe                       Launch Fluent Direct2D GUI\n"
    "  SysClean.exe --scan [--json] [--category=<slug>]\n"
    "  SysClean.exe --clean [--dry-run] [--recycle] [--include-moderate] [--json] [--category=<slug>]\n"
    "  SysClean.exe --snapshot [--target=<path>] [--json]\n"
    "  SysClean.exe --diff <old.scsnap> <new.scsnap> [--json]\n"
    "  SysClean.exe --duplicates [--target=<path>] [--json]\n"
    "  SysClean.exe --apps [--filter=<keyword>] [--json]\n"
    "  SysClean.exe --startup [--json]\n"
    "  SysClean.exe --security-audit [--json]\n"
    "  SysClean.exe --wsl-info [--json]\n"
    "  SysClean.exe --self-test           Run isolated sandbox verification suite\n"
    "  SysClean.exe --smoke-ui            Verify Direct2D/DirectWrite dark+light rendering\n"
    "  SysClean.exe --allow-non-admin     Allow non-elevated CLI run (for diagnostics)\n"
    "  SysClean.exe --help                Show this help text\n\n"
    "Categories:\n"
    "  sys_temp, win_deep, install_leftovers, registry_leftovers,\n"
    "  broken_shortcuts, app_caches, dev_caches\n";

} // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int nCmdShow) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);

    bool doScan = false;
    bool doClean = false;
    bool doJson = false;
    bool doSelfTest = false;
    bool doSmokeUi = false;
    bool doHelp = false;
    bool dryRun = false;
    bool useRecycle = false;
    bool includeModerate = false;
    bool allowNonAdmin = false;
    bool doSnapshot = false;
    bool doDiff = false;
    bool doDuplicates = false;
    bool doApps = false;
    bool doStartup = false;
    bool doSecurityAudit = false;
    bool doWslInfo = false;
    std::wstring snapTarget;
    std::wstring appFilter;
    std::wstring diffOldPath;
    std::wstring diffNewPath;
    std::set<sysclean::CategoryId> filterCats;
    std::wstring forwardedArgs;

    for (int i = 1; i < argc; ++i) {
        std::wstring arg = argv ? argv[i] : L"";
        if (i > 1) forwardedArgs.push_back(L' ');
        if (arg.find(L' ') != std::wstring::npos) {
            forwardedArgs += L"\"" + arg + L"\"";
        } else {
            forwardedArgs += arg;
        }
        if (arg == L"--scan") doScan = true;
        else if (arg == L"--clean") doClean = true;
        else if (arg == L"--snapshot") doSnapshot = true;
        else if (arg == L"--duplicates") doDuplicates = true;
        else if (arg == L"--apps") doApps = true;
        else if (arg == L"--startup") doStartup = true;
        else if (arg == L"--security-audit") doSecurityAudit = true;
        else if (arg == L"--wsl-info") doWslInfo = true;
        else if (arg == L"--diff") {
            doDiff = true;
            if (i + 2 < argc && argv) {
                diffOldPath = argv[i + 1];
                diffNewPath = argv[i + 2];
            }
        }
        else if (arg == L"--json") doJson = true;
        else if (arg == L"--self-test") doSelfTest = true;
        else if (arg == L"--smoke-ui") doSmokeUi = true;
        else if (arg == L"--allow-non-admin") allowNonAdmin = true;
        else if (arg == L"--help" || arg == L"-h" || arg == L"/?") doHelp = true;
        else if (arg == L"--dry-run") dryRun = true;
        else if (arg == L"--recycle") useRecycle = true;
        else if (arg == L"--include-moderate") includeModerate = true;
        else if (sysclean::util::StartsWithI(arg, L"--target=")) {
            snapTarget = arg.substr(9);
        }
        else if (sysclean::util::StartsWithI(arg, L"--filter=")) {
            appFilter = arg.substr(9);
        }
        else if (sysclean::util::StartsWithI(arg, L"--category=")) {
            std::string slug = sysclean::util::WideToUtf8(arg.substr(11));
            sysclean::CategoryId cat;
            if (sysclean::TryParseCategorySlug(slug, cat)) {
                filterCats.insert(cat);
            }
        }
    }
    bool isGuiMode = (!argv || argc <= 1);
    if (argv) LocalFree(argv);

    if (doHelp) {
        WriteCliUtf8(kHelpText);
        return 0;
    }

    // Enforce mandatory Administrator elevation (manifest + runtime fallback guard)
    if (!sysclean::Engine::IsRunningAsAdmin() && !allowNonAdmin) {
        wchar_t exePath[MAX_PATH] = {};
        if (GetModuleFileNameW(nullptr, exePath, MAX_PATH) > 0) {
            SHELLEXECUTEINFOW sei = {};
            sei.cbSize = sizeof(sei);
            sei.lpVerb = L"runas";
            sei.lpFile = exePath;
            sei.lpParameters = forwardedArgs.empty() ? nullptr : forwardedArgs.c_str();
            sei.nShow = isGuiMode ? nCmdShow : SW_HIDE;
            if (ShellExecuteExW(&sei)) {
                return 0;
            }
        }
        if (isGuiMode) {
            MessageBoxW(
                nullptr,
                L"SysClean 深度系统清理需要管理员权限才能完整扫描和清理系统深层缓存、Windows\\Installer 孤立包及注册表残留。\n\n未授予管理员权限，程序即将退出。",
                L"SysClean — 需要管理员权限",
                MB_ICONWARNING | MB_OK);
        } else {
            WriteCliUtf8("[ERROR] Administrator privileges are required. Re-run elevated or pass --allow-non-admin for diagnostics.\n");
        }
        return 1;
    }

    if (isGuiMode) {
        sysclean::ui::MainWindow win;
        return win.Run(hInstance, nCmdShow, false);
    }

    if (doSmokeUi) {
        sysclean::ui::MainWindow win;
        return win.Run(hInstance, SW_SHOWNOACTIVATE, true);
    }

    if (doSelfTest) {
        std::string log;
        int rc = sysclean::RunSelfTest(&log);
        WriteCliUtf8(log);
        return rc;
    }

    if (doDuplicates) {
        std::wstring target = snapTarget.empty() ? sysclean::util::GetSystemDriveRoot() : snapTarget;
        std::atomic<bool> cancel{false};
        sysclean::DupScanOptions opts;
        auto rep = sysclean::ScanDuplicatesAndLargeFiles(target, opts, cancel);
        WriteCliUtf8(sysclean::DupReportToJson(rep));
        return 0;
    }

    if (doApps) {
        std::atomic<bool> cancel{false};
        auto rep = sysclean::ScanAllInstalledApps(cancel);
        WriteCliUtf8(sysclean::AppInventoryToJson(rep, appFilter));
        return 0;
    }

    if (doStartup) {
        std::atomic<bool> cancel{false};
        auto rep = sysclean::ScanStartupAndComponents(cancel);
        WriteCliUtf8(sysclean::StartupMgrReportToJson(rep));
        return 0;
    }

    if (doSecurityAudit) {
        std::atomic<bool> cancel{false};
        auto rep = sysclean::RunSecurityAudit(cancel);
        WriteCliUtf8(sysclean::SecurityAuditToJson(rep));
        return 0;
    }

    if (doWslInfo) {
        std::atomic<bool> cancel{false};
        auto rep = sysclean::GatherWslInfoReport(L"", cancel);
        WriteCliUtf8(sysclean::WslInfoReportToJson(rep));
        return 0;
    }

    if (doSnapshot) {
        std::wstring target = snapTarget.empty() ? sysclean::util::GetSystemDriveRoot() : snapTarget;
        sysclean::SnapshotOptions opts;
        std::atomic<bool> cancel{false};
        auto snap = sysclean::CaptureSpaceSnapshot(target, opts, cancel);
        std::wstring err;
        if (!sysclean::SaveSpaceSnapshot(snap, sysclean::DefaultSnapshotDirectory(), err)) {
            WriteCliUtf8("[ERROR] " + sysclean::util::WideToUtf8(err) + "\n");
            return 1;
        }
        if (doJson) {
            std::ostringstream oss;
            oss << "{\n  \"filePath\": \"" << sysclean::util::JsonEscape(sysclean::util::WideToUtf8(snap.filePath))
                << "\",\n  \"rootPath\": \"" << sysclean::util::JsonEscape(sysclean::util::WideToUtf8(snap.rootPath))
                << "\",\n  \"totalBytes\": " << snap.nodes[0].totalBytes
                << ",\n  \"totalFiles\": " << snap.nodes[0].totalFiles
                << ",\n  \"nodeCount\": " << snap.nodes.size() << "\n}\n";
            WriteCliUtf8(oss.str());
        } else {
            WriteCliUtf8("Snapshot saved: " + sysclean::util::WideToUtf8(snap.filePath) +
                         " | Total: " + sysclean::util::WideToUtf8(sysclean::util::FormatBytes(snap.nodes[0].totalBytes)) +
                         " | Files: " + std::to_string(snap.nodes[0].totalFiles) + "\n");
        }
        return 0;
    }

    if (doDiff) {
        if (diffOldPath.empty() || diffNewPath.empty()) {
            WriteCliUtf8("[ERROR] Usage: SysClean.exe --diff <old.scsnap> <new.scsnap> [--json]\n");
            return 1;
        }
        sysclean::SpaceSnapshot oldSnap, newSnap;
        std::wstring err;
        if (!sysclean::LoadSpaceSnapshot(diffOldPath, oldSnap, err) ||
            !sysclean::LoadSpaceSnapshot(diffNewPath, newSnap, err)) {
            WriteCliUtf8("[ERROR] " + sysclean::util::WideToUtf8(err) + "\n");
            return 1;
        }
        auto diff = sysclean::DiffSpaceSnapshots(oldSnap, newSnap);
        if (doJson) {
            WriteCliUtf8(sysclean::DiffTreeToJson(diff));
        } else {
            std::ostringstream oss;
            oss << "Space Diff: " << sysclean::util::WideToUtf8(diff.rootPath)
                << " | Delta: " << sysclean::util::WideToUtf8(sysclean::FormatSignedBytes(diff.nodes[0].deltaBytes)) << "\n";
            oss << "Top Growth Hotspots:\n";
            for (const auto& h : diff.topGrowthHotspots) {
                oss << "  + " << sysclean::util::WideToUtf8(h.relativePath)
                    << " (" << sysclean::util::WideToUtf8(sysclean::FormatSignedBytes(h.deltaBytes)) << ")\n";
            }
            oss << "Top Shrink Hotspots:\n";
            for (const auto& h : diff.topShrinkHotspots) {
                oss << "  - " << sysclean::util::WideToUtf8(h.relativePath)
                    << " (" << sysclean::util::WideToUtf8(sysclean::FormatSignedBytes(h.deltaBytes)) << ")\n";
            }
            WriteCliUtf8(oss.str());
        }
        return 0;
    }

    if (doScan || doClean) {
        sysclean::Engine engine;
        std::atomic<bool> cancel{false};
        auto report = engine.Scan(cancel, nullptr, filterCats);

        if (doClean) {
            for (auto& r : report.rules) {
                if (r.lockedByPrivilege) continue;
                bool want = (r.risk == sysclean::RiskLevel::Safe) ||
                            (includeModerate && r.risk == sysclean::RiskLevel::Moderate);
                for (auto& it : r.items) it.selected = want;
            }
            sysclean::CleanOptions opts;
            opts.useRecycleBin = useRecycle;
            opts.dryRun = dryRun;
            opts.backupRegistry = true;
            auto cleanRep = engine.Clean(report, opts, cancel, nullptr);
            if (doJson) {
                WriteCliUtf8(sysclean::Engine::ToJson(cleanRep));
            } else {
                std::ostringstream oss;
                oss << "Cleaned: " << cleanRep.itemsCleaned
                    << " items | Freed: " << sysclean::util::WideToUtf8(sysclean::util::FormatBytes(cleanRep.bytesFreed))
                    << " | Skipped(locked): " << cleanRep.itemsSkippedLocked
                    << " | Errors: " << cleanRep.errorsCount << "\n";
                if (!cleanRep.registryBackupFile.empty()) {
                    oss << "Registry Backup: " << sysclean::util::WideToUtf8(cleanRep.registryBackupFile) << "\n";
                }
                for (const auto& note : cleanRep.notes) {
                    oss << "Note: " << sysclean::util::WideToUtf8(note) << "\n";
                }
                WriteCliUtf8(oss.str());
            }
            return cleanRep.errorsCount == 0 ? 0 : 1;
        }

        if (doJson) {
            WriteCliUtf8(sysclean::Engine::ToJson(report));
        } else {
            WriteCliUtf8(BuildHumanScanTable(report));
        }
        return 0;
    }

    // Fallback: open GUI
    sysclean::ui::MainWindow win;
    return win.Run(hInstance, nCmdShow, false);
}
