#include "ui/main_window_internal.hpp"
#include "engine/history.hpp"
#include "engine/policy.hpp"
#include "engine/visual.hpp"

#include <algorithm>
#include <cmath>
#include <mutex>

namespace sysclean::ui {

using namespace util;

// ---------- Space Snapshot & Historical Diff Implementation ----------

void MainWindow::JoinSpaceInitWorker() {
    spaceInitCancel_.store(true);
    if (spaceInitWorker_.joinable()) {
        spaceInitWorker_.join();
    }
}

void MainWindow::EnsureSpaceDiffInitialized() {
    if (spaceInitialized_) return;
    spaceInitialized_ = true;

    fixedDrives_.clear();
    DWORD mask = GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
        if (!(mask & (1U << i))) continue;
        wchar_t root[4] = {static_cast<wchar_t>(L'A' + i), L':', L'\\', L'\0'};
        if (GetDriveTypeW(root) == DRIVE_FIXED) {
            fixedDrives_.emplace_back(root);
        }
    }
    if (spaceRootPath_.empty()) {
        spaceRootPath_ = GetSystemDriveRoot();
    }

    JoinSpaceInitWorker();
    spaceInitCancel_.store(false);
    const uint64_t gen = ++spaceInitGen_;
    const std::wstring root = spaceRootPath_;
    spaceStatusText_ = sysclean::i18n::Text(L"正在加载空间快照与 WSL 发行版...");

    spaceInitWorker_ = std::thread([this, gen, root]() {
        std::vector<std::wstring> distros;
        if (!spaceInitCancel_.load(std::memory_order_relaxed)) {
            for (const auto& d : ListWslDistros(false)) {
                distros.push_back(d.name);
            }
        }

        std::vector<SnapshotMeta> snaps;
        int baseIdx = -1;
        SpaceSnapshot curSnap;
        SpaceSnapshot baseSnap;
        DiffTree diff;
        std::wstring status;

        if (!spaceInitCancel_.load(std::memory_order_relaxed)) {
            snaps = ListSpaceSnapshots(DefaultSnapshotDirectory(), root);
            if (snaps.size() >= 2) baseIdx = 1;

            if (!snaps.empty()) {
                std::wstring err;
                if (!LoadSpaceSnapshot(snaps[0].filePath, curSnap, err)) {
                    status = sysclean::i18n::Text(L"加载最新快照失败: ") + err;
                } else if (baseIdx >= 1 && baseIdx < static_cast<int>(snaps.size())) {
                    if (!LoadSpaceSnapshot(snaps[baseIdx].filePath, baseSnap, err)) {
                        status = sysclean::i18n::Text(L"加载基准快照失败: ") + err;
                        diff = BuildSingleSnapshotView(curSnap);
                    } else {
                        auto growth = AnalyzeGrowth(baseSnap, curSnap);
                        if (growth.valid) {
                            diff = std::move(growth.diff);
                            status = sysclean::i18n::Text(L"检测到 ") + FormatCount(growth.growthHotspots.size()) +
                                     sysclean::i18n::Text(L" 个异常增长位置 · 查看「异常增长」");
                        } else {
                            diff = BuildSingleSnapshotView(curSnap);
                            status = growth.errorMessage;
                        }
                    }
                } else {
                    diff = BuildSingleSnapshotView(curSnap);
                    status = sysclean::i18n::Text(L"快照已保存: ") + FormatBytes(curSnap.nodes.empty() ? 0 : curSnap.nodes[0].totalBytes) +
                             sysclean::i18n::Text(L" · 共 ") + FormatCount(curSnap.nodes.empty() ? 0 : curSnap.nodes[0].totalFiles) +
                             sysclean::i18n::Text(L" 个文件");
                }
            } else {
                status = sysclean::i18n::Text(L"点击右上角“新建空间快照”建立首次磁盘目录分布基准");
            }
        }

        pendingInitWslDistros_ = std::move(distros);
        pendingInitSnapshots_ = std::move(snaps);
        pendingInitBaselineIdx_ = baseIdx;
        pendingInitCurrentSnap_ = std::move(curSnap);
        pendingInitBaseSnap_ = std::move(baseSnap);
        pendingInitDiff_ = std::move(diff);
        pendingInitStatus_ = std::move(status);

        if (hwnd_ && !spaceInitCancel_.load(std::memory_order_relaxed)) {
            PostMessageW(hwnd_, WM_APP_SPACE_INIT_DONE, static_cast<WPARAM>(gen), 0);
        }
    });
}

void MainWindow::RefreshSnapshotList() {
    ++spaceInitGen_;
    snapshots_ = ListSpaceSnapshots(DefaultSnapshotDirectory(), spaceRootPath_);
    if (snapshots_.size() >= 2) {
        if (baselineSnapIndex_ < 1 || baselineSnapIndex_ >= static_cast<int>(snapshots_.size())) {
            baselineSnapIndex_ = 1;
        }
    } else {
        baselineSnapIndex_ = -1;
    }
}

void MainWindow::RecomputeSpaceDiff() {
    ++spaceInitGen_;
    spaceCache_ = {};
    spaceSelectedNode_ = spaceSelectedMapIdx_ = spaceGrowthSelectedIdx_ = -1;
    spaceGrowthSource_ = -1;
    currentDiffNode_ = 0;
    spaceScrollOffset_ = 0.0f;
    if (snapshots_.empty()) {
        diffTree_ = {};
        return;
    }
    std::wstring err;
    if (currentSnap_.nodes.empty() || currentSnap_.filePath != snapshots_[0].filePath) {
        if (!LoadSpaceSnapshot(snapshots_[0].filePath, currentSnap_, err)) {
            spaceStatusText_ = sysclean::i18n::Text(L"加载最新快照失败: ") + err;
            diffTree_ = {};
            return;
        }
    }
    if (baselineSnapIndex_ >= 1 && baselineSnapIndex_ < static_cast<int>(snapshots_.size())) {
        if (baseSnap_.nodes.empty() || baseSnap_.filePath != snapshots_[baselineSnapIndex_].filePath) {
            if (!LoadSpaceSnapshot(snapshots_[baselineSnapIndex_].filePath, baseSnap_, err)) {
                spaceStatusText_ = sysclean::i18n::Text(L"加载基准快照失败: ") + err;
                diffTree_ = BuildSingleSnapshotView(currentSnap_);
                return;
            }
        }
        auto growth=AnalyzeGrowth(baseSnap_,currentSnap_);
        if(growth.valid){
            diffTree_=std::move(growth.diff);
            spaceStatusText_=sysclean::i18n::Text(L"检测到 ")+FormatCount(growth.growthHotspots.size())+sysclean::i18n::Text(L" 个异常增长位置 · 查看「异常增长」");
        }else{diffTree_=BuildSingleSnapshotView(currentSnap_);spaceStatusText_=growth.errorMessage;}
    } else {
        diffTree_ = BuildSingleSnapshotView(currentSnap_);
    }
}

void MainWindow::StartSpaceSnapshot() {
    JoinSpaceWorker();
    spaceCancelFlag_.store(false);
    spaceScanning_ = true;
    {
        std::lock_guard<std::mutex> lk(spaceProgressMutex_);
        spaceProgress_ = {};
        spaceProgress_.currentDir = spaceRootPath_;
    }
    SetTimer(hwnd_, kTimerAnim, 60, nullptr);
    InvalidateRect(hwnd_, nullptr, FALSE);

    std::wstring target = spaceRootPath_;
    spaceWorker_ = std::thread([this, target]() {
        SnapshotOptions opts;
        auto snap = CaptureSpaceSnapshot(target, opts, spaceCancelFlag_, [this](const SpaceScanProgress& sp) {
            std::lock_guard<std::mutex> lk(spaceProgressMutex_);
            spaceProgress_ = sp;
        });
        pendingSnapError_.clear();
        if (!spaceCancelFlag_.load()) {
            SaveSpaceSnapshot(snap, DefaultSnapshotDirectory(), pendingSnapError_);
            pendingSnap_ = std::move(snap);
        } else {
            pendingSnap_ = {};
        }
        PostMessageW(hwnd_, WM_APP_SPACE_DONE, 0, 0);
    });
}

void MainWindow::CancelSpaceSnapshot() {
    spaceCancelFlag_.store(true);
}

void MainWindow::JoinSpaceWorker() {
    if (spaceWorker_.joinable()) {
        spaceWorker_.join();
    }
}

void MainWindow::PickSpaceFolder() {
    IFileOpenDialog* pfd = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER,
                                   IID_IFileOpenDialog, reinterpret_cast<void**>(&pfd))) && pfd) {
        DWORD opts = 0;
        if (SUCCEEDED(pfd->GetOptions(&opts))) {
            pfd->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM);
        }
        pfd->SetTitle(sysclean::i18n::Text(L"选择要创建空间快照与对比的目录"));
        if (SUCCEEDED(pfd->Show(hwnd_))) {
            IShellItem* psi = nullptr;
            if (SUCCEEDED(pfd->GetResult(&psi)) && psi) {
                PWSTR rawPath = nullptr;
                if (SUCCEEDED(psi->GetDisplayName(SIGDN_FILESYSPATH, &rawPath)) && rawPath) {
                    spaceRootPath_ = NormalizeSnapshotRootPath(rawPath);
                    dupReport_={};
                    CoTaskMemFree(rawPath);
                    currentSnap_ = {};
                    baseSnap_ = {};
                    diffTree_ = {};
                    baselineSnapIndex_ = -1;
                    RefreshSnapshotList();
                    RecomputeSpaceDiff();
                    InvalidateRect(hwnd_, nullptr, FALSE);
                }
                psi->Release();
            }
        }
        pfd->Release();
    }
}

void MainWindow::PopulateSpaceSmokeMockData() {
    spaceInitialized_ = true;
    spaceRootPath_ = L"C:\\";
    fixedDrives_ = {L"C:\\", L"D:\\"};
    snapshots_.clear();
    snapshots_.push_back({L"s2.scsnap", L"C:\\", 1735100000, 186ULL * 1024 * 1024 * 1024, 420000, 8 * 1024 * 1024});
    snapshots_.push_back({L"s1.scsnap", L"C:\\", 1735013600, 179ULL * 1024 * 1024 * 1024, 412000, 7 * 1024 * 1024});
    baselineSnapIndex_ = 1;

    diffTree_ = {};
    diffTree_.rootPath = L"C:\\";
    diffTree_.hasBaseline = true;
    diffTree_.oldTimestampUnix = 1735013600;
    diffTree_.newTimestampUnix = 1735100000;

    DiffNode root;
    root.name = L"C:\\";
    root.oldBytes = 179ULL * 1024 * 1024 * 1024;
    root.newBytes = 186ULL * 1024 * 1024 * 1024;
    root.deltaBytes = 7LL * 1024 * 1024 * 1024;
    root.status = DiffStatus::Grew;
    diffTree_.nodes.push_back(root);

    DiffNode d1; d1.name = L"Users"; d1.parentIdx = 0; d1.oldBytes = 82ULL * 1024 * 1024 * 1024; d1.newBytes = 90ULL * 1024 * 1024 * 1024; d1.deltaBytes = 8LL * 1024 * 1024 * 1024; d1.status = DiffStatus::Grew; d1.newFiles = 180000; d1.deltaFiles = 4200;
    DiffNode d2; d2.name = L"Windows"; d2.parentIdx = 0; d2.oldBytes = 34ULL * 1024 * 1024 * 1024; d2.newBytes = 33ULL * 1024 * 1024 * 1024; d2.deltaBytes = -1LL * 1024 * 1024 * 1024; d2.status = DiffStatus::Shrank; d2.newFiles = 120000; d2.deltaFiles = -850;
    DiffNode d3; d3.name = L"pagefile.sys"; d3.parentIdx = 0; d3.isFile = true; d3.oldBytes = 8ULL * 1024 * 1024 * 1024; d3.newBytes = 8ULL * 1024 * 1024 * 1024; d3.status = DiffStatus::Same; d3.newFiles = 1;
    diffTree_.nodes[0].children = {1, 2, 3};
    diffTree_.nodes.push_back(d1);
    diffTree_.nodes.push_back(d2);
    diffTree_.nodes.push_back(d3);

    diffTree_.topGrowthHotspots.push_back({1, L"Users\\Demo\\AppData\\Local\\Docker", 6LL * 1024 * 1024 * 1024, 24ULL * 1024 * 1024 * 1024});
    diffTree_.topShrinkHotspots.push_back({2, L"Windows\\SoftwareDistribution", -1LL * 1024 * 1024 * 1024, 420ULL * 1024 * 1024});
    currentDiffNode_ = 0;
    spaceStatusText_ = sysclean::i18n::Text(L"空间快照对比烟雾测试模式");
}

void MainWindow::StartDupScan() {
    using namespace sysclean::i18n;
    if(dupScanning_||dupRecycling_||spaceScanning_||spaceRootPath_.empty())return;
    if(StartsWithI(spaceRootPath_,L"WSL://")){
        LocalizedMessageBox(hwnd_,Text(L"该重复文件扫描仅支持明确选中的 Windows 本地路径；不会自动改扫系统盘。"),L"SysClean",MB_OK|MB_ICONINFORMATION);
        return;
    }
    const std::wstring target=spaceRootPath_;
    const bool metadata=dupMetadataOnly_;
    std::wstring prompt=std::wstring(Text(metadata?
        L"确认仅扫描所选路径的文件元数据？不读取文件内容、不删除文件；同大小分组不是已验证重复文件。\n\n":
        L"确认显式读取所选路径中符合保护条件的文件字节并计算哈希？此模式不是仅元数据；不会自动删除文件。\n\n"))+target;
    if(LocalizedMessageBox(hwnd_,prompt.c_str(),Text(L"确认扫描范围"),MB_YESNO|MB_DEFBUTTON2|MB_ICONQUESTION)!=IDYES)return;
    if(dupWorker_.joinable())dupWorker_.join();
    dupCancelFlag_.store(false);
    dupScanning_=true;dupReport_={};dupReport_.metadataOnly=metadata;
    {
        std::lock_guard<std::mutex> lk(dupProgressMutex_);
        dupProgress_={};
        dupProgress_.stage=Text(L"正在初始化大文件与重复扫描...");
    }
    SetTimer(hwnd_,kTimerAnim,60,nullptr);InvalidateRect(hwnd_,nullptr,FALSE);
    DupScanOptions opts;
    opts.minFileSizeBytes=dupMinSizeBytes_;
    opts.metadataOnly=metadata;
    opts.excludeProgramDirs=!metadata;
    dupWorker_=std::thread([this,target,opts](){
        pendingDup_=ScanDuplicatesAndLargeFiles(target,opts,dupCancelFlag_,[this](const DupScanProgress& p){
            std::lock_guard<std::mutex> lk(dupProgressMutex_);
            dupProgress_=p;
        });
        PostMessageW(hwnd_,WM_APP_DUP_DONE,0,0);
    });
}

void MainWindow::CancelDupScan() {
    dupCancelFlag_.store(true);
}

void MainWindow::CleanSelectedDuplicates() {
    if(dupScanning_||dupRecycling_||spaceScanning_||dupReport_.metadataOnly||!dupReport_.complete||!dupReport_.policyAvailable)return;
    size_t selCount = dupReport_.TotalSelectedCount();
    if (selCount == 0) return;
    std::wstring msg = sysclean::i18n::Text(L"即将把选中的 ") + std::to_wstring(selCount) + sysclean::i18n::Text(L" 个重复副本移至回收站（总计 ") +
                       FormatBytes(dupReport_.TotalSelectedBytes()) + sysclean::i18n::Text(L"，移入回收站后需清空回收站才会实际释放磁盘空间）。\n") +
                       sysclean::i18n::Text(L"每组最早的原始文件默认保留，失败或不支持的项目将保留勾选。是否继续？");
    if (sysclean::i18n::LocalizedMessageBox(hwnd_, msg.c_str(), sysclean::i18n::Text(L"SysClean 重复文件清理"), MB_ICONQUESTION | MB_YESNO) != IDYES) return;

    if (dupWorker_.joinable()) dupWorker_.join();
    dupCancelFlag_.store(false);
    dupRecycling_ = true;
    spaceStatusText_ = sysclean::i18n::Text(L"正在将选中的重复文件移入回收站...");
    DupScanReport workReport = dupReport_;
    SetTimer(hwnd_, kTimerAnim, 60, nullptr);
    InvalidateRect(hwnd_, nullptr, FALSE);
    dupWorker_ = std::thread([this, workReport = std::move(workReport)]() mutable {
        pendingDupRecycle_ = RecycleDuplicateSelections(workReport, dupCancelFlag_);
        // WM_DESTROY joins this worker and may discard its completion message.
        const auto& result = pendingDupRecycle_;
        const bool partial = result.itemsSkippedLocked || result.itemsSkippedUnsupported || result.errorsCount;
        RecordOperation(L"重复文件", workReport.rootPath,
                        result.cancelled ? L"已取消" : (partial ? L"部分完成" : L"完成"),
                        result.itemsRecycled, 0, result.bytesRecycled);
        pendingDupAfterRecycle_ = std::move(workReport);
        PostMessageW(hwnd_, WM_APP_DUP_RECYCLE_DONE, 0, 0);
    });
}

void MainWindow::PopulateV2SmokeMockData() {
    startupInitialized_ = true;
    startupReport_.startupItems.push_back({StartupChannel::RegistryRun, L"DemoApp", L"C:\\Demo\\app.exe", L"Demo", L"HKCU\\...\\Run", L"DemoApp", false, false, true, false, false});
    startupReport_.doctorItems.push_back({DoctorItemKind::PathDeadOrDuplicate, sysclean::i18n::Text(L"HKCU PATH 死路径"), L"HKCU\\Environment", L"Path", L"D:\\OldSDK\\bin", true, false, false, true});

    securityInitialized_ = true;
    securityReport_.findings.push_back({AuditDimension::InputAndHooks, AuditRisk::Notice, sysclean::i18n::Text(L"全局热键占用"), sysclean::i18n::Text(L"Ctrl+Alt+A 已被占用"), sysclean::i18n::Text(L"常见于截图工具"), L"", L"", false, false, AuditRemediationKind::None});
    securityReport_.findings.push_back({AuditDimension::BrowserAndOsPolicies, AuditRisk::High, L"Chrome", sysclean::i18n::Text(L"Chrome 策略: HomepageLocation"), sysclean::i18n::Text(L"强行锁定主页"), L"HKCU\\SOFTWARE\\Policies\\Google\\Chrome", L"HomepageLocation", true, false, AuditRemediationKind::DeleteRegValue});

    wslInitialized_ = true;
    wslReport_.scannedDistro = L"Ubuntu";
    wslReport_.distros.push_back({L"Ubuntu", L"{demo}", L"D:\\Ubuntu", L"D:\\Ubuntu\\ext4.vhdx", 2, 1000, true, true, 92ULL * 1024 * 1024 * 1024, 1000ULL * 1024 * 1024 * 1024, 41ULL * 1024 * 1024 * 1024, 51ULL * 1024 * 1024 * 1024});
    wslReport_.services.push_back({L"sample-worker.service", L"enabled", true, true, false, 0.0, L"Synthetic background worker", WslUnitScope::User, true, L"demo", 1000, L"/home/demo/.config/systemd/user/sample-worker.service", L"/home/demo/projects/sample/current/worker --example", L"active (running)", true});
    wslReport_.services.push_back({L"motd-news.service", L"enabled", false, true, true, 12000.0, sysclean::i18n::Text(L"WSL 中通常无需启用"), WslUnitScope::System, false, L"", 0, L"/usr/lib/systemd/system/motd-news.service", L"", L"inactive (dead)", false});
    wslReport_.extraBootEntries.push_back(L"[cron:demo] 25 3 * * * /home/demo/bin/cleanup-sample-logs.sh");
    wslReport_.cleanItems.push_back({"wsl_old_ide", sysclean::i18n::Text(L"远程 IDE 旧版本残留"), L"/home/demo/.vscode-server/bin/old", sysclean::i18n::Text(L"非最新活跃版本"), 820ULL * 1024 * 1024, WslCleanKind::RemovePath, true, false});
    dupReport_.duplicateGroups.push_back({50ULL * 1024 * 1024, "", {{L"D:\\a.iso",100,false,false,false},{L"D:\\b.iso",200,false,false,false}},false});

    uninstInitialized_ = true;
    uninstReport_.multiVersionAppCount = 1;
    auto mk = [&](const wchar_t* id, const wchar_t* fam, const wchar_t* name, const wchar_t* pkg, const wchar_t* pub,
                  const wchar_t* ver, const wchar_t* loc, AppSourceKind src, uint64_t bytes, size_t sib, bool single, bool missing) {
        InstalledAppInfo a;
        a.uniqueId = id; a.familyKey = fam; a.displayName = name; a.packageId = pkg; a.publisher = pub;
        a.displayVersion = ver; a.installLocation = loc; a.source = src; a.estimatedBytes = bytes;
        a.siblingVersionCount = sib; a.isSingleFileTarget = single; a.uninstallerMissing = missing;
        a.groupDisplayName = name;
        uninstReport_.apps.push_back(std::move(a));
    };
    mk(L"m1", L"msix:openaicodex_x64", L"ChatGPT (OpenAI.Codex)", L"OpenAI.Codex_26.1218.5643.0_x64__2p2nqsd0c76g0", L"OpenAI", L"26.1218.5643.0",
       L"C:\\Program Files\\WindowsApps\\OpenAI.Codex_26.1218.5643.0_x64__2p2nqsd0c76g0", AppSourceKind::MsixAppx, 280ULL * 1024 * 1024, 2, false, false);
    mk(L"m2", L"msix:openaicodex_x64", L"ChatGPT (OpenAI.Codex)", L"OpenAI.Codex_26.1215.8310.0_x64__2p2nqsd0c76g0", L"OpenAI", L"26.1215.8310.0",
       L"C:\\Program Files\\WindowsApps\\OpenAI.Codex_26.1215.8310.0_x64__2p2nqsd0c76g0", AppSourceKind::MsixAppx, 270ULL * 1024 * 1024, 2, false, false);
    mk(L"m3", L"runner:codex-command-runner", L"Codex Sandbox Runner", L"codex-command-runner", L"OpenAI Codex CLI", L"0.166.0-alpha.5.1",
       L"C:\\Users\\Demo\\.codex\\.sandbox-bin\\codex-command-runner-0.166.0-alpha.5.1.exe", AppSourceKind::OrphanVersion, 8ULL * 1024 * 1024, 2, true, true);
    mk(L"m4", L"runner:codex-command-runner", L"Codex Sandbox Runner", L"codex-command-runner", L"OpenAI Codex CLI", L"0.142.3",
       L"C:\\Users\\Demo\\.codex\\.sandbox-bin\\codex-command-runner-0.142.3.exe", AppSourceKind::OrphanVersion, 4ULL * 1024 * 1024, 2, true, true);
    mk(L"m5", L"cli:@openai/codex", L"@openai/codex", L"@openai/codex", L"npm global", L"0.177.4",
       L"C:\\Users\\Demo\\AppData\\Roaming\\npm\\node_modules\\@openai\\codex", AppSourceKind::CliPackage, 42ULL * 1024 * 1024, 1, false, false);
    uninstReport_.multiVersionAppCount = 2;
    ++uninstReportVersion_;
}

} // namespace sysclean::ui
