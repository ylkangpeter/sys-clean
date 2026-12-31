#include "ui/main_window_internal.hpp"
#include "ui/tool_window.hpp"
#include "ui/pages.hpp"

#include <commctrl.h>
#include <dwmapi.h>

#include <algorithm>

namespace sysclean::ui {

using namespace util;

MainWindow::MainWindow() {
    isAdmin_ = Engine::IsRunningAsAdmin();
    palette_ = DetectSystemDarkMode() ? MakeDarkPalette() : MakeLightPalette();

    std::wstring sysRoot = GetSystemDriveRoot();
    ULARGE_INTEGER avail = {}, total = {};
    if (GetDiskFreeSpaceExW(sysRoot.c_str(), &avail, &total, nullptr)) {
        report_.driveFreeBytes = avail.QuadPart;
        report_.driveTotalBytes = total.QuadPart;
    }
    report_.isAdmin = isAdmin_;
}

MainWindow::~MainWindow() {
    CancelOperation();
    CancelSpaceSnapshot();
    CancelDupScan();
    startupCancel_.store(true);
    uninstCancel_.store(true);
    securityCancel_.store(true);
    wslCancel_.store(true);
    JoinWorker();
    JoinSpaceWorker();
    JoinSpaceInitWorker();
    if (dupWorker_.joinable()) dupWorker_.join();
    if (uninstWorker_.joinable()) uninstWorker_.join();
    if (startupWorker_.joinable()) startupWorker_.join();
    if (securityWorker_.joinable()) securityWorker_.join();
    if (wslWorker_.joinable()) wslWorker_.join();
    if (navIconFont_) { DeleteObject(navIconFont_); navIconFont_ = nullptr; }
    if (navLabelFont_) { DeleteObject(navLabelFont_); navLabelFont_ = nullptr; }
    if (navChevronFont_) { DeleteObject(navChevronFont_); navChevronFont_ = nullptr; }
    DiscardDeviceResources();
    SafeRelease(fmtPage_); SafeRelease(fmtHero_);
    SafeRelease(fmtTitle_);
    SafeRelease(fmtBody_);
    SafeRelease(fmtBodyBold_);
    SafeRelease(fmtCaption_);
    SafeRelease(fmtBadge_);
    SafeRelease(fmtRightBody_);
    SafeRelease(fmtCenterBtn_);
    SafeRelease(fmtMono_);
    SafeRelease(dwriteFactory_);
    SafeRelease(d2dFactory_);
}

bool MainWindow::CreateD2DResources() {
    if (!d2dFactory_) {
        if (FAILED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &d2dFactory_))) {
            return false;
        }
    }
    if (!dwriteFactory_) {
        if (FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory),
                                       reinterpret_cast<IUnknown**>(&dwriteFactory_)))) {
            return false;
        }
        const wchar_t* uiFont = L"Segoe UI Variable Text";
        fmtPage_ = CreateTextFormat(dwriteFactory_, uiFont, 24.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
        fmtHero_ = CreateTextFormat(dwriteFactory_, uiFont, 28.0f, DWRITE_FONT_WEIGHT_BOLD);
        fmtTitle_ = CreateTextFormat(dwriteFactory_, uiFont, 16.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
        fmtBody_ = CreateTextFormat(dwriteFactory_, uiFont, 14.0f, DWRITE_FONT_WEIGHT_NORMAL);
        fmtBodyBold_ = CreateTextFormat(dwriteFactory_, uiFont, 14.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
        fmtCaption_ = CreateTextFormat(dwriteFactory_, uiFont, 13.0f, DWRITE_FONT_WEIGHT_NORMAL);
        fmtBadge_ = CreateTextFormat(dwriteFactory_, uiFont, 13.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_CENTER);
        fmtRightBody_ = CreateTextFormat(dwriteFactory_, uiFont, 13.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_TRAILING);
        fmtCenterBtn_ = CreateTextFormat(dwriteFactory_, uiFont, 14.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_CENTER);
        fmtMono_ = CreateTextFormat(dwriteFactory_, L"Cascadia Mono", 13.0f, DWRITE_FONT_WEIGHT_NORMAL);
    }

    if (!rt_ && hwnd_) {
        RECT rc = {};
        GetClientRect(hwnd_, &rc);
        D2D1_SIZE_U size = D2D1::SizeU(
            std::max<UINT>(1, static_cast<UINT>(rc.right - rc.left)),
            std::max<UINT>(1, static_cast<UINT>(rc.bottom - rc.top)));
        D2D1_RENDER_TARGET_PROPERTIES rtProps = D2D1::RenderTargetProperties(
            D2D1_RENDER_TARGET_TYPE_DEFAULT,
            D2D1::PixelFormat(DXGI_FORMAT_UNKNOWN, D2D1_ALPHA_MODE_PREMULTIPLIED),
            static_cast<float>(dpi_), static_cast<float>(dpi_));
        D2D1_HWND_RENDER_TARGET_PROPERTIES hwndProps = D2D1::HwndRenderTargetProperties(hwnd_, size);

        HRESULT hr = d2dFactory_->CreateHwndRenderTarget(rtProps, hwndProps, &rt_);
        if (FAILED(hr) || !rt_) {
            rtProps.type = D2D1_RENDER_TARGET_TYPE_SOFTWARE;
            hr = d2dFactory_->CreateHwndRenderTarget(rtProps, hwndProps, &rt_);
            if (FAILED(hr) || !rt_) return false;
        }
        rt_->SetAntialiasMode(D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
        rt_->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE);
        HRESULT brushHr = rt_->CreateSolidColorBrush(palette_.textPrimary.ToD2D(), &brush_);
        if (FAILED(brushHr) || !brush_) {
            DiscardDeviceResources();
            return false;
        }
    }
    if (!rt_ || !brush_) {
        DiscardDeviceResources();
        return false;
    }
    return true;
}

void MainWindow::DiscardDeviceResources() {
    SafeRelease(brush_);
    SafeRelease(rt_);
}

void MainWindow::ApplyLanguageUi() {
    using namespace sysclean::i18n;
    if(!hwnd_)return;
    SetWindowTextW(hwnd_,Text(L"SysClean — Windows 原生深度系统清理"));
    // Recreate DirectWrite text formats for the new locale; keep scan records,
    // selection state, roots and operation history intact.
    SafeRelease(fmtPage_); SafeRelease(fmtHero_);SafeRelease(fmtTitle_);
    SafeRelease(fmtBody_);SafeRelease(fmtBodyBold_);SafeRelease(fmtCaption_);
    SafeRelease(fmtBadge_);SafeRelease(fmtRightBody_);SafeRelease(fmtCenterBtn_);SafeRelease(fmtMono_);
    SafeRelease(dwriteFactory_);
    (void)CreateD2DResources();
    for(auto& tool:tools_)if(tool)tool->refreshLanguage();
    // Keep in-flight progress and operation outcomes. Translate only known UI messages.
    for (auto* status : {&statusText_, &uninstStatus_, &startupStatus_, &securityStatus_, &spaceStatusText_})
        *status=Retranslate(*status);
    if (!wslBusy_) SetWslStatus(Retranslate(GetWslStatus()));
    InvalidateCleanerViewCache();
    hoveredHit_=keyboardHit_=-1;
    RedrawWindow(hwnd_,nullptr,nullptr,RDW_INVALIDATE|RDW_ALLCHILDREN);
    InvalidateRect(hwnd_,nullptr,FALSE);
}
void MainWindow::ApplyDwmTheme() {
    if (!hwnd_) return;
    BOOL dark = palette_.isDark ? TRUE : FALSE;
    DwmSetWindowAttribute(hwnd_, kDwmwaUseImmersiveDarkMode, &dark, sizeof(dark));
    int corner = kDwmwcpRound;
    DwmSetWindowAttribute(hwnd_, kDwmwaWindowCornerPreference, &corner, sizeof(corner));
    int backdrop = kDwmsbtMainWindow;
    DwmSetWindowAttribute(hwnd_, kDwmwaSystemBackdropType, &backdrop, sizeof(backdrop));
    COLORREF cap = palette_.headerBg.ToColorRef();
    DwmSetWindowAttribute(hwnd_, kDwmwaCaptionColor, &cap, sizeof(cap));
    COLORREF border = palette_.border.ToColorRef();
    DwmSetWindowAttribute(hwnd_, kDwmwaBorderColor, &border, sizeof(border));
}

void MainWindow::PopulateSmokeMockData() {
    phase_ = AppPhase::Ready;
    hasCleanSummary_ = true;
    lastClean_.bytesFreed = 1480ULL * 1024 * 1024;
    lastClean_.itemsCleaned = 312;
    lastClean_.itemsSkippedLocked = 4;
    lastClean_.registryBackupFile = L"C:\\Users\\Demo\\AppData\\Local\\SysClean\\Backups\\reg_backup_demo.reg";

    report_.rules.clear();
    const wchar_t* sampleRules[static_cast<int>(CategoryId::Count)] = {
        sysclean::i18n::Text(L"用户临时文件 (%TEMP%)"), sysclean::i18n::Text(L"Windows 更新下载缓存"), sysclean::i18n::Text(L"Program Files 卸载空壳残留目录"),
        sysclean::i18n::Text(L"陈旧 MuiCache 与程序兼容性历史记录"), sysclean::i18n::Text(L"桌面与开始菜单无效快捷方式"),
        sysclean::i18n::Text(L"Chromium 内核浏览器纯缓存"), sysclean::i18n::Text(L"包管理器下载缓存")
    };
    uint64_t sampleSizes[static_cast<int>(CategoryId::Count)] = {
        842ULL * 1024 * 1024, 2410ULL * 1024 * 1024, 198ULL * 1024 * 1024,
        0, 8192, 1320ULL * 1024 * 1024, 620ULL * 1024 * 1024
    };
    for (int i = 0; i < static_cast<int>(CategoryId::Count); ++i) {
        RuleResult r;
        r.id = "smoke_" + std::to_string(i);
        r.category = static_cast<CategoryId>(i);
        r.name = sampleRules[i];
        r.description = sysclean::i18n::Text(L"UI 渲染验证样例规则，展示分组表头、搜索过滤、多选空间与进度面板");
        r.risk = (i == 1) ? RiskLevel::DeepSystem : ((i == 2 || i == 4) ? RiskLevel::Moderate : RiskLevel::Safe);
        r.expanded = (i == 0);
        CleanItem it;
        it.path = (i == 3) ? L"HKCU\\Software\\Classes\\Local Settings\\MuiCache" : L"C:\\Users\\Demo\\AppData\\Local\\Temp\\old_cache.tmp";
        it.detail = sysclean::i18n::Text(L"示例详情 · 超过安全时限未修改");
        it.sizeBytes = sampleSizes[i];
        it.actionKind = (i == 3) ? ItemActionKind::DeleteRegistryValue : ItemActionKind::RemoveFile;
        it.selected = (r.risk == RiskLevel::Safe);
        r.items.push_back(std::move(it));
        report_.rules.push_back(std::move(r));
    }
    InvalidateCleanerViewCache();
    statusText_ = sysclean::i18n::Text(L"UI 冒烟测试模式 · 正在验证全部视图与浅色/深色主题渲染");
}

int MainWindow::Run(HINSTANCE hInstance, int nCmdShow, bool smokeTest) {
    ComGuard apartment;
    hInstance_ = hInstance;
    smokeTest_ = smokeTest;

    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

    INITCOMMONCONTROLSEX icc = {sizeof(icc), ICC_STANDARD_CLASSES | ICC_WIN95_CLASSES};
    InitCommonControlsEx(&icc);

    const wchar_t* kClassName = L"SysCleanFluentMainWindow";
    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW | CS_DBLCLKS;
    wc.lpfnWndProc = WndProcStatic;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = kClassName;
    wc.hIcon = LoadIconW(hInstance, MAKEINTRESOURCEW(101));
    wc.hIconSm = static_cast<HICON>(LoadImageW(hInstance, MAKEINTRESOURCEW(101), IMAGE_ICON,
        GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_SHARED));
    RegisterClassExW(&wc);

    HDC screenDc = GetDC(nullptr);
    dpi_ = screenDc ? static_cast<UINT>(GetDeviceCaps(screenDc, LOGPIXELSX)) : 96;
    if (screenDc) ReleaseDC(nullptr, screenDc);

    float scale = static_cast<float>(dpi_) / 96.0f;
    RECT window{0,0,LONG(1280*scale),LONG(800*scale)}, work{};
    AdjustWindowRectExForDpi(&window,WS_OVERLAPPEDWINDOW,FALSE,0,dpi_);
    SystemParametersInfoW(SPI_GETWORKAREA,0,&work,0);
    int winW=std::min(window.right-window.left,work.right-work.left);
    int winH=std::min(window.bottom-window.top,work.bottom-work.top);
    int sx = (GetSystemMetrics(SM_CXSCREEN) - winW) / 2;
    int sy = (GetSystemMetrics(SM_CYSCREEN) - winH) / 2;

    hwnd_ = CreateWindowExW(
        0, kClassName,
        sysclean::i18n::Text(L"SysClean — Windows 原生深度系统清理"),
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
        std::max(0, sx), std::max(0, sy), winW, winH,
        nullptr, nullptr, hInstance, this);
    if (!hwnd_) return 1;

    ApplyDwmTheme();

    if (!CreateD2DResources()) {
        DestroyWindow(hwnd_);
        return 2;
    }

    bool allSmokeOk = wc.hIcon && wc.hIconSm;
    if (smokeTest_) {
        PopulateSmokeMockData();
        ShowWindow(hwnd_, SW_SHOWNOACTIVATE);
        UpdateWindow(hwnd_);

        auto paintCheck = [&]() {
            OnPaint();
            if (!smokeRenderOk_) allSmokeOk = false;
        };

        // 1. Scanning 7-category live progress board
        phase_ = AppPhase::Scanning;
        {
            std::lock_guard<std::mutex> lk(progressMutex_);
            progress_ = {};
            progress_.phase = sysclean::i18n::Text(L"正在搜索: 安装残留与孤立配置");
            progress_.currentTarget = L"C:\\Users\\Demo\\AppData\\Roaming";
            progress_.progress01 = 0.43;
            progress_.processedCount = 2;
            progress_.totalCount = 7;
            progress_.liveBytes = 4200ULL * 1024 * 1024;
            progress_.activeCategory = 2;
            progress_.categoryState[0] = 2; progress_.categoryBytes[0] = 900ULL * 1024 * 1024; progress_.categoryItems[0] = 124;
            progress_.categoryState[1] = 2; progress_.categoryBytes[1] = 3300ULL * 1024 * 1024; progress_.categoryItems[1] = 42;
            progress_.categoryState[2] = 1;
        }
        palette_ = MakeDarkPalette(); ApplyDwmTheme(); paintCheck();
        palette_ = MakeLightPalette(); ApplyDwmTheme(); paintCheck();

        // 2. Cleaning live progress card
        phase_ = AppPhase::Cleaning;
        {
            std::lock_guard<std::mutex> lk(progressMutex_);
            progress_ = {};
            progress_.phase = sysclean::i18n::Text(L"正在清理: 用户临时文件 (%TEMP%)");
            progress_.currentTarget = L"C:\\Users\\Demo\\AppData\\Local\\Temp\\bundle.tmp";
            progress_.progress01 = 0.68;
            progress_.processedCount = 1420;
            progress_.totalCount = 2088;
            progress_.liveBytes = 1980ULL * 1024 * 1024;
        }
        palette_ = MakeDarkPalette(); ApplyDwmTheme(); paintCheck();
        palette_ = MakeLightPalette(); ApplyDwmTheme(); paintCheck();

        // 3. Ready grouped list + summary banner + search query active & cleared
        phase_ = AppPhase::Ready;
        searchFocused_ = true;
        searchQuery_ = L"tmp";
        palette_ = MakeDarkPalette(); ApplyDwmTheme(); paintCheck();
        searchQuery_.clear();
        palette_ = MakeLightPalette(); ApplyDwmTheme(); paintCheck();

        // 4. Space Diff tab + Duplicate Hunter sub-mode in Dark & Light
        PopulateSpaceSmokeMockData();
        activeTab_ = AppTab::SpaceDiff;
        spaceSubMode_ = SpaceSubMode::SnapshotDiff;
        palette_ = MakeDarkPalette(); ApplyDwmTheme(); paintCheck();
        palette_ = MakeLightPalette(); ApplyDwmTheme(); paintCheck();
        auto hasHit = [&](HitKind kind) {
            return std::any_of(hits_.begin(), hits_.end(), [kind](const auto& hit) { return hit.kind == kind; });
        };
        if (!hasHit(HitKind::OpenMap) || !hasHit(HitKind::OpenGrowth)) allSmokeOk = false;
        HandleHitClick({{}, HitKind::SpaceSubDup});
        palette_ = MakeDarkPalette(); ApplyDwmTheme(); paintCheck();
        if (spaceSubMode_ != SpaceSubMode::DupHunter || hasHit(HitKind::OpenMap) ||
            hasHit(HitKind::OpenGrowth) || !hasHit(HitKind::OpenSettings) ||
            !hasHit(HitKind::OpenHistory) || !hasHit(HitKind::LanguageMenu)) allSmokeOk = false;
        HandleHitClick({{}, HitKind::SpaceSubSnapshot});

        // 5. Tabs 3, 4, 5, 6 in Dark & Light
        PopulateV2SmokeMockData();
        // Exercise completion remapping and stale/busy click guards without invoking WSL.
        {
            const auto mock = wslReport_;
            WslDistroInfo other = mock.distros.front();
            other.name = L"Other";
            pendingWsl_ = mock;
            pendingWsl_.distros.insert(pendingWsl_.distros.begin(), other);
            selectedWslDistroIdx_ = 0;
            WndProc(hwnd_, WM_APP_WSL_DONE, 0, 0);
            if (selectedWslDistroIdx_ != 1) allSmokeOk = false;
            wslBusy_ = true;
            HandleWslClick({{}, HitKind::WslSelectDistro, 0, -1});
            HandleWslClick({{}, HitKind::WslToggleCleanItem, 0, -1});
            if (selectedWslDistroIdx_ != 1 || wslReport_.cleanItems[0].selected != mock.cleanItems[0].selected) allSmokeOk = false;
            wslBusy_ = false;
            pendingWsl_ = mock;
            pendingWsl_.distros = {other};
            WndProc(hwnd_, WM_APP_WSL_DONE, 0, 0);
            if (selectedWslDistroIdx_ != -1) allSmokeOk = false;
            HandleWslClick({{}, HitKind::WslSaveConf, -1, -1});
            HandleWslClick({{}, HitKind::WslToggleService, 0, -1});
            HandleWslClick({{}, HitKind::WslRunClean, -1, -1});
            if (wslBusy_) allSmokeOk = false;
            wslReport_ = mock;
            selectedWslDistroIdx_ = 0;
        }
        activeTab_ = AppTab::Uninstaller;
        palette_ = MakeDarkPalette(); ApplyDwmTheme(); paintCheck();
        palette_ = MakeLightPalette(); ApplyDwmTheme(); paintCheck();

        activeTab_ = AppTab::StartupMgr;
        palette_ = MakeDarkPalette(); ApplyDwmTheme(); paintCheck();
        startupSub_ = StartupSubMode::RegistryDoctor;
        palette_ = MakeLightPalette(); ApplyDwmTheme(); paintCheck();

        activeTab_ = AppTab::SecurityAudit;
        palette_ = MakeDarkPalette(); ApplyDwmTheme(); paintCheck();
        securitySub_ = SecuritySubMode::BrowserOsPolicies;
        palette_ = MakeLightPalette(); ApplyDwmTheme(); paintCheck();

        activeTab_ = AppTab::WslMgr;
        wslSub_ = WslSubMode::Params;
        palette_ = MakeDarkPalette(); ApplyDwmTheme(); paintCheck();
        wslSub_ = WslSubMode::Services;
        palette_ = MakeLightPalette(); ApplyDwmTheme(); paintCheck();
        wslSub_ = WslSubMode::CleanupCompact;
        palette_ = MakeDarkPalette(); ApplyDwmTheme(); paintCheck();

        // Exercise the content viewport at each documented client size, including
        // the compact navigation. Use only the synthetic reports populated above.
        const auto original=rt_->GetPixelSize();
        const auto originalDpi=dpi_;
        for(UINT testDpi:{96u,120u,144u,192u}) {
        dpi_=testDpi;
        rt_->SetDpi(float(testDpi),float(testDpi));
        for(SIZE dip:{SIZE{960,600},SIZE{1280,800},SIZE{1600,900}}) {
            rt_->Resize({UINT(MulDiv(dip.cx,dpi_,96)),UINT(MulDiv(dip.cy,dpi_,96))});
            for(auto tab:{AppTab::Cleaner,AppTab::SpaceDiff,AppTab::Uninstaller,AppTab::StartupMgr,AppTab::SecurityAudit,AppTab::WslMgr}) {
                activeTab_=tab;paintCheck();
                if(NavWidth()!=(dip.cx>=1200?208.f:64.f) || !hasHit(HitKind::LanguageMenu)) allSmokeOk=false;
                if(tab==AppTab::Cleaner){
                    phase_=AppPhase::Idle;paintCheck();
                    if(!hasHit(HitKind::RescanButton)||hasHit(HitKind::SearchBox))allSmokeOk=false;
                    phase_=AppPhase::Ready;
                }
                if(tab==AppTab::SpaceDiff){
                    spaceSubMode_=SpaceSubMode::DupHunter;paintCheck();
                    if(dupReport_.metadataOnly && (hasHit(HitKind::DupToggleItem)||hasHit(HitKind::DupCleanSelected)))allSmokeOk=false;
                    spaceSubMode_=SpaceSubMode::SnapshotDiff;
                    for (int mode : {1,2,0}) {
                        spaceViewMode_=mode;
                        paintCheck();
                    }
                }
            }
        }
        }
        dpi_=originalDpi;rt_->SetDpi(float(dpi_),float(dpi_));
        rt_->Resize(original);
        activeTab_=AppTab::Cleaner;
        phase_=AppPhase::Ready;
        searchFocused_=false;
        if(!report_.rules.empty() && !report_.rules.front().items.empty()) {
            auto& rule=report_.rules.front();
            auto saved=std::move(rule.items);
            rule.items.assign(100000,saved.front());
            InvalidateCleanerViewCache();
            rule.expanded=true;
            scrollOffset_=99000*kRuleItemHeight;
            paintCheck();
            if(hits_.size()>500)allSmokeOk=false;
            rule.items=std::move(saved);
            InvalidateCleanerViewCache();
            scrollOffset_=0;
        }
        // Reopening an embedded page must reuse its controls and preserve input.
        for(auto kind:{HitKind::OpenDev,HitKind::OpenMigration,HitKind::OpenSettings,HitKind::OpenHistory}) {
            OpenPage(kind);paintCheck();
            if(toolIndex_<0){allSmokeOk=false;continue;}
            auto& page=tools_[toolIndex_];
            auto child=page->hwnd;
            if(!IsChild(hwnd_,child) || !GetWindow(child,GW_CHILD))allSmokeOk=false;
            for(SIZE size:{SIZE{896,528},SIZE{1072,728},SIZE{1392,828}}){
                page->place({0,0,MulDiv(size.cx,dpi_,96),MulDiv(size.cy,dpi_,96)},true);
                page->refreshLanguage();
            }
            HandleHitClick({{},HitKind::NavToggle});
            HandleHitClick({{},HitKind::SwitchTabCleaner});
            if(IsWindowVisible(child))allSmokeOk=false;
            OpenPage(kind);
            if(toolIndex_<0 || tools_[toolIndex_]->hwnd!=child)allSmokeOk=false;
            HandleHitClick({{},HitKind::SwitchTabCleaner});
        }
        navOverride_=-1;
        paintCheck();
        for(bool dark:{false,true}){
            ShowSettings(hwnd_,dark,true);
            ShowDevelopment(hwnd_,dark,true);
            ShowHistory(hwnd_,dark,true);
            ShowMigration(hwnd_,dark,true);
            ShowVisual(hwnd_,dark,true,L"",false);
            ShowVisual(hwnd_,dark,true,L"",true);
        }
        smokeRenderOk_ = allSmokeOk;
        SetTimer(hwnd_, kTimerSmoke, 250, nullptr);
    } else {
        SetTimer(hwnd_, kTimerCaret, 530, nullptr);
        ShowWindow(hwnd_, nCmdShow);
        UpdateWindow(hwnd_);
    }

    MSG msg = {};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if(msg.message==WM_KEYDOWN && msg.hwnd!=hwnd_) {
            auto it=std::find(navButtons_.begin(),navButtons_.end(),msg.hwnd);
            if(it!=navButtons_.end()) {
                if(msg.wParam==VK_RETURN){SendMessageW(msg.hwnd,BM_CLICK,0,0);continue;}
                if(msg.wParam=='F' && GetKeyState(VK_CONTROL)<0 && toolIndex_<0){
                    SetFocus(hwnd_);OnKeyDown('F');continue;
                }
                if(msg.wParam==VK_DOWN || msg.wParam==VK_UP || msg.wParam==VK_TAB) {
                    int n=int(it-navButtons_.begin())+((msg.wParam==VK_UP || (msg.wParam==VK_TAB && GetKeyState(VK_SHIFT)<0))?-1:1);
                    if(n<0 || n>=int(navButtons_.size())) {
                        if(toolIndex_>=0) SetFocus(GetNextDlgTabItem(tools_[toolIndex_]->hwnd,nullptr,FALSE));
                        else {SetFocus(hwnd_);OnKeyDown(VK_TAB);}
                    } else {
                        if(!IsWindowVisible(navButtons_[n])) {
                            navScroll_=n>int(it-navButtons_.begin())?navMax_:0;
                            InvalidateRect(hwnd_,nullptr,FALSE);UpdateWindow(hwnd_);
                        }
                        SetFocus(navButtons_[n]);
                    }
                    continue;
                }
            } else if(toolIndex_>=0 && IsChild(tools_[toolIndex_]->hwnd,msg.hwnd)) {
                if(msg.wParam==VK_F6){SetFocus(navButtons_[0]);continue;}
                if(IsDialogMessageW(tools_[toolIndex_]->hwnd,&msg))continue;
            }
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    if (smokeTest_) {
        return smokeRenderOk_ && allSmokeOk && ToolWindow::smokeOk ? 0 : 3;
    }
    return static_cast<int>(msg.wParam);
}

LRESULT CALLBACK MainWindow::WndProcStatic(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    MainWindow* self = nullptr;
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        self = static_cast<MainWindow*>(cs->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        self->hwnd_ = hwnd;
    } else {
        self = reinterpret_cast<MainWindow*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    }
    if (self) return self->WndProc(hwnd, msg, wParam, lParam);
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace sysclean::ui
