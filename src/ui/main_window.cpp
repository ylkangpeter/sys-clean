#include "ui/i18n.hpp"
#include <windows.h>
#include <wincodec.h>
#include "ui/tool_window.hpp"
#include "ui/pages.hpp"
#include "engine/history.hpp"
#include "engine/visual.hpp"
#include "ui/main_window.hpp"
#include "engine/win_utils.hpp"

#include <commctrl.h>
#include <dwmapi.h>
#include <shellapi.h>
#include <windowsx.h>

#include <algorithm>
#include <cmath>
#include <cstdio>

namespace sysclean::ui {

using namespace util;

namespace {

constexpr UINT WM_APP_SCAN_DONE = WM_APP + 101;
constexpr UINT WM_APP_CLEAN_DONE = WM_APP + 102;
constexpr UINT WM_APP_SPACE_DONE = WM_APP + 103;
constexpr UINT WM_APP_DUP_DONE = WM_APP + 104;
constexpr UINT WM_APP_STARTUP_DONE = WM_APP + 105;
constexpr UINT WM_APP_SECURITY_DONE = WM_APP + 106;
constexpr UINT WM_APP_WSL_DONE = WM_APP + 107;
constexpr UINT WM_APP_UNINST_SCAN_DONE = WM_APP + 108;
constexpr UINT WM_APP_UNINST_ACTION_DONE = WM_APP + 109;
constexpr UINT_PTR kTimerAnim = 1;
constexpr UINT_PTR kTimerSmoke = 2;
constexpr UINT_PTR kTimerCaret = 3;

constexpr DWORD kDwmwaUseImmersiveDarkMode = 20;
constexpr DWORD kDwmwaWindowCornerPreference = 33;
constexpr DWORD kDwmwaBorderColor = 34;
constexpr DWORD kDwmwaCaptionColor = 35;
constexpr DWORD kDwmwaSystemBackdropType = 38;
constexpr int kDwmwcpRound = 2;
constexpr int kDwmsbtMainWindow = 2;

template <typename T>
void SafeRelease(T*& ptr) {
    if (ptr) {
        ptr->Release();
        ptr = nullptr;
    }
}

bool PointInRectF(float x, float y, const D2D1_RECT_F& r) {
    return x >= r.left && x <= r.right && y >= r.top && y <= r.bottom;
}

bool ContainsLower(std::wstring_view haystack, std::wstring_view needleLower) {
    if (needleLower.empty()) return true;
    return ToLower(haystack).find(needleLower) != std::wstring::npos;
}

IDWriteTextFormat* CreateTextFormat(
    IDWriteFactory* factory,
    const wchar_t* fontFamily,
    float size,
    DWRITE_FONT_WEIGHT weight,
    DWRITE_TEXT_ALIGNMENT hAlign = DWRITE_TEXT_ALIGNMENT_LEADING,
    DWRITE_PARAGRAPH_ALIGNMENT vAlign = DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
    bool ellipsis = true) {
    IDWriteTextFormat* fmt = nullptr;
    HRESULT hr = factory->CreateTextFormat(
        fontFamily, nullptr, weight, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
        size, sysclean::i18n::LocaleName(), &fmt);
    if (FAILED(hr) || !fmt) {
        factory->CreateTextFormat(
            L"Microsoft YaHei UI", nullptr, weight, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
            size, sysclean::i18n::LocaleName(), &fmt);
    }
    if (fmt) {
        fmt->SetTextAlignment(hAlign);
        fmt->SetParagraphAlignment(vAlign);
        fmt->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
        if (ellipsis) {
            DWRITE_TRIMMING trim = {};
            trim.granularity = DWRITE_TRIMMING_GRANULARITY_CHARACTER;
            IDWriteInlineObject* sign = nullptr;
            if (SUCCEEDED(factory->CreateEllipsisTrimmingSign(fmt, &sign)) && sign) {
                fmt->SetTrimming(&trim, sign);
                sign->Release();
            }
        }
    }
    return fmt;
}

std::wstring FormatRuleSummary(const RuleResult& r) {
    size_t sel = r.SelectedCount();
    size_t tot = r.items.size();
    uint64_t totalBytes = r.TotalBytes();
    if (totalBytes > 0) {
        return sysclean::i18n::Text(L"已选 ") + FormatBytes(r.SelectedBytes()) + L" · " + FormatCount(sel) + L"/" + FormatCount(tot) + sysclean::i18n::Text(L" 项");
    }
    return sysclean::i18n::Text(L"已选 ") + FormatCount(sel) + L" / " + FormatCount(tot) + sysclean::i18n::Text(L" 项");
}

} // namespace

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
    if (dupWorker_.joinable()) dupWorker_.join();
    if (uninstWorker_.joinable()) uninstWorker_.join();
    if (startupWorker_.joinable()) startupWorker_.join();
    if (securityWorker_.joinable()) securityWorker_.join();
    if (wslWorker_.joinable()) wslWorker_.join();
    DiscardDeviceResources();
    SafeRelease(fmtLogo_);
    SafeRelease(fmtHero_);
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
        fmtLogo_ = CreateTextFormat(dwriteFactory_, uiFont, 20.0f, DWRITE_FONT_WEIGHT_BOLD);
        fmtHero_ = CreateTextFormat(dwriteFactory_, uiFont, 26.0f, DWRITE_FONT_WEIGHT_BOLD);
        fmtTitle_ = CreateTextFormat(dwriteFactory_, uiFont, 15.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
        fmtBody_ = CreateTextFormat(dwriteFactory_, uiFont, 13.0f, DWRITE_FONT_WEIGHT_NORMAL);
        fmtBodyBold_ = CreateTextFormat(dwriteFactory_, uiFont, 13.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
        fmtCaption_ = CreateTextFormat(dwriteFactory_, uiFont, 11.5f, DWRITE_FONT_WEIGHT_NORMAL);
        fmtBadge_ = CreateTextFormat(dwriteFactory_, uiFont, 10.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_CENTER);
        fmtRightBody_ = CreateTextFormat(dwriteFactory_, uiFont, 13.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_TRAILING);
        fmtCenterBtn_ = CreateTextFormat(dwriteFactory_, uiFont, 13.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_TEXT_ALIGNMENT_CENTER);
        fmtMono_ = CreateTextFormat(dwriteFactory_, L"Cascadia Mono", 11.5f, DWRITE_FONT_WEIGHT_NORMAL);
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
        IWICImagingFactory* factory = nullptr;
        IWICBitmap* bitmap = nullptr;
        IWICBitmapSource* pixels = nullptr;
        HICON icon = static_cast<HICON>(LoadImageW(hInstance_, MAKEINTRESOURCEW(101),
                                                   IMAGE_ICON, 128, 128, LR_SHARED));
        if (icon && SUCCEEDED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER,
                                               IID_PPV_ARGS(&factory))) &&
            SUCCEEDED(factory->CreateBitmapFromHICON(icon, &bitmap)) &&
            SUCCEEDED(WICConvertBitmapSource(GUID_WICPixelFormat32bppPBGRA, bitmap, &pixels))) {
            rt_->CreateBitmapFromWicBitmap(pixels, nullptr, &logo_);
        }
        SafeRelease(pixels);
        SafeRelease(bitmap);
        SafeRelease(factory);
    }
    if (!rt_ || !brush_) {
        DiscardDeviceResources();
        return false;
    }
    return true;
}

void MainWindow::DiscardDeviceResources() {
    SafeRelease(logo_);
    SafeRelease(brush_);
    SafeRelease(rt_);
}

void MainWindow::ApplyLanguageUi() {
    using namespace sysclean::i18n;
    if(!hwnd_)return;
    SetWindowTextW(hwnd_,Text(L"SysClean — Windows 原生深度系统清理"));
    // Recreate DirectWrite text formats for the new locale; keep scan records,
    // selection state, roots and operation history intact.
    SafeRelease(fmtLogo_);SafeRelease(fmtHero_);SafeRelease(fmtTitle_);
    SafeRelease(fmtBody_);SafeRelease(fmtBodyBold_);SafeRelease(fmtCaption_);
    SafeRelease(fmtBadge_);SafeRelease(fmtRightBody_);SafeRelease(fmtCenterBtn_);SafeRelease(fmtMono_);
    SafeRelease(dwriteFactory_);
    (void)CreateD2DResources();
    statusText_=Text(L"语言已切换；扫描结果保留。");
    uninstStatus_=startupStatus_=securityStatus_=statusText_;
    SetWslStatus(statusText_);
    spaceStatusText_=statusText_;
    hoveredHit_=-1;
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
    wc.style = CS_HREDRAW | CS_VREDRAW;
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
    int winW = static_cast<int>(1140.0f * scale);
    int winH = static_cast<int>(740.0f * scale);
    int sx = (GetSystemMetrics(SM_CXSCREEN) - winW) / 2;
    int sy = (GetSystemMetrics(SM_CYSCREEN) - winH) / 2;

    hwnd_ = CreateWindowExW(
        0, kClassName,
        sysclean::i18n::Text(L"SysClean — Windows 原生深度系统清理"),
        WS_OVERLAPPEDWINDOW,
        std::max(0, sx), std::max(0, sy), winW, winH,
        nullptr, nullptr, hInstance, this);
    if (!hwnd_) return 1;

    ApplyDwmTheme();

    if (!CreateD2DResources()) {
        DestroyWindow(hwnd_);
        return 2;
    }

    bool allSmokeOk = wc.hIcon && wc.hIconSm && logo_;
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
        spaceSubMode_ = SpaceSubMode::DupHunter;
        palette_ = MakeDarkPalette(); ApplyDwmTheme(); paintCheck();
        spaceSubMode_ = SpaceSubMode::SnapshotDiff;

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

        navOpen_=true;paintCheck();navOpen_=false;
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

LRESULT MainWindow::WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_GETMINMAXINFO: {
            auto* mmi = reinterpret_cast<MINMAXINFO*>(lParam);
            float s = static_cast<float>(dpi_) / 96.0f;
            mmi->ptMinTrackSize.x = static_cast<LONG>(960.0f * s);
            mmi->ptMinTrackSize.y = static_cast<LONG>(600.0f * s);
            return 0;
        }
        case WM_SETTINGCHANGE:
            if(!TaskRunning() && sysclean::i18n::RefreshSystemLanguage()) ApplyLanguageUi();
            break;
        case WM_SIZE:
            OnResize(LOWORD(lParam), HIWORD(lParam));
            return 0;
        case WM_DPICHANGED: {
            dpi_ = HIWORD(wParam);
            if (rt_) rt_->SetDpi(static_cast<float>(dpi_), static_cast<float>(dpi_));
            auto* rect = reinterpret_cast<RECT*>(lParam);
            SetWindowPos(hwnd, nullptr, rect->left, rect->top,
                         rect->right - rect->left, rect->bottom - rect->top,
                         SWP_NOZORDER | SWP_NOACTIVATE);
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        case WM_ERASEBKGND:
            return 1;
        case WM_SETCURSOR:
            if (LOWORD(lParam) == HTCLIENT) {
                if (hoveredHit_ >= 0 && hoveredHit_ < static_cast<int>(hits_.size()) &&
                    hits_[hoveredHit_].kind == HitKind::SearchBox) {
                    SetCursor(LoadCursorW(nullptr, IDC_IBEAM));
                } else {
                    SetCursor(LoadCursorW(nullptr, hoveredHit_ >= 0 ? IDC_HAND : IDC_ARROW));
                }
                return TRUE;
            }
            break;
        case WM_PAINT: {
            PAINTSTRUCT ps = {};
            BeginPaint(hwnd, &ps);
            OnPaint();
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_MOUSEMOVE: {
            float scale = 96.0f / static_cast<float>(dpi_);
            OnMouseMove(static_cast<float>(GET_X_LPARAM(lParam)) * scale,
                        static_cast<float>(GET_Y_LPARAM(lParam)) * scale);
            return 0;
        }
        case WM_RBUTTONUP:{
            float scale=96.f/dpi_;
            ShowProtectionMenu(GET_X_LPARAM(lParam)*scale,GET_Y_LPARAM(lParam)*scale);
            return 0;
        }
        case WM_MOUSELEAVE:
            OnMouseLeave();
            return 0;
        case WM_LBUTTONDOWN: {
            float scale = 96.0f / static_cast<float>(dpi_);
            OnLButtonDown(static_cast<float>(GET_X_LPARAM(lParam)) * scale,
                          static_cast<float>(GET_Y_LPARAM(lParam)) * scale);
            return 0;
        }
        case WM_MOUSEWHEEL:
            OnMouseWheel(GET_WHEEL_DELTA_WPARAM(wParam));
            return 0;
        case WM_KEYDOWN:
            OnKeyDown(wParam);
            return 0;
        case WM_CHAR:
            OnChar(wParam);
            return 0;
        case WM_TIMER:
            if (wParam == kTimerAnim) {
                animPhase_ += 0.06f;
                InvalidateRect(hwnd, nullptr, FALSE);
            } else if (wParam == kTimerCaret) {
                if (searchFocused_) {
                    caretVisible_ = !caretVisible_;
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
            } else if (wParam == kTimerSmoke) {
                KillTimer(hwnd, kTimerSmoke);
                PostMessageW(hwnd, WM_CLOSE, 0, 0);
            }
            return 0;
        case WM_APP_SCAN_DONE: {
            JoinWorker();
            report_ = std::move(pendingScan_);
            phase_ = AppPhase::Ready;
            if (!TaskRunning()) KillTimer(hwnd, kTimerAnim);
            hasCleanSummary_ = false;
            scrollOffset_ = 0.0f;
            lastClickedRule_ = -1;
            lastClickedItem_ = -1;
            wchar_t buf[180] = {};
            swprintf(buf, 180, sysclean::i18n::Text(L"搜索完成 · 用时 %.2f 秒 · 共发现 %s (%s 项) · 可使用搜索框筛选并多选清理"),
                     report_.durationSeconds,
                     FormatBytes(report_.TotalDiscoveredBytes()).c_str(),
                     FormatCount(report_.TotalDiscoveredItems()).c_str());
            statusText_ = buf;
            if(report_.itemsSkippedProtected)statusText_+=sysclean::i18n::Text(L" · 白名单保护 ")+FormatCount(report_.itemsSkippedProtected)+sysclean::i18n::Text(L" 项");
            if(!report_.protectionError.empty())statusText_=sysclean::i18n::Text(L"白名单读取失败：")+report_.protectionError;
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        case WM_APP_CLEAN_DONE: {
            JoinWorker();
            report_ = std::move(pendingCleanedReport_);
            lastClean_ = std::move(pendingClean_);
            PruneCleanedItems();
            hasCleanSummary_ = true;
            phase_ = report_.rules.empty() ? AppPhase::Done : AppPhase::Ready;
            if (!TaskRunning()) KillTimer(hwnd, kTimerAnim);
            scrollOffset_ = 0.0f;
            lastClickedRule_ = -1;
            lastClickedItem_ = -1;

            std::wstring sysRoot = GetSystemDriveRoot();
            ULARGE_INTEGER avail = {}, total = {};
            if (GetDiskFreeSpaceExW(sysRoot.c_str(), &avail, &total, nullptr)) {
                report_.driveFreeBytes = avail.QuadPart;
                report_.driveTotalBytes = total.QuadPart;
            }
            bool hasIssues = (lastClean_.errorsCount > 0 ||
                              lastClean_.itemsSkippedLocked > 0 ||
                              lastClean_.itemsSkippedUnsupported > 0);
            std::wstring st = lastClean_.cancelled
                                  ? sysclean::i18n::Text(L"清理已取消")
                                  : (hasIssues ? sysclean::i18n::Text(L"清理部分完成") : sysclean::i18n::Text(L"清理完成"));
            if (lastClean_.bytesFreed > 0 || lastClean_.itemsCleaned > 0) {
                st += sysclean::i18n::Text(L" · 释放 ") + FormatBytes(lastClean_.bytesFreed) +
                      L" (" + FormatCount(lastClean_.itemsCleaned) + sysclean::i18n::Text(L" 项)");
            }
            if (lastClean_.bytesRecycled > 0 || lastClean_.itemsRecycled > 0) {
                st += sysclean::i18n::Text(L" · 移入回收站 ") + FormatBytes(lastClean_.bytesRecycled) +
                      L" (" + FormatCount(lastClean_.itemsRecycled) + sysclean::i18n::Text(L" 项)");
            }
            if(lastClean_.itemsSkippedProtected)st+=sysclean::i18n::Text(L" · 保护 ")+FormatCount(lastClean_.itemsSkippedProtected)+sysclean::i18n::Text(L" 项");
            if (lastClean_.itemsSkippedLocked > 0) {
                st += sysclean::i18n::Text(L" · 跳过占用 ") + FormatCount(lastClean_.itemsSkippedLocked) + sysclean::i18n::Text(L" 项");
            }
            if (lastClean_.itemsSkippedUnsupported > 0) {
                st += sysclean::i18n::Text(L" · 不支持/超长路径 ") + FormatCount(lastClean_.itemsSkippedUnsupported) + sysclean::i18n::Text(L" 项");
            }
            if (lastClean_.errorsCount > 0) {
                st += sysclean::i18n::Text(L" · 错误 ") + FormatCount(lastClean_.errorsCount) + sysclean::i18n::Text(L" 项");
            }
            st += sysclean::i18n::Text(L" · 剩余待选 ") + FormatCount(report_.TotalDiscoveredItems()) + sysclean::i18n::Text(L" 项");
            statusText_ = std::move(st);
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        case WM_APP_SPACE_DONE: {
            JoinSpaceWorker();
            spaceScanning_ = false;
            if (!TaskRunning()) KillTimer(hwnd, kTimerAnim);
            if (!pendingSnapError_.empty()) {
                spaceStatusText_ = sysclean::i18n::Text(L"快照失败: ") + pendingSnapError_;
                pendingSnapError_.clear();
            } else if (!pendingSnap_.nodes.empty()) {
                currentSnap_ = std::move(pendingSnap_);baselineSnapIndex_=-1;
                RefreshSnapshotList();
                spaceStatusText_.clear();
                RecomputeSpaceDiff();
                if(spaceStatusText_.empty()) spaceStatusText_ = sysclean::i18n::Text(L"快照已保存: ") + FormatBytes(currentSnap_.nodes[0].totalBytes) +
                                   sysclean::i18n::Text(L" · 共 ") + FormatCount(currentSnap_.nodes[0].totalFiles) + sysclean::i18n::Text(L" 个文件");
            }
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        case WM_APP_DUP_DONE: {
            if (dupWorker_.joinable()) dupWorker_.join();
            dupScanning_ = false;
            if (!TaskRunning()) KillTimer(hwnd, kTimerAnim);
            dupReport_ = std::move(pendingDup_);
            dupScrollOffset_ = 0.0f;
            const auto& d=dupReport_;
            for(auto& g:dupReport_.duplicateGroups)for(auto& f:g.files)f.selected=false;
            spaceStatusText_=std::wstring(sysclean::i18n::Text(d.cancelled?L"扫描已取消":d.complete?L"扫描完成":L"扫描不完整（只读）"))+
                L" · "+sysclean::i18n::Text(d.metadataOnly?L"同大小候选组: ":L"已验证重复组: ")+std::to_wstring(d.duplicateGroups.size())+
                L" · "+sysclean::i18n::Text(L"权限拒绝: ")+std::to_wstring(d.permissionErrors)+
                L" · "+sysclean::i18n::Text(L"读取内容文件数: ")+std::to_wstring(d.contentFilesRead);
            if(!d.errorMessage.empty())spaceStatusText_+=L" · "+sysclean::i18n::Diagnostic(d.errorMessage);
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        case WM_APP_UNINST_SCAN_DONE:
            OnUninstScanDone();
            return 0;
        case WM_APP_UNINST_ACTION_DONE:
            OnUninstActionDone();
            return 0;
        case WM_APP_STARTUP_DONE: {
            if (startupWorker_.joinable()) startupWorker_.join();
            startupScanning_ = false;
            startupReport_ = std::move(pendingStartup_);
            startupStatus_ = sysclean::i18n::Text(L"扫描完成 · 自启 ") + std::to_wstring(startupReport_.startupItems.size()) +
                               sysclean::i18n::Text(L" 项 · 异常 ") + std::to_wstring(startupReport_.doctorItems.size()) +
                               sysclean::i18n::Text(L" 项");
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        case WM_APP_SECURITY_DONE: {
            if (securityWorker_.joinable()) securityWorker_.join();
            securityScanning_ = false;
            securityReport_ = std::move(pendingSecurity_);
            securityStatus_ = sysclean::i18n::Text(L"安全体检完成 · 共 ") + std::to_wstring(securityReport_.findings.size()) +
                                sysclean::i18n::Text(L" 项发现（高风险 ") + std::to_wstring(securityReport_.HighRiskCount()) + sysclean::i18n::Text(L" 项）");
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        case WM_APP_WSL_DONE: {
            if (wslWorker_.joinable()) wslWorker_.join();
            wslBusy_ = false;
            // Discard rectangles from the old report before accepting any more clicks.
            if (activeTab_ == AppTab::WslMgr) hits_.clear();
            wslReport_ = std::move(pendingWsl_);
            selectedWslDistroIdx_ = -1;
            for (size_t i = 0; i < wslReport_.distros.size(); ++i) {
                if (!wslReport_.scannedDistro.empty() && EqualsI(wslReport_.distros[i].name, wslReport_.scannedDistro)) {
                    selectedWslDistroIdx_ = static_cast<int>(i);
                    break;
                }
            }
            if (hasPendingWslActionMessage_) {
                SetWslStatus(pendingWslActionMessage_);
                pendingWslActionMessage_.clear();
                hasPendingWslActionMessage_ = false;
            } else {
                SetWslStatus(sysclean::i18n::Text(L"WSL 状态已刷新 · 发现 ") + std::to_wstring(wslReport_.distros.size()) +
                             sysclean::i18n::Text(L" 个发行版 · ") + std::to_wstring(wslReport_.services.size()) + sysclean::i18n::Text(L" 个服务 · ") +
                             std::to_wstring(wslReport_.cleanItems.size()) + sysclean::i18n::Text(L" 项可清理垃圾"));
            }
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        case WM_DESTROY:
            KillTimer(hwnd, kTimerAnim);
            KillTimer(hwnd, kTimerSmoke);
            KillTimer(hwnd, kTimerCaret);
            CancelOperation();
            CancelSpaceSnapshot();
            CancelDupScan();
            startupCancel_.store(true);
            uninstCancel_.store(true);
            securityCancel_.store(true);
            wslCancel_.store(true);
            JoinWorker();
            JoinSpaceWorker();
            if (dupWorker_.joinable()) dupWorker_.join();
            if (uninstWorker_.joinable()) uninstWorker_.join();
            if (startupWorker_.joinable()) startupWorker_.join();
            if (securityWorker_.joinable()) securityWorker_.join();
            if (wslWorker_.joinable()) wslWorker_.join();
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

void MainWindow::OnKeyDown(WPARAM vk) {
    if(navOpen_){if(vk==VK_ESCAPE){navOpen_=false;InvalidateRect(hwnd_,nullptr,FALSE);}return;}
    bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
    if (ctrl && vk == 'F') {
        if (activeTab_ == AppTab::Cleaner || activeTab_ == AppTab::Uninstaller) {
            searchFocused_ = true;
            caretVisible_ = true;
            InvalidateRect(hwnd_, nullptr, FALSE);
        }
        return;
    }
    if (!searchFocused_) {
        if (activeTab_ == AppTab::SpaceDiff && vk == VK_BACK && !diffTree_.nodes.empty() && currentDiffNode_ != 0) {
            uint32_t parent = diffTree_.nodes[currentDiffNode_].parentIdx;
            currentDiffNode_ = (parent == kInvalidNode) ? 0 : parent;
            spaceScrollOffset_ = 0.0f;
            InvalidateRect(hwnd_, nullptr, FALSE);
        }
        return;
    }

    std::wstring& activeQ = (activeTab_ == AppTab::Uninstaller) ? uninstSearchQuery_ : searchQuery_;
    float& activeScroll = (activeTab_ == AppTab::Uninstaller) ? uninstScroll_ : scrollOffset_;

    if (vk == VK_ESCAPE) {
        if (!activeQ.empty()) {
            activeQ.clear();
            activeScroll = 0.0f;
        } else {
            searchFocused_ = false;
        }
        InvalidateRect(hwnd_, nullptr, FALSE);
    } else if (vk == VK_BACK) {
        if (!activeQ.empty()) {
            wchar_t back = activeQ.back();
            if (back >= 0xDC00 && back <= 0xDFFF && activeQ.size() >= 2) {
                activeQ.resize(activeQ.size() - 2);
            } else {
                activeQ.pop_back();
            }
            activeScroll = 0.0f;
            caretVisible_ = true;
            InvalidateRect(hwnd_, nullptr, FALSE);
        }
    } else if (ctrl && vk == 'V') {
        if (OpenClipboard(hwnd_)) {
            HANDLE hData = GetClipboardData(CF_UNICODETEXT);
            if (hData) {
                const wchar_t* text = static_cast<const wchar_t*>(GlobalLock(hData));
                if (text) {
                    for (const wchar_t* p = text; *p && activeQ.size() < 80; ++p) {
                        if (*p == L'\r' || *p == L'\n') break;
                        if (*p >= 0x20) activeQ.push_back(*p);
                    }
                    GlobalUnlock(hData);
                    activeScroll = 0.0f;
                    caretVisible_ = true;
                }
            }
            CloseClipboard();
            InvalidateRect(hwnd_, nullptr, FALSE);
        }
    }
}

void MainWindow::OnChar(WPARAM ch) {
    if (!searchFocused_) return;
    if (ch < 0x20 || ch == 0x7F) return;
    std::wstring& activeQ = (activeTab_ == AppTab::Uninstaller) ? uninstSearchQuery_ : searchQuery_;
    float& activeScroll = (activeTab_ == AppTab::Uninstaller) ? uninstScroll_ : scrollOffset_;
    if (activeQ.size() < 80) {
        activeQ.push_back(static_cast<wchar_t>(ch));
        activeScroll = 0.0f;
        caretVisible_ = true;
        InvalidateRect(hwnd_, nullptr, FALSE);
    }
}

// ---------- Search / Filter & Pruning Helpers ----------

bool MainWindow::RuleSelfMatchesSearch(const RuleResult& r, std::wstring_view qLower) const {
    if (qLower.empty()) return true;
    const auto& meta = GetCategoryMeta(r.category);
    return ContainsLower(r.name, qLower) ||
           ContainsLower(r.description, qLower) ||
           ContainsLower(meta.title, qLower) || ContainsLower(sysclean::i18n::Display(meta.title), qLower);
}

bool MainWindow::ItemMatchesSearch(const CleanItem& it, std::wstring_view qLower) const {
    if (qLower.empty()) return true;
    return ContainsLower(it.path, qLower) ||
           ContainsLower(it.valueName, qLower) ||
           ContainsLower(it.detail, qLower);
}

bool MainWindow::RuleVisibleInCurrentView(const RuleResult& r, std::wstring_view qLower) const {
    if (selectedCategory_ >= 0 && static_cast<int>(r.category) != selectedCategory_) return false;
    if (qLower.empty()) return true;
    if (RuleSelfMatchesSearch(r, qLower)) return true;
    for (const auto& it : r.items) {
        if (ItemMatchesSearch(it, qLower)) return true;
    }
    return false;
}

std::vector<size_t> MainWindow::GetVisibleItemIndices(const RuleResult& r, std::wstring_view qLower) const {
    std::vector<size_t> indices;
    if (qLower.empty() || RuleSelfMatchesSearch(r, qLower)) {
        indices.reserve(r.items.size());
        for (size_t i = 0; i < r.items.size(); ++i) indices.push_back(i);
    } else {
        for (size_t i = 0; i < r.items.size(); ++i) {
            if (ItemMatchesSearch(r.items[i], qLower)) indices.push_back(i);
        }
    }
    return indices;
}

void MainWindow::PruneCleanedItems() {
    for (auto& r : report_.rules) {
        r.items.erase(
            std::remove_if(r.items.begin(), r.items.end(), [](const CleanItem& it) { return it.cleaned; }),
            r.items.end());
    }
    report_.rules.erase(
        std::remove_if(report_.rules.begin(), report_.rules.end(), [](const RuleResult& r) { return r.items.empty(); }),
        report_.rules.end());
}

float MainWindow::DipWidth() const {
    return rt_ ? rt_->GetSize().width : 1120.0f;
}

float MainWindow::DipHeight() const {
    return rt_ ? rt_->GetSize().height : 740.0f;
}

void MainWindow::OnResize(UINT width, UINT height) {
    if (rt_ && width > 0 && height > 0) {
        rt_->Resize(D2D1::SizeU(width, height));
        ClampScroll();
    }
}

void MainWindow::ClampScroll() {
    float viewH = DipHeight() - kHeaderHeight - kToolbarHeight - kStatusBarHeight;
    auto clampOne = [&](float& off, float ch) {
        float maxS = std::max(0.0f, ch - viewH + 28.0f);
        if (off < 0.0f) off = 0.0f;
        if (off > maxS) off = maxS;
    };
    if (activeTab_ == AppTab::SpaceDiff) {
        if (spaceSubMode_ == SpaceSubMode::DupHunter) clampOne(dupScrollOffset_, dupContentHeight_);
        else clampOne(spaceScrollOffset_, spaceContentHeight_);
    } else if (activeTab_ == AppTab::Uninstaller) {
        clampOne(uninstScroll_, uninstContentH_);
    } else if (activeTab_ == AppTab::StartupMgr) {
        clampOne(startupScroll_, startupContentH_);
    } else if (activeTab_ == AppTab::SecurityAudit) {
        clampOne(securityScroll_, securityContentH_);
    } else if (activeTab_ == AppTab::WslMgr) {
        clampOne(wslScroll_, wslContentH_);
    } else {
        clampOne(scrollOffset_, contentHeight_);
    }
}

int MainWindow::HitTest(float x, float y) const {
    for (int i = static_cast<int>(hits_.size()) - 1; i >= 0; --i) {
        if (PointInRectF(x, y, hits_[i].rect)) return i;
    }
    return -1;
}

int MainWindow::PushClippedHit(D2D1_RECT_F r, const D2D1_RECT_F& view, HitKind kind, int indexA, int indexB) {
    if (r.bottom <= view.top || r.top >= view.bottom || r.right <= view.left || r.left >= view.right) {
        return -1;
    }
    r.top = std::max(r.top, view.top);
    r.bottom = std::min(r.bottom, view.bottom);
    r.left = std::max(r.left, view.left);
    r.right = std::min(r.right, view.right);
    if (r.bottom <= r.top || r.right <= r.left) return -1;
    int idx = static_cast<int>(hits_.size());
    hits_.push_back({r, kind, indexA, indexB});
    return idx;
}

void MainWindow::OnMouseMove(float x, float y) {
    if (!trackingMouse_) {
        TRACKMOUSEEVENT tme = {sizeof(tme), TME_LEAVE, hwnd_, 0};
        TrackMouseEvent(&tme);
        trackingMouse_ = true;
    }
    int hit = HitTest(x, y);
    if (hit != hoveredHit_) {
        hoveredHit_ = hit;
        if (hit >= 0 && hits_[hit].kind == HitKind::SearchBox) {
            SetCursor(LoadCursorW(nullptr, IDC_IBEAM));
        } else {
            SetCursor(LoadCursorW(nullptr, hit >= 0 ? IDC_HAND : IDC_ARROW));
        }
        InvalidateRect(hwnd_, nullptr, FALSE);
    }
}

void MainWindow::OnMouseLeave() {
    trackingMouse_ = false;
    if (hoveredHit_ != -1) {
        hoveredHit_ = -1;
        InvalidateRect(hwnd_, nullptr, FALSE);
    }
}

void MainWindow::OnLButtonDown(float x, float y) {
    int hit = HitTest(x, y);
    if (hit >= 0 && hit < static_cast<int>(hits_.size())) {
        HitRect copy = hits_[hit];
        if (copy.kind != HitKind::SearchBox && copy.kind != HitKind::SearchClearButton) {
            searchFocused_ = false;
        }
        HandleHitClick(copy);
    } else if (searchFocused_) {
        searchFocused_ = false;
        InvalidateRect(hwnd_, nullptr, FALSE);
    }
}

void MainWindow::OnMouseWheel(int delta) {
    if(navOpen_){
        navOffset_=std::clamp(navOffset_-delta*0.45f,0.f,navMax_);
        InvalidateRect(hwnd_,nullptr,FALSE);return;
    }
    float step = -static_cast<float>(delta) / 120.0f * 56.0f;
    if (activeTab_ == AppTab::SpaceDiff) {
        if (spaceSubMode_ == SpaceSubMode::DupHunter) dupScrollOffset_ += step;
        else spaceScrollOffset_ += step;
    } else if (activeTab_ == AppTab::Uninstaller) {
        uninstScroll_ += step;
    } else if (activeTab_ == AppTab::StartupMgr) {
        startupScroll_ += step;
    } else if (activeTab_ == AppTab::SecurityAudit) {
        securityScroll_ += step;
    } else if (activeTab_ == AppTab::WslMgr) {
        wslScroll_ += step;
    } else {
        scrollOffset_ += step;
    }
    ClampScroll();
    InvalidateRect(hwnd_, nullptr, FALSE);
}

void MainWindow::HandleHitClick(const HitRect& hit) {
    if(hit.kind==HitKind::MenuToggle){
        navOpen_=!navOpen_;hoveredHit_=-1;InvalidateRect(hwnd_,nullptr,FALSE);return;
    }
    if(navOpen_){navOpen_=false;hoveredHit_=-1;InvalidateRect(hwnd_,nullptr,FALSE);}
    if(hit.kind==HitKind::LanguageMenu){ShowLanguageMenu();return;}
    if(hit.kind>=HitKind::OpenDev&&hit.kind<=HitKind::OpenGrowth){
        OpenPage(hit.kind);return;
    }
    if (HandleUninstallerClick(hit)) return;
    if (HandleStartupClick(hit)) return;
    if (HandleSecurityClick(hit)) return;
    if (HandleWslClick(hit)) return;

    std::wstring qLower = ToLowerTrim(searchQuery_);
    switch (hit.kind) {
        case HitKind::SwitchTabCleaner:
            if (activeTab_ != AppTab::Cleaner) { activeTab_ = AppTab::Cleaner; searchFocused_ = false; InvalidateRect(hwnd_, nullptr, FALSE); }
            break;
        case HitKind::SwitchTabSpaceDiff:
            if (activeTab_ != AppTab::SpaceDiff) {
                activeTab_=AppTab::SpaceDiff;searchFocused_=false;
                if(spaceInitialized_&&!spaceScanning_){RefreshSnapshotList();baselineSnapIndex_=snapshots_.size()>1?1:-1;RecomputeSpaceDiff();}
                else EnsureSpaceDiffInitialized();
                InvalidateRect(hwnd_,nullptr,FALSE);
            }
            break;
        case HitKind::SwitchTabUninstaller:
            if (activeTab_ != AppTab::Uninstaller) { activeTab_ = AppTab::Uninstaller; searchFocused_ = false; EnsureUninstallerInitialized(); InvalidateRect(hwnd_, nullptr, FALSE); }
            break;
        case HitKind::SwitchTabStartup:
            if (activeTab_ != AppTab::StartupMgr) { activeTab_ = AppTab::StartupMgr; searchFocused_ = false; EnsureStartupInitialized(); InvalidateRect(hwnd_, nullptr, FALSE); }
            break;
        case HitKind::SwitchTabSecurity:
            if (activeTab_ != AppTab::SecurityAudit) { activeTab_ = AppTab::SecurityAudit; searchFocused_ = false; EnsureSecurityInitialized(); InvalidateRect(hwnd_, nullptr, FALSE); }
            break;
        case HitKind::SwitchTabWsl:
            if (activeTab_ != AppTab::WslMgr) { activeTab_ = AppTab::WslMgr; searchFocused_ = false; EnsureWslInitialized(); InvalidateRect(hwnd_, nullptr, FALSE); }
            break;
        case HitKind::SpaceSubSnapshot:
            spaceSubMode_ = SpaceSubMode::SnapshotDiff;
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::SpaceSubDup:
            spaceSubMode_ = SpaceSubMode::DupHunter;
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::SpaceSelectWslDrive:
            if (!spaceScanning_ && !dupScanning_ && hit.indexA >= 0 && hit.indexA < static_cast<int>(wslDistroNames_.size())) {
                spaceRootPath_ = L"WSL://" + wslDistroNames_[hit.indexA] + L"/";
                dupReport_={};
                currentSnap_ = {}; baseSnap_ = {}; diffTree_ = {}; baselineSnapIndex_ = -1; currentDiffNode_ = 0; spaceScrollOffset_ = 0.0f;
                RefreshSnapshotList();
                RecomputeSpaceDiff();
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            break;
        case HitKind::DupSetMinSize: {
            const uint64_t sizes[4] = {1ULL * 1024 * 1024, 10ULL * 1024 * 1024, 50ULL * 1024 * 1024, 100ULL * 1024 * 1024};
            if (!dupScanning_ && hit.indexA >= 0 && hit.indexA < 4 && dupMinSizeBytes_!=sizes[hit.indexA]){dupMinSizeBytes_=sizes[hit.indexA];dupReport_={};}
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        }
        case HitKind::DupToggleMode:
            if(!dupScanning_){dupMetadataOnly_=!dupMetadataOnly_;dupReport_={};}
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::DupStartScan:
            StartDupScan();
            break;
        case HitKind::DupCancelScan:
            CancelDupScan();
            break;
        case HitKind::DupToggleItem:
            if (!dupScanning_ && !dupReport_.metadataOnly && dupReport_.complete && dupReport_.policyAvailable &&
                hit.indexA >= 0 && hit.indexA < static_cast<int>(dupReport_.duplicateGroups.size())) {
                auto& g = dupReport_.duplicateGroups[hit.indexA];
                if (g.contentVerified && hit.indexB >= 0 && hit.indexB < static_cast<int>(g.files.size())) {
                    auto& f=g.files[hit.indexB];
                    if(!f.isOriginal&&!f.isProgramAsset&&!f.cleanupProtected){
                        // The original/known survivor is never selectable.
                        f.selected=!f.selected;
                        InvalidateRect(hwnd_,nullptr,FALSE);
                    }
                }
            }
            break;
        case HitKind::DupCleanSelected:
            CleanSelectedDuplicates();
            break;
        case HitKind::SpaceStartSnapshot:
            if (!spaceScanning_) StartSpaceSnapshot();
            break;
        case HitKind::SpaceCancelSnapshot:
            CancelSpaceSnapshot();
            break;
        case HitKind::SpaceSelectDrive:
            if (!spaceScanning_ && !dupScanning_ && hit.indexA >= 0 && hit.indexA < static_cast<int>(fixedDrives_.size())) {
                spaceRootPath_ = fixedDrives_[hit.indexA];
                dupReport_={};
                currentSnap_ = {};
                baseSnap_ = {};
                diffTree_ = {};
                baselineSnapIndex_ = -1;
                currentDiffNode_ = 0;
                spaceScrollOffset_ = 0.0f;
                RefreshSnapshotList();
                RecomputeSpaceDiff();
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            break;
        case HitKind::SpacePickFolder:
            if (!spaceScanning_ && !dupScanning_) PickSpaceFolder();
            break;
        case HitKind::SpaceSelectSnapshot:
            if (!spaceScanning_ && hit.indexA >= 1 && hit.indexA < static_cast<int>(snapshots_.size())) {
                baselineSnapIndex_ = hit.indexA;
                std::wstring err;
                if (LoadSpaceSnapshot(snapshots_[hit.indexA].filePath, baseSnap_, err)) {
                    RecomputeSpaceDiff();
                } else {
                    spaceStatusText_ = sysclean::i18n::Text(L"加载基准快照失败: ") + err;
                }
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            break;
        case HitKind::SpaceDeleteSnapshot:
            if (!spaceScanning_ && hit.indexA >= 0 && hit.indexA < static_cast<int>(snapshots_.size())) {
                DeleteFileW(ToLongPath(snapshots_[hit.indexA].filePath).c_str());
                currentSnap_ = {};
                baseSnap_ = {};
                diffTree_ = {};
                baselineSnapIndex_ = -1;
                RefreshSnapshotList();
                RecomputeSpaceDiff();
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            break;
        case HitKind::SpaceUpDir:
            if (!diffTree_.nodes.empty() && currentDiffNode_ != 0) {
                uint32_t parent = diffTree_.nodes[currentDiffNode_].parentIdx;
                currentDiffNode_ = (parent == kInvalidNode) ? 0 : parent;
                spaceScrollOffset_ = 0.0f;
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            break;
        case HitKind::SpaceBreadcrumb:
        case HitKind::SpaceJumpHotspot:
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(diffTree_.nodes.size())) {
                currentDiffNode_ = static_cast<uint32_t>(hit.indexA);
                spaceScrollOffset_ = 0.0f;
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            break;
        case HitKind::SpaceSortGrowth:
            spaceSort_ = SpaceSort::GrowthDesc;
            spaceScrollOffset_ = 0.0f;
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::SpaceSortShrink:
            spaceSort_ = SpaceSort::ShrinkAsc;
            spaceScrollOffset_ = 0.0f;
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::SpaceSortSize:
            spaceSort_ = SpaceSort::SizeDesc;
            spaceScrollOffset_ = 0.0f;
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::SpaceDrillRow:
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(diffTree_.nodes.size())) {
                const auto& dn = diffTree_.nodes[hit.indexA];
                if (!dn.isFile && !dn.isSmallFilesAggregate) {
                    currentDiffNode_ = static_cast<uint32_t>(hit.indexA);
                    spaceScrollOffset_ = 0.0f;
                    InvalidateRect(hwnd_, nullptr, FALSE);
                }
            }
            break;
        case HitKind::SpaceOpenExplorer:
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(diffTree_.nodes.size())) {
                const auto& dn = diffTree_.nodes[hit.indexA];
                std::wstring full = diffTree_.BuildFullPath(static_cast<uint32_t>(hit.indexA));
                OpenPathInExplorer(full, dn.isFile);
            }
            break;
        case HitKind::PrimaryButton:
            if (phase_ == AppPhase::Scanning || phase_ == AppPhase::Cleaning) {
                CancelOperation();
            } else if (phase_ == AppPhase::Ready && !report_.rules.empty()) {
                if (report_.TotalSelectedItems() > 0) StartClean();
            } else {
                StartScan();
            }
            break;
        case HitKind::RescanButton:
        case HitKind::IdleCenterScanButton:
            StartScan();
            break;
        case HitKind::ThemeToggle:
            palette_ = palette_.isDark ? MakeLightPalette() : MakeDarkPalette();
            ApplyDwmTheme();
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::RecycleToggle:
            useRecycleBin_ = !useRecycleBin_;
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::EmptyRecycleBinButton:
            EmptyRecycleBinExplicit();
            break;
        case HitKind::BackupButton:
        case HitKind::StatusBackupLink: {
            std::wstring dir = Engine::DefaultBackupDirectory();
            CreateDirectoryW(GetParentDir(dir).c_str(), nullptr);
            CreateDirectoryW(dir.c_str(), nullptr);
            OpenPathInExplorer(dir, false);
            break;
        }
        case HitKind::ElevatePill:
            if (!isAdmin_) RelaunchAsAdmin();
            break;
        case HitKind::SearchBox:
            searchFocused_ = true;
            caretVisible_ = true;
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::SearchClearButton:
            if (activeTab_ == AppTab::Uninstaller) {
                uninstSearchQuery_.clear();
                uninstScroll_ = 0.0f;
            } else {
                searchQuery_.clear();
                scrollOffset_ = 0.0f;
            }
            searchFocused_ = true;
            caretVisible_ = true;
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::DismissCleanBanner:
            hasCleanSummary_ = false;
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::SelectAllOverview:
            selectedCategory_ = -1;
            scrollOffset_ = 0.0f;
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::SelectCategory:
            selectedCategory_ = hit.indexA;
            scrollOffset_ = 0.0f;
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::CategorySectionToggle:
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(CategoryId::Count)) {
                categoryCollapsed_[hit.indexA] = !categoryCollapsed_[hit.indexA];
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            break;
        case HitKind::CategoryCheckbox: {
            if (phase_ != AppPhase::Ready) break;
            auto cat = static_cast<CategoryId>(hit.indexA);
            bool targetVal = (report_.CategoryCheckState(cat) != 2);
            for (auto& r : report_.rules) {
                if (r.category == cat && !r.lockedByPrivilege) {
                    for (auto& it : r.items) it.selected = targetVal;
                }
            }
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        }
        case HitKind::ToolbarSafeAll:
            if (phase_ != AppPhase::Ready) break;
            for (auto& r : report_.rules) {
                if (r.lockedByPrivilege || !RuleVisibleInCurrentView(r, qLower)) continue;
                bool want = (r.risk == RiskLevel::Safe);
                auto idxs = GetVisibleItemIndices(r, qLower);
                for (size_t idx : idxs) r.items[idx].selected = want;
            }
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::ToolbarCatAll:
            if (phase_ != AppPhase::Ready) break;
            for (auto& r : report_.rules) {
                if (r.lockedByPrivilege || !RuleVisibleInCurrentView(r, qLower)) continue;
                auto idxs = GetVisibleItemIndices(r, qLower);
                for (size_t idx : idxs) r.items[idx].selected = true;
            }
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::ToolbarInvert:
            if (phase_ != AppPhase::Ready) break;
            for (auto& r : report_.rules) {
                if (r.lockedByPrivilege || !RuleVisibleInCurrentView(r, qLower)) continue;
                auto idxs = GetVisibleItemIndices(r, qLower);
                for (size_t idx : idxs) r.items[idx].selected = !r.items[idx].selected;
            }
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::ToolbarCatNone:
            if (phase_ != AppPhase::Ready) break;
            for (auto& r : report_.rules) {
                if (!RuleVisibleInCurrentView(r, qLower)) continue;
                auto idxs = GetVisibleItemIndices(r, qLower);
                for (size_t idx : idxs) r.items[idx].selected = false;
            }
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::RuleHeader:
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(report_.rules.size())) {
                report_.rules[hit.indexA].expanded = !report_.rules[hit.indexA].expanded;
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            break;
        case HitKind::RuleCheckbox:
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(report_.rules.size())) {
                auto& r = report_.rules[hit.indexA];
                if (!r.lockedByPrivilege) {
                    auto idxs = GetVisibleItemIndices(r, qLower);
                    bool allSel = true;
                    for (size_t idx : idxs) {
                        if (!r.items[idx].selected) { allSel = false; break; }
                    }
                    bool targetVal = !allSel;
                    for (size_t idx : idxs) r.items[idx].selected = targetVal;
                    InvalidateRect(hwnd_, nullptr, FALSE);
                }
            }
            break;
        case HitKind::ItemCheckbox:
        case HitKind::ItemRow:
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(report_.rules.size())) {
                auto& r = report_.rules[hit.indexA];
                if (!r.lockedByPrivilege && hit.indexB >= 0 && hit.indexB < static_cast<int>(r.items.size())) {
                    bool newVal = !r.items[hit.indexB].selected;
                    bool shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
                    if (shift && lastClickedRule_ == hit.indexA && lastClickedItem_ >= 0 &&
                        lastClickedItem_ < static_cast<int>(r.items.size())) {
                        int lo = std::min(lastClickedItem_, hit.indexB);
                        int hi = std::max(lastClickedItem_, hit.indexB);
                        for (int k = lo; k <= hi; ++k) r.items[k].selected = newVal;
                    } else {
                        r.items[hit.indexB].selected = newVal;
                    }
                    lastClickedRule_ = hit.indexA;
                    lastClickedItem_ = hit.indexB;
                    InvalidateRect(hwnd_, nullptr, FALSE);
                }
            }
            break;
        case HitKind::ItemOpenFolder:
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(report_.rules.size())) {
                auto& r = report_.rules[hit.indexA];
                if (hit.indexB >= 0 && hit.indexB < static_cast<int>(r.items.size())) {
                    OpenPathInExplorer(r.items[hit.indexB].path, true);
                }
            }
            break;
        case HitKind::None:
        default:
            break;
    }
}

void MainWindow::StartScan() {
    JoinWorker();
    cancelFlag_.store(false);
    phase_ = AppPhase::Scanning;
    hasCleanSummary_ = false;
    searchQuery_.clear();
    for (int i = 0; i < static_cast<int>(CategoryId::Count); ++i) categoryCollapsed_[i] = false;
    {
        std::lock_guard<std::mutex> lk(progressMutex_);
        progress_ = {};
        progress_.phase = sysclean::i18n::Text(L"正在启动深度搜索");
        progress_.currentTarget = sysclean::i18n::Text(L"初始化引擎与软件指纹索引...");
        progress_.progress01 = 0.02;
        progress_.totalCount = static_cast<size_t>(CategoryId::Count);
    }
    SetTimer(hwnd_, kTimerAnim, 60, nullptr);
    InvalidateRect(hwnd_, nullptr, FALSE);

    worker_ = std::thread([this]() {
        Engine engine;
        pendingScan_ = engine.Scan(
            cancelFlag_, nullptr, {},
            [this](const ProgressEvent& ev) {
                std::lock_guard<std::mutex> lk(progressMutex_);
                progress_ = ev;
            });
        PostMessageW(hwnd_, WM_APP_SCAN_DONE, 0, 0);
    });
}

void MainWindow::StartClean() {
    size_t selCount = report_.TotalSelectedItems();
    if (selCount == 0) return;

    bool hasModOrDeep = report_.HasSelectedRisk(RiskLevel::Moderate);
    if (hasModOrDeep) {
        std::wstring msg = sysclean::i18n::Text(L"即将清理 ") + FormatCount(selCount) +
                           (useRecycleBin_ ? sysclean::i18n::Text(L" 项（预计移入回收站 ") : sysclean::i18n::Text(L" 项（预计释放 ")) +
                           FormatBytes(report_.TotalSelectedBytes()) + L"）。\n\n" +
                           sysclean::i18n::Text(L"当前勾选包含“建议确认”或“系统深层”条目。\n") +
                           (useRecycleBin_ ? sysclean::i18n::Text(L"• 文件删除模式：移至回收站（可恢复，不直接释放磁盘空间）\n") : sysclean::i18n::Text(L"• 文件删除模式：永久快速清理\n")) +
                           sysclean::i18n::Text(L"• 注册表保护：删除前自动导出 UTF-16LE .reg 备份\n\n") +
                           sysclean::i18n::Text(L"是否立即执行清理？");
        int ans = sysclean::i18n::LocalizedMessageBox(hwnd_, msg.c_str(), sysclean::i18n::Text(L"SysClean 清理确认"), MB_ICONQUESTION | MB_YESNO | MB_DEFBUTTON1);
        if (ans != IDYES) return;
    }

    JoinWorker();
    cancelFlag_.store(false);
    cleaningUseRecycleBin_ = useRecycleBin_;
    phase_ = AppPhase::Cleaning;
    {
        std::lock_guard<std::mutex> lk(progressMutex_);
        progress_ = {};
        progress_.phase = useRecycleBin_ ? sysclean::i18n::Text(L"正在移至回收站") : sysclean::i18n::Text(L"正在执行深度清理");
        progress_.currentTarget = sysclean::i18n::Text(L"准备安全备份与清理队列...");
        progress_.progress01 = 0.02;
        progress_.totalCount = selCount;
    }
    SetTimer(hwnd_, kTimerAnim, 60, nullptr);
    InvalidateRect(hwnd_, nullptr, FALSE);

    CleanOptions opts;
    opts.useRecycleBin = useRecycleBin_;
    opts.dryRun = false;
    opts.backupRegistry = true;
    opts.backupDirectory = Engine::DefaultBackupDirectory();

    pendingCleanedReport_ = report_;
    worker_ = std::thread([this, opts]() {
        Engine engine;
        pendingClean_ = engine.Clean(
            pendingCleanedReport_, opts, cancelFlag_, nullptr,
            [this](const ProgressEvent& ev) {
                std::lock_guard<std::mutex> lk(progressMutex_);
                progress_ = ev;
            });
        PostMessageW(hwnd_, WM_APP_CLEAN_DONE, 0, 0);
    });
}

void MainWindow::CancelOperation() {
    cancelFlag_.store(true);
}

void MainWindow::JoinWorker() {
    if (worker_.joinable()) {
        worker_.join();
    }
}

void MainWindow::RelaunchAsAdmin() {
    wchar_t exePath[MAX_PATH] = {};
    if (GetModuleFileNameW(nullptr, exePath, MAX_PATH) == 0) return;
    SHELLEXECUTEINFOW sei = {};
    sei.cbSize = sizeof(sei);
    sei.lpVerb = L"runas";
    sei.lpFile = exePath;
    sei.nShow = SW_SHOWNORMAL;
    if (ShellExecuteExW(&sei)) {
        PostMessageW(hwnd_, WM_CLOSE, 0, 0);
    }
}

void MainWindow::EmptyRecycleBinExplicit() {
    if (phase_ == AppPhase::Scanning || phase_ == AppPhase::Cleaning) {
        return;
    }
    if (useRecycleBin_) {
        statusText_ = sysclean::i18n::Text(L"已拒绝：回收站模式下禁止清空回收站，请先关闭“回收站”开关");
        sysclean::i18n::LocalizedMessageBox(
            hwnd_,
            sysclean::i18n::Text(L"当前已开启“回收站模式（回收站:开）”。\n\n为避免永久清除刚刚或此前回收的文件，系统已拒绝在回收站模式下执行“清空回收站”。\n如需清空回收站，请先将“回收站”切换为关闭状态。"),
            sysclean::i18n::Text(L"SysClean — 已拒绝清空回收站"),
            MB_ICONWARNING | MB_OK);
        InvalidateRect(hwnd_, nullptr, FALSE);
        return;
    }

    uint64_t binBytes = 0;
    uint64_t binItems = 0;
    QueryRecycleBinStats(binBytes, binItems);
    if (binBytes == 0 && binItems == 0) {
        statusText_ = sysclean::i18n::Text(L"系统回收站当前为空，无需清空");
        sysclean::i18n::LocalizedMessageBox(hwnd_, sysclean::i18n::Text(L"系统回收站当前为空，没有可清理的项目。"), sysclean::i18n::Text(L"SysClean — 清空回收站"), MB_ICONINFORMATION | MB_OK);
        InvalidateRect(hwnd_, nullptr, FALSE);
        return;
    }

    std::wstring confirm1 = sysclean::i18n::Text(L"即将永久清空所有固定磁盘的系统回收站。\n\n当前回收站内容：约 ") +
                            FormatBytes(binBytes) + L"（" + FormatCount(static_cast<size_t>(binItems)) +
                            sysclean::i18n::Text(L" 个项目）。\n\n是否继续进行二次确认？");
    if (sysclean::i18n::LocalizedMessageBox(hwnd_, confirm1.c_str(), sysclean::i18n::Text(L"SysClean — 清空回收站（确认 1/2）"),
                    MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) != IDYES) {
        return;
    }

    std::wstring confirm2 = sysclean::i18n::Text(L"最终确认：清空后，回收站内的全部 ") +
                            FormatCount(static_cast<size_t>(binItems)) + sysclean::i18n::Text(L" 个项目（约 ") +
                            FormatBytes(binBytes) + sysclean::i18n::Text(L"）将被永久删除且无法恢复！\n\n确定立即清空吗？");
    if (sysclean::i18n::LocalizedMessageBox(hwnd_, confirm2.c_str(), sysclean::i18n::Text(L"SysClean — 清空回收站（最终确认 2/2）"),
                    MB_ICONEXCLAMATION | MB_YESNO | MB_DEFBUTTON2) != IDYES) {
        return;
    }

    uint64_t freedBytes = 0;
    std::wstring err;
    bool emptied=EmptyRecycleBinSafe(useRecycleBin_, freedBytes, err);
    RecordOperation(L"清空回收站",L"本地固定磁盘",emptied?L"完成":L"部分失败",emptied?binItems:0,freedBytes,0,err);
    if (emptied) {
        std::wstring sysRoot = GetSystemDriveRoot();
        ULARGE_INTEGER avail = {}, total = {};
        if (GetDiskFreeSpaceExW(sysRoot.c_str(), &avail, &total, nullptr)) {
            report_.driveFreeBytes = avail.QuadPart;
            report_.driveTotalBytes = total.QuadPart;
        }
        statusText_ = sysclean::i18n::Text(L"已清空系统回收站 · 释放约 ") + FormatBytes(freedBytes > 0 ? freedBytes : binBytes);
    } else {
        statusText_ = sysclean::i18n::Text(L"清空回收站失败: ") + err;
        sysclean::i18n::LocalizedMessageBox(hwnd_, statusText_.c_str(), sysclean::i18n::Text(L"SysClean — 清空回收站失败"), MB_ICONERROR | MB_OK);
    }
    InvalidateRect(hwnd_, nullptr, FALSE);
}

void MainWindow::OpenPathInExplorer(const std::wstring& path, bool selectFile) {
    if (selectFile && PathExistsRaw(path)) {
        std::wstring args = L"/select,\"" + path + L"\"";
        ShellExecuteW(hwnd_, L"open", L"explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
    } else if (IsDirectoryRaw(path)) {
        ShellExecuteW(hwnd_, L"open", path.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }
}

// ---------- Direct2D Painting Primitives ----------

void MainWindow::FillRounded(const D2D1_RECT_F& r, float radius, const Color& c) {
    brush_->SetColor(c.ToD2D());
    rt_->FillRoundedRectangle(D2D1::RoundedRect(r, radius, radius), brush_);
}

void MainWindow::StrokeRounded(const D2D1_RECT_F& r, float radius, const Color& c, float width) {
    brush_->SetColor(c.ToD2D());
    rt_->DrawRoundedRectangle(D2D1::RoundedRect(r, radius, radius), brush_, width);
}

void MainWindow::DrawTextLine(
    const std::wstring& text,
    const D2D1_RECT_F& r,
    IDWriteTextFormat* fmt,
    const Color& c,
    DWRITE_TEXT_ALIGNMENT hAlign) {
    if (!fmt || text.empty()) return;
    fmt->SetTextAlignment(hAlign);
    brush_->SetColor(c.ToD2D());
    rt_->DrawText(text.c_str(), static_cast<UINT32>(text.size()), fmt, r, brush_, D2D1_DRAW_TEXT_OPTIONS_CLIP);
}

void MainWindow::DrawCheckbox(const D2D1_RECT_F& box, int checkState, bool disabled, bool hovered) {
    if (disabled) {
        FillRounded(box, 4.5f, palette_.lockedSoft);
        StrokeRounded(box, 4.5f, palette_.border, 1.0f);
        return;
    }
    if (checkState == 2 || checkState == 1) {
        FillRounded(box, 4.5f, hovered ? palette_.accentHover : palette_.accent);
        brush_->SetColor(palette_.accentTextOn.ToD2D());
        if (checkState == 2) {
            float cx = box.left;
            float cy = box.top;
            float w = box.right - box.left;
            float h = box.bottom - box.top;
            rt_->DrawLine(D2D1::Point2F(cx + w * 0.24f, cy + h * 0.52f),
                          D2D1::Point2F(cx + w * 0.43f, cy + h * 0.72f), brush_, 2.0f);
            rt_->DrawLine(D2D1::Point2F(cx + w * 0.43f, cy + h * 0.72f),
                          D2D1::Point2F(cx + w * 0.77f, cy + h * 0.30f), brush_, 2.0f);
        } else {
            float my = (box.top + box.bottom) * 0.5f;
            rt_->DrawLine(D2D1::Point2F(box.left + 4.0f, my),
                          D2D1::Point2F(box.right - 4.0f, my), brush_, 2.0f);
        }
    } else {
        FillRounded(box, 4.5f, hovered ? palette_.cardHoverBg : palette_.windowBg);
        StrokeRounded(box, 4.5f, hovered ? palette_.accent : palette_.borderStrong, 1.4f);
    }
}

void MainWindow::DrawPillBadge(float& x, float cy, const wchar_t* text, const Color& fg, const Color& bg, bool fromLeft) {
    size_t len = wcslen(text);
    IDWriteTextLayout* layout = nullptr;
    float textW = static_cast<float>(len) * 11.0f;
    if (SUCCEEDED(dwriteFactory_->CreateTextLayout(text, static_cast<UINT32>(len), fmtBadge_, 260.0f, 20.0f, &layout)) && layout) {
        DWRITE_TEXT_METRICS m = {};
        if (SUCCEEDED(layout->GetMetrics(&m))) textW = m.widthIncludingTrailingWhitespace;
        layout->Release();
    }
    float pillW = textW + 14.0f;
    float pillH = 20.0f;
    D2D1_RECT_F r = fromLeft
                        ? D2D1::RectF(x, cy - pillH * 0.5f, x + pillW, cy + pillH * 0.5f)
                        : D2D1::RectF(x - pillW, cy - pillH * 0.5f, x, cy + pillH * 0.5f);
    FillRounded(r, 10.0f, bg);
    DrawTextLine(text, r, fmtBadge_, fg, DWRITE_TEXT_ALIGNMENT_CENTER);
    x = fromLeft ? (r.right + 8.0f) : (r.left - 8.0f);
}

void MainWindow::DrawButton(const D2D1_RECT_F& r, const wchar_t* label, bool primary, bool danger, bool hovered,
                            IDWriteTextFormat* fmt, bool disabled) {
    if (disabled) {
        FillRounded(r, 8.0f, palette_.lockedSoft);
        StrokeRounded(r, 8.0f, palette_.border, 1.0f);
        DrawTextLine(label, r, fmt, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
        return;
    }
    if (primary) {
        Color bg = danger ? (hovered ? palette_.dangerHover : palette_.danger)
                          : (hovered ? palette_.accentHover : palette_.accent);
        FillRounded(r, 8.0f, bg);
        DrawTextLine(label, r, fmt, palette_.accentTextOn, DWRITE_TEXT_ALIGNMENT_CENTER);
    } else {
        FillRounded(r, 7.0f, hovered ? palette_.cardHoverBg : palette_.cardBg);
        StrokeRounded(r, 7.0f, hovered ? palette_.borderStrong : palette_.border, 1.0f);
        DrawTextLine(label, r, fmt, palette_.textPrimary, DWRITE_TEXT_ALIGNMENT_CENTER);
    }
}

void MainWindow::DrawCategoryIcon(CategoryId id, const D2D1_RECT_F& r, const Color& color) {
    float cx = (r.left + r.right) * 0.5f;
    float cy = (r.top + r.bottom) * 0.5f;
    float s = std::min(r.right - r.left, r.bottom - r.top) * 0.5f;
    brush_->SetColor(color.ToD2D());

    switch (id) {
        case CategoryId::SysTemp: {
            rt_->DrawLine(D2D1::Point2F(cx, cy - s * 0.72f), D2D1::Point2F(cx, cy + s * 0.72f), brush_, 1.8f);
            rt_->DrawLine(D2D1::Point2F(cx - s * 0.72f, cy), D2D1::Point2F(cx + s * 0.72f, cy), brush_, 1.8f);
            rt_->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(cx, cy), s * 0.34f, s * 0.34f), brush_, 1.6f);
            break;
        }
        case CategoryId::WinDeep: {
            float g = s * 0.14f;
            float b = s * 0.56f;
            rt_->FillRectangle(D2D1::RectF(cx - b, cy - b, cx - g, cy - g), brush_);
            rt_->FillRectangle(D2D1::RectF(cx + g, cy - b, cx + b, cy - g), brush_);
            rt_->FillRectangle(D2D1::RectF(cx - b, cy + g, cx - g, cy + b), brush_);
            rt_->FillRectangle(D2D1::RectF(cx + g, cy + g, cx + b, cy + b), brush_);
            break;
        }
        case CategoryId::InstallLeftovers: {
            D2D1_RECT_F box = D2D1::RectF(cx - s * 0.65f, cy - s * 0.55f, cx + s * 0.65f, cy + s * 0.65f);
            rt_->DrawRoundedRectangle(D2D1::RoundedRect(box, 2.5f, 2.5f), brush_, 1.6f);
            rt_->DrawLine(D2D1::Point2F(cx - s * 0.65f, cy - s * 0.12f), D2D1::Point2F(cx + s * 0.65f, cy - s * 0.12f), brush_, 1.5f);
            rt_->DrawLine(D2D1::Point2F(cx, cy - s * 0.12f), D2D1::Point2F(cx, cy + s * 0.65f), brush_, 1.4f);
            break;
        }
        case CategoryId::RegistryLeftovers: {
            float ys[3] = {cy - s * 0.45f, cy, cy + s * 0.45f};
            float ks[3] = {cx - s * 0.25f, cx + s * 0.25f, cx - s * 0.05f};
            for (int i = 0; i < 3; ++i) {
                rt_->DrawLine(D2D1::Point2F(cx - s * 0.7f, ys[i]), D2D1::Point2F(cx + s * 0.7f, ys[i]), brush_, 1.5f);
                rt_->FillEllipse(D2D1::Ellipse(D2D1::Point2F(ks[i], ys[i]), 2.8f, 2.8f), brush_);
            }
            break;
        }
        case CategoryId::BrokenShortcuts: {
            rt_->DrawRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(cx - s * 0.7f, cy - s * 0.2f, cx - s * 0.05f, cy + s * 0.35f), 3.0f, 3.0f), brush_, 1.6f);
            rt_->DrawRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(cx + s * 0.05f, cy - s * 0.35f, cx + s * 0.7f, cy + s * 0.2f), 3.0f, 3.0f), brush_, 1.6f);
            break;
        }
        case CategoryId::AppCaches: {
            rt_->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(cx, cy), s * 0.66f, s * 0.66f), brush_, 1.6f);
            rt_->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(cx, cy), s * 0.30f, s * 0.66f), brush_, 1.3f);
            rt_->DrawLine(D2D1::Point2F(cx - s * 0.65f, cy), D2D1::Point2F(cx + s * 0.65f, cy), brush_, 1.3f);
            break;
        }
        case CategoryId::DevCaches: {
            rt_->DrawLine(D2D1::Point2F(cx - s * 0.28f, cy - s * 0.48f), D2D1::Point2F(cx - s * 0.7f, cy), brush_, 1.7f);
            rt_->DrawLine(D2D1::Point2F(cx - s * 0.7f, cy), D2D1::Point2F(cx - s * 0.28f, cy + s * 0.48f), brush_, 1.7f);
            rt_->DrawLine(D2D1::Point2F(cx + s * 0.28f, cy - s * 0.48f), D2D1::Point2F(cx + s * 0.7f, cy), brush_, 1.7f);
            rt_->DrawLine(D2D1::Point2F(cx + s * 0.7f, cy), D2D1::Point2F(cx + s * 0.28f, cy + s * 0.48f), brush_, 1.7f);
            rt_->DrawLine(D2D1::Point2F(cx + s * 0.1f, cy - s * 0.56f), D2D1::Point2F(cx - s * 0.1f, cy + s * 0.56f), brush_, 1.5f);
            break;
        }
        case CategoryId::Count:
            break;
    }
}

void MainWindow::OnPaint() {
    if (!rt_ && !CreateD2DResources()) {
        smokeRenderOk_ = false;
        return;
    }

    hits_.clear();
    float w = DipWidth();
    float h = DipHeight();

    rt_->BeginDraw();
    rt_->Clear(palette_.windowBg.ToD2D());

    DrawHeader(w);
    if (activeTab_ == AppTab::SpaceDiff) {
        DrawSpaceSidebar(h);
        if (spaceSubMode_ == SpaceSubMode::DupHunter) DrawDupInspector(w, h);
        else DrawSpaceInspector(w, h);
    } else if (activeTab_ == AppTab::Uninstaller) {
        DrawUninstallerSidebar(h);
        DrawUninstallerInspector(w, h);
    } else if (activeTab_ == AppTab::StartupMgr) {
        DrawStartupSidebar(h);
        DrawStartupInspector(w, h);
    } else if (activeTab_ == AppTab::SecurityAudit) {
        DrawSecuritySidebar(h);
        DrawSecurityInspector(w, h);
    } else if (activeTab_ == AppTab::WslMgr) {
        DrawWslSidebar(h);
        DrawWslInspector(w, h);
    } else {
        DrawSidebar(h);
        DrawInspector(w, h);
    }
    DrawStatusBar(w, h);
    if(navOpen_)DrawNavigation(w,h);

    HRESULT hr = rt_->EndDraw();
    if (hr == D2DERR_RECREATE_TARGET) {
        DiscardDeviceResources();
        InvalidateRect(hwnd_, nullptr, FALSE);
        smokeRenderOk_ = false;
    } else {
        smokeRenderOk_ = SUCCEEDED(hr);
    }
}

void MainWindow::DrawHeader(float w) {
    D2D1_RECT_F hdr = D2D1::RectF(0.0f, 0.0f, w, kHeaderHeight);
    brush_->SetColor(palette_.headerBg.ToD2D());
    rt_->FillRectangle(hdr, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(0.0f, kHeaderHeight), D2D1::Point2F(w, kHeaderHeight), brush_, 1.0f);

    if (logo_) rt_->DrawBitmap(logo_, D2D1::RectF(17, 15, 63, 61));

    DrawTextLine(L"SysClean", D2D1::RectF(68.0f, 18.0f, 220.0f, 42.0f), fmtLogo_, palette_.textPrimary);
    DrawTextLine(sysclean::i18n::Text(L"空间管理与系统维护"), D2D1::RectF(68.0f, 42.0f, 340.0f, 58.0f), fmtCaption_, palette_.textMuted);

    auto menu=D2D1::RectF(280,20,437,56);
    int menuIdx=static_cast<int>(hits_.size());
    hits_.push_back({menu,HitKind::MenuToggle});
    DrawButton(menu,sysclean::i18n::Text(L"☰  全部功能"),true,false,hoveredHit_==menuIdx,fmtBodyBold_);
    // Quick navigation
    const bool isEnglish = (sysclean::i18n::CurrentLanguage() == sysclean::i18n::Language::English);
    float pillX = 18.0f;
    float pillY = isEnglish ? 103.0f : 92.0f;
    struct TabSpec { AppTab t; HitKind k; const wchar_t* label; float w; };
    const TabSpec tabs[6] = {
        {AppTab::Cleaner, HitKind::SwitchTabCleaner, sysclean::i18n::Text(L"垃圾清理"), 64.0f},
        {AppTab::SpaceDiff, HitKind::SwitchTabSpaceDiff, sysclean::i18n::Text(L"空间与去重"), 74.0f},
        {AppTab::Uninstaller, HitKind::SwitchTabUninstaller, sysclean::i18n::Text(L"应用卸载"), 66.0f},
        {AppTab::StartupMgr, HitKind::SwitchTabStartup, sysclean::i18n::Text(L"自启与注册表"), 80.0f},
        {AppTab::SecurityAudit, HitKind::SwitchTabSecurity, sysclean::i18n::Text(L"限制与安全"), 74.0f},
        {AppTab::WslMgr, HitKind::SwitchTabWsl, sysclean::i18n::Text(L"WSL 管家"), 68.0f}
    };
    float tabWidths[6] = {};
    float totalTabW = 0.0f;
    for (int i = 0; i < 6; ++i) {
        float tw = tabs[i].w;
        if (isEnglish) {
            tw = tabs[i].w * 1.45f;
            IDWriteTextLayout* layout = nullptr;
            const size_t len = wcslen(tabs[i].label);
            if (dwriteFactory_ &&
                SUCCEEDED(dwriteFactory_->CreateTextLayout(tabs[i].label, static_cast<UINT32>(len), fmtBadge_, 220.0f, 24.0f, &layout)) &&
                layout) {
                DWRITE_TEXT_METRICS m = {};
                if (SUCCEEDED(layout->GetMetrics(&m))) {
                    tw = std::max(tabs[i].w, m.widthIncludingTrailingWhitespace + 14.0f);
                }
                layout->Release();
            }
        }
        tabWidths[i] = tw;
        totalTabW += tw + (i > 0 ? 4.0f : 0.0f);
    }
    const float maxTabSpan = std::max(420.0f, w - 318.0f - pillX);
    const float widthScale = (isEnglish && totalTabW > maxTabSpan) ? (maxTabSpan / totalTabW) : 1.0f;
    for (int i = 0; i < 6; ++i) {
        const auto& ts = tabs[i];
        const float tw = tabWidths[i] * widthScale;
        D2D1_RECT_F tr = D2D1::RectF(pillX, pillY - 13.0f, pillX + tw, pillY + 13.0f);
        int idx = static_cast<int>(hits_.size());
        hits_.push_back({tr, ts.k, -1, -1});
        DrawButton(tr, ts.label, activeTab_ == ts.t, false, hoveredHit_ == idx, fmtBadge_);
        pillX = tr.right + 4.0f;
    }

    // Center Hero Zone
    float centerLeft = 472.0f;
    float centerRight = w - 234.0f;
    if (activeTab_ == AppTab::Uninstaller || activeTab_ == AppTab::StartupMgr ||
        activeTab_ == AppTab::SecurityAudit || activeTab_ == AppTab::WslMgr) {
        if (activeTab_ == AppTab::Uninstaller) DrawUninstallerHeader(w, centerLeft, centerRight);
        else if (activeTab_ == AppTab::StartupMgr) DrawStartupHeader(w, centerLeft, centerRight);
        else if (activeTab_ == AppTab::SecurityAudit) DrawSecurityHeader(w, centerLeft, centerRight);
        else DrawWslHeader(w, centerLeft, centerRight);

        float utilRight = w - 22.0f;
        D2D1_RECT_F themeBtn = D2D1::RectF(utilRight - 28.0f, 74.0f, utilRight, 100.0f);
        int thmIdx = static_cast<int>(hits_.size()); hits_.push_back({themeBtn, HitKind::ThemeToggle, -1, -1});
        DrawButton(themeBtn, palette_.isDark ? L"☀" : L"☾", false, false, hoveredHit_ == thmIdx, fmtBadge_);
        return;
    }
    if (activeTab_ == AppTab::SpaceDiff) {
        if (spaceSubMode_ == SpaceSubMode::DupHunter) {
            if (dupScanning_) {
                DupScanProgress dp;
                { std::lock_guard<std::mutex> lk(dupProgressMutex_); dp = dupProgress_; }
                DrawTextLine(sysclean::i18n::Diagnostic(dp.stage), D2D1::RectF(centerLeft, 22.0f, centerRight, 46.0f), fmtTitle_, palette_.textPrimary);
                DrawTextLine(sysclean::i18n::Text(L"已扫 ") + FormatCount(static_cast<size_t>(dp.filesScanned)) + sysclean::i18n::Text(L" 文件 · ") + dp.currentPath,
                             D2D1::RectF(centerLeft, 48.0f, centerRight, 68.0f), fmtCaption_, palette_.textMuted);
            } else {
                std::wstring title=dupReport_.metadataOnly?sysclean::i18n::Text(L"仅元数据 · 只读"):
                    std::wstring(sysclean::i18n::Text(L"已验证逻辑重复大小: "))+FormatBytes(dupReport_.TotalWastedBytes());
                DrawTextLine(title,D2D1::RectF(centerLeft, 18.0f, centerRight, 52.0f), fmtHero_, palette_.accent);
                DrawTextLine(std::to_wstring(dupReport_.duplicateGroups.size()) + sysclean::i18n::Text(dupReport_.metadataOnly?L" 组候选 · ":L" 组已验证重复 · ") +
                             std::to_wstring(dupReport_.topLargeFiles.size()) + sysclean::i18n::Text(L" 个大文件"),
                             D2D1::RectF(centerLeft, 55.0f, centerRight, 75.0f), fmtCaption_, palette_.textSecondary);
            }
            D2D1_RECT_F cta = D2D1::RectF(w - 22.0f - 192.0f, 22.0f, w - 22.0f, 62.0f);
            int ci = static_cast<int>(hits_.size());
            if (dupScanning_) {
                hits_.push_back({cta, HitKind::DupCancelScan, -1, -1});
                DrawButton(cta, sysclean::i18n::Text(L"取消重复扫描"), true, true, hoveredHit_ == ci, fmtCenterBtn_);
            } else {
                hits_.push_back({cta, HitKind::DupStartScan, -1, -1});
                DrawButton(cta, sysclean::i18n::Text(dupMetadataOnly_?L"扫描元数据":L"验证内容…"), true, false, hoveredHit_ == ci, fmtCenterBtn_);
            }
            float utilRight = w - 22.0f;
            D2D1_RECT_F themeBtn = D2D1::RectF(utilRight - 28.0f, 74.0f, utilRight, 100.0f);
            int thmIdx = static_cast<int>(hits_.size()); hits_.push_back({themeBtn, HitKind::ThemeToggle, -1, -1});
            DrawButton(themeBtn, palette_.isDark ? L"☀" : L"☾", false, false, hoveredHit_ == thmIdx, fmtBadge_);
            return;
        }
        if (spaceScanning_) {
            SpaceScanProgress sp;
            {
                std::lock_guard<std::mutex> lk(spaceProgressMutex_);
                sp = spaceProgress_;
            }
            DrawTextLine(sysclean::i18n::Text(L"正在多线程扫描目录树与空间分布..."), D2D1::RectF(centerLeft, 22.0f, centerRight, 46.0f), fmtTitle_, palette_.textPrimary);
            std::wstring sub = sysclean::i18n::Text(L"已扫描 ") + FormatCount(static_cast<size_t>(sp.dirsScanned)) + sysclean::i18n::Text(L" 目录 · ") +
                               FormatCount(static_cast<size_t>(sp.filesScanned)) + sysclean::i18n::Text(L" 文件 · ") +
                               FormatBytes(sp.bytesScanned);
            DrawTextLine(sub + L"  ·  " + sp.currentDir, D2D1::RectF(centerLeft, 48.0f, centerRight, 68.0f), fmtCaption_, palette_.textMuted);
            D2D1_RECT_F track = D2D1::RectF(centerLeft, 78.0f, centerRight, 87.0f);
            FillRounded(track, 4.5f, palette_.trackBg);
            float tw = track.right - track.left;
            float segW = 120.0f;
            float sx = track.left + std::fmod(animPhase_ * 170.0f, std::max(40.0f, tw - segW));
            FillRounded(D2D1::RectF(sx, track.top, std::min(track.right, sx + segW), track.bottom), 4.5f, palette_.accent);
        } else if (!diffTree_.nodes.empty()) {
            if (diffTree_.hasBaseline) {
                int64_t delta = diffTree_.nodes[0].deltaBytes;
                Color dc = delta > 0 ? palette_.deep : (delta < 0 ? palette_.safe : palette_.textSecondary);
                std::wstring hero = (delta > 0 ? sysclean::i18n::Text(L"净增 ") : (delta < 0 ? sysclean::i18n::Text(L"净减 ") : sysclean::i18n::Text(L"无变化 "))) + FormatSignedBytes(delta);
                DrawTextLine(hero, D2D1::RectF(centerLeft, 18.0f, centerRight, 52.0f), fmtHero_, dc);
                std::wstring sub = sysclean::i18n::Text(L"最新 ") + FormatUnixTimestampShort(diffTree_.newTimestampUnix) + L" (" +
                                   FormatBytes(diffTree_.nodes[0].newBytes) + sysclean::i18n::Text(L")  对比  基准 ") +
                                   FormatUnixTimestampShort(diffTree_.oldTimestampUnix) + L" (" +
                                   FormatBytes(diffTree_.nodes[0].oldBytes) + L")";
                DrawTextLine(sub, D2D1::RectF(centerLeft, 56.0f, centerRight, 76.0f), fmtCaption_, palette_.textSecondary);
            } else {
                DrawTextLine(sysclean::i18n::Text(L"逻辑占用 ") + FormatBytes(diffTree_.nodes[0].newBytes),
                             D2D1::RectF(centerLeft, 18.0f, centerRight, 52.0f), fmtHero_, palette_.accent);
                std::wstring sub = sysclean::i18n::Text(L"目标: ") + diffTree_.rootPath + sysclean::i18n::Text(L" · 共 ") +
                                   FormatCount(diffTree_.nodes[0].newFiles) + sysclean::i18n::Text(L" 个文件 · 再新建一次快照即可对比增减");
                DrawTextLine(sub, D2D1::RectF(centerLeft, 56.0f, centerRight, 76.0f), fmtCaption_, palette_.textSecondary);
            }
        } else {
            DrawTextLine(sysclean::i18n::Text(L"历史空间快照与目录增减比对分析"), D2D1::RectF(centerLeft, 32.0f, centerRight, 56.0f), fmtTitle_, palette_.textPrimary);
            DrawTextLine(sysclean::i18n::Text(L"空间快照为逻辑统计，权限、链接和扫描上限会限制覆盖范围。"), D2D1::RectF(centerLeft, 59.0f, centerRight, 79.0f), fmtCaption_, palette_.textMuted);
        }

        // Right CTA for Space Diff
        D2D1_RECT_F ctaRect = D2D1::RectF(w - 22.0f - 192.0f, 22.0f, w - 22.0f, 62.0f);
        int ctaIdx = static_cast<int>(hits_.size());
        if (spaceScanning_) {
            hits_.push_back({ctaRect, HitKind::SpaceCancelSnapshot, -1, -1});
            DrawButton(ctaRect, sysclean::i18n::Text(L"取消快照扫描"), true, true, hoveredHit_ == ctaIdx, fmtCenterBtn_);
        } else {
            hits_.push_back({ctaRect, HitKind::SpaceStartSnapshot, -1, -1});
            DrawButton(ctaRect, sysclean::i18n::Text(L"新建空间快照"), true, false, hoveredHit_ == ctaIdx, fmtCenterBtn_);
        }

        float utilRight = w - 22.0f;
        D2D1_RECT_F themeBtn = D2D1::RectF(utilRight - 28.0f, 74.0f, utilRight, 100.0f);
        int thmIdx = static_cast<int>(hits_.size()); hits_.push_back({themeBtn, HitKind::ThemeToggle, -1, -1});
        DrawButton(themeBtn, palette_.isDark ? L"☀" : L"☾", false, false, hoveredHit_ == thmIdx, fmtBadge_);
        std::wstring adminBadge = isAdmin_ ? sysclean::i18n::Text(L"● 管理员") : sysclean::i18n::Text(L"▲ 未提权");
        DrawTextLine(adminBadge, D2D1::RectF(themeBtn.left - 80.0f, 74.0f, themeBtn.left - 8.0f, 100.0f),
                     fmtCaption_, isAdmin_ ? palette_.safe : palette_.moderate, DWRITE_TEXT_ALIGNMENT_TRAILING);
        return;
    }
    float trackRight = std::min(centerRight, w - 312.0f);
    if (trackRight < centerLeft + 100.0f) trackRight = centerRight;

    if (phase_ == AppPhase::Scanning || phase_ == AppPhase::Cleaning) {
        ProgressEvent prog;
        {
            std::lock_guard<std::mutex> lk(progressMutex_);
            prog = progress_;
        }
        double pctClamped = std::clamp(prog.progress01, 0.0, 1.0);
        int pctInt = static_cast<int>(pctClamped * 100.0 + 0.5);
        std::wstring pctStr = std::to_wstring(pctInt) + L"%";
        std::wstring bytesLabel = (phase_ == AppPhase::Scanning)
                                      ? (sysclean::i18n::Text(L"已发现 ") + FormatBytes(prog.liveBytes))
                                      : ((cleaningUseRecycleBin_ ? sysclean::i18n::Text(L"已移入回收站 ") : sysclean::i18n::Text(L"已释放 ")) + FormatBytes(prog.liveBytes));
        std::wstring countLabel = prog.totalCount > 0
                                      ? (L" · " + FormatCount(prog.processedCount) + L"/" + FormatCount(prog.totalCount))
                                      : L"";
        DrawTextLine(prog.phase, D2D1::RectF(centerLeft, 22.0f, centerRight - 72.0f, 46.0f), fmtTitle_, palette_.textPrimary);
        DrawTextLine(pctStr, D2D1::RectF(centerRight - 70.0f, 18.0f, centerRight, 46.0f), fmtTitle_,
                     phase_ == AppPhase::Scanning ? palette_.accent : palette_.safe, DWRITE_TEXT_ALIGNMENT_TRAILING);
        DrawTextLine(bytesLabel + countLabel + L"  ·  " + prog.currentTarget,
                     D2D1::RectF(centerLeft, 48.0f, centerRight, 68.0f), fmtCaption_, palette_.textMuted);

        D2D1_RECT_F track = D2D1::RectF(centerLeft, 78.0f, trackRight, 87.0f);
        FillRounded(track, 4.5f, palette_.trackBg);
        float tw = track.right - track.left;
        D2D1_RECT_F bar = D2D1::RectF(track.left, track.top,
                                      track.left + static_cast<float>(tw * std::max(0.03, pctClamped)), track.bottom);
        FillRounded(bar, 4.5f, phase_ == AppPhase::Scanning ? palette_.accent : palette_.safe);

        float sweepSpan = std::max(40.0f, bar.right - bar.left);
        float sweepX = track.left + std::fmod(animPhase_ * 140.0f, sweepSpan);
        D2D1_RECT_F glow = D2D1::RectF(sweepX, track.top, std::min(bar.right, sweepX + 56.0f), track.bottom);
        if (glow.right > glow.left) FillRounded(glow, 4.5f, Color{1, 1, 1, 0.28f});
    } else if (phase_ == AppPhase::Ready) {
        std::wstring hero = sysclean::i18n::Text(L"已选 ") + FormatBytes(report_.TotalSelectedBytes());
        DrawTextLine(hero, D2D1::RectF(centerLeft, 18.0f, centerRight, 52.0f), fmtHero_, palette_.accent);
        std::wstring sub = sysclean::i18n::Text(L"共发现 ") + FormatBytes(report_.TotalDiscoveredBytes()) + L" · " +
                           FormatCount(report_.TotalDiscoveredItems()) + sysclean::i18n::Text(L" 项  (已选 ") +
                           FormatCount(report_.TotalSelectedItems()) + sysclean::i18n::Text(L" 项)");
        DrawTextLine(sub, D2D1::RectF(centerLeft, 53.0f, centerRight, 72.0f), fmtCaption_, palette_.textSecondary);

        D2D1_RECT_F track = D2D1::RectF(centerLeft, 81.0f, trackRight, 89.0f);
        FillRounded(track, 4.0f, palette_.trackBg);
        uint64_t total = report_.TotalDiscoveredBytes();
        if (total > 0) {
            float sx = track.left;
            float fullW = track.right - track.left;
            for (int i = 0; i < static_cast<int>(CategoryId::Count); ++i) {
                uint64_t cb = report_.CategoryTotalBytes(static_cast<CategoryId>(i));
                if (cb == 0) continue;
                float segW = std::max(4.0f, fullW * static_cast<float>(cb) / static_cast<float>(total));
                float ex = std::min(track.right, sx + segW);
                brush_->SetColor(palette_.categoryColors[i].ToD2D());
                rt_->FillRectangle(D2D1::RectF(sx, track.top, ex, track.bottom), brush_);
                sx = ex + 1.0f;
                if (sx >= track.right) break;
            }
        }
    } else if (phase_ == AppPhase::Done) {
        bool hasIssues = (lastClean_.errorsCount > 0 ||
                          lastClean_.itemsSkippedLocked > 0 ||
                          lastClean_.itemsSkippedUnsupported > 0);
        std::wstring hero;
        if (lastClean_.bytesFreed > 0 && lastClean_.bytesRecycled > 0) {
            hero = sysclean::i18n::Text(L"释放 ") + FormatBytes(lastClean_.bytesFreed) + sysclean::i18n::Text(L" · 回收 ") + FormatBytes(lastClean_.bytesRecycled);
        } else if (lastClean_.bytesRecycled > 0 || lastClean_.itemsRecycled > 0) {
            hero = sysclean::i18n::Text(L"已移入回收站 ") + FormatBytes(lastClean_.bytesRecycled);
        } else {
            hero = sysclean::i18n::Text(L"已释放 ") + FormatBytes(lastClean_.bytesFreed);
        }
        Color heroCol = (lastClean_.cancelled || hasIssues)
                            ? palette_.moderate
                            : (lastClean_.bytesFreed > 0 ? palette_.safe : palette_.accent);
        DrawTextLine(hero, D2D1::RectF(centerLeft, 20.0f, centerRight, 54.0f), fmtHero_, heroCol);

        std::wstring sub = lastClean_.cancelled
                               ? sysclean::i18n::Text(L"清理已取消")
                               : (hasIssues ? sysclean::i18n::Text(L"存在未完成或跳过项") : sysclean::i18n::Text(L"所选项目已处理完毕"));
        if (lastClean_.itemsCleaned > 0 || lastClean_.itemsRecycled == 0) {
            sub += sysclean::i18n::Text(L" · 永久清理 ") + FormatCount(lastClean_.itemsCleaned) + sysclean::i18n::Text(L" 项");
        }
        if (lastClean_.itemsRecycled > 0) {
            sub += sysclean::i18n::Text(L" · 移入回收站 ") + FormatCount(lastClean_.itemsRecycled) + sysclean::i18n::Text(L" 项");
        }
        if (lastClean_.itemsSkippedLocked > 0) {
            sub += sysclean::i18n::Text(L" · 跳过占用 ") + FormatCount(lastClean_.itemsSkippedLocked) + sysclean::i18n::Text(L" 项");
        }
        if (lastClean_.itemsSkippedUnsupported > 0) {
            sub += sysclean::i18n::Text(L" · 不支持 ") + FormatCount(lastClean_.itemsSkippedUnsupported) + sysclean::i18n::Text(L" 项");
        }
        if (lastClean_.errorsCount > 0) {
            sub += sysclean::i18n::Text(L" · 错误 ") + FormatCount(lastClean_.errorsCount) + sysclean::i18n::Text(L" 项");
        }
        DrawTextLine(sub, D2D1::RectF(centerLeft, 58.0f, centerRight, 78.0f), fmtCaption_, palette_.textSecondary);
    } else {
        DrawTextLine(sysclean::i18n::Text(L"搜索并分类清理系统缓存、安装残留与无效快捷方式"), D2D1::RectF(centerLeft, 32.0f, centerRight, 56.0f), fmtTitle_, palette_.textPrimary);
        DrawTextLine(sysclean::i18n::Text(L"支持关键字过滤、按分类自由多选、实时清理进度与自动 .reg 注册表备份"), D2D1::RectF(centerLeft, 59.0f, centerRight, 79.0f), fmtCaption_, palette_.textMuted);
    }

    // Right Primary CTA
    float ctaW = 192.0f;
    float ctaH = 40.0f;
    D2D1_RECT_F ctaRect = D2D1::RectF(w - 22.0f - ctaW, 22.0f, w - 22.0f, 22.0f + ctaH);
    bool isBusy = (phase_ == AppPhase::Scanning || phase_ == AppPhase::Cleaning);
    bool ctaDisabled = false;
    std::wstring ctaLabel;
    if (isBusy) {
        ctaLabel = sysclean::i18n::Text(L"取消操作");
    } else if (phase_ == AppPhase::Ready && !report_.rules.empty()) {
        size_t selCount = report_.TotalSelectedItems();
        uint64_t selBytes = report_.TotalSelectedBytes();
        if (selCount == 0) {
            ctaLabel = sysclean::i18n::Text(L"请勾选清理项");
            ctaDisabled = true;
        } else if (selBytes > 0) {
            ctaLabel = (useRecycleBin_ ? sysclean::i18n::Text(L"移入回收站 (") : sysclean::i18n::Text(L"立即清理 (")) + FormatBytes(selBytes) + L")";
        } else {
            ctaLabel = (useRecycleBin_ ? sysclean::i18n::Text(L"移入回收站 (") : sysclean::i18n::Text(L"立即清理 (")) + FormatCount(selCount) + sysclean::i18n::Text(L" 项)");
        }
    } else if (phase_ == AppPhase::Done || (phase_ == AppPhase::Ready && report_.rules.empty())) {
        ctaLabel = sysclean::i18n::Text(L"重新搜索扫描");
    } else {
        ctaLabel = sysclean::i18n::Text(L"开始搜索扫描");
    }

    int ctaIdx = static_cast<int>(hits_.size());
    if (!ctaDisabled) hits_.push_back({ctaRect, HitKind::PrimaryButton, -1, -1});
    DrawButton(ctaRect, ctaLabel.c_str(), true, isBusy, hoveredHit_ == ctaIdx, fmtCenterBtn_, ctaDisabled);

    // Utility mini-buttons row below CTA
    float utilRight = w - 22.0f;
    D2D1_RECT_F themeBtn = D2D1::RectF(utilRight - 28.0f, 74.0f, utilRight, 100.0f);
    D2D1_RECT_F backupBtn = D2D1::RectF(themeBtn.left - 40.0f, 74.0f, themeBtn.left - 5.0f, 100.0f);
    D2D1_RECT_F recycleBtn = D2D1::RectF(backupBtn.left - 76.0f, 74.0f, backupBtn.left - 5.0f, 100.0f);
    D2D1_RECT_F emptyBinBtn = D2D1::RectF(recycleBtn.left - 77.0f, 74.0f, recycleBtn.left - 5.0f, 100.0f);

    int thmIdx = static_cast<int>(hits_.size()); hits_.push_back({themeBtn, HitKind::ThemeToggle, -1, -1});
    int bkpIdx = static_cast<int>(hits_.size()); hits_.push_back({backupBtn, HitKind::BackupButton, -1, -1});
    int recIdx = static_cast<int>(hits_.size()); hits_.push_back({recycleBtn, HitKind::RecycleToggle, -1, -1});
    int empIdx = -1;
    if (!isBusy) {
        empIdx = static_cast<int>(hits_.size());
        hits_.push_back({emptyBinBtn, HitKind::EmptyRecycleBinButton, -1, -1});
    }

    if (phase_ == AppPhase::Ready && !report_.rules.empty()) {
        D2D1_RECT_F rescanBtn = D2D1::RectF(emptyBinBtn.left - 57.0f, 74.0f, emptyBinBtn.left - 5.0f, 100.0f);
        int rsIdx = static_cast<int>(hits_.size());
        hits_.push_back({rescanBtn, HitKind::RescanButton, -1, -1});
        DrawButton(rescanBtn, sysclean::i18n::Text(L"↻ 重扫"), false, false, hoveredHit_ == rsIdx, fmtBadge_);
    }

    DrawButton(emptyBinBtn, sysclean::i18n::Text(L"清空回收站"), false, false, empIdx >= 0 && hoveredHit_ == empIdx, fmtBadge_, isBusy || useRecycleBin_);
    DrawButton(recycleBtn, useRecycleBin_ ? sysclean::i18n::Text(L"回收站:开") : sysclean::i18n::Text(L"回收站:关"), false, false, hoveredHit_ == recIdx, fmtBadge_);
    DrawButton(backupBtn, sysclean::i18n::Text(L"备份"), false, false, hoveredHit_ == bkpIdx, fmtBadge_);
    DrawButton(themeBtn, palette_.isDark ? L"☀" : L"☾", false, false, hoveredHit_ == thmIdx, fmtBadge_);
}

void MainWindow::DrawSidebar(float h) {
    D2D1_RECT_F sb = D2D1::RectF(0.0f, kHeaderHeight + 1.0f, kSidebarWidth, h - kStatusBarHeight);
    brush_->SetColor(palette_.sidebarBg.ToD2D());
    rt_->FillRectangle(sb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(kSidebarWidth, kHeaderHeight), D2D1::Point2F(kSidebarWidth, h - kStatusBarHeight), brush_, 1.0f);

    float y = kHeaderHeight + 14.0f;

    // Overview card
    D2D1_RECT_F ov = D2D1::RectF(12.0f, y, kSidebarWidth - 12.0f, y + 44.0f);
    int ovIdx = static_cast<int>(hits_.size());
    hits_.push_back({ov, HitKind::SelectAllOverview, -1, -1});
    bool ovActive = (selectedCategory_ == -1);
    if (ovActive || hoveredHit_ == ovIdx) {
        FillRounded(ov, 8.0f, ovActive ? palette_.cardActiveBg : palette_.cardHoverBg);
    }
    if (ovActive) {
        FillRounded(D2D1::RectF(ov.left + 2.0f, ov.top + 10.0f, ov.left + 5.5f, ov.bottom - 10.0f), 2.0f, palette_.accent);
    }
    DrawTextLine(sysclean::i18n::Text(L"全部概览"), D2D1::RectF(ov.left + 16.0f, ov.top, ov.right - 96.0f, ov.bottom), fmtBodyBold_, palette_.textPrimary);
    DrawTextLine(FormatBytes(report_.TotalDiscoveredBytes()), D2D1::RectF(ov.right - 94.0f, ov.top, ov.right - 12.0f, ov.bottom),
                 fmtRightBody_, report_.TotalDiscoveredBytes() > 0 ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
    y += 52.0f;

    float itemH = 56.0f;
    for (int i = 0; i < static_cast<int>(CategoryId::Count); ++i) {
        auto catId = static_cast<CategoryId>(i);
        const auto& meta = GetCategoryMeta(catId);
        D2D1_RECT_F card = D2D1::RectF(12.0f, y, kSidebarWidth - 12.0f, y + itemH);
        bool active = (selectedCategory_ == i);

        int cardHitIdx = static_cast<int>(hits_.size());
        hits_.push_back({card, HitKind::SelectCategory, i, -1});

        D2D1_RECT_F cb = D2D1::RectF(card.left + 10.0f, card.top + (itemH - 18.0f) * 0.5f,
                                     card.left + 28.0f, card.top + (itemH + 18.0f) * 0.5f);
        int cbHitIdx = static_cast<int>(hits_.size());
        hits_.push_back({cb, HitKind::CategoryCheckbox, i, -1});

        if (active || hoveredHit_ == cardHitIdx || hoveredHit_ == cbHitIdx) {
            FillRounded(card, 8.0f, active ? palette_.cardActiveBg : palette_.cardHoverBg);
        }
        if (active) {
            FillRounded(D2D1::RectF(card.left + 2.0f, card.top + 12.0f, card.left + 5.5f, card.bottom - 12.0f), 2.0f, palette_.categoryColors[i]);
        }

        size_t cnt = report_.CategoryItemCount(catId);
        uint64_t totalBytes = report_.CategoryTotalBytes(catId);
        uint64_t selBytes = report_.CategorySelectedBytes(catId);

        DrawCheckbox(cb, report_.CategoryCheckState(catId), cnt == 0, hoveredHit_ == cbHitIdx);
        DrawCategoryIcon(catId, D2D1::RectF(cb.right + 8.0f, card.top + 16.0f, cb.right + 28.0f, card.top + 40.0f), palette_.categoryColors[i]);

        DrawTextLine(sysclean::i18n::Display(meta.title), D2D1::RectF(cb.right + 34.0f, card.top + 9.0f, card.right - 74.0f, card.top + 30.0f),
                     fmtBodyBold_, palette_.textPrimary);

        std::wstring sub;
        if (cnt == 0) sub = sysclean::i18n::Text(L"未发现可清理项");
        else if (selBytes > 0 && selBytes < totalBytes) sub = sysclean::i18n::Text(L"已选 ") + FormatBytes(selBytes) + L" · " + FormatCount(cnt) + sysclean::i18n::Text(L" 项");
        else sub = FormatCount(cnt) + sysclean::i18n::Text(L" 项可清理");
        DrawTextLine(sub, D2D1::RectF(cb.right + 34.0f, card.top + 30.0f, card.right - 74.0f, card.top + 48.0f),
                     fmtCaption_, palette_.textMuted);

        DrawTextLine(totalBytes > 0 ? FormatBytes(totalBytes) : (cnt > 0 ? (std::to_wstring(cnt) + sysclean::i18n::Text(L" 项")) : L"0 B"),
                     D2D1::RectF(card.right - 78.0f, card.top, card.right - 10.0f, card.bottom),
                     fmtRightBody_, (totalBytes > 0 || cnt > 0) ? palette_.textPrimary : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);

        y += itemH + 4.0f;
    }
}

void MainWindow::DrawScanProgressBoard(const D2D1_RECT_F& view, const ProgressEvent& prog) {
    float padX = 28.0f;
    float cardW = (view.right - view.left) - padX * 2.0f;
    float x = view.left + padX;
    float y = view.top + 22.0f;

    // Top summary card
    D2D1_RECT_F topCard = D2D1::RectF(x, y, x + cardW, y + 96.0f);
    FillRounded(topCard, 12.0f, palette_.cardBg);
    StrokeRounded(topCard, 12.0f, palette_.border, 1.0f);

    double pct = std::clamp(prog.progress01, 0.0, 1.0);
    std::wstring pctStr = std::to_wstring(static_cast<int>(pct * 100.0 + 0.5)) + L"%";
    DrawTextLine(pctStr, D2D1::RectF(topCard.left + 22.0f, topCard.top + 14.0f, topCard.left + 120.0f, topCard.top + 52.0f),
                 fmtHero_, palette_.accent);
    DrawTextLine(prog.phase, D2D1::RectF(topCard.left + 118.0f, topCard.top + 16.0f, topCard.right - 160.0f, topCard.top + 40.0f),
                 fmtTitle_, palette_.textPrimary);
    DrawTextLine(sysclean::i18n::Text(L"已发现 ") + FormatBytes(prog.liveBytes),
                 D2D1::RectF(topCard.right - 160.0f, topCard.top + 16.0f, topCard.right - 22.0f, topCard.top + 40.0f),
                 fmtRightBody_, palette_.accent, DWRITE_TEXT_ALIGNMENT_TRAILING);
    DrawTextLine(prog.currentTarget,
                 D2D1::RectF(topCard.left + 118.0f, topCard.top + 40.0f, topCard.right - 22.0f, topCard.top + 58.0f),
                 fmtMono_, palette_.textMuted);

    D2D1_RECT_F track = D2D1::RectF(topCard.left + 22.0f, topCard.top + 68.0f, topCard.right - 22.0f, topCard.top + 78.0f);
    FillRounded(track, 5.0f, palette_.trackBg);
    float tw = track.right - track.left;
    D2D1_RECT_F fill = D2D1::RectF(track.left, track.top,
                                   track.left + static_cast<float>(tw * std::max(0.03, pct)), track.bottom);
    FillRounded(fill, 5.0f, palette_.accent);

    y = topCard.bottom + 14.0f;

    // 7-category live status rows
    for (int i = 0; i < static_cast<int>(CategoryId::Count); ++i) {
        auto catId = static_cast<CategoryId>(i);
        const auto& meta = GetCategoryMeta(catId);
        D2D1_RECT_F row = D2D1::RectF(x, y, x + cardW, y + 48.0f);
        uint8_t st = prog.categoryState[i];
        FillRounded(row, 8.0f, st == 1 ? palette_.cardActiveBg : palette_.cardBg);
        StrokeRounded(row, 8.0f, st == 1 ? palette_.accent : palette_.border, 1.0f);

        DrawCategoryIcon(catId, D2D1::RectF(row.left + 14.0f, row.top + 13.0f, row.left + 34.0f, row.top + 35.0f), palette_.categoryColors[i]);
        DrawTextLine(sysclean::i18n::Display(meta.title), D2D1::RectF(row.left + 44.0f, row.top, row.left + 230.0f, row.bottom), fmtBodyBold_, palette_.textPrimary);

        if (st == 2) {
            DrawTextLine(sysclean::i18n::Text(L"✓ 搜索完成"), D2D1::RectF(row.left + 230.0f, row.top, row.right - 190.0f, row.bottom), fmtCaption_, palette_.safe);
            std::wstring res = FormatBytes(prog.categoryBytes[i]) + L" · " + FormatCount(prog.categoryItems[i]) + sysclean::i18n::Text(L" 项");
            DrawTextLine(res, D2D1::RectF(row.right - 190.0f, row.top, row.right - 18.0f, row.bottom),
                         fmtRightBody_, palette_.textPrimary, DWRITE_TEXT_ALIGNMENT_TRAILING);
        } else if (st == 1) {
            DrawTextLine(sysclean::i18n::Text(L"⟳ 正在搜索..."), D2D1::RectF(row.left + 230.0f, row.top, row.right - 18.0f, row.bottom), fmtBodyBold_, palette_.accent);
        } else {
            DrawTextLine(sysclean::i18n::Text(L"○ 等待中"), D2D1::RectF(row.left + 230.0f, row.top, row.right - 18.0f, row.bottom), fmtCaption_, palette_.textMuted);
        }
        y += 54.0f;
    }
    contentHeight_ = y - view.top;
}

void MainWindow::DrawCleanProgressCard(const D2D1_RECT_F& view, const ProgressEvent& prog) {
    float padX = 28.0f;
    float cardW = (view.right - view.left) - padX * 2.0f;
    float x = view.left + padX;
    float y = view.top + 46.0f;

    D2D1_RECT_F card = D2D1::RectF(x, y, x + cardW, y + 168.0f);
    FillRounded(card, 14.0f, palette_.cardBg);
    StrokeRounded(card, 14.0f, palette_.borderStrong, 1.0f);

    double pct = std::clamp(prog.progress01, 0.0, 1.0);
    std::wstring pctStr = std::to_wstring(static_cast<int>(pct * 100.0 + 0.5)) + L"%";
    Color progColor = cleaningUseRecycleBin_ ? palette_.accent : palette_.safe;
    DrawTextLine(pctStr, D2D1::RectF(card.left + 26.0f, card.top + 20.0f, card.left + 130.0f, card.top + 60.0f),
                 fmtHero_, progColor);
    DrawTextLine((cleaningUseRecycleBin_ ? sysclean::i18n::Text(L"已移入回收站 ") : sysclean::i18n::Text(L"已释放 ")) + FormatBytes(prog.liveBytes),
                 D2D1::RectF(card.right - 260.0f, card.top + 24.0f, card.right - 26.0f, card.top + 56.0f),
                 fmtTitle_, progColor, DWRITE_TEXT_ALIGNMENT_TRAILING);

    D2D1_RECT_F track = D2D1::RectF(card.left + 26.0f, card.top + 72.0f, card.right - 26.0f, card.top + 84.0f);
    FillRounded(track, 6.0f, palette_.trackBg);
    float tw = track.right - track.left;
    D2D1_RECT_F bar = D2D1::RectF(track.left, track.top,
                                  track.left + static_cast<float>(tw * std::max(0.03, pct)), track.bottom);
    FillRounded(bar, 6.0f, progColor);
    float sweepSpan = std::max(40.0f, bar.right - bar.left);
    float sweepX = track.left + std::fmod(animPhase_ * 160.0f, sweepSpan);
    D2D1_RECT_F glow = D2D1::RectF(sweepX, track.top, std::min(bar.right, sweepX + 64.0f), track.bottom);
    if (glow.right > glow.left) FillRounded(glow, 6.0f, Color{1, 1, 1, 0.26f});

    std::wstring countInfo = sysclean::i18n::Text(L"已处理项目：") + FormatCount(prog.processedCount) + L" / " + FormatCount(prog.totalCount) + sysclean::i18n::Text(L" 项");
    DrawTextLine(countInfo, D2D1::RectF(card.left + 26.0f, card.top + 98.0f, card.right - 26.0f, card.top + 118.0f),
                 fmtBodyBold_, palette_.textPrimary);
    DrawTextLine(prog.phase, D2D1::RectF(card.left + 26.0f, card.top + 120.0f, card.right - 26.0f, card.top + 138.0f),
                 fmtCaption_, palette_.textSecondary);
    DrawTextLine(prog.currentTarget, D2D1::RectF(card.left + 26.0f, card.top + 139.0f, card.right - 26.0f, card.top + 157.0f),
                 fmtMono_, palette_.textMuted);

    contentHeight_ = (card.bottom + 24.0f) - view.top;
}

void MainWindow::DrawRuleCard(size_t ri, int catColorIdx, float left, float cardW, float& y,
                              const D2D1_RECT_F& view, std::wstring_view qLower) {
    const auto& rule = report_.rules[ri];
    auto visibleIdxs = GetVisibleItemIndices(rule, qLower);
    bool autoExpandedBySearch = (!qLower.empty() && !RuleSelfMatchesSearch(rule, qLower) && !visibleIdxs.empty());
    bool isExpanded = rule.expanded || autoExpandedBySearch;

    size_t expandCount = isExpanded ? std::min(visibleIdxs.size(), kMaxExpandedItems) : 0;
    bool hasOverflow = isExpanded && visibleIdxs.size() > kMaxExpandedItems;
    float expandH = isExpanded ? (expandCount * kRuleItemHeight + (hasOverflow ? 28.0f : 8.0f)) : 0.0f;
    float totalCardH = kRuleCardHeight + expandH;

    D2D1_RECT_F cardRect = D2D1::RectF(left, y, left + cardW, y + totalCardH);
    D2D1_RECT_F hdrRect = D2D1::RectF(cardRect.left, cardRect.top, cardRect.right, cardRect.top + kRuleCardHeight);

    if (cardRect.bottom >= view.top - 20.0f && cardRect.top <= view.bottom + 20.0f) {
        FillRounded(cardRect, 10.0f, palette_.cardBg);
        StrokeRounded(cardRect, 10.0f, palette_.border, 1.0f);

        // Left category color accent strip
        if (catColorIdx >= 0 && catColorIdx < static_cast<int>(CategoryId::Count)) {
            FillRounded(D2D1::RectF(cardRect.left + 1.0f, cardRect.top + 12.0f, cardRect.left + 4.5f, cardRect.bottom - 12.0f),
                        2.0f, palette_.categoryColors[catColorIdx]);
        }

        int hdrHit = -1;
        int cbHit = -1;
        if (hdrRect.bottom > view.top && hdrRect.top < view.bottom) {
            D2D1_RECT_F cb = D2D1::RectF(hdrRect.left + 15.0f, hdrRect.top + 25.0f,
                                         hdrRect.left + 33.0f, hdrRect.top + 43.0f);
            hdrHit = PushClippedHit(hdrRect, view, HitKind::RuleHeader, static_cast<int>(ri), -1);
            cbHit = PushClippedHit(cb, view, HitKind::RuleCheckbox, static_cast<int>(ri), -1);

            if (hdrHit >= 0 && hoveredHit_ == hdrHit) {
                FillRounded(hdrRect, 10.0f, palette_.cardHoverBg);
            }
            // Compute tri-state across visible items
            size_t visSel = 0;
            for (size_t idx : visibleIdxs) {
                if (rule.items[idx].selected) ++visSel;
            }
            int chk = (visibleIdxs.empty() || visSel == 0) ? 0 : (visSel == visibleIdxs.size() ? 2 : 1);
            DrawCheckbox(cb, chk, rule.lockedByPrivilege, cbHit >= 0 && hoveredHit_ == cbHit);
        }

        float tx = hdrRect.left + 46.0f;
        float titleW = std::min(340.0f, cardW - 280.0f);
        DrawTextLine(rule.name, D2D1::RectF(tx, hdrRect.top + 11.0f, tx + titleW, hdrRect.top + 34.0f),
                     fmtBodyBold_, palette_.textPrimary);

        float px = hdrRect.right - 166.0f;
        if (rule.lockedByPrivilege) {
            DrawPillBadge(px, hdrRect.top + 22.0f, sysclean::i18n::Text(L"需管理员权限"), palette_.locked, palette_.lockedSoft, false);
        } else if (rule.risk == RiskLevel::Safe) {
            DrawPillBadge(px, hdrRect.top + 22.0f, sysclean::i18n::Text(L"安全推荐"), palette_.safe, palette_.safeSoft, false);
        } else if (rule.risk == RiskLevel::Moderate) {
            DrawPillBadge(px, hdrRect.top + 22.0f, sysclean::i18n::Text(L"建议确认"), palette_.moderate, palette_.moderateSoft, false);
        } else {
            DrawPillBadge(px, hdrRect.top + 22.0f, sysclean::i18n::Text(L"系统深层"), palette_.deep, palette_.deepSoft, false);
        }

        DrawTextLine(rule.description, D2D1::RectF(tx, hdrRect.top + 35.0f, hdrRect.right - 174.0f, hdrRect.top + 56.0f),
                     fmtCaption_, palette_.textMuted);

        uint64_t rBytes = rule.TotalBytes();
        DrawTextLine(rBytes > 0 ? FormatBytes(rBytes) : (FormatCount(rule.items.size()) + sysclean::i18n::Text(L" 项")),
                     D2D1::RectF(hdrRect.right - 162.0f, hdrRect.top + 12.0f, hdrRect.right - 34.0f, hdrRect.top + 36.0f),
                     fmtRightBody_, palette_.textPrimary, DWRITE_TEXT_ALIGNMENT_TRAILING);
        DrawTextLine(FormatRuleSummary(rule),
                     D2D1::RectF(hdrRect.right - 178.0f, hdrRect.top + 36.0f, hdrRect.right - 34.0f, hdrRect.top + 56.0f),
                     fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);

        float chx = hdrRect.right - 18.0f;
        float chy = hdrRect.top + 34.0f;
        brush_->SetColor(palette_.textMuted.ToD2D());
        if (isExpanded) {
            rt_->DrawLine(D2D1::Point2F(chx - 5, chy - 2), D2D1::Point2F(chx, chy + 3), brush_, 1.6f);
            rt_->DrawLine(D2D1::Point2F(chx, chy + 3), D2D1::Point2F(chx + 5, chy - 2), brush_, 1.6f);
        } else {
            rt_->DrawLine(D2D1::Point2F(chx - 2, chy - 5), D2D1::Point2F(chx + 3, chy), brush_, 1.6f);
            rt_->DrawLine(D2D1::Point2F(chx + 3, chy), D2D1::Point2F(chx - 2, chy + 5), brush_, 1.6f);
        }

        if (isExpanded) {
            brush_->SetColor(palette_.divider.ToD2D());
            rt_->DrawLine(D2D1::Point2F(cardRect.left + 12.0f, hdrRect.bottom),
                          D2D1::Point2F(cardRect.right - 12.0f, hdrRect.bottom), brush_, 1.0f);

            float iy = hdrRect.bottom + 4.0f;
            for (size_t vi = 0; vi < expandCount; ++vi) {
                size_t ii = visibleIdxs[vi];
                const auto& item = rule.items[ii];
                D2D1_RECT_F row = D2D1::RectF(cardRect.left + 8.0f, iy, cardRect.right - 8.0f, iy + kRuleItemHeight);
                if (row.bottom > view.top && row.top < view.bottom) {
                    D2D1_RECT_F icb = D2D1::RectF(row.left + 14.0f, row.top + 12.0f, row.left + 30.0f, row.top + 28.0f);
                    int rHit = PushClippedHit(row, view, HitKind::ItemRow, static_cast<int>(ri), static_cast<int>(ii));
                    int cHit = PushClippedHit(icb, view, HitKind::ItemCheckbox, static_cast<int>(ri), static_cast<int>(ii));

                    bool canOpenFs = (item.actionKind == ItemActionKind::RemoveFile ||
                                      item.actionKind == ItemActionKind::DeleteDirectoryTree ||
                                      item.actionKind == ItemActionKind::ClearDirectoryContents);
                    int oHit = -1;
                    D2D1_RECT_F openBtn = D2D1::RectF(row.right - 34.0f, row.top + 8.0f, row.right - 8.0f, row.bottom - 8.0f);
                    if (canOpenFs) {
                        oHit = PushClippedHit(openBtn, view, HitKind::ItemOpenFolder, static_cast<int>(ri), static_cast<int>(ii));
                    }

                    FillRounded(row, 6.0f, ((rHit >= 0 && hoveredHit_ == rHit) || (cHit >= 0 && hoveredHit_ == cHit) || (oHit >= 0 && hoveredHit_ == oHit))
                                                ? palette_.itemRowHoverBg : palette_.itemRowBg);
                    DrawCheckbox(icb, item.selected ? 2 : 0, rule.lockedByPrivilege, cHit >= 0 && hoveredHit_ == cHit);

                    DrawTextLine(item.path, D2D1::RectF(icb.right + 10.0f, row.top + 4.0f, row.right - 122.0f, row.top + 21.0f),
                                 fmtMono_, palette_.textPrimary);
                    DrawTextLine(item.detail, D2D1::RectF(icb.right + 10.0f, row.top + 21.0f, row.right - 122.0f, row.top + 37.0f),
                                 fmtCaption_, palette_.textMuted);

                    if (item.sizeBytes > 0) {
                        DrawTextLine(FormatBytes(item.sizeBytes),
                                     D2D1::RectF(row.right - 118.0f, row.top, row.right - 40.0f, row.bottom),
                                     fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
                    }
                    if (canOpenFs) {
                        DrawTextLine(L"↗", openBtn, fmtCenterBtn_,
                                     (oHit >= 0 && hoveredHit_ == oHit) ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
                    }
                }
                iy += kRuleItemHeight;
            }
            if (hasOverflow) {
                std::wstring more = sysclean::i18n::Text(L"… 其余 ") + FormatCount(visibleIdxs.size() - kMaxExpandedItems) +
                                    sysclean::i18n::Text(L" 项已折叠（仍随本规则一起勾选/清理）");
                DrawTextLine(more, D2D1::RectF(cardRect.left + 32.0f, iy, cardRect.right - 20.0f, iy + 24.0f),
                             fmtCaption_, palette_.textMuted);
            }
        }
    }

    y += totalCardH + kRuleGap;
}

void MainWindow::DrawInspector(float w, float h) {
    float left = kSidebarWidth + 1.0f;
    float top = kHeaderHeight + 1.0f;
    float bottom = h - kStatusBarHeight;

    // Toolbar
    D2D1_RECT_F tb = D2D1::RectF(left, top, w, top + kToolbarHeight);
    brush_->SetColor(palette_.windowBg.ToD2D());
    rt_->FillRectangle(tb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(left, tb.bottom), D2D1::Point2F(w, tb.bottom), brush_, 1.0f);

    std::wstring tbTitle = (selectedCategory_ < 0)
                               ? sysclean::i18n::Text(L"分类可清理列表")
                               : sysclean::i18n::Text(GetCategoryMeta(static_cast<CategoryId>(selectedCategory_)).title);
    DrawTextLine(tbTitle, D2D1::RectF(left + 20.0f, tb.top, left + 200.0f, tb.bottom), fmtTitle_, palette_.textPrimary);

    // Search Input Box
    float searchLeft = left + 166.0f;
    float btnGroupW = (phase_ == AppPhase::Ready && !report_.rules.empty()) ? 304.0f : 18.0f;
    float searchRight = std::min(searchLeft + 270.0f, w - btnGroupW - 14.0f);
    if (searchRight - searchLeft >= 120.0f) {
        D2D1_RECT_F sbox = D2D1::RectF(searchLeft, tb.top + 10.0f, searchRight, tb.bottom - 10.0f);
        hits_.push_back({sbox, HitKind::SearchBox, -1, -1});
        FillRounded(sbox, 7.0f, palette_.cardBg);
        StrokeRounded(sbox, 7.0f, searchFocused_ ? palette_.accent : palette_.borderStrong, searchFocused_ ? 1.5f : 1.0f);

        // Magnifying glass vector icon
        float mx = sbox.left + 14.0f;
        float my = (sbox.top + sbox.bottom) * 0.5f;
        brush_->SetColor(searchFocused_ ? palette_.accent.ToD2D() : palette_.textMuted.ToD2D());
        rt_->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(mx - 1.0f, my - 1.0f), 4.6f, 4.6f), brush_, 1.5f);
        rt_->DrawLine(D2D1::Point2F(mx + 2.4f, my + 2.4f), D2D1::Point2F(mx + 6.0f, my + 6.0f), brush_, 1.5f);

        float textRight = searchQuery_.empty() ? (sbox.right - 10.0f) : (sbox.right - 26.0f);
        D2D1_RECT_F textRect = D2D1::RectF(sbox.left + 26.0f, sbox.top, textRight, sbox.bottom);
        if (searchQuery_.empty()) {
            DrawTextLine(sysclean::i18n::Text(L"搜索名称 / 路径 / 后缀 (Ctrl+F)"), textRect, fmtCaption_, palette_.textMuted);
        } else {
            DrawTextLine(searchQuery_, textRect, fmtBody_, palette_.textPrimary);
            D2D1_RECT_F clrBtn = D2D1::RectF(sbox.right - 24.0f, sbox.top + 3.0f, sbox.right - 3.0f, sbox.bottom - 3.0f);
            int cIdx = static_cast<int>(hits_.size());
            hits_.push_back({clrBtn, HitKind::SearchClearButton, -1, -1});
            DrawTextLine(L"×", clrBtn, fmtCenterBtn_, hoveredHit_ == cIdx ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
        }

        // Caret
        if (searchFocused_ && caretVisible_) {
            float caretX = textRect.left;
            if (!searchQuery_.empty()) {
                IDWriteTextLayout* layout = nullptr;
                if (SUCCEEDED(dwriteFactory_->CreateTextLayout(searchQuery_.c_str(), static_cast<UINT32>(searchQuery_.size()),
                                                               fmtBody_, textRect.right - textRect.left + 40.0f, 24.0f, &layout)) && layout) {
                    DWRITE_TEXT_METRICS m = {};
                    if (SUCCEEDED(layout->GetMetrics(&m))) {
                        caretX = std::min(textRect.right, textRect.left + m.widthIncludingTrailingWhitespace + 1.0f);
                    }
                    layout->Release();
                }
            }
            brush_->SetColor(palette_.accent.ToD2D());
            rt_->DrawLine(D2D1::Point2F(caretX, sbox.top + 7.0f), D2D1::Point2F(caretX, sbox.bottom - 7.0f), brush_, 1.4f);
        }
    }

    // Multi-select toolbar buttons
    if (phase_ == AppPhase::Ready && !report_.rules.empty()) {
        D2D1_RECT_F bNone = D2D1::RectF(w - 82.0f, tb.top + 12.0f, w - 18.0f, tb.bottom - 12.0f);
        D2D1_RECT_F bInv = D2D1::RectF(bNone.left - 56.0f, tb.top + 12.0f, bNone.left - 6.0f, tb.bottom - 12.0f);
        D2D1_RECT_F bAll = D2D1::RectF(bInv.left - 70.0f, tb.top + 12.0f, bInv.left - 6.0f, tb.bottom - 12.0f);
        D2D1_RECT_F bSafe = D2D1::RectF(bAll.left - 82.0f, tb.top + 12.0f, bAll.left - 6.0f, tb.bottom - 12.0f);
        int iNone = static_cast<int>(hits_.size()); hits_.push_back({bNone, HitKind::ToolbarCatNone, -1, -1});
        int iInv = static_cast<int>(hits_.size());  hits_.push_back({bInv, HitKind::ToolbarInvert, -1, -1});
        int iAll = static_cast<int>(hits_.size());  hits_.push_back({bAll, HitKind::ToolbarCatAll, -1, -1});
        int iSafe = static_cast<int>(hits_.size()); hits_.push_back({bSafe, HitKind::ToolbarSafeAll, -1, -1});
        DrawButton(bSafe, sysclean::i18n::Text(L"仅选安全"), false, false, hoveredHit_ == iSafe, fmtBadge_);
        DrawButton(bAll, sysclean::i18n::Text(L"全选当前"), false, false, hoveredHit_ == iAll, fmtBadge_);
        DrawButton(bInv, sysclean::i18n::Text(L"反选"), false, false, hoveredHit_ == iInv, fmtBadge_);
        DrawButton(bNone, sysclean::i18n::Text(L"取消全选"), false, false, hoveredHit_ == iNone, fmtBadge_);
    }

    // Viewport
    D2D1_RECT_F view = D2D1::RectF(left, tb.bottom, w, bottom);
    rt_->PushAxisAlignedClip(view, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    if (phase_ == AppPhase::Scanning) {
        ProgressEvent prog;
        {
            std::lock_guard<std::mutex> lk(progressMutex_);
            prog = progress_;
        }
        DrawScanProgressBoard(view, prog);
        rt_->PopAxisAlignedClip();
        return;
    }

    if (phase_ == AppPhase::Cleaning) {
        ProgressEvent prog;
        {
            std::lock_guard<std::mutex> lk(progressMutex_);
            prog = progress_;
        }
        DrawCleanProgressCard(view, prog);
        rt_->PopAxisAlignedClip();
        return;
    }

    if (phase_ == AppPhase::Idle) {
        float cx = (view.left + view.right) * 0.5f;
        float cy = (view.top + view.bottom) * 0.5f - 24.0f;
        DrawTextLine(sysclean::i18n::Text(L"一键深度搜索可清理垃圾、安装残留与无效快捷方式"),
                     D2D1::RectF(view.left + 40.0f, cy - 52.0f, view.right - 40.0f, cy - 22.0f),
                     fmtTitle_, palette_.textPrimary, DWRITE_TEXT_ALIGNMENT_CENTER);
        DrawTextLine(sysclean::i18n::Text(L"扫描后可按 7 大分类查看占用空间、关键字搜索筛选、多选清理，并实时展示进度"),
                     D2D1::RectF(view.left + 40.0f, cy - 20.0f, view.right - 40.0f, cy + 4.0f),
                     fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
        D2D1_RECT_F centerBtn = D2D1::RectF(cx - 120.0f, cy + 20.0f, cx + 120.0f, cy + 64.0f);
        int cbIdx = static_cast<int>(hits_.size());
        hits_.push_back({centerBtn, HitKind::IdleCenterScanButton, -1, -1});
        DrawButton(centerBtn, sysclean::i18n::Text(L"开始深度搜索可清理项"), true, false, hoveredHit_ == cbIdx, fmtCenterBtn_);
        contentHeight_ = 0.0f;
        rt_->PopAxisAlignedClip();
        return;
    }

    float y = view.top + 14.0f - scrollOffset_;
    float padX = 20.0f;
    float cardW = (w - left) - padX * 2.0f - 8.0f;
    float startY = view.top + 14.0f;
    std::wstring qLower = ToLowerTrim(searchQuery_);

    // Post-clean summary banner
    if (hasCleanSummary_) {
        bool hasIssues = (lastClean_.errorsCount > 0 ||
                          lastClean_.itemsSkippedLocked > 0 ||
                          lastClean_.itemsSkippedUnsupported > 0);
        Color bannerBg = (lastClean_.cancelled || hasIssues) ? palette_.moderateSoft : palette_.safeSoft;
        Color bannerFg = (lastClean_.cancelled || hasIssues) ? palette_.moderate : palette_.safe;

        D2D1_RECT_F banner = D2D1::RectF(left + padX, y, left + padX + cardW, y + 60.0f);
        FillRounded(banner, 10.0f, bannerBg);
        StrokeRounded(banner, 10.0f, bannerFg, 1.0f);

        std::wstring summary = lastClean_.cancelled
                                   ? sysclean::i18n::Text(L"⚠ 本次清理已取消：")
                                   : (hasIssues ? sysclean::i18n::Text(L"⚠ 本次清理部分完成：") : sysclean::i18n::Text(L"✓ 本次清理完成："));
        bool addedMetric = false;
        if (lastClean_.bytesFreed > 0 || lastClean_.itemsCleaned > 0) {
            summary += sysclean::i18n::Text(L"释放 ") + FormatBytes(lastClean_.bytesFreed) +
                       L"（" + FormatCount(lastClean_.itemsCleaned) + sysclean::i18n::Text(L" 项）");
            addedMetric = true;
        }
        if (lastClean_.bytesRecycled > 0 || lastClean_.itemsRecycled > 0) {
            if (addedMetric) summary += L"，";
            summary += sysclean::i18n::Text(L"移入回收站 ") + FormatBytes(lastClean_.bytesRecycled) +
                       L"（" + FormatCount(lastClean_.itemsRecycled) + sysclean::i18n::Text(L" 项）");
            addedMetric = true;
        }
        if (!addedMetric) {
            summary += sysclean::i18n::Text(L"未处理任何项目");
        }
        if (lastClean_.itemsSkippedLocked > 0) {
            summary += sysclean::i18n::Text(L"，跳过占用 ") + FormatCount(lastClean_.itemsSkippedLocked) + sysclean::i18n::Text(L" 项");
        }
        if (lastClean_.itemsSkippedUnsupported > 0) {
            summary += sysclean::i18n::Text(L"，不支持/超长路径 ") + FormatCount(lastClean_.itemsSkippedUnsupported) + sysclean::i18n::Text(L" 项");
        }
        if (lastClean_.errorsCount > 0) {
            summary += sysclean::i18n::Text(L"，失败 ") + FormatCount(lastClean_.errorsCount) + sysclean::i18n::Text(L" 项");
        }
        DrawTextLine(summary, D2D1::RectF(banner.left + 16.0f, banner.top + 8.0f, banner.right - 170.0f, banner.top + 32.0f),
                     fmtBodyBold_, bannerFg);

        std::wstring subTip;
        if (lastClean_.cancelled) {
            subTip = sysclean::i18n::Text(L"操作已取消，未处理项目已保留在下方列表（共 ") + FormatCount(report_.TotalDiscoveredItems()) + sysclean::i18n::Text(L" 项）");
        } else if (report_.rules.empty() && !hasIssues) {
            subTip = sysclean::i18n::Text(L"所有已选项目已清理完毕，可点击右上角重新搜索扫描");
        } else if (hasIssues) {
            subTip = sysclean::i18n::Text(L"未完成或跳过的条目已保留在下方列表（共 ") + FormatCount(report_.TotalDiscoveredItems()) + sysclean::i18n::Text(L" 项），请检查后处理");
        } else {
            subTip = sysclean::i18n::Text(L"下方保留其余 ") + FormatCount(report_.TotalDiscoveredItems()) + sysclean::i18n::Text(L" 项未清理条目，可继续多选清理");
        }
        DrawTextLine(subTip, D2D1::RectF(banner.left + 16.0f, banner.top + 32.0f, banner.right - 170.0f, banner.top + 52.0f),
                     fmtCaption_, palette_.textSecondary);

        if (!lastClean_.registryBackupFile.empty()) {
            D2D1_RECT_F bkpLink = D2D1::RectF(banner.right - 166.0f, banner.top + 17.0f, banner.right - 44.0f, banner.top + 43.0f);
            int blIdx = PushClippedHit(bkpLink, view, HitKind::StatusBackupLink, -1, -1);
            DrawButton(bkpLink, sysclean::i18n::Text(L"查看注册表备份"), false, false, blIdx >= 0 && hoveredHit_ == blIdx, fmtBadge_);
        }
        D2D1_RECT_F closeBtn = D2D1::RectF(banner.right - 36.0f, banner.top + 16.0f, banner.right - 10.0f, banner.top + 44.0f);
        int clIdx = PushClippedHit(closeBtn, view, HitKind::DismissCleanBanner, -1, -1);
        DrawTextLine(L"×", closeBtn, fmtCenterBtn_, (clIdx >= 0 && hoveredHit_ == clIdx) ? palette_.textPrimary : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
        y += 72.0f;
    }

    size_t renderedRules = 0;

    if (selectedCategory_ < 0) {
        // Grouped by CategoryId (0..6) with collapsible Category Section Headers
        for (int ci = 0; ci < static_cast<int>(CategoryId::Count); ++ci) {
            std::vector<size_t> catRuleIdxs;
            for (size_t ri = 0; ri < report_.rules.size(); ++ri) {
                if (static_cast<int>(report_.rules[ri].category) == ci &&
                    RuleVisibleInCurrentView(report_.rules[ri], qLower)) {
                    catRuleIdxs.push_back(ri);
                }
            }
            if (catRuleIdxs.empty()) continue;

            auto catId = static_cast<CategoryId>(ci);
            const auto& meta = GetCategoryMeta(catId);
            D2D1_RECT_F sec = D2D1::RectF(left + padX, y, left + padX + cardW, y + kCategorySectionHeight);
            if (sec.bottom >= view.top - 20.0f && sec.top <= view.bottom + 20.0f) {
                FillRounded(sec, 8.0f, palette_.sidebarBg);
                StrokeRounded(sec, 8.0f, palette_.divider, 1.0f);

                int secHit = PushClippedHit(sec, view, HitKind::CategorySectionToggle, ci, -1);
                D2D1_RECT_F cb = D2D1::RectF(sec.left + 12.0f, sec.top + 13.0f, sec.left + 30.0f, sec.top + 31.0f);
                int cbHit = PushClippedHit(cb, view, HitKind::CategoryCheckbox, ci, -1);
                if (secHit >= 0 && hoveredHit_ == secHit) {
                    FillRounded(sec, 8.0f, palette_.cardHoverBg);
                }

                DrawCheckbox(cb, report_.CategoryCheckState(catId), report_.CategoryItemCount(catId) == 0, cbHit >= 0 && hoveredHit_ == cbHit);
                DrawCategoryIcon(catId, D2D1::RectF(cb.right + 8.0f, sec.top + 11.0f, cb.right + 28.0f, sec.top + 33.0f), palette_.categoryColors[ci]);
                DrawTextLine(sysclean::i18n::Display(meta.title), D2D1::RectF(cb.right + 34.0f, sec.top, sec.right - 260.0f, sec.bottom),
                             fmtTitle_, palette_.textPrimary);

                std::wstring metrics = sysclean::i18n::Text(L"已选 ") + FormatBytes(report_.CategorySelectedBytes(catId)) + sysclean::i18n::Text(L" / 共 ") +
                                       FormatBytes(report_.CategoryTotalBytes(catId)) + L" · " +
                                       FormatCount(report_.CategoryItemCount(catId)) + sysclean::i18n::Text(L" 项");
                DrawTextLine(metrics, D2D1::RectF(sec.right - 270.0f, sec.top, sec.right - 34.0f, sec.bottom),
                             fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);

                float chx = sec.right - 18.0f;
                float chy = sec.top + 22.0f;
                brush_->SetColor(palette_.textMuted.ToD2D());
                if (!categoryCollapsed_[ci]) {
                    rt_->DrawLine(D2D1::Point2F(chx - 5, chy - 2), D2D1::Point2F(chx, chy + 3), brush_, 1.6f);
                    rt_->DrawLine(D2D1::Point2F(chx, chy + 3), D2D1::Point2F(chx + 5, chy - 2), brush_, 1.6f);
                } else {
                    rt_->DrawLine(D2D1::Point2F(chx - 2, chy - 5), D2D1::Point2F(chx + 3, chy), brush_, 1.6f);
                    rt_->DrawLine(D2D1::Point2F(chx + 3, chy), D2D1::Point2F(chx - 2, chy + 5), brush_, 1.6f);
                }
            }
            y += kCategorySectionHeight + 8.0f;

            if (!categoryCollapsed_[ci] || !qLower.empty()) {
                for (size_t ri : catRuleIdxs) {
                    ++renderedRules;
                    DrawRuleCard(ri, ci, left + padX + 8.0f, cardW - 8.0f, y, view, qLower);
                }
            } else {
                renderedRules += catRuleIdxs.size();
            }
            y += 6.0f;
        }
    } else {
        for (size_t ri = 0; ri < report_.rules.size(); ++ri) {
            if (!RuleVisibleInCurrentView(report_.rules[ri], qLower)) continue;
            ++renderedRules;
            DrawRuleCard(ri, selectedCategory_, left + padX, cardW, y, view, qLower);
        }
    }

    contentHeight_ = (y + scrollOffset_) - startY;

    if (renderedRules == 0) {
        std::wstring emptyMsg = !qLower.empty()
                                    ? (sysclean::i18n::Text(L"未找到包含 \"") + searchQuery_ + sysclean::i18n::Text(L"\" 的可清理项"))
                                    : sysclean::i18n::Text(L"当前分类未发现可清理项目，系统非常干净！");
        DrawTextLine(emptyMsg, D2D1::RectF(view.left + 20.0f, view.top + 120.0f, view.right - 20.0f, view.top + 160.0f),
                     fmtTitle_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
    }

    // Slim scrollbar thumb
    float viewH = view.bottom - view.top;
    if (contentHeight_ > viewH) {
        float ratio = viewH / contentHeight_;
        float thumbH = std::max(32.0f, viewH * ratio);
        float maxScroll = contentHeight_ - viewH + 28.0f;
        float posRatio = maxScroll > 0.0f ? (scrollOffset_ / maxScroll) : 0.0f;
        float ty = view.top + (viewH - thumbH) * std::clamp(posRatio, 0.0f, 1.0f);
        FillRounded(D2D1::RectF(w - 10.0f, ty + 2.0f, w - 4.0f, ty + thumbH - 2.0f), 3.0f, palette_.scrollThumb);
    }

    rt_->PopAxisAlignedClip();
}

void MainWindow::DrawStatusBar(float w, float h) {
    D2D1_RECT_F sb = D2D1::RectF(0.0f, h - kStatusBarHeight, w, h);
    brush_->SetColor(palette_.statusBarBg.ToD2D());
    rt_->FillRectangle(sb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(0.0f, sb.top), D2D1::Point2F(w, sb.top), brush_, 1.0f);

    const std::wstring wslStatusCopy = (activeTab_ == AppTab::WslMgr) ? GetWslStatus() : std::wstring();
    const std::wstring& barText = (activeTab_ == AppTab::SpaceDiff) ? spaceStatusText_ :
                                  (activeTab_ == AppTab::Uninstaller) ? uninstStatus_ :
                                  (activeTab_ == AppTab::StartupMgr) ? startupStatus_ :
                                  (activeTab_ == AppTab::SecurityAudit) ? securityStatus_ :
                                  (activeTab_ == AppTab::WslMgr) ? wslStatusCopy : statusText_;
    DrawTextLine(barText, D2D1::RectF(18.0f, sb.top, w - 340.0f, sb.bottom), fmtCaption_, palette_.textSecondary);

    if (activeTab_ == AppTab::Cleaner && !lastClean_.registryBackupFile.empty()) {
        std::wstring bkp = sysclean::i18n::Text(L"注册表备份已保存 (点击打开)");
        D2D1_RECT_F linkRect = D2D1::RectF(w - 320.0f, sb.top, w - 18.0f, sb.bottom);
        int idx = static_cast<int>(hits_.size());
        hits_.push_back({linkRect, HitKind::StatusBackupLink, -1, -1});
        DrawTextLine(bkp, linkRect, fmtCaption_, hoveredHit_ == idx ? palette_.accentHover : palette_.accent, DWRITE_TEXT_ALIGNMENT_TRAILING);
    } else {
        std::wstring hint = (activeTab_ == AppTab::SpaceDiff)
                                ? sysclean::i18n::Text(L"双击或点击目录逐层下钻 · Backspace 返回上级")
                                : sysclean::i18n::Text(L"Ctrl+F 搜索筛选 · Shift+点击 连续多选 · 自动 .reg 备份");
        DrawTextLine(hint,
                     D2D1::RectF(w - 340.0f, sb.top, w - 18.0f, sb.bottom),
                     fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_TRAILING);
    }
}

// ---------- Space Snapshot & Historical Diff Implementation ----------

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
    wslDistroNames_.clear();
    for (const auto& d : ListWslDistros(false)) {
        wslDistroNames_.push_back(d.name);
    }
    RefreshSnapshotList();
    RecomputeSpaceDiff();
}

void MainWindow::RefreshSnapshotList() {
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

void MainWindow::DrawSpaceSidebar(float h) {
    D2D1_RECT_F sb = D2D1::RectF(0.0f, kHeaderHeight + 1.0f, kSidebarWidth, h - kStatusBarHeight);
    brush_->SetColor(palette_.sidebarBg.ToD2D());
    rt_->FillRectangle(sb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(kSidebarWidth, kHeaderHeight), D2D1::Point2F(kSidebarWidth, h - kStatusBarHeight), brush_, 1.0f);

    float y = kHeaderHeight + 14.0f;
    // Sub-mode switch: Snapshot Diff vs Large/Duplicate Hunter
    D2D1_RECT_F mSnap = D2D1::RectF(12.0f, y, 140.0f, y + 30.0f);
    D2D1_RECT_F mDup = D2D1::RectF(146.0f, y, kSidebarWidth - 12.0f, y + 30.0f);
    int ms1 = static_cast<int>(hits_.size()); hits_.push_back({mSnap, HitKind::SpaceSubSnapshot, -1, -1});
    int ms2 = static_cast<int>(hits_.size()); hits_.push_back({mDup, HitKind::SpaceSubDup, -1, -1});
    DrawButton(mSnap, sysclean::i18n::Text(L"目录快照比对"), spaceSubMode_ == SpaceSubMode::SnapshotDiff, false, hoveredHit_ == ms1, fmtBadge_);
    DrawButton(mDup, sysclean::i18n::Text(L"大文件与重复去重"), spaceSubMode_ == SpaceSubMode::DupHunter, false, hoveredHit_ == ms2, fmtBadge_);
    y += 40.0f;

    for(int j=0;j<2;++j){
        auto rect=D2D1::RectF(12.f+j*134,y,140.f+j*134,y+30);
        int pos=static_cast<int>(hits_.size());
        hits_.push_back({rect,j?HitKind::OpenGrowth:HitKind::OpenMap});
        DrawButton(rect,j?sysclean::i18n::Text(L"异常增长"):sysclean::i18n::Text(L"空间矩形图"),false,false,hoveredHit_==pos,fmtBadge_);
    }
    y+=39;
    DrawTextLine(sysclean::i18n::Text(L"扫描目标"), D2D1::RectF(16.0f, y, kSidebarWidth - 16.0f, y + 20.0f), fmtBodyBold_, palette_.textPrimary);
    y += 28.0f;

    // Drive pills
    float px = 16.0f;
    for (size_t i = 0; i < fixedDrives_.size(); ++i) {
        if (px + 50.0f > kSidebarWidth - 14.0f) {
            px = 16.0f;
            y += 32.0f;
        }
        D2D1_RECT_F pill = D2D1::RectF(px, y, px + 46.0f, y + 26.0f);
        bool active = EqualsI(NormalizeSnapshotRootPath(spaceRootPath_), NormalizeSnapshotRootPath(fixedDrives_[i]));
        int idx = static_cast<int>(hits_.size());
        hits_.push_back({pill, HitKind::SpaceSelectDrive, static_cast<int>(i), -1});
        DrawButton(pill, fixedDrives_[i].substr(0, 2).c_str(), active, false, hoveredHit_ == idx, fmtBadge_);
        px += 52.0f;
    }
    if (spaceSubMode_ == SpaceSubMode::SnapshotDiff && !wslDistroNames_.empty()) {
        for (size_t i = 0; i < wslDistroNames_.size(); ++i) {
            std::wstring label = L"WSL:" + wslDistroNames_[i];
            float pw = std::min(126.0f, std::max(72.0f, static_cast<float>(label.size()) * 8.0f + 16.0f));
            if (px + pw > kSidebarWidth - 14.0f) { px = 16.0f; y += 32.0f; }
            D2D1_RECT_F pill = D2D1::RectF(px, y, px + pw, y + 26.0f);
            bool active = EqualsI(NormalizeSnapshotRootPath(spaceRootPath_), L"WSL://" + wslDistroNames_[i] + L"/");
            int idx = static_cast<int>(hits_.size());
            hits_.push_back({pill, HitKind::SpaceSelectWslDrive, static_cast<int>(i), -1});
            DrawButton(pill, label.c_str(), active, false, hoveredHit_ == idx, fmtBadge_);
            px += pw + 6.0f;
        }
    }
    y += 36.0f;

    D2D1_RECT_F pickBtn = D2D1::RectF(16.0f, y, kSidebarWidth - 16.0f, y + 30.0f);
    int pkIdx = static_cast<int>(hits_.size());
    hits_.push_back({pickBtn, HitKind::SpacePickFolder, -1, -1});
    DrawButton(pickBtn, sysclean::i18n::Text(L"选择指定文件夹..."), false, false, hoveredHit_ == pkIdx, fmtCaption_);
    y += 38.0f;

    DrawTextLine(sysclean::i18n::Text(L"当前: ") + spaceRootPath_, D2D1::RectF(16.0f, y, kSidebarWidth - 16.0f, y + 20.0f), fmtMono_, palette_.textMuted);
    y += 30.0f;

    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(16.0f, y), D2D1::Point2F(kSidebarWidth - 16.0f, y), brush_, 1.0f);
    y += 14.0f;

    if (spaceSubMode_ == SpaceSubMode::DupHunter) {
        DrawTextLine(sysclean::i18n::Text(L"最小文件体积阈值"), D2D1::RectF(16.0f, y, kSidebarWidth - 16.0f, y + 20.0f), fmtBodyBold_, palette_.textPrimary);
        y += 28.0f;
        const wchar_t* labels[4] = {L"1 MB", L"10 MB", L"50 MB", L"100 MB"};
        const uint64_t vals[4] = {1ULL * 1024 * 1024, 10ULL * 1024 * 1024, 50ULL * 1024 * 1024, 100ULL * 1024 * 1024};
        float sx = 16.0f;
        for (int i = 0; i < 4; ++i) {
            D2D1_RECT_F b = D2D1::RectF(sx, y, sx + 58.0f, y + 28.0f);
            int bi = static_cast<int>(hits_.size()); hits_.push_back({b, HitKind::DupSetMinSize, i, -1});
            DrawButton(b, labels[i], dupMinSizeBytes_ == vals[i], false, hoveredHit_ == bi, fmtBadge_);
            sx += 63.0f;
        }
        y += 42.0f;
        D2D1_RECT_F modeBtn=D2D1::RectF(16.0f,y,kSidebarWidth-16.0f,y+32.0f);
        int pi=static_cast<int>(hits_.size());
        if(!dupScanning_)hits_.push_back({modeBtn,HitKind::DupToggleMode,-1,-1});
        DrawButton(modeBtn,sysclean::i18n::Text(dupMetadataOnly_?L"仅元数据（默认）":L"内容校验（读取字节）"),
            true,false,hoveredHit_==pi,fmtBadge_,dupScanning_);
        y+=38.0f;
        DrawTextLine(sysclean::i18n::Text(dupMetadataOnly_?L"同大小仅为候选，不读取内容。":L"内容校验需每次显式确认。"),
            D2D1::RectF(16.0f,y,kSidebarWidth-16.0f,y+18.0f),fmtCaption_,palette_.textMuted);
        y+=18.0f;
        DrawTextLine(sysclean::i18n::Text(dupMetadataOnly_?L"系统与个人文件只读分析。":L"保留程序/系统等保护范围。"),
            D2D1::RectF(16.0f,y,kSidebarWidth-16.0f,y+18.0f),fmtCaption_,palette_.textMuted);
        return;
    }

    DrawTextLine(sysclean::i18n::Text(L"历史快照记录（点击选为对比基准）"), D2D1::RectF(16.0f, y, kSidebarWidth - 16.0f, y + 20.0f), fmtBodyBold_, palette_.textPrimary);
    y += 28.0f;

    if (snapshots_.empty()) {
        DrawTextLine(sysclean::i18n::Text(L"暂无历史快照"), D2D1::RectF(16.0f, y + 12.0f, kSidebarWidth - 16.0f, y + 34.0f), fmtCaption_, palette_.textMuted);
        return;
    }

    size_t maxList = std::min<size_t>(snapshots_.size(), 8);
    for (size_t i = 0; i < maxList; ++i) {
        const auto& m = snapshots_[i];
        D2D1_RECT_F card = D2D1::RectF(12.0f, y, kSidebarWidth - 12.0f, y + 48.0f);
        bool isLatest = (i == 0);
        bool isBase = (static_cast<int>(i) == baselineSnapIndex_);

        int sIdx = static_cast<int>(hits_.size());
        if (!isLatest) hits_.push_back({card, HitKind::SpaceSelectSnapshot, static_cast<int>(i), -1});

        D2D1_RECT_F delBtn = D2D1::RectF(card.right - 26.0f, card.top + 12.0f, card.right - 6.0f, card.bottom - 12.0f);
        int dIdx = static_cast<int>(hits_.size());
        hits_.push_back({delBtn, HitKind::SpaceDeleteSnapshot, static_cast<int>(i), -1});

        FillRounded(card, 8.0f, (isLatest || isBase) ? palette_.cardActiveBg : (hoveredHit_ == sIdx ? palette_.cardHoverBg : palette_.cardBg));
        StrokeRounded(card, 8.0f, isLatest ? palette_.accent : (isBase ? palette_.moderate : palette_.border), 1.0f);

        std::wstring title = FormatUnixTimestampShort(m.timestampUnix) + (isLatest ? sysclean::i18n::Text(L" · 当前") : (isBase ? sysclean::i18n::Text(L" · 基准") : L""));
        DrawTextLine(title, D2D1::RectF(card.left + 10.0f, card.top + 6.0f, card.right - 30.0f, card.top + 24.0f),
                     fmtBodyBold_, isLatest ? palette_.accent : (isBase ? palette_.moderate : palette_.textPrimary));
        std::wstring meta = FormatBytes(m.rootTotalBytes) + L" · " + FormatCount(static_cast<size_t>(m.rootTotalFiles)) + sysclean::i18n::Text(L" 文件");
        DrawTextLine(meta, D2D1::RectF(card.left + 10.0f, card.top + 25.0f, card.right - 30.0f, card.top + 43.0f),
                     fmtCaption_, palette_.textMuted);
        DrawTextLine(L"×", delBtn, fmtCenterBtn_, hoveredHit_ == dIdx ? palette_.deep : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
        y += 54.0f;
    }
}

void MainWindow::DrawSpaceInspector(float w, float h) {
    float left = kSidebarWidth + 1.0f;
    float top = kHeaderHeight + 1.0f;
    float bottom = h - kStatusBarHeight;

    // Toolbar: Up + Breadcrumbs + Sort pills
    D2D1_RECT_F tb = D2D1::RectF(left, top, w, top + kToolbarHeight);
    brush_->SetColor(palette_.windowBg.ToD2D());
    rt_->FillRectangle(tb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(left, tb.bottom), D2D1::Point2F(w, tb.bottom), brush_, 1.0f);

    D2D1_RECT_F upBtn = D2D1::RectF(left + 16.0f, tb.top + 11.0f, left + 74.0f, tb.bottom - 11.0f);
    bool canUp = (!diffTree_.nodes.empty() && currentDiffNode_ != 0);
    int upIdx = static_cast<int>(hits_.size());
    if (canUp) hits_.push_back({upBtn, HitKind::SpaceUpDir, -1, -1});
    DrawButton(upBtn, sysclean::i18n::Text(L"← 上级"), false, false, hoveredHit_ == upIdx, fmtBadge_, !canUp);

    // Sort pills (right aligned)
    D2D1_RECT_F bSize = D2D1::RectF(w - 88.0f, tb.top + 11.0f, w - 18.0f, tb.bottom - 11.0f);
    D2D1_RECT_F bShrink = D2D1::RectF(bSize.left - 82.0f, tb.top + 11.0f, bSize.left - 6.0f, tb.bottom - 11.0f);
    D2D1_RECT_F bGrow = D2D1::RectF(bShrink.left - 82.0f, tb.top + 11.0f, bShrink.left - 6.0f, tb.bottom - 11.0f);
    int iSz = static_cast<int>(hits_.size()); hits_.push_back({bSize, HitKind::SpaceSortSize, -1, -1});
    int iSh = static_cast<int>(hits_.size()); hits_.push_back({bShrink, HitKind::SpaceSortShrink, -1, -1});
    int iGr = static_cast<int>(hits_.size()); hits_.push_back({bGrow, HitKind::SpaceSortGrowth, -1, -1});
    DrawButton(bGrow, sysclean::i18n::Text(L"▲ 增长最快"), spaceSort_ == SpaceSort::GrowthDesc, false, hoveredHit_ == iGr, fmtBadge_);
    DrawButton(bShrink, sysclean::i18n::Text(L"▼ 减少最多"), spaceSort_ == SpaceSort::ShrinkAsc, false, hoveredHit_ == iSh, fmtBadge_);
    DrawButton(bSize, sysclean::i18n::Text(L"当前大小"), spaceSort_ == SpaceSort::SizeDesc, false, hoveredHit_ == iSz, fmtBadge_);

    // Breadcrumbs
    float bx = upBtn.right + 12.0f;
    float breadLimit = bGrow.left - 12.0f;
    if (!diffTree_.nodes.empty()) {
        auto chain = diffTree_.BuildBreadcrumbChain(currentDiffNode_);
        for (size_t i = 0; i < chain.size(); ++i) {
            uint32_t nodeIdx = chain[i];
            std::wstring label = (i == 0) ? diffTree_.rootPath : diffTree_.nodes[nodeIdx].name;
            float estW = std::min(150.0f, std::max(34.0f, static_cast<float>(label.size()) * 9.5f + 12.0f));
            if (bx + estW > breadLimit) {
                DrawTextLine(L"...", D2D1::RectF(bx, tb.top, breadLimit, tb.bottom), fmtCaption_, palette_.textMuted);
                break;
            }
            D2D1_RECT_F seg = D2D1::RectF(bx, tb.top + 12.0f, bx + estW, tb.bottom - 12.0f);
            int bIdx = static_cast<int>(hits_.size());
            hits_.push_back({seg, HitKind::SpaceBreadcrumb, static_cast<int>(nodeIdx), -1});
            if (hoveredHit_ == bIdx) FillRounded(seg, 5.0f, palette_.cardHoverBg);
            DrawTextLine(label, seg, i + 1 == chain.size() ? fmtBodyBold_ : fmtCaption_,
                         i + 1 == chain.size() ? palette_.accent : palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_CENTER);
            bx = seg.right;
            if (i + 1 < chain.size() && bx + 14.0f < breadLimit) {
                DrawTextLine(L"›", D2D1::RectF(bx, tb.top, bx + 12.0f, tb.bottom), fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
                bx += 12.0f;
            }
        }
    }

    D2D1_RECT_F view = D2D1::RectF(left, tb.bottom, w, bottom);
    rt_->PushAxisAlignedClip(view, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    if (diffTree_.nodes.empty()) {
        float cx = (view.left + view.right) * 0.5f;
        float cy = (view.top + view.bottom) * 0.5f - 20.0f;
        DrawTextLine(sysclean::i18n::Text(L"建立首次磁盘空间快照"), D2D1::RectF(view.left + 40.0f, cy - 46.0f, view.right - 40.0f, cy - 18.0f),
                     fmtTitle_, palette_.textPrimary, DWRITE_TEXT_ALIGNMENT_CENTER);
        DrawTextLine(sysclean::i18n::Text(L"将高速多线程扫描目标目录的完整层级与 >=8MB 大文件，供日后一键比对增减根因"),
                     D2D1::RectF(view.left + 40.0f, cy - 16.0f, view.right - 40.0f, cy + 8.0f),
                     fmtCaption_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
        D2D1_RECT_F btn = D2D1::RectF(cx - 110.0f, cy + 20.0f, cx + 110.0f, cy + 62.0f);
        int bIdx = static_cast<int>(hits_.size());
        hits_.push_back({btn, HitKind::SpaceStartSnapshot, -1, -1});
        DrawButton(btn, sysclean::i18n::Text(L"立即新建空间快照"), true, false, hoveredHit_ == bIdx, fmtCenterBtn_);
        spaceContentHeight_ = 0.0f;
        rt_->PopAxisAlignedClip();
        return;
    }

    float y = view.top + 14.0f - spaceScrollOffset_;
    float padX = 20.0f;
    float cardW = (w - left) - padX * 2.0f - 8.0f;
    float startY = view.top + 14.0f;

    // Hotspots Quick-Jump Strip
    if (diffTree_.hasBaseline && (!diffTree_.topGrowthHotspots.empty() || !diffTree_.topShrinkHotspots.empty())) {
        D2D1_RECT_F strip = D2D1::RectF(left + padX, y, left + padX + cardW, y + 60.0f);
        FillRounded(strip, 10.0f, palette_.cardBg);
        StrokeRounded(strip, 10.0f, palette_.border, 1.0f);
        DrawTextLine(sysclean::i18n::Text(L"根因热点速跳"), D2D1::RectF(strip.left + 14.0f, strip.top + 6.0f, strip.left + 120.0f, strip.top + 24.0f),
                     fmtCaption_, palette_.textMuted);

        float hx = strip.left + 14.0f;
        float hy = strip.top + 26.0f;
        auto drawChip = [&](const DiffHotspot& hs, bool isGrowth) {
            std::wstring txt = (isGrowth ? L"▲ " : L"▼ ") + hs.relativePath + L"  " + FormatSignedBytes(hs.deltaBytes);
            if (txt.size() > 38) txt = txt.substr(0, 18) + L"…" + txt.substr(txt.size() - 18);
            float cw = std::min(280.0f, std::max(120.0f, static_cast<float>(txt.size()) * 7.6f + 22.0f));
            if (hx + cw > strip.right - 12.0f) return;
            D2D1_RECT_F cr = D2D1::RectF(hx, hy, hx + cw, hy + 24.0f);
            int hi = PushClippedHit(cr, view, HitKind::SpaceJumpHotspot, static_cast<int>(hs.diffNodeIdx), -1);
            FillRounded(cr, 6.0f, isGrowth ? palette_.deepSoft : palette_.safeSoft);
            if (hi >= 0 && hoveredHit_ == hi) StrokeRounded(cr, 6.0f, isGrowth ? palette_.deep : palette_.safe, 1.0f);
            DrawTextLine(txt, D2D1::RectF(cr.left + 8.0f, cr.top, cr.right - 8.0f, cr.bottom),
                         fmtCaption_, isGrowth ? palette_.deep : palette_.safe);
            hx += cw + 8.0f;
        };
        for (size_t i = 0; i < std::min<size_t>(2, diffTree_.topGrowthHotspots.size()); ++i) {
            drawChip(diffTree_.topGrowthHotspots[i], true);
        }
        for (size_t i = 0; i < std::min<size_t>(2, diffTree_.topShrinkHotspots.size()); ++i) {
            drawChip(diffTree_.topShrinkHotspots[i], false);
        }
        y += 72.0f;
    }

    // Gather & sort children of currentDiffNode_
    const auto& curNode = diffTree_.nodes[currentDiffNode_];
    std::vector<uint32_t> children = curNode.children;
    std::sort(children.begin(), children.end(), [&](uint32_t a, uint32_t b) {
        const auto& na = diffTree_.nodes[a];
        const auto& nb = diffTree_.nodes[b];
        if (spaceSort_ == SpaceSort::GrowthDesc) return na.deltaBytes > nb.deltaBytes;
        if (spaceSort_ == SpaceSort::ShrinkAsc) return na.deltaBytes < nb.deltaBytes;
        return na.newBytes > nb.newBytes;
    });

    int64_t maxAbsDelta = 1;
    uint64_t parentNewTotal = std::max<uint64_t>(1, curNode.newBytes);
    for (uint32_t ci : children) {
        int64_t ad = diffTree_.nodes[ci].deltaBytes < 0 ? -diffTree_.nodes[ci].deltaBytes : diffTree_.nodes[ci].deltaBytes;
        if (ad > maxAbsDelta) maxAbsDelta = ad;
    }

    for (uint32_t ci : children) {
        const auto& dn = diffTree_.nodes[ci];
        D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + cardW, y + 48.0f);
        if (row.bottom >= view.top - 16.0f && row.top <= view.bottom + 16.0f) {
            bool canDrill = (!dn.isFile && !dn.isSmallFilesAggregate);
            int rIdx = -1;
            if (canDrill) {
                rIdx = PushClippedHit(row, view, HitKind::SpaceDrillRow, static_cast<int>(ci), -1);
            }
            D2D1_RECT_F openBtn = D2D1::RectF(row.right - 34.0f, row.top + 10.0f, row.right - 8.0f, row.bottom - 10.0f);
            int oIdx = -1;
            if (!dn.isSmallFilesAggregate) {
                oIdx = PushClippedHit(openBtn, view, HitKind::SpaceOpenExplorer, static_cast<int>(ci), -1);
            }

            FillRounded(row, 8.0f, ((rIdx >= 0 && hoveredHit_ == rIdx) || (oIdx >= 0 && hoveredHit_ == oIdx)) ? palette_.cardHoverBg : palette_.cardBg);
            StrokeRounded(row, 8.0f, palette_.border, 1.0f);

            // Node type indicator badge
            Color iconColor = dn.isSmallFilesAggregate ? palette_.textMuted : (dn.isFile ? palette_.categoryColors[0] : palette_.moderate);
            D2D1_RECT_F ic = D2D1::RectF(row.left + 12.0f, row.top + 14.0f, row.left + 32.0f, row.top + 34.0f);
            if (dn.isSmallFilesAggregate) {
                FillRounded(ic, 4.0f, palette_.lockedSoft);
                DrawTextLine(L"···", ic, fmtBadge_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
            } else if (dn.isFile) {
                FillRounded(ic, 4.0f, palette_.accentSoft);
                DrawTextLine(L"F", ic, fmtBadge_, palette_.accent, DWRITE_TEXT_ALIGNMENT_CENTER);
            } else {
                FillRounded(D2D1::RectF(ic.left, ic.top + 4.0f, ic.right, ic.bottom - 2.0f), 3.0f, iconColor);
            }

            float nameMaxR = row.right - 380.0f;
            DrawTextLine(dn.name, D2D1::RectF(row.left + 42.0f, row.top + 6.0f, std::max(row.left + 140.0f, nameMaxR), row.top + 26.0f),
                         fmtBodyBold_, palette_.textPrimary);

            std::wstring sub = dn.isFile
                                   ? sysclean::i18n::Text(L"大文件节点")
                                   : (FormatCount(dn.newFiles) + sysclean::i18n::Text(L" 文件") +
                                      (diffTree_.hasBaseline && dn.deltaFiles != 0
                                           ? (L" (" + std::wstring(dn.deltaFiles > 0 ? L"+" : L"") + std::to_wstring(dn.deltaFiles) + L")")
                                           : L""));
            if (dn.status == DiffStatus::Added) sub = sysclean::i18n::Text(L"[新增] ") + sub;
            else if (dn.status == DiffStatus::Removed) sub = sysclean::i18n::Text(L"[已删除] ") + sub;
            DrawTextLine(sub, D2D1::RectF(row.left + 42.0f, row.top + 26.0f, std::max(row.left + 140.0f, nameMaxR), row.top + 44.0f),
                         fmtCaption_, dn.status == DiffStatus::Added ? palette_.deep : (dn.status == DiffStatus::Removed ? palette_.safe : palette_.textMuted));

            // Dual visual bar (size share + diverging delta)
            float barRight = row.right - 220.0f;
            float barLeft = barRight - 140.0f;
            if (barLeft > row.left + 180.0f) {
                D2D1_RECT_F szTrack = D2D1::RectF(barLeft, row.top + 15.0f, barRight, row.top + 21.0f);
                FillRounded(szTrack, 3.0f, palette_.trackBg);
                float szPct = std::clamp(static_cast<float>(dn.newBytes) / static_cast<float>(parentNewTotal), 0.0f, 1.0f);
                if (szPct > 0.0f) {
                    FillRounded(D2D1::RectF(szTrack.left, szTrack.top, szTrack.left + std::max(3.0f, 140.0f * szPct), szTrack.bottom), 3.0f, palette_.accent);
                }

                if (diffTree_.hasBaseline && dn.deltaBytes != 0) {
                    D2D1_RECT_F dlTrack = D2D1::RectF(barLeft, row.top + 27.0f, barRight, row.top + 33.0f);
                    FillRounded(dlTrack, 3.0f, palette_.trackBg);
                    int64_t absDelta = dn.deltaBytes < 0 ? -dn.deltaBytes : dn.deltaBytes;
                    float dPct = std::clamp(static_cast<float>(absDelta) / static_cast<float>(maxAbsDelta), 0.0f, 1.0f);
                    Color dCol = dn.deltaBytes > 0 ? palette_.deep : palette_.safe;
                    FillRounded(D2D1::RectF(dlTrack.left, dlTrack.top, dlTrack.left + std::max(3.0f, 140.0f * dPct), dlTrack.bottom), 3.0f, dCol);
                }
            }

            // Old -> New size column
            std::wstring sizeText = diffTree_.hasBaseline
                                        ? (FormatBytes(dn.oldBytes) + L" → " + FormatBytes(dn.newBytes))
                                        : FormatBytes(dn.newBytes);
            DrawTextLine(sizeText, D2D1::RectF(row.right - 216.0f, row.top + 6.0f, row.right - 108.0f, row.top + 42.0f),
                         fmtCaption_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);

            // Delta column
            Color dTextCol = dn.deltaBytes > 0 ? palette_.deep : (dn.deltaBytes < 0 ? palette_.safe : palette_.textMuted);
            DrawTextLine(diffTree_.hasBaseline ? FormatSignedBytes(dn.deltaBytes) : L"--",
                         D2D1::RectF(row.right - 108.0f, row.top + 6.0f, row.right - 38.0f, row.top + 42.0f),
                         fmtRightBody_, dTextCol, DWRITE_TEXT_ALIGNMENT_TRAILING);

            if (!dn.isSmallFilesAggregate) {
                DrawTextLine(L"↗", openBtn, fmtCenterBtn_, (oIdx >= 0 && hoveredHit_ == oIdx) ? palette_.accent : palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
            }
        }
        y += 54.0f;
    }

    if (children.empty()) {
        DrawTextLine(sysclean::i18n::Text(L"该目录下无子目录或 >=8MB 大文件"), D2D1::RectF(view.left + 20.0f, view.top + 120.0f, view.right - 20.0f, view.top + 160.0f),
                     fmtTitle_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
    }

    spaceContentHeight_ = (y + spaceScrollOffset_) - startY;
    float viewH = view.bottom - view.top;
    if (spaceContentHeight_ > viewH) {
        float ratio = viewH / spaceContentHeight_;
        float thumbH = std::max(32.0f, viewH * ratio);
        float maxScroll = spaceContentHeight_ - viewH + 28.0f;
        float posRatio = maxScroll > 0.0f ? (spaceScrollOffset_ / maxScroll) : 0.0f;
        float ty = view.top + (viewH - thumbH) * std::clamp(posRatio, 0.0f, 1.0f);
        FillRounded(D2D1::RectF(w - 10.0f, ty + 2.0f, w - 4.0f, ty + thumbH - 2.0f), 3.0f, palette_.scrollThumb);
    }

    rt_->PopAxisAlignedClip();
}

// ---------- Duplicate & Large File Hunter Implementation ----------

void MainWindow::StartDupScan() {
    using namespace sysclean::i18n;
    if(dupScanning_||spaceScanning_||spaceRootPath_.empty())return;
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
    if(dupScanning_||dupReport_.metadataOnly||!dupReport_.complete||!dupReport_.policyAvailable)return;
    size_t selCount = dupReport_.TotalSelectedCount();
    if (selCount == 0) return;
    std::wstring msg = sysclean::i18n::Text(L"即将把选中的 ") + std::to_wstring(selCount) + sysclean::i18n::Text(L" 个重复副本移至回收站（总计 ") +
                       FormatBytes(dupReport_.TotalSelectedBytes()) + sysclean::i18n::Text(L"，移入回收站后需清空回收站才会实际释放磁盘空间）。\n") +
                       sysclean::i18n::Text(L"每组最早的原始文件默认保留，失败或不支持的项目将保留勾选。是否继续？");
    if (sysclean::i18n::LocalizedMessageBox(hwnd_, msg.c_str(), sysclean::i18n::Text(L"SysClean 重复文件清理"), MB_ICONQUESTION | MB_YESNO) != IDYES) return;

    dupCancelFlag_.store(false);
    DuplicateRecycleResult res = RecycleDuplicateSelections(dupReport_, dupCancelFlag_);
    bool hasIssues = (res.itemsSkippedLocked > 0 || res.itemsSkippedUnsupported > 0 ||
                      res.errorsCount > 0 || res.cancelled);
    RecordOperation(L"重复文件",dupReport_.rootPath,hasIssues?L"部分完成":L"完成",res.itemsRecycled,0,res.bytesRecycled);
    if (!hasIssues) {
        spaceStatusText_ = sysclean::i18n::Text(L"已将 ") + FormatCount(res.itemsRecycled) + sysclean::i18n::Text(L" 个重复副本移至回收站（") +
                           FormatBytes(res.bytesRecycled) + sysclean::i18n::Text(L"），清空回收站后将释放对应空间");
    } else {
        spaceStatusText_ = sysclean::i18n::Text(L"重复文件移入回收站部分完成：成功 ") + FormatCount(res.itemsRecycled) + sysclean::i18n::Text(L" 项（") +
                           FormatBytes(res.bytesRecycled) + L"）";
        if (res.itemsSkippedLocked > 0) {
            spaceStatusText_ += sysclean::i18n::Text(L" · 跳过占用 ") + FormatCount(res.itemsSkippedLocked) + sysclean::i18n::Text(L" 项");
        }
        if (res.itemsSkippedUnsupported > 0) {
            spaceStatusText_ += sysclean::i18n::Text(L" · 不支持/超长路径 ") + FormatCount(res.itemsSkippedUnsupported) + sysclean::i18n::Text(L" 项");
        }
        if (res.errorsCount > 0) {
            spaceStatusText_ += sysclean::i18n::Text(L" · 失败 ") + FormatCount(res.errorsCount) + sysclean::i18n::Text(L" 项");
        }
        if (res.cancelled) {
            spaceStatusText_ += sysclean::i18n::Text(L" · 已取消");
        }
        spaceStatusText_ += sysclean::i18n::Text(L"（失败项已保留勾选）");
    }
    InvalidateRect(hwnd_, nullptr, FALSE);
}

void MainWindow::DrawDupInspector(float w, float h) {
    float left = kSidebarWidth + 1.0f;
    float top = kHeaderHeight + 1.0f;
    float bottom = h - kStatusBarHeight;

    D2D1_RECT_F tb = D2D1::RectF(left, top, w, top + kToolbarHeight);
    brush_->SetColor(palette_.windowBg.ToD2D());
    rt_->FillRectangle(tb, brush_);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(left, tb.bottom), D2D1::Point2F(w, tb.bottom), brush_, 1.0f);

    DrawTextLine(sysclean::i18n::Text(dupReport_.metadataOnly?L"大文件与同大小候选（只读）":L"大文件与内容已验证重复文件"),
                 D2D1::RectF(left + 20, tb.top, w - 200, tb.bottom), fmtTitle_, palette_.textPrimary);

    uint64_t selB = dupReport_.TotalSelectedBytes();
    size_t selC = dupReport_.TotalSelectedCount();
    D2D1_RECT_F cleanBtn = D2D1::RectF(w - 180, tb.top + 11, w - 18, tb.bottom - 11);
    int ci = static_cast<int>(hits_.size());
    if (selC > 0) hits_.push_back({cleanBtn, HitKind::DupCleanSelected, -1, -1});
    DrawButton(cleanBtn, (sysclean::i18n::Text(L"移至回收站 (") + FormatBytes(selB) + L")").c_str(), true, false, hoveredHit_ == ci, fmtBadge_, selC == 0);

    D2D1_RECT_F view = D2D1::RectF(left, tb.bottom, w, bottom);
    rt_->PushAxisAlignedClip(view, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    float padX = 20.0f;
    float cardW = (w - left) - padX * 2.0f - 8.0f;
    float startY = view.top + 14.0f;
    float y = startY - dupScrollOffset_;

    if(!dupReport_.rootPath.empty()){
        const auto& r=dupReport_;
        D2D1_RECT_F coverage=D2D1::RectF(left+padX,y,left+padX+cardW,y+106);
        if(coverage.bottom>=view.top&&coverage.top<=view.bottom){
            FillRounded(coverage,7,palette_.cardBg);
            StrokeRounded(coverage,7,palette_.border,1);
            const float x=coverage.left+12,right=coverage.right-12;
            auto line=[&](float off,const std::wstring& value){DrawTextLine(value,D2D1::RectF(x,y+off,right,y+off+20),fmtCaption_,palette_.textMuted);};
            line(7,std::wstring(sysclean::i18n::Text(L"扫描范围: "))+r.rootPath);
            line(27,std::wstring(sysclean::i18n::Text(r.complete?L"扫描达到已批准范围":L"部分结果／覆盖不完整"))+
                L" · "+sysclean::i18n::Text(L"已访问目录: ")+std::to_wstring(r.directoriesScanned)+L" · "+sysclean::i18n::Text(L"权限拒绝: ")+std::to_wstring(r.permissionErrors));
            line(47,std::wstring(sysclean::i18n::Text(L"扫描错误: "))+std::to_wstring(r.scanErrors)+L" · "+sysclean::i18n::Text(L"重解析或云占位跳过: ")+std::to_wstring(r.reparseOrCloudSkipped)+L" · "+sysclean::i18n::Text(L"跨卷跳过: ")+std::to_wstring(r.crossVolumeSkipped));
            line(67,std::wstring(sysclean::i18n::Text(L"读取内容文件数: "))+std::to_wstring(r.contentFilesRead)+L" · "+sysclean::i18n::Text(L"内容读取错误: ")+std::to_wstring(r.contentReadErrors)+L" · "+sysclean::i18n::Text(L"深度限制跳过: ")+std::to_wstring(r.depthSkipped));
            line(87,sysclean::i18n::Text(r.truncated||r.largeResultsLimited||r.groupsLimited?L"结果受上限限制；逻辑大小不等于实际可释放空间。":L"逻辑大小不等于实际可释放空间。"));
        }
        y+=114;
    }

    for (size_t gi = 0; gi < dupReport_.duplicateGroups.size(); ++gi) {
        const auto& g = dupReport_.duplicateGroups[gi];
        float groupH = 34.0f + static_cast<float>(g.files.size()) * 36.0f + 8.0f;
        D2D1_RECT_F card = D2D1::RectF(left + padX, y, left + padX + cardW, y + groupH);
        if (card.bottom >= view.top - 16 && card.top <= view.bottom + 16) {
            FillRounded(card, 8.0f, palette_.cardBg);
            StrokeRounded(card, 8.0f, palette_.border, 1.0f);
            std::wstring shortSha;
            if (g.sha256Hex.size() >= 16) {
                shortSha = Utf8ToWide(g.sha256Hex.substr(0, 12) + "..." + g.sha256Hex.substr(g.sha256Hex.size() - 4));
            } else {
                shortSha = Utf8ToWide(g.sha256Hex);
            }
            std::wstring hdr=std::wstring(sysclean::i18n::Text(g.contentVerified?L"已验证重复组 #":L"同大小候选组 #"))+
                std::to_wstring(gi+1)+sysclean::i18n::Text(L" · 单文件 ")+FormatBytes(g.fileSizeBytes)+L" ("+std::to_wstring(g.files.size())+sysclean::i18n::Text(L" 份)");
            if(g.contentVerified)hdr+=L"  |  SHA-256: "+shortSha+sysclean::i18n::Text(L" (全字节校验一致)");
            else hdr+=L" · "+std::wstring(sysclean::i18n::Text(L"未验证内容，禁止清理"));
            DrawTextLine(hdr, D2D1::RectF(card.left + 14, card.top + 6, card.right - 14, card.top + 28), fmtBodyBold_, palette_.accent);

            float iy = card.top + 34.0f;
            for (size_t fi = 0; fi < g.files.size(); ++fi) {
                const auto& f = g.files[fi];
                D2D1_RECT_F row = D2D1::RectF(card.left + 10, iy, card.right - 10, iy + 32.0f);
                D2D1_RECT_F cb = D2D1::RectF(row.left + 6, row.top + 7, row.left + 24, row.top + 25);
                int ti = -1;
                const bool selectAllowed=!dupScanning_&&!dupReport_.metadataOnly&&dupReport_.complete&&dupReport_.policyAvailable&&
                    g.contentVerified&&!f.isOriginal&&!f.isProgramAsset&&!f.cleanupProtected;
                if(selectAllowed) ti = PushClippedHit(row, view, HitKind::DupToggleItem, static_cast<int>(gi), static_cast<int>(fi));
                DrawCheckbox(cb, selectAllowed&&f.selected?2:0,!selectAllowed,selectAllowed&&ti>=0&&hoveredHit_==ti);
                DrawTextLine(f.path, D2D1::RectF(cb.right + 10, row.top, row.right - 134, row.bottom), fmtMono_, palette_.textPrimary);
                std::wstring tag=sysclean::i18n::Text(!g.contentVerified?L"未验证（只读）":f.isOriginal?L"原始保留":f.isProgramAsset||f.cleanupProtected?L"受保护（只读）":!selectAllowed?L"只读":L"重复副本");
                Color tagCol = f.isOriginal ? palette_.safe : (f.isProgramAsset ? palette_.deep : palette_.moderate);
                DrawTextLine(tag, D2D1::RectF(row.right - 128, row.top, row.right - 8, row.bottom),
                             fmtCaption_, tagCol, DWRITE_TEXT_ALIGNMENT_TRAILING);
                iy += 36.0f;
            }
        }
        y += groupH + 10.0f;
    }

    if (!dupReport_.topLargeFiles.empty()) {
        DrawTextLine(sysclean::i18n::Text(L"大文件 Top（≥ 阈值，按体积排序）"), D2D1::RectF(left + padX, y, left + padX + cardW, y + 24.0f),
                     fmtBodyBold_, palette_.accent);
        y += 30.0f;
        size_t maxLarge = std::min<size_t>(dupReport_.topLargeFiles.size(), 60);
        for (size_t li = 0; li < maxLarge; ++li) {
            const auto& lf = dupReport_.topLargeFiles[li];
            D2D1_RECT_F row = D2D1::RectF(left + padX, y, left + padX + cardW, y + 34.0f);
            if (row.bottom >= view.top - 16 && row.top <= view.bottom + 16) {
                FillRounded(row, 6.0f, palette_.cardBg);
                StrokeRounded(row, 6.0f, palette_.border, 1.0f);
                DrawTextLine(lf.path, D2D1::RectF(row.left + 12, row.top, row.right - 120, row.bottom), fmtMono_, palette_.textPrimary);
                DrawTextLine(FormatBytes(lf.sizeBytes), D2D1::RectF(row.right - 110, row.top, row.right - 12, row.bottom),
                             fmtRightBody_, palette_.textSecondary, DWRITE_TEXT_ALIGNMENT_TRAILING);
            }
            y += 38.0f;
        }
    }

    if (dupReport_.duplicateGroups.empty() && dupReport_.topLargeFiles.empty() && !dupScanning_) {
        DrawTextLine(sysclean::i18n::Text(L"选择明确路径后点击扫描元数据；同大小候选不读取内容。"),
                     D2D1::RectF(view.left + 20, view.top + 120, view.right - 20, view.top + 160),
                     fmtTitle_, palette_.textMuted, DWRITE_TEXT_ALIGNMENT_CENTER);
    }

    dupContentHeight_ = (y + dupScrollOffset_) - startY;
    rt_->PopAxisAlignedClip();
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
}

} // namespace sysclean::ui
