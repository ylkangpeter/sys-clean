#pragma once

#include "ui/i18n.hpp"
#include "sysclean/app_uninstaller.hpp"
#include "sysclean/dup_finder.hpp"
#include "sysclean/engine.hpp"
#include "sysclean/security_audit.hpp"
#include "sysclean/space_diff.hpp"
#include "sysclean/startup_mgr.hpp"
#include "sysclean/wsl_manager.hpp"
#include "ui/theme.hpp"

#include <d2d1.h>
#include <dwrite.h>
#include <windows.h>

#include "engine/visual.hpp"
#include "engine/win_utils.hpp"
#include <atomic>
#include <memory>
#include <array>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace sysclean::ui {

class ToolWindow;
class MainWindow {
public:
    MainWindow();
    ~MainWindow();

    int Run(HINSTANCE hInstance, int nCmdShow, bool smokeTest = false);

private:
    enum class AppTab {
        Cleaner = 0,
        SpaceDiff = 1,
        Uninstaller = 2,
        StartupMgr = 3,
        SecurityAudit = 4,
        WslMgr = 5
    };

    enum class AppPhase {
        Idle,
        Scanning,
        Ready,
        Cleaning,
        Done
    };

    enum class SpaceSubMode {
        SnapshotDiff,
        DupHunter
    };

    enum class SpaceSort {
        GrowthDesc,
        ShrinkAsc,
        SizeDesc
    };

    enum class StartupSubMode {
        Autoruns,
        RegistryDoctor,
        FileUnlocker
    };

    enum class UninstFilter {
        All = 0,
        MultiVersion = 1,
        Win32Msi = 2,
        MsixAppx = 3,
        CliOrphan = 4
    };

    enum class UninstSort {
        MultiThenSize = 0,
        SizeDesc = 1,
        NameAsc = 2
    };

    enum class SecuritySubMode {
        InputHooks,
        BrowserOsPolicies,
        RemotePersistence
    };

    enum class WslSubMode {
        Params,
        Services,
        CleanupCompact
    };

    enum class HitKind {
        None,
        LanguageMenu, OpenDev, OpenSettings, OpenHistory, OpenMigration, OpenMap, OpenGrowth,
        SwitchTabCleaner,
        SwitchTabUninstaller,
        SwitchTabStartup,
        SwitchTabSecurity,
        SwitchTabWsl,
        PrimaryButton,
        RescanButton,
        IdleCenterScanButton,
        ThemeToggle,
        RecycleToggle,
        EmptyRecycleBinButton,
        BackupButton,
        ElevatePill,
        SelectAllOverview,
        SelectCategory,
        CategoryCheckbox,
        CategorySectionToggle,
        SearchBox,
        SearchClearButton,
        ToolbarSafeAll,
        ToolbarCatAll,
        ToolbarInvert,
        ToolbarCatNone,
        DismissCleanBanner,
        RuleHeader,
        RuleCheckbox,
        ItemRow,
        ItemCheckbox,
        ItemOpenFolder,
        StatusBackupLink,
        // Space Diff & Duplicate Hunter hits
        SpaceSubSnapshot,
        SpaceSubDup,
        SpaceStartSnapshot,
        SpaceCancelSnapshot,
        SpaceSelectDrive,
        SpaceSelectWslDrive,
        SpacePickFolder,
        SpaceSelectSnapshot,
        SpaceDeleteSnapshot,
        SpaceUpDir,
        SpaceBreadcrumb,
        SpaceSortGrowth,
        SpaceSortShrink,
        SpaceSortSize,
        SpaceJumpHotspot,
        SpaceDrillRow,
        SpaceOpenExplorer,
        DupSetMinSize,
        DupToggleMode,
        DupStartScan,
        DupCancelScan,
        DupToggleItem,
        DupCleanSelected,
        // Tab 3: Dedicated Application Uninstaller
        UninstRefresh,
        UninstFilterSelect,
        UninstSortSelect,
        UninstOfficialRun,
        UninstForceDelete,
        UninstToggleGroup,
        UninstBatchCleanOld,
        // Tab 3: Startup & Components
        StartupRefresh,
        StartupSubTab,
        StartupToggleItem,
        DoctorToggleItem,
        DoctorToggleCtxMenu,
        DoctorFixSelected,
        LockInspectPick,
        LockKillPid,
        // Tab 4: Security Audit
        SecurityRefresh,
        SecuritySubTab,
        SecurityRemediate,
        // Tab 5: WSL Manager
        WslRefresh,
        WslSelectDistro,
        WslSubTab,
        WslToggleGlobalBool,
        WslCycleMemory,
        WslCycleAutoReclaim,
        WslCycleNetMode,
        WslSaveGlobal,
        WslToggleConfBool,
        WslSaveConf,
        WslToggleServiceSection,
        WslExpandService,
        WslToggleService,
        WslToggleCleanItem,
        WslRunClean,
        WslCompactVhdx,
        NavToggle, CleanerMore, CategoryMenu, ReviewSelected,
#if __has_include("ui/tab_hits.inc")
#include "ui/tab_hits.inc"
#endif
#if __has_include("ui/space_hits.inc")
#include "ui/space_hits.inc"
#endif
    };

    struct HitRect {
        D2D1_RECT_F rect = {};
        HitKind kind = HitKind::None;
        int indexA = -1;
        int indexB = -1;
    };

    static LRESULT CALLBACK WndProcStatic(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
    LRESULT WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);

    bool CreateD2DResources();
    void DiscardDeviceResources();
    void ApplyDwmTheme();
    void PopulateSmokeMockData();
    void PopulateSpaceSmokeMockData();
    void PopulateV2SmokeMockData();

    void OnPaint();
    void OnResize(UINT width, UINT height);
    bool TaskRunning() const;
    void DrawNavigation();
    void SyncNavButtons();
    void EnsureNavFonts();
    void ShowProtectionMenu(float x,float y);
    void OpenPage(HitKind kind);
    void ShowLanguageMenu();
    void ShowCleanerItemDetails(const HitRect& hit);
    void ApplyLanguageUi();
    void OnMouseMove(float x, float y);
    void RefreshProtection();
    void OnMouseLeave();
    void OnLButtonDown(float x, float y);
    void OnMouseWheel(int delta);
    void OnKeyDown(WPARAM vk);
    void OnChar(WPARAM ch);
    void HandleHitClick(const HitRect& hit);

    bool RuleSelfMatchesSearch(const RuleResult& r, std::wstring_view qLower) const;
    bool ItemMatchesSearch(const CleanItem& it, std::wstring_view qLower) const;
    bool RuleVisibleInCurrentView(const RuleResult& r, std::wstring_view qLower) const;
    std::vector<size_t> GetVisibleItemIndices(const RuleResult& r, std::wstring_view qLower) const;
    void InvalidateCleanerViewCache() const { cleanerViewCache_.dirty = true; }
    void EnsureCleanerViewCache() const;
    void PruneCleanedItems();

    void StartScan();
    size_t HiddenSelectedCount() const;
    void StartClean();
    void CancelOperation();
    void JoinWorker();
    void RelaunchAsAdmin();
    void EmptyRecycleBinExplicit();
    void OpenPathInExplorer(const std::wstring& path, bool selectFile);

    // Tab 2: Space Diff & Duplicate Hunter
    void EnsureSpaceDiffInitialized();
    void RefreshSnapshotList();
    void RecomputeSpaceDiff();
    void StartSpaceSnapshot();
    void CancelSpaceSnapshot();
    void JoinSpaceWorker();
    void JoinSpaceInitWorker();
    void PickSpaceFolder();
    void StartDupScan();
    void CancelDupScan();
    void CleanSelectedDuplicates();

    // Tab 3: Dedicated Application Uninstaller (src/ui/tab_uninstaller.cpp)
    void EnsureUninstallerInitialized();
    void StartUninstallerScan();
    void StartUninstallerAction(size_t appIndex, bool forceMode);
    void StartUninstallerBatchCleanOld(const std::wstring& familyKey);
    void OnUninstScanDone();
    void OnUninstActionDone();
    void DrawUninstallerHeader(float w, float centerLeft, float centerRight);
    void DrawUninstallerSidebar(float h);
    void DrawUninstallerInspector(float w, float h);
    bool HandleUninstallerClick(const HitRect& hit);

    // Tab 4: Startup & Components (src/ui/tab_startup.cpp)
    void EnsureStartupInitialized();
    void StartStartupScan();
    void DrawStartupHeader(float w, float centerLeft, float centerRight);
    void DrawStartupSidebar(float h);
    void DrawStartupInspector(float w, float h);
    bool HandleStartupClick(const HitRect& hit);
    void PickFileForLockCheck();

    // Tab 4: Security Audit (src/ui/tab_security.cpp)
    void EnsureSecurityInitialized();
    void StartSecurityAudit();
    void DrawSecurityHeader(float w, float centerLeft, float centerRight);
    void DrawSecuritySidebar(float h);
    void DrawSecurityInspector(float w, float h);
    bool HandleSecurityClick(const HitRect& hit);

    // Tab 5: WSL Manager (src/ui/tab_wsl.cpp)
    void EnsureWslInitialized();
    void StartWslRefresh();
    void DrawWslHeader(float w, float centerLeft, float centerRight);
    void DrawWslSidebar(float h);
    void DrawWslInspector(float w, float h);
    bool HandleWslClick(const HitRect& hit);
    void RunWslCompactInteractive();

    // Drawing helpers
    void DrawHeader(float w);
    IDWriteTextFormat* fmtPage_ = nullptr;
    void DrawTab(const D2D1_RECT_F&,const wchar_t*,bool,bool);
    void DrawSpaceHeader(float w);
    bool HandleSpaceViewClick(const HitRect&);
#if __has_include("ui/tab_members.inc")
#include "ui/tab_members.inc"
#endif
#if __has_include("ui/space_members.inc")
#include "ui/space_members.inc"
#endif
    std::array<std::unique_ptr<ToolWindow>,4> tools_;
    int toolIndex_ = -1;
    int navOverride_ = -1, keyboardHit_ = -1;
    float navScroll_ = 0, navMax_ = 0;
    HWND navTips_ = nullptr;
    std::array<HWND,13> navButtons_{};
    std::array<HitKind,13> navActions_{};
    int navActive_ = -1;
    int hoveredNav_ = -1;
    HFONT navIconFont_ = nullptr;
    HFONT navLabelFont_ = nullptr;
    HFONT navChevronFont_ = nullptr;
    UINT navFontDpi_ = 0;
    static LRESULT CALLBACK NavButtonProc(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR);
    float NavWidth() const;
    float ContentWidth() const;
    RECT ToolBounds() const;
    void PlaceTool();
    bool LeaveTool();
    void PaintNavButton(const DRAWITEMSTRUCT&);
    void CleanerMenu(bool categories);
    void DrawScope(float w,float h);
    void DrawBatch(float w,float h);
    int Popup(const std::vector<std::wstring>&, int checked, POINT pt, bool above=false);
    bool scanIncomplete_ = false;
    bool showSelected_ = false;
    std::wstring savedSearch_;
    int savedCategory_=-1;
    float savedScroll_=0;

    void DrawInspector(float w, float h);
    void DrawSpaceSidebar(float h);
    void DrawSpaceInspector(float w, float h);
    void DrawDupInspector(float w, float h);
    void DrawScanProgressBoard(const D2D1_RECT_F& view, const ProgressEvent& prog);
    void DrawCleanProgressCard(const D2D1_RECT_F& view, const ProgressEvent& prog);
    void DrawRuleCard(size_t ri, int catColorIdx, float left, float cardW, float& y,
                      const D2D1_RECT_F& view, std::wstring_view qLower);
    void DrawStatusBar(float w, float h);
    void DrawCategoryIcon(CategoryId id, const D2D1_RECT_F& iconRect, const Color& color);
    void DrawCheckbox(const D2D1_RECT_F& box, int checkState, bool disabled, bool hovered);
    void DrawPillBadge(float& x, float cy, const wchar_t* text, const Color& fg, const Color& bg, bool fromLeft);
    void DrawButton(const D2D1_RECT_F& r, const wchar_t* label, bool primary, bool danger, bool hovered,
                    IDWriteTextFormat* fmt, bool disabled = false);

    void FillRounded(const D2D1_RECT_F& r, float radius, const Color& c);
    void StrokeRounded(const D2D1_RECT_F& r, float radius, const Color& c, float width = 1.0f);
    void DrawTextLine(const std::wstring& text, const D2D1_RECT_F& r, IDWriteTextFormat* fmt, const Color& c,
                      DWRITE_TEXT_ALIGNMENT hAlign = DWRITE_TEXT_ALIGNMENT_LEADING);

    float DipWidth() const;
    float DipHeight() const;
    int HitTest(float x, float y) const;
    int PushClippedHit(D2D1_RECT_F r, const D2D1_RECT_F& view, HitKind kind, int indexA = -1, int indexB = -1);
    void ClampScroll();
    void SetWslStatus(const std::wstring& status) {
        std::lock_guard<std::mutex> lk(wslStatusMutex_);
        wslStatus_ = status;
    }
    std::wstring GetWslStatus() const {
        std::lock_guard<std::mutex> lk(wslStatusMutex_);
        return wslStatus_;
    }

    HWND hwnd_ = nullptr;
    HINSTANCE hInstance_ = nullptr;
    bool smokeTest_ = false;
    bool smokeRenderOk_ = false;
    UINT dpi_ = 96;

    ID2D1Factory* d2dFactory_ = nullptr;
    IDWriteFactory* dwriteFactory_ = nullptr;
    ID2D1HwndRenderTarget* rt_ = nullptr;
    ID2D1SolidColorBrush* brush_ = nullptr;

    IDWriteTextFormat* fmtHero_ = nullptr;
    IDWriteTextFormat* fmtTitle_ = nullptr;
    IDWriteTextFormat* fmtBody_ = nullptr;
    IDWriteTextFormat* fmtBodyBold_ = nullptr;
    IDWriteTextFormat* fmtCaption_ = nullptr;
    IDWriteTextFormat* fmtBadge_ = nullptr;
    IDWriteTextFormat* fmtRightBody_ = nullptr;
    IDWriteTextFormat* fmtCenterBtn_ = nullptr;
    IDWriteTextFormat* fmtMono_ = nullptr;

    Palette palette_;
    AppTab activeTab_ = AppTab::Cleaner;
    AppPhase phase_ = AppPhase::Idle;
    int selectedCategory_ = -1;
    bool useRecycleBin_ = true;
    bool cleaningUseRecycleBin_ = false;
    bool isAdmin_ = false;
    bool hasCleanSummary_ = false;
    bool categoryCollapsed_[static_cast<int>(CategoryId::Count)] = {};

    std::wstring searchQuery_;
    bool searchFocused_ = false;
    bool caretVisible_ = true;
    int lastClickedRule_ = -1;
    int lastClickedItem_ = -1;

    ScanReport report_;
    CleanReport lastClean_;
    struct RuleViewCache {
        bool selfMatches = false;
        bool visibleInView = false;
        std::vector<size_t> visibleIndices;
        size_t visibleSelectedCount = 0;
    };
    struct CleanerViewCache {
        bool dirty = true;
        std::wstring qLower;
        int selectedCategory = -2;
        bool showSelected = false;
        std::vector<RuleViewCache> rules;
        std::vector<size_t> catRules[static_cast<int>(CategoryId::Count)];
        size_t catEligible[static_cast<int>(CategoryId::Count)] = {};
        size_t catChecked[static_cast<int>(CategoryId::Count)] = {};
        size_t hiddenSelectedCount = 0;
    };
    mutable CleanerViewCache cleanerViewCache_;
    std::wstring statusText_ = sysclean::i18n::Text(L"就绪 · 点击“开始搜索扫描”全面检测系统垃圾、安装残留与无效快捷方式");

    float scrollOffset_ = 0.0f;
    float contentHeight_ = 0.0f;
    float animPhase_ = 0.0f;
    int hoveredHit_ = -1;
    bool trackingMouse_ = false;

    std::vector<HitRect> hits_;

    std::atomic<bool> cancelFlag_{false};
    std::thread worker_;
    std::mutex progressMutex_;
    ProgressEvent progress_;
    ScanReport pendingScan_;
    ScanReport pendingCleanedReport_;
    CleanReport pendingClean_;

    // Tab 2: Space Snapshot & Diff + Duplicate Hunter state
    bool spaceInitialized_ = false;
    SpaceSubMode spaceSubMode_ = SpaceSubMode::SnapshotDiff;
    std::wstring spaceRootPath_;
    std::vector<std::wstring> fixedDrives_;
    std::vector<std::wstring> wslDistroNames_;
    std::vector<SnapshotMeta> snapshots_;
    int baselineSnapIndex_ = -1;
    SpaceSnapshot currentSnap_;
    SpaceSnapshot baseSnap_;
    DiffTree diffTree_;
    uint32_t currentDiffNode_ = 0;
    SpaceSort spaceSort_ = SpaceSort::GrowthDesc;
    float spaceScrollOffset_ = 0.0f;
    float spaceContentHeight_ = 0.0f;
    std::wstring spaceStatusText_ = sysclean::i18n::Text(L"点击右上角“新建空间快照”建立首次磁盘目录分布基准");

    std::atomic<bool> spaceCancelFlag_{false};
    bool spaceScanning_ = false;
    std::thread spaceWorker_;
    std::mutex spaceProgressMutex_;
    SpaceScanProgress spaceProgress_;
    SpaceSnapshot pendingSnap_;
    std::wstring pendingSnapError_;

    std::thread spaceInitWorker_;
    std::atomic<bool> spaceInitCancel_{false};
    uint64_t spaceInitGen_ = 0;
    std::vector<std::wstring> pendingInitWslDistros_;
    std::vector<SnapshotMeta> pendingInitSnapshots_;
    SpaceSnapshot pendingInitCurrentSnap_;
    SpaceSnapshot pendingInitBaseSnap_;
    DiffTree pendingInitDiff_;
    int pendingInitBaselineIdx_ = -1;
    std::wstring pendingInitStatus_;

    uint64_t dupMinSizeBytes_ = 10ULL * 1024 * 1024;
    bool dupMetadataOnly_ = true;
    bool dupScanning_ = false;
    bool dupRecycling_ = false;
    std::atomic<bool> dupCancelFlag_{false};
    std::mutex dupProgressMutex_;
    DupScanProgress dupProgress_;
    DupScanReport dupReport_;
    DupScanReport pendingDup_;
    DupScanReport pendingDupAfterRecycle_;
    util::DuplicateRecycleResult pendingDupRecycle_;
    std::thread dupWorker_;
    float dupScrollOffset_ = 0.0f;
    float dupContentHeight_ = 0.0f;

    // Tab 3: Dedicated Application Uninstaller state
    bool uninstInitialized_ = false;
    bool uninstScanning_ = false;
    bool uninstBusy_ = false;
    UninstFilter uninstFilter_ = UninstFilter::All;
    UninstSort uninstSort_ = UninstSort::MultiThenSize;
    std::wstring uninstSearchQuery_;
    AppInventoryReport uninstReport_;
    AppInventoryReport pendingUninstReport_;
    InstalledAppInfo activeUninstApp_;
    bool activeUninstWasForce_ = false;
    OfficialUninstallResult pendingOfficialRes_;
    ForceRemoveResult pendingForceRes_;
    std::atomic<bool> uninstCancel_{false};
    std::thread uninstWorker_;
    std::vector<std::wstring> uninstCollapsedFamilies_;
    std::vector<std::wstring> renderedGroupKeys_;
    bool activeUninstIsBatch_ = false;
    std::vector<InstalledAppInfo> activeBatchApps_;
    std::vector<std::wstring> pendingBatchRemovedIds_;
    uint64_t pendingBatchFreed_ = 0;
    float uninstScroll_ = 0.0f;
    float uninstContentH_ = 0.0f;
    std::wstring uninstStatus_ = sysclean::i18n::Text(L"点击“刷新应用列表”扫描 Win32/MSI、MSIX 商店包、npm CLI 与多版本残留");

    // Tab 4: Startup & Components state
    bool startupInitialized_ = false;
    bool startupScanning_ = false;
    StartupSubMode startupSub_ = StartupSubMode::Autoruns;
    StartupMgrReport startupReport_;
    StartupMgrReport pendingStartup_;
    std::atomic<bool> startupCancel_{false};
    std::thread startupWorker_;
    float startupScroll_ = 0.0f;
    float startupContentH_ = 0.0f;
    std::wstring startupStatus_ = sysclean::i18n::Text(L"点击刷新扫描四大自启渠道、右键菜单死链、PATH 与已安装软件");
    std::wstring lockedInspectTarget_;
    std::vector<LockingProcessInfo> lockedProcs_;

    // Tab 4: Security Audit state
    bool securityInitialized_ = false;
    bool securityScanning_ = false;
    SecuritySubMode securitySub_ = SecuritySubMode::InputHooks;
    SecurityAuditReport securityReport_;
    SecurityAuditReport pendingSecurity_;
    std::atomic<bool> securityCancel_{false};
    std::thread securityWorker_;
    float securityScroll_ = 0.0f;
    float securityContentH_ = 0.0f;
    std::wstring securityStatus_ = sysclean::i18n::Text(L"点击“开始安全体检”检测 Hook DLL、热键占用、组织策略与隐蔽驻留");

    // Tab 5: WSL Manager state
    bool wslInitialized_ = false;
    bool wslBusy_ = false;
    WslSubMode wslSub_ = WslSubMode::Params;
    int selectedWslDistroIdx_ = 0;
    WslInfoReport wslReport_;
    WslInfoReport pendingWsl_;
    std::atomic<bool> wslCancel_{false};
    std::thread wslWorker_;
    float wslScroll_ = 0.0f;
    float wslContentH_ = 0.0f;
    bool wslSectionCollapsed_[3] = {false, false, false};
    mutable std::mutex wslStatusMutex_;
    std::wstring wslStatus_ = sysclean::i18n::Text(L"点击“刷新 WSL 状态”读取发行版、虚拟盘虚胖空间、启动项与 Linux 垃圾");
    std::wstring pendingWslActionMessage_;
    bool hasPendingWslActionMessage_ = false;
};

} // namespace sysclean::ui
