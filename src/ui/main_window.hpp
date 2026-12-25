#pragma once

#include "sysclean/engine.hpp"
#include "sysclean/space_diff.hpp"
#include "ui/theme.hpp"

#include <d2d1.h>
#include <dwrite.h>
#include <windows.h>

#include <atomic>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace sysclean::ui {

class MainWindow {
public:
    MainWindow();
    ~MainWindow();

    int Run(HINSTANCE hInstance, int nCmdShow, bool smokeTest = false);

private:
    enum class AppTab {
        Cleaner,
        SpaceDiff
    };

    enum class AppPhase {
        Idle,
        Scanning,
        Ready,
        Cleaning,
        Done
    };

    enum class SpaceSort {
        GrowthDesc,
        ShrinkAsc,
        SizeDesc
    };

    enum class HitKind {
        None,
        SwitchTabCleaner,
        SwitchTabSpaceDiff,
        PrimaryButton,
        RescanButton,
        IdleCenterScanButton,
        ThemeToggle,
        RecycleToggle,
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
        // Space Diff tab hit targets
        SpaceStartSnapshot,
        SpaceCancelSnapshot,
        SpaceSelectDrive,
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
        SpaceOpenExplorer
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

    void OnPaint();
    void OnResize(UINT width, UINT height);
    void OnMouseMove(float x, float y);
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
    void PruneCleanedItems();

    void StartScan();
    void StartClean();
    void CancelOperation();
    void JoinWorker();
    void RelaunchAsAdmin();
    void OpenPathInExplorer(const std::wstring& path, bool selectFile);

    // Space Diff actions
    void EnsureSpaceDiffInitialized();
    void RefreshSnapshotList();
    void RecomputeSpaceDiff();
    void StartSpaceSnapshot();
    void CancelSpaceSnapshot();
    void JoinSpaceWorker();
    void PickSpaceFolder();

    // Drawing helpers
    void DrawHeader(float w);
    void DrawSidebar(float h);
    void DrawInspector(float w, float h);
    void DrawSpaceSidebar(float h);
    void DrawSpaceInspector(float w, float h);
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
    void DrawSearchBox(const D2D1_RECT_F& sbox, const wchar_t* placeholder);

    void FillRounded(const D2D1_RECT_F& r, float radius, const Color& c);
    void StrokeRounded(const D2D1_RECT_F& r, float radius, const Color& c, float width = 1.0f);
    void DrawTextLine(const std::wstring& text, const D2D1_RECT_F& r, IDWriteTextFormat* fmt, const Color& c,
                      DWRITE_TEXT_ALIGNMENT hAlign = DWRITE_TEXT_ALIGNMENT_LEADING);

    float DipWidth() const;
    float DipHeight() const;
    int HitTest(float x, float y) const;
    void ClampScroll();

    HWND hwnd_ = nullptr;
    HINSTANCE hInstance_ = nullptr;
    bool smokeTest_ = false;
    bool smokeRenderOk_ = false;
    UINT dpi_ = 96;

    ID2D1Factory* d2dFactory_ = nullptr;
    IDWriteFactory* dwriteFactory_ = nullptr;
    ID2D1HwndRenderTarget* rt_ = nullptr;
    ID2D1SolidColorBrush* brush_ = nullptr;

    IDWriteTextFormat* fmtLogo_ = nullptr;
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
    int selectedCategory_ = -1; // -1 = all overview, 0..6 = category
    bool useRecycleBin_ = false;
    bool isAdmin_ = false;
    bool hasCleanSummary_ = false;
    bool categoryCollapsed_[7] = {};

    std::wstring searchQuery_;
    bool searchFocused_ = false;
    bool caretVisible_ = true;
    int lastClickedRule_ = -1;
    int lastClickedItem_ = -1;

    ScanReport report_;
    CleanReport lastClean_;
    std::wstring statusText_ = L"就绪 · 点击“开始搜索扫描”全面检测系统垃圾、安装残留与无效快捷方式";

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
    CleanReport pendingClean_;

    // Space Snapshot & Diff state
    bool spaceInitialized_ = false;
    std::wstring spaceRootPath_;
    std::vector<std::wstring> fixedDrives_;
    std::vector<SnapshotMeta> snapshots_;
    int baselineSnapIndex_ = -1;
    SpaceSnapshot currentSnap_;
    SpaceSnapshot baseSnap_;
    DiffTree diffTree_;
    uint32_t currentDiffNode_ = 0;
    SpaceSort spaceSort_ = SpaceSort::GrowthDesc;
    float spaceScrollOffset_ = 0.0f;
    float spaceContentHeight_ = 0.0f;
    std::wstring spaceStatusText_ = L"点击右上角“新建空间快照”建立首次磁盘目录分布基准";

    std::atomic<bool> spaceCancelFlag_{false};
    bool spaceScanning_ = false;
    std::thread spaceWorker_;
    std::mutex spaceProgressMutex_;
    SpaceScanProgress spaceProgress_;
    SpaceSnapshot pendingSnap_;
    std::wstring pendingSnapError_;
};

} // namespace sysclean::ui
