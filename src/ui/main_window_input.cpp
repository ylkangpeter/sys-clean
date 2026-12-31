#include "ui/main_window_internal.hpp"
#include "ui/tool_window.hpp"
#include "ui/pages.hpp"
#include "engine/visual.hpp"

#include <shellapi.h>

#include <algorithm>

namespace sysclean::ui {

using namespace util;

void MainWindow::OnKeyDown(WPARAM vk) {
    bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
    if(vk==VK_F6){SetFocus(navButtons_[0]);return;}
    if(toolIndex_>=0)return;
    if(vk==VK_TAB || (!searchFocused_ && (vk==VK_DOWN || vk==VK_UP))) {
        int delta=vk==VK_UP || (vk==VK_TAB && GetKeyState(VK_SHIFT)<0)?-1:1;
        int first=0;
        while(first<int(hits_.size()) && hits_[first].rect.left<NavWidth()) ++first;
        if(keyboardHit_<first) keyboardHit_=delta>0?first:int(hits_.size())-1;
        else keyboardHit_+=delta;
        searchFocused_=false;
        if(keyboardHit_<first || keyboardHit_>=int(hits_.size())){
            keyboardHit_=-1;SetFocus(navButtons_[0]);
        } else searchFocused_=hits_[keyboardHit_].kind==HitKind::SearchBox;
        InvalidateRect(hwnd_,nullptr,FALSE);return;
    }
    if(vk==VK_NEXT || vk==VK_PRIOR){OnMouseWheel(vk==VK_NEXT?-600:600);keyboardHit_=-1;return;}
    if(!searchFocused_ && keyboardHit_>=0 && keyboardHit_<int(hits_.size()) && (vk==VK_RETURN || vk==VK_SPACE)){
        HitRect item=hits_[keyboardHit_];
        if(vk==VK_SPACE && item.kind==HitKind::ItemRow)item.kind=HitKind::ItemCheckbox;
        if(vk==VK_RETURN && item.kind==HitKind::ItemRow) ShowCleanerItemDetails(item);
        else if(vk==VK_RETURN && (item.kind==HitKind::SpaceSelectRow ||
                item.kind==HitKind::SpaceTreemapItem || item.kind==HitKind::SpaceGrowthRowSelect)) {
            if(!HandleSpaceViewDoubleClick(item)) HandleHitClick(item);
        }
        else HandleHitClick(item);
        InvalidateRect(hwnd_,nullptr,FALSE);
        return;
    }
    if (ctrl && vk == 'F') {
        if ((activeTab_ == AppTab::Cleaner && phase_==AppPhase::Ready) || activeTab_ == AppTab::Uninstaller) {
            searchFocused_ = true;
            keyboardHit_=-1;
            for(size_t i=0;i<hits_.size();++i) if(hits_[i].kind==HitKind::SearchBox){keyboardHit_=int(i);break;}
            caretVisible_ = true;
            InvalidateRect(hwnd_, nullptr, FALSE);
        }
        return;
    }
    if (!searchFocused_) {
        if (activeTab_ == AppTab::SpaceDiff && spaceSubMode_==SpaceSubMode::SnapshotDiff && vk == VK_BACK && !diffTree_.nodes.empty() && currentDiffNode_ != 0) {
            uint32_t parent = diffTree_.nodes[currentDiffNode_].parentIdx;
            currentDiffNode_ = (parent == kInvalidNode) ? 0 : parent;
            spaceScrollOffset_ = 0.0f;
            InvalidateRect(hwnd_, nullptr, FALSE);
        }
        return;
    }

    std::wstring& activeQ = (activeTab_ == AppTab::Uninstaller) ? uninstSearchQuery_ : searchQuery_;
    float& activeScroll = (activeTab_ == AppTab::Uninstaller) ? uninstScroll_ : scrollOffset_;

    if (vk == VK_RETURN) {searchFocused_=false;InvalidateRect(hwnd_,nullptr,FALSE);return;}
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

float MainWindow::DipWidth() const {
    return rt_ ? rt_->GetSize().width : 1120.0f;
}

float MainWindow::DipHeight() const {
    return rt_ ? rt_->GetSize().height : 740.0f;
}

void MainWindow::OnResize(UINT width, UINT height) {
    if (rt_ && width > 0 && height > 0) {
        keyboardHit_=hoveredHit_=-1;
        rt_->Resize(D2D1::SizeU(width, height));
        PlaceTool();
        ClampScroll();
    }
}

void MainWindow::ClampScroll() {
    float viewH = DipHeight() - kHeaderHeight - kToolbarHeight - kStatusBarHeight;
    if(activeTab_==AppTab::SpaceDiff)viewH-=150;
    if(activeTab_==AppTab::Cleaner){
        if(phase_==AppPhase::Ready&&!report_.rules.empty())viewH-=64;
        else if(phase_==AppPhase::Idle)viewH=DipHeight()-kHeaderHeight-kStatusBarHeight-32.0f;
        else if(phase_==AppPhase::Scanning||phase_==AppPhase::Cleaning)viewH=DipHeight()-kHeaderHeight-kStatusBarHeight;
    }
    auto clampOne = [&](float& off, float ch) {
        float maxS = std::max(0.0f, ch - viewH + 28.0f);
        if (off < 0.0f) off = 0.0f;
        if (off > maxS) off = maxS;
    };
    if(activeTab_==AppTab::WslMgr || (activeTab_==AppTab::StartupMgr && startupSub_==StartupSubMode::Autoruns))
        viewH-=44;
    if(activeTab_==AppTab::SecurityAudit || activeTab_==AppTab::StartupMgr || activeTab_==AppTab::Uninstaller || activeTab_==AppTab::WslMgr)
        viewH-=40;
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
    SetFocus(hwnd_); keyboardHit_=-1;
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

void MainWindow::ShowCleanerItemDetails(const HitRect& hit) {
    if (phase_!=AppPhase::Ready || hit.indexA<0 || size_t(hit.indexA)>=report_.rules.size()) return;
    const auto& rule=report_.rules[hit.indexA];
    if(hit.indexB<0 || size_t(hit.indexB)>=rule.items.size()) return;
    const auto& item=rule.items[hit.indexB];
    std::wstring details=item.path;
    if(!item.valueName.empty()) details+=L"\n"+item.valueName;
    if(!item.detail.empty()) details+=L"\n\n"+item.detail;
    details+=L"\n\n"+FormatBytes(item.sizeBytes)+L"  ("+FormatCount(item.sizeBytes)+L" B)";
    const auto title=rule.name;
    MessageBoxW(hwnd_,details.c_str(),title.c_str(),MB_OK|MB_ICONINFORMATION);
}

void MainWindow::OnMouseWheel(int delta) {
    hoveredHit_=-1;
    keyboardHit_=-1;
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
    if(hit.kind==HitKind::ReviewSelected){
        showSelected_=!showSelected_;
        if(showSelected_){
            savedSearch_=searchQuery_;savedCategory_=selectedCategory_;savedScroll_=scrollOffset_;
            searchQuery_.clear();selectedCategory_=-1;scrollOffset_=0;
        }else{
            searchQuery_=savedSearch_;selectedCategory_=savedCategory_;scrollOffset_=savedScroll_;
        }
        InvalidateRect(hwnd_,nullptr,FALSE);return;
    }
    if(hit.kind==HitKind::NavToggle){
        navOverride_=NavWidth()>64?0:1;
        PlaceTool();InvalidateRect(hwnd_,nullptr,FALSE);return;
    }
    if(hit.kind==HitKind::CleanerMore || hit.kind==HitKind::CategoryMenu){CleanerMenu(hit.kind==HitKind::CategoryMenu);return;}
    if(hit.kind==HitKind::LanguageMenu){ShowLanguageMenu();return;}
    if(hit.kind>=HitKind::OpenDev&&hit.kind<=HitKind::OpenGrowth){
        OpenPage(hit.kind);return;
    }
    if((hit.kind>=HitKind::SwitchTabCleaner && hit.kind<=HitKind::SwitchTabWsl) ||
       hit.kind==HitKind::SpaceSubDup || hit.kind==HitKind::SpaceSubSnapshot) {
        if(!LeaveTool())return;
        InvalidateRect(hwnd_,nullptr,FALSE);
    }
    if(HandleSpaceViewClick(hit)){InvalidateRect(hwnd_,nullptr,FALSE);return;}
    if (HandleUninstallerClick(hit)) return;
    if (HandleStartupClick(hit)) return;
    if (HandleSecurityClick(hit)) return;
    if (HandleWslClick(hit)) return;

    switch (hit.kind) {
        case HitKind::SwitchTabCleaner:
            if (activeTab_ != AppTab::Cleaner) { activeTab_ = AppTab::Cleaner; searchFocused_ = false; hoveredHit_ = keyboardHit_ = -1; InvalidateRect(hwnd_, nullptr, FALSE); }
            break;
        case HitKind::SpaceSubSnapshot:
        case HitKind::SpaceSubDup:
            spaceSubMode_ = hit.kind == HitKind::SpaceSubDup ? SpaceSubMode::DupHunter : SpaceSubMode::SnapshotDiff;
            hoveredHit_ = keyboardHit_ = -1;
            InvalidateRect(hwnd_, nullptr, FALSE);
            if (activeTab_ != AppTab::SpaceDiff) {
                activeTab_=AppTab::SpaceDiff;searchFocused_=false;
                EnsureSpaceDiffInitialized();
                InvalidateRect(hwnd_,nullptr,FALSE);
            }
            break;
        case HitKind::SwitchTabUninstaller:
            if (activeTab_ != AppTab::Uninstaller) { activeTab_ = AppTab::Uninstaller; searchFocused_ = false; hoveredHit_ = keyboardHit_ = -1; EnsureUninstallerInitialized(); InvalidateRect(hwnd_, nullptr, FALSE); }
            break;
        case HitKind::SwitchTabStartup:
            if (activeTab_ != AppTab::StartupMgr) { activeTab_ = AppTab::StartupMgr; searchFocused_ = false; hoveredHit_ = keyboardHit_ = -1; EnsureStartupInitialized(); InvalidateRect(hwnd_, nullptr, FALSE); }
            break;
        case HitKind::SwitchTabSecurity:
            if (activeTab_ != AppTab::SecurityAudit) { activeTab_ = AppTab::SecurityAudit; searchFocused_ = false; hoveredHit_ = keyboardHit_ = -1; EnsureSecurityInitialized(); InvalidateRect(hwnd_, nullptr, FALSE); }
            break;
        case HitKind::SwitchTabWsl:
            if (activeTab_ != AppTab::WslMgr) { activeTab_ = AppTab::WslMgr; searchFocused_ = false; hoveredHit_ = keyboardHit_ = -1; EnsureWslInitialized(); InvalidateRect(hwnd_, nullptr, FALSE); }
            break;
        case HitKind::SpaceSelectWslDrive:
            if (!spaceScanning_ && !dupScanning_ && !dupRecycling_ && hit.indexA >= 0 && hit.indexA < static_cast<int>(wslDistroNames_.size())) {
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
            if (!dupScanning_ && !dupRecycling_ && hit.indexA >= 0 && hit.indexA < 4 && dupMinSizeBytes_!=sizes[hit.indexA]){dupMinSizeBytes_=sizes[hit.indexA];dupReport_={};}
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        }
        case HitKind::DupToggleMode:
            if(!dupScanning_ && !dupRecycling_){dupMetadataOnly_=!dupMetadataOnly_;dupReport_={};}
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::DupStartScan:
            StartDupScan();
            break;
        case HitKind::DupCancelScan:
            CancelDupScan();
            break;
        case HitKind::DupToggleItem:
            if (!dupScanning_ && !dupRecycling_ && !dupReport_.metadataOnly && dupReport_.complete && dupReport_.policyAvailable &&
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
            if (!spaceScanning_ && !dupScanning_ && !dupRecycling_ && hit.indexA >= 0 && hit.indexA < static_cast<int>(fixedDrives_.size())) {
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
            if (!spaceScanning_ && !dupScanning_ && !dupRecycling_) PickSpaceFolder();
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
            for(auto& t:tools_) if(t)t->setTheme(palette_.isDark);
            for(auto btn:navButtons_)if(btn)InvalidateRect(btn,nullptr,FALSE);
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
            if (phase_ != AppPhase::Ready || scanIncomplete_) break;
            EnsureCleanerViewCache();
            if (hit.indexA < 0 || hit.indexA >= static_cast<int>(CategoryId::Count)) break;
            const auto& catRules = cleanerViewCache_.catRules[hit.indexA];
            bool targetVal = false;
            for (size_t ri : catRules) {
                const auto& r = report_.rules[ri];
                if (r.lockedByPrivilege) continue;
                for (size_t i : cleanerViewCache_.rules[ri].visibleIndices) {
                    if (!r.items[i].selected) { targetVal = true; break; }
                }
                if (targetVal) break;
            }
            for (size_t ri : catRules) {
                auto& r = report_.rules[ri];
                if (r.lockedByPrivilege) continue;
                for (size_t i : cleanerViewCache_.rules[ri].visibleIndices) r.items[i].selected = targetVal;
            }
            InvalidateCleanerViewCache();
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        }
        case HitKind::ToolbarSafeAll:
            if (phase_ != AppPhase::Ready || scanIncomplete_) break;
            EnsureCleanerViewCache();
            for (size_t ri = 0; ri < report_.rules.size(); ++ri) {
                auto& r = report_.rules[ri];
                const auto& rc = cleanerViewCache_.rules[ri];
                if (r.lockedByPrivilege || !rc.visibleInView) continue;
                bool want = (r.risk == RiskLevel::Safe);
                for (size_t idx : rc.visibleIndices) r.items[idx].selected = want;
            }
            InvalidateCleanerViewCache();
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::ToolbarCatAll:
            if (phase_ != AppPhase::Ready || scanIncomplete_) break;
            EnsureCleanerViewCache();
            for (size_t ri = 0; ri < report_.rules.size(); ++ri) {
                auto& r = report_.rules[ri];
                const auto& rc = cleanerViewCache_.rules[ri];
                if (r.lockedByPrivilege || !rc.visibleInView) continue;
                for (size_t idx : rc.visibleIndices) r.items[idx].selected = true;
            }
            InvalidateCleanerViewCache();
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::ToolbarInvert:
            if (phase_ != AppPhase::Ready || scanIncomplete_) break;
            EnsureCleanerViewCache();
            for (size_t ri = 0; ri < report_.rules.size(); ++ri) {
                auto& r = report_.rules[ri];
                const auto& rc = cleanerViewCache_.rules[ri];
                if (r.lockedByPrivilege || !rc.visibleInView) continue;
                for (size_t idx : rc.visibleIndices) r.items[idx].selected = !r.items[idx].selected;
            }
            InvalidateCleanerViewCache();
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::ToolbarCatNone:
            if (phase_ != AppPhase::Ready || scanIncomplete_) break;
            EnsureCleanerViewCache();
            for (size_t ri = 0; ri < report_.rules.size(); ++ri) {
                auto& r = report_.rules[ri];
                const auto& rc = cleanerViewCache_.rules[ri];
                if (!rc.visibleInView) continue;
                for (size_t idx : rc.visibleIndices) r.items[idx].selected = false;
            }
            InvalidateCleanerViewCache();
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitKind::RuleHeader:
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(report_.rules.size())) {
                report_.rules[hit.indexA].expanded = !report_.rules[hit.indexA].expanded;
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            break;
        case HitKind::RuleCheckbox:
            if (phase_ != AppPhase::Ready || scanIncomplete_) break;
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(report_.rules.size())) {
                auto& r = report_.rules[hit.indexA];
                if (!r.lockedByPrivilege) {
                    EnsureCleanerViewCache();
                    const auto& idxs = cleanerViewCache_.rules[hit.indexA].visibleIndices;
                    bool allSel = true;
                    for (size_t idx : idxs) {
                        if (!r.items[idx].selected) { allSel = false; break; }
                    }
                    bool targetVal = !allSel;
                    for (size_t idx : idxs) r.items[idx].selected = targetVal;
                    InvalidateCleanerViewCache();
                    InvalidateRect(hwnd_, nullptr, FALSE);
                }
            }
            break;
        case HitKind::ItemRow:
            keyboardHit_=HitTest(hit.rect.left+1,hit.rect.top+1);
            InvalidateRect(hwnd_,nullptr,FALSE);
            break;
        case HitKind::ItemCheckbox:
            if (phase_ != AppPhase::Ready || scanIncomplete_) break;
            if (hit.indexA >= 0 && hit.indexA < static_cast<int>(report_.rules.size())) {
                auto& r = report_.rules[hit.indexA];
                if (!r.lockedByPrivilege && hit.indexB >= 0 && hit.indexB < static_cast<int>(r.items.size())) {
                    bool newVal = !r.items[hit.indexB].selected;
                    bool shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
                    if (shift && lastClickedRule_ == hit.indexA && lastClickedItem_ >= 0 &&
                        lastClickedItem_ < static_cast<int>(r.items.size())) {
                        EnsureCleanerViewCache();
                        int lo = std::min(lastClickedItem_, hit.indexB);
                        int hi = std::max(lastClickedItem_, hit.indexB);
                        for (size_t k : cleanerViewCache_.rules[hit.indexA].visibleIndices)
                            if (int(k) >= lo && int(k) <= hi) r.items[k].selected = newVal;
                    } else {
                        r.items[hit.indexB].selected = newVal;
                    }
                    lastClickedRule_ = hit.indexA;
                    lastClickedItem_ = hit.indexB;
                    InvalidateCleanerViewCache();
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

} // namespace sysclean::ui
