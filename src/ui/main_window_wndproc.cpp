#include "ui/main_window_internal.hpp"
#include "ui/tool_window.hpp"
#include "ui/pages.hpp"

#include <windowsx.h>

#include <algorithm>
#include <cstdio>

namespace sysclean::ui {

using namespace util;

LRESULT MainWindow::WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_MEASUREITEM: {
            auto& m=*reinterpret_cast<MEASUREITEMSTRUCT*>(lParam);
            if(m.CtlType!=ODT_MENU) break;
            auto label=reinterpret_cast<LPCWSTR>(m.itemData);
            EnsureNavFonts();
            HDC dc=GetDC(hwnd);
            auto old=SelectObject(dc,navLabelFont_);
            SIZE sz{}; GetTextExtentPoint32W(dc,label,int(wcslen(label)),&sz);
            SelectObject(dc,old); ReleaseDC(hwnd,dc);
            m.itemWidth=std::clamp<int>(sz.cx+MulDiv(50,dpi_,96),MulDiv(184,dpi_,96),MulDiv(380,dpi_,96));
            m.itemHeight=MulDiv(38,dpi_,96);
            return TRUE;
        }
        case WM_DRAWITEM: {
            auto& d=*reinterpret_cast<DRAWITEMSTRUCT*>(lParam);
            if(d.CtlType==ODT_BUTTON){PaintNavButton(d);return TRUE;}
            if(d.CtlType!=ODT_MENU)break;
            EnsureNavFonts();
            HDC dc=d.hDC; int saved=SaveDC(dc);
            auto px=[&](int n){return MulDiv(n,dpi_,96);};
            SelectObject(dc,navLabelFont_);SetBkMode(dc,TRANSPARENT);
            RECT r=d.rcItem;
            const bool focus=(d.itemState&ODS_SELECTED)!=0;
            const bool checked=(d.itemState&ODS_CHECKED)!=0;
            SetDCBrushColor(dc,palette_.cardHoverBg.ToColorRef());
            FillRect(dc,&r,(HBRUSH)GetStockObject(DC_BRUSH));
            InflateRect(&r,-px(4),-px(1));
            if (checked || focus) {
                SelectObject(dc,GetStockObject(DC_BRUSH));
                SelectObject(dc,GetStockObject(DC_PEN));
                SetDCBrushColor(dc,palette_.cardActiveBg.ToColorRef());
                SetDCPenColor(dc,(focus?palette_.accent:palette_.border).ToColorRef());
                RoundRect(dc,r.left,r.top,r.right,r.bottom,px(10),px(10));
            }
            SetTextColor(dc,(checked?palette_.accent:palette_.textPrimary).ToColorRef());
            r.left+=px(10);r.right-=px(10);
            if(checked)DrawTextW(dc,L"✓",-1,&r,DT_RIGHT|DT_VCENTER|DT_SINGLELINE);
            r.right-=px(20);
            DrawTextW(dc,reinterpret_cast<LPCWSTR>(d.itemData),-1,&r,DT_VCENTER|DT_SINGLELINE|DT_END_ELLIPSIS|DT_NOPREFIX);
            RestoreDC(dc,saved);
            return TRUE;
        }
        case WM_COMMAND: {
            int i=int(LOWORD(wParam))-8100;
            if(i<0 || i>=int(navButtons_.size()) || HIWORD(wParam)!=BN_CLICKED)break;
            searchFocused_=false; keyboardHit_=hoveredHit_=-1;
            HandleHitClick({{},navActions_[i]});
            return 0;
        }
        case WM_APP+650:
            HandleHitClick({{},HitKind::SwitchTabCleaner});
            return 0;
        case WM_CLOSE:
            if(!smokeTest_){
                for(auto& t:tools_) if(t && t->busy()){
                    sysclean::i18n::LocalizedMessageBox(hwnd,sysclean::i18n::Text(L"请等待当前任务结束，或先取消任务。"),L"SysClean",MB_OK);
                    return 0;
                }
                if(TaskRunning() && sysclean::i18n::LocalizedMessageBox(hwnd,sysclean::i18n::Text(L"关闭将请求取消任务并等待退出。已完成的操作不会回滚。继续关闭？"),L"SysClean",MB_YESNO|MB_DEFBUTTON2)!=IDYES)return 0;
                if(!LeaveTool())return 0;
            }
            DestroyWindow(hwnd);return 0;
        case WM_GETMINMAXINFO: {
            auto* mmi = reinterpret_cast<MINMAXINFO*>(lParam);
            float s = static_cast<float>(dpi_) / 96.0f;
            MONITORINFO mi{};mi.cbSize=sizeof(mi);
            GetMonitorInfoW(MonitorFromWindow(hwnd,MONITOR_DEFAULTTONEAREST),&mi);
            mmi->ptMinTrackSize.x = std::min<LONG>(800*s,mi.rcWork.right-mi.rcWork.left);
            mmi->ptMinTrackSize.y = std::min<LONG>(480*s,mi.rcWork.bottom-mi.rcWork.top);
            return 0;
        }
        case WM_SETTINGCHANGE:
            if(wParam==SPI_SETHIGHCONTRAST) {
                palette_=palette_.isDark?MakeDarkPalette():MakeLightPalette();
                ApplyDwmTheme();
                for(auto& t:tools_)if(t)t->setTheme(palette_.isDark);
                RedrawWindow(hwnd,nullptr,nullptr,RDW_INVALIDATE|RDW_ALLCHILDREN);
            }
            if(sysclean::i18n::RefreshSystemLanguage()) ApplyLanguageUi();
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
        case WM_LBUTTONDBLCLK: {
            float scale=96.f/dpi_;
            int index=HitTest(GET_X_LPARAM(lParam)*scale,GET_Y_LPARAM(lParam)*scale);
            if (index>=0 && activeTab_==AppTab::Cleaner && toolIndex_<0 && hits_[index].kind==HitKind::ItemRow) {
                ShowCleanerItemDetails(hits_[index]);
            } else if(index>=0 && activeTab_==AppTab::SpaceDiff && toolIndex_<0) {
                HitRect hit=hits_[index];HandleSpaceViewDoubleClick(hit);
                InvalidateRect(hwnd,nullptr,FALSE);
            }
            return 0;
        }
        case WM_LBUTTONDOWN: {
            float scale = 96.0f / static_cast<float>(dpi_);
            OnLButtonDown(static_cast<float>(GET_X_LPARAM(lParam)) * scale,
                          static_cast<float>(GET_Y_LPARAM(lParam)) * scale);
            return 0;
        }
        case WM_MOUSEWHEEL: {
            POINT point{GET_X_LPARAM(lParam),GET_Y_LPARAM(lParam)};
            ScreenToClient(hwnd,&point);
            if(point.x<NavWidth()*dpi_/96){
                navScroll_=std::clamp(navScroll_-GET_WHEEL_DELTA_WPARAM(wParam)*0.45f,0.f,navMax_);
                InvalidateRect(hwnd,nullptr,FALSE);return 0;
            }
            if(toolIndex_<0) OnMouseWheel(GET_WHEEL_DELTA_WPARAM(wParam));
            return 0;
        }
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
            scanIncomplete_=cancelFlag_.load();
            report_ = std::move(pendingScan_);
            for(auto& rule:report_.rules) for(auto& item:rule.items)
                if(rule.risk!=RiskLevel::Safe || rule.lockedByPrivilege || rule.category==CategoryId::WinDeep ||
                   item.actionKind==ItemActionKind::RunSystemCommand || item.actionKind==ItemActionKind::EmptyRecycleBin ||
                   item.actionKind==ItemActionKind::DeleteRegistryKey || item.actionKind==ItemActionKind::DeleteRegistryValue)
                    item.selected=false;
            phase_ = AppPhase::Ready;
            InvalidateCleanerViewCache();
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
            statusText_ = scanIncomplete_?sysclean::i18n::Text(L"扫描已取消，结果不完整，请重新扫描。"):buf;
            if(report_.itemsSkippedProtected)statusText_+=sysclean::i18n::Text(L" · 白名单保护 ")+FormatCount(report_.itemsSkippedProtected)+sysclean::i18n::Text(L" 项");
            if(!report_.protectionError.empty())statusText_=sysclean::i18n::Text(L"白名单读取失败：")+report_.protectionError;
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }
        case WM_APP_CLEAN_DONE: {
            JoinWorker();
            showSelected_=false;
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
                              lastClean_.itemsSkippedUnsupported > 0 ||
                              lastClean_.itemsSkippedProtectedAtClean > 0 ||
                              lastClean_.itemsSkippedChanged > 0);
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
            if (lastClean_.bytesEstimatedFreed > 0) {
                st += sysclean::i18n::Text(L" · 预计可释放 ") + FormatBytes(lastClean_.bytesEstimatedFreed);
            }
            const size_t scanOnlyProtected = lastClean_.itemsSkippedProtected > lastClean_.itemsSkippedProtectedAtClean
                                                 ? (lastClean_.itemsSkippedProtected - lastClean_.itemsSkippedProtectedAtClean)
                                                 : 0;
            if (scanOnlyProtected > 0) {
                st += sysclean::i18n::Text(L" · 保护 ") + FormatCount(scanOnlyProtected) + sysclean::i18n::Text(L" 项");
            }
            if (lastClean_.itemsSkippedProtectedAtClean > 0) {
                st += sysclean::i18n::Text(L" · 保护跳过 ") + FormatCount(lastClean_.itemsSkippedProtectedAtClean) + sysclean::i18n::Text(L" 项");
            }
            if (lastClean_.itemsSkippedChanged > 0) {
                st += sysclean::i18n::Text(L" · 文件已变化跳过 ") + FormatCount(lastClean_.itemsSkippedChanged) + sysclean::i18n::Text(L" 项");
            }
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
            InvalidateCleanerViewCache();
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
            dupSelectedLargeIdx_ = -1;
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
        case WM_APP_DUP_RECYCLE_DONE: {
            if (dupWorker_.joinable()) dupWorker_.join();
            dupRecycling_ = false;
            if (!TaskRunning()) KillTimer(hwnd, kTimerAnim);
            dupReport_ = std::move(pendingDupAfterRecycle_);
            const DuplicateRecycleResult res = pendingDupRecycle_;
            bool hasIssues = (res.itemsSkippedLocked > 0 || res.itemsSkippedUnsupported > 0 ||
                              res.errorsCount > 0 || res.cancelled);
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
        case WM_APP_SPACE_INIT_DONE: {
            JoinSpaceInitWorker();
            if (!pendingInitWslDistros_.empty()) {
                wslDistroNames_ = std::move(pendingInitWslDistros_);
            } else {
                pendingInitWslDistros_.clear();
            }
            if (static_cast<uint64_t>(wParam) == spaceInitGen_ && !spaceScanning_) {
                snapshots_ = std::move(pendingInitSnapshots_);
                baselineSnapIndex_ = pendingInitBaselineIdx_;
                currentSnap_ = std::move(pendingInitCurrentSnap_);
                baseSnap_ = std::move(pendingInitBaseSnap_);
                diffTree_ = std::move(pendingInitDiff_);
                spaceCache_ = {};
                spaceSelectedNode_ = spaceSelectedMapIdx_ = spaceGrowthSelectedIdx_ = -1;
                spaceGrowthSource_ = -1;
                currentDiffNode_ = 0;
                spaceScrollOffset_ = 0.0f;
                spaceStatusText_ = std::move(pendingInitStatus_);
                InvalidateRect(hwnd_, nullptr, FALSE);
            } else {
                pendingInitSnapshots_.clear();
                pendingInitCurrentSnap_ = {};
                pendingInitBaseSnap_ = {};
                pendingInitDiff_ = {};
                pendingInitStatus_.clear();
            }
            return 0;
        }
        case WM_DESTROY:
            KillTimer(hwnd, kTimerAnim);
            KillTimer(hwnd, kTimerSmoke);
            KillTimer(hwnd, kTimerCaret);
            CancelOperation();
            CancelSpaceSnapshot();
            CancelDupScan();
            spaceInitCancel_.store(true);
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
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace sysclean::ui
