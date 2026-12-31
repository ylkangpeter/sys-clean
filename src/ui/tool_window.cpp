#include "ui/i18n.hpp"
#include "ui/tool_window.hpp"
#include <windowsx.h>
namespace sysclean::ui {
namespace {
constexpr UINT kMsgRefitListColumns = WM_APP + 501;
struct HeaderState {
    ToolWindow* owner = nullptr;
    int hoveredCol = -1;
    int pressedCol = -1;
    bool tracking = false;
};
struct ComboState {
    ToolWindow* owner = nullptr;
    bool hovered = false;
    bool tracking = false;
};
struct CheckState {
    ToolWindow* owner = nullptr;
    bool hovered = false;
    bool tracking = false;
};
} // namespace

UINT ToolWindow::popupMenu(const std::vector<PopupItem>& items, POINT pt) {
    HMENU menu = CreatePopupMenu();
    if (!menu) return 0;
    MENUINFO info{};
    info.cbSize = sizeof(info);
    info.fMask = MIM_BACKGROUND;
    HBRUSH back = CreateSolidBrush(colors.cardHoverBg.ToColorRef());
    info.hbrBack = back;
    SetMenuInfo(menu, &info);
    for (size_t i = 0; i < items.size(); ++i) {
        const auto& it = items[i];
        MENUITEMINFOW entry{};
        entry.cbSize = sizeof(entry);
        entry.fMask = MIIM_FTYPE | MIIM_DATA | MIIM_ID | MIIM_STATE;
        entry.fType = MFT_OWNERDRAW | (it.separator ? MFT_SEPARATOR : 0);
        entry.wID = it.separator ? 0 : it.id;
        entry.dwItemData = reinterpret_cast<ULONG_PTR>(&it);
        entry.fState = (it.enabled ? MFS_ENABLED : MFS_DISABLED) | (it.checked ? MFS_CHECKED : 0);
        InsertMenuItemW(menu, static_cast<UINT>(i), TRUE, &entry);
    }
    const UINT cmd = static_cast<UINT>(TrackPopupMenuEx(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, hwnd, nullptr));
    DestroyMenu(menu);
    DeleteObject(back);
    return cmd;
}
void ToolWindow::highlight(int id, bool active) {
    for(auto& c : controls) if(c.id == id && c.primary != active) {
        c.primary = active;
        InvalidateRect(c.handle, nullptr, FALSE);
    }
}

void ToolWindow::anchor(std::initializer_list<int> ids, float x, float y, float width, float height) {
    for(auto& c : controls) if(std::find(ids.begin(), ids.end(), c.id) != ids.end()) {
        c.dx=x; c.dy=y; c.dw=width; c.dh=height;
    }
}
void ToolWindow::offset(std::initializer_list<int> ids,int x,int y) {
    for(auto& c:controls) if(std::find(ids.begin(),ids.end(),c.id)!=ids.end()) {c.x+=px(x); c.y+=px(y);}
}

void ToolWindow::layout() {
    if(!hwnd || inLayout_) return;
    struct Guard {
        bool& f;
        explicit Guard(bool& flag):f(flag){f=true;}
        ~Guard(){f=false;}
    } guard{inLayout_};

    RECT rect{};
    GetClientRect(hwnd, &rect);
    if(embedded) {
        auto updateBar=[&](int bar,int maxVal,int page,int& pos){
            SCROLLINFO cur{}; cur.cbSize=sizeof(cur); cur.fMask=SIF_RANGE|SIF_PAGE|SIF_POS;
            GetScrollInfo(hwnd,bar,&cur);
            const int desiredMax=std::max(0,maxVal);
            const UINT desiredPage=static_cast<UINT>(std::max(0,page));
            const int maxPos=std::max(0,desiredMax-static_cast<int>(desiredPage)+1);
            const int desiredPos=std::clamp(pos,0,maxPos);
            if(cur.nMin!=0 || cur.nMax!=desiredMax || cur.nPage!=desiredPage || cur.nPos!=desiredPos) {
                SCROLLINFO si{}; si.cbSize=sizeof(si); si.fMask=SIF_RANGE|SIF_PAGE|SIF_POS;
                si.nMin=0; si.nMax=desiredMax; si.nPage=desiredPage; si.nPos=desiredPos;
                SetScrollInfo(hwnd,bar,&si,TRUE);
            }
            pos=GetScrollPos(hwnd,bar);
        };
        // Settle horizontal & vertical scrollbar visibility before reading final client rect.
        for(int pass=0;pass<2;++pass){
            RECT before=rect;
            updateBar(SB_HORZ,design.cx-1,rect.right,scrollX);
            updateBar(SB_VERT,design.cy-1,rect.bottom,scrollY);
            GetClientRect(hwnd,&rect);
            if(EqualRect(&before,&rect)) break;
        }
    }
    if(!layoutControls()) {
        int dx=rect.right-design.cx, dy=rect.bottom-design.cy;
        if(embedded) { dx=std::max(0,dx); dy=std::max(0,dy); }
        if(!controls.empty()) {
            HDWP hdwp=BeginDeferWindowPos(static_cast<int>(controls.size()));
            if(hdwp) {
                for(const auto& c : controls) {
                    if(!c.handle) continue;
                    hdwp=DeferWindowPos(hdwp,c.handle,nullptr,
                        c.x+int(dx*c.dx)-scrollX,c.y+int(dy*c.dy)-scrollY,
                        c.width+int(dx*c.dw),c.height+int(dy*c.dh),
                        SWP_NOZORDER|SWP_NOACTIVATE);
                    if(!hdwp) break;
                }
                if(hdwp) EndDeferWindowPos(hdwp);
            } else {
                for(const auto& c : controls) {
                    if(!c.handle) continue;
                    SetWindowPos(c.handle,nullptr,
                        c.x+int(dx*c.dx)-scrollX,c.y+int(dy*c.dy)-scrollY,
                        c.width+int(dx*c.dw),c.height+int(dy*c.dh),
                        SWP_NOZORDER|SWP_NOACTIVATE);
                }
            }
        }
    }
    onLayout();
    for(const auto& c : controls) {
        if(c.handle && c.flexCol>=0) fitListColumns(c.handle,c.flexCol);
    }
}

void ToolWindow::setListFlexColumn(int id, int flexCol) {
    for(auto& c : controls) if(c.id == id) { c.flexCol = flexCol; break; }
}

void ToolWindow::fitListColumns(HWND list, int flexCol, bool force) {
    if(!list) return;
    auto it=std::find_if(controls.begin(), controls.end(), [list](const Control& c){return c.handle==list;});
    if(it==controls.end() || it->defaultWidths.empty()) return;
    if(it->fittingColumns) return;
    if(force) it->userResizedFlex=false;
    else if(it->userResizedFlex) return;
    const int col=(flexCol>=0)?flexCol:it->flexCol;
    if(col<0 || col>=static_cast<int>(it->defaultWidths.size())) return;
    RECT rc{};
    GetClientRect(list,&rc);
    if(rc.right<=0) return;
    int otherSum=0;
    const int n=static_cast<int>(it->defaultWidths.size());
    for(int i=0;i<n;++i) {
        if(i==col) continue;
        int w=ListView_GetColumnWidth(list,i);
        if(w<=0) w=px(it->defaultWidths[i]);
        otherSum+=w;
    }
    const int minW=px((std::min)(it->defaultWidths[col], 140));
    const int targetW=(std::max)(minW, static_cast<int>(rc.right)-otherSum-2);
    if(ListView_GetColumnWidth(list,col)!=targetW) {
        it->fittingColumns=true;
        ListView_SetColumnWidth(list,col,targetW);
        it->fittingColumns=false;
    }
}

LRESULT ToolWindow::drawButton(NMCUSTOMDRAW& draw) {
    if(draw.dwDrawStage != CDDS_PREPAINT) return CDRF_DODEFAULT;
    HWND button=draw.hdr.hwndFrom;
    auto it=std::find_if(controls.begin(), controls.end(), [button](const Control& c){return c.handle==button;});
    if(it==controls.end()) return CDRF_DODEFAULT;
    const bool disabled=!IsWindowEnabled(button);
    const bool hot=draw.uItemState & (CDIS_HOT|CDIS_SELECTED);
    const bool active=it->primary && !disabled;
    const auto fill=active ? (hot ? colors.accentHover : colors.accent)
                           : (hot && !disabled ? colors.cardHoverBg : colors.cardBg);
    HDC dc=draw.hdc;
    int saved=SaveDC(dc);
    RECT r=draw.rc;
    FillRect(dc,&r,bg);
    SelectObject(dc,GetStockObject(DC_PEN));
    SelectObject(dc,GetStockObject(DC_BRUSH));
    SetDCPenColor(dc,(active ? fill : (hot ? colors.accent : colors.border)).ToColorRef());
    SetDCBrushColor(dc,fill.ToColorRef());
    RoundRect(dc,r.left,r.top,r.right,r.bottom,px(14),px(14));
    SelectObject(dc,font);
    SetBkMode(dc,TRANSPARENT);
    SetTextColor(dc,(disabled ? colors.textMuted : active ? colors.accentTextOn : colors.textPrimary).ToColorRef());
    auto title=text(it->id);
    InflateRect(&r,-px(4),-px(2));
    DrawTextW(dc,title.c_str(),-1,&r,DT_SINGLELINE|DT_CENTER|DT_VCENTER|DT_END_ELLIPSIS|DT_NOPREFIX);
    if(draw.uItemState & CDIS_FOCUS) DrawFocusRect(dc,&r);
    RestoreDC(dc,saved);
    return CDRF_SKIPDEFAULT;
}

// The list view owns its small image list and releases it on destruction.
void ToolWindow::setRowHeight(HWND list) {
    auto images=ImageList_Create(1,px(34),ILC_COLOR32,1,1);
    if(images) {
        auto old=ListView_SetImageList(list,images,LVSIL_SMALL);
        if(old)ImageList_Destroy(old);
    }
}

void ToolWindow::attachHeaderSubclass(HWND header) {
    if(!header) return;
    SetWindowTheme(header, L"", L""); // fully custom-painted, including hover
    SetWindowSubclass(header, headerProc, 1, reinterpret_cast<DWORD_PTR>(new HeaderState{this}));
}

void ToolWindow::attachComboSubclass(HWND combo) {
    if(!combo) return;
    COMBOBOXINFO cbi{};
    cbi.cbSize = sizeof(cbi);
    if(GetComboBoxInfo(combo, &cbi) && cbi.hwndList) {
        SetWindowTheme(cbi.hwndList, dark ? L"DarkMode_Explorer" : L"Explorer", nullptr);
    }
    SetWindowSubclass(combo, comboProc, 1, reinterpret_cast<DWORD_PTR>(new ComboState{this}));
}

void ToolWindow::attachCheckSubclass(HWND check) {
    if(!check) return;
    SetWindowSubclass(check, checkProc, 1, reinterpret_cast<DWORD_PTR>(new CheckState{this}));
}

LRESULT CALLBACK ToolWindow::checkProc(HWND h,UINT m,WPARAM w,LPARAM l,UINT_PTR,DWORD_PTR data) {
    auto* st = reinterpret_cast<CheckState*>(data);
    if(m==WM_NCDESTROY) {
        RemoveWindowSubclass(h,checkProc,1);
        delete st;
        return DefSubclassProc(h,m,w,l);
    }
    if(m==WM_ERASEBKGND) return 1;
    if(m==WM_MOUSEMOVE && st) {
        if(!st->tracking) {
            TRACKMOUSEEVENT tme{sizeof(tme), TME_LEAVE, h, 0};
            TrackMouseEvent(&tme);
            st->tracking = true;
        }
        if(!st->hovered) {
            st->hovered = true;
            InvalidateRect(h, nullptr, FALSE);
        }
    } else if(m==WM_MOUSELEAVE && st) {
        st->tracking = false;
        if(st->hovered) {
            st->hovered = false;
            InvalidateRect(h, nullptr, FALSE);
        }
    } else if(m==WM_PAINT && st && st->owner) {
        auto& self = *st->owner;
        PAINTSTRUCT ps{};
        HDC hdc = BeginPaint(h, &ps);
        RECT rc{};
        GetClientRect(h, &rc);
        const int cw = rc.right - rc.left;
        const int ch = rc.bottom - rc.top;
        if(cw > 0 && ch > 0) {
            HDC mem = CreateCompatibleDC(hdc);
            HBITMAP bmp = CreateCompatibleBitmap(hdc, cw, ch);
            if(mem && bmp) {
                HGDIOBJ oldBmp = SelectObject(mem, bmp);
                FillRect(mem, &rc, self.bg);

                const bool disabled = !IsWindowEnabled(h);
                const bool focused = (GetFocus() == h);
                const bool checked = (SendMessageW(h, BM_GETCHECK, 0, 0) == BST_CHECKED);
                const bool hot = !disabled && (st->hovered || focused);

                const int boxSz = (std::max)(12, self.px(16));
                const int boxTop = (ch - boxSz) / 2;
                const RECT box{rc.left, boxTop, rc.left + boxSz, boxTop + boxSz};

                const auto boxFill = disabled ? self.colors.lockedSoft
                                   : checked  ? (hot ? self.colors.accentHover : self.colors.accent)
                                              : (hot ? self.colors.cardHoverBg : self.colors.cardBg);
                const auto boxBorder = disabled ? self.colors.border
                                     : checked  ? boxFill
                                     : hot      ? self.colors.accent
                                                : self.colors.borderStrong;

                SelectObject(mem, GetStockObject(DC_PEN));
                SelectObject(mem, GetStockObject(DC_BRUSH));
                SetDCPenColor(mem, boxBorder.ToColorRef());
                SetDCBrushColor(mem, boxFill.ToColorRef());
                RoundRect(mem, box.left, box.top, box.right, box.bottom, self.px(6), self.px(6));

                if(checked) {
                    const int penW = (std::max)(2, self.px(2));
                    HPEN chkPen = CreatePen(PS_SOLID, penW, (disabled ? self.colors.textMuted : self.colors.accentTextOn).ToColorRef());
                    HGDIOBJ oldPen = SelectObject(mem, chkPen);
                    MoveToEx(mem, box.left + boxSz * 23 / 100, box.top + boxSz * 52 / 100, nullptr);
                    LineTo(mem, box.left + boxSz * 42 / 100, box.top + boxSz * 72 / 100);
                    LineTo(mem, box.left + boxSz * 78 / 100, box.top + boxSz * 28 / 100);
                    SelectObject(mem, oldPen);
                    DeleteObject(chkPen);
                }

                const int len = GetWindowTextLengthW(h);
                if(len > 0) {
                    std::wstring lbl(static_cast<size_t>(len) + 1, L'\0');
                    GetWindowTextW(h, lbl.data(), static_cast<int>(lbl.size()));
                    lbl.resize(wcslen(lbl.c_str()));
                    HGDIOBJ oldFont = SelectObject(mem, self.font);
                    SetBkMode(mem, TRANSPARENT);
                    SetTextColor(mem, (disabled ? self.colors.textMuted : self.colors.textPrimary).ToColorRef());
                    RECT textRc{box.right + self.px(8), rc.top, rc.right, rc.bottom};
                    DrawTextW(mem, lbl.c_str(), -1, &textRc, DT_SINGLELINE | DT_LEFT | DT_VCENTER | DT_END_ELLIPSIS | DT_NOPREFIX);
                    SelectObject(mem, oldFont);
                }
                if(focused && !disabled) {
                    RECT focusRc{box.right + self.px(6), rc.top + 1, rc.right - 1, rc.bottom - 1};
                    if(focusRc.right > focusRc.left && focusRc.bottom > focusRc.top)
                        DrawFocusRect(mem, &focusRc);
                }

                BitBlt(hdc, 0, 0, cw, ch, mem, 0, 0, SRCCOPY);
                SelectObject(mem, oldBmp);
            }
            if(bmp) DeleteObject(bmp);
            if(mem) DeleteDC(mem);
        }
        EndPaint(h, &ps);
        return 0;
    }
    auto result = DefSubclassProc(h, m, w, l);
    if(m==BM_SETCHECK || m==WM_SETFOCUS || m==WM_KILLFOCUS || m==WM_ENABLE || m==WM_SETTEXT || m==WM_LBUTTONUP || m==WM_KEYUP) {
        InvalidateRect(h, nullptr, FALSE);
    }
    return result;
}

LRESULT CALLBACK ToolWindow::headerProc(HWND h,UINT m,WPARAM w,LPARAM l,UINT_PTR,DWORD_PTR data) {
    auto* st = reinterpret_cast<HeaderState*>(data);
    if(m==WM_NCDESTROY) {
        RemoveWindowSubclass(h,headerProc,1);
        delete st;
        return DefSubclassProc(h,m,w,l);
    }
    if(m==WM_ERASEBKGND) return 1;
    if(m==WM_MOUSEMOVE && st) {
        if(!st->tracking) {
            TRACKMOUSEEVENT tme{sizeof(tme), TME_LEAVE, h, 0};
            TrackMouseEvent(&tme);
            st->tracking = true;
        }
        HDHITTESTINFO hti{};
        hti.pt = {GET_X_LPARAM(l), GET_Y_LPARAM(l)};
        int hit = static_cast<int>(SendMessageW(h, HDM_HITTEST, 0, reinterpret_cast<LPARAM>(&hti)));
        int next = (hit >= 0 && (hti.flags & HHT_ONHEADER)) ? hit : -1;
        if(next != st->hoveredCol) {
            st->hoveredCol = next;
            InvalidateRect(h, nullptr, FALSE);
        }
    } else if(m==WM_MOUSELEAVE && st) {
        st->tracking = false;
        if(st->hoveredCol != -1 || st->pressedCol != -1) {
            st->hoveredCol = -1;
            st->pressedCol = -1;
            InvalidateRect(h, nullptr, FALSE);
        }
    } else if(m==WM_LBUTTONDOWN && st) {
        HDHITTESTINFO hti{};
        hti.pt = {GET_X_LPARAM(l), GET_Y_LPARAM(l)};
        int hit = static_cast<int>(SendMessageW(h, HDM_HITTEST, 0, reinterpret_cast<LPARAM>(&hti)));
        int next = (hit >= 0 && (hti.flags & HHT_ONHEADER)) ? hit : -1;
        if(next != st->pressedCol) {
            st->pressedCol = next;
            InvalidateRect(h, nullptr, FALSE);
        }
    } else if((m==WM_LBUTTONUP || m==WM_CAPTURECHANGED) && st) {
        if(st->pressedCol != -1) {
            st->pressedCol = -1;
            InvalidateRect(h, nullptr, FALSE);
        }
    } else if((m==WM_PAINT || m==WM_PRINTCLIENT) && st && st->owner) {
        auto& self = *st->owner;
        PAINTSTRUCT ps{};
        const bool ownDC = m == WM_PAINT && !w;
        HDC hdc = ownDC ? BeginPaint(h, &ps) : reinterpret_cast<HDC>(w);
        if (!hdc) return 0;
        RECT client{};
        GetClientRect(h, &client);
        const int cw = client.right - client.left;
        const int ch = client.bottom - client.top;
        if(cw > 0 && ch > 0) {
            HDC mem = CreateCompatibleDC(hdc);
            HBITMAP bmp = CreateCompatibleBitmap(hdc, cw, ch);
            if(mem && bmp) {
                HGDIOBJ oldBmp = SelectObject(mem, bmp);
                // 1. Fill entire header client area (prevents white trailing block).
                HBRUSH hdrBrush = CreateSolidBrush(self.colors.headerBg.ToColorRef());
                FillRect(mem, &client, hdrBrush);
                DeleteObject(hdrBrush);

                HBRUSH hoverBrush = CreateSolidBrush(self.colors.cardHoverBg.ToColorRef());
                HBRUSH divBrush = CreateSolidBrush(self.colors.divider.ToColorRef());
                HBRUSH accentBrush = CreateSolidBrush(self.colors.accent.ToColorRef());
                HPEN accentPen = CreatePen(PS_SOLID, 1, self.colors.accent.ToColorRef());
                HGDIOBJ oldFont = SelectObject(mem, self.font);
                SetBkMode(mem, TRANSPARENT);

                const int count = Header_GetItemCount(h);
                const int padX = self.px(8);
                const int divInset = self.px(6);
                const int arrowSpace = self.px(14);
                const int halfW = (std::max)(3, self.px(4));
                const int halfH = (std::max)(2, self.px(2));

                for(int i = 0; i < count; ++i) {
                    RECT ir{};
                    if(!Header_GetItemRect(h, i, &ir)) continue;
                    if(ir.right <= ir.left) continue;
                    wchar_t title[256]{};
                    HDITEMW item{};
                    item.mask = HDI_TEXT | HDI_FORMAT;
                    item.pszText = title;
                    item.cchTextMax = 256;
                    if(!Header_GetItem(h, i, &item)) continue;

                    const bool isHover = (i == st->hoveredCol || i == st->pressedCol);
                    const bool isSorted = (item.fmt & (HDF_SORTUP | HDF_SORTDOWN)) != 0;
                    if(isHover) {
                        RECT fillRc{ir.left, ir.top, ir.right, (std::max)(ir.top, client.bottom - 1)};
                        FillRect(mem, &fillRc, hoverBrush);
                    }
                    // Subtle vertical divider on the right edge (skip if flush with client right edge).
                    if(ir.right < client.right - 1) {
                        RECT dv{ir.right - 1, ir.top + divInset, ir.right, (std::max)(ir.top + divInset, client.bottom - divInset)};
                        FillRect(mem, &dv, divBrush);
                    }
                    RECT textRc{ir.left + padX, ir.top, ir.right - padX, (std::max)(ir.top, client.bottom - 1)};
                    if(isSorted && textRc.right - textRc.left > self.px(16)) {
                        textRc.right -= arrowSpace;
                    }
                    UINT align = DT_LEFT;
                    if((item.fmt & HDF_JUSTIFYMASK) == HDF_RIGHT) align = DT_RIGHT;
                    else if((item.fmt & HDF_JUSTIFYMASK) == HDF_CENTER) align = DT_CENTER;

                    SetTextColor(mem, ((isHover || isSorted) ? self.colors.textPrimary : self.colors.textSecondary).ToColorRef());
                    DrawTextW(mem, title, -1, &textRc, DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS | DT_NOPREFIX | align);

                    if(isSorted && (ir.right - ir.left) > self.px(20)) {
                        const int cx = ir.right - self.px(12);
                        const int cy = (ir.top + client.bottom - 1) / 2;
                        POINT tri[3]{};
                        if(item.fmt & HDF_SORTUP) {
                            tri[0] = {cx, cy - halfH};
                            tri[1] = {cx - halfW, cy + halfH};
                            tri[2] = {cx + halfW, cy + halfH};
                        } else {
                            tri[0] = {cx, cy + halfH};
                            tri[1] = {cx - halfW, cy - halfH};
                            tri[2] = {cx + halfW, cy - halfH};
                        }
                        HGDIOBJ oldBr = SelectObject(mem, accentBrush);
                        HGDIOBJ oldPn = SelectObject(mem, accentPen);
                        Polygon(mem, tri, 3);
                        SelectObject(mem, oldPn);
                        SelectObject(mem, oldBr);
                    }
                }
                // 2. Crisp 1px bottom border separating header from rows.
                RECT bottomLine{client.left, (std::max)(0L, client.bottom - 1), client.right, client.bottom};
                FillRect(mem, &bottomLine, divBrush);

                SelectObject(mem, oldFont);
                DeleteObject(accentPen);
                DeleteObject(accentBrush);
                DeleteObject(divBrush);
                DeleteObject(hoverBrush);

                BitBlt(hdc, 0, 0, cw, ch, mem, 0, 0, SRCCOPY);
                SelectObject(mem, oldBmp);
            }
            if(bmp) DeleteObject(bmp);
            if(mem) DeleteDC(mem);
        }
        if (ownDC) EndPaint(h, &ps);
        return 0;
    }
    auto result=DefSubclassProc(h,m,w,l);
    // Common controls also draw directly during tracking and hover.
    if (m==WM_LBUTTONUP || m==WM_CAPTURECHANGED || m==WM_MOUSELEAVE ||
        m==WM_THEMECHANGED || m==HDM_SETITEMW || m==HDM_SETITEMA || m==WM_SIZE)
        InvalidateRect(h,nullptr,FALSE);
    if(m==HDM_LAYOUT && result && st && st->owner) {
        auto* layout=reinterpret_cast<HDLAYOUT*>(l);
        int height=st->owner->px(36);
        layout->prc->top+=height-layout->pwpos->cy;
        layout->pwpos->cy=height;
    }
    return result;
}

LRESULT CALLBACK ToolWindow::comboProc(HWND h,UINT m,WPARAM w,LPARAM l,UINT_PTR,DWORD_PTR data) {
    auto* st = reinterpret_cast<ComboState*>(data);
    if ((m==WM_CTLCOLORLISTBOX || m==WM_CTLCOLOREDIT || m==WM_CTLCOLORSTATIC) && st && st->owner) {
        auto& self = *st->owner;
        auto dc = reinterpret_cast<HDC>(w);
        SetBkColor(dc,self.colors.cardBg.ToColorRef());
        SetTextColor(dc,self.colors.textPrimary.ToColorRef());
        return reinterpret_cast<LRESULT>(self.field);
    }
    if(m==WM_NCDESTROY) {
        RemoveWindowSubclass(h,comboProc,1);
        delete st;
        return DefSubclassProc(h,m,w,l);
    }
    if(m==WM_ERASEBKGND) return 1;
    if(m==WM_MOUSEMOVE && st) {
        if(!st->tracking) {
            TRACKMOUSEEVENT tme{sizeof(tme), TME_LEAVE, h, 0};
            TrackMouseEvent(&tme);
            st->tracking = true;
        }
        if(!st->hovered) {
            st->hovered = true;
            InvalidateRect(h, nullptr, FALSE);
        }
    } else if(m==WM_MOUSELEAVE && st) {
        st->tracking = false;
        if(st->hovered) {
            st->hovered = false;
            InvalidateRect(h, nullptr, FALSE);
        }
    } else if((m==WM_PAINT || m==WM_PRINTCLIENT) && st && st->owner) {
        auto& self = *st->owner;
        PAINTSTRUCT ps{};
        const bool ownDC = m == WM_PAINT && !w;
        HDC hdc = ownDC ? BeginPaint(h, &ps) : reinterpret_cast<HDC>(w);
        if (!hdc) return 0;
        RECT rc{};
        GetClientRect(h, &rc);
        const int cw = rc.right - rc.left;
        const int ch = rc.bottom - rc.top;
        if(cw > 0 && ch > 0) {
            HDC mem = CreateCompatibleDC(hdc);
            HBITMAP bmp = CreateCompatibleBitmap(hdc, cw, ch);
            if(mem && bmp) {
                HGDIOBJ oldBmp = SelectObject(mem, bmp);
                FillRect(mem, &rc, self.bg);

                const bool disabled = !IsWindowEnabled(h);
                const bool focused = (GetFocus() == h);
                const bool dropped = (SendMessageW(h, CB_GETDROPPEDSTATE, 0, 0) != 0);
                const bool hot = !disabled && (st->hovered || dropped);
                const auto fill = hot ? self.colors.cardHoverBg : self.colors.cardBg;
                const auto border = (!disabled && (focused || hot)) ? self.colors.accent : self.colors.border;

                SelectObject(mem, GetStockObject(DC_PEN));
                SelectObject(mem, GetStockObject(DC_BRUSH));
                SetDCPenColor(mem, border.ToColorRef());
                SetDCBrushColor(mem, fill.ToColorRef());
                RoundRect(mem, rc.left, rc.top, rc.right, rc.bottom, self.px(12), self.px(12));

                const int sel = static_cast<int>(SendMessageW(h, CB_GETCURSEL, 0, 0));
                if(sel != CB_ERR) {
                    const LRESULT len = SendMessageW(h, CB_GETLBTEXTLEN, sel, 0);
                    if(len > 0) {
                        std::wstring label(static_cast<size_t>(len) + 1, L'\0');
                        SendMessageW(h, CB_GETLBTEXT, sel, reinterpret_cast<LPARAM>(label.data()));
                        label.resize(wcslen(label.c_str()));
                        HGDIOBJ oldFont = SelectObject(mem, self.font);
                        SetBkMode(mem, TRANSPARENT);
                        SetTextColor(mem, (disabled ? self.colors.textMuted : self.colors.textPrimary).ToColorRef());
                        RECT textRc{rc.left + self.px(10), rc.top, (std::max)(rc.left + self.px(10), rc.right - self.px(26)), rc.bottom};
                        DrawTextW(mem, label.c_str(), -1, &textRc, DT_SINGLELINE | DT_LEFT | DT_VCENTER | DT_END_ELLIPSIS | DT_NOPREFIX);
                        SelectObject(mem, oldFont);
                    }
                }

                // Vector chevron indicator on the right (strictly symmetric around cx).
                const int cx = rc.right - self.px(13);
                const int cy = (rc.top + rc.bottom) / 2;
                const int halfW = (std::max)(3, self.px(4));
                const int offY = (std::max)(2, self.px(2));
                HPEN chevPen = CreatePen(PS_SOLID, (std::max)(1, self.px(1)), (disabled ? self.colors.textMuted : self.colors.textSecondary).ToColorRef());
                HGDIOBJ oldPen = SelectObject(mem, chevPen);
                MoveToEx(mem, cx - halfW, cy - offY, nullptr);
                LineTo(mem, cx, cy + offY);
                LineTo(mem, cx + halfW + 1, cy - offY - 1);
                SelectObject(mem, oldPen);
                DeleteObject(chevPen);

                BitBlt(hdc, 0, 0, cw, ch, mem, 0, 0, SRCCOPY);
                SelectObject(mem, oldBmp);
            }
            if(bmp) DeleteObject(bmp);
            if(mem) DeleteDC(mem);
        }
        if (ownDC) EndPaint(h, &ps);
        return 0;
    }
    auto result = DefSubclassProc(h, m, w, l);
    if(m==WM_MOUSELEAVE || m==CB_SHOWDROPDOWN || m==WM_THEMECHANGED || m==CB_SETCURSEL || m==CB_RESETCONTENT || m==WM_SETFOCUS || m==WM_KILLFOCUS || m==WM_ENABLE || m==WM_LBUTTONUP) {
        RedrawWindow(h, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW);
    }
    return result;
}

// Bring keyboard focus into the embedded page viewport, including horizontal scroll.
LRESULT CALLBACK ToolWindow::focusProc(HWND h,UINT m,WPARAM w,LPARAM l,UINT_PTR,DWORD_PTR data) {
    if(m==WM_NCDESTROY) RemoveWindowSubclass(h,focusProc,1);
    if(m==WM_SETFOCUS) {
        auto& page=*reinterpret_cast<ToolWindow*>(data);
        RECT field{},view{};
        GetWindowRect(h,&field);
        MapWindowPoints(nullptr,page.hwnd,reinterpret_cast<POINT*>(&field),2);
        GetClientRect(page.hwnd,&view);
        auto delta=[](int lo,int hi,int limit){return lo<0?lo:hi>limit?hi-limit:0;};
        int dx=delta(field.left,field.right,view.right),dy=delta(field.top,field.bottom,view.bottom);
        if(dx || dy) {
            page.scrollX+=dx;page.scrollY+=dy;page.layout();
        }
    }
    return DefSubclassProc(h,m,w,l);
}

// Header notifications go to the list view, not the top-level window.
LRESULT CALLBACK ToolWindow::listProc(HWND h,UINT m,WPARAM w,LPARAM l,UINT_PTR,DWORD_PTR data) {
    if(m==WM_NCDESTROY) {
        RemoveWindowSubclass(h,listProc,1);
        return DefSubclassProc(h,m,w,l);
    }
    auto& self=*reinterpret_cast<ToolWindow*>(data);
    if(m==WM_SIZE || m==kMsgRefitListColumns) {
        LRESULT r=(m==WM_SIZE) ? DefSubclassProc(h,m,w,l) : 0;
        for(const auto& c:self.controls) {
            if(c.handle==h && c.flexCol>=0) {
                self.fitListColumns(h,c.flexCol);
                break;
            }
        }
        return r;
    }
    if(m==WM_NOTIFY && l) {
        auto* hdr=reinterpret_cast<NMHDR*>(l);
        if(hdr->code==HDN_DIVIDERDBLCLICKW || hdr->code==HDN_DIVIDERDBLCLICKA) {
            int column=reinterpret_cast<NMHEADERW*>(l)->iItem;
            for(auto& c:self.controls)if(c.handle==h && column>=0 && column<int(c.defaultWidths.size())){
                c.userResizedFlex=false;
                c.fittingColumns=true;
                ListView_SetColumnWidth(h,column,self.px(c.defaultWidths[column]));
                c.fittingColumns=false;
                if(c.flexCol>=0) self.fitListColumns(h,c.flexCol,true);
                return TRUE;
            }
        }
        if(hdr->code==NM_CUSTOMDRAW && hdr->hwndFrom==ListView_GetHeader(h)) {
            // Suppress native partial paints outside the header's WM_PAINT.
            InvalidateRect(hdr->hwndFrom,nullptr,FALSE);
            return CDRF_SKIPDEFAULT;
        }
        if(hdr->code==HDN_ENDTRACKW || hdr->code==HDN_ENDTRACKA) {
            int column=reinterpret_cast<NMHEADERW*>(l)->iItem;
            LRESULT r=DefSubclassProc(h,m,w,l);
            for(auto& c:self.controls)if(c.handle==h){
                if(c.flexCol>=0 && !c.fittingColumns){
                    if(column==c.flexCol) c.userResizedFlex=true;
                    else PostMessageW(h,kMsgRefitListColumns,0,0);
                }
                break;
            }
            return r;
        }
    }
    return DefSubclassProc(h,m,w,l);
}

LRESULT CALLBACK ToolWindow::proc(HWND h,UINT m,WPARAM w,LPARAM l){
    auto* p=reinterpret_cast<ToolWindow*>(GetWindowLongPtrW(h,GWLP_USERDATA));
    if(m==WM_NCCREATE){
        p=static_cast<ToolWindow*>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams);
        SetWindowLongPtrW(h,GWLP_USERDATA,(LONG_PTR)p);p->hwnd=h;
    }
    if(!p)return DefWindowProcW(h,m,w,l);
    switch(m){
    case WM_DPICHANGED_AFTERPARENT: {
        if(!p->embedded) break;
        int next=static_cast<int>(GetDpiForWindow(h));
        if(!next || next==p->dpi) return 0;
        int old=p->dpi; p->dpi=next;
        for(auto& c:p->controls) {
            if(!c.defaultWidths.empty()) {
                p->setRowHeight(c.handle);
                for(int i=0;i<int(c.defaultWidths.size());++i){
                    int width=ListView_GetColumnWidth(c.handle,i);
                    ListView_SetColumnWidth(c.handle,i,MulDiv(width,next,old));
                }
            }
            c.x=MulDiv(c.x,next,old); c.y=MulDiv(c.y,next,old);
            c.width=MulDiv(c.width,next,old); c.height=MulDiv(c.height,next,old);
        }
        p->design={MulDiv(p->design.cx,next,old),MulDiv(p->design.cy,next,old)};
        p->scrollX=MulDiv(p->scrollX,next,old); p->scrollY=MulDiv(p->scrollY,next,old);
        HFONT previous=p->font;
        p->font=CreateFontW(-p->px(13),0,0,0,FW_NORMAL,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,L"Segoe UI Variable Text");
        for(const auto& c:p->controls) {
            SendMessageW(c.handle,WM_SETFONT,(WPARAM)p->font,TRUE);
            wchar_t cls[32]{}; GetClassNameW(c.handle,cls,32);
            if(!lstrcmpiW(cls,L"EDIT"))
                SendMessageW(c.handle,EM_SETMARGINS,EC_LEFTMARGIN|EC_RIGHTMARGIN,MAKELPARAM(p->px(6),p->px(6)));
        }
        if(previous)DeleteObject(previous);
        p->layout(); return 0;
    }
    case WM_HSCROLL: case WM_VSCROLL: {
        if(!p->embedded || l) break;
        int bar=m==WM_HSCROLL?SB_HORZ:SB_VERT;
        SCROLLINFO si{};si.cbSize=sizeof(si);si.fMask=SIF_ALL; GetScrollInfo(h,bar,&si);
        int pos=si.nPos;
        switch(LOWORD(w)) {
        case SB_LINEUP: pos-=p->px(32); break; case SB_LINEDOWN: pos+=p->px(32); break;
        case SB_PAGEUP: pos-=si.nPage; break; case SB_PAGEDOWN: pos+=si.nPage; break;
        case SB_THUMBTRACK: pos=si.nTrackPos; break;
        default: return 0;
        }
        si.fMask=SIF_POS; si.nPos=pos; SetScrollInfo(h,bar,&si,TRUE);
        (bar==SB_HORZ?p->scrollX:p->scrollY)=GetScrollPos(h,bar); p->layout(); return 0;
    }
    case WM_MOUSEWHEEL:
        if(p->embedded) { SendMessageW(h,WM_VSCROLL,GET_WHEEL_DELTA_WPARAM(w)>0?SB_LINEUP:SB_LINEDOWN,0); return 0; }
        break;
    case WM_GETMINMAXINFO: {
        auto* limits=reinterpret_cast<MINMAXINFO*>(l);
        limits->ptMinTrackSize={p->minimum.cx,p->minimum.cy};
        break;
    }
    case WM_SETTINGCHANGE:
        if(w==SPI_SETHIGHCONTRAST) p->setTheme(p->dark);
        break;
    case WM_SIZE:
        if(w==SIZE_MINIMIZED) return 0;
        p->layout();
        break;
    case WM_MEASUREITEM: {
        auto& mi = *reinterpret_cast<MEASUREITEMSTRUCT*>(l);
        if(mi.CtlType != ODT_MENU) break;
        const auto* it = reinterpret_cast<const PopupItem*>(mi.itemData);
        if(!it || it->separator) {
            mi.itemWidth = p->px(140);
            mi.itemHeight = p->px(9);
            return TRUE;
        }
        HDC dc = GetDC(h);
        HGDIOBJ old = SelectObject(dc, p->font);
        SIZE sz{};
        GetTextExtentPoint32W(dc, it->label.c_str(), static_cast<int>(it->label.size()), &sz);
        SelectObject(dc, old);
        ReleaseDC(h, dc);
        mi.itemWidth = std::clamp<int>(sz.cx + p->px(52), p->px(164), p->px(380));
        mi.itemHeight = p->px(32);
        return TRUE;
    }
    case WM_DRAWITEM: {
        auto& di = *reinterpret_cast<DRAWITEMSTRUCT*>(l);
        if(di.CtlType != ODT_MENU) break;
        const auto* it = reinterpret_cast<const PopupItem*>(di.itemData);
        if(!it) return TRUE;
        HDC dc = di.hDC;
        int saved = SaveDC(dc);
        RECT r = di.rcItem;
        HBRUSH menuBg = CreateSolidBrush(p->colors.cardHoverBg.ToColorRef());
        FillRect(dc, &r, menuBg);
        DeleteObject(menuBg);
        if(it->separator) {
            int midY = (r.top + r.bottom) / 2;
            RECT sep{r.left + p->px(10), midY, r.right - p->px(10), midY + 1};
            HBRUSH divBr = CreateSolidBrush(p->colors.divider.ToColorRef());
            FillRect(dc, &sep, divBr);
            DeleteObject(divBr);
            RestoreDC(dc, saved);
            return TRUE;
        }
        const bool selected = (di.itemState & ODS_SELECTED) != 0 && it->enabled;
        const bool checked = it->checked || ((di.itemState & ODS_CHECKED) != 0);
        if(selected || checked) {
            RECT hi = r;
            InflateRect(&hi, -p->px(4), -p->px(1));
            SelectObject(dc, GetStockObject(DC_BRUSH));
            SelectObject(dc, GetStockObject(DC_PEN));
            SetDCBrushColor(dc, p->colors.cardActiveBg.ToColorRef());
            SetDCPenColor(dc, (selected ? p->colors.accent : p->colors.border).ToColorRef());
            RoundRect(dc, hi.left, hi.top, hi.right, hi.bottom, p->px(8), p->px(8));
        }
        SelectObject(dc, p->font);
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, (!it->enabled ? p->colors.textMuted : (checked ? p->colors.accent : p->colors.textPrimary)).ToColorRef());
        r.left += p->px(12);
        r.right -= p->px(10);
        if(checked) DrawTextW(dc, L"✓", -1, &r, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
        r.right -= p->px(18);
        DrawTextW(dc, it->label.c_str(), -1, &r, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
        RestoreDC(dc, saved);
        return TRUE;
    }
    case WM_NOTIFY: {
        auto* nm=reinterpret_cast<NMHDR*>(l);
        if(nm && nm->code==NM_CUSTOMDRAW) {
            wchar_t cls[32]{};
            GetClassNameW(nm->hwndFrom,cls,32);
            if(!lstrcmpiW(cls,L"BUTTON") && (GetWindowLongPtrW(nm->hwndFrom,GWL_STYLE)&BS_TYPEMASK)==BS_PUSHBUTTON)
                return p->drawButton(*reinterpret_cast<NMCUSTOMDRAW*>(l));
        }
        break;
    }
    case WM_CLOSE:{
        LRESULT r=0;
        const bool handled=p->message(m,w,l,r);
        if(p->busy()){p->closing=true;p->cancel=true;return 0;}
        if(handled)return r;
        if(!p->canLeave())return 0;
        DestroyWindow(h);return 0;
    }
    case WM_APP+500:{
        if(!p->busy())return 0;
        p->worker.join();
        auto done=std::move(p->finish);
        if(p->closing){DestroyWindow(h);return 0;}
        if(p->failed){p->failed=false;p->info(sysclean::i18n::Text(L"后台操作失败，请检查文件和可用资源。"));p->onAsyncFailed();}
        else if(done)done();
        return 0;
    }
    case WM_COMMAND:p->command(LOWORD(w),HIWORD(w));return 0;
    case WM_ERASEBKGND:{
        RECT r;GetClientRect(h,&r);FillRect((HDC)w,&r,p->bg);return 1;
    }
    case WM_CTLCOLORSTATIC: case WM_CTLCOLORBTN: case WM_CTLCOLOREDIT: case WM_CTLCOLORLISTBOX:{
        wchar_t cls[32]{};
        GetClassNameW(reinterpret_cast<HWND>(l),cls,32);
        bool input=m==WM_CTLCOLOREDIT || m==WM_CTLCOLORLISTBOX || !lstrcmpiW(cls,L"EDIT");
        SetTextColor((HDC)w,p->colors.textPrimary.ToColorRef());
        SetBkColor((HDC)w,(input?p->colors.cardBg:p->colors.headerBg).ToColorRef());
        return reinterpret_cast<LRESULT>(input?p->field:p->bg);
    }
    case WM_NCDESTROY:SetWindowLongPtrW(h,GWLP_USERDATA,0);p->hwnd=nullptr;break;
    }
    LRESULT r=0;
    if(m>=WM_CREATE&&p->hwnd&&p->message(m,w,l,r))return r;
    if(m==WM_NOTIFY&&l)p->notify(reinterpret_cast<NMHDR*>(l));
    return DefWindowProcW(h,m,w,l);
}
void ToolWindow::updatePalette(bool night) {
    HIGHCONTRASTW hc{}; hc.cbSize=sizeof(hc);
    highContrast_=SystemParametersInfoW(SPI_GETHIGHCONTRAST,sizeof(hc),&hc,0) && (hc.dwFlags&HCF_HIGHCONTRASTON);
    dark=night;
    colors=night?MakeDarkPalette():MakeLightPalette();
}

void ToolWindow::initializeResources(bool night) {
    font=CreateFontW(-px(13),0,0,0,FW_NORMAL,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,L"Segoe UI Variable Text");
    updatePalette(night);
    bg=CreateSolidBrush(colors.headerBg.ToColorRef());
    field=CreateSolidBrush(colors.cardBg.ToColorRef());
}

void ToolWindow::embed(HWND parent,bool night,RECT bounds) {
    if(hwnd) { place(bounds,true); return; }
    embedded=true; dpi=static_cast<int>(GetDpiForWindow(parent)); if(!dpi)dpi=96;
    auto inst=GetModuleHandleW(nullptr);
    WNDCLASSW wc{}; wc.hInstance=inst; wc.lpfnWndProc=proc; wc.lpszClassName=L"SysCleanToolSurface";
    wc.hIcon=LoadIconW(inst,MAKEINTRESOURCEW(101)); wc.hCursor=LoadCursorW(nullptr,IDC_ARROW); RegisterClassW(&wc);
    initializeResources(night);
    SIZE size=designSize(); design={px(size.cx),px(size.cy)};
    HWND win=CreateWindowExW(WS_EX_CONTROLPARENT,wc.lpszClassName,L"",WS_CHILD|WS_CLIPCHILDREN|WS_HSCROLL|WS_VSCROLL,
        bounds.left,bounds.top,bounds.right-bounds.left,bounds.bottom-bounds.top,parent,nullptr,inst,this);
    if(win) { if(night)SetWindowTheme(win,L"DarkMode_Explorer",nullptr);init();layout(); ShowWindow(win,SW_SHOW); }
}

void ToolWindow::place(RECT bounds,bool visible) {
    if(!hwnd)return;
    SetWindowPos(hwnd,nullptr,bounds.left,bounds.top,std::max(0L,bounds.right-bounds.left),std::max(0L,bounds.bottom-bounds.top),
                 SWP_NOZORDER|SWP_NOACTIVATE|(visible?SWP_SHOWWINDOW:SWP_HIDEWINDOW));
}

void ToolWindow::setTheme(bool night) {
    if(!hwnd)return;
    SetWindowTheme(hwnd,night?L"DarkMode_Explorer":L"Explorer",nullptr);
    updatePalette(night);
    HBRUSH oldBg=bg,oldField=field;
    bg=CreateSolidBrush(colors.headerBg.ToColorRef()); field=CreateSolidBrush(colors.cardBg.ToColorRef());
    for(const auto& c:controls) {
        wchar_t cls[32]{}; GetClassNameW(c.handle,cls,32);
        const bool isCombo=!lstrcmpiW(cls,WC_COMBOBOXW);
        const bool isProgress=!lstrcmpiW(cls,PROGRESS_CLASSW);
        if(isProgress) {
            SetWindowTheme(c.handle,L"",L"");
            SendMessageW(c.handle,PBM_SETBKCOLOR,0,colors.trackBg.ToColorRef());
            SendMessageW(c.handle,PBM_SETBARCOLOR,0,colors.accent.ToColorRef());
        } else {
            SetWindowTheme(c.handle,night?(isCombo?L"DarkMode_CFD":L"DarkMode_Explorer"):L"Explorer",nullptr);
        }
        if(isCombo) {
            COMBOBOXINFO cbi{};
            cbi.cbSize=sizeof(cbi);
            if(GetComboBoxInfo(c.handle,&cbi) && cbi.hwndList) {
                SetWindowTheme(cbi.hwndList,night?L"DarkMode_Explorer":L"Explorer",nullptr);
            }
        }
        if(!lstrcmpiW(cls,WC_LISTVIEWW)) {
            ListView_SetBkColor(c.handle,colors.cardBg.ToColorRef());
            ListView_SetTextBkColor(c.handle,colors.cardBg.ToColorRef());
            ListView_SetTextColor(c.handle,colors.textPrimary.ToColorRef());
            if(HWND header=ListView_GetHeader(c.handle)) {
                SetWindowTheme(header,L"",L"");
                InvalidateRect(header,nullptr,TRUE);
            }
        }
        InvalidateRect(c.handle,nullptr,TRUE);
    }
    if(oldBg)DeleteObject(oldBg); if(oldField)DeleteObject(oldField);
    RedrawWindow(hwnd,nullptr,nullptr,RDW_INVALIDATE|RDW_ALLCHILDREN);
}

void ToolWindow::refreshLanguage() {
    if(!hwnd)return;
    for(const auto& c:controls) {
        wchar_t cls[32]{}; GetClassNameW(c.handle,cls,32);
        if(!lstrcmpiW(cls,L"STATIC") || !lstrcmpiW(cls,L"BUTTON")) {
            auto old=text(c.id); auto translated=sysclean::i18n::Retranslate(old);
            if(translated!=old)SetWindowTextW(c.handle,translated.c_str());
        } else if(!lstrcmpiW(cls,WC_LISTVIEWW)) {
            HWND header=ListView_GetHeader(c.handle);
            for(int i=0;i<Header_GetItemCount(header);++i) {
                wchar_t value[512]{}; HDITEMW item{};
                item.mask=HDI_TEXT; item.pszText=value; item.cchTextMax=512;
                if(Header_GetItem(header,i,&item)) {
                    auto translated=sysclean::i18n::Retranslate(value);
                    item.pszText=translated.data(); Header_SetItem(header,i,&item);
                }
            }
        }
    }
    RedrawWindow(hwnd,nullptr,nullptr,RDW_INVALIDATE|RDW_ALLCHILDREN);
}

ToolWindow::~ToolWindow() {
    closing=true; cancel=true;
    if(worker.joinable())worker.join();
    if(hwnd)DestroyWindow(hwnd);
    if(font)DeleteObject(font); if(bg)DeleteObject(bg); if(field)DeleteObject(field);
}
void ToolWindow::show(HWND parent,bool night,const wchar_t* title,int w,int h,bool smoke){
    UINT parentDpi=GetDpiForWindow(parent);if(!parentDpi)parentDpi=96;
    dark=night;dpi=static_cast<int>(parentDpi);
    MONITORINFO mon{};mon.cbSize=sizeof(mon);
    GetMonitorInfoW(MonitorFromWindow(parent,MONITOR_DEFAULTTONEAREST),&mon);
    auto a=mon.rcWork;
    dpi=std::min<int>({dpi,(a.right-a.left-22)*96/w,(a.bottom-a.top-50)*96/h});
    dpi=std::max(dpi,48);
    auto inst=GetModuleHandleW(nullptr);
    WNDCLASSW wc{};wc.hInstance=inst;wc.lpfnWndProc=proc;wc.lpszClassName=L"SysCleanToolSurface";
    wc.hIcon=LoadIconW(inst,MAKEINTRESOURCEW(101));
    wc.hCursor=LoadCursorW(nullptr,IDC_ARROW);RegisterClassW(&wc);
    initializeResources(night);
    design={px(w),px(h)};
    RECT bounds{0,0,design.cx,design.cy};
    DWORD style=WS_CAPTION|WS_SYSMENU|WS_CLIPCHILDREN|WS_THICKFRAME|WS_MAXIMIZEBOX;
    AdjustWindowRectExForDpi(&bounds,style,FALSE,0,parentDpi);
    int width=bounds.right-bounds.left,height=bounds.bottom-bounds.top;
    minimum={width-px(20),height-px(64)};
    width=std::min<int>(width+px(96),a.right-a.left);
    height=std::min<int>(height+px(40),a.bottom-a.top);
    HWND win=CreateWindowExW(0,wc.lpszClassName,title,style,(a.left+a.right-width)/2,(a.top+a.bottom-height)/2,
                             width,height,parent,nullptr,inst,this);
    if(smoke && !win)smokeOk=false;
    if(win){
        BOOL enabled=night;DwmSetWindowAttribute(win,20,&enabled,sizeof(enabled));
        EnableWindow(parent,FALSE);init();layout();
        if(smoke){
            if(!GetWindow(win,GW_CHILD) || !wc.hIcon)smokeOk=false;
            // Print into a white bitmap so a missing dark fill cannot pass silently.
            auto checkFill = [&](HWND control, bool header) {
                RECT r{};
                if (!control || !GetClientRect(control,&r) || r.right < 12 || r.bottom < 8) return;
                HDC screen = GetDC(win);
                HDC dc = CreateCompatibleDC(screen);
                HBITMAP bitmap = CreateCompatibleBitmap(screen,r.right,r.bottom);
                ReleaseDC(win,screen);
                if (dc && bitmap) {
                    auto old = SelectObject(dc,bitmap);
                    PatBlt(dc,0,0,r.right,r.bottom,WHITENESS);
                    SendMessageW(control,WM_PRINTCLIENT,reinterpret_cast<WPARAM>(dc),PRF_CLIENT);
                    COLORREF actual = GetPixel(dc,header ? r.right-3 : r.right/2,header ? 1 : 3);
                    COLORREF expected = (header ? colors.headerBg : colors.cardBg).ToColorRef();
                    if (actual != expected) smokeOk=false;
                    SelectObject(dc,old);
                } else smokeOk=false;
                if (bitmap) DeleteObject(bitmap);
                if (dc) DeleteDC(dc);
            };
            for(SIZE size : {minimum, SIZE{width+px(120),height+px(80)}}) {
                if(!SetWindowPos(win,nullptr,0,0,size.cx,size.cy,SWP_NOMOVE|SWP_NOZORDER|SWP_NOACTIVATE))
                    smokeOk=false;
                RECT client{};
                GetClientRect(win,&client);
                for(const auto& c : controls) {
                    if(!(GetWindowLongPtrW(c.handle,GWL_STYLE)&WS_VISIBLE)) continue;
                    wchar_t cls[32]{};
                    GetClassNameW(c.handle,cls,32);
                    if (!lstrcmpiW(cls,WC_LISTVIEWW)) checkFill(ListView_GetHeader(c.handle),true);
                    if (!lstrcmpiW(cls,WC_COMBOBOXW) && (GetWindowLongPtrW(c.handle,GWL_STYLE)&3)==CBS_DROPDOWNLIST)
                        checkFill(c.handle,false);
                    RECT r{};
                    GetWindowRect(c.handle,&r);
                    MapWindowPoints(nullptr,win,reinterpret_cast<POINT*>(&r),2);
                    if(r.left<0 || r.top<0 || r.right>client.right || r.bottom>client.bottom || IsRectEmpty(&r))
                        smokeOk=false;
                }
            }
            RedrawWindow(win,nullptr,nullptr,RDW_INVALIDATE|RDW_UPDATENOW|RDW_ALLCHILDREN);
            PostMessageW(win,WM_CLOSE,0,0);
        }else ShowWindow(win,SW_SHOW);
        MSG msg{};
        while(hwnd){
            auto ret=GetMessageW(&msg,nullptr,0,0);
            if(ret<=0){if(!ret)PostQuitMessage((int)msg.wParam);break;}
            if(msg.message==WM_KEYDOWN&&msg.wParam==VK_ESCAPE){PostMessageW(win,WM_CLOSE,0,0);continue;}
            if(!IsDialogMessageW(win,&msg)){TranslateMessage(&msg);DispatchMessageW(&msg);}
        }
        if(worker.joinable()){closing=true;cancel=true;worker.join();}
        if(hwnd)DestroyWindow(hwnd);
        EnableWindow(parent,TRUE);if(!smoke)SetActiveWindow(parent);
    }
    DeleteObject(font);DeleteObject(bg);DeleteObject(field); font=nullptr; bg=field=nullptr;
}
}
