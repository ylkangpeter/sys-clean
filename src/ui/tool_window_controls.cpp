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
}
