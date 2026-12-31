#include "ui/i18n.hpp"
#include "ui/tool_window.hpp"
namespace sysclean::ui {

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
