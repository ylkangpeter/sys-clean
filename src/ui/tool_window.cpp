#include "ui/i18n.hpp"
#include "ui/tool_window.hpp"
namespace sysclean::ui {
LRESULT CALLBACK ToolWindow::proc(HWND h,UINT m,WPARAM w,LPARAM l){
    auto* p=reinterpret_cast<ToolWindow*>(GetWindowLongPtrW(h,GWLP_USERDATA));
    if(m==WM_NCCREATE){
        p=static_cast<ToolWindow*>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams);
        SetWindowLongPtrW(h,GWLP_USERDATA,(LONG_PTR)p);p->hwnd=h;
    }
    if(!p)return DefWindowProcW(h,m,w,l);
    switch(m){
    case WM_CLOSE:{
        LRESULT r=0;
        const bool handled=p->message(m,w,l,r);
        if(p->busy()){p->closing=true;p->cancel=true;return 0;}
        if(handled)return r;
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
    case WM_CTLCOLORSTATIC: case WM_CTLCOLOREDIT: case WM_CTLCOLORLISTBOX:{
        LRESULT r=0;
        if(p->hwnd&&p->message(m,w,l,r))return r;
        SetTextColor((HDC)w,p->dark?RGB(235,240,248):RGB(25,38,55));
        SetBkColor((HDC)w,p->dark?RGB(24,30,40):RGB(246,248,252));return (LRESULT)p->bg;
    }
    case WM_NCDESTROY:SetWindowLongPtrW(h,GWLP_USERDATA,0);p->hwnd=nullptr;break;
    }
    LRESULT r=0;
    if(m>=WM_CREATE&&p->hwnd&&p->message(m,w,l,r))return r;
    if(m==WM_NOTIFY&&l)p->notify(reinterpret_cast<NMHDR*>(l));
    return DefWindowProcW(h,m,w,l);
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
    font=CreateFontW(-px(15),0,0,0,FW_NORMAL,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,sysclean::i18n::CurrentLanguage()==sysclean::i18n::Language::English?L"Segoe UI":L"Microsoft YaHei UI");
    bg=CreateSolidBrush(dark?RGB(24,30,40):RGB(246,248,252));
    RECT bounds{0,0,px(w),px(h)};DWORD style=WS_CAPTION|WS_SYSMENU|WS_CLIPCHILDREN;
    AdjustWindowRectExForDpi(&bounds,style,FALSE,0,parentDpi);
    int width=bounds.right-bounds.left,height=bounds.bottom-bounds.top;
    HWND win=CreateWindowExW(0,wc.lpszClassName,title,style,(a.left+a.right-width)/2,(a.top+a.bottom-height)/2,
                             width,height,parent,nullptr,inst,this);
    if(smoke && !win)smokeOk=false;
    if(win){
        BOOL enabled=night;DwmSetWindowAttribute(win,20,&enabled,sizeof(enabled));
        EnableWindow(parent,FALSE);init();
        if(smoke){
            if(!GetWindow(win,GW_CHILD) || !wc.hIcon)smokeOk=false;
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
    DeleteObject(font);DeleteObject(bg);
}
}
