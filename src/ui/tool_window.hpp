#pragma once
#include "ui/i18n.hpp"
#include "ui/theme.hpp"
#include <windows.h>
#include <commctrl.h>
#include <shlobj.h>
#include <uxtheme.h>
#include <dwmapi.h>
#include <algorithm>
#include <atomic>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace sysclean::ui {
// Owned modal work surface. Layout coordinates are 96-DPI units.
class ToolWindow {
public:
    inline static thread_local bool smokeOk=true;
    HWND hwnd{};
    bool dark=false;
    int dpi=96;
    std::atomic<bool> cancel{false};
    int px(int n) const {return MulDiv(n,dpi,96);}
    HWND ctl(int id) const {return GetDlgItem(hwnd,id);}
    std::wstring text(int id) const {
        auto h=ctl(id); std::wstring s(GetWindowTextLengthW(h)+1,0);
        s.resize(GetWindowTextW(h,s.data(),static_cast<int>(s.size())));return s;
    }
    void set(int id,const std::wstring& s){SetWindowTextW(ctl(id),s.c_str());}
    const Palette& palette() const { return colors; }
    bool isHighContrast() const { return highContrast_; }
    HWND add(int id,LPCWSTR cls,const std::wstring& label,int x,int y,int w,int h,DWORD style=0,bool visible=true) {
        HWND c=CreateWindowExW(0,cls,label.c_str(),WS_CHILD|(visible?WS_VISIBLE:0)|style,px(x),px(y),px(w),px(h),
                       hwnd,reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),GetModuleHandleW(nullptr),nullptr);
        if(!c)smokeOk=false;
        SendMessageW(c,WM_SETFONT,(WPARAM)font,FALSE);
        const bool isCombo=!lstrcmpiW(cls,L"COMBOBOX");
        const bool isCheck=!lstrcmpiW(cls,L"BUTTON") && ((style&BS_TYPEMASK)==BS_AUTOCHECKBOX || (style&BS_TYPEMASK)==BS_CHECKBOX);
        const bool isProgress=!lstrcmpiW(cls,PROGRESS_CLASSW);
        const bool isEdit=!lstrcmpiW(cls,L"EDIT");
        if(isProgress){
            SetWindowTheme(c,L"",L"");
            SendMessageW(c,PBM_SETBKCOLOR,0,colors.trackBg.ToColorRef());
            SendMessageW(c,PBM_SETBARCOLOR,0,colors.accent.ToColorRef());
        } else if(dark) {
            SetWindowTheme(c,isCombo?L"DarkMode_CFD":L"DarkMode_Explorer",nullptr);
        }
        if(isEdit) SendMessageW(c,EM_SETMARGINS,EC_LEFTMARGIN|EC_RIGHTMARGIN,MAKELPARAM(px(6),px(6)));
        if(isCheck) attachCheckSubclass(c);
        if(isCombo && (style&0x03L)==CBS_DROPDOWNLIST) attachComboSubclass(c);
        if(embedded && (style&WS_TABSTOP))SetWindowSubclass(c,focusProc,1,reinterpret_cast<DWORD_PTR>(this));
        controls.push_back({c, id, px(x), px(y), px(w), px(h)});
        return c;
    }
    struct PopupItem {
        std::wstring label;
        UINT id = 0;
        bool enabled = true;
        bool separator = false;
        bool checked = false;
    };
    UINT popupMenu(const std::vector<PopupItem>& items, POINT pt);
    void highlight(int id, bool active = true);
    // Fractions of the client size change applied to position and size.
    void anchor(std::initializer_list<int> ids, float x, float y, float width, float height);
    void offset(std::initializer_list<int> ids,int x,int y);
    HWND button(int id,const std::wstring& label,int x,int y,int w,int h=32,bool visible=true){
        return add(id,L"BUTTON",label,x,y,w,h,WS_TABSTOP|BS_PUSHBUTTON,visible);
    }
    HWND label(int id,const std::wstring& s,int x,int y,int w,int h=24,bool visible=true){
        return add(id,L"STATIC",s,x,y,w,h,SS_NOPREFIX,visible);
    }
    HWND edit(int id,const std::wstring& s,int x,int y,int w,int h=28,bool visible=true){
        return add(id,L"EDIT",s,x,y,w,h,WS_TABSTOP|WS_BORDER|ES_AUTOHSCROLL,visible);
    }
    void fitListColumns(HWND list, int flexCol = -1, bool force = false);
    void setListFlexColumn(int id, int flexCol);
    HWND list(int id,int x,int y,int w,int h,const std::vector<std::pair<std::wstring,int>>& cols,bool checks=false,bool visible=true,int flexCol=-1){
        auto c=add(id,WC_LISTVIEWW,L"",x,y,w,h,WS_TABSTOP|LVS_REPORT|LVS_SINGLESEL|LVS_SHOWSELALWAYS,visible);
        attachHeaderSubclass(ListView_GetHeader(c));
        setRowHeight(c);
        ListView_SetExtendedListViewStyle(c,LVS_EX_FULLROWSELECT|LVS_EX_DOUBLEBUFFER|LVS_EX_HEADERDRAGDROP|LVS_EX_LABELTIP|(checks?LVS_EX_CHECKBOXES:0));
        ListView_SetBkColor(c,colors.cardBg.ToColorRef());
        ListView_SetTextBkColor(c,colors.cardBg.ToColorRef());
        ListView_SetTextColor(c,colors.textPrimary.ToColorRef());
        SetWindowSubclass(c,listProc,1,reinterpret_cast<DWORD_PTR>(this));
        controls.back().flexCol=flexCol;
        int i=0;for(auto& [title,width]:cols){controls.back().defaultWidths.push_back(width);LVCOLUMNW col{};col.mask=LVCF_TEXT|LVCF_WIDTH;col.cx=px(width);col.pszText=const_cast<LPWSTR>(title.c_str());ListView_InsertColumn(c,i,&col);++i;}
        return c;
    }
    int row(int id,const std::vector<std::wstring>& values){
        HWND c=ctl(id);int n=ListView_GetItemCount(c);
        for(int i=0;i<(int)values.size();++i){
            LVITEMW item{};item.mask=LVIF_TEXT;item.iItem=n;item.iSubItem=i;item.pszText=const_cast<LPWSTR>(values[i].c_str());
            if(!i) ListView_InsertItem(c,&item); else ListView_SetItem(c,&item);
        }return n;
    }
    int selected(int id) const {return ListView_GetNextItem(ctl(id),-1,LVNI_SELECTED);}
    void clear(int id){ListView_DeleteAllItems(ctl(id));}
    bool confirm(const std::wstring& msg){return sysclean::i18n::LocalizedMessageBox(hwnd,msg.c_str(),L"SysClean",MB_YESNO|MB_ICONWARNING|MB_DEFBUTTON2)==IDYES;}
    void info(const std::wstring& msg){sysclean::i18n::LocalizedMessageBox(hwnd,msg.c_str(),L"SysClean",MB_OK|MB_ICONINFORMATION);}
    std::wstring folder(){
        std::wstring result;IFileOpenDialog* dlg=nullptr;
        if(SUCCEEDED(CoCreateInstance(CLSID_FileOpenDialog,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&dlg)))){
            dlg->SetOptions(FOS_PICKFOLDERS|FOS_FORCEFILESYSTEM|FOS_PATHMUSTEXIST);
            IShellItem* item=nullptr;
            if(SUCCEEDED(dlg->Show(hwnd))&&SUCCEEDED(dlg->GetResult(&item))){
                PWSTR path=nullptr;if(SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH,&path))){result=path;CoTaskMemFree(path);}item->Release();
            }dlg->Release();
        }return result;
    }
    virtual void init()=0;
    virtual void command(int id,int code)=0;
    virtual void notify(NMHDR*){}
    virtual bool message(UINT,WPARAM,LPARAM,LRESULT&){return false;}
    virtual void onAsyncFailed(){}
    virtual bool canLeave(){return true;}
    virtual bool consumePolicyChanged(){return false;}
    virtual void onLayout(){}
    virtual bool layoutControls(){return false;}
    virtual SIZE designSize() const {return {960,620};}
    bool isClosing() const {return closing.load();}
    bool isEmbedded() const {return embedded;}
    bool busy() const {return worker.joinable();}
    // Only work() runs on background thread. done() runs on UI thread.
    void async(std::function<void()> work,std::function<void()> done){
        if(busy())return;
        cancel=false;finish=std::move(done);
        worker=std::thread([this,work=std::move(work)]{
            auto hr=CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);
            try{work();}catch(...){failed=true;}
            if(SUCCEEDED(hr))CoUninitialize();
            PostMessageW(hwnd,WM_APP+500,0,0);
        });
    }
    void show(HWND parent,bool night,const wchar_t* title,int w=940,int h=600,bool smoke=false);
    void embed(HWND parent,bool night,RECT bounds);
    void place(RECT bounds,bool visible);
    void setTheme(bool night);
    void refreshLanguage();
    virtual ~ToolWindow();
private:
    static LRESULT CALLBACK proc(HWND,UINT,WPARAM,LPARAM);
    std::thread worker;
    std::function<void()> finish;
    std::atomic<bool> closing{false},failed{false};
    HFONT font{};
    Palette colors{};
    bool highContrast_=false;
    HBRUSH bg{}, field{};
    struct Control {
        HWND handle;
        int id, x, y, width, height;
        float dx=0, dy=0, dw=0, dh=0;
        bool primary=false;
        int flexCol=-1;
        bool userResizedFlex=false;
        bool fittingColumns=false;
        std::vector<int> defaultWidths{};
    };
    std::vector<Control> controls;
    SIZE design{}, minimum{};
    bool embedded=false;
    bool inLayout_=false;
    int scrollX=0,scrollY=0;
    void updatePalette(bool night);
    void initializeResources(bool night);
    void setRowHeight(HWND list);
    void attachHeaderSubclass(HWND header);
    void attachComboSubclass(HWND combo);
    void attachCheckSubclass(HWND check);
    static LRESULT CALLBACK headerProc(HWND,UINT,WPARAM,LPARAM,UINT_PTR,DWORD_PTR);
    static LRESULT CALLBACK comboProc(HWND,UINT,WPARAM,LPARAM,UINT_PTR,DWORD_PTR);
    static LRESULT CALLBACK checkProc(HWND,UINT,WPARAM,LPARAM,UINT_PTR,DWORD_PTR);
    static LRESULT CALLBACK focusProc(HWND,UINT,WPARAM,LPARAM,UINT_PTR,DWORD_PTR);
    void layout();
    LRESULT drawButton(NMCUSTOMDRAW& draw);
    static LRESULT CALLBACK listProc(HWND,UINT,WPARAM,LPARAM,UINT_PTR,DWORD_PTR);
};
}
