#pragma once
#include "ui/i18n.hpp"
#include <windows.h>
#include <commctrl.h>
#include <shlobj.h>
#include <uxtheme.h>
#include <dwmapi.h>
#include <algorithm>
#include <atomic>
#include <functional>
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
    HWND add(int id,LPCWSTR cls,const std::wstring& label,int x,int y,int w,int h,DWORD style=0) {
        HWND c=CreateWindowExW(0,cls,label.c_str(),WS_CHILD|WS_VISIBLE|style,px(x),px(y),px(w),px(h),
                       hwnd,reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),GetModuleHandleW(nullptr),nullptr);
        if(!c)smokeOk=false;
        SendMessageW(c,WM_SETFONT,(WPARAM)font,TRUE);
        if(dark) SetWindowTheme(c,L"DarkMode_Explorer",nullptr);
        return c;
    }
    HWND button(int id,const std::wstring& label,int x,int y,int w,int h=32){
        return add(id,L"BUTTON",label,x,y,w,h,WS_TABSTOP|BS_PUSHBUTTON);
    }
    HWND label(int id,const std::wstring& s,int x,int y,int w,int h=24){
        return add(id,L"STATIC",s,x,y,w,h,SS_NOPREFIX);
    }
    HWND edit(int id,const std::wstring& s,int x,int y,int w,int h=28){
        return add(id,L"EDIT",s,x,y,w,h,WS_TABSTOP|WS_BORDER|ES_AUTOHSCROLL);
    }
    HWND list(int id,int x,int y,int w,int h,const std::vector<std::pair<std::wstring,int>>& cols,bool checks=false){
        auto c=add(id,WC_LISTVIEWW,L"",x,y,w,h,WS_TABSTOP|WS_BORDER|LVS_REPORT|LVS_SINGLESEL|LVS_SHOWSELALWAYS);
        ListView_SetExtendedListViewStyle(c,LVS_EX_FULLROWSELECT|LVS_EX_DOUBLEBUFFER|(checks?LVS_EX_CHECKBOXES:0));
        if(dark){ListView_SetBkColor(c,RGB(29,35,45));ListView_SetTextBkColor(c,RGB(29,35,45));ListView_SetTextColor(c,RGB(232,237,245));}
        int i=0;for(auto& [title,width]:cols){LVCOLUMNW col{};col.mask=LVCF_TEXT|LVCF_WIDTH;col.cx=px(width);col.pszText=const_cast<LPWSTR>(title.c_str());ListView_InsertColumn(c,i,&col);++i;}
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
    bool isClosing() const {return closing.load();}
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
    virtual ~ToolWindow()=default;
private:
    static LRESULT CALLBACK proc(HWND,UINT,WPARAM,LPARAM);
    std::thread worker;
    std::function<void()> finish;
    std::atomic<bool> closing{false},failed{false};
    HFONT font{};
    HBRUSH bg{};
};
}
