#include "ui/i18n.hpp"
#include "ui/main_window.hpp"
#include "ui/pages.hpp"
#include "engine/protected_cleanup.hpp"
#include <algorithm>
#include "ui/tool_window.hpp"

namespace sysclean::ui {
using namespace util;
bool MainWindow::TaskRunning() const {
    return phase_==AppPhase::Scanning || phase_==AppPhase::Cleaning || spaceScanning_ ||
        dupScanning_ || dupRecycling_ || uninstScanning_ || uninstBusy_ || wslBusy_ || securityScanning_ || startupScanning_;
}
namespace {
constexpr int firstNavId=8100;
constexpr wchar_t navGlyphs[]={0xE700,0xE74D,0xE943,0xE71D,0xEDA2,0xE8C8,0xE8AB,0xE768,0xEA18,0xE756,0xE713,0xE81C,0xE774};
}
float MainWindow::NavWidth() const {
    return (navOverride_ < 0 ? DipWidth() >= 1200 : navOverride_ != 0) ? 208.f : 64.f;
}
float MainWindow::ContentWidth() const { return DipWidth()-NavWidth(); }
RECT MainWindow::ToolBounds() const {
    RECT r{}; GetClientRect(hwnd_,&r);
    r.left=MulDiv(int(NavWidth()),dpi_,96);
    r.top=MulDiv(int(kHeaderHeight),dpi_,96);
    return r;
}
void MainWindow::PlaceTool() {
    if(toolIndex_>=0) tools_[toolIndex_]->place(ToolBounds(),true);
}
bool MainWindow::LeaveTool() {
    if(toolIndex_<0) return true;
    auto& page=tools_[toolIndex_];
    if(!page->canLeave()) return false;
    page->place(ToolBounds(),false);
    toolIndex_=-1;
    if(!smokeTest_ && !TaskRunning() && page->consumePolicyChanged()) RefreshProtection();
    return true;
}

void MainWindow::EnsureNavFonts() {
    if(navFontDpi_==dpi_ && navIconFont_ && navLabelFont_ && navChevronFont_) return;
    if(navIconFont_) { DeleteObject(navIconFont_); navIconFont_=nullptr; }
    if(navLabelFont_) { DeleteObject(navLabelFont_); navLabelFont_=nullptr; }
    if(navChevronFont_) { DeleteObject(navChevronFont_); navChevronFont_=nullptr; }
    auto px=[this](int v){return MulDiv(v,dpi_,96);};
    navIconFont_=CreateFontW(-px(18),0,0,0,FW_NORMAL,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,L"Segoe MDL2 Assets");
    navLabelFont_=CreateFontW(-px(14),0,0,0,FW_NORMAL,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,L"Segoe UI Variable Text");
    navChevronFont_=CreateFontW(-px(12),0,0,0,FW_NORMAL,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,L"Segoe MDL2 Assets");
    navFontDpi_=dpi_;
}

LRESULT CALLBACK MainWindow::NavButtonProc(HWND h, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR data) {
    auto* self = reinterpret_cast<MainWindow*>(data);
    if (msg == WM_NCDESTROY) {
        RemoveWindowSubclass(h, NavButtonProc, id);
        return DefSubclassProc(h, msg, wp, lp);
    }
    if (self) {
        const int idx = static_cast<int>(GetDlgCtrlID(h)) - firstNavId;
        if (msg == WM_MOUSEMOVE) {
            if (self->hoveredNav_ != idx) {
                TRACKMOUSEEVENT tme{sizeof(tme), TME_LEAVE, h, 0};
                TrackMouseEvent(&tme);
                const int old = self->hoveredNav_;
                self->hoveredNav_ = idx;
                if (old >= 0 && old < int(self->navButtons_.size()) && self->navButtons_[old])
                    InvalidateRect(self->navButtons_[old], nullptr, FALSE);
                InvalidateRect(h, nullptr, FALSE);
            }
        } else if (msg == WM_MOUSELEAVE) {
            if (self->hoveredNav_ == idx) {
                self->hoveredNav_ = -1;
                InvalidateRect(h, nullptr, FALSE);
            }
        }
    }
    return DefSubclassProc(h, msg, wp, lp);
}

void MainWindow::SyncNavButtons() {
    using sysclean::i18n::Text;
    using K=HitKind;
    const float nw=NavWidth(), h=DipHeight();
    const bool full=nw>64;
    const wchar_t* names[]={full?Text(L"收起导航"):Text(L"展开导航"),Text(L"垃圾清理"),Text(L"开发缓存"),
        Text(L"应用卸载"),Text(L"空间快照"),Text(L"大文件与去重"),Text(L"空间迁移"),
        Text(L"启动与注册表"),Text(L"权限与安全"),Text(L"WSL 管家"),Text(L"白名单与规则"),
        Text(L"历史与备份"),Text(L"语言")};
    navActions_={K::NavToggle,K::SwitchTabCleaner,K::OpenDev,K::SwitchTabUninstaller,K::SpaceSubSnapshot,
        K::SpaceSubDup,K::OpenMigration,K::SwitchTabStartup,K::SwitchTabSecurity,K::SwitchTabWsl,
        K::OpenSettings,K::OpenHistory,K::LanguageMenu};
    const int tools[]={2,6,10,11};
    const int pages[]={1,spaceSubMode_==SpaceSubMode::SnapshotDiff?4:5,3,7,8,9};
    int current=toolIndex_>=0?tools[toolIndex_]:pages[int(activeTab_)];
    const int prevActive=navActive_;
    navActive_=current;
    if(!navTips_) {
        navTips_=CreateWindowExW(WS_EX_TOPMOST,TOOLTIPS_CLASSW,nullptr,WS_POPUP|TTS_ALWAYSTIP|TTS_NOPREFIX,
                                0,0,0,0,hwnd_,nullptr,hInstance_,nullptr);
    }
    auto px=[&](float v){return int(v*dpi_/96.f+0.5f);};
    auto syncItem=[&](int i,float y){
        auto& btn=navButtons_[i];
        bool created=!btn;
        if(created) {
            btn=CreateWindowExW(0,L"BUTTON",names[i],WS_CHILD|WS_TABSTOP|BS_OWNERDRAW,0,0,0,0,
                hwnd_,reinterpret_cast<HMENU>(INT_PTR(firstNavId+i)),hInstance_,nullptr);
            if(btn) SetWindowSubclass(btn, NavButtonProc, 1, reinterpret_cast<DWORD_PTR>(this));
        }
        wchar_t oldName[128]{}; GetWindowTextW(btn,oldName,128);
        if(created || wcscmp(oldName,names[i])) {
            SetWindowTextW(btn,names[i]);
            TOOLINFOW info{}; info.cbSize=sizeof(info); info.hwnd=hwnd_;
            info.uFlags=TTF_IDISHWND|TTF_SUBCLASS; info.uId=UINT_PTR(btn); info.lpszText=const_cast<wchar_t*>(names[i]);
            SendMessageW(navTips_,created?TTM_ADDTOOLW:TTM_UPDATETIPTEXTW,0,LPARAM(&info));
        }
        bool visible=i==0 || i==12 || (y>=47.99f && y+36<=h-53.99f);
        if(!visible) {
            if(GetWindowLongPtrW(btn,GWL_STYLE)&WS_VISIBLE) ShowWindow(btn,SW_HIDE);
            return;
        }
        RECT prev{}; GetWindowRect(btn,&prev); MapWindowPoints(nullptr,hwnd_,reinterpret_cast<POINT*>(&prev),2);
        float height = i==12 ? 40.f : 36.f;
        float leftX = (full && i>=1 && i<=11) ? 14.f : 8.f;
        RECT r{px(leftX),px(y),px(nw-8),px(y+height)};
        if(!EqualRect(&prev,&r) || !(GetWindowLongPtrW(btn,GWL_STYLE)&WS_VISIBLE))
            SetWindowPos(btn,nullptr,r.left,r.top,r.right-r.left,r.bottom-r.top,SWP_NOZORDER|SWP_NOACTIVATE|SWP_SHOWWINDOW);
        if(created) InvalidateRect(btn,nullptr,FALSE);
    };
    syncItem(0,8);
    float groupH=full?std::clamp((h-498.f)/4,20.f,28.f):8.f;
    navMax_=std::max(0.f,48+11*36+4*groupH+54-h);
    navScroll_=std::clamp(navScroll_,0.f,navMax_);
    float y=48-navScroll_;
    for(int i=1;i<=11;++i){
        if((i-1)%3==0) y+=groupH;
        syncItem(i,y); y+=36;
    }
    syncItem(12,h-47);
    if(prevActive!=navActive_) {
        if(prevActive>=0 && prevActive<int(navButtons_.size()) && navButtons_[prevActive])
            InvalidateRect(navButtons_[prevActive],nullptr,FALSE);
        if(navActive_>=0 && navActive_<int(navButtons_.size()) && navButtons_[navActive_])
            InvalidateRect(navButtons_[navActive_],nullptr,FALSE);
    }
}

void MainWindow::DrawNavigation() {
    using sysclean::i18n::Text;
    const float nw=NavWidth(), h=DipHeight();
    const bool full=nw>64;
    FillRounded({0,0,nw,h},0,palette_.sidebarBg);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine({nw-1,0},{nw-1,h},brush_);
    rt_->DrawLine({12,h-54},{nw-12,h-54},brush_);
    auto pushItem=[&](int i,float y){
        bool visible=i==0 || i==12 || (y>=47.99f && y+36<=h-53.99f);
        if(!visible) return;
        float height = i==12 ? 40.f : 36.f;
        float leftX = (full && i>=1 && i<=11) ? 14.f : 8.f;
        hits_.push_back({{leftX,y,nw-8,y+height},navActions_[i]});
    };
    pushItem(0,8);
    float groupH=full?std::clamp((h-498.f)/4,20.f,28.f):8.f;
    float y=48-navScroll_;
    const wchar_t* groups[]={Text(L"清理"),Text(L"空间"),Text(L"系统"),Text(L"设置")};
    float groupGuideTop = -1.f;
    float groupGuideBot = -1.f;
    for(int i=1;i<=11;++i){
        if((i-1)%3==0){
            if(full && groupGuideTop>=0.f && groupGuideBot>groupGuideTop) {
                float gt = std::max(48.f, groupGuideTop);
                float gb = std::min(h-54.f, groupGuideBot);
                if(gb>gt) {
                    brush_->SetColor(palette_.divider.ToD2D());
                    rt_->DrawLine({11.f, gt}, {11.f, gb}, brush_, 1.f);
                }
            }
            if(full && y>=46 && y+groupH<=h-54)
                DrawTextLine(groups[(i-1)/3],{14.f,y,nw-12.f,y+groupH},fmtCaption_,palette_.textSecondary);
            y+=groupH;
            groupGuideTop = y + 4.f;
            groupGuideBot = y;
        }
        pushItem(i,y);
        groupGuideBot = y + 32.f;
        y+=36;
    }
    if(full && groupGuideTop>=0.f && groupGuideBot>groupGuideTop) {
        float gt = std::max(48.f, groupGuideTop);
        float gb = std::min(h-54.f, groupGuideBot);
        if(gb>gt) {
            brush_->SetColor(palette_.divider.ToD2D());
            rt_->DrawLine({11.f, gt}, {11.f, gb}, brush_, 1.f);
        }
    }
    pushItem(12,h-47);
}

void MainWindow::PaintNavButton(const DRAWITEMSTRUCT& d) {
    int i=int(d.CtlID)-firstNavId;
    if(i<0 || i>=int(navButtons_.size())) return;
    EnsureNavFonts();
    auto px=[this](int v){return MulDiv(v,dpi_,96);};
    HDC dc=d.hDC; int save=SaveDC(dc);
    RECT r=d.rcItem;
    bool active=i==navActive_, hover=(i==hoveredNav_) || ((d.itemState&(ODS_HOTLIGHT|ODS_SELECTED))!=0);
    auto fill=[&](const RECT& box,Color color) {
        SetDCBrushColor(dc,color.ToColorRef());
        FillRect(dc,&box,(HBRUSH)GetStockObject(DC_BRUSH));
    };
    fill(r,palette_.sidebarBg);
    if(active||hover) {
        SelectObject(dc,GetStockObject(NULL_PEN)); SelectObject(dc,GetStockObject(DC_BRUSH));
        SetDCBrushColor(dc,(active?palette_.cardActiveBg:palette_.cardHoverBg).ToColorRef());
        RoundRect(dc,0,0,r.right,r.bottom,px(12),px(12));
        if(active) fill({0,px(8),px(3),r.bottom-px(8)},palette_.accent);
    }
    SetTextColor(dc,(active?palette_.accent:palette_.textPrimary).ToColorRef());
    SetBkMode(dc,TRANSPARENT);
    auto label=[&](HFONT font,RECT box,const wchar_t* value,UINT align) {
        auto prev=SelectObject(dc,font);
        DrawTextW(dc,value,-1,&box,DT_SINGLELINE|DT_VCENTER|DT_NOPREFIX|DT_END_ELLIPSIS|align);
        SelectObject(dc,prev);
    };
    wchar_t icon[]={navGlyphs[i],0};
    const bool full = NavWidth() > 64;
    const bool isChild = full && i >= 1 && i <= 11;
    if (!full) {
        label(navIconFont_,{0,0,r.right,r.bottom},icon,DT_CENTER);
    } else if (isChild) {
        label(navIconFont_,{px(8),0,px(36),r.bottom},icon,DT_CENTER);
    } else {
        label(navIconFont_,{0,0,px(44),r.bottom},icon,DT_CENTER);
    }
    if(full) {
        wchar_t name[128]{}; GetWindowTextW(d.hwndItem,name,128);
        if (i==12) {
            const wchar_t* language=i18n::CurrentLanguage()==i18n::Language::English ? L"English" : L"简体中文";
            label(navLabelFont_,{px(44),0,r.right-px(30),r.bottom},language,DT_LEFT);
            label(navChevronFont_,{r.right-px(32),0,r.right-px(4),r.bottom},L"\uE70E",DT_CENTER);
        } else if (isChild) {
            label(navLabelFont_,{px(38),0,r.right-px(6),r.bottom},name,DT_LEFT);
        } else {
            label(navLabelFont_,{px(44),0,r.right-px(4),r.bottom},name,DT_LEFT);
        }
    }
    if(d.itemState&ODS_FOCUS) {
        InflateRect(&r,-px(2),-px(2));
        for(int k=0;k<px(2);++k){SetDCBrushColor(dc,palette_.accent.ToColorRef());FrameRect(dc,&r,(HBRUSH)GetStockObject(DC_BRUSH));InflateRect(&r,-1,-1);}
    }
    RestoreDC(dc,save);
}

int MainWindow::Popup(const std::vector<std::wstring>& labels,int checked,POINT pt,bool above) {
    HMENU menu=CreatePopupMenu();
    if(!menu) return 0;
    MENUINFO info{}; info.cbSize=sizeof(info);info.fMask=MIM_BACKGROUND;
    info.hbrBack=CreateSolidBrush(palette_.cardHoverBg.ToColorRef());
    SetMenuInfo(menu,&info);
    for(size_t i=0;i<labels.size();++i){
        MENUITEMINFOW entry{}; entry.cbSize=sizeof(entry);
        entry.fMask=MIIM_ID|MIIM_STRING|MIIM_FTYPE|MIIM_DATA|MIIM_STATE;
        entry.wID=UINT(i+1);entry.fType=MFT_OWNERDRAW;
        entry.dwTypeData=const_cast<wchar_t*>(labels[i].c_str());
        entry.dwItemData=ULONG_PTR(entry.dwTypeData);
        entry.fState=int(i)==checked?MFS_CHECKED:0;
        InsertMenuItemW(menu,UINT(i),TRUE,&entry);
    }
    // Give the native menu the trigger bounds so it can flip at a work-area edge.
    TPMPARAMS params{sizeof(TPMPARAMS),{}};
    if (above) {
        GetWindowRect(navButtons_.back(), &params.rcExclude);
        InflateRect(&params.rcExclude, 0, MulDiv(8,dpi_,96));
    }
    int id=TrackPopupMenuEx(menu,TPM_RETURNCMD|TPM_RIGHTBUTTON|TPM_VERTICAL|
        (above?TPM_BOTTOMALIGN:0),pt.x,pt.y,hwnd_,above?&params:nullptr);
    DestroyMenu(menu); DeleteObject(info.hbrBack);
    return id;
}
void MainWindow::ShowLanguageMenu(){
    using namespace sysclean::i18n;
    auto pref=CurrentPreference();
    RECT anchor{}; GetWindowRect(navButtons_.back(),&anchor);
    std::wstring system=Text(L"跟随系统");
    if(pref==Preference::System) system+=CurrentLanguage()==Language::English?L" · English":L" · 简体中文";
    int action=Popup({system,L"简体中文",L"English"},pref==Preference::System?0:pref==Preference::Chinese?1:2,
                     {anchor.left,anchor.top-MulDiv(8,dpi_,96)},true);
    SetFocus(navButtons_.back());
    if(!action)return;
    auto wanted=action==1?Preference::System:action==2?Preference::Chinese:Preference::English;
    if(!SetPreference(wanted)){
        LocalizedMessageBox(hwnd_,Text(L"无法保存语言设置，原设置保持不变。"),Text(L"设置语言"),MB_OK|MB_ICONERROR);
        return;
    }
    ApplyLanguageUi();
}
void MainWindow::OpenPage(HitKind kind){
    if(kind==HitKind::OpenMap || kind==HitKind::OpenGrowth){
        if(spaceScanning_) return;
        EnsureSpaceDiffInitialized();
        ShowVisual(hwnd_,palette_.isDark,false,spaceRootPath_,kind==HitKind::OpenGrowth,
            baselineSnapIndex_>=0 && baselineSnapIndex_<int(snapshots_.size()) ? snapshots_[baselineSnapIndex_].filePath : L"");
        return;
    }
    int index=kind==HitKind::OpenDev?0:kind==HitKind::OpenMigration?1:kind==HitKind::OpenSettings?2:3;
    if(index==toolIndex_ || !LeaveTool()) return;
    toolIndex_=index;
    auto& page=tools_[index];
    bool justCreated=(!page || !page->hwnd);
    if(justCreated) {
        static constexpr auto factories=std::array{MakeDevelopment,MakeMigration,MakeSettings,MakeHistory};
        page=factories[index](smokeTest_);
        page->embed(hwnd_,palette_.isDark,ToolBounds());
    }
    if(!page->hwnd){
        toolIndex_=-1;
        if(smokeTest_)ToolWindow::smokeOk=false;
        else sysclean::i18n::LocalizedMessageBox(hwnd_,sysclean::i18n::Text(L"无法创建工具页面。"),L"SysClean",MB_ICONERROR);
    } else if(!justCreated) {
        PlaceTool();
    }
    hoveredHit_=keyboardHit_=-1;
    InvalidateRect(hwnd_,nullptr,FALSE);
}
void MainWindow::RefreshProtection(){
    ProtectionPolicy policy;
    std::wstring err;
    if(!policy.Load(err)){report_={};dupReport_={};statusText_=err;return;}
    std::atomic<bool> stop{false};
    for(auto& r:report_.rules) FilterProtected(r,policy,report_.itemsSkippedProtected,stop);
    PruneCleanedItems();
    // Keep metadata observations and the original verified survivor intact.
    // Protection only removes cleanup eligibility, never scan visibility.
    for(auto& g:dupReport_.duplicateGroups)for(auto& f:g.files){
        if(policy.Blocks(f.path)){f.cleanupProtected=true;f.selected=false;}
    }
    lastClickedRule_=lastClickedItem_=-1;
    InvalidateCleanerViewCache();
    ClampScroll();
}
void MainWindow::ShowProtectionMenu(float x,float y){
    if(TaskRunning() || toolIndex_>=0)return;
    int i=HitTest(x,y);if(i<0)return;
    auto hit=hits_[i];
    bool dup=hit.kind==HitKind::DupToggleItem;
    if(!dup&&hit.kind!=HitKind::ItemRow&&hit.kind!=HitKind::ItemCheckbox&&hit.kind!=HitKind::ItemOpenFolder)return;
    auto a=static_cast<size_t>(hit.indexA),b=static_cast<size_t>(hit.indexB);
    std::wstring path;bool dir=false;
    if(dup){
        if(a>=dupReport_.duplicateGroups.size()||b>=dupReport_.duplicateGroups[a].files.size())return;
        path=dupReport_.duplicateGroups[a].files[b].path;
    }else{
        if(a>=report_.rules.size()||b>=report_.rules[a].items.size())return;
        auto& it=report_.rules[a].items[b];path=it.path;
        dir=it.actionKind==ItemActionKind::ClearDirectoryContents||it.actionKind==ItemActionKind::DeleteDirectoryTree;
        if(!dir&&it.actionKind!=ItemActionKind::RemoveFile)return;
    }
    auto ext=GetExtensionLower(path);
    using sysclean::i18n::Text;
    std::vector<std::wstring> labels{Text(L"复制完整路径"),Text(L"本次忽略")};
    std::vector<int> ids{5,1};
    if(!dir){labels.push_back(Text(L"永久保护此文件"));ids.push_back(2);}
    labels.push_back(Text(dir?L"永久保护此目录":L"永久保护所在目录"));ids.push_back(3);
    if(!dir&&!ext.empty()){labels.push_back(Text(L"保护所有 ")+ext+Text(L" 文件"));ids.push_back(4);}
    POINT pt{};GetCursorPos(&pt);
    int action=Popup(labels,-1,pt);if(!action)return;
    int id=ids[action-1];
    if(id==5){
        auto bytes=(path.size()+1)*sizeof(wchar_t);
        HGLOBAL data=GlobalAlloc(GMEM_MOVEABLE,bytes);
        if(!data)return;
        if(void* dest=GlobalLock(data)){
            memcpy(dest,path.c_str(),bytes);GlobalUnlock(data);
            if(OpenClipboard(hwnd_)){
                if(EmptyClipboard() && SetClipboardData(CF_UNICODETEXT,data))data=nullptr;
                CloseClipboard();
            }
        }
        if(data)GlobalFree(data);
        return;
    }
    if(id==1){
        if(dup){auto& file=dupReport_.duplicateGroups[a].files[b];file.selected=false;file.cleanupProtected=true;}
        else {auto& items=report_.rules[a].items;items.erase(items.begin()+b);}
    }else{
        ProtectionPolicy policy;std::wstring err;
        if(!policy.Load(err)){sysclean::i18n::LocalizedMessageBox(hwnd_,err.c_str(),sysclean::i18n::Text(L"白名单"),MB_ICONERROR);return;}
        ProtectionEntry entry{id==2?ProtectKind::File:id==3?ProtectKind::Directory:ProtectKind::Extension,
            id==4?ext:id==3&&!dir?GetParentDir(path):path,L"",true};
        if(sysclean::i18n::LocalizedMessageBox(hwnd_,(sysclean::i18n::Text(L"加入 SysClean 白名单？\n")+entry.path).c_str(),sysclean::i18n::Text(L"清理保护"),MB_YESNO)!=IDYES)return;
        policy.entries.push_back(entry);
        if(!policy.Save(err)){sysclean::i18n::LocalizedMessageBox(hwnd_,err.c_str(),sysclean::i18n::Text(L"白名单"),MB_ICONERROR);return;}
    }
    RefreshProtection();InvalidateRect(hwnd_,nullptr,FALSE);
}
}
