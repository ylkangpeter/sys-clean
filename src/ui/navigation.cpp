#include "ui/i18n.hpp"
#include "ui/main_window.hpp"
#include "ui/pages.hpp"
#include "engine/protected_cleanup.hpp"
#include <algorithm>

namespace sysclean::ui {
using namespace util;
bool MainWindow::TaskRunning() const {
    return phase_==AppPhase::Scanning || phase_==AppPhase::Cleaning || spaceScanning_ ||
        dupScanning_ || uninstScanning_ || uninstBusy_ || wslBusy_ || securityScanning_ || startupScanning_;
}
void MainWindow::DrawNavigation(float w,float h){
    hits_.clear();
    hits_.push_back({D2D1::RectF(0,0,w,h),HitKind::MenuToggle});
    D2D1_RECT_F panel=D2D1::RectF(0,0,kSidebarWidth,h);
    brush_->SetColor(palette_.sidebarBg.ToD2D());rt_->FillRectangle(panel,brush_);
    StrokeRounded(panel,0,palette_.divider,1);
    DrawTextLine(sysclean::i18n::Text(L"SysClean  /  功能导航"),D2D1::RectF(20,12,234,54),fmtTitle_,palette_.textPrimary);
    auto close=D2D1::RectF(240,15,272,47);
    hits_.push_back({close,HitKind::MenuToggle});
    DrawButton(close,L"×",false,false,hoveredHit_==1,fmtBodyBold_);
    struct Link{const wchar_t* title;HitKind kind;};
    const Link links[]={
        {sysclean::i18n::Text(L"系统清理"),HitKind::SwitchTabCleaner},{sysclean::i18n::Text(L"开发环境"),HitKind::OpenDev},
        {sysclean::i18n::Text(L"空间分析与去重"),HitKind::SwitchTabSpaceDiff},{sysclean::i18n::Text(L"空间矩形图"),HitKind::OpenMap},
        {sysclean::i18n::Text(L"异常增长"),HitKind::OpenGrowth},{sysclean::i18n::Text(L"空间迁移"),HitKind::OpenMigration},
        {sysclean::i18n::Text(L"应用卸载"),HitKind::SwitchTabUninstaller},{sysclean::i18n::Text(L"自启与注册表"),HitKind::SwitchTabStartup},
        {sysclean::i18n::Text(L"限制与安全"),HitKind::SwitchTabSecurity},{sysclean::i18n::Text(L"WSL 管家"),HitKind::SwitchTabWsl},
        {sysclean::i18n::Text(L"历史与备份"),HitKind::OpenHistory},{sysclean::i18n::Text(L"清理设置与白名单"),HitKind::OpenSettings},
        {sysclean::i18n::Text(L"语言设置"),HitKind::LanguageMenu}
    };
    navMax_=std::max(0.f,static_cast<float>(std::size(links))*44+104-h);
    navOffset_=std::clamp(navOffset_,0.f,navMax_);
    rt_->PushAxisAlignedClip(D2D1::RectF(0,62,kSidebarWidth,h-32),D2D1_ANTIALIAS_MODE_ALIASED);
    float y=64-navOffset_;
    for(auto link:links){
        auto box=D2D1::RectF(14,y,kSidebarWidth-14,y+38);
        if(y+38>62&&y<h-32){
            hits_.push_back({D2D1::RectF(box.left,std::max(y,62.f),box.right,std::min(h-32,y+38)),link.kind});
            bool hover=hoveredHit_==static_cast<int>(hits_.size()-1);
            FillRounded(box,7,hover?palette_.accentSoft:palette_.cardBg);
            DrawTextLine(link.title,D2D1::RectF(30,y,kSidebarWidth-42,y+38),fmtBodyBold_,hover?palette_.accent:palette_.textPrimary);
            DrawTextLine(L"›",D2D1::RectF(kSidebarWidth-38,y,kSidebarWidth-15,y+38),fmtTitle_,palette_.accent);
        }
        y+=44;
    }
    rt_->PopAxisAlignedClip();
    DrawTextLine(navMax_>0?sysclean::i18n::Text(L"滚轮浏览  ·  Esc 关闭"):sysclean::i18n::Text(L"Esc 关闭"),D2D1::RectF(22,h-32,260,h),fmtCaption_,palette_.textMuted);
}
void MainWindow::ShowLanguageMenu(){
    using namespace sysclean::i18n;
    if(TaskRunning()){
        LocalizedMessageBox(hwnd_,Text(L"请等待当前任务结束，或先取消任务。"),L"SysClean",MB_ICONINFORMATION);
        return;
    }
    auto popup=CreatePopupMenu();if(!popup)return;
    const auto current=CurrentPreference();
    AppendMenuW(popup,MF_STRING|(current==Preference::System?MF_CHECKED:0),1,Text(L"跟随系统"));
    AppendMenuW(popup,MF_STRING|(current==Preference::English?MF_CHECKED:0),2,L"English");
    AppendMenuW(popup,MF_STRING|(current==Preference::Chinese?MF_CHECKED:0),3,L"简体中文");
    POINT pt{};GetCursorPos(&pt);
    unsigned action=TrackPopupMenu(popup,TPM_RETURNCMD|TPM_RIGHTBUTTON,pt.x,pt.y,0,hwnd_,nullptr);
    DestroyMenu(popup);
    if(action<1||action>3)return;
    Preference wanted=action==1?Preference::System:(action==2?Preference::English:Preference::Chinese);
    if(!SetPreference(wanted)){
        LocalizedMessageBox(hwnd_,Text(L"无法保存语言设置，原设置保持不变。"),Text(L"设置语言"),MB_OK|MB_ICONERROR);return;
    }
    ApplyLanguageUi();
}
void MainWindow::OpenPage(HitKind kind){
    if(TaskRunning()){
        sysclean::i18n::LocalizedMessageBox(hwnd_,sysclean::i18n::Text(L"请等待当前任务结束，或先取消任务。"),L"SysClean",MB_ICONINFORMATION);return;
    }
    const bool night=palette_.isDark;
    if(kind==HitKind::OpenSettings)ShowSettings(hwnd_,night,false);
    else if(kind==HitKind::OpenHistory)ShowHistory(hwnd_,night,false);
    else if(kind==HitKind::OpenDev)ShowDevelopment(hwnd_,night,false);
    else if(kind==HitKind::OpenMigration)ShowMigration(hwnd_,night,false);
    else {
        EnsureSpaceDiffInitialized();
        activeTab_=AppTab::SpaceDiff;
        ShowVisual(hwnd_,night,false,spaceRootPath_,kind==HitKind::OpenGrowth);
    }
    if(kind==HitKind::OpenSettings||kind==HitKind::OpenDev||kind==HitKind::OpenMigration){
        RefreshProtection();
        statusText_=sysclean::i18n::Text(L"请重新扫描以更新清理范围和大小");
    }
    hoveredHit_=-1;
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
    ClampScroll();
}
void MainWindow::ShowProtectionMenu(float x,float y){
    if(TaskRunning()||navOpen_)return;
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
    auto menu=CreatePopupMenu();
    AppendMenuW(menu,MF_STRING,1,sysclean::i18n::Text(L"本次忽略"));
    if(!dir)AppendMenuW(menu,MF_STRING,2,sysclean::i18n::Text(L"永久保护此文件"));
    AppendMenuW(menu,MF_STRING,3,dir?sysclean::i18n::Text(L"永久保护此目录"):sysclean::i18n::Text(L"永久保护所在目录"));
    if(!dir&&!ext.empty())AppendMenuW(menu,MF_STRING,4,(sysclean::i18n::Text(L"保护所有 ")+ext+sysclean::i18n::Text(L" 文件")).c_str());
    POINT pt{};GetCursorPos(&pt);
    int id=TrackPopupMenu(menu,TPM_RETURNCMD|TPM_RIGHTBUTTON,pt.x,pt.y,0,hwnd_,nullptr);
    DestroyMenu(menu);if(!id)return;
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
