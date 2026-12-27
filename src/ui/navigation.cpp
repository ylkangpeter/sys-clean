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
    DrawTextLine(L"SysClean  /  功能导航",D2D1::RectF(20,12,234,54),fmtTitle_,palette_.textPrimary);
    auto close=D2D1::RectF(240,15,272,47);
    hits_.push_back({close,HitKind::MenuToggle});
    DrawButton(close,L"×",false,false,hoveredHit_==1,fmtBodyBold_);
    struct Link{const wchar_t* title;HitKind kind;};
    const Link links[]={
        {L"系统清理",HitKind::SwitchTabCleaner},{L"开发环境",HitKind::OpenDev},
        {L"空间分析与去重",HitKind::SwitchTabSpaceDiff},{L"空间矩形图",HitKind::OpenMap},
        {L"异常增长",HitKind::OpenGrowth},{L"空间迁移",HitKind::OpenMigration},
        {L"应用卸载",HitKind::SwitchTabUninstaller},{L"自启与注册表",HitKind::SwitchTabStartup},
        {L"限制与安全",HitKind::SwitchTabSecurity},{L"WSL 管家",HitKind::SwitchTabWsl},
        {L"历史与备份",HitKind::OpenHistory},{L"清理设置与白名单",HitKind::OpenSettings}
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
    DrawTextLine(navMax_>0?L"滚轮浏览  ·  Esc 关闭":L"Esc 关闭",D2D1::RectF(22,h-32,260,h),fmtCaption_,palette_.textMuted);
}
void MainWindow::OpenPage(HitKind kind){
    if(TaskRunning()){
        MessageBoxW(hwnd_,L"请等待当前任务结束，或先取消任务。",L"SysClean",MB_ICONINFORMATION);return;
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
        statusText_=L"请重新扫描以更新清理范围和大小";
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
    for(auto& g:dupReport_.duplicateGroups){
        std::erase_if(g.files,[&](auto& f){return policy.Blocks(f.path);});
        if(!g.files.empty()){g.files.front().selected=false;g.files.front().isOriginal=true;}
    }
    std::erase_if(dupReport_.duplicateGroups,[](const auto& g){return g.files.size()<2;});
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
    AppendMenuW(menu,MF_STRING,1,L"本次忽略");
    if(!dir)AppendMenuW(menu,MF_STRING,2,L"永久保护此文件");
    AppendMenuW(menu,MF_STRING,3,dir?L"永久保护此目录":L"永久保护所在目录");
    if(!dir&&!ext.empty())AppendMenuW(menu,MF_STRING,4,(L"保护所有 "+ext+L" 文件").c_str());
    POINT pt{};GetCursorPos(&pt);
    int id=TrackPopupMenu(menu,TPM_RETURNCMD|TPM_RIGHTBUTTON,pt.x,pt.y,0,hwnd_,nullptr);
    DestroyMenu(menu);if(!id)return;
    if(id==1){
        if(dup){auto& files=dupReport_.duplicateGroups[a].files;files.erase(files.begin()+b);}
        else {auto& items=report_.rules[a].items;items.erase(items.begin()+b);}
    }else{
        ProtectionPolicy policy;std::wstring err;
        if(!policy.Load(err)){MessageBoxW(hwnd_,err.c_str(),L"白名单",MB_ICONERROR);return;}
        ProtectionEntry entry{id==2?ProtectKind::File:id==3?ProtectKind::Directory:ProtectKind::Extension,
            id==4?ext:id==3&&!dir?GetParentDir(path):path,L"",true};
        if(MessageBoxW(hwnd_,(L"加入 SysClean 白名单？\n"+entry.path).c_str(),L"清理保护",MB_YESNO)!=IDYES)return;
        policy.entries.push_back(entry);
        if(!policy.Save(err)){MessageBoxW(hwnd_,err.c_str(),L"白名单",MB_ICONERROR);return;}
    }
    RefreshProtection();InvalidateRect(hwnd_,nullptr,FALSE);
}
}
