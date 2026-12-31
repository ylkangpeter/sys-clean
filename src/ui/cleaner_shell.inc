void MainWindow::DrawTab(const D2D1_RECT_F& r,const wchar_t* text,bool active,bool hovered) {
    if(hovered) FillRounded(r,6,palette_.cardHoverBg);
    Color fg=active?palette_.accent:(hovered?palette_.textPrimary:palette_.textSecondary);
    DrawTextLine(text,r,fmtBadge_,fg,DWRITE_TEXT_ALIGNMENT_CENTER);
    if(active)FillRounded({r.left+6,r.bottom-3,r.right-6,r.bottom},1.5f,palette_.accent);
}

void MainWindow::DrawHeader(float w) {
    using sysclean::i18n::Text;
    float pad=DipWidth()<1000?16.f:24.f;
    switch(activeTab_){
        case AppTab::SpaceDiff: DrawSpaceHeader(w);return;
        case AppTab::Uninstaller: DrawUninstallerHeader(w,pad,w-200);return;
        case AppTab::StartupMgr: DrawStartupHeader(w,pad,w-200);return;
        case AppTab::SecurityAudit: DrawSecurityHeader(w,pad,w-200);return;
        case AppTab::WslMgr: DrawWslHeader(w,pad,w-200);return;
        default: break;
    }

    auto measureText=[&](const std::wstring& s,IDWriteTextFormat* fmt,float maxW)->float {
        if(!fmt || s.empty() || !dwriteFactory_) return 0.f;
        float out=static_cast<float>(s.size())*10.f;
        IDWriteTextLayout* layout=nullptr;
        if(SUCCEEDED(dwriteFactory_->CreateTextLayout(s.c_str(),static_cast<UINT32>(s.size()),fmt,maxW,48.f,&layout)) && layout) {
            layout->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
            DWRITE_TEXT_METRICS m{};
            if(SUCCEEDED(layout->GetMetrics(&m))) out=m.widthIncludingTrailingWhitespace;
            layout->Release();
        }
        return out;
    };

    const bool running=phase_==AppPhase::Scanning || phase_==AppPhase::Cleaning;
    const bool idle=phase_==AppPhase::Idle;
    const wchar_t* pageTitle=Text(L"垃圾清理");
    const float titleW=std::min(std::ceil(measureText(pageTitle,fmtPage_,320.f))+4.f,std::max(80.f,w-pad*2.f-140.f));
    DrawTextLine(pageTitle,{pad,16.f,pad+titleW,52.f},fmtPage_,palette_.textPrimary);

    float right=w-pad;
    auto action=[&](const wchar_t* label,HitKind kind,bool primary,bool danger,float minW) {
        IDWriteTextFormat* fmt=primary?fmtCenterBtn_:fmtBadge_;
        const float maxBtnW=std::max(64.f,right-pad-titleW-12.f);
        const float btnW=std::clamp(std::ceil(measureText(label,fmt,320.f))+28.f,std::min(minW,maxBtnW),maxBtnW);
        const float top=primary?16.f:17.f;
        const float bot=primary?52.f:51.f;
        D2D1_RECT_F r{right-btnW,top,right,bot};
        const bool hover=hoveredHit_==int(hits_.size());
        hits_.push_back({r,kind});
        DrawButton(r,label,primary,danger,hover,fmt);
        right-=btnW+8.f;
    };

    if(running) {
        action(Text(phase_==AppPhase::Scanning?L"取消扫描":L"取消清理"),HitKind::PrimaryButton,true,false,108.f);
        float px=pad+titleW+14.f;
        if(right-px>=96.f) {
            DrawPillBadge(px,34.f,Text(phase_==AppPhase::Scanning?L"扫描中":L"清理中"),palette_.accent,palette_.accentSoft,true);
        }
        return;
    }

    action(Text(L"更多"),HitKind::CleanerMore,false,false,72.f);
    action(Text(idle?L"开始扫描":L"重新扫描"),HitKind::RescanButton,idle||report_.rules.empty()||scanIncomplete_,false,104.f);
    if(idle) {
        return;
    }

    const uint64_t total=report_.TotalDiscoveredBytes();
    const size_t totalItems=report_.TotalDiscoveredItems();
    const float barTop=62.f;
    const float barBot=70.f;
    const float barW=std::max(0.f,w-pad*2.f);

    // Precompute 7-category segments so hovered/focused segment details can show in row 1.
    constexpr int kCatCount=static_cast<int>(CategoryId::Count);
    uint64_t catBytes[kCatCount]={};
    float segW[kCatCount]={};
    int activeCats=0;
    if(total>0 && barW>0.f) {
        for(int i=0;i<kCatCount;++i) {
            catBytes[i]=report_.CategoryTotalBytes(CategoryId(i));
            if(catBytes[i]>0) ++activeCats;
        }
        const float gap=(activeCats>1 && barW>=140.f)?2.f:0.f;
        const float usableW=std::max(0.f,barW-gap*static_cast<float>(std::max(0,activeCats-1)));
        const float minSeg=(activeCats>0 && usableW>=static_cast<float>(activeCats)*8.f)?4.f:0.f;
        float sumRaw=0.f;
        for(int i=0;i<kCatCount;++i) {
            if(catBytes[i]==0) continue;
            const float prop=static_cast<float>(static_cast<double>(catBytes[i])/static_cast<double>(total)*static_cast<double>(usableW));
            segW[i]=std::max(minSeg,prop);
            sumRaw+=segW[i];
        }
        if(sumRaw>usableW && sumRaw>0.f) {
            float excess=sumRaw-usableW;
            float slack=0.f;
            for(int i=0;i<kCatCount;++i) if(catBytes[i]>0 && segW[i]>minSeg) slack+=segW[i]-minSeg;
            if(slack>0.f) {
                for(int i=0;i<kCatCount;++i) {
                    if(catBytes[i]>0 && segW[i]>minSeg) {
                        segW[i]-=excess*(segW[i]-minSeg)/slack;
                    }
                }
            } else {
                const float scale=usableW/sumRaw;
                for(int i=0;i<kCatCount;++i) segW[i]*=scale;
            }
        }
    }

    int focusCat=-1;
    if(total>0 && barW>0.f) {
        int nextHit=int(hits_.size());
        for(int i=0;i<kCatCount;++i) {
            if(catBytes[i]==0 || segW[i]<=0.f) continue;
            if(hoveredHit_==nextHit || keyboardHit_==nextHit) { focusCat=i; break; }
            ++nextHit;
        }
    }

    // Row 1 summary (left-aligned after measured title, never overlapping buttons).
    float sumLeft=pad+titleW+14.f;
    const float sumRight=right-10.f;
    if(sumRight-sumLeft>=80.f) {
        if(focusCat>=0) {
            const auto& meta=GetCategoryMeta(CategoryId(focusCat));
            double pctVal=total>0?(static_cast<double>(catBytes[focusCat])*100.0/static_cast<double>(total)):0.0;
            int tenths=std::clamp(static_cast<int>(pctVal*10.0+0.5),0,1000);
            std::wstring pct=std::to_wstring(tenths/10)+L"."+std::to_wstring(tenths%10)+L"%";
            FillRounded({sumLeft,30.f,sumLeft+8.f,38.f},4.f,palette_.categoryColors[focusCat]);
            std::wstring catLine=std::wstring(Text(meta.title))+L" · "+FormatBytes(catBytes[focusCat])+L" ("+pct+L")";
            const size_t catItems=report_.CategoryItemCount(CategoryId(focusCat));
            if(sumRight-(sumLeft+16.f)>=340.f) catLine+=L" · "+FormatCount(catItems)+Text(L" 项");
            DrawTextLine(catLine,{sumLeft+14.f,16.f,sumRight,52.f},fmtBodyBold_,palette_.textPrimary);
        } else {
            if(scanIncomplete_ && sumRight-sumLeft>=240.f) {
                DrawPillBadge(sumLeft,34.f,Text(L"扫描不完整"),palette_.moderate,palette_.moderateSoft,true);
            }
            const bool compact=sumRight-sumLeft<190.f;
            std::wstring discovered=(compact?std::wstring():std::wstring(Text(L"发现 ")))+
                FormatBytes(total)+L" · "+FormatCount(totalItems)+Text(L" 项");
            const Color sumColor=scanIncomplete_?palette_.moderate
                :(!report_.protectionError.empty()?palette_.deep:palette_.textPrimary);
            DrawTextLine(discovered,{sumLeft,16.f,sumRight,52.f},compact?fmtBodyBold_:fmtTitle_,sumColor);
            if(report_.itemsSkippedProtected>0 && !compact) {
                const float usedW=std::ceil(measureText(discovered,fmtTitle_,sumRight-sumLeft));
                const float protLeft=sumLeft+usedW+10.f;
                std::wstring protText=std::wstring(Text(L" · 保护 "))+FormatCount(report_.itemsSkippedProtected);
                if(sumRight-protLeft>=measureText(protText,fmtCaption_,220.f)+4.f) {
                    DrawTextLine(protText,{protLeft,17.f,sumRight,51.f},fmtCaption_,palette_.textSecondary);
                }
            }
        }
    }

    // Row 2: 7-category proportional bar with interactive jump/toggle filtering.
    FillRounded({pad,barTop,w-pad,barBot},4.f,palette_.trackBg);
    if(total>0 && barW>0.f) {
        const float gap=(activeCats>1 && barW>=140.f)?2.f:0.f;
        float x=pad;
        for(int i=0;i<kCatCount;++i) {
            if(catBytes[i]==0 || segW[i]<=0.f) continue;
            const float endX=std::min(w-pad,x+segW[i]);
            const int hitIdx=int(hits_.size());
            const bool active=(selectedCategory_==i);
            const bool hot=(hoveredHit_==hitIdx || keyboardHit_==hitIdx);
            Color c=palette_.categoryColors[i];
            if(selectedCategory_>=0 && !active && !hot) c.a*=0.28f;
            const float top=(active || hot)?(barTop-1.5f):barTop;
            const float bot=(active || hot)?(barBot+1.5f):barBot;
            FillRounded({x,top,endX,bot},3.f,c);
            const float hitLeft=(endX-x<12.f)?std::max(pad,x-2.f):x;
            const float hitRight=(endX-x<12.f)?std::min(w-pad,endX+2.f):endX;
            hits_.push_back({{hitLeft,barTop-6.f,hitRight,barBot+6.f},active?HitKind::SelectAllOverview:HitKind::SelectCategory,i,-1});
            x=endX+gap;
        }
    }
}

void MainWindow::DrawScope(float w,float h) {
    using sysclean::i18n::Text;
    const float pad=DipWidth()<1000?16.f:24.f;
    const float viewTop=kHeaderHeight+16.f;
    const float bottom=h-kStatusBarHeight-16.f;
    const float availH=std::max(120.f,bottom-viewTop);
    const float innerW=std::max(240.f,w-pad*2.f);

    const bool hasProtErr=!report_.protectionError.empty();
    const float warnH=hasProtErr?52.f:0.f;
    const float hdrH=44.f;
    const float cardLeft=pad;
    const float cardRight=w-pad;
    const float row=std::clamp((availH-hdrH-warnH-2.f)/static_cast<float>(CategoryId::Count),44.f,68.f);

    const D2D1_RECT_F view{pad-1.f,viewTop-1.f,w-pad+1.f,bottom+1.f};
    rt_->PushAxisAlignedClip(view,D2D1_ANTIALIAS_MODE_ALIASED);

    float y=viewTop-scrollOffset_;
    if(hasProtErr) {
        D2D1_RECT_F warn{pad,y,w-pad,y+40.f};
        FillRounded(warn,8.f,palette_.deepSoft);
        StrokeRounded(warn,8.f,palette_.deep,1.f);
        DrawTextLine(report_.protectionError,{warn.left+16.f,warn.top,warn.right-16.f,warn.bottom},fmtCaption_,palette_.deep);
        y+=warnH;
    }

    const float cardBottom=y+hdrH+static_cast<float>(CategoryId::Count)*row;
    const D2D1_RECT_F card{cardLeft,y,cardRight,cardBottom};
    FillRounded(card,8.f,palette_.cardBg);
    StrokeRounded(card,8.f,palette_.border,1.f);

    const bool showStatusCol=innerW>=420.f;
    const float sizeColW=96.f;
    const float statusColW=showStatusCol?116.f:0.f;
    const float sizeRight=cardRight-20.f;
    const float sizeLeft=sizeRight-sizeColW;
    const float statusRight=sizeLeft-12.f;
    const float statusLeft=statusRight-statusColW;
    const float textRight=showStatusCol?(statusLeft-12.f):(sizeLeft-12.f);

    DrawTextLine(Text(L"扫描范围"),{cardLeft+18.f,y,textRight,y+hdrH},fmtTitle_,palette_.textPrimary);
    if(showStatusCol) {
        DrawTextLine(Text(L"状态"),{statusLeft,y,statusRight,y+hdrH},fmtCaption_,palette_.textSecondary,DWRITE_TEXT_ALIGNMENT_TRAILING);
    }
    DrawTextLine(Text(L"大小"),{sizeLeft,y,sizeRight,y+hdrH},fmtCaption_,palette_.textSecondary,DWRITE_TEXT_ALIGNMENT_TRAILING);
    y+=hdrH;

    for(int i=0;i<static_cast<int>(CategoryId::Count);++i) {
        const auto& meta=GetCategoryMeta(CategoryId(i));
        brush_->SetColor(palette_.divider.ToD2D());
        rt_->DrawLine(D2D1::Point2F(cardLeft+16.f,y),D2D1::Point2F(cardRight-16.f,y),brush_,1.f);
        const float cy=y+row*0.5f;
        DrawCategoryIcon(CategoryId(i),{cardLeft+18.f,cy-9.f,cardLeft+36.f,cy+9.f},palette_.textSecondary);
        if(row>=56.f) {
            DrawTextLine(Text(meta.title),{cardLeft+50.f,cy-21.f,textRight,cy+1.f},fmtBodyBold_,palette_.textPrimary);
            DrawTextLine(Text(meta.subtitle),{cardLeft+50.f,cy+1.f,textRight,cy+21.f},fmtCaption_,palette_.textSecondary);
        } else {
            DrawTextLine(Text(meta.title),{cardLeft+50.f,y,textRight,y+row},fmtBodyBold_,palette_.textPrimary);
        }
        if(showStatusCol) {
            DrawTextLine(Text(L"未扫描"),{statusLeft,y,statusRight,y+row},fmtCaption_,palette_.textMuted,DWRITE_TEXT_ALIGNMENT_TRAILING);
        }
        DrawTextLine(L"—",{sizeLeft,y,sizeRight,y+row},fmtRightBody_,palette_.textMuted,DWRITE_TEXT_ALIGNMENT_TRAILING);
        y+=row;
    }

    contentHeight_=cardBottom+scrollOffset_-viewTop;
    rt_->PopAxisAlignedClip();
    if(contentHeight_>availH) {
        const float ratio=availH/contentHeight_;
        const float thumbH=std::max(32.f,availH*ratio);
        const float maxScroll=contentHeight_-availH+28.f;
        const float posRatio=maxScroll>0.f?(scrollOffset_/maxScroll):0.f;
        const float ty=viewTop+(availH-thumbH)*std::clamp(posRatio,0.f,1.f);
        FillRounded(D2D1::RectF(w-10.f,ty+2.f,w-4.f,ty+thumbH-2.f),3.f,palette_.scrollThumb);
    }
}

void MainWindow::DrawBatch(float w,float h) {
    using sysclean::i18n::Text;
    constexpr float barH=64.f;
    const float pad=DipWidth()<1000?16.f:24.f;
    const float y=h-kStatusBarHeight-barH;

    FillRounded({0.f,y,w,y+barH},0.f,palette_.headerBg);
    brush_->SetColor(palette_.divider.ToD2D());
    rt_->DrawLine(D2D1::Point2F(0.f,y),D2D1::Point2F(w,y),brush_,1.f);

    auto measureText=[&](const std::wstring& s,IDWriteTextFormat* fmt,float maxW)->float {
        if(!fmt || s.empty() || !dwriteFactory_) return 0.f;
        float out=static_cast<float>(s.size())*10.f;
        IDWriteTextLayout* layout=nullptr;
        if(SUCCEEDED(dwriteFactory_->CreateTextLayout(s.c_str(),static_cast<UINT32>(s.size()),fmt,maxW,40.f,&layout)) && layout) {
            layout->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
            DWRITE_TEXT_METRICS m{};
            if(SUCCEEDED(layout->GetMetrics(&m))) out=m.widthIncludingTrailingWhitespace;
            layout->Release();
        }
        return out;
    };

    const size_t count=report_.TotalSelectedItems();
    const uint64_t selBytes=report_.TotalSelectedBytes();
    const size_t hidden=HiddenSelectedCount();

    bool hasRegistry=false, hasCommands=false, hasEmptyBin=false;
    for(const auto& r:report_.rules) {
        for(const auto& it:r.items) {
            if(!it.selected) continue;
            switch(it.actionKind) {
                case ItemActionKind::DeleteRegistryKey:
                case ItemActionKind::DeleteRegistryValue: hasRegistry=true; break;
                case ItemActionKind::RunSystemCommand: hasCommands=true; break;
                case ItemActionKind::EmptyRecycleBin: hasEmptyBin=true; break;
                default: break;
            }
            if(hasRegistry && hasCommands && hasEmptyBin) break;
        }
        if(hasRegistry && hasCommands && hasEmptyBin) break;
    }

    const wchar_t* reviewLabel=Text(showSelected_?L"返回全部":L"查看已选");
    const wchar_t* confirmLabel=Text(scanIncomplete_?L"重新扫描":(useRecycleBin_?L"开始清理":L"永久清理"));
    float reviewW=std::max(104.f,std::ceil(measureText(reviewLabel,fmtBadge_,280.f))+28.f);
    float confirmW=std::max(120.f,std::ceil(measureText(confirmLabel,fmtCenterBtn_,280.f))+28.f);
    const float maxBtnsW=std::max(160.f,w-pad*2.f-128.f);
    if(reviewW+8.f+confirmW>maxBtnsW) {
        const float scale=std::max(0.55f,(maxBtnsW-8.f)/(reviewW+confirmW));
        reviewW=std::floor(reviewW*scale);
        confirmW=std::floor(confirmW*scale);
    }

    float right=w-pad;
    const D2D1_RECT_F confirm{right-confirmW,y+14.f,right,y+50.f};
    right-=confirmW+8.f;
    const D2D1_RECT_F review{right-reviewW,y+15.f,right,y+49.f};
    const float sumRight=review.left-16.f;

    const bool reviewEnabled=count>0 || showSelected_;
    const bool enabled=scanIncomplete_ ? true : (count>0 && report_.protectionError.empty());

    DrawButton(review,reviewLabel,false,false,reviewEnabled && hoveredHit_==int(hits_.size()),fmtBadge_,!reviewEnabled);
    if(reviewEnabled) hits_.push_back({review,HitKind::ReviewSelected});
    const bool dangerCta=!scanIncomplete_ && !useRecycleBin_;
    DrawButton(confirm,confirmLabel,true,dangerCta,enabled && hoveredHit_==int(hits_.size()),fmtCenterBtn_,!enabled);
    if(enabled) hits_.push_back({confirm,scanIncomplete_?HitKind::RescanButton:HitKind::PrimaryButton});

    if(sumRight<=pad) return;

    std::wstring summary=std::wstring(Text(L"已选 "))+FormatCount(count)+Text(L" 项")+L" · "+FormatBytes(selBytes);
    DrawTextLine(summary,{pad,y+10.f,sumRight,y+34.f},fmtBodyBold_,count>0?palette_.textPrimary:palette_.textSecondary);

    bool hiddenOnLine1=false;
    if(hidden>0) {
        std::wstring hiddenBadge=std::wstring(Text(L"筛选外已选 "))+FormatCount(hidden);
        const float sumW=std::ceil(measureText(summary,fmtBodyBold_,sumRight-pad));
        const float badgeW=std::ceil(measureText(hiddenBadge,fmtBadge_,220.f))+16.f;
        float bx=pad+sumW+10.f;
        if(bx+badgeW<=sumRight) {
            DrawPillBadge(bx,y+22.f,hiddenBadge.c_str(),palette_.moderate,palette_.moderateSoft,true);
            hiddenOnLine1=true;
        }
    }

    if(scanIncomplete_) {
        DrawTextLine(Text(L"扫描已取消，结果不完整，请重新扫描。"),{pad,y+34.f,sumRight,y+54.f},fmtCaption_,palette_.moderate);
        return;
    }

    // Interactive Recycle Bin toggle checkbox on line 2
    const wchar_t* recycleLbl=Text(L"移至回收站");
    const float recycleLblW=std::ceil(measureText(recycleLbl,fmtCaption_,200.f));
    const float toggleW=22.f+recycleLblW;
    const D2D1_RECT_F toggleRect{pad,y+34.f,std::min(sumRight,pad+toggleW+4.f),y+54.f};
    const int toggleHit=int(hits_.size());
    hits_.push_back({toggleRect,HitKind::RecycleToggle});
    const bool toggleHover=hoveredHit_==toggleHit;
    const D2D1_RECT_F cbBox{pad,y+36.f,pad+16.f,y+52.f};
    DrawCheckbox(cbBox,useRecycleBin_?2:0,false,toggleHover);
    DrawTextLine(recycleLbl,{cbBox.right+6.f,y+34.f,toggleRect.right,y+54.f},fmtCaption_,
                 useRecycleBin_?palette_.safe:palette_.textSecondary);

    const float subLeft=toggleRect.right+14.f;
    if(subLeft>=sumRight) return;

    std::wstring subLine;
    Color subColor=palette_.textSecondary;
    if(!report_.protectionError.empty()) {
        subLine=report_.protectionError;
        subColor=palette_.deep;
    } else if(!useRecycleBin_) {
        subLine=Text(L"⚠ 永久删除，清理后无法撤销");
        subColor=palette_.danger;
    } else if(hidden>0 && !hiddenOnLine1) {
        subLine=std::wstring(Text(L"筛选外已选 "))+FormatCount(hidden);
        subColor=palette_.moderate;
    } else if(count==0) {
        subLine=Text(L"请选择要清理的项目");
        subColor=palette_.textMuted;
    } else {
        auto appendSub=[&](const wchar_t* part) {
            if(!subLine.empty()) subLine+=L" · ";
            subLine+=part;
        };
        if(hasRegistry) appendSub(Text(L"含注册表项"));
        if(hasCommands) appendSub(Text(L"含维护命令"));
        if(hasEmptyBin) {
            appendSub(Text(L"清空回收站"));
            subColor=palette_.moderate;
        }
    }
    if(!subLine.empty()) {
        DrawTextLine(subLine,{subLeft,y+34.f,sumRight,y+54.f},fmtCaption_,subColor);
    }
}

void MainWindow::CleanerMenu(bool categories) {
    using sysclean::i18n::Text;
    POINT pt{};
    const HitKind target=categories?HitKind::CategoryMenu:HitKind::CleanerMore;
    bool anchored=false;
    for(const auto& h:hits_) {
        if(h.kind==target) {
            pt.x=MulDiv(static_cast<int>(h.rect.left+0.5f),dpi_,96);
            pt.y=MulDiv(static_cast<int>(h.rect.bottom+4.5f),dpi_,96);
            ClientToScreen(hwnd_,&pt);
            anchored=true;
            break;
        }
    }
    if(!anchored) GetCursorPos(&pt);

    if(categories) {
        std::vector<std::wstring> names{Text(L"全部分类")};
        for(auto& meta:kCategories) names.push_back(Text(meta.title));
        int action=Popup(names,selectedCategory_+1,pt);
        if(action) HandleHitClick({{},action==1?HitKind::SelectAllOverview:HitKind::SelectCategory,action-2});
    } else {
        std::vector<std::wstring> labels{Text(useRecycleBin_?L"回收站:开":L"回收站:关"),Text(L"备份"),
            Text(L"清空回收站"),Text(L"切换深浅主题"),Text(L"仅选安全"),Text(L"全选当前"),Text(L"反选"),Text(L"取消全选")};
        const HitKind commands[]={HitKind::RecycleToggle,HitKind::BackupButton,HitKind::EmptyRecycleBinButton,
            HitKind::ThemeToggle,HitKind::ToolbarSafeAll,HitKind::ToolbarCatAll,HitKind::ToolbarInvert,HitKind::ToolbarCatNone,HitKind::ElevatePill};
        if(!isAdmin_) labels.push_back(Text(L"以管理员身份运行"));
        int action=Popup(labels,-1,pt);
        if(action) HandleHitClick({{},commands[action-1]});
    }
}
