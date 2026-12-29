#pragma once
#include "engine/policy.hpp"
#include "engine/win_utils.hpp"
#include <unordered_set>

namespace sysclean {
// Split a partially protected tree into safe subtrees. Never queue a parent
// which contains an excluded child. Do this for scan and again before deletion.
inline void FilterProtected(RuleResult& rule, const ProtectionPolicy& policy,
                            size_t& skipped, const std::atomic<bool>& cancel,
                            bool selectedOnly=false) {
    using namespace util;
    std::vector<CleanItem> keep;
    keep.reserve(rule.items.size());
    auto visit=[&](auto&& self, CleanItem&& item, unsigned depth)->void{
        auto kind=item.actionKind;
        bool tree=kind==ItemActionKind::DeleteDirectoryTree||kind==ItemActionKind::ClearDirectoryContents;
        if((selectedOnly&&!item.selected)||(!tree&&kind!=ItemActionKind::RemoveFile)){
            keep.push_back(std::move(item));return;
        }
        if(cancel.load()){keep.push_back(std::move(item));return;}
        if(depth>128||policy.Blocks(item.path,false)){++skipped;return;}
        if(selectedOnly && depth==0){
            std::wstring checkPath=item.path;
            if(StartsWithI(checkPath,L"\\\\?\\")) checkPath=checkPath.substr(4);
            if(IsFixedLocalPath(checkPath)){
                if(!tree){
                    auto leafAttrs=GetFileAttributesW(ToLongPath(checkPath).c_str());
                    if(leafAttrs!=INVALID_FILE_ATTRIBUTES && (IsReparsePoint(leafAttrs) || IsCloudPlaceholder(leafAttrs))){
                        ++skipped;return;
                    }
                }
                // Reject redirected ancestors even when the selected leaf is a regular file.
                std::wstring cur=GetParentDir(checkPath);
                while(cur.size()>3){
                    auto attrs=GetFileAttributesW(ToLongPath(cur).c_str());
                    if(attrs==INVALID_FILE_ATTRIBUTES || IsReparsePoint(attrs) || IsCloudPlaceholder(attrs)){
                        ++skipped;return;
                    }
                    auto next=GetParentDir(cur);
                    if(next.size()>=cur.size()){++skipped;return;}
                    cur=std::move(next);
                }
            }
        }
        if(!tree||!policy.Blocks(item.path,true)){
            keep.push_back(std::move(item));return;
        }
        auto attrs=GetFileAttributesW(ToLongPath(item.path).c_str());
        if(attrs==INVALID_FILE_ATTRIBUTES||IsReparsePoint(attrs)||IsCloudPlaceholder(attrs)){
            ++skipped;return;
        }
        WIN32_FIND_DATAW fd{};
        FindGuard find(FindFirstFileW(JoinPath(ToLongPath(item.path),L"*").c_str(),&fd));
        if(!find.valid()){++skipped;return;}
        const auto before=skipped;
        bool hitCancel=false;
        do{
            if(cancel.load()){hitCancel=true;break;}
            std::wstring name=fd.cFileName;
            if(name==L"."||name==L"..")continue;
            if(IsReparsePoint(fd.dwFileAttributes)||IsCloudPlaceholder(fd.dwFileAttributes)){++skipped;continue;}
            auto child=item;
            child.path=JoinPath(item.path,name);
            bool dir=(fd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0;
            child.actionKind=dir?ItemActionKind::DeleteDirectoryTree:ItemActionKind::RemoveFile;
            if(policy.Blocks(child.path,false)){++skipped;continue;}
            child.sizeBytes=dir?MeasureDirectoryTree(child.path,cancel,10,20000).totalBytes:
                                CombineFileSize(fd.nFileSizeHigh,fd.nFileSizeLow);
            child.lastModifiedUnix=FileTimeToUnixSeconds(fd.ftLastWriteTime);
            self(self,std::move(child),depth+1);
        }while(FindNextFileW(find,&fd));
        if(!hitCancel&&before==skipped)++skipped;
    };
    for(size_t i=0;i<rule.items.size();++i){
        if(cancel.load()){
            for(;i<rule.items.size();++i) keep.push_back(std::move(rule.items[i]));
            break;
        }
        visit(visit,std::move(rule.items[i]),0);
    }
    rule.items.swap(keep);
}
}
