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
        if(cancel.load()||depth>128||policy.Blocks(item.path,false)){++skipped;return;}
        if(selectedOnly && depth==0 && IsFixedLocalPath(item.path)){
            // Reject redirected ancestors even when the selected leaf is a regular file.
            auto parent=GetParentDir(item.path);
            while(parent.size()>3){
                auto attrs=GetFileAttributesW(ToLongPath(parent).c_str());
                if(attrs==INVALID_FILE_ATTRIBUTES || IsReparsePoint(attrs) || IsCloudPlaceholder(attrs)){
                    ++skipped;return;
                }
                auto next=GetParentDir(parent);
                if(next.size()>=parent.size()){++skipped;return;}
                parent=std::move(next);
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
        do{
            if(cancel.load())break;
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
        if(before==skipped)++skipped;
    };
    for(auto& item:rule.items)visit(visit,std::move(item),0);
    rule.items.swap(keep);
}
}
