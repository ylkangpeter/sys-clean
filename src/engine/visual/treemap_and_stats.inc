// ---------- Classification & Labels ----------

VisualFileCategory ClassifyFileExtension(std::wstring_view fileNameOrPath) {
    std::wstring ext = util::GetExtensionLower(std::wstring(fileNameOrPath));
    if (ext.empty()) return VisualFileCategory::Unknown;

    auto inSet = [&](std::initializer_list<const wchar_t*> list) {
        for (const wchar_t* s : list) {
            if (ext == s) return true;
        }
        return false;
    };

    if (inSet({L".mp4", L".mkv", L".avi", L".mov", L".wmv", L".flv", L".webm", L".m4v", L".mpg", L".mpeg"})) {
        return VisualFileCategory::Video;
    }
    if (inSet({L".mp3", L".wav", L".flac", L".aac", L".ogg", L".m4a", L".wma", L".opus"})) {
        return VisualFileCategory::Audio;
    }
    if (inSet({L".png", L".jpg", L".jpeg", L".gif", L".bmp", L".webp", L".tiff", L".tif", L".svg", L".ico", L".psd", L".heic", L".raw"})) {
        return VisualFileCategory::Image;
    }
    if (inSet({L".zip", L".7z", L".rar", L".tar", L".gz", L".bz2", L".xz", L".zst", L".cab"})) {
        return VisualFileCategory::Archive;
    }
    if (inSet({L".pdf", L".doc", L".docx", L".xls", L".xlsx", L".ppt", L".pptx", L".txt", L".md", L".csv", L".rtf", L".odt", L".epub"})) {
        return VisualFileCategory::Document;
    }
    if (inSet({L".c", L".cpp", L".cc", L".h", L".hpp", L".cs", L".java", L".py", L".js", L".ts", L".tsx", L".jsx",
               L".go", L".rs", L".json", L".xml", L".yaml", L".yml", L".toml", L".ini", L".sql", L".sh", L".ps1", L".bat", L".html", L".css"})) {
        return VisualFileCategory::Code;
    }
    if (inSet({L".exe", L".dll", L".sys", L".ocx", L".cpl", L".scr", L".lib", L".so", L".dylib", L".pdb", L".obj"})) {
        return VisualFileCategory::Executable;
    }
    if (inSet({L".vhdx", L".vhd", L".vmdk", L".vdi", L".iso", L".img", L".qcow2", L".ova", L".wim", L".esd"})) {
        return VisualFileCategory::DiskImage;
    }
    if (inSet({L".db", L".sqlite", L".sqlite3", L".mdf", L".ldf", L".ndf", L".safetensors", L".gguf", L".pt", L".pth", L".onnx", L".ckpt", L".parquet"})) {
        return VisualFileCategory::Database;
    }
    if (inSet({L".log", L".tmp", L".dmp", L".etl", L".bak", L".cache", L".old", L".chk"})) {
        return VisualFileCategory::Log;
    }
    if (inSet({L".msi", L".msix", L".appx", L".msixbundle", L".deb", L".rpm", L".whl", L".nupkg", L".apk", L".dmg"})) {
        return VisualFileCategory::Package;
    }
    return VisualFileCategory::Unknown;
}

const wchar_t* FileCategoryLabel(VisualFileCategory category) {
    switch (category) {
        case VisualFileCategory::Video:      return sysclean::i18n::Text(L"视频");
        case VisualFileCategory::Audio:      return sysclean::i18n::Text(L"音频");
        case VisualFileCategory::Image:      return sysclean::i18n::Text(L"图片");
        case VisualFileCategory::Archive:    return sysclean::i18n::Text(L"压缩包");
        case VisualFileCategory::Document:   return sysclean::i18n::Text(L"文档");
        case VisualFileCategory::Code:       return sysclean::i18n::Text(L"代码与配置");
        case VisualFileCategory::Executable: return sysclean::i18n::Text(L"程序与库");
        case VisualFileCategory::DiskImage:  return sysclean::i18n::Text(L"镜像与虚拟机");
        case VisualFileCategory::Database:   return sysclean::i18n::Text(L"数据库与模型");
        case VisualFileCategory::Log:        return sysclean::i18n::Text(L"日志与缓存");
        case VisualFileCategory::Package:    return sysclean::i18n::Text(L"安装包");
        case VisualFileCategory::Unknown:
        default:                             return sysclean::i18n::Text(L"其他/未知类型");
    }
}

const wchar_t* VisualItemKindLabel(VisualItemKind kind) {
    switch (kind) {
        case VisualItemKind::Directory:       return sysclean::i18n::Text(L"目录");
        case VisualItemKind::File:            return sysclean::i18n::Text(L"文件");
        case VisualItemKind::SmallFilesGroup: return sysclean::i18n::Text(L"零散小文件汇总");
        case VisualItemKind::OtherGroup:      return sysclean::i18n::Text(L"其他较小项合并");
        default:                              return sysclean::i18n::Text(L"未知");
    }
}

// ---------- Treemap Layout ----------

int TreemapLayout::HitTest(float px, float py) const {
    if (px < 0.0f || py < 0.0f || px >= width || py >= height) return -1;
    for (size_t i = 0; i < items.size(); ++i) {
        if (items[i].rect.Contains(px, py)) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

TreemapLayout BuildTreemapLayout(
    const SpaceSnapshot& snap,
    uint32_t parentNodeIdx,
    const TreemapOptions& opts) {
    TreemapLayout layout;
    layout.width = std::max(0.0f, opts.width);
    layout.height = std::max(0.0f, opts.height);

    if (snap.nodes.empty() || parentNodeIdx >= snap.nodes.size()) {
        return layout;
    }

    const SnapNode& parent = snap.nodes[parentNodeIdx];
    layout.parentNodeIdx = parentNodeIdx;
    layout.parentPath = snap.BuildNodeFullPath(parentNodeIdx);
    layout.totalBytes = parent.totalBytes;
    layout.smallFilesBytes = parent.smallFilesBytes;
    layout.smallFilesCount = parent.smallFilesCount;
    layout.breadcrumbs = BuildSnapBreadcrumbs(snap, parentNodeIdx);

    if (parent.IsFile() || parent.totalBytes == 0) {
        return layout;
    }

    std::vector<LayoutCandidate> candidates;
    size_t stepGuard = 0;
    for (uint32_t c = parent.firstChildIdx;
         c != kInvalidNode && c < snap.nodes.size() && stepGuard++ < snap.nodes.size();
         c = snap.nodes[c].nextSiblingIdx) {
        const SnapNode& cn = snap.nodes[c];
        if (cn.totalBytes == 0) continue;

        LayoutCandidate lc;
        lc.nodeIdx = c;
        lc.label = snap.NodeNameWide(c);
        lc.sortKey = util::ToLower(lc.label);
        lc.fullPath = util::JoinPath(layout.parentPath, lc.label);
        lc.bytes = cn.totalBytes;
        lc.fileCount = cn.totalFiles;
        if (cn.IsFile()) {
            lc.kind = VisualItemKind::File;
            lc.fileCategory = ClassifyFileExtension(lc.label);
            lc.navigable = false;
        } else {
            lc.kind = VisualItemKind::Directory;
            lc.navigable = true;
        }
        candidates.push_back(std::move(lc));
    }

    if (parent.smallFilesBytes > 0) {
        LayoutCandidate sc;
        sc.nodeIdx = kInvalidNode;
        sc.kind = VisualItemKind::SmallFilesGroup;
        sc.isGrouped = true;
        sc.groupedMemberCount = parent.smallFilesCount;
        sc.navigable = false;
        sc.bytes = parent.smallFilesBytes;
        sc.fileCount = parent.smallFilesCount;
        sc.label = sysclean::i18n::Text(L"零散小文件");
        sc.sortKey = L"~small";
        sc.fullPath = layout.parentPath;
        candidates.push_back(std::move(sc));
    }

    return FinalizeTreemapLayout(std::move(layout), candidates, opts, false);
}

TreemapLayout BuildTreemapLayout(
    const DiffTree& diff,
    uint32_t parentNodeIdx,
    const TreemapOptions& opts) {
    TreemapLayout layout;
    layout.width = std::max(0.0f, opts.width);
    layout.height = std::max(0.0f, opts.height);

    if (diff.nodes.empty() || parentNodeIdx >= diff.nodes.size()) {
        return layout;
    }

    const DiffNode& parent = diff.nodes[parentNodeIdx];
    layout.parentNodeIdx = parentNodeIdx;
    layout.parentPath = diff.BuildFullPath(parentNodeIdx);
    layout.totalBytes = parent.newBytes;
    layout.breadcrumbs = diff.BuildBreadcrumbChain(parentNodeIdx);

    if (parent.isFile || parent.isSmallFilesAggregate || parent.newBytes == 0) {
        return layout;
    }

    std::vector<LayoutCandidate> candidates;
    if (parent.children.empty() && (parent.newBytes > 0 || parent.oldBytes > 0)) {
        LayoutCandidate lc;
        lc.nodeIdx = kInvalidNode;
        lc.kind = VisualItemKind::SmallFilesGroup;
        lc.diffStatus = parent.status;
        lc.isGrouped = true;
        lc.groupedMemberCount = parent.newFiles;
        lc.navigable = false;
        lc.bytes = parent.newBytes;
        lc.oldBytes = parent.oldBytes;
        lc.deltaBytes = parent.deltaBytes;
        lc.fileCount = parent.newFiles;
        lc.label = sysclean::i18n::Text(L"零散小文件");
        lc.sortKey = L"~small";
        lc.fullPath = layout.parentPath;
        layout.smallFilesBytes = SaturatingAddU64(layout.smallFilesBytes, parent.newBytes);
        layout.smallFilesCount = SaturatingAddU32(layout.smallFilesCount, parent.newFiles);
        candidates.push_back(std::move(lc));
    } else {
        candidates.reserve(parent.children.size());

        for (uint32_t c : parent.children) {
            if (c >= diff.nodes.size()) continue;
            const DiffNode& cn = diff.nodes[c];
            if (cn.newBytes == 0) continue; // Removed nodes occupy 0 current space

            LayoutCandidate lc;
            lc.nodeIdx = cn.isSmallFilesAggregate ? kInvalidNode : c;
            lc.diffStatus = cn.status;
            lc.bytes = cn.newBytes;
            lc.oldBytes = cn.oldBytes;
            lc.deltaBytes = cn.deltaBytes;
            lc.fileCount = cn.newFiles;

            if (cn.isSmallFilesAggregate) {
                lc.kind = VisualItemKind::SmallFilesGroup;
                lc.isGrouped = true;
                lc.groupedMemberCount = cn.newFiles;
                lc.navigable = false;
                lc.label = sysclean::i18n::Text(L"零散小文件");
                lc.sortKey = L"~small";
                lc.fullPath = layout.parentPath;
                layout.smallFilesBytes = SaturatingAddU64(layout.smallFilesBytes, cn.newBytes);
                layout.smallFilesCount = SaturatingAddU32(layout.smallFilesCount, cn.newFiles);
            } else if (cn.isFile) {
                lc.kind = VisualItemKind::File;
                lc.fileCategory = ClassifyFileExtension(cn.name);
                lc.navigable = false;
                lc.label = cn.name;
                lc.sortKey = util::ToLower(cn.name);
                lc.fullPath = util::JoinPath(layout.parentPath, cn.name);
            } else {
                lc.kind = VisualItemKind::Directory;
                lc.navigable = true;
                lc.label = cn.name;
                lc.sortKey = util::ToLower(cn.name);
                lc.fullPath = util::JoinPath(layout.parentPath, cn.name);
            }
            candidates.push_back(std::move(lc));
        }
    }

    return FinalizeTreemapLayout(std::move(layout), candidates, opts, diff.hasBaseline);
}

// ---------- Subtree Top-100 Large File & Type Stats ----------

SubtreeFileStats ComputeSubtreeFileStats(
    const SpaceSnapshot& snap,
    uint32_t subtreeNodeIdx,
    size_t maxTopFiles) {
    SubtreeFileStats stats;
    stats.rootNodeIdx = subtreeNodeIdx;

    if (snap.nodes.empty() || subtreeNodeIdx >= snap.nodes.size()) {
        return stats;
    }

    stats.rootPath = snap.BuildNodeFullPath(subtreeNodeIdx);

    constexpr size_t kCatCount = static_cast<size_t>(VisualFileCategory::Package) + 1;
    std::array<uint64_t, kCatCount> catBytes = {};
    std::array<uint32_t, kCatCount> catFiles = {};

    std::vector<VisualLargeFile> allFiles;
    std::vector<uint8_t> visited(snap.nodes.size(), 0);

    struct StackFrame {
        uint32_t idx = 0;
        std::wstring relPath;
    };
    std::vector<StackFrame> stack;
    stack.push_back({subtreeNodeIdx, L""});

    while (!stack.empty()) {
        StackFrame frame = std::move(stack.back());
        stack.pop_back();

        if (frame.idx >= snap.nodes.size() || visited[frame.idx]) continue;
        visited[frame.idx] = 1;

        const SnapNode& node = snap.nodes[frame.idx];
        if (node.IsFile()) {
            std::wstring name = snap.NodeNameWide(frame.idx);
            VisualFileCategory cat = ClassifyFileExtension(name);
            size_t ci = static_cast<size_t>(cat);
            if (ci < kCatCount) {
                catBytes[ci] = SaturatingAddU64(catBytes[ci], node.totalBytes);
                catFiles[ci] = SaturatingAddU32(catFiles[ci], std::max(1u, node.totalFiles));
            }
            stats.trackedLargeFileBytes = SaturatingAddU64(stats.trackedLargeFileBytes, node.totalBytes);
            stats.trackedLargeFileCount = SaturatingAddU32(stats.trackedLargeFileCount, std::max(1u, node.totalFiles));

            VisualLargeFile entry;
            entry.nodeIdx = frame.idx;
            entry.name = std::move(name);
            entry.relativePath = frame.relPath.empty() ? entry.name : frame.relPath;
            entry.fullPath = (frame.idx == subtreeNodeIdx)
                                 ? stats.rootPath
                                 : util::JoinPath(stats.rootPath, entry.relativePath);
            entry.category = cat;
            entry.bytes = node.totalBytes;
            allFiles.push_back(std::move(entry));
        } else {
            if (node.smallFilesBytes > 0 || node.smallFilesCount > 0) {
                stats.unknownSmallBytes = SaturatingAddU64(stats.unknownSmallBytes, node.smallFilesBytes);
                stats.unknownSmallFiles = SaturatingAddU32(stats.unknownSmallFiles, node.smallFilesCount);
            }

            size_t guard = 0;
            for (uint32_t c = node.firstChildIdx;
                 c != kInvalidNode && c < snap.nodes.size() && guard++ < snap.nodes.size();
                 c = snap.nodes[c].nextSiblingIdx) {
                if (visited[c]) continue;
                std::wstring cname = snap.NodeNameWide(c);
                std::wstring nextRel = frame.relPath.empty() ? cname : (frame.relPath + L"\\" + cname);
                stack.push_back({c, std::move(nextRel)});
            }
        }
    }

    // Reconcile totals with subtree node totalBytes (folding any truncation gap into unknownSmallBucket)
    const uint64_t accounted = SaturatingAddU64(stats.trackedLargeFileBytes, stats.unknownSmallBytes);
    const uint64_t reportedBytes = snap.nodes[subtreeNodeIdx].totalBytes;
    if (reportedBytes > accounted) {
        stats.unknownSmallBytes = SaturatingAddU64(stats.unknownSmallBytes, reportedBytes - accounted);
        stats.totalBytes = reportedBytes;
    } else {
        stats.totalBytes = accounted;
    }

    const uint32_t accountedFiles = SaturatingAddU32(stats.trackedLargeFileCount, stats.unknownSmallFiles);
    const uint32_t reportedFiles = snap.nodes[subtreeNodeIdx].totalFiles;
    if (reportedFiles > accountedFiles) {
        stats.unknownSmallFiles = SaturatingAddU32(stats.unknownSmallFiles, reportedFiles - accountedFiles);
        stats.totalFiles = reportedFiles;
    } else {
        stats.totalFiles = accountedFiles;
    }

    stats.hasUnknownSmallBucket = (stats.unknownSmallBytes > 0 || stats.unknownSmallFiles > 0);

    // Sort & cap top large files
    std::sort(allFiles.begin(), allFiles.end(), [](const VisualLargeFile& a, const VisualLargeFile& b) {
        if (a.bytes != b.bytes) return a.bytes > b.bytes;
        if (a.relativePath != b.relativePath) return a.relativePath < b.relativePath;
        return a.nodeIdx < b.nodeIdx;
    });
    if (allFiles.size() > maxTopFiles) {
        allFiles.resize(maxTopFiles);
    }
    if (stats.totalBytes > 0) {
        for (auto& f : allFiles) {
            f.shareRatio = static_cast<double>(f.bytes) / static_cast<double>(stats.totalBytes);
        }
    }
    stats.topLargeFiles = std::move(allFiles);

    // Build type breakdown (preserving sum(typeStats.bytes) == stats.totalBytes)
    for (size_t i = 0; i < kCatCount; ++i) {
        if (catBytes[i] == 0 && catFiles[i] == 0) continue;
        FileTypeStat ts;
        ts.category = static_cast<VisualFileCategory>(i);
        ts.isUnknownSmallBucket = false;
        ts.label = FileCategoryLabel(ts.category);
        ts.bytes = catBytes[i];
        ts.fileCount = catFiles[i];
        ts.shareRatio = stats.totalBytes > 0
                            ? static_cast<double>(ts.bytes) / static_cast<double>(stats.totalBytes)
                            : 0.0;
        stats.typeStats.push_back(std::move(ts));
    }

    if (stats.hasUnknownSmallBucket) {
        FileTypeStat unk;
        unk.category = VisualFileCategory::Unknown;
        unk.isUnknownSmallBucket = true;
        unk.label = sysclean::i18n::Text(L"零散小文件/未知类型");
        unk.bytes = stats.unknownSmallBytes;
        unk.fileCount = stats.unknownSmallFiles;
        unk.shareRatio = stats.totalBytes > 0
                             ? static_cast<double>(unk.bytes) / static_cast<double>(stats.totalBytes)
                             : 0.0;
        stats.typeStats.push_back(std::move(unk));
    }

    std::sort(stats.typeStats.begin(), stats.typeStats.end(), [](const FileTypeStat& a, const FileTypeStat& b) {
        if (a.bytes != b.bytes) return a.bytes > b.bytes;
        if (a.isUnknownSmallBucket != b.isUnknownSmallBucket) return !a.isUnknownSmallBucket;
        return static_cast<int>(a.category) < static_cast<int>(b.category);
    });

    return stats;
}

