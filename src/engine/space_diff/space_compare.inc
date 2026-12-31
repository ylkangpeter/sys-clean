namespace {

DiffStatus ComputeStatus(uint64_t oldB, uint64_t newB) {
    if (oldB == 0 && newB > 0) return DiffStatus::Added;
    if (oldB > 0 && newB == 0) return DiffStatus::Removed;
    if (newB > oldB) return DiffStatus::Grew;
    if (newB < oldB) return DiffStatus::Shrank;
    return DiffStatus::Same;
}

void AddSingleSubtree(const SpaceSnapshot& snap, uint32_t srcIdx, uint32_t dstParent, DiffTree& dst,
                      bool asAdded, bool asRemoved, std::vector<uint8_t>& visited, uint32_t depth = 0) {
    if (srcIdx >= snap.nodes.size() || visited[srcIdx] || depth > kMaxTreeTraversalDepth) return;
    visited[srcIdx] = 1;

    const SnapNode& sn = snap.nodes[srcIdx];
    DiffNode dn;
    dn.name = snap.NodeNameWide(srcIdx);
    dn.parentIdx = dstParent;
    dn.isFile = sn.IsFile();
    if (asAdded) {
        dn.status = DiffStatus::Added;
        dn.oldBytes = 0;
        dn.newBytes = sn.totalBytes;
        dn.deltaBytes = SafeDelta(0, sn.totalBytes);
        dn.oldFiles = 0;
        dn.newFiles = sn.totalFiles;
        dn.deltaFiles = SafeDelta(0, sn.totalFiles);
    } else if (asRemoved) {
        dn.status = DiffStatus::Removed;
        dn.oldBytes = sn.totalBytes;
        dn.newBytes = 0;
        dn.deltaBytes = SafeDelta(sn.totalBytes, 0);
        dn.oldFiles = sn.totalFiles;
        dn.newFiles = 0;
        dn.deltaFiles = SafeDelta(sn.totalFiles, 0);
    } else {
        dn.status = DiffStatus::Same;
        dn.oldBytes = sn.totalBytes;
        dn.newBytes = sn.totalBytes;
        dn.deltaBytes = 0;
        dn.oldFiles = sn.totalFiles;
        dn.newFiles = sn.totalFiles;
        dn.deltaFiles = 0;
    }

    uint32_t dstIdx = static_cast<uint32_t>(dst.nodes.size());
    dst.nodes.push_back(std::move(dn));
    if (dstParent != kInvalidNode) {
        dst.nodes[dstParent].children.push_back(dstIdx);
    }

    if (!sn.IsFile()) {
        bool hasChildNodes = (sn.firstChildIdx != kInvalidNode);
        if (hasChildNodes && sn.smallFilesBytes > 0) {
            DiffNode agg;
            agg.name = L"[当前目录零散小文件汇总]";
            agg.parentIdx = dstIdx;
            agg.isSmallFilesAggregate = true;
            if (asAdded) {
                agg.status = DiffStatus::Added;
                agg.newBytes = sn.smallFilesBytes;
                agg.deltaBytes = SafeDelta(0, sn.smallFilesBytes);
                agg.newFiles = sn.smallFilesCount;
                agg.deltaFiles = SafeDelta(0, sn.smallFilesCount);
            } else if (asRemoved) {
                agg.status = DiffStatus::Removed;
                agg.oldBytes = sn.smallFilesBytes;
                agg.deltaBytes = SafeDelta(sn.smallFilesBytes, 0);
                agg.oldFiles = sn.smallFilesCount;
                agg.deltaFiles = SafeDelta(sn.smallFilesCount, 0);
            } else {
                agg.oldBytes = sn.smallFilesBytes;
                agg.newBytes = sn.smallFilesBytes;
                agg.oldFiles = sn.smallFilesCount;
                agg.newFiles = sn.smallFilesCount;
            }
            uint32_t aggIdx = static_cast<uint32_t>(dst.nodes.size());
            dst.nodes.push_back(std::move(agg));
            dst.nodes[dstIdx].children.push_back(aggIdx);
        }

        size_t guard = 0;
        for (uint32_t c = sn.firstChildIdx;
             c != kInvalidNode && c < snap.nodes.size() && guard++ < snap.nodes.size();
             c = snap.nodes[c].nextSiblingIdx) {
            if (visited[c]) break;
            AddSingleSubtree(snap, c, dstIdx, dst, asAdded, asRemoved, visited, depth + 1);
        }
    }
}

void DiffSubtree(const SpaceSnapshot& oldSnap, uint32_t oldIdx,
                 const SpaceSnapshot& newSnap, uint32_t newIdx,
                 uint32_t dstParent, DiffTree& dst,
                 std::vector<uint8_t>& oldVisited, std::vector<uint8_t>& newVisited,
                 uint32_t depth = 0) {
    if (oldIdx >= oldSnap.nodes.size() || newIdx >= newSnap.nodes.size() ||
        oldVisited[oldIdx] || newVisited[newIdx] || depth > kMaxTreeTraversalDepth) {
        return;
    }
    oldVisited[oldIdx] = 1;
    newVisited[newIdx] = 1;

    const SnapNode& o = oldSnap.nodes[oldIdx];
    const SnapNode& n = newSnap.nodes[newIdx];

    DiffNode dn;
    dn.name = (dstParent == kInvalidNode) ? newSnap.rootPath : newSnap.NodeNameWide(newIdx);
    dn.parentIdx = dstParent;
    dn.isFile = n.IsFile();
    dn.oldBytes = o.totalBytes;
    dn.newBytes = n.totalBytes;
    dn.deltaBytes = SafeDelta(o.totalBytes, n.totalBytes);
    dn.oldFiles = o.totalFiles;
    dn.newFiles = n.totalFiles;
    dn.deltaFiles = SafeDelta(o.totalFiles, n.totalFiles);
    dn.status = ComputeStatus(dn.oldBytes, dn.newBytes);

    uint32_t dstIdx = static_cast<uint32_t>(dst.nodes.size());
    dst.nodes.push_back(std::move(dn));
    if (dstParent != kInvalidNode) {
        dst.nodes[dstParent].children.push_back(dstIdx);
    }

    if (o.IsFile() || n.IsFile()) return;

    // Separate maps for directories and large files to prevent type collisions
    std::unordered_map<std::wstring, uint32_t> oldDirs;
    std::unordered_map<std::wstring, uint32_t> oldFiles;
    size_t oldGuard = 0;
    for (uint32_t c = o.firstChildIdx;
         c != kInvalidNode && c < oldSnap.nodes.size() && oldGuard++ < oldSnap.nodes.size();
         c = oldSnap.nodes[c].nextSiblingIdx) {
        if (oldVisited[c]) break;
        std::wstring key = ToLower(oldSnap.NodeNameWide(c));
        if (oldSnap.nodes[c].IsFile()) oldFiles[key] = c;
        else oldDirs[key] = c;
    }

    bool hasAnyDirectChild = false;
    size_t newGuard = 0;
    for (uint32_t c = n.firstChildIdx;
         c != kInvalidNode && c < newSnap.nodes.size() && newGuard++ < newSnap.nodes.size();
         c = newSnap.nodes[c].nextSiblingIdx) {
        if (newVisited[c]) break;
        hasAnyDirectChild = true;
        std::wstring key = ToLower(newSnap.NodeNameWide(c));
        if (newSnap.nodes[c].IsFile()) {
            auto it = oldFiles.find(key);
            if (it != oldFiles.end()) {
                DiffSubtree(oldSnap, it->second, newSnap, c, dstIdx, dst, oldVisited, newVisited, depth + 1);
                oldFiles.erase(it);
            } else {
                AddSingleSubtree(newSnap, c, dstIdx, dst, true, false, newVisited, depth + 1);
            }
        } else {
            auto it = oldDirs.find(key);
            if (it != oldDirs.end()) {
                DiffSubtree(oldSnap, it->second, newSnap, c, dstIdx, dst, oldVisited, newVisited, depth + 1);
                oldDirs.erase(it);
            } else {
                AddSingleSubtree(newSnap, c, dstIdx, dst, true, false, newVisited, depth + 1);
            }
        }
    }

    for (const auto& kv : oldDirs) {
        hasAnyDirectChild = true;
        AddSingleSubtree(oldSnap, kv.second, dstIdx, dst, false, true, oldVisited, depth + 1);
    }
    for (const auto& kv : oldFiles) {
        hasAnyDirectChild = true;
        AddSingleSubtree(oldSnap, kv.second, dstIdx, dst, false, true, oldVisited, depth + 1);
    }

    if (hasAnyDirectChild && (o.smallFilesBytes > 0 || n.smallFilesBytes > 0)) {
        DiffNode agg;
        agg.name = L"[当前目录零散小文件汇总]";
        agg.parentIdx = dstIdx;
        agg.isSmallFilesAggregate = true;
        agg.oldBytes = o.smallFilesBytes;
        agg.newBytes = n.smallFilesBytes;
        agg.deltaBytes = SafeDelta(o.smallFilesBytes, n.smallFilesBytes);
        agg.oldFiles = o.smallFilesCount;
        agg.newFiles = n.smallFilesCount;
        agg.deltaFiles = SafeDelta(o.smallFilesCount, n.smallFilesCount);
        agg.status = ComputeStatus(agg.oldBytes, agg.newBytes);
        uint32_t aggIdx = static_cast<uint32_t>(dst.nodes.size());
        dst.nodes.push_back(std::move(agg));
        dst.nodes[dstIdx].children.push_back(aggIdx);
    }
}

bool IsAncestorOf(const DiffTree& tree, uint32_t possibleAncestor, uint32_t nodeIdx) {
    uint32_t cur = nodeIdx;
    while (cur != kInvalidNode) {
        if (cur == possibleAncestor) return true;
        cur = tree.nodes[cur].parentIdx;
    }
    return false;
}

void ComputeHotspots(DiffTree& tree, int64_t minAbsBytes) {
    tree.topGrowthHotspots.clear();
    tree.topShrinkHotspots.clear();

    std::vector<uint32_t> growthCandidates;
    std::vector<uint32_t> shrinkCandidates;

    for (uint32_t i = 1; i < tree.nodes.size(); ++i) {
        const auto& dn = tree.nodes[i];
        if (dn.isFile || dn.isSmallFilesAggregate) continue;

        if (dn.deltaBytes >= minAbsBytes) {
            bool isPassThrough = false;
            int64_t thresh = static_cast<int64_t>(static_cast<double>(dn.deltaBytes) * 0.80);
            for (uint32_t c : dn.children) {
                const auto& ch = tree.nodes[c];
                if (!ch.isFile && !ch.isSmallFilesAggregate && ch.deltaBytes >= thresh) {
                    isPassThrough = true;
                    break;
                }
            }
            if (!isPassThrough) growthCandidates.push_back(i);
        } else if (dn.deltaBytes <= -minAbsBytes) {
            bool isPassThrough = false;
            int64_t thresh = static_cast<int64_t>(static_cast<double>(dn.deltaBytes) * 0.80);
            for (uint32_t c : dn.children) {
                const auto& ch = tree.nodes[c];
                if (!ch.isFile && !ch.isSmallFilesAggregate && ch.deltaBytes <= thresh) {
                    isPassThrough = true;
                    break;
                }
            }
            if (!isPassThrough) shrinkCandidates.push_back(i);
        }
    }

    std::sort(growthCandidates.begin(), growthCandidates.end(), [&](uint32_t a, uint32_t b) {
        return tree.nodes[a].deltaBytes > tree.nodes[b].deltaBytes;
    });
    std::sort(shrinkCandidates.begin(), shrinkCandidates.end(), [&](uint32_t a, uint32_t b) {
        return tree.nodes[a].deltaBytes < tree.nodes[b].deltaBytes;
    });

    auto pickDistinct = [&](const std::vector<uint32_t>& cands, std::vector<DiffHotspot>& out) {
        for (uint32_t idx : cands) {
            if (out.size() >= 6) break;
            bool overlaps = false;
            for (const auto& existing : out) {
                if (IsAncestorOf(tree, idx, existing.diffNodeIdx) || IsAncestorOf(tree, existing.diffNodeIdx, idx)) {
                    overlaps = true;
                    break;
                }
            }
            if (overlaps) continue;
            DiffHotspot h;
            h.diffNodeIdx = idx;
            h.relativePath = tree.BuildRelativePath(idx);
            h.deltaBytes = tree.nodes[idx].deltaBytes;
            h.newBytes = tree.nodes[idx].newBytes;
            out.push_back(std::move(h));
        }
    };

    pickDistinct(growthCandidates, tree.topGrowthHotspots);
    pickDistinct(shrinkCandidates, tree.topShrinkHotspots);
}

} // namespace


// ---------- DiffTree Helpers ----------

std::wstring DiffTree::BuildFullPath(uint32_t diffIdx) const {
    if (diffIdx >= nodes.size()) return rootPath;
    if (diffIdx == 0) return rootPath;
    std::vector<std::wstring> parts;
    uint32_t cur = diffIdx;
    while (cur != kInvalidNode && cur != 0) {
        if (!nodes[cur].isSmallFilesAggregate) {
            parts.push_back(nodes[cur].name);
        }
        cur = nodes[cur].parentIdx;
    }
    std::wstring path = rootPath;
    for (auto it = parts.rbegin(); it != parts.rend(); ++it) {
        path = JoinPath(path, *it);
    }
    return path;
}

std::wstring DiffTree::BuildRelativePath(uint32_t diffIdx) const {
    if (diffIdx >= nodes.size() || diffIdx == 0) return rootPath;
    std::vector<std::wstring> parts;
    uint32_t cur = diffIdx;
    while (cur != kInvalidNode && cur != 0) {
        parts.push_back(nodes[cur].name);
        cur = nodes[cur].parentIdx;
    }
    std::wstring rel;
    for (auto it = parts.rbegin(); it != parts.rend(); ++it) {
        if (!rel.empty()) rel.push_back(L'\\');
        rel += *it;
    }
    return rel;
}

std::vector<uint32_t> DiffTree::BuildBreadcrumbChain(uint32_t diffIdx) const {
    std::vector<uint32_t> chain;
    uint32_t cur = (diffIdx < nodes.size()) ? diffIdx : 0;
    while (cur != kInvalidNode) {
        chain.push_back(cur);
        cur = nodes[cur].parentIdx;
    }
    std::reverse(chain.begin(), chain.end());
    return chain;
}

// ---------- Tree Diff & Hotspot Attribution ----------

DiffTree BuildSingleSnapshotView(const SpaceSnapshot& currentSnap) {
    DiffTree tree;
    tree.rootPath = currentSnap.rootPath;
    tree.newTimestampUnix = currentSnap.timestampUnix;
    tree.hasBaseline = false;
    if (currentSnap.nodes.empty()) return tree;
    tree.nodes.reserve(currentSnap.nodes.size());
    std::vector<uint8_t> visited(currentSnap.nodes.size(), 0);
    AddSingleSubtree(currentSnap, 0, kInvalidNode, tree, false, false, visited);
    if (!tree.nodes.empty()) tree.nodes[0].name = currentSnap.rootPath;
    return tree;
}

DiffTree DiffSpaceSnapshots(const SpaceSnapshot& oldSnap, const SpaceSnapshot& newSnap) {
    DiffTree tree;
    tree.rootPath = newSnap.rootPath;
    tree.oldTimestampUnix = oldSnap.timestampUnix;
    tree.newTimestampUnix = newSnap.timestampUnix;
    tree.hasBaseline = true;
    if (oldSnap.nodes.empty() || newSnap.nodes.empty()) return tree;

    tree.nodes.reserve(std::max(oldSnap.nodes.size(), newSnap.nodes.size()));
    std::vector<uint8_t> oldVisited(oldSnap.nodes.size(), 0);
    std::vector<uint8_t> newVisited(newSnap.nodes.size(), 0);
    DiffSubtree(oldSnap, 0, newSnap, 0, kInvalidNode, tree, oldVisited, newVisited);

    // Use adaptive hotspot threshold: 1 MB normally, or 32 KB for tiny sandbox directories
    int64_t minHotspot = (tree.nodes[0].newBytes < 20ULL * 1024 * 1024 && tree.nodes[0].oldBytes < 20ULL * 1024 * 1024)
                             ? 32LL * 1024
                             : 1024LL * 1024;
    ComputeHotspots(tree, minHotspot);
    return tree;
}

std::string DiffTreeToJson(const DiffTree& diff) {
    std::ostringstream oss;
    uint64_t oldTotal = diff.nodes.empty() ? 0 : diff.nodes[0].oldBytes;
    uint64_t newTotal = diff.nodes.empty() ? 0 : diff.nodes[0].newBytes;
    int64_t deltaTotal = diff.nodes.empty() ? 0 : diff.nodes[0].deltaBytes;

    oss << "{\n";
    oss << "  \"rootPath\": \"" << JsonEscape(WideToUtf8(diff.rootPath)) << "\",\n";
    oss << "  \"hasBaseline\": " << (diff.hasBaseline ? "true" : "false") << ",\n";
    oss << "  \"oldBytes\": " << oldTotal << ",\n";
    oss << "  \"newBytes\": " << newTotal << ",\n";
    oss << "  \"deltaBytes\": " << deltaTotal << ",\n";
    oss << "  \"topGrowthHotspots\": [\n";
    for (size_t i = 0; i < diff.topGrowthHotspots.size(); ++i) {
        const auto& h = diff.topGrowthHotspots[i];
        oss << "    { \"path\": \"" << JsonEscape(WideToUtf8(h.relativePath))
            << "\", \"deltaBytes\": " << h.deltaBytes
            << ", \"newBytes\": " << h.newBytes << " }"
            << (i + 1 < diff.topGrowthHotspots.size() ? "," : "") << "\n";
    }
    oss << "  ],\n";
    oss << "  \"topShrinkHotspots\": [\n";
    for (size_t i = 0; i < diff.topShrinkHotspots.size(); ++i) {
        const auto& h = diff.topShrinkHotspots[i];
        oss << "    { \"path\": \"" << JsonEscape(WideToUtf8(h.relativePath))
            << "\", \"deltaBytes\": " << h.deltaBytes
            << ", \"newBytes\": " << h.newBytes << " }"
            << (i + 1 < diff.topShrinkHotspots.size() ? "," : "") << "\n";
    }
    oss << "  ]\n";
    oss << "}\n";
    return oss.str();
}

