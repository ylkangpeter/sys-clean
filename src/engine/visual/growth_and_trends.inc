// ---------- Growth Attribution & Analysis ----------

const wchar_t* AttributionSourceLabel(AttributionSource source) {
    switch (source) {
        case AttributionSource::Docker:          return L"Docker";
        case AttributionSource::Wsl:             return L"WSL";
        case AttributionSource::AiModelCache:    return sysclean::i18n::Text(L"AI 模型与缓存");
        case AttributionSource::Browser:         return sysclean::i18n::Text(L"浏览器");
        case AttributionSource::WindowsUpdate:   return sysclean::i18n::Text(L"Windows 更新与组件");
        case AttributionSource::DevPackageCache: return sysclean::i18n::Text(L"开发与包管理缓存");
        case AttributionSource::IdeAndEditor:    return sysclean::i18n::Text(L"IDE 与编辑器缓存");
        case AttributionSource::VirtualMachine:  return sysclean::i18n::Text(L"虚拟机与镜像");
        case AttributionSource::GamePlatform:    return sysclean::i18n::Text(L"游戏平台与着色器");
        case AttributionSource::MessagingApp:    return sysclean::i18n::Text(L"通讯与协作软件");
        case AttributionSource::SystemRestore:   return sysclean::i18n::Text(L"系统休眠/分页/还原");
        case AttributionSource::TempAndLogs:     return sysclean::i18n::Text(L"临时文件与崩溃日志");
        case AttributionSource::Downloads:       return sysclean::i18n::Text(L"下载目录");
        case AttributionSource::PathOnly:
        default:                                 return sysclean::i18n::Text(L"实际路径");
    }
}

HotspotAttribution AttributeGrowthPath(const std::wstring& fullPath) {
    HotspotAttribution attr;
    std::wstring trimmed = util::Trim(fullPath);
    bool isWslUri = util::StartsWithI(trimmed, L"WSL://");
    attr.actualPath = isWslUri ? trimmed : util::TrimTrailingSlash(util::NormalizeSlashes(trimmed));

    std::wstring lower = util::ToLower(attr.actualPath);
    std::wstring fileName = isWslUri ? L"" : util::GetFileName(lower);

    auto make = [&](AttributionSource src, const wchar_t* detail) -> HotspotAttribution {
        attr.source = src;
        attr.label = AttributionSourceLabel(src);
        attr.detail = detail;
        return attr;
    };

    // 1. Docker (check before WSL so docker-desktop / docker_data.vhdx attributes to Docker)
    if (HasAnySubpath(lower, {L"docker", L"dockerdesktop", L"docker-desktop", L"docker-desktop-data",
                              L"overlay2", L"buildkit", L".docker"}) ||
        fileName == L"docker_data.vhdx") {
        return make(AttributionSource::Docker, sysclean::i18n::Text(L"容器镜像、卷或 Docker Desktop 数据"));
    }

    // 2. WSL (check before VirtualMachine so ext4.vhdx attributes to WSL)
    if (isWslUri ||
        HasAnySubpath(lower, {L"lxss", L"wsl", L"canonicalgrouplimited"}) ||
        fileName == L"ext4.vhdx" ||
        lower.find(L"\\packages\\canonicalgrouplimited") != std::wstring::npos) {
        return make(AttributionSource::Wsl, sysclean::i18n::Text(L"WSL 子系统虚拟磁盘或发行版数据"));
    }

    // 3. AI Model & Framework Caches
    if (HasAnySubpath(lower, {L"huggingface", L".ollama", L"ollama\\models", L"lm studio", L"lm-studio",
                              L"comfyui", L"stable-diffusion", L".cache\\torch", L"torch\\hub",
                              L"transformers", L".cache\\whisper", L"modelscope", L".modelscope",
                              L"nvidia\\cudnn", L"models\\blobs"}) ||
        HasAnySuffix(lower, {L".gguf", L".safetensors", L".ckpt"})) {
        return make(AttributionSource::AiModelCache, sysclean::i18n::Text(L"本地大模型权重或 AI 推理缓存"));
    }

    // 4. Browsers
    if (HasAnySubpath(lower, {L"google\\chrome", L"microsoft\\edge", L"mozilla\\firefox",
                              L"bravesoftware\\brave-browser", L"opera software", L"vivaldi",
                              L"chromium", L"arc\\user data"})) {
        return make(AttributionSource::Browser, sysclean::i18n::Text(L"浏览器缓存、扩展或用户数据"));
    }

    // 5. Windows Update & Servicing
    if (HasAnySubpath(lower, {L"windows\\softwaredistribution", L"deliveryoptimization",
                              L"$windows.~bt", L"$windows.~ws", L"windows\\winsxs",
                              L"windows\\installer", L"windows\\servicing", L"windows\\catroot2",
                              L"windows\\temp", L"patchcache"})) {
        return make(AttributionSource::WindowsUpdate, sysclean::i18n::Text(L"Windows 更新下载、传递优化或系统组件"));
    }

    // 6. Dev & Package Manager Caches
    if (HasAnySubpath(lower, {L"npm-cache", L".npm", L"pnpm", L"yarn\\cache", L"pip\\cache",
                              L".cache\\pip", L".cache\\uv", L"uv\\cache", L"conda\\pkgs",
                              L".conda", L".cargo", L".rustup", L"go\\pkg\\mod", L"go-build",
                              L".gradle", L".m2\\repository", L".nuget", L"nuget\\packages",
                              L"winget", L"vcpkg", L"node_modules", L"__pycache__"})) {
        return make(AttributionSource::DevPackageCache, sysclean::i18n::Text(L"开发依赖包或构建缓存"));
    }

    // 7. IDE & Editor Caches
    if (HasAnySubpath(lower, {L"code\\cache", L"code\\cacheddata", L"code\\user\\workspacestorage",
                              L"cursor", L"jetbrains", L"visualstudio", L"microsoft\\visualstudio",
                              L"android studio", L"android\\sdk"})) {
        return make(AttributionSource::IdeAndEditor, sysclean::i18n::Text(L"编辑器索引、插件或工作区缓存"));
    }

    // 8. Virtual Machines & Disk Images
    if (HasAnySubpath(lower, {L"vmware", L"virtualbox", L"hyper-v", L"virtual hard disks"}) ||
        HasAnySuffix(lower, {L".vhdx", L".vhd", L".vmdk", L".vdi", L".ova", L".qcow2"})) {
        return make(AttributionSource::VirtualMachine, sysclean::i18n::Text(L"虚拟机磁盘或系统镜像文件"));
    }

    // 9. Game Platforms & Shader Caches
    if (HasAnySubpath(lower, {L"steam\\steamapps", L"epic games", L"wegame", L"riot games",
                              L"battle.net", L"ea games", L"ubisoft", L"d3dscache",
                              L"nv_cache", L"dxcache", L"shadercache"})) {
        return make(AttributionSource::GamePlatform, sysclean::i18n::Text(L"游戏资源或 GPU 着色器缓存"));
    }

    // 10. Messaging & Collaboration Apps
    if (HasAnySubpath(lower, {L"wechat files", L"xwechat", L"tencent files", L"qqnt",
                              L"dingtalk", L"feishu", L"lark", L"slack", L"discord",
                              L"microsoft\\teams", L"telegram desktop"})) {
        return make(AttributionSource::MessagingApp, sysclean::i18n::Text(L"即时通讯缓存或聊天文件"));
    }

    // 11. System Restore, Hibernation, Pagefile, Recycle Bin
    if (fileName == L"hiberfil.sys" || fileName == L"pagefile.sys" || fileName == L"swapfile.sys" ||
        HasAnySubpath(lower, {L"system volume information", L"$recycle.bin"})) {
        return make(AttributionSource::SystemRestore, sysclean::i18n::Text(L"系统休眠/分页文件、还原点或回收站"));
    }

    // 12. Temp & Crash Logs
    if (fileName == L"memory.dmp" ||
        HasAnySubpath(lower, {L"appdata\\local\\temp", L"crashdumps", L"minidump",
                              L"windows\\logs", L"wer\\reportarchive", L"wer\\reportqueue"})) {
        return make(AttributionSource::TempAndLogs, sysclean::i18n::Text(L"临时文件、日志或崩溃转储"));
    }

    // 13. Downloads
    if (ContainsPathSubpath(lower, L"downloads")) {
        return make(AttributionSource::Downloads, sysclean::i18n::Text(L"用户下载目录"));
    }

    // Fallback: actual path
    attr.source = AttributionSource::PathOnly;
    attr.label = attr.actualPath;
    attr.detail = sysclean::i18n::Text(L"按实际路径归因");
    return attr;
}

bool MeetsGrowthThreshold(
    uint64_t oldBytes,
    uint64_t newBytes,
    int64_t deltaBytes,
    const GrowthThresholds& thresholds,
    bool& outMetAbsolute,
    bool& outMetRelative) {
    outMetAbsolute = false;
    outMetRelative = false;

    const uint64_t absDelta = AbsMagnitude(deltaBytes);
    if (absDelta == 0) return false;

    outMetAbsolute = (absDelta >= thresholds.absoluteBytes);

    if (oldBytes > 0) {
        double pct = (static_cast<double>(absDelta) / static_cast<double>(oldBytes)) * 100.0;
        outMetRelative = (absDelta >= thresholds.relativeMinBytes && (pct + 1e-9) >= thresholds.relativePercent);
    } else if (newBytes > 0 && thresholds.includeAddedAsRelative) {
        outMetRelative = (absDelta >= thresholds.relativeMinBytes);
    }
    return outMetAbsolute || outMetRelative;
}

GrowthReport AnalyzeGrowth(
    const SpaceSnapshot& oldSnap,
    const SpaceSnapshot& newSnap,
    const GrowthThresholds& thresholds) {
    GrowthReport report;
    report.thresholds = thresholds;

    if (oldSnap.nodes.empty() || newSnap.nodes.empty()) {
        report.errorMessage = sysclean::i18n::Text(L"快照数据为空，无法执行增长对比");
        return report;
    }

    std::wstring oldNorm = NormalizeSnapshotRootPath(oldSnap.rootPath);
    std::wstring newNorm = NormalizeSnapshotRootPath(newSnap.rootPath);
    if (BuildNormalizedRootKey(oldNorm) != BuildNormalizedRootKey(newNorm)) {
        report.errorMessage = sysclean::i18n::Text(L"快照目标路径不一致，无法对比: 基线=") + oldNorm + sysclean::i18n::Text(L" / 当前=") + newNorm;
        return report;
    }

    if (oldSnap.timestampUnix == 0 || newSnap.timestampUnix == 0) {
        report.errorMessage = sysclean::i18n::Text(L"快照缺少有效时间戳，无法执行增长对比");
        return report;
    }

    if (newSnap.timestampUnix < oldSnap.timestampUnix) {
        report.errorMessage = sysclean::i18n::Text(L"对比时间顺序无效：当前快照早于基线快照");
        return report;
    }

    if (newSnap.timestampUnix == oldSnap.timestampUnix) {
        report.errorMessage = sysclean::i18n::Text(L"对比时间无效：当前快照时间必须晚于基线快照");
        return report;
    }

    report.normalizedRootPath = newNorm;
    report.oldTimestampUnix = oldSnap.timestampUnix;
    report.newTimestampUnix = newSnap.timestampUnix;
    report.elapsedSeconds = newSnap.timestampUnix - oldSnap.timestampUnix;
    report.diff = DiffSpaceSnapshots(oldSnap, newSnap);

    if (report.diff.nodes.empty()) {
        report.errorMessage = sysclean::i18n::Text(L"生成差异树失败");
        return report;
    }

    const auto& root = report.diff.nodes[0];
    report.oldTotalBytes = root.oldBytes;
    report.newTotalBytes = root.newBytes;
    report.totalDeltaBytes = SafeSignedDelta(root.oldBytes, root.newBytes);
    if (root.oldBytes > 0) {
        report.totalGrowthPercent = (static_cast<double>(report.totalDeltaBytes) /
                                     static_cast<double>(root.oldBytes)) * 100.0;
    }

    struct CandidateInfo {
        uint32_t idx = 0;
        uint32_t depth = 0;
        uint64_t absDelta = 0;
        bool metAbs = false;
        bool metRel = false;
        std::wstring relPath;
    };

    auto meetsAt = [&](uint32_t idx, bool& metAbs, bool& metRel) -> bool {
        const auto& dn = report.diff.nodes[idx];
        return MeetsGrowthThreshold(dn.oldBytes, dn.newBytes, dn.deltaBytes, thresholds, metAbs, metRel);
    };

    auto isPassThrough = [&](uint32_t idx, bool isGrowth) -> bool {
        const auto& dn = report.diff.nodes[idx];
        if (dn.isFile || dn.isSmallFilesAggregate) return false;
        const double parentAbs = static_cast<double>(AbsMagnitude(dn.deltaBytes));
        if (parentAbs <= 0.0) return false;
        const double thresh = parentAbs * std::clamp(thresholds.passThroughRatio, 0.0, 1.0);

        for (uint32_t c : dn.children) {
            if (c >= report.diff.nodes.size()) continue;
            const auto& ch = report.diff.nodes[c];
            if (ch.isSmallFilesAggregate) continue;
            if (isGrowth && ch.deltaBytes <= 0) continue;
            if (!isGrowth && ch.deltaBytes >= 0) continue;
            if (static_cast<double>(AbsMagnitude(ch.deltaBytes)) >= thresh) {
                bool cmAbs = false;
                bool cmRel = false;
                // Only treat parent as pass-through if the dominant child itself qualifies,
                // so a significant parent delta is never silently lost.
                if (meetsAt(c, cmAbs, cmRel)) {
                    return true;
                }
            }
        }
        return false;
    };

    std::vector<CandidateInfo> growthCands;
    std::vector<CandidateInfo> shrinkCands;

    for (uint32_t i = 1; i < report.diff.nodes.size(); ++i) {
        const auto& dn = report.diff.nodes[i];
        // Skip directory-level small-files aggregate nodes (represented by parent dir),
        // but keep root-level aggregate so root-only small-file spikes are not dropped.
        if (dn.isSmallFilesAggregate && dn.parentIdx != 0) continue;
        if (dn.deltaBytes == 0) continue;

        bool metAbs = false;
        bool metRel = false;
        if (!meetsAt(i, metAbs, metRel)) continue;

        bool isGrowth = (dn.deltaBytes > 0);
        if (isPassThrough(i, isGrowth)) continue;

        CandidateInfo ci;
        ci.idx = i;
        ci.depth = DiffNodeDepth(report.diff, i);
        ci.absDelta = AbsMagnitude(dn.deltaBytes);
        ci.metAbs = metAbs;
        ci.metRel = metRel;
        ci.relPath = report.diff.BuildRelativePath(i);
        if (isGrowth) growthCands.push_back(std::move(ci));
        else shrinkCands.push_back(std::move(ci));
    }

    auto candSorter = [&](const CandidateInfo& a, const CandidateInfo& b) {
        if (a.absDelta != b.absDelta) return a.absDelta > b.absDelta;
        if (a.depth != b.depth) return a.depth > b.depth; // Prefer more specific path on tie
        if (a.relPath != b.relPath) return a.relPath < b.relPath;
        return a.idx < b.idx;
    };
    std::sort(growthCands.begin(), growthCands.end(), candSorter);
    std::sort(shrinkCands.begin(), shrinkCands.end(), candSorter);

    auto pickHotspots = [&](const std::vector<CandidateInfo>& cands, std::vector<GrowthHotspot>& out) {
        std::unordered_set<std::wstring> seenPaths;
        for (const auto& ci : cands) {
            if (out.size() >= thresholds.maxHotspots) break;

            bool overlaps = false;
            for (const auto& ex : out) {
                if (IsDiffAncestorOf(report.diff, ci.idx, ex.diffNodeIdx) ||
                    IsDiffAncestorOf(report.diff, ex.diffNodeIdx, ci.idx)) {
                    overlaps = true;
                    break;
                }
            }
            if (overlaps) continue;

            std::wstring fullPath = report.diff.BuildFullPath(ci.idx);
            std::wstring canon = util::CanonicalKey(util::NormalizeSlashes(fullPath));
            if (report.diff.nodes[ci.idx].isSmallFilesAggregate) {
                canon += L"|[small]";
            }
            if (seenPaths.count(canon)) continue;
            seenPaths.insert(canon);

            const auto& dn = report.diff.nodes[ci.idx];
            GrowthHotspot hs;
            hs.diffNodeIdx = ci.idx;
            hs.status = dn.status;
            hs.isFile = dn.isFile;
            hs.isSmallFilesAggregate = dn.isSmallFilesAggregate;
            hs.isNew = (dn.oldBytes == 0 && dn.newBytes > 0);
            hs.metAbsoluteRule = ci.metAbs;
            hs.metRelativeRule = ci.metRel;
            hs.oldBytes = dn.oldBytes;
            hs.newBytes = dn.newBytes;
            hs.deltaBytes = dn.deltaBytes;
            hs.growthPercent = (!hs.isNew && dn.oldBytes > 0)
                                   ? (static_cast<double>(ci.absDelta) / static_cast<double>(dn.oldBytes)) * 100.0
                                   : 0.0;
            hs.relativePath = ci.relPath;
            hs.fullPath = std::move(fullPath);
            hs.attribution = AttributeGrowthPath(hs.fullPath);
            out.push_back(std::move(hs));
        }
    };

    pickHotspots(growthCands, report.growthHotspots);
    pickHotspots(shrinkCands, report.shrinkHotspots);

    // Aggregate attribution totals from deduplicated hotspots
    std::unordered_map<std::wstring, size_t> attrIndex;
    auto accumulateAttr = [&](const GrowthHotspot& hs) {
        std::wstring key = (hs.attribution.source == AttributionSource::PathOnly)
                               ? (L"PATH|" + util::CanonicalKey(hs.attribution.actualPath))
                               : (L"SRC|" + std::to_wstring(static_cast<int>(hs.attribution.source)));
        auto it = attrIndex.find(key);
        if (it == attrIndex.end()) {
            size_t pos = report.attributionTotals.size();
            attrIndex[key] = pos;
            AttributionSummary sum;
            sum.source = hs.attribution.source;
            sum.label = hs.attribution.label;
            report.attributionTotals.push_back(std::move(sum));
            it = attrIndex.find(key);
        }
        auto& sum = report.attributionTotals[it->second];
        if (hs.deltaBytes > 0) {
            sum.growthBytes = SaturatingAddU64(sum.growthBytes, AbsMagnitude(hs.deltaBytes));
        } else {
            sum.shrinkBytes = SaturatingAddU64(sum.shrinkBytes, AbsMagnitude(hs.deltaBytes));
        }
        sum.netDeltaBytes = SafeSignedDelta(sum.shrinkBytes, sum.growthBytes);
        sum.hotspotCount = SaturatingAddU32(sum.hotspotCount, 1u);
    };

    for (const auto& hs : report.growthHotspots) accumulateAttr(hs);
    for (const auto& hs : report.shrinkHotspots) accumulateAttr(hs);

    std::sort(report.attributionTotals.begin(), report.attributionTotals.end(),
              [](const AttributionSummary& a, const AttributionSummary& b) {
                  uint64_t ma = AbsMagnitude(a.netDeltaBytes);
                  uint64_t mb = AbsMagnitude(b.netDeltaBytes);
                  if (ma != mb) return ma > mb;
                  if (a.growthBytes != b.growthBytes) return a.growthBytes > b.growthBytes;
                  return a.label < b.label;
              });

    report.valid = true;
    return report;
}

// ---------- Baseline Selector & Trend from Metadata ----------

std::wstring FormatUnixDateTime(uint64_t unixSec) {
    SYSTEMTIME st = {};
    if (!UnixToLocalSystemTime(unixSec, st)) return L"--";
    wchar_t buf[32] = {};
    swprintf(buf, 32, L"%04d-%02d-%02d %02d:%02d", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute);
    return buf;
}

std::wstring FormatUnixDate(uint64_t unixSec) {
    SYSTEMTIME st = {};
    if (!UnixToLocalSystemTime(unixSec, st)) return L"--";
    wchar_t buf[24] = {};
    swprintf(buf, 24, L"%04d-%02d-%02d", st.wYear, st.wMonth, st.wDay);
    return buf;
}

BaselineSelection SelectBaselineSnapshot(
    const std::vector<SnapshotMeta>& snapshots,
    const std::wstring& targetRootPath,
    BaselineMode mode,
    uint64_t currentTimestampUnix,
    uint64_t customTargetUnix,
    const std::wstring& customFilePath) {
    BaselineSelection sel;
    sel.mode = mode;

    const std::wstring targetKey = BuildNormalizedRootKey(targetRootPath);
    std::vector<SnapshotMeta> matching;
    matching.reserve(snapshots.size());
    for (const auto& m : snapshots) {
        if (m.timestampUnix == 0) continue;
        if (BuildNormalizedRootKey(m.rootPath) != targetKey) continue;
        matching.push_back(m);
    }

    if (matching.empty()) {
        sel.errorMessage = sysclean::i18n::Text(L"当前目标路径没有可用的历史快照");
        return sel;
    }

    std::sort(matching.begin(), matching.end(), [](const SnapshotMeta& a, const SnapshotMeta& b) {
        if (a.timestampUnix != b.timestampUnix) return a.timestampUnix < b.timestampUnix;
        return a.filePath < b.filePath;
    });

    // Pick current snapshot
    size_t currentIdx = matching.size() - 1;
    if (currentTimestampUnix > 0) {
        bool foundCur = false;
        for (size_t i = matching.size(); i-- > 0;) {
            if (matching[i].timestampUnix <= currentTimestampUnix) {
                currentIdx = i;
                foundCur = true;
                break;
            }
        }
        if (!foundCur) {
            sel.errorMessage = sysclean::i18n::Text(L"未找到指定时间点及之前的当前快照");
            return sel;
        }
    }

    sel.current = matching[currentIdx];
    sel.currentDateText = FormatUnixDateTime(sel.current.timestampUnix);

    std::vector<SnapshotMeta> earlier;
    for (size_t i = 0; i < currentIdx; ++i) {
        if (matching[i].timestampUnix < sel.current.timestampUnix) {
            earlier.push_back(matching[i]);
        }
    }

    if (earlier.empty()) {
        sel.errorMessage = sysclean::i18n::Text(L"没有早于当前快照 (") + sel.currentDateText + sysclean::i18n::Text(L") 的历史基线");
        return sel;
    }

    auto pickClosest = [&](uint64_t targetTs) -> size_t {
        size_t bestIdx = 0;
        uint64_t bestDiff = (earlier[0].timestampUnix >= targetTs)
                                ? (earlier[0].timestampUnix - targetTs)
                                : (targetTs - earlier[0].timestampUnix);
        for (size_t i = 1; i < earlier.size(); ++i) {
            uint64_t diff = (earlier[i].timestampUnix >= targetTs)
                                ? (earlier[i].timestampUnix - targetTs)
                                : (targetTs - earlier[i].timestampUnix);
            if (diff < bestDiff) {
                bestDiff = diff;
                bestIdx = i;
            }
        }
        return bestIdx;
    };

    size_t pickedIdx = 0;
    if (mode == BaselineMode::Prior) {
        pickedIdx = earlier.size() - 1;
        sel.targetTimestampUnix = earlier[pickedIdx].timestampUnix;
    } else if (mode == BaselineMode::Days7) {
        uint64_t span = 7ULL * kSecondsPerDay;
        sel.targetTimestampUnix = (sel.current.timestampUnix > span) ? (sel.current.timestampUnix - span) : 0;
        pickedIdx = pickClosest(sel.targetTimestampUnix);
    } else if (mode == BaselineMode::Days30) {
        uint64_t span = 30ULL * kSecondsPerDay;
        sel.targetTimestampUnix = (sel.current.timestampUnix > span) ? (sel.current.timestampUnix - span) : 0;
        pickedIdx = pickClosest(sel.targetTimestampUnix);
    } else {
        // Custom mode
        if (!customFilePath.empty()) {
            std::wstring customKey = util::CanonicalKey(util::NormalizeSlashes(customFilePath));
            bool matched = false;
            for (size_t i = 0; i < earlier.size(); ++i) {
                if (util::CanonicalKey(util::NormalizeSlashes(earlier[i].filePath)) == customKey) {
                    pickedIdx = i;
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                sel.errorMessage = sysclean::i18n::Text(L"未找到指定的自定义基线快照，或该快照不早于当前快照");
                return sel;
            }
            sel.targetTimestampUnix = earlier[pickedIdx].timestampUnix;
        } else if (customTargetUnix > 0) {
            if (customTargetUnix >= sel.current.timestampUnix) {
                sel.errorMessage = sysclean::i18n::Text(L"自定义基线时间必须早于当前快照时间 (") + sel.currentDateText + L")";
                return sel;
            }
            sel.targetTimestampUnix = customTargetUnix;
            pickedIdx = pickClosest(customTargetUnix);
        } else {
            sel.errorMessage = sysclean::i18n::Text(L"自定义基线需要指定快照文件或目标日期");
            return sel;
        }
    }

    sel.baseline = earlier[pickedIdx];
    sel.baselineDateText = FormatUnixDateTime(sel.baseline.timestampUnix);
    sel.actualSpanSeconds = SafeSignedDelta(sel.baseline.timestampUnix, sel.current.timestampUnix);
    sel.offsetFromTargetSeconds = SafeSignedDelta(sel.targetTimestampUnix, sel.baseline.timestampUnix);
    sel.found = true;

    const wchar_t* modeName = sysclean::i18n::Text(L"上次快照");
    if (mode == BaselineMode::Days7) modeName = sysclean::i18n::Text(L"7天前");
    else if (mode == BaselineMode::Days30) modeName = sysclean::i18n::Text(L"30天前");
    else if (mode == BaselineMode::Custom) modeName = sysclean::i18n::Text(L"自定义");

    sel.summary = std::wstring(modeName) + sysclean::i18n::Text(L" 基线: ") + sel.baselineDateText +
                  sysclean::i18n::Text(L" → 当前: ") + sel.currentDateText +
                  sysclean::i18n::Text(L"（间隔 ") + FormatSpanFriendly(sel.actualSpanSeconds) + L"）";
    if (sel.offsetFromTargetSeconds != 0) {
        sel.summary += sysclean::i18n::Text(L" [目标偏差 ") +
                       std::wstring(sel.offsetFromTargetSeconds > 0 ? L"+" : L"-") +
                       FormatSpanFriendly(sel.offsetFromTargetSeconds) + L"]";
    }
    return sel;
}

SpaceTrend BuildTrendFromMetadata(
    const std::vector<SnapshotMeta>& snapshots,
    const std::wstring& targetRootPath) {
    SpaceTrend trend;
    trend.rootPath = NormalizeSnapshotRootPath(targetRootPath);
    const std::wstring targetKey = BuildNormalizedRootKey(trend.rootPath);

    std::vector<SnapshotMeta> matching;
    matching.reserve(snapshots.size());
    for (const auto& m : snapshots) {
        if (m.timestampUnix == 0) continue;
        if (BuildNormalizedRootKey(m.rootPath) != targetKey) continue;
        matching.push_back(m);
    }

    if (matching.empty()) {
        trend.errorMessage = sysclean::i18n::Text(L"暂无可用于生成趋势的快照元数据");
        return trend;
    }

    std::sort(matching.begin(), matching.end(), [](const SnapshotMeta& a, const SnapshotMeta& b) {
        if (a.timestampUnix != b.timestampUnix) return a.timestampUnix < b.timestampUnix;
        return a.filePath < b.filePath;
    });

    trend.points.reserve(matching.size());
    const uint64_t firstBytes = matching.front().rootTotalBytes;
    uint64_t prevBytes = firstBytes;
    uint64_t minB = firstBytes;
    uint64_t maxB = firstBytes;

    for (size_t i = 0; i < matching.size(); ++i) {
        const auto& m = matching[i];
        TrendPoint tp;
        tp.timestampUnix = m.timestampUnix;
        tp.dateText = FormatUnixDateTime(m.timestampUnix);
        SYSTEMTIME st = {};
        if (UnixToLocalSystemTime(m.timestampUnix, st)) {
            wchar_t sbuf[16] = {};
            swprintf(sbuf, 16, L"%02d-%02d", st.wMonth, st.wDay);
            tp.shortDateText = sbuf;
        } else {
            tp.shortDateText = L"--";
        }
        tp.totalBytes = m.rootTotalBytes;
        tp.totalFiles = m.rootTotalFiles;
        tp.deltaFromPrevBytes = (i == 0) ? 0 : SafeSignedDelta(prevBytes, m.rootTotalBytes);
        tp.deltaFromFirstBytes = (i == 0) ? 0 : SafeSignedDelta(firstBytes, m.rootTotalBytes);
        tp.filePath = m.filePath;

        minB = std::min(minB, m.rootTotalBytes);
        maxB = std::max(maxB, m.rootTotalBytes);
        prevBytes = m.rootTotalBytes;
        trend.points.push_back(std::move(tp));
    }

    trend.minBytes = minB;
    trend.maxBytes = maxB;
    trend.totalDeltaBytes = SafeSignedDelta(firstBytes, matching.back().rootTotalBytes);

    if (matching.size() >= 2 && matching.back().timestampUnix > matching.front().timestampUnix) {
        uint64_t span = matching.back().timestampUnix - matching.front().timestampUnix;
        if (span >= kSecondsPerHour) {
            double perDay = (static_cast<double>(trend.totalDeltaBytes) * static_cast<double>(kSecondsPerDay)) /
                            static_cast<double>(span);
            constexpr double kSafeMaxI64 = 9.0e18;
            constexpr double kSafeMinI64 = -9.0e18;
            trend.averageBytesPerDay = static_cast<int64_t>(std::clamp(perDay, kSafeMinI64, kSafeMaxI64));
        }
    }

    trend.valid = true;
    trend.summary = sysclean::i18n::Text(L"共 ") + std::to_wstring(trend.points.size()) + sysclean::i18n::Text(L" 次快照（") +
                    FormatUnixDate(matching.front().timestampUnix) + L" ~ " +
                    FormatUnixDate(matching.back().timestampUnix) + sysclean::i18n::Text(L"），净变化 ") +
                    FormatSignedBytes(trend.totalDeltaBytes);
    if (trend.averageBytesPerDay != 0) {
        trend.summary += sysclean::i18n::Text(L"，日均 ") + FormatSignedBytes(trend.averageBytesPerDay) + sysclean::i18n::Text(L"/天");
    }
    return trend;
}

