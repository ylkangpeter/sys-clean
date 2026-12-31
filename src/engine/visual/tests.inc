// ---------- Regression Self-Test ----------

bool TestVisual(std::string& error) {
    error.clear();

    // 1. Empty snapshot handling
    {
        SpaceSnapshot empty;
        TreemapOptions opts;
        opts.width = 800.0f;
        opts.height = 500.0f;
        TreemapLayout lay = BuildTreemapLayout(empty, 0, opts);
        if (!lay.items.empty() || lay.totalBytes != 0 || lay.HitTest(10.0f, 10.0f) != -1) {
            error = "empty snapshot treemap should be empty";
            return false;
        }
        SubtreeFileStats st = ComputeSubtreeFileStats(empty, 0, 100);
        if (st.totalBytes != 0 || !st.topLargeFiles.empty() || !st.typeStats.empty()) {
            error = "empty snapshot stats should be empty";
            return false;
        }
        GrowthReport gr = AnalyzeGrowth(empty, empty);
        if (gr.valid || gr.errorMessage.empty()) {
            error = "empty snapshot growth analysis must fail";
            return false;
        }
    }

    // 2. Treemap area preservation, smallFilesBytes, unaccountedBytes, capping, tiny grouping, hit test, no overlap
    {
        SpaceSnapshot snap;
        snap.rootPath = L"C:\\Test";
        snap.timestampUnix = 1700000000ULL;
        uint32_t root = TestAddSnapNode(snap, kInvalidNode, snap.rootPath, false, 0, 0, 50ULL * kVisualMiB, 500);
        uint32_t dirBig = TestAddSnapNode(snap, root, L"BigDir", false, 20ULL * kVisualGiB, 10);
        TestAddSnapNode(snap, dirBig, L"movie.mp4", true, 20ULL * kVisualGiB, 1);
        TestAddSnapNode(snap, root, L"archive.zip", true, 12ULL * kVisualGiB, 1);
        for (int i = 0; i < 60; ++i) {
            // Tiny files & folders that trigger both tiny grouping and maxRectangles cap
            TestAddSnapNode(snap, root, L"item_" + std::to_wstring(i) + L".log",
                            true, static_cast<uint64_t>((i + 1) * 2) * kVisualMiB, 1);
        }
        TestRecalcBottomUp(snap);
        // Inject intentional unaccounted bytes (simulates maxNodes truncation)
        const uint64_t injectedGap = 1ULL * kVisualGiB;
        snap.nodes[root].totalBytes += injectedGap;

        TreemapOptions opts;
        opts.width = 1000.0f;
        opts.height = 600.0f;
        opts.maxRectangles = 12;
        opts.minRectAreaPx = 200.0f;

        TreemapLayout lay1 = BuildTreemapLayout(snap, root, opts);
        TreemapLayout lay2 = BuildTreemapLayout(snap, root, opts);

        if (lay1.items.size() > opts.maxRectangles) {
            error = "treemap exceeded maxRectangles cap";
            return false;
        }
        if (lay1.smallFilesBytes != 50ULL * kVisualMiB) {
            error = "treemap smallFilesBytes mismatch";
            return false;
        }
        if (lay1.unaccountedBytes != injectedGap || lay1.otherGroupedBytes < injectedGap) {
            error = "treemap unaccountedBytes not preserved in OtherGroup";
            return false;
        }
        if (!CheckLayoutInvariants(lay1, snap.nodes[root].totalBytes, error, "normal_treemap")) {
            return false;
        }
        // Determinism check
        if (lay1.items.size() != lay2.items.size()) {
            error = "treemap layout not deterministic (size)";
            return false;
        }
        for (size_t i = 0; i < lay1.items.size(); ++i) {
            if (lay1.items[i].nodeIdx != lay2.items[i].nodeIdx ||
                lay1.items[i].rect.x != lay2.items[i].rect.x ||
                lay1.items[i].rect.y != lay2.items[i].rect.y ||
                lay1.items[i].rect.w != lay2.items[i].rect.w ||
                lay1.items[i].rect.h != lay2.items[i].rect.h) {
                error = "treemap layout not deterministic (rect)";
                return false;
            }
        }
        // Hit test & navigability & tooltips
        bool foundBigDir = false;
        for (size_t i = 0; i < lay1.items.size(); ++i) {
            const auto& it = lay1.items[i];
            if (it.tooltip.empty()) {
                error = "treemap item missing tooltip";
                return false;
            }
            if (it.nodeIdx == dirBig) {
                foundBigDir = true;
                if (!it.navigable) {
                    error = "directory item must be navigable";
                    return false;
                }
            }
            if (it.isGrouped && it.navigable) {
                error = "grouped item must not be navigable";
                return false;
            }
            if (it.rect.w > 1.0f && it.rect.h > 1.0f) {
                float cx = it.rect.x + it.rect.w * 0.5f;
                float cy = it.rect.y + it.rect.h * 0.5f;
                if (lay1.HitTest(cx, cy) != static_cast<int>(i)) {
                    error = "treemap HitTest failed at rectangle center";
                    return false;
                }
            }
        }
        if (!foundBigDir) {
            error = "expected BigDir in treemap layout";
            return false;
        }
        if (lay1.HitTest(-1.0f, 10.0f) != -1 || lay1.HitTest(1000.0f, 10.0f) != -1) {
            error = "treemap HitTest must return -1 outside bounds";
            return false;
        }
    }

    // 3. Huge multi-PiB synthetic snapshot (overflow & aspect safety)
    {
        const uint64_t kTiB = 1024ULL * kVisualGiB;
        const uint64_t kPiB = 1024ULL * kTiB;
        SpaceSnapshot huge;
        huge.rootPath = L"Z:\\Huge";
        huge.timestampUnix = 1700000000ULL;
        uint32_t root = TestAddSnapNode(huge, kInvalidNode, huge.rootPath, false, 0, 0, 300ULL * kTiB, 100000);
        TestAddSnapNode(huge, root, L"cluster_a.vhdx", true, 4ULL * kPiB, 1);
        TestAddSnapNode(huge, root, L"cluster_b.gguf", true, 2ULL * kPiB, 1);
        TestAddSnapNode(huge, root, L"archive.tar", true, 700ULL * kTiB, 1);
        TestRecalcBottomUp(huge);

        TreemapOptions opts;
        opts.width = 1280.0f;
        opts.height = 720.0f;
        TreemapLayout lay = BuildTreemapLayout(huge, root, opts);
        if (!CheckLayoutInvariants(lay, huge.nodes[root].totalBytes, error, "huge_treemap")) {
            return false;
        }
        SubtreeFileStats st = ComputeSubtreeFileStats(huge, root, 100);
        if (st.totalBytes != huge.nodes[root].totalBytes || !st.hasUnknownSmallBucket) {
            error = "huge snapshot stats mismatch";
            return false;
        }
    }

    // 4. Top-100 large file stats subtree with unknown small bucket
    {
        SpaceSnapshot snap;
        snap.rootPath = L"C:\\Stats";
        snap.timestampUnix = 1700000000ULL;
        uint32_t root = TestAddSnapNode(snap, kInvalidNode, snap.rootPath, false, 0, 0, 12ULL * kVisualMiB, 30);
        uint32_t sub = TestAddSnapNode(snap, root, L"Sub", false, 0, 0, 8ULL * kVisualMiB, 20);
        for (int i = 0; i < 125; ++i) {
            std::wstring ext = (i % 3 == 0) ? L".mp4" : ((i % 3 == 1) ? L".gguf" : L".xyz");
            TestAddSnapNode(snap, sub, L"f_" + std::to_wstring(i) + ext,
                            true, static_cast<uint64_t>(10 + i) * kVisualMiB, 1);
        }
        TestAddSnapNode(snap, root, L"outside.iso", true, 9ULL * kVisualGiB, 1);
        TestRecalcBottomUp(snap);

        SubtreeFileStats subStats = ComputeSubtreeFileStats(snap, sub, 100);
        if (subStats.topLargeFiles.size() != 100) {
            error = "topLargeFiles must be capped to 100";
            return false;
        }
        for (size_t i = 1; i < subStats.topLargeFiles.size(); ++i) {
            if (subStats.topLargeFiles[i].bytes > subStats.topLargeFiles[i - 1].bytes) {
                error = "topLargeFiles not sorted descending";
                return false;
            }
        }
        if (!subStats.hasUnknownSmallBucket || subStats.unknownSmallBytes != 8ULL * kVisualMiB) {
            error = "subtree unknownSmallBucket mismatch";
            return false;
        }
        uint64_t typeSum = 0;
        for (const auto& ts : subStats.typeStats) typeSum = SaturatingAddU64(typeSum, ts.bytes);
        if (typeSum != subStats.totalBytes) {
            error = "typeStats byte sum mismatch";
            return false;
        }
    }

    // 5. Growth validation (mismatched root, bad timestamps, normalized root equivalence)
    {
        SpaceSnapshot a, b;
        a.rootPath = L"C:\\Users\\Alice";
        a.timestampUnix = 1700000000ULL;
        TestAddSnapNode(a, kInvalidNode, a.rootPath, false, 1ULL * kVisualGiB, 1);

        b.rootPath = L"D:\\Other";
        b.timestampUnix = 1700086400ULL;
        TestAddSnapNode(b, kInvalidNode, b.rootPath, false, 2ULL * kVisualGiB, 1);

        if (AnalyzeGrowth(a, b).valid) {
            error = "mismatched roots must fail AnalyzeGrowth";
            return false;
        }

        // Same root different casing/slash + invalid timestamps
        b.rootPath = L"c:/users/alice/";
        b.timestampUnix = a.timestampUnix;
        if (AnalyzeGrowth(a, b).valid) {
            error = "equal timestamps must fail AnalyzeGrowth";
            return false;
        }
        b.timestampUnix = a.timestampUnix - 10;
        if (AnalyzeGrowth(a, b).valid) {
            error = "reversed timestamps must fail AnalyzeGrowth";
            return false;
        }
        b.timestampUnix = 0;
        if (AnalyzeGrowth(a, b).valid) {
            error = "zero timestamp must fail AnalyzeGrowth";
            return false;
        }
    }

    // 6. Growth thresholds, added files, shrink, deduplication, attribution
    {
        auto buildPair = [](SpaceSnapshot& oldS, SpaceSnapshot& newS) {
            oldS.rootPath = L"C:\\";
            oldS.timestampUnix = 1700000000ULL;
            uint32_t oRoot = TestAddSnapNode(oldS, kInvalidNode, oldS.rootPath, false, 0, 0);
            // A: 10 GiB -> 11.1 GiB (+1.1 GiB, +11%) -> passes default abs rule
            TestAddSnapNode(oldS, oRoot, L"AbsGrow.bin", true, 10ULL * kVisualGiB, 1);
            // B: 400 MiB -> 700 MiB (+300 MiB, +75%) -> passes default rel rule
            TestAddSnapNode(oldS, oRoot, L"RelGrow.bin", true, 400ULL * kVisualMiB, 1);
            // C: 2 GiB -> 2.4 GiB (+400 MiB, +20%) -> fails default
            TestAddSnapNode(oldS, oRoot, L"FailPct.bin", true, 2ULL * kVisualGiB, 1);
            // D: 100 MiB -> 300 MiB (+200 MiB, +200%) -> fails default (<256 MiB)
            TestAddSnapNode(oldS, oRoot, L"FailMin.bin", true, 100ULL * kVisualMiB, 1);
            // F: 2 GiB -> 500 MiB (-1.5 GiB, -75%) -> shrink hotspot
            TestAddSnapNode(oldS, oRoot, L"Shrink.bin", true, 2ULL * kVisualGiB, 1);
            TestRecalcBottomUp(oldS);

            newS.rootPath = L"c:/";
            newS.timestampUnix = 1700086400ULL;
            uint32_t nRoot = TestAddSnapNode(newS, kInvalidNode, newS.rootPath, false, 0, 0);
            TestAddSnapNode(newS, nRoot, L"AbsGrow.bin", true, 11ULL * kVisualGiB + 128ULL * kVisualMiB, 1);
            TestAddSnapNode(newS, nRoot, L"RelGrow.bin", true, 700ULL * kVisualMiB, 1);
            TestAddSnapNode(newS, nRoot, L"FailPct.bin", true, 2ULL * kVisualGiB + 400ULL * kVisualMiB, 1);
            TestAddSnapNode(newS, nRoot, L"FailMin.bin", true, 300ULL * kVisualMiB, 1);
            TestAddSnapNode(newS, nRoot, L"Shrink.bin", true, 500ULL * kVisualMiB, 1);
            // E: Added nested Docker file (+3 GiB) -> parent dirs must pass through to file
            uint32_t nUsers = TestAddSnapNode(newS, nRoot, L"Users", false, 0, 0);
            uint32_t nDocker = TestAddSnapNode(newS, nUsers, L"Docker", false, 0, 0);
            TestAddSnapNode(newS, nDocker, L"docker_data.vhdx", true, 3ULL * kVisualGiB, 1);
            TestRecalcBottomUp(newS);
        };

        SpaceSnapshot oldS, newS;
        buildPair(oldS, newS);
        GrowthReport rep = AnalyzeGrowth(oldS, newS);
        if (!rep.valid) {
            error = "expected valid growth report";
            return false;
        }

        auto hasName = [&](const std::vector<GrowthHotspot>& list, const std::wstring& sub) {
            for (const auto& h : list) {
                if (h.relativePath.find(sub) != std::wstring::npos) return true;
            }
            return false;
        };

        if (!hasName(rep.growthHotspots, L"AbsGrow.bin") ||
            !hasName(rep.growthHotspots, L"RelGrow.bin") ||
            !hasName(rep.growthHotspots, L"docker_data.vhdx")) {
            error = "missing expected default growth hotspots";
            return false;
        }
        if (hasName(rep.growthHotspots, L"FailPct.bin") || hasName(rep.growthHotspots, L"FailMin.bin")) {
            error = "unexpected item passed default growth threshold";
            return false;
        }
        if (!hasName(rep.shrinkHotspots, L"Shrink.bin")) {
            error = "missing expected shrink hotspot";
            return false;
        }
        // Ensure deduplication: no ancestor/descendant pair in growthHotspots
        for (size_t i = 0; i < rep.growthHotspots.size(); ++i) {
            for (size_t j = i + 1; j < rep.growthHotspots.size(); ++j) {
                uint32_t ia = rep.growthHotspots[i].diffNodeIdx;
                uint32_t ib = rep.growthHotspots[j].diffNodeIdx;
                if (IsDiffAncestorOf(rep.diff, ia, ib) || IsDiffAncestorOf(rep.diff, ib, ia)) {
                    error = "growth hotspots contain ancestor/descendant duplicate";
                    return false;
                }
            }
        }
        // Verify DiffTree treemap layout works cleanly
        TreemapLayout diffLay = BuildTreemapLayout(rep.diff, 0, {900.0f, 500.0f, 32, 100.0f});
        if (!CheckLayoutInvariants(diffLay, rep.diff.nodes[0].newBytes, error, "diff_treemap")) {
            return false;
        }

        // Custom threshold makes FailMin.bin qualify
        GrowthThresholds custom;
        custom.absoluteBytes = 150ULL * kVisualMiB;
        custom.relativeMinBytes = 50ULL * kVisualMiB;
        custom.relativePercent = 10.0;
        GrowthReport repCustom = AnalyzeGrowth(oldS, newS, custom);
        if (!repCustom.valid || !hasName(repCustom.growthHotspots, L"FailMin.bin")) {
            error = "custom threshold did not activate FailMin.bin";
            return false;
        }

        // Attribution checks
        if (AttributeGrowthPath(L"C:\\Users\\a\\AppData\\Local\\Docker\\wsl\\data\\docker_data.vhdx").source != AttributionSource::Docker) {
            error = "Docker attribution failed";
            return false;
        }
        if (AttributeGrowthPath(L"C:\\Users\\a\\AppData\\Local\\Packages\\CanonicalGroupLimited.Ubuntu\\LocalState\\ext4.vhdx").source != AttributionSource::Wsl) {
            error = "WSL attribution failed";
            return false;
        }
        if (AttributeGrowthPath(L"C:\\Users\\a\\.cache\\huggingface\\hub\\model.safetensors").source != AttributionSource::AiModelCache) {
            error = "AI attribution failed";
            return false;
        }
        if (AttributeGrowthPath(L"C:\\Users\\a\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Cache").source != AttributionSource::Browser) {
            error = "Browser attribution failed";
            return false;
        }
        if (AttributeGrowthPath(L"C:\\Windows\\SoftwareDistribution\\Download").source != AttributionSource::WindowsUpdate) {
            error = "Windows Update attribution failed";
            return false;
        }
        auto fallback = AttributeGrowthPath(L"E:\\CustomProjects\\MyData");
        if (fallback.source != AttributionSource::PathOnly || fallback.label != L"E:\\CustomProjects\\MyData") {
            error = "PathOnly fallback attribution failed";
            return false;
        }
    }

    // 7. Baseline selector (prior/7/30/custom) & trend from metadata
    {
        const uint64_t t0 = 1704067200ULL; // 2024-01-01 00:00:00 UTC
        std::vector<SnapshotMeta> metas = {
            {L"C:\\snaps\\d0.scsnap",  L"C:\\", t0 + 0 * kSecondsPerDay,  50ULL * kVisualGiB, 100, 1000},
            {L"C:\\snaps\\d22.scsnap", L"c:/",  t0 + 22 * kSecondsPerDay, 58ULL * kVisualGiB, 110, 1000},
            {L"C:\\snaps\\d23.scsnap", L"C:\\", t0 + 23 * kSecondsPerDay, 60ULL * kVisualGiB, 120, 1000},
            {L"C:\\snaps\\d29.scsnap", L"C:\\", t0 + 29 * kSecondsPerDay, 68ULL * kVisualGiB, 130, 1000},
            {L"C:\\snaps\\d30.scsnap", L"C:\\", t0 + 30 * kSecondsPerDay, 70ULL * kVisualGiB, 140, 1000},
            {L"C:\\snaps\\other.scsnap", L"D:\\", t0 + 15 * kSecondsPerDay, 99ULL * kVisualGiB, 50, 1000}
        };

        auto prior = SelectBaselineSnapshot(metas, L"C:\\", BaselineMode::Prior);
        if (!prior.found || prior.baseline.timestampUnix != t0 + 29 * kSecondsPerDay ||
            prior.baselineDateText.empty() || prior.currentDateText.empty() ||
            prior.baselineDateText == prior.currentDateText) {
            error = "Prior baseline selection failed";
            return false;
        }
        auto d7 = SelectBaselineSnapshot(metas, L"C:\\", BaselineMode::Days7);
        if (!d7.found || d7.baseline.timestampUnix != t0 + 23 * kSecondsPerDay) {
            error = "Days7 baseline selection failed";
            return false;
        }
        auto d30 = SelectBaselineSnapshot(metas, L"C:\\", BaselineMode::Days30);
        if (!d30.found || d30.baseline.timestampUnix != t0 + 0 * kSecondsPerDay) {
            error = "Days30 baseline selection failed";
            return false;
        }
        auto custFile = SelectBaselineSnapshot(metas, L"C:\\", BaselineMode::Custom, 0, 0, L"C:\\snaps\\d22.scsnap");
        if (!custFile.found || custFile.baseline.timestampUnix != t0 + 22 * kSecondsPerDay) {
            error = "Custom file baseline selection failed";
            return false;
        }
        auto custTs = SelectBaselineSnapshot(metas, L"C:\\", BaselineMode::Custom, 0, t0 + 22 * kSecondsPerDay + 3600);
        if (!custTs.found || custTs.baseline.timestampUnix != t0 + 22 * kSecondsPerDay) {
            error = "Custom timestamp baseline selection failed";
            return false;
        }
        auto custBad = SelectBaselineSnapshot(metas, L"C:\\", BaselineMode::Custom, 0, t0 + 30 * kSecondsPerDay);
        if (custBad.found || custBad.errorMessage.empty()) {
            error = "Custom baseline >= current must fail";
            return false;
        }

        SpaceTrend trend = BuildTrendFromMetadata(metas, L"c:/");
        if (!trend.valid || trend.points.size() != 5 ||
            trend.minBytes != 50ULL * kVisualGiB ||
            trend.maxBytes != 70ULL * kVisualGiB ||
            trend.totalDeltaBytes != static_cast<int64_t>(20ULL * kVisualGiB)) {
            error = "BuildTrendFromMetadata mismatch";
            return false;
        }
        if (trend.points[1].deltaFromPrevBytes != static_cast<int64_t>(8ULL * kVisualGiB) ||
            trend.points[4].deltaFromFirstBytes != static_cast<int64_t>(20ULL * kVisualGiB)) {
            error = "BuildTrendFromMetadata deltas mismatch";
            return false;
        }
    }

    return true;
}

