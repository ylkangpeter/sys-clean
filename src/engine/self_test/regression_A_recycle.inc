    // -------------------------------------------------------------------------
    // 1. Partial failure + sink verification + JSON separate reporting
    // -------------------------------------------------------------------------
    {
        std::wstring dir1 = JoinPath(sandbox, L"case1_partial");
        if (!reg_a_detail::CreateDirectoryRecursive(dir1)) return Fail("Case 1: mkdir failed");

        std::wstring fOk = JoinPath(dir1, L"ok.tmp");
        std::wstring fLocked = JoinPath(dir1, L"locked.tmp");
        std::wstring fErr = JoinPath(dir1, L"err.tmp");
        std::wstring fUnverified = JoinPath(dir1, L"unverified.tmp");

        if (!reg_a_detail::WriteTestFile(fOk, 16384) ||
            !reg_a_detail::WriteTestFile(fLocked, 32768) ||
            !reg_a_detail::WriteTestFile(fErr, 24576) ||
            !reg_a_detail::WriteTestFile(fUnverified, 8192)) {
            return Fail("Case 1: failed to create test files");
        }

        ScanReport scanRep;
        RuleResult rule;
        rule.id = "regA_partial";
        rule.category = CategoryId::SysTemp;
        rule.name = L"Partial Recycle Test";
        for (const auto& [p, sz] : std::vector<std::pair<std::wstring, uint64_t>>{
                 {fOk, 16384}, {fLocked, 32768}, {fErr, 24576}, {fUnverified, 8192}}) {
            CleanItem it;
            it.path = p;
            it.sizeBytes = sz;
            it.actionKind = ItemActionKind::RemoveFile;
            it.selected = true;
            if (!PopulateCleanItemIdentity(it)) return Fail("Could not snapshot test file");
            rule.items.push_back(std::move(it));
        }
        scanRep.rules.push_back(std::move(rule));

        ScopedRecycleExecutorOverride mockExec([&](
            const std::vector<std::wstring>& paths,
            const std::atomic<bool>&,
            const std::function<void(size_t, HRESULT, bool)>& onItemVerified) -> HRESULT {
            for (size_t i = 0; i < paths.size(); ++i) {
                if (EqualsI(paths[i], fOk)) {
                    DeleteFileW(paths[i].c_str());
                    onItemVerified(i, S_OK, true);
                } else if (EqualsI(paths[i], fLocked)) {
                    onItemVerified(i, HRESULT_FROM_WIN32(ERROR_SHARING_VIOLATION), false);
                } else if (EqualsI(paths[i], fErr)) {
                    onItemVerified(i, E_FAIL, false);
                } else if (EqualsI(paths[i], fUnverified)) {
                    // Simulate missing psiNewlyCreated in PostDeleteItem
                    onItemVerified(i, S_OK, false);
                }
            }
            return S_OK;
        });

        std::atomic<bool> cancel{false};
        CleanOptions opts;
        opts.useRecycleBin = true;
        opts.backupRegistry = false;

        CleanReport rep = Engine().Clean(scanRep, opts, cancel);
        if (rep.bytesFreed != 0 || rep.bytesRecycled != 16384 ||
            rep.itemsRecycled != 1 || rep.itemsCleaned != 0 ||
            rep.itemsSkippedLocked != 1 || rep.errorsCount != 2) {
            return Fail("Case 1: CleanReport counts mismatch: freed=" + std::to_string(rep.bytesFreed) +
                        " recycledBytes=" + std::to_string(rep.bytesRecycled) +
                        " itemsRecycled=" + std::to_string(rep.itemsRecycled) +
                        " locked=" + std::to_string(rep.itemsSkippedLocked) +
                        " errors=" + std::to_string(rep.errorsCount));
        }
        if (PathExistsRaw(fOk) || !PathExistsRaw(fLocked) || !PathExistsRaw(fErr) || !PathExistsRaw(fUnverified)) {
            return Fail("Case 1: unexpected file state after partial recycle");
        }
        const auto& items = scanRep.rules[0].items;
        if (!items[0].cleaned || items[1].cleaned || items[2].cleaned || items[3].cleaned) {
            return Fail("Case 1: cleaned flags mismatch for partial failure");
        }

        std::string json = Engine::ToJson(rep);
        if (json.find("\"bytesFreed\": 0") == std::string::npos ||
            json.find("\"bytesRecycled\": 16384") == std::string::npos ||
            json.find("\"itemsRecycled\": 1") == std::string::npos ||
            json.find("\"itemsSkippedUnsupported\": 0") == std::string::npos) {
            return Fail("Case 1: JSON serialization missing or incorrect recycle fields");
        }
    }

    // -------------------------------------------------------------------------
    // 2. Unsupported/long paths & junctions: never silently permanently delete
    // -------------------------------------------------------------------------
    {
        std::wstring dir2 = JoinPath(sandbox, L"case2_unsupported");
        std::wstring deepDir = dir2;
        while (deepDir.size() < MAX_PATH + 10) {
            deepDir = JoinPath(deepDir, L"nested_long_segment");
        }
        if (!reg_a_detail::CreateDirectoryRecursive(deepDir)) {
            return Fail("Case 2: failed to create deep directory");
        }
        std::wstring longFile = JoinPath(deepDir, L"must_not_nuke.tmp");
        if (!reg_a_detail::WriteTestFile(longFile, 4096)) {
            return Fail("Case 2: failed to create long path file");
        }

        std::wstring outsideDir = JoinPath(sandbox, L"case2_outside");
        std::wstring outsideFile = JoinPath(outsideDir, L"keep.txt");
        if (!reg_a_detail::CreateDirectoryRecursive(outsideDir) ||
            !reg_a_detail::WriteTestFile(outsideFile, 2048)) {
            return Fail("Case 2: failed to create outside target");
        }
        std::wstring juncDir = JoinPath(dir2, L"junc_link");
        if (!reg_a_detail::CreateTestJunction(juncDir, outsideDir)) {
            return Fail("Case 2: failed to create junction");
        }

        ScanReport scanRep;
        RuleResult rule;
        rule.id = "regA_unsupported";
        rule.category = CategoryId::SysTemp;
        rule.name = L"Unsupported Paths Test";

        CleanItem itLong;
        itLong.path = longFile;
        itLong.sizeBytes = 4096;
        itLong.actionKind = ItemActionKind::RemoveFile;
        itLong.selected = true;

        CleanItem itUnc;
        itUnc.path = L"\\\\nonexistent_host\\share\\remote.tmp";
        itUnc.sizeBytes = 8192;
        itUnc.actionKind = ItemActionKind::RemoveFile;
        itUnc.selected = true;

        CleanItem itJunc;
        itJunc.path = juncDir;
        itJunc.sizeBytes = 2048;
        itJunc.actionKind = ItemActionKind::DeleteDirectoryTree;
        itJunc.selected = true;

        rule.items.push_back(itLong);
        rule.items.push_back(itUnc);
        rule.items.push_back(itJunc);
        scanRep.rules.push_back(std::move(rule));

        bool executorCalled = false;
        ScopedRecycleExecutorOverride mockExec([&](
            const std::vector<std::wstring>&,
            const std::atomic<bool>&,
            const std::function<void(size_t, HRESULT, bool)>&) -> HRESULT {
            executorCalled = true;
            return E_UNEXPECTED;
        });

        std::atomic<bool> cancel{false};
        CleanOptions opts;
        opts.useRecycleBin = true;
        opts.backupRegistry = false;

        CleanReport rep = Engine().Clean(scanRep, opts, cancel);
        if (executorCalled) {
            return Fail("Case 2: executor should not be called for pre-rejected unsupported paths");
        }
        if (rep.itemsSkippedUnsupported != 3 || rep.bytesFreed != 0 || rep.bytesRecycled != 0 ||
            rep.itemsRecycled != 0 || rep.itemsCleaned != 0) {
            return Fail("Case 2: unsupported counts mismatch");
        }
        if (!PathExistsRaw(longFile) || !PathExistsRaw(outsideFile)) {
            return Fail("Case 2: permanent deletion fallback occurred on unsupported path or junction");
        }
        for (const auto& it : scanRep.rules[0].items) {
            if (it.cleaned) return Fail("Case 2: unsupported item marked cleaned");
        }
    }

    // -------------------------------------------------------------------------
    // 3. Cancellation: stop mid-batch, no fallback, retain unrecycled items
    // -------------------------------------------------------------------------
    {
        std::wstring dir3 = JoinPath(sandbox, L"case3_cancel");
        if (!reg_a_detail::CreateDirectoryRecursive(dir3)) return Fail("Case 3: mkdir failed");

        std::wstring c1 = JoinPath(dir3, L"c1.tmp");
        std::wstring c2 = JoinPath(dir3, L"c2.tmp");
        std::wstring c3 = JoinPath(dir3, L"c3.tmp");
        if (!reg_a_detail::WriteTestFile(c1, 10240) ||
            !reg_a_detail::WriteTestFile(c2, 10240) ||
            !reg_a_detail::WriteTestFile(c3, 10240)) {
            return Fail("Case 3: failed to create test files");
        }

        ScanReport scanRep;
        RuleResult rule;
        rule.id = "regA_cancel";
        rule.category = CategoryId::SysTemp;
        for (const auto& p : {c1, c2, c3}) {
            CleanItem it;
            it.path = p;
            it.sizeBytes = 10240;
            it.actionKind = ItemActionKind::RemoveFile;
            it.selected = true;
            if (!PopulateCleanItemIdentity(it)) return Fail("Could not snapshot test file");
            rule.items.push_back(std::move(it));
        }
        scanRep.rules.push_back(std::move(rule));

        std::atomic<bool> cancel{false};
        ScopedRecycleExecutorOverride mockExec([&](
            const std::vector<std::wstring>& paths,
            const std::atomic<bool>&,
            const std::function<void(size_t, HRESULT, bool)>& onItemVerified) -> HRESULT {
            if (!paths.empty()) {
                DeleteFileW(paths[0].c_str());
                onItemVerified(0, S_OK, true);
                cancel.store(true);
            }
            return HRESULT_FROM_WIN32(ERROR_CANCELLED);
        });

        uint64_t lastLiveBytes = 0;
        CleanOptions opts;
        opts.useRecycleBin = true;
        opts.backupRegistry = false;

        CleanReport rep = Engine().Clean(
            scanRep, opts, cancel, nullptr,
            [&](const ProgressEvent& ev) { lastLiveBytes = ev.liveBytes; });

        if (rep.bytesFreed != 0 || rep.bytesRecycled != 10240 || rep.itemsRecycled != 1 ||
            rep.itemsCleaned != 0 || lastLiveBytes != 10240) {
            return Fail("Case 3: cancellation report or live progress mismatch");
        }
        if (PathExistsRaw(c1) || !PathExistsRaw(c2) || !PathExistsRaw(c3)) {
            return Fail("Case 3: cancelled items were unexpectedly deleted");
        }
        if (!scanRep.rules[0].items[0].cleaned || scanRep.rules[0].items[1].cleaned || scanRep.rules[0].items[2].cleaned) {
            return Fail("Case 3: cleaned flags mismatch after cancellation");
        }
    }

    // -------------------------------------------------------------------------
    // 4. ClearDirectoryContents: immediate children recycled, root retained, avoid junction descent
    // -------------------------------------------------------------------------
    {
        std::wstring dir4 = JoinPath(sandbox, L"case4_clear");
        std::wstring clearRoot = JoinPath(dir4, L"cache_root");
        std::wstring childSub = JoinPath(clearRoot, L"sub_dir");
        std::wstring outsideDir = JoinPath(dir4, L"outside");
        std::wstring juncChild = JoinPath(clearRoot, L"junc_child");
        std::wstring juncRoot = JoinPath(dir4, L"junc_root");

        if (!reg_a_detail::CreateDirectoryRecursive(childSub) ||
            !reg_a_detail::CreateDirectoryRecursive(outsideDir)) {
            return Fail("Case 4: mkdir failed");
        }
        std::wstring childFile = JoinPath(clearRoot, L"a.bin");
        std::wstring subFile = JoinPath(childSub, L"b.bin");
        std::wstring secretFile = JoinPath(outsideDir, L"secret.txt");
        if (!reg_a_detail::WriteTestFile(childFile, 4096) ||
            !reg_a_detail::WriteTestFile(subFile, 8192) ||
            !reg_a_detail::WriteTestFile(secretFile, 16384)) {
            return Fail("Case 4: file creation failed");
        }
        if (!reg_a_detail::CreateTestJunction(juncChild, outsideDir) ||
            !reg_a_detail::CreateTestJunction(juncRoot, outsideDir)) {
            return Fail("Case 4: junction creation failed");
        }

        // 4a: clearRoot with regular children + child junction
        std::vector<std::wstring> recycledTargets;
        ScopedRecycleExecutorOverride mockExec([&](
            const std::vector<std::wstring>& paths,
            const std::atomic<bool>&,
            const std::function<void(size_t, HRESULT, bool)>& onItemVerified) -> HRESULT {
            std::atomic<bool> dummyCancel{false};
            for (size_t i = 0; i < paths.size(); ++i) {
                recycledTargets.push_back(paths[i]);
                DeleteStats st;
                DeleteDirectoryContentsFast(paths[i], dummyCancel, st, true);
                onItemVerified(i, S_OK, true);
            }
            return S_OK;
        });

        ScanReport scanRep;
        RuleResult rule;
        rule.id = "regA_clear_dir";
        rule.category = CategoryId::AppCaches;
        CleanItem itClear;
        itClear.path = clearRoot;
        itClear.sizeBytes = 12288;
        itClear.actionKind = ItemActionKind::ClearDirectoryContents;
        if (!PopulateCleanItemIdentity(itClear)) return Fail("Cannot capture itClear");
        itClear.selected = true;
        rule.items.push_back(itClear);
        scanRep.rules.push_back(rule);

        std::atomic<bool> cancel{false};
        CleanOptions opts;
        opts.useRecycleBin = true;
        opts.backupRegistry = false;

        CleanReport rep4a = Engine().Clean(scanRep, opts, cancel);
        if (!IsDirectoryRaw(clearRoot)) {
            return Fail("Case 4a: clearRoot should be retained");
        }
        if (PathExistsRaw(childFile) || PathExistsRaw(childSub)) {
            return Fail("Case 4a: immediate children were not recycled");
        }
        if (!PathExistsRaw(secretFile)) {
            return Fail("Case 4a: descended into child junction and deleted outside target");
        }
        if (rep4a.bytesFreed != 0 || rep4a.bytesRecycled != 12288 ||
            rep4a.itemsRecycled != 2 || rep4a.itemsSkippedUnsupported != 1 ||
            scanRep.rules[0].items[0].cleaned) {
            return Fail("Case 4a: ClearDirectoryContents report mismatch");
        }
        if (recycledTargets.size() != 2) {
            return Fail("Case 4a: expected 2 immediate children passed to executor");
        }

        // 4b: root itself is a junction
        recycledTargets.clear();
        ScanReport scanRep4b;
        RuleResult rule4b;
        rule4b.id = "regA_clear_junc_root";
        rule4b.category = CategoryId::AppCaches;
        CleanItem itJuncRoot;
        itJuncRoot.path = juncRoot;
        itJuncRoot.sizeBytes = 16384;
        itJuncRoot.actionKind = ItemActionKind::ClearDirectoryContents;
        itJuncRoot.selected = true;
        rule4b.items.push_back(itJuncRoot);
        scanRep4b.rules.push_back(rule4b);

        CleanReport rep4b = Engine().Clean(scanRep4b, opts, cancel);
        if (!recycledTargets.empty() || !PathExistsRaw(secretFile) ||
            rep4b.itemsSkippedUnsupported != 1 || rep4b.bytesFreed != 0 || rep4b.bytesRecycled != 0) {
            return Fail("Case 4b: junction root should be skipped without descent");
        }

        // 4c: clean directory without junctions
        std::wstring cleanRoot = JoinPath(dir4, L"clean_root");
        reg_a_detail::CreateDirectoryRecursive(cleanRoot);
        std::wstring fA = JoinPath(cleanRoot, L"one.dat");
        std::wstring fB = JoinPath(cleanRoot, L"two.dat");
        if (!reg_a_detail::WriteTestFile(fA, 4096) || !reg_a_detail::WriteTestFile(fB, 4096)) {
            return Fail("Case 4c: failed to create cleanRoot files");
        }
        ScanReport scanRep4c;
        RuleResult rule4c;
        rule4c.id = "regA_clear_clean";
        rule4c.category = CategoryId::AppCaches;
        CleanItem itCleanDir;
        itCleanDir.path = cleanRoot;
        itCleanDir.sizeBytes = 8192;
        itCleanDir.actionKind = ItemActionKind::ClearDirectoryContents;
        if (!PopulateCleanItemIdentity(itCleanDir)) return Fail("Cannot capture itCleanDir");
        itCleanDir.selected = true;
        rule4c.items.push_back(itCleanDir);
        scanRep4c.rules.push_back(rule4c);

        CleanReport rep4c = Engine().Clean(scanRep4c, opts, cancel);
        if (!IsDirectoryRaw(cleanRoot) || PathExistsRaw(fA) || PathExistsRaw(fB) ||
            rep4c.bytesFreed != 0 || rep4c.bytesRecycled != 8192 || rep4c.itemsRecycled != 2 ||
            !scanRep4c.rules[0].items[0].cleaned) {
            return Fail("Case 4c: clean ClearDirectoryContents verification failed");
        }
    }

