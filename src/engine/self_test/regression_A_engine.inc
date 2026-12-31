    // -------------------------------------------------------------------------
    // 5. Dry-run in recycle mode: never count recycled as freed, reject empty-bin
    // -------------------------------------------------------------------------
    {
        ScanReport dryRep;
        RuleResult rule;
        rule.id = "regA_dry";
        rule.category = CategoryId::SysTemp;

        CleanItem itValid;
        itValid.path = JoinPath(sandbox, L"dry_valid.tmp");
        itValid.sizeBytes = 4096;
        itValid.actionKind = ItemActionKind::RemoveFile;
        itValid.selected = true;
        if (!reg_a_detail::WriteTestFile(itValid.path,itValid.sizeBytes) || !PopulateCleanItemIdentity(itValid))
            return Fail("Cannot snapshot dry-run fixture");

        CleanItem itUnc;
        itUnc.path = L"\\\\server\\share\\dry.tmp";
        itUnc.sizeBytes = 8192;
        itUnc.actionKind = ItemActionKind::RemoveFile;
        itUnc.selected = true;

        CleanItem itBin;
        itBin.path = L"RecycleBin://AllFixedDrives";
        itBin.sizeBytes = 16384;
        itBin.actionKind = ItemActionKind::EmptyRecycleBin;
        itBin.selected = true;

        rule.items = {itValid, itUnc, itBin};
        dryRep.rules.push_back(std::move(rule));

        std::atomic<bool> cancel{false};
        CleanOptions opts;
        opts.useRecycleBin = true;
        opts.dryRun = true;
        opts.backupRegistry = false;

        CleanReport rep = Engine().Clean(dryRep, opts, cancel);
        if (rep.bytesFreed != 0 || rep.bytesRecycled != 4096 ||
            rep.itemsRecycled != 1 || rep.itemsSkippedUnsupported != 2 || rep.itemsCleaned != 0) {
            return Fail("Case 5: dry-run recycle accounting mismatch");
        }
    }

    // -------------------------------------------------------------------------
    // 6. No auto-empty in scans + reject empty-bin in recycle mode
    // -------------------------------------------------------------------------
    {
        InstalledSoftwareIndex emptyIdx;
        std::atomic<bool> cancel{false};
        scanners::ScanContext ctx{false, emptyIdx, cancel, nullptr, 0};
        std::vector<RuleResult> sysRules;
        scanners::ScanSystemTemp(ctx, sysRules);
        for (const auto& r : sysRules) {
            if (r.id == "recycle_bin") {
                return Fail("Case 6: ScanSystemTemp still emits recycle_bin rule");
            }
            for (const auto& it : r.items) {
                if (it.actionKind == ItemActionKind::EmptyRecycleBin) {
                    return Fail("Case 6: ScanSystemTemp still emits EmptyRecycleBin action");
                }
            }
        }

        // Engine::Clean rejects EmptyRecycleBin in recycle mode
        ScanReport binRep;
        RuleResult binRule;
        binRule.id = "manual_bin";
        CleanItem itBin;
        itBin.path = L"RecycleBin://AllFixedDrives";
        itBin.sizeBytes = 10000;
        itBin.actionKind = ItemActionKind::EmptyRecycleBin;
        itBin.selected = true;
        binRule.items.push_back(itBin);
        binRep.rules.push_back(std::move(binRule));

        CleanOptions opts;
        opts.useRecycleBin = true;
        opts.backupRegistry = false;
        CleanReport rep = Engine().Clean(binRep, opts, cancel);
        if (rep.itemsSkippedUnsupported != 1 || rep.bytesFreed != 0 || rep.itemsCleaned != 0 ||
            binRep.rules[0].items[0].cleaned) {
            return Fail("Case 6: EmptyRecycleBin was not rejected in recycle mode");
        }

        // EmptyRecycleBinSafe mock test
        bool emptyFnCalled = false;
        uint64_t freed = 0;
        std::wstring err;
        bool okInRecycle = EmptyRecycleBinSafe(true, freed, err, [&]() -> HRESULT {
            emptyFnCalled = true;
            return S_OK;
        });
        if (okInRecycle || emptyFnCalled) {
            return Fail("Case 6: EmptyRecycleBinSafe called emptyFn in recycle mode");
        }

        bool okInPerm = EmptyRecycleBinSafe(false, freed, err, [&]() -> HRESULT {
            emptyFnCalled = true;
            return S_OK;
        });
        if (!okInPerm || !emptyFnCalled) {
            return Fail("Case 6: EmptyRecycleBinSafe failed in non-recycle mode");
        }
    }

    // 7. Duplicate metadata analysis and verified cleanup safety, synthetic only.
    if (!RunDuplicateMetadataFixture(error,sandbox)) return false;

    // -------------------------------------------------------------------------
    // 8. Pre-delete guard: reject missing TSF_DELETE_RECYCLE_IF_POSSIBLE before deletion
    // -------------------------------------------------------------------------
    {
        std::atomic<bool> cancel{false};
        bool cbCalled = false;
        HRESULT cbHr = S_OK;
        bool cbVerified = true;

        auto* sink = new RecycleProgressSink(0, cancel, [&](size_t, HRESULT hr, bool verified) {
            cbCalled = true;
            cbHr = hr;
            cbVerified = verified;
        });

        // Missing TSF_DELETE_RECYCLE_IF_POSSIBLE (e.g. permanent delete fallback on drive without Recycle Bin)
        HRESULT hrMissing = sink->PreDeleteItem(0, nullptr);
        if (SUCCEEDED(hrMissing) || !cbCalled || cbVerified ||
            hrMissing != HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED) ||
            cbHr != HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED)) {
            sink->Release();
            return Fail("Case 8: PreDeleteItem did not reject missing TSF_DELETE_RECYCLE_IF_POSSIBLE");
        }

        // Valid TSF_DELETE_RECYCLE_IF_POSSIBLE passes when not cancelled
        cbCalled = false;
        HRESULT hrOk = sink->PreDeleteItem(TSF_DELETE_RECYCLE_IF_POSSIBLE, nullptr);
        if (FAILED(hrOk) || cbCalled) {
            sink->Release();
            return Fail("Case 8: PreDeleteItem rejected valid TSF_DELETE_RECYCLE_IF_POSSIBLE");
        }

        // PostDeleteItem with null psiNewlyCreated must not verify as recycled
        sink->PostDeleteItem(TSF_DELETE_RECYCLE_IF_POSSIBLE, nullptr, S_OK, nullptr);
        if (!cbCalled || cbVerified) {
            sink->Release();
            return Fail("Case 8: PostDeleteItem verified deletion without psiNewlyCreated");
        }

        // Cancellation rejected in PreDeleteItem
        cancel.store(true);
        HRESULT hrCancel = sink->PreDeleteItem(TSF_DELETE_RECYCLE_IF_POSSIBLE, nullptr);
        sink->Release();
        if (hrCancel != HRESULT_FROM_WIN32(ERROR_CANCELLED)) {
            return Fail("Case 8: PreDeleteItem did not reject when cancelled");
        }

        // Mocked drive-cannot-recycle rejection via ERROR_NOT_SUPPORTED classifies as SkippedUnsupported with zero permanent delete
        std::wstring dir8 = JoinPath(sandbox, L"case8_no_recycle_drive");
        if (!reg_a_detail::CreateDirectoryRecursive(dir8)) return Fail("Case 8: mkdir failed");
        std::wstring f8 = JoinPath(dir8, L"keep_no_nuke.tmp");
        if (!reg_a_detail::WriteTestFile(f8, 2048)) return Fail("Case 8: file creation failed");

        std::atomic<bool> cancel8{false};
        RecycleBatchResult res8 = RecycleItems(
            {{f8, 2048}},
            cancel8,
            [&](const std::vector<std::wstring>&,
                const std::atomic<bool>&,
                const std::function<void(size_t, HRESULT, bool)>& onItemVerified) -> HRESULT {
                onItemVerified(0, HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED), false);
                return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
            });
        if (res8.itemsSkippedUnsupported != 1 || res8.itemsRecycled != 0 || res8.bytesRecycled != 0 || !PathExistsRaw(f8)) {
            return Fail("Case 8: drive-cannot-recycle rejection was not preserved safely");
        }
    }

    // -------------------------------------------------------------------------
    // 9. ClearDirectoryContents / RecycleDirectoryImmediateChildren: enumeration errors & early cancel with 0 children
    // -------------------------------------------------------------------------
    {
        // 9a: Missing/inaccessible root directory must fail, not mark empty success
        std::wstring missingDir = JoinPath(sandbox, L"case9_does_not_exist");
        std::atomic<bool> cancel{false};
        RecycleBatchResult resMissing = RecycleDirectoryImmediateChildren(missingDir, cancel);
        if (resMissing.errorsCount != 1 || resMissing.itemsRecycled != 0) {
            return Fail("Case 9a: missing directory did not propagate enumeration error");
        }

        ScanReport rep9a;
        RuleResult r9a;
        r9a.id = "regA_clear_missing";
        r9a.category = CategoryId::AppCaches;
        CleanItem itMissing;
        itMissing.path = missingDir;
        itMissing.sizeBytes = 1024;
        itMissing.actionKind = ItemActionKind::ClearDirectoryContents;
        itMissing.selected = true;
        r9a.items.push_back(itMissing);
        rep9a.rules.push_back(r9a);

        CleanOptions opts;
        opts.useRecycleBin = true;
        opts.backupRegistry = false;
        CleanReport clean9a = Engine().Clean(rep9a, opts, cancel);
        if (clean9a.errorsCount == 0 || rep9a.rules[0].items[0].cleaned) {
            return Fail("Case 9a: Engine::Clean marked missing ClearDirectoryContents as cleaned");
        }

        // 9b: Empty directory with pre-set cancelFlag must preserve cancelled == true
        std::wstring emptyDir = JoinPath(sandbox, L"case9_empty");
        if (!reg_a_detail::CreateDirectoryRecursive(emptyDir)) return Fail("Case 9b: mkdir failed");
        std::atomic<bool> cancelPre{true};
        RecycleBatchResult resEmptyCancel = RecycleDirectoryImmediateChildren(emptyDir, cancelPre);
        if (!resEmptyCancel.cancelled) {
            return Fail("Case 9b: early cancel state was overwritten on 0-child directory");
        }

        // 9c: Non-empty directory cancelled during enumeration via Engine::Clean preserves selection
        std::wstring nonEmptyDir = JoinPath(sandbox, L"case9_nonempty");
        if (!reg_a_detail::CreateDirectoryRecursive(nonEmptyDir)) return Fail("Case 9c: mkdir failed");
        std::wstring f9c = JoinPath(nonEmptyDir, L"stay.tmp");
        if (!reg_a_detail::WriteTestFile(f9c, 4096)) return Fail("Case 9c: file creation failed");

        ScanReport rep9c;
        RuleResult r9c;
        r9c.id = "regA_clear_cancel";
        r9c.category = CategoryId::AppCaches;
        CleanItem it9c;
        it9c.path = nonEmptyDir;
        it9c.sizeBytes = 4096;
        it9c.actionKind = ItemActionKind::ClearDirectoryContents;
        if (!PopulateCleanItemIdentity(it9c)) return Fail("Cannot capture it9c");
        it9c.selected = true;
        r9c.items.push_back(it9c);
        rep9c.rules.push_back(r9c);

        // Cancel via mock executor on a preceding RemoveFile so ClearDirectoryContents is stopped and stays selected
        std::wstring fPre = JoinPath(sandbox, L"case9_pre.tmp");
        if (!reg_a_detail::WriteTestFile(fPre, 1024)) return Fail("Case 9c: pre file creation failed");
        CleanItem itPre;
        itPre.path = fPre;
        itPre.sizeBytes = 1024;
        itPre.actionKind = ItemActionKind::RemoveFile;
        if (!PopulateCleanItemIdentity(itPre)) return Fail("Cannot capture itPre");
        itPre.selected = true;
        rep9c.rules[0].items.insert(rep9c.rules[0].items.begin(), itPre);

        std::atomic<bool> cancel9c{false};
        ScopedRecycleExecutorOverride mock9c([&](
            const std::vector<std::wstring>&,
            const std::atomic<bool>&,
            const std::function<void(size_t, HRESULT, bool)>& onItemVerified) -> HRESULT {
            onItemVerified(0, static_cast<HRESULT>(0x80270000L), false); // COPYENGINE_E_USER_CANCELLED
            return static_cast<HRESULT>(0x80270000L);
        });
        CleanReport clean9c = Engine().Clean(rep9c, opts, cancel9c);
        if (!rep9c.rules[0].items[0].selected || !rep9c.rules[0].items[1].selected ||
            rep9c.rules[0].items[0].cleaned || rep9c.rules[0].items[1].cleaned ||
            !PathExistsRaw(fPre) || !PathExistsRaw(f9c) || clean9c.itemsRecycled != 0) {
            return Fail("Case 9c: shell cancellation did not preserve selections across items");
        }
    }

    // -------------------------------------------------------------------------
    // 10. Shell cancellation stops later chunks and preserves selections
    // -------------------------------------------------------------------------
    {
        // 10a: RecycleItems stops chunk 2 when chunk 1 reports shell cancellation (cancelFlag stays false)
        std::vector<RecycleRequest> manyReqs;
        for (size_t i = 0; i < 70; ++i) {
            manyReqs.push_back({JoinPath(sandbox, L"chunk_" + std::to_wstring(i) + L".tmp"), 1024});
        }
        std::atomic<bool> cancel10a{false};
        size_t chunkCalls = 0;
        RecycleBatchResult res10a = RecycleItems(
            manyReqs,
            cancel10a,
            [&](const std::vector<std::wstring>& paths,
                const std::atomic<bool>&,
                const std::function<void(size_t, HRESULT, bool)>& onItemVerified) -> HRESULT {
                ++chunkCalls;
                if (paths.size() >= 2) {
                    onItemVerified(0, S_OK, true);
                    onItemVerified(1, S_OK, true);
                }
                return static_cast<HRESULT>(0x80270000L); // COPYENGINE_E_USER_CANCELLED
            });
        if (chunkCalls != 1 || !res10a.cancelled || res10a.itemsRecycled != 2 || res10a.bytesRecycled != 2048 ||
            res10a.items.size() != 70 || res10a.items[69].status != RecycleItemStatus::Cancelled) {
            return Fail("Case 10a: RecycleItems did not stop later chunks on shell cancellation");
        }

        // 10b: Engine::Clean stops later chunks/rules on shell cancellation and preserves unrecycled selections
        ScanReport rep10b;
        RuleResult r1;
        r1.id = "regA_chunk_rule1";
        r1.category = CategoryId::SysTemp;
        for (size_t i = 0; i < 70; ++i) {
            CleanItem it;
            it.path = JoinPath(sandbox, L"eng_chunk_" + std::to_wstring(i) + L".tmp");
            it.sizeBytes = 512;
            it.actionKind = ItemActionKind::RemoveFile;
            if (!reg_a_detail::WriteTestFile(it.path,it.sizeBytes) || !PopulateCleanItemIdentity(it)) return Fail("Cannot capture it");
            it.selected = true;
            r1.items.push_back(std::move(it));
        }
        RuleResult r2;
        r2.id = "regA_chunk_rule2";
        r2.category = CategoryId::AppCaches;
        CleanItem itRule2;
        itRule2.path = JoinPath(sandbox, L"eng_rule2.tmp");
        itRule2.sizeBytes = 2048;
        itRule2.actionKind = ItemActionKind::RemoveFile;
        if (!reg_a_detail::WriteTestFile(itRule2.path,itRule2.sizeBytes) || !PopulateCleanItemIdentity(itRule2)) return Fail("Cannot capture itRule2");
        itRule2.selected = true;
        r2.items.push_back(std::move(itRule2));

        rep10b.rules.push_back(std::move(r1));
        rep10b.rules.push_back(std::move(r2));

        std::atomic<bool> cancel10b{false};
        size_t engineExecCalls = 0;
        ScopedRecycleExecutorOverride mock10b([&](
            const std::vector<std::wstring>& paths,
            const std::atomic<bool>&,
            const std::function<void(size_t, HRESULT, bool)>& onItemVerified) -> HRESULT {
            ++engineExecCalls;
            if (paths.size() >= 2) {
                onItemVerified(0, S_OK, true);
                onItemVerified(1, S_OK, true);
            }
            return HRESULT_FROM_WIN32(ERROR_CANCELLED);
        });

        CleanOptions opts;
        opts.useRecycleBin = true;
        opts.backupRegistry = false;
        CleanReport clean10b = Engine().Clean(rep10b, opts, cancel10b);

        if (engineExecCalls != 1 || !clean10b.cancelled || clean10b.itemsRecycled != 2 || clean10b.bytesRecycled != 1024 || clean10b.bytesFreed != 0) {
            return Fail("Case 10b: Engine::Clean did not stop later chunks on shell cancellation");
        }
        // Items 0..1 cleaned & unselected; items 2..69 & rule 2 item preserved selected & uncleaned
        if (!rep10b.rules[0].items[0].cleaned || rep10b.rules[0].items[0].selected ||
            !rep10b.rules[0].items[1].cleaned || rep10b.rules[0].items[1].selected) {
            return Fail("Case 10b: verified recycled items state mismatch");
        }
        for (size_t i = 2; i < 70; ++i) {
            if (rep10b.rules[0].items[i].cleaned || !rep10b.rules[0].items[i].selected) {
                return Fail("Case 10b: cancelled item lost selection at index " + std::to_string(i));
            }
        }
        if (rep10b.rules[1].items[0].cleaned || !rep10b.rules[1].items[0].selected) {
            return Fail("Case 10b: later rule item lost selection after shell cancellation");
        }
    }

