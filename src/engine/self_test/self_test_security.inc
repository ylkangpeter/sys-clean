    // ---- Security & Stabilization Regression Suite (P0/P1 invariants) ----
    {
        std::string secErr;
        auto secFail = [&](const std::string& msg) {
            secErr = msg;
            return false;
        };
        auto runSecChecks = [&]() -> bool {
            // 1. Version parser: app-X.Y.Z & overflow safety
            if (!(CompareVersionStrings(L"app-2.0.0", L"1.0.0") > 0)) return secFail("CompareVersionStrings(app-2.0.0, 1.0.0)");
            if (!(CompareVersionStrings(L"app-3.0.0", L"app-1.0.0") > 0)) return secFail("CompareVersionStrings(app-3.0.0, app-1.0.0)");
            if (!(CompareVersionStrings(L"app-1.0.0", L"1.0.0") == 0)) return secFail("CompareVersionStrings(app-1.0.0, 1.0.0)");
            if (HasParseableVersion(L"9999999999999999999999999999.0")) return secFail("overflow version should be unparseable");

            // 2. Age guard boundary (unknown=0, current=now, future>now)
            const uint64_t nowU = 1700000000ULL;
            if (IsOlderThanMinAge(0, nowU, 3600)) return secFail("newest==0 must not pass age guard");
            if (IsOlderThanMinAge(nowU, nowU, 3600)) return secFail("newest==now must not pass age guard");
            if (IsOlderThanMinAge(nowU + 60, nowU, 3600)) return secFail("future timestamp must not pass age guard");
            if (!IsOlderThanMinAge(nowU - 3600, nowU, 3600)) return secFail("expired timestamp should pass age guard");

            // 3. WSL distro strict allowlist
            if (IsSafeWslDistroName(L"") || IsSafeWslDistroName(L"-e") || IsSafeWslDistroName(L"--exec") ||
                IsSafeWslDistroName(L"Ubuntu;id") || IsSafeWslDistroName(L"Ubuntu 24")) {
                return secFail("IsSafeWslDistroName accepted unsafe distro name");
            }
            if (!IsSafeWslDistroName(L"Ubuntu-24.04") || !IsSafeWslDistroName(L"Debian_12.1")) {
                return secFail("IsSafeWslDistroName rejected valid distro name");
            }

            // 4. CanonicalKey extended-length root preservation
            if (CanonicalKey(L"\\\\?\\C:\\") != L"c:\\") return secFail("CanonicalKey corrupted extended-length root");

            // 5. Corrupt .scsnap header (huge rootPathUtf8Len) & cyclic graph rejection
            {
                struct RawSnapHdr {
                    uint32_t magic;
                    uint32_t version;
                    uint64_t ts;
                    uint64_t thr;
                    uint32_t rootLen;
                    uint32_t nodeCount;
                    uint64_t poolBytes;
                };
                std::wstring badSnap1 = JoinPath(sandbox, L"bad_rootlen.scsnap");
                RawSnapHdr h1 = {0x504E5353u, 1u, nowU, 1024u, 0xFFFFFFFFu, 1u, 0u};
                HANDLE hf = CreateFileW(badSnap1.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (hf != INVALID_HANDLE_VALUE) {
                    DWORD w = 0;
                    WriteFile(hf, &h1, sizeof(h1), &w, nullptr);
                    CloseHandle(hf);
                }
                SpaceSnapshot loaded;
                std::wstring loadErr;
                if (LoadSpaceSnapshot(badSnap1, loaded, loadErr)) return secFail("LoadSpaceSnapshot accepted 0xFFFFFFFF rootPathUtf8Len");

                // Cyclic parent/child graph
                std::wstring badSnap2 = JoinPath(sandbox, L"bad_cycle.scsnap");
                RawSnapHdr h2 = {0x504E5353u, 1u, nowU, 1024u, 3u, 2u, 2u};
                SnapNode n0{};
                n0.parentIdx = kInvalidNode;
                n0.firstChildIdx = 1;
                n0.nextSiblingIdx = kInvalidNode;
                n0.nameOffset = 0;
                n0.nameLen = 1;
                n0.flags = 1;
                SnapNode n1{};
                n1.parentIdx = 0;
                n1.firstChildIdx = 0; // cycle back to root!
                n1.nextSiblingIdx = kInvalidNode;
                n1.nameOffset = 1;
                n1.nameLen = 1;
                n1.flags = 1;
                hf = CreateFileW(badSnap2.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (hf != INVALID_HANDLE_VALUE) {
                    DWORD w = 0;
                    WriteFile(hf, &h2, sizeof(h2), &w, nullptr);
                    WriteFile(hf, "C:\\", 3, &w, nullptr);
                    WriteFile(hf, &n0, sizeof(n0), &w, nullptr);
                    WriteFile(hf, &n1, sizeof(n1), &w, nullptr);
                    WriteFile(hf, "ab", 2, &w, nullptr);
                    CloseHandle(hf);
                }
                if (LoadSpaceSnapshot(badSnap2, loaded, loadErr)) return secFail("LoadSpaceSnapshot accepted cyclic SnapNode graph");
            }

            // 6. 8.3 short-path ProtectionPolicy matching (when volume has 8.3 names enabled)
            {
                std::wstring longDir = JoinPath(sandbox, L"Long Folder Name Policy Test");
                if (CreateDirectoryW(longDir.c_str(), nullptr)) {
                    std::wstring inner = JoinPath(longDir, L"secret.dat");
                    WriteDummyFileWithAge(inner, 64, 3600);
                    wchar_t shortBuf[MAX_PATH] = {};
                    DWORD slen = GetShortPathNameW(inner.c_str(), shortBuf, MAX_PATH);
                    if (slen > 0 && slen < MAX_PATH && std::wstring(shortBuf).find(L'~') != std::wstring::npos) {
                        ProtectionPolicy pol;
                        pol.entries.push_back({ProtectKind::Directory, longDir, L"", true});
                        if (!pol.Blocks(std::wstring(shortBuf), false)) {
                            return secFail("ProtectionPolicy missed 8.3 short path under protected long directory");
                        }
                    }
                }
            }

            // 7. CSV formula injection with leading space + newline
            {
                HistoryRecord rec;
                rec.timestampUnix = nowU;
                rec.timestampLocal = L"2026-01-01 00:00:00";
                rec.action = L"test";
                rec.target = L" \n=CMD|' /C calc'!A0";
                rec.status = L"ok";
                std::wstring csvPath = JoinPath(sandbox, L"csv_inject.csv");
                std::wstring csvErr;
                if (!OperationHistory::ExportCsv({rec}, csvPath, csvErr)) return secFail("ExportCsv failed");
                std::vector<BYTE> bytes;
                if (!ReadFileBytes(csvPath, bytes)) return secFail("ReadFileBytes(csv) failed");
                std::string csvStr(reinterpret_cast<const char*>(bytes.data()), bytes.size());
                if (csvStr.find("\"'  =CMD") == std::string::npos) return secFail("CSV formula with space+newline was not neutralized");
            }

            // 8. .reg import rejects REG_LINK and unterminated REG_SZ
            {
                std::wstring regBadDir = JoinPath(sandbox, L"reg_bad");
                CreateDirectoryW(regBadDir.c_str(), nullptr);
                auto writeUtf16 = [](const std::wstring& p, const std::wstring& txt) {
                    HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                    if (h == INVALID_HANDLE_VALUE) return false;
                    DWORD w = 0;
                    const uint16_t bom = 0xFEFF;
                    WriteFile(h, &bom, sizeof(bom), &w, nullptr);
                    WriteFile(h, txt.data(), static_cast<DWORD>(txt.size() * sizeof(wchar_t)), &w, nullptr);
                    CloseHandle(h);
                    return true;
                };
                BackupManager bm(regBadDir, JoinPath(sandbox, L"reg_bad_hist"));
                std::wstring regLinkFile = JoinPath(regBadDir, L"bad_link.reg");
                writeUtf16(regLinkFile, L"Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\SysCleanTestLink]\r\n\"SymbolicLinkValue\"=hex(6):41,00,00,00\r\n");
                BackupFileInfo insp;
                std::wstring inspErr;
                if (bm.InspectFile(regLinkFile, insp, inspErr) && insp.parseError.empty() && !insp.hasUnsafeDirectives) {
                    return secFail("BackupManager accepted REG_LINK hex(6)");
                }

                std::wstring regUntermFile = JoinPath(regBadDir, L"bad_unterm.reg");
                writeUtf16(regUntermFile, L"Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\SysCleanTestUnterm]\r\n\"Val\"=hex(1):41,00\r\n");
                insp = {};
                inspErr.clear();
                if (bm.InspectFile(regUntermFile, insp, inspErr) && insp.parseError.empty()) {
                    return secFail("BackupManager accepted unterminated REG_SZ hex(1)");
                }
            }

            // 9. RunSystemCommand rejects non-allowlisted arbitrary commands
            {
                ScanReport badCmdRep;
                RuleResult badRule;
                badRule.id = "bad_cmd";
                badRule.category = CategoryId::WinDeep;
                badRule.name = L"Bad";
                CleanItem badItem;
                badItem.path = L"cmd.exe /c echo should_not_run";
                badItem.actionKind = ItemActionKind::RunSystemCommand;
                badItem.selected = true;
                badRule.items.push_back(badItem);
                badCmdRep.rules.push_back(badRule);
                CleanOptions co;
                co.backupRegistry = false;
                CleanReport cr = Engine().Clean(badCmdRep, co, cancel, nullptr);
                if (cr.itemsCleaned != 0 || cr.errorsCount == 0) return secFail("RunSystemCommand did not reject arbitrary cmd.exe command");
            }

            // 10. File/directory identity re-verification on modification between scan and clean (P0-1)
            {
                std::wstring idDir = JoinPath(sandbox, L"identity_test");
                CreateDirectoryW(idDir.c_str(), nullptr);
                std::wstring targetTmp = JoinPath(idDir, L"changed.tmp");
                if (!WriteDummyFileWithAge(targetTmp, 4096, 3 * 3600)) {
                    return secFail("identity test: failed to create fixture file");
                }
                std::vector<CleanItem> scanned;
                scanners::CollectStaleTempFiles(idDir, 3600, cancel, scanned);
                if (scanned.size() != 1 || !scanned[0].hasIdentity) {
                    return secFail("identity test: expected 1 scanned item with identity populated");
                }
                // Replace file contents with new user data
                const std::string newData = "NEW_USER_DATA";
                HANDLE hw = CreateFileW(targetTmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (hw == INVALID_HANDLE_VALUE) return secFail("identity test: failed to replace file");
                DWORD written = 0;
                WriteFile(hw, newData.data(), static_cast<DWORD>(newData.size()), &written, nullptr);
                CloseHandle(hw);

                ScanReport idRep;
                RuleResult idRule;
                idRule.id = "identity_rule";
                idRule.category = CategoryId::SysTemp;
                idRule.name = L"Identity";
                scanned[0].selected = true;
                idRule.items = scanned;
                idRep.rules.push_back(std::move(idRule));

                CleanOptions idOpts;
                idOpts.backupRegistry = false;
                CleanReport idClean = Engine().Clean(idRep, idOpts, cancel, nullptr);
                std::vector<BYTE> readBack;
                bool preserved = PathExistsRaw(targetTmp) && ReadFileBytes(targetTmp, readBack) &&
                                 std::string(reinterpret_cast<const char*>(readBack.data()), readBack.size()) == newData;
                std::string idJson = Engine::ToJson(idClean);
                if (idClean.itemsSkippedChanged != 1 || !preserved ||
                    idJson.find("\"itemsSkippedChanged\": 1") == std::string::npos ||
                    idJson.find("\"bytesEstimatedFreed\": 0") == std::string::npos ||
                    idJson.find("\"itemsSkippedProtectedAtClean\": 0") == std::string::npos) {
                    return secFail("identity test: modified file was not skipped or JSON fields missing");
                }
            }

            // 11. Restore original read-only attribute when DeleteSingleFileFast fails (P1-1)
            {
                std::wstring roFile = JoinPath(sandbox, L"ro_locked.dat");
                if (!WriteDummyFileWithAge(roFile, 256, 3600)) {
                    return secFail("readonly restore test: failed to create file");
                }
                if (!SetFileAttributesW(roFile.c_str(), FILE_ATTRIBUTE_READONLY)) {
                    return secFail("readonly restore test: failed to set readonly attribute");
                }
                HANDLE hRoLock = CreateFileW(roFile.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (hRoLock == INVALID_HANDLE_VALUE) {
                    return secFail("readonly restore test: failed to lock file");
                }
                DeleteStats roStats;
                bool deleted = DeleteSingleFileFast(roFile, roStats);
                DWORD afterAttrs = GetFileAttributesW(ToLongPath(roFile).c_str());
                CloseHandle(hRoLock);
                SetFileAttributesW(roFile.c_str(), FILE_ATTRIBUTE_NORMAL);
                if (deleted || roStats.skippedLocked == 0 ||
                    afterAttrs == INVALID_FILE_ATTRIBUTES || (afterAttrs & FILE_ATTRIBUTE_READONLY) == 0) {
                    return secFail("readonly restore test: FILE_ATTRIBUTE_READONLY was not restored after delete failure");
                }
            }

            // 12. Clean-stage protection skip tracked separately (P1-3)
            {
                std::wstring protFile = JoinPath(sandbox, L"clean_stage_protected.tmp");
                if (!WriteDummyFileWithAge(protFile, 512, 3 * 3600)) {
                    return secFail("clean-stage protection test: failed to create file");
                }
                bool protOk = WithSyntheticPolicyForTest(JoinPath(sandbox, L"clean_prot_policy.json"), [&]() -> bool {
                    ProtectionPolicy pol;
                    pol.entries.push_back({ProtectKind::File, protFile, L"", true});
                    std::wstring err;
                    if (!pol.Save(err)) return false;

                    ScanReport pRep;
                    RuleResult pRule;
                    pRule.id = "prot_rule";
                    pRule.category = CategoryId::SysTemp;
                    pRule.name = L"Protected";
                    CleanItem pItem;
                    pItem.path = protFile;
                    pItem.sizeBytes = 512;
                    pItem.actionKind = ItemActionKind::RemoveFile;
                    pItem.selected = true;
                    pRule.items.push_back(std::move(pItem));
                    pRep.rules.push_back(std::move(pRule));

                    CleanOptions pOpts;
                    pOpts.backupRegistry = false;
                    CleanReport pClean = Engine().Clean(pRep, pOpts, cancel, nullptr);
                    std::string pJson = Engine::ToJson(pClean);
                    return pClean.itemsSkippedProtectedAtClean == 1 &&
                           pClean.itemsSkippedProtected == 1 &&
                           PathExistsRaw(protFile) &&
                           pJson.find("\"itemsSkippedProtectedAtClean\": 1") != std::string::npos;
                });
                if (!protOk) {
                    return secFail("clean-stage protection test: itemsSkippedProtectedAtClean mismatch");
                }
            }

            // Exercise both execution paths without allowing a real Shell recycle.
            {
                const auto root = JoinPath(sandbox,L"snapshot_tree");
                const auto nested = JoinPath(root,L"nested");
                const auto existing = JoinPath(nested,L"old.tmp");
                const auto added = JoinPath(nested,L"new.tmp");
                if (!CreateDirectoryW(root.c_str(),nullptr) || !CreateDirectoryW(nested.c_str(),nullptr) ||
                    !WriteDummyFileWithAge(existing,512,7200)) return secFail("tree fixture failed");
                if (!MeasureDirectoryTree(root,cancel,0,100).hitLimit ||
                    !MeasureDirectoryTree(root,cancel,10,1).hitLimit) return secFail("tree limits ignored");
                bool submitted = false;
                ScopedRecycleExecutorOverride mock([&](const auto&,const auto&,const auto&){
                    submitted = true;
                    return E_FAIL;
                });
                auto run = [&](CleanItem item, bool recycle) {
                    ScanReport report;
                    item.selected = true;
                    report.rules.emplace_back().items.push_back(std::move(item));
                    CleanOptions options;
                    options.useRecycleBin = recycle;
                    return Engine().Clean(report,options,cancel);
                };
                CleanItem file;
                file.path = existing;
                if (VerifyCleanItemIdentity(file) || run(file,false).itemsSkippedChanged != 1 ||
                    !PathExistsRaw(existing)) return secFail("missing identity accepted");
                for (auto kind : {ItemActionKind::ClearDirectoryContents, ItemActionKind::DeleteDirectoryTree}) {
                    CleanItem tree;
                    tree.path = root;
                    tree.actionKind = kind;
                    if (!PopulateCleanItemIdentity(tree) || !VerifyCleanItemIdentity(tree) ||
                        !WriteDummyFileWithAge(added,64,30)) return secFail("tree snapshot failed");
                    for (bool recycle : {true,false}) {
                        if (run(tree,recycle).itemsSkippedChanged != 1 || !PathExistsRaw(added) ||
                            !PathExistsRaw(existing) || submitted) return secFail("new descendant not protected");
                    }
                    if (!DeleteFileW(added.c_str())) return secFail("cannot reset snapshot test");
                }
                CleanItem tree;
                tree.actionKind = ItemActionKind::ClearDirectoryContents;
                tree.path = root;
                if (!PopulateCleanItemIdentity(tree) || !PopulateCleanItemIdentity(file) ||
                    !WriteDummyFileWithAge(existing,513,10) || run(tree,false).itemsSkippedChanged != 1 ||
                    !PathExistsRaw(existing)) return secFail("changed nested file not protected");
                DeleteStats deletion;
                size_t changed = 0;
                if (DeleteScannedEntry(file,deletion,changed) || changed != 1 || !PathExistsRaw(existing))
                    return secFail("handle identity mismatch ignored");
                auto batch = RecycleItems({{file.path,file.sizeBytes,&file}},cancel);
                if (submitted || batch.itemsSkippedChanged != 1) return secFail("stale batch submitted");
                if (!SetFileAttributesW(existing.c_str(),FILE_ATTRIBUTE_READONLY))
                    return secFail("cannot set nested readonly fixture");
                tree = {};
                tree.path = root;
                tree.actionKind = ItemActionKind::ClearDirectoryContents;
                if (!PopulateCleanItemIdentity(tree) || run(tree,false).itemsCleaned != 1 ||
                    !IsDirectoryRaw(root) || PathExistsRaw(nested)) return secFail("verified tree not cleaned");
            }

            // 13. RegistryDoctor refuses to delete healthy ContextMenuHandler
            {
                std::vector<RegistryDoctorItem> docs;
                RegistryDoctorItem healthyCtx;
                healthyCtx.kind = DoctorItemKind::ContextMenuHandler;
                healthyCtx.title = L"Healthy Handler";
                healthyCtx.regPath = L"HKCU\\Software\\SysCleanTestNonExistent\\ContextMenu";
                healthyCtx.valueName = L"{00000000-0000-0000-0000-000000000000}";
                healthyCtx.isDead = false;
                healthyCtx.selected = true;
                docs.push_back(healthyCtx);
                std::wstring bkp, err;
                size_t fixed = 99;
                if (!FixRegistryDoctorItems(docs, sandbox, bkp, fixed, err) ||
                    fixed != 0 || !bkp.empty() || docs.size() != 1 || docs[0].selected) {
                    return secFail("healthy context menu handler was not blocked from deletion");
                }
            }

            // 14. i18n catalog self-test
            {
                std::string i18nDiag;
                if (!i18n::SelfTest(i18nDiag)) return secFail(i18nDiag);
            }
            return true;
        };
        bool secOk = runSecChecks();
        Log(std::string("[SELF-TEST]") + (secOk ? "[PASS]" : "[FAIL]") +
            " Suite " + std::to_string(suite) + ": Security & stabilization regressions" +
            (secErr.empty() ? "" : " - " + secErr));
        if (!secOk) return suite;
        ++suite;
    }

