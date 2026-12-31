// ============================================================================
// Isolated Regression Tests (NO real system changes!)
// ============================================================================

namespace {

bool WriteTestFileText(const std::wstring& path, const std::string& content) {
    std::wstring err;
    if (!EnsureDirectoryRecursiveSafe(GetParentDir(path), err)) return false;
    HANDLE h = CreateFileW(ToLongPath(path).c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    HandleGuard hg(h);
    DWORD written = 0;
    return WriteFile(hg, content.data(), static_cast<DWORD>(content.size()), &written, nullptr) != FALSE &&
           written == content.size();
}

bool ReadTestFileText(const std::wstring& path, std::string& out) {
    std::wstring err;
    return ReadFileBytesLimited(path, 16ULL * 1024 * 1024, out, err);
}

struct MockSettings {
    std::wstring currentPath;
    MigrationSettingState state;
    bool failSet = false;
    bool failValidate = false;
    bool failRestore = false;
    int setCalls = 0;
    int restoreCalls = 0;

    MigrationSettingsBackend ToBackend() {
        MigrationSettingsBackend b;
        b.getCurrent = [this](MigrationTargetKind, std::wstring& outPath, MigrationSettingState& outState, std::wstring&) {
            outPath = currentPath;
            outState = state;
            return true;
        };
        b.setPath = [this](MigrationTargetKind, const std::wstring& newPath, const MigrationSettingState&, std::wstring& outErr) {
            ++setCalls;
            if (failSet) {
                outErr = L"模拟设置切换失败";
                return false;
            }
            currentPath = CleanLocalPath(newPath);
            state.exists = true;
            state.value = currentPath;
            return true;
        };
        b.validate = [this](MigrationTargetKind, const std::wstring& expectedPath, std::wstring& outErr) {
            if (failValidate) {
                outErr = L"模拟配置校验失败";
                return false;
            }
            if (CanonicalKey(currentPath) != CanonicalKey(expectedPath)) {
                outErr = L"mock 路径不一致";
                return false;
            }
            return true;
        };
        b.restore = [this](MigrationTargetKind, const MigrationSettingState& prev, const std::wstring& fallback, std::wstring& outErr) {
            ++restoreCalls;
            if (failRestore) {
                outErr = L"模拟恢复失败";
                return false;
            }
            state = prev;
            currentPath = prev.exists && !prev.value.empty() ? CleanLocalPath(prev.value) : CleanLocalPath(fallback);
            return true;
        };
        return b;
    }
};

} // namespace

bool TestMigration(std::string& error) {
    error.clear();
    auto Fail = [&](const std::string& msg) -> bool {
        error = msg;
        return false;
    };

    std::wstring tempRoot = GetEnvVar(L"TEMP");
    if (tempRoot.empty()) return Fail("TEMP is empty");
    std::wstring sandbox = JoinPath(tempRoot, L"SysClean_TestMigration_" + GenerateJournalId());
    std::wstring err;
    if (!EnsureDirectoryRecursiveSafe(sandbox, err)) {
        return Fail("Cannot create sandbox: " + WideToUtf8(err));
    }
    struct SandboxCleanup {
        std::wstring dir;
        ~SandboxCleanup() {
            std::atomic<bool> cancel{false};
            DeleteStats st;
            if (IsDirectoryRaw(dir)) {
                DeleteDirectoryContentsFast(dir, cancel, st, true);
            }
        }
    } guard{sandbox};

    std::atomic<bool> cancel{false};

    auto makeOptions = [&](const std::wstring& journalDir, MockSettings& mock, const ProtectionPolicy* pol) {
        MigrationOptions o;
        o.journalDirOverride = journalDir;
        o.policy = pol;
        o.settings = mock.ToBackend();
        o.minFreeBufferBytes = 1024;
        o.allowSameVolumeForTest = true;
        o.allowSystemDriveTargetForTest = true;
        return o;
    };

    // Case 1: Preflight blocks low space, non-empty target, overlap, hardlink, ADS, locked file
    {
        std::wstring src = JoinPath(sandbox, L"c1_src");
        std::wstring dst = JoinPath(sandbox, L"c1_dst");
        std::wstring nonEmpty = JoinPath(sandbox, L"c1_nonempty");
        std::wstring jdir = JoinPath(sandbox, L"c1_journals");
        EnsureDirectoryRecursiveSafe(src, err);
        EnsureDirectoryRecursiveSafe(dst, err);
        EnsureDirectoryRecursiveSafe(nonEmpty, err);
        if (!WriteTestFileText(JoinPath(src, L"a.txt"), "hello-migration-world") ||
            !WriteTestFileText(JoinPath(nonEmpty, L"keep.txt"), "busy")) {
            return Fail("Case 1: setup file write failed");
        }

        ProtectionPolicy emptyPol;
        MockSettings mock;
        mock.currentPath = src;
        mock.state = {false, false, L""};

        // 1a: Low space
        MigrationOptions lowOpts = makeOptions(jdir, mock, &emptyPol);
        lowOpts.hasTargetFreeBytesOverride = true;
        lowOpts.targetFreeBytesOverride = 512;
        MigrationEngine lowEng(lowOpts);
        auto lowPlan = lowEng.BuildPlan(MigrationTargetKind::PipCache, dst, cancel, src);
        if (lowPlan.ok || lowPlan.blockers.empty()) {
            return Fail("Case 1a: low space target was not rejected");
        }

        // 1b: Non-empty target
        MigrationEngine eng(makeOptions(jdir, mock, &emptyPol));
        auto nePlan = eng.BuildPlan(MigrationTargetKind::PipCache, nonEmpty, cancel, src);
        if (nePlan.ok) return Fail("Case 1b: non-empty target was not rejected");

        // 1c: Overlap target inside source
        auto ovPlan = eng.BuildPlan(MigrationTargetKind::PipCache, JoinPath(src, L"sub"), cancel, src);
        if (ovPlan.ok) return Fail("Case 1c: overlapping target was not rejected");

        // 1d: Hardlink blocked
        std::wstring hlPath = JoinPath(src, L"a_hardlink.txt");
        if (CreateHardLinkW(ToLongPath(hlPath).c_str(), ToLongPath(JoinPath(src, L"a.txt")).c_str(), nullptr)) {
            auto hlPlan = eng.BuildPlan(MigrationTargetKind::PipCache, dst, cancel, src);
            DeleteFileW(ToLongPath(hlPath).c_str());
            if (hlPlan.ok || hlPlan.skippedHardlink == 0) {
                return Fail("Case 1d: hardlink in source was not rejected");
            }
        }

        // 1e: ADS blocked (if NTFS supports it)
        std::wstring adsPath = JoinPath(src, L"a.txt:hiddenstream");
        HANDLE hAds = CreateFileW(ToLongPath(adsPath).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hAds != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(hAds, "ads", 3, &w, nullptr);
            CloseHandle(hAds);
            auto adsPlan = eng.BuildPlan(MigrationTargetKind::PipCache, dst, cancel, src);
            DeleteFileW(ToLongPath(adsPath).c_str());
            if (adsPlan.ok || adsPlan.skippedStreams == 0) {
                return Fail("Case 1e: alternate data stream was not rejected");
            }
        }

        // 1f: Locked file blocked
        HANDLE hLock = CreateFileW(ToLongPath(JoinPath(src, L"a.txt")).c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                                   nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hLock != INVALID_HANDLE_VALUE) {
            auto lockPlan = eng.BuildPlan(MigrationTargetKind::PipCache, dst, cancel, src);
            CloseHandle(hLock);
            if (lockPlan.ok || lockPlan.skippedLocked == 0) {
                return Fail("Case 1f: locked file was not rejected");
            }
        }
    }

    // Case 2: Full happy path + ProtectionPolicy block + unconfirmed block + journal tamper detection
    {
        std::wstring src = JoinPath(sandbox, L"c2_src");
        std::wstring dst = JoinPath(sandbox, L"c2_dst");
        std::wstring jdir = JoinPath(sandbox, L"c2_journals");
        EnsureDirectoryRecursiveSafe(src, err);
        if (!WriteTestFileText(JoinPath(src, L"sub\\one.bin"), "alpha-123456") ||
            !WriteTestFileText(JoinPath(src, L"two.txt"), "beta-abcdef")) {
            return Fail("Case 2: setup failed");
        }

        ProtectionPolicy emptyPol;
        MockSettings mock;
        mock.currentPath = src;
        mock.state = {false, false, L""};

        MigrationEngine eng(makeOptions(jdir, mock, &emptyPol));
        auto plan = eng.BuildPlan(MigrationTargetKind::NpmCache, dst, cancel, src);
        if (!plan.ok || plan.totalFiles != 2) {
            return Fail("Case 2: BuildPlan failed: " + WideToUtf8(plan.error));
        }

        auto execRes = eng.ExecuteMigration(plan, cancel);
        if (!execRes.ok || execRes.phase != MigrationPhase::Switched || !execRes.restartRequired) {
            return Fail("Case 2: ExecuteMigration failed: " + WideToUtf8(execRes.message));
        }
        if (CanonicalKey(mock.currentPath) != CanonicalKey(dst)) {
            return Fail("Case 2: settings did not switch to destination");
        }
        // Originals must still exist!
        if (!PathExistsRaw(JoinPath(src, L"two.txt")) || !PathExistsRaw(JoinPath(dst, L"two.txt"))) {
            return Fail("Case 2: originals were not retained before confirmed cleanup");
        }

        std::vector<std::wstring> loadErrs;
        auto pending = eng.LoadPendingJournals(&loadErrs);
        if (pending.size() != 1 || !loadErrs.empty()) {
            return Fail("Case 2: expected 1 valid pending journal");
        }
        std::wstring jid = pending[0].journalId;

        // Restart resume verification
        auto resVerify = eng.ResumeVerification(jid, cancel);
        if (!resVerify.ok || resVerify.phase != MigrationPhase::Switched) {
            return Fail("Case 2: ResumeVerification failed: " + WideToUtf8(resVerify.message));
        }

        // Unconfirmed cleanup must reject
        auto unconf = eng.CleanupOriginals(jid, false, cancel);
        if (unconf.ok || !PathExistsRaw(JoinPath(src, L"two.txt"))) {
            return Fail("Case 2: unconfirmed cleanup was not rejected");
        }

        // ProtectionPolicy blocks cleanup
        ProtectionPolicy blockPol;
        blockPol.entries.push_back({ProtectKind::File, JoinPath(src, L"two.txt"), L"", true});
        MigrationEngine blockEng(makeOptions(jdir, mock, &blockPol));
        auto blockedClean = blockEng.CleanupOriginals(jid, true, cancel);
        if (blockedClean.ok || !blockedClean.hasConflict || !PathExistsRaw(JoinPath(src, L"two.txt"))) {
            return Fail("Case 2: ProtectionPolicy did not block cleanup");
        }

        // Reset journal back to Switched via ResumeVerification, then test confirmed cleanup
        auto reVerify = eng.ResumeVerification(jid, cancel);
        if (!reVerify.ok || reVerify.phase != MigrationPhase::Switched) {
            return Fail("Case 2: re-verification after policy block failed");
        }

        // Tamper test on a copy of the journal file
        std::wstring jFile = JoinPath(jdir, jid + L".json");
        std::string origJson;
        if (!ReadTestFileText(jFile, origJson)) return Fail("Case 2: cannot read journal");
        std::string tampered = origJson;
        size_t pos = tampered.find("two.txt");
        if (pos == std::string::npos) return Fail("Case 2: journal missing expected filename");
        tampered.replace(pos, 7, "BAD.txt");
        if (!WriteTestFileText(jFile, tampered)) return Fail("Case 2: cannot write tampered journal");
        std::vector<std::wstring> tamperErrs;
        auto tamperedPending = eng.LoadPendingJournals(&tamperErrs);
        if (!tamperedPending.empty() || tamperErrs.empty()) {
            return Fail("Case 2: tampered journal was NOT rejected");
        }
        // Restore original valid journal
        if (!WriteTestFileText(jFile, origJson)) return Fail("Case 2: cannot restore journal");

        // Confirmed cleanup succeeds
        auto cleanRes = eng.CleanupOriginals(jid, true, cancel);
        if (!cleanRes.ok || cleanRes.phase != MigrationPhase::Completed) {
            return Fail("Case 2: confirmed cleanup failed: " + WideToUtf8(cleanRes.message));
        }
        if (PathExistsRaw(JoinPath(src, L"two.txt")) || !PathExistsRaw(JoinPath(dst, L"two.txt"))) {
            return Fail("Case 2: post-cleanup file state invalid");
        }
        if (!eng.LoadPendingJournals(nullptr).empty()) {
            return Fail("Case 2: completed journal still listed as pending");
        }
    }

    // Case 3: Switch failure & validate failure rollback
    {
        std::wstring src = JoinPath(sandbox, L"c3_src");
        std::wstring dst = JoinPath(sandbox, L"c3_dst");
        std::wstring jdir = JoinPath(sandbox, L"c3_journals");
        EnsureDirectoryRecursiveSafe(src, err);
        WriteTestFileText(JoinPath(src, L"data.txt"), "keep-me");

        ProtectionPolicy emptyPol;
        MockSettings mock;
        mock.currentPath = src;
        mock.state = {true, false, src};
        mock.failValidate = true;

        MigrationEngine eng(makeOptions(jdir, mock, &emptyPol));
        auto plan = eng.BuildPlan(MigrationTargetKind::Downloads, dst, cancel, src);
        if (!plan.ok) return Fail("Case 3: BuildPlan failed");
        auto execRes = eng.ExecuteMigration(plan, cancel);
        if (execRes.ok || mock.restoreCalls == 0 || CanonicalKey(mock.currentPath) != CanonicalKey(src)) {
            return Fail("Case 3: validate failure did not restore original settings");
        }
        if (!PathExistsRaw(JoinPath(src, L"data.txt"))) {
            return Fail("Case 3: original file lost on switch failure");
        }
    }

    // Case 4: Rollback before cleanup copies back new + dest-modified files, never wipes target
    {
        std::wstring src = JoinPath(sandbox, L"c4_src");
        std::wstring dst = JoinPath(sandbox, L"c4_dst");
        std::wstring jdir = JoinPath(sandbox, L"c4_journals");
        EnsureDirectoryRecursiveSafe(src, err);
        WriteTestFileText(JoinPath(src, L"keep.txt"), "original-v1");

        ProtectionPolicy emptyPol;
        MockSettings mock;
        mock.currentPath = src;
        mock.state = {false, false, L""};

        MigrationEngine eng(makeOptions(jdir, mock, &emptyPol));
        auto plan = eng.BuildPlan(MigrationTargetKind::PipCache, dst, cancel, src);
        if (!plan.ok) return Fail("Case 4: BuildPlan failed");
        auto execRes = eng.ExecuteMigration(plan, cancel);
        if (!execRes.ok) return Fail("Case 4: ExecuteMigration failed");

        auto pending = eng.LoadPendingJournals(nullptr);
        if (pending.size() != 1) return Fail("Case 4: missing journal");
        std::wstring jid = pending[0].journalId;

        // Modify file in destination only + add a brand new file in destination
        WriteTestFileText(JoinPath(dst, L"keep.txt"), "dest-edited-v2");
        WriteTestFileText(JoinPath(dst, L"new_after_switch.txt"), "brand-new");

        auto rbRes = eng.Rollback(jid, cancel);
        if (!rbRes.ok || rbRes.phase != MigrationPhase::RolledBack) {
            return Fail("Case 4: Rollback failed: " + WideToUtf8(rbRes.message));
        }
        std::string keepContent, newContent;
        if (!ReadTestFileText(JoinPath(src, L"keep.txt"), keepContent) || keepContent != "dest-edited-v2") {
            return Fail("Case 4: dest-only edit was not copied back safely");
        }
        if (!ReadTestFileText(JoinPath(src, L"new_after_switch.txt"), newContent) || newContent != "brand-new") {
            return Fail("Case 4: new file from destination was not copied back");
        }
        if (!PathExistsRaw(JoinPath(dst, L"new_after_switch.txt"))) {
            return Fail("Case 4: Rollback blindly deleted destination files");
        }
        if (mock.restoreCalls == 0 || CanonicalKey(mock.currentPath) != CanonicalKey(src)) {
            return Fail("Case 4: settings were not restored on rollback");
        }
    }

    // Case 5: Rollback stops on true conflict (both source and destination modified differently)
    {
        std::wstring src = JoinPath(sandbox, L"c5_src");
        std::wstring dst = JoinPath(sandbox, L"c5_dst");
        std::wstring jdir = JoinPath(sandbox, L"c5_journals");
        EnsureDirectoryRecursiveSafe(src, err);
        WriteTestFileText(JoinPath(src, L"both.txt"), "v1");

        ProtectionPolicy emptyPol;
        MockSettings mock;
        mock.currentPath = src;
        mock.state = {false, false, L""};

        MigrationEngine eng(makeOptions(jdir, mock, &emptyPol));
        auto plan = eng.BuildPlan(MigrationTargetKind::NpmCache, dst, cancel, src);
        auto execRes = eng.ExecuteMigration(plan, cancel);
        if (!plan.ok || !execRes.ok) return Fail("Case 5: setup migration failed");
        std::wstring jid = eng.LoadPendingJournals(nullptr)[0].journalId;

        WriteTestFileText(JoinPath(src, L"both.txt"), "src-v2");
        WriteTestFileText(JoinPath(dst, L"both.txt"), "dst-v2");

        auto rbRes = eng.Rollback(jid, cancel);
        if (rbRes.ok || !rbRes.hasConflict || rbRes.phase != MigrationPhase::Conflict) {
            return Fail("Case 5: Rollback did not stop on source/dest conflict");
        }
        std::string sText, dText;
        ReadTestFileText(JoinPath(src, L"both.txt"), sText);
        ReadTestFileText(JoinPath(dst, L"both.txt"), dText);
        if (sText != "src-v2" || dText != "dst-v2") {
            return Fail("Case 5: conflicting files were overwritten");
        }
        // ResumeVerification must also detect divergence
        auto rvRes = eng.ResumeVerification(jid, cancel);
        if (rvRes.ok || !rvRes.hasConflict) {
            return Fail("Case 5: ResumeVerification did not detect divergence");
        }
        // Cleanup must also block when source has conflict/unknown files
        auto clRes = eng.CleanupOriginals(jid, true, cancel);
        if (clRes.ok || !PathExistsRaw(JoinPath(src, L"both.txt"))) {
            return Fail("Case 5: CleanupOriginals did not block conflicted journal");
        }
    }

    // Case 6: Pre-cancelled execution changes nothing
    {
        std::wstring src = JoinPath(sandbox, L"c6_src");
        std::wstring dst = JoinPath(sandbox, L"c6_dst");
        std::wstring jdir = JoinPath(sandbox, L"c6_journals");
        EnsureDirectoryRecursiveSafe(src, err);
        WriteTestFileText(JoinPath(src, L"x.txt"), "x");

        ProtectionPolicy emptyPol;
        MockSettings mock;
        mock.currentPath = src;
        mock.state = {false, false, L""};

        MigrationEngine eng(makeOptions(jdir, mock, &emptyPol));
        std::atomic<bool> notCancelled{false};
        auto plan = eng.BuildPlan(MigrationTargetKind::PipCache, dst, notCancelled, src);
        if (!plan.ok) return Fail("Case 6: BuildPlan failed");
        std::atomic<bool> preCancel{true};
        auto execRes = eng.ExecuteMigration(plan, preCancel);
        if (!execRes.cancelled || mock.setCalls != 0 || PathExistsRaw(dst)) {
            return Fail("Case 6: pre-cancelled execution made unexpected changes");
        }
    }

    return true;
}

