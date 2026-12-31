MigrationResult MigrationEngine::ExecuteMigration(
    const MigrationPlan& plan,
    std::atomic<bool>& cancelFlag,
    MigrationProgressCallback onProgress) {
    MigrationResult res;
    res.phase = MigrationPhase::Failed;
    res.restartRequired = plan.restartRequired;
    res.restartNote = plan.restartNote;

    if (!plan.ok) {
        res.message = plan.error.empty() ? sysclean::i18n::Text(L"迁移计划预检未通过，已拒绝执行") : plan.error;
        return res;
    }
    if (cancelFlag.load(std::memory_order_relaxed)) {
        res.cancelled = true;
        res.phase = MigrationPhase::Cancelled;
        res.message = sysclean::i18n::Text(L"迁移已在开始前取消");
        return res;
    }

    std::wstring userSid = GetCurrentUserSidString();
    if (userSid.empty()) {
        res.message = sysclean::i18n::Text(L"无法获取当前用户 SID，已安全中止");
        return res;
    }

    // Re-verify ProtectionPolicy and kind-specific policy/conflict checks right before execution
    ProtectionPolicy localPol;
    const ProtectionPolicy* pol = nullptr;
    std::wstring err;
    if (!LoadEffectivePolicy(options_, localPol, pol, err)) {
        res.message = err;
        return res;
    }
    if (pol->Blocks(plan.sourcePath, true)) {
        res.hasConflict = true;
        res.phase = MigrationPhase::Conflict;
        res.message = sysclean::i18n::Text(L"源目录受 ProtectionPolicy 保护，已阻止迁移：") + plan.sourcePath;
        return res;
    }
    if (pol->Blocks(plan.targetPath, true)) {
        res.hasConflict = true;
        res.phase = MigrationPhase::Conflict;
        res.message = sysclean::i18n::Text(L"目标目录受 ProtectionPolicy 保护，已阻止迁移：") + plan.targetPath;
        return res;
    }
    std::wstring conflictErr;
    if (!CheckKindPolicyAndConflicts(plan.kind, conflictErr)) {
        res.hasConflict = true;
        res.phase = MigrationPhase::Conflict;
        res.message = conflictErr;
        return res;
    }

    // Re-validate source identity and target emptiness right before execution
    uint32_t srcVolSerialNow = 0;
    uint64_t srcRootIdNow = 0;
    std::wstring srcFinalNow;
    if (!GetDirectoryIdentity(plan.sourcePath, srcVolSerialNow, srcRootIdNow, srcFinalNow, err) ||
        srcVolSerialNow != plan.sourceVolumeSerial || srcRootIdNow != plan.sourceRootFileId) {
        res.hasConflict = true;
        res.phase = MigrationPhase::Conflict;
        res.message = err.empty() ? sysclean::i18n::Text(L"源目录在预检后发生变更，已安全中止") : err;
        return res;
    }

    MigrationVolumeInfo srcVolNow, dstVolNow;
    uint32_t dummyVol = 0;
    uint64_t dummyId = 0;
    std::vector<std::wstring> blockers;
    if (!ValidateTargetPreflight(options_, plan.sourcePath, plan.targetPath, srcVolNow, dstVolNow,
                                 dummyVol, dummyId, blockers)) {
        res.hasConflict = true;
        res.phase = MigrationPhase::Conflict;
        res.message = blockers.empty() ? sysclean::i18n::Text(L"目标目录复检未通过") : blockers[0];
        res.details = std::move(blockers);
        return res;
    }
    uint64_t freeNow = options_.hasTargetFreeBytesOverride ? options_.targetFreeBytesOverride : dstVolNow.freeBytes;
    if (freeNow < plan.requiredFreeBytes) {
        res.message = sysclean::i18n::Text(L"目标磁盘可用空间已不足：") + FormatBytes(freeNow) + L" < " + FormatBytes(plan.requiredFreeBytes);
        return res;
    }

    // Create target directory and lock in its volume/file identity
    if (!EnsureDirectoryRecursiveSafe(plan.targetPath, err)) {
        res.message = err;
        return res;
    }
    uint32_t dstVolSerial = 0;
    uint64_t dstRootFileId = 0;
    std::wstring dstFinal;
    if (!GetDirectoryIdentity(plan.targetPath, dstVolSerial, dstRootFileId, dstFinal, err)) {
        res.message = err;
        return res;
    }
    MigrationVolumeInfo dstCreatedVol;
    if (!QueryVolumeInfoForPath(plan.targetPath, dstCreatedVol)) {
        res.message = sysclean::i18n::Text(L"无法查询目标卷信息");
        return res;
    }

    MigrationJournal journal;
    journal.version = kJournalVersion;
    journal.journalId = GenerateJournalId();
    journal.userSid = userSid;
    journal.kind = plan.kind;
    journal.phase = MigrationPhase::Copying;
    journal.sourcePath = plan.sourcePath;
    journal.targetPath = plan.targetPath;
    journal.sourceVolumeGuid = plan.sourceVolumeGuid;
    journal.sourceVolumeSerial = plan.sourceVolumeSerial;
    journal.targetVolumeGuid = dstCreatedVol.volumeGuid;
    journal.targetVolumeSerial = dstVolSerial;
    journal.sourceRootFileId = plan.sourceRootFileId;
    journal.targetRootFileId = dstRootFileId;
    journal.envVarName = plan.envVarName;
    journal.previousSettingExisted = plan.previousSettingExisted;
    journal.previousSettingValue = plan.previousSettingValue;
    journal.previousSettingWasExpandSz = plan.previousSettingWasExpandSz;
    journal.settingsSwitched = false;
    journal.restartRequired = plan.restartRequired;
    journal.restartNote = plan.restartNote;
    journal.totalBytes = plan.totalBytes;
    journal.totalFiles = plan.files.size();
    journal.createdUnix = NowUnixSeconds();
    journal.files = plan.files;

    if (!SaveJournalAtomic(options_, journal, res.journalPath, err)) {
        res.message = sysclean::i18n::Text(L"无法持久化迁移日志，已中止：") + err;
        return res;
    }

    // Copy phase
    uint64_t bytesDone = 0;
    size_t filesDone = 0;
    for (size_t i = 0; i < journal.files.size(); ++i) {
        auto& rec = journal.files[i];
        if (cancelFlag.load(std::memory_order_relaxed)) {
            journal.phase = MigrationPhase::Cancelled;
            journal.lastError = sysclean::i18n::Text(L"用户在复制阶段取消迁移");
            std::wstring saveErr;
            bool saved = SaveJournalAtomic(options_, journal, res.journalPath, saveErr);
            res.cancelled = true;
            res.phase = MigrationPhase::Cancelled;
            res.message = sysclean::i18n::Text(L"迁移已取消，原目录和配置未做任何更改");
            if (!saved) res.details.push_back(sysclean::i18n::Text(L"保存取消状态日志失败：") + saveErr);
            return res;
        }
        EmitProgress(onProgress, MigrationPhase::Copying, sysclean::i18n::Text(L"正在复制到目标盘"),
                     rec.relPath, bytesDone, journal.totalBytes, filesDone, journal.totalFiles);

        std::wstring srcFull = JoinPath(journal.sourcePath, rec.relPath);
        std::wstring dstFull = JoinPath(journal.targetPath, rec.relPath);
        bool cancelled = false;
        std::string sha;
        uint32_t dVol = 0;
        uint64_t dId = 0;
        uint64_t fileBytesSoFar = 0;
        if (!CopyFileWithSha256(
                srcFull, dstFull, L".sysclean_part", true, rec, cancelFlag,
                [&](uint64_t delta) {
                    fileBytesSoFar += delta;
                    EmitProgress(onProgress, MigrationPhase::Copying, sysclean::i18n::Text(L"正在复制到目标盘"),
                                 rec.relPath, bytesDone + fileBytesSoFar, journal.totalBytes, filesDone, journal.totalFiles);
                },
                sha, dVol, dId, cancelled, err)) {
            journal.lastError = err;
            journal.phase = cancelled ? MigrationPhase::Cancelled : MigrationPhase::Failed;
            std::wstring saveErr;
            bool saved = SaveJournalAtomic(options_, journal, res.journalPath, saveErr);
            res.cancelled = cancelled;
            res.phase = journal.phase;
            res.message = journal.lastError;
            if (!saved) res.details.push_back(sysclean::i18n::Text(L"保存失败状态日志失败：") + saveErr);
            return res;
        }
        rec.sha256Hex = sha;
        rec.dstVolumeSerial = dVol;
        rec.dstFileId = dId;
        rec.copied = true;
        bytesDone += rec.sizeBytes;
        ++filesDone;
        res.bytesProcessed = bytesDone;
        res.filesProcessed = filesDone;

        if ((i + 1) % 64 == 0) {
            std::wstring saveErr;
            if (!SaveJournalAtomic(options_, journal, res.journalPath, saveErr)) {
                res.phase = MigrationPhase::Failed;
                res.message = sysclean::i18n::Text(L"持久化迁移进度日志失败，已中止：") + saveErr;
                return res;
            }
        }
    }

    // Verify phase
    journal.phase = MigrationPhase::Verifying;
    if (!SaveJournalAtomic(options_, journal, res.journalPath, err)) {
        res.message = sysclean::i18n::Text(L"更新校验阶段日志失败：") + err;
        return res;
    }

    bool cancelled = false;
    bool hasConflict = false;
    if (!VerifyJournalTrees(journal, cancelFlag, onProgress, cancelled, hasConflict, err)) {
        journal.lastError = err;
        journal.phase = cancelled ? MigrationPhase::Cancelled : (hasConflict ? MigrationPhase::Conflict : MigrationPhase::Failed);
        std::wstring saveErr;
        bool saved = SaveJournalAtomic(options_, journal, res.journalPath, saveErr);
        res.cancelled = cancelled;
        res.hasConflict = hasConflict;
        res.phase = journal.phase;
        res.message = err;
        if (!saved) res.details.push_back(sysclean::i18n::Text(L"保存校验状态日志失败：") + saveErr);
        return res;
    }

    // Switch settings phase
    journal.phase = MigrationPhase::Switching;
    if (!SaveJournalAtomic(options_, journal, res.journalPath, err)) {
        res.message = sysclean::i18n::Text(L"更新切换阶段日志失败：") + err;
        return res;
    }

    auto backend = ResolveBackend(options_);
    MigrationSettingState prevState;
    prevState.exists = journal.previousSettingExisted;
    prevState.value = journal.previousSettingValue;
    prevState.isExpandSz = journal.previousSettingWasExpandSz;

    EmitProgress(onProgress, MigrationPhase::Switching, sysclean::i18n::Text(L"正在切换用户配置并校验"),
                 journal.targetPath, journal.totalBytes, journal.totalBytes, journal.totalFiles, journal.totalFiles);

    std::wstring switchErr;
    if (!backend.setPath(journal.kind, journal.targetPath, prevState, switchErr)) {
        std::wstring restoreErr;
        bool restored = backend.restore(journal.kind, prevState, journal.sourcePath, restoreErr);
        journal.phase = restored ? MigrationPhase::Failed : MigrationPhase::Conflict;
        journal.lastError = switchErr.empty() ? sysclean::i18n::Text(L"切换配置失败") : switchErr;
        if (!restored) journal.lastError += sysclean::i18n::Text(L"；且尝试恢复原配置失败：") + restoreErr;
        std::wstring saveErr;
        bool saved = SaveJournalAtomic(options_, journal, res.journalPath, saveErr);
        res.hasConflict = !restored || !saved;
        res.phase = journal.phase;
        res.message = journal.lastError;
        if (!saved) res.details.push_back(sysclean::i18n::Text(L"保存失败状态日志失败：") + saveErr);
        return res;
    }

    std::wstring validateErr;
    if (!backend.validate(journal.kind, journal.targetPath, validateErr)) {
        std::wstring restoreErr;
        bool restored = backend.restore(journal.kind, prevState, journal.sourcePath, restoreErr);
        journal.phase = restored ? MigrationPhase::Failed : MigrationPhase::Conflict;
        journal.lastError = validateErr.empty() ? sysclean::i18n::Text(L"切换后配置校验失败，已回退原配置") : validateErr;
        if (!restored) journal.lastError += sysclean::i18n::Text(L"；且恢复原配置失败：") + restoreErr;
        std::wstring saveErr;
        bool saved = SaveJournalAtomic(options_, journal, res.journalPath, saveErr);
        res.hasConflict = !restored || !saved;
        res.phase = journal.phase;
        res.message = journal.lastError;
        if (!saved) res.details.push_back(sysclean::i18n::Text(L"保存失败状态日志失败：") + saveErr);
        return res;
    }

    journal.settingsSwitched = true;
    journal.phase = MigrationPhase::Switched;
    journal.lastError.clear();
    if (!SaveJournalAtomic(options_, journal, res.journalPath, err)) {
        res.hasConflict = true;
        res.phase = MigrationPhase::Conflict;
        res.message = sysclean::i18n::Text(L"配置已切换，但写入最终日志失败：") + err;
        return res;
    }

    res.ok = true;
    res.phase = MigrationPhase::Switched;
    res.bytesProcessed = journal.totalBytes;
    res.filesProcessed = journal.totalFiles;
    res.message = sysclean::i18n::Text(L"迁移复制、SHA-256 校验与配置切换已全部成功。原目录已安全保留，请在确认新位置正常后执行单独的确认清理。");
    return res;
}

std::vector<MigrationJournal> MigrationEngine::LoadPendingJournals(std::vector<std::wstring>* outErrors) const {
    std::vector<MigrationJournal> out;
    std::wstring dir = JournalDirForOptions(options_);
    if (!IsDirectoryRaw(dir)) return out;

    std::wstring search = JoinPath(ToLongPath(dir), L"*.json");
    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, 0));
    if (!fg.valid()) return out;

    do {
        if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        std::wstring name = wfd.cFileName;
        if (!EndsWithI(name, L".json")) continue;
        std::wstring full = JoinPath(dir, name);
        MigrationJournal j;
        std::wstring err;
        if (!LoadJournalFromFile(full, j, err)) {
            if (outErrors) outErrors->push_back(name + L"：" + err);
            continue;
        }
        if (j.phase != MigrationPhase::Completed && j.phase != MigrationPhase::RolledBack) {
            out.push_back(std::move(j));
        }
    } while (FindNextFileW(fg, &wfd));

    std::sort(out.begin(), out.end(), [](const MigrationJournal& a, const MigrationJournal& b) {
        return a.updatedUnix > b.updatedUnix;
    });
    return out;
}

bool MigrationEngine::LoadJournalById(const std::wstring& journalId, MigrationJournal& outJournal, std::wstring& outError) const {
    if (!IsSafeJournalId(journalId)) {
        outError = sysclean::i18n::Text(L"非法的迁移日志 ID");
        return false;
    }
    std::wstring path = JournalFilePath(options_, journalId);
    if (!LoadJournalFromFile(path, outJournal, outError)) return false;
    if (!EqualsI(outJournal.journalId, journalId)) {
        outError = sysclean::i18n::Text(L"日志文件名与内部 ID 不一致，已拒绝");
        return false;
    }
    return true;
}

MigrationResult MigrationEngine::ResumeVerification(
    const std::wstring& journalId,
    std::atomic<bool>& cancelFlag,
    MigrationProgressCallback onProgress) {
    MigrationResult res;
    res.phase = MigrationPhase::Failed;
    MigrationJournal journal;
    std::wstring err;
    if (!LoadJournalById(journalId, journal, err)) {
        res.message = err;
        return res;
    }
    res.journalPath = JournalFilePath(options_, journal.journalId);
    res.restartRequired = journal.restartRequired;
    res.restartNote = journal.restartNote;

    if (journal.phase == MigrationPhase::Completed || journal.phase == MigrationPhase::RolledBack) {
        res.phase = journal.phase;
        res.ok = true;
        res.message = sysclean::i18n::Text(L"该迁移任务已结束：") + PhaseDisplayName(journal.phase);
        return res;
    }

    bool cancelled = false;
    bool hasConflict = false;
    if (!VerifyJournalTrees(journal, cancelFlag, onProgress, cancelled, hasConflict, err)) {
        journal.lastError = err;
        if (!cancelled && hasConflict) journal.phase = MigrationPhase::Conflict;
        std::wstring saveErr;
        bool saved = SaveJournalAtomic(options_, journal, res.journalPath, saveErr);
        res.cancelled = cancelled;
        res.hasConflict = hasConflict;
        res.phase = journal.phase;
        res.message = err;
        if (!saved) res.details.push_back(sysclean::i18n::Text(L"保存校验状态日志失败：") + saveErr);
        return res;
    }

    auto backend = ResolveBackend(options_);
    std::wstring valErr;
    bool matchesTarget = backend.validate(journal.kind, journal.targetPath, valErr);
    if (matchesTarget) {
        journal.settingsSwitched = true;
        journal.phase = MigrationPhase::Switched;
        journal.lastError.clear();
        if (!SaveJournalAtomic(options_, journal, res.journalPath, err)) {
            res.hasConflict = true;
            res.phase = MigrationPhase::Conflict;
            res.message = sysclean::i18n::Text(L"校验通过，但保存恢复状态日志失败：") + err;
            return res;
        }
        res.ok = true;
        res.phase = MigrationPhase::Switched;
        res.bytesProcessed = journal.totalBytes;
        res.filesProcessed = journal.totalFiles;
        res.message = sysclean::i18n::Text(L"恢复校验通过：源与目标 SHA-256 完全一致，配置已指向新目录，等待确认清理原目录。");
        return res;
    }

    std::wstring srcValErr;
    bool matchesSource = backend.validate(journal.kind, journal.sourcePath, srcValErr);
    if (matchesSource) {
        journal.settingsSwitched = false;
        journal.phase = MigrationPhase::Verifying;
        journal.lastError.clear();
        if (!SaveJournalAtomic(options_, journal, res.journalPath, err)) {
            res.hasConflict = true;
            res.phase = MigrationPhase::Conflict;
            res.message = sysclean::i18n::Text(L"校验通过，但保存恢复状态日志失败：") + err;
            return res;
        }
        res.ok = true;
        res.phase = MigrationPhase::Verifying;
        res.bytesProcessed = journal.totalBytes;
        res.filesProcessed = journal.totalFiles;
        res.message = sysclean::i18n::Text(L"文件校验通过，但配置仍指向原目录；您可安全回滚或重新执行迁移。");
        return res;
    }

    journal.phase = MigrationPhase::Conflict;
    journal.lastError = sysclean::i18n::Text(L"文件校验通过，但当前配置既不指向源目录也不指向目标目录：") + valErr;
    std::wstring saveErr;
    bool saved = SaveJournalAtomic(options_, journal, res.journalPath, saveErr);
    res.hasConflict = true;
    res.phase = MigrationPhase::Conflict;
    res.message = journal.lastError;
    if (!saved) res.details.push_back(sysclean::i18n::Text(L"保存冲突状态日志失败：") + saveErr);
    return res;
}

