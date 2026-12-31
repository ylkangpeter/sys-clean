MigrationResult MigrationEngine::CleanupOriginals(
    const std::wstring& journalId,
    bool userConfirmed,
    std::atomic<bool>& cancelFlag,
    MigrationProgressCallback onProgress) {
    MigrationResult res;
    res.phase = MigrationPhase::Failed;
    if (!userConfirmed) {
        res.message = sysclean::i18n::Text(L"清理原目录必须经用户二次明确确认");
        return res;
    }

    MigrationJournal journal;
    std::wstring err;
    if (!LoadJournalById(journalId, journal, err)) {
        res.message = err;
        return res;
    }
    res.journalPath = JournalFilePath(options_, journal.journalId);
    if (journal.phase != MigrationPhase::Switched || !journal.settingsSwitched) {
        res.message = sysclean::i18n::Text(L"当前状态不允许清理原目录（必须为已切换且校验通过）：") + PhaseDisplayName(journal.phase);
        res.phase = journal.phase;
        return res;
    }

    auto backend = ResolveBackend(options_);
    if (!backend.validate(journal.kind, journal.targetPath, err)) {
        journal.phase = MigrationPhase::Conflict;
        journal.lastError = sysclean::i18n::Text(L"清理前配置复检失败：") + err;
        std::wstring saveErr;
        bool saved = SaveJournalAtomic(options_, journal, res.journalPath, saveErr);
        res.hasConflict = true;
        res.phase = MigrationPhase::Conflict;
        res.message = journal.lastError;
        if (!saved) res.details.push_back(sysclean::i18n::Text(L"保存冲突状态日志失败：") + saveErr);
        return res;
    }

    ProtectionPolicy localPol;
    const ProtectionPolicy* pol = nullptr;
    if (!LoadEffectivePolicy(options_, localPol, pol, err)) {
        res.message = err;
        return res;
    }
    if (pol->Blocks(journal.sourcePath, true)) {
        journal.phase = MigrationPhase::Conflict;
        journal.lastError = sysclean::i18n::Text(L"源目录受 ProtectionPolicy 保护，已阻止清理：") + journal.sourcePath;
        std::wstring saveErr;
        bool saved = SaveJournalAtomic(options_, journal, res.journalPath, saveErr);
        res.hasConflict = true;
        res.phase = MigrationPhase::Conflict;
        res.message = journal.lastError;
        if (!saved) res.details.push_back(sysclean::i18n::Text(L"保存冲突状态日志失败：") + saveErr);
        return res;
    }

    // Validate root identities
    uint32_t srcVol = 0, dstVol = 0;
    uint64_t srcId = 0, dstId = 0;
    std::wstring srcFinal, dstFinal;
    if (!GetDirectoryIdentity(journal.sourcePath, srcVol, srcId, srcFinal, err) ||
        srcVol != journal.sourceVolumeSerial || srcId != journal.sourceRootFileId ||
        !GetDirectoryIdentity(journal.targetPath, dstVol, dstId, dstFinal, err) ||
        dstVol != journal.targetVolumeSerial || dstId != journal.targetRootFileId) {
        journal.phase = MigrationPhase::Conflict;
        journal.lastError = err.empty() ? sysclean::i18n::Text(L"源或目标目录身份已变更，已阻止清理") : err;
        std::wstring saveErr;
        bool saved = SaveJournalAtomic(options_, journal, res.journalPath, saveErr);
        res.hasConflict = true;
        res.phase = MigrationPhase::Conflict;
        res.message = journal.lastError;
        if (!saved) res.details.push_back(sysclean::i18n::Text(L"保存冲突状态日志失败：") + saveErr);
        return res;
    }

    // Pass 1: Strict all-or-nothing pre-check before deleting ANY file
    std::vector<MigrationFileRecord> srcFiles, dstFiles;
    TreeScanCounters c1, c2;
    std::vector<std::wstring> blockers;
    bool cancelled = false;
    if (!EnumerateTreeStrict(journal.sourcePath, cancelFlag, srcFiles, c1, blockers, cancelled) ||
        !EnumerateTreeStrict(journal.targetPath, cancelFlag, dstFiles, c2, blockers, cancelled)) {
        if (cancelled) {
            res.cancelled = true;
            res.phase = MigrationPhase::Switched;
            res.message = sysclean::i18n::Text(L"清理预检已取消，未删除任何原文件");
            return res;
        }
        journal.phase = MigrationPhase::Conflict;
        journal.lastError = blockers.empty() ? sysclean::i18n::Text(L"清理前目录扫描失败") : blockers[0];
        std::wstring saveErr;
        bool saved = SaveJournalAtomic(options_, journal, res.journalPath, saveErr);
        res.hasConflict = true;
        res.phase = MigrationPhase::Conflict;
        res.message = journal.lastError;
        res.details = std::move(blockers);
        if (!saved) res.details.push_back(sysclean::i18n::Text(L"保存冲突状态日志失败：") + saveErr);
        return res;
    }

    std::unordered_map<std::wstring, size_t> journalIdx;
    for (size_t i = 0; i < journal.files.size(); ++i) {
        journalIdx.emplace(CanonicalKey(journal.files[i].relPath), i);
    }
    for (const auto& sf : srcFiles) {
        if (journalIdx.count(CanonicalKey(sf.relPath)) == 0) {
            res.details.push_back(sysclean::i18n::Text(L"源目录出现新增未迁移文件：") + sf.relPath);
        }
    }

    std::unordered_set<std::wstring> dstKeys;
    for (const auto& df : dstFiles) dstKeys.insert(CanonicalKey(df.relPath));

    uint64_t bytesDone = 0;
    size_t filesDone = 0;
    for (const auto& rec : journal.files) {
        if (rec.cleaned) {
            ++filesDone;
            bytesDone += rec.sizeBytes;
            continue;
        }
        if (cancelFlag.load(std::memory_order_relaxed)) {
            res.cancelled = true;
            res.phase = MigrationPhase::Switched;
            res.message = sysclean::i18n::Text(L"清理复核已取消，未删除任何原文件");
            return res;
        }
        EmitProgress(onProgress, MigrationPhase::Switched, sysclean::i18n::Text(L"正在清理前二次复核"),
                     rec.relPath, bytesDone, journal.totalBytes, filesDone, journal.totalFiles);

        std::wstring srcFull = JoinPath(journal.sourcePath, rec.relPath);
        std::wstring dstFull = JoinPath(journal.targetPath, rec.relPath);
        if (pol->Blocks(srcFull, false)) {
            res.details.push_back(sysclean::i18n::Text(L"受 ProtectionPolicy 保护，阻止删除：") + rec.relPath);
            continue;
        }
        if (dstKeys.count(CanonicalKey(rec.relPath)) == 0) {
            res.details.push_back(sysclean::i18n::Text(L"目标目录已缺少对应文件，阻止删除原文件：") + rec.relPath);
            continue;
        }
        if (!PathExistsRaw(srcFull)) {
            res.details.push_back(sysclean::i18n::Text(L"源目录已缺少原文件，存在不一致：") + rec.relPath);
            continue;
        }

        std::string sHash, dHash;
        uint64_t sSize = 0, sMtime = 0, sId = 0, dSize = 0, dMtime = 0, dId = 0;
        uint32_t sVol = 0, dVol = 0;
        if (!ComputeFileSha256AndMeta(srcFull, cancelFlag, sHash, sSize, sMtime, sVol, sId, cancelled, err) ||
            sHash != rec.sha256Hex || sSize != rec.sizeBytes || sMtime != rec.lastWriteUnix ||
            sVol != rec.srcVolumeSerial || sId != rec.srcFileId) {
            if (cancelled) {
                res.cancelled = true;
                res.phase = MigrationPhase::Switched;
                res.message = sysclean::i18n::Text(L"清理复核已取消，未删除任何原文件");
                return res;
            }
            res.details.push_back(sysclean::i18n::Text(L"原文件已发生变化或被占用，阻止删除：") + rec.relPath);
            continue;
        }
        if (!ComputeFileSha256AndMeta(dstFull, cancelFlag, dHash, dSize, dMtime, dVol, dId, cancelled, err) ||
            dHash != rec.sha256Hex || dSize != rec.sizeBytes) {
            if (cancelled) {
                res.cancelled = true;
                res.phase = MigrationPhase::Switched;
                res.message = sysclean::i18n::Text(L"清理复核已取消，未删除任何原文件");
                return res;
            }
            res.details.push_back(sysclean::i18n::Text(L"目标文件已发生变化或校验失败，阻止删除原文件：") + rec.relPath);
            continue;
        }
        bytesDone += rec.sizeBytes;
        ++filesDone;
    }

    if (!res.details.empty()) {
        journal.phase = MigrationPhase::Conflict;
        journal.lastError = res.details[0];
        std::wstring saveErr;
        bool saved = SaveJournalAtomic(options_, journal, res.journalPath, saveErr);
        res.hasConflict = true;
        res.conflicts = res.details.size();
        res.phase = MigrationPhase::Conflict;
        res.message = sysclean::i18n::Text(L"清理前复核发现 ") + std::to_wstring(res.conflicts) + sysclean::i18n::Text(L" 处冲突，已安全中止，未删除任何原文件。");
        if (!saved) res.details.push_back(sysclean::i18n::Text(L"保存冲突状态日志失败：") + saveErr);
        return res;
    }

    // Pass 2: Delete only verified unchanged source files
    uint64_t deletedBytes = 0;
    size_t deletedFiles = 0;
    size_t newlyCleaned = 0;
    for (auto& rec : journal.files) {
        if (rec.cleaned) {
            deletedBytes += rec.sizeBytes;
            ++deletedFiles;
            continue;
        }
        if (cancelFlag.load(std::memory_order_relaxed)) {
            std::wstring saveErr;
            bool saved = SaveJournalAtomic(options_, journal, res.journalPath, saveErr);
            res.cancelled = true;
            res.phase = MigrationPhase::Switched;
            res.bytesProcessed = deletedBytes;
            res.filesProcessed = deletedFiles;
            res.message = sysclean::i18n::Text(L"清理已中途取消，未删除的剩余原文件已保留");
            if (!saved) res.details.push_back(sysclean::i18n::Text(L"保存取消状态日志失败：") + saveErr);
            return res;
        }
        std::wstring srcFull = JoinPath(journal.sourcePath, rec.relPath);
        if (pol->Blocks(srcFull, false)) {
            res.hasConflict = true;
            res.conflicts++;
            res.details.push_back(sysclean::i18n::Text(L"删除前复核命中 ProtectionPolicy，已保留：") + rec.relPath);
            continue;
        }
        // Pin both verified files through deletion. No path lookup after verification.
        HandleGuard source, destination;
        std::string srcHash, dstHash;
        uint64_t size, mtime, id;
        uint32_t volume;
        FILE_DISPOSITION_INFO disposition{TRUE};
        if (!ComputeFileSha256AndMeta(JoinPath(journal.targetPath, rec.relPath), cancelFlag,
                                      dstHash, size, mtime, volume, id, cancelled, err, &destination) ||
            dstHash != rec.sha256Hex || size != rec.sizeBytes ||
            !ComputeFileSha256AndMeta(srcFull, cancelFlag, srcHash, size, mtime, volume, id,
                                      cancelled, err, &source,
                                      DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES) ||
            srcHash != rec.sha256Hex || size != rec.sizeBytes || mtime != rec.lastWriteUnix ||
            volume != rec.srcVolumeSerial || id != rec.srcFileId || cancelFlag.load()) {
            res.hasConflict = true;
            ++res.conflicts;
            res.details.push_back(sysclean::i18n::Text(L"文件已变化、被占用或无法删除，已保留：") + rec.relPath);
            continue;
        }

        FILE_BASIC_INFO basic = {};
        if (!GetFileInformationByHandleEx(source, FileBasicInfo, &basic, sizeof(basic)) ||
            IsReparsePoint(basic.FileAttributes)) {
            res.hasConflict = true;
            ++res.conflicts;
            res.details.push_back(sysclean::i18n::Text(L"文件属性异常或变为重解析点，已保留：") + rec.relPath);
            continue;
        }

        DWORD origAttrs = basic.FileAttributes;
        bool clearedReadOnly = false;
        if ((origAttrs & FILE_ATTRIBUTE_READONLY) != 0) {
            FILE_BASIC_INFO writableBasic = {};
            DWORD newAttrs = origAttrs & ~FILE_ATTRIBUTE_READONLY;
            writableBasic.FileAttributes = (newAttrs == 0) ? FILE_ATTRIBUTE_NORMAL : newAttrs;
            if (!SetFileInformationByHandle(source, FileBasicInfo, &writableBasic, sizeof(writableBasic))) {
                res.hasConflict = true;
                ++res.conflicts;
                res.details.push_back(sysclean::i18n::Text(L"无法清除只读属性，已保留：") + rec.relPath);
                continue;
            }
            clearedReadOnly = true;
        }

        if (!SetFileInformationByHandle(source, FileDispositionInfo, &disposition, sizeof(disposition))) {
            if (clearedReadOnly) {
                FILE_BASIC_INFO restoreBasic = {};
                restoreBasic.FileAttributes = origAttrs;
                SetFileInformationByHandle(source, FileBasicInfo, &restoreBasic, sizeof(restoreBasic));
            }
            res.hasConflict = true;
            ++res.conflicts;
            res.details.push_back(sysclean::i18n::Text(L"文件已变化、被占用或无法删除，已保留：") + rec.relPath);
            continue;
        }
        rec.cleaned = true;
        deletedBytes += rec.sizeBytes;
        ++deletedFiles;
        ++newlyCleaned;

        if ((newlyCleaned % 64) == 0) {
            std::wstring saveErr;
            if (!SaveJournalAtomic(options_, journal, res.journalPath, saveErr)) {
                res.hasConflict = true;
                res.phase = MigrationPhase::Conflict;
                res.bytesProcessed = deletedBytes;
                res.filesProcessed = deletedFiles;
                res.message = sysclean::i18n::Text(L"持久化清理进度日志失败，已中止：") + saveErr;
                return res;
            }
        }
    }

    if (res.conflicts > 0) {
        journal.phase = MigrationPhase::Conflict;
        journal.lastError = res.details[0];
        std::wstring saveErr;
        bool saved = SaveJournalAtomic(options_, journal, res.journalPath, saveErr);
        res.phase = MigrationPhase::Conflict;
        res.bytesProcessed = deletedBytes;
        res.filesProcessed = deletedFiles;
        res.message = sysclean::i18n::Text(L"部分原文件存在冲突或删除失败，已保留剩余文件。");
        if (!saved) res.details.push_back(sysclean::i18n::Text(L"保存冲突状态日志失败：") + saveErr);
        return res;
    }

    // Empty directories have no identity in the journal. Leave them untouched.
    journal.phase = MigrationPhase::Completed;
    journal.lastError.clear();
    if (!SaveJournalAtomic(options_, journal, res.journalPath, err)) {
        res.message = sysclean::i18n::Text(L"原文件已清理，但更新完成日志失败：") + err;
        return res;
    }

    res.ok = true;
    res.phase = MigrationPhase::Completed;
    res.bytesProcessed = deletedBytes;
    res.filesProcessed = deletedFiles;
    res.message = sysclean::i18n::Text(L"已安全清理全部已校验的原文件。");
    return res;
}

MigrationResult MigrationEngine::Rollback(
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

    if (journal.phase == MigrationPhase::Completed) {
        res.message = sysclean::i18n::Text(L"迁移已完成且原目录已清理，不支持回滚");
        res.phase = journal.phase;
        return res;
    }
    if (journal.phase == MigrationPhase::RolledBack) {
        res.ok = true;
        res.phase = MigrationPhase::RolledBack;
        res.message = sysclean::i18n::Text(L"该迁移任务已完成回滚");
        return res;
    }
    for (const auto& f : journal.files) {
        if (f.cleaned) {
            res.hasConflict = true;
            res.phase = MigrationPhase::Conflict;
            res.message = sysclean::i18n::Text(L"部分原文件已被清理，无法安全自动回滚，请人工核对");
            return res;
        }
    }

    // Validate source directory identity
    uint32_t srcVol = 0;
    uint64_t srcId = 0;
    std::wstring srcFinal;
    if (!GetDirectoryIdentity(journal.sourcePath, srcVol, srcId, srcFinal, err) ||
        srcVol != journal.sourceVolumeSerial || srcId != journal.sourceRootFileId) {
        journal.phase = MigrationPhase::Conflict;
        journal.lastError = err.empty() ? sysclean::i18n::Text(L"源目录身份已变更，已阻止回滚") : err;
        std::wstring saveErr;
        bool saved = SaveJournalAtomic(options_, journal, res.journalPath, saveErr);
        res.hasConflict = true;
        res.phase = MigrationPhase::Conflict;
        res.message = journal.lastError;
        if (!saved) res.details.push_back(sysclean::i18n::Text(L"保存冲突状态日志失败：") + saveErr);
        return res;
    }

    ProtectionPolicy localPol;
    const ProtectionPolicy* pol = nullptr;
    if (!LoadEffectivePolicy(options_, localPol, pol, err)) {
        res.message = err;
        return res;
    }
    struct CopyBackItem {
        std::wstring relPath;
        std::string expectedSha256;
        uint64_t sizeBytes = 0;
        bool srcExisted = false;
        uint32_t srcVolSerial = 0;
        uint64_t srcFileId = 0;
        uint64_t srcSize = 0;
        uint64_t srcMtime = 0;
        std::string srcSha256;
    };
    std::vector<CopyBackItem> toCopyBack;

    if (PathExistsRaw(journal.targetPath)) {
        uint32_t dstVol = 0;
        uint64_t dstId = 0;
        std::wstring dstFinal;
        if (!GetDirectoryIdentity(journal.targetPath, dstVol, dstId, dstFinal, err) ||
            dstVol != journal.targetVolumeSerial || dstId != journal.targetRootFileId) {
            journal.phase = MigrationPhase::Conflict;
            journal.lastError = err.empty() ? sysclean::i18n::Text(L"目标目录身份已变更，已阻止回滚") : err;
            std::wstring saveErr;
            bool saved = SaveJournalAtomic(options_, journal, res.journalPath, saveErr);
            res.hasConflict = true;
            res.phase = MigrationPhase::Conflict;
            res.message = journal.lastError;
            if (!saved) res.details.push_back(sysclean::i18n::Text(L"保存冲突状态日志失败：") + saveErr);
            return res;
        }

        std::vector<MigrationFileRecord> srcFiles, dstFiles;
        TreeScanCounters c1, c2;
        std::vector<std::wstring> blockers;
        bool cancelled = false;
        if (!EnumerateTreeStrict(journal.sourcePath, cancelFlag, srcFiles, c1, blockers, cancelled) ||
            !EnumerateTreeStrict(journal.targetPath, cancelFlag, dstFiles, c2, blockers, cancelled)) {
            if (cancelled) {
                res.cancelled = true;
                res.phase = journal.phase;
                res.message = sysclean::i18n::Text(L"回滚检查已取消");
                return res;
            }
            journal.phase = MigrationPhase::Conflict;
            journal.lastError = blockers.empty() ? sysclean::i18n::Text(L"回滚前目录枚举失败") : blockers[0];
            std::wstring saveErr;
            bool saved = SaveJournalAtomic(options_, journal, res.journalPath, saveErr);
            res.hasConflict = true;
            res.phase = MigrationPhase::Conflict;
            res.message = journal.lastError;
            res.details = std::move(blockers);
            if (!saved) res.details.push_back(sysclean::i18n::Text(L"保存冲突状态日志失败：") + saveErr);
            return res;
        }

        std::unordered_map<std::wstring, const MigrationFileRecord*> journalMap, srcMap, dstMap;
        for (const auto& f : journal.files) journalMap.emplace(CanonicalKey(f.relPath), &f);
        for (const auto& f : srcFiles) srcMap.emplace(CanonicalKey(f.relPath), &f);
        for (const auto& f : dstFiles) dstMap.emplace(CanonicalKey(f.relPath), &f);

        // Pass 1: Detect conflicts & plan safe copy-backs before mutating anything
        for (const auto& df : dstFiles) {
            if (cancelFlag.load(std::memory_order_relaxed)) {
                res.cancelled = true;
                res.phase = journal.phase;
                res.message = sysclean::i18n::Text(L"回滚分析已取消");
                return res;
            }
            std::wstring k = CanonicalKey(df.relPath);
            std::wstring dstFull = JoinPath(journal.targetPath, df.relPath);
            std::wstring srcFull = JoinPath(journal.sourcePath, df.relPath);

            std::string dstHash;
            uint64_t dSize = 0, dMtime = 0, dId = 0;
            uint32_t dVol = 0;
            if (!ComputeFileSha256AndMeta(dstFull, cancelFlag, dstHash, dSize, dMtime, dVol, dId, cancelled, err)) {
                if (cancelled) { res.cancelled = true; res.message = sysclean::i18n::Text(L"回滚分析已取消"); return res; }
                res.details.push_back(sysclean::i18n::Text(L"无法读取目标文件：") + df.relPath);
                continue;
            }

            auto jIt = journalMap.find(k);
            bool srcExists = (srcMap.count(k) > 0);
            std::string srcHash;
            uint64_t sSize = 0, sMtime = 0, sId = 0;
            uint32_t sVol = 0;
            if (srcExists) {
                if (!ComputeFileSha256AndMeta(srcFull, cancelFlag, srcHash, sSize, sMtime, sVol, sId, cancelled, err)) {
                    if (cancelled) { res.cancelled = true; res.message = sysclean::i18n::Text(L"回滚分析已取消"); return res; }
                    res.details.push_back(sysclean::i18n::Text(L"无法读取源文件：") + df.relPath);
                    continue;
                }
            }

            if (jIt == journalMap.end()) {
                // New file created in destination after migration
                if (!srcExists) {
                    toCopyBack.push_back({df.relPath, dstHash, dSize, false, 0, 0, 0, 0, {}});
                } else if (srcHash != dstHash) {
                    res.details.push_back(sysclean::i18n::Text(L"目标新增文件与源目录同名文件内容冲突：") + df.relPath);
                }
                continue;
            }

            // Originally migrated file
            const MigrationFileRecord* orig = jIt->second;
            bool dstChanged = (!orig->sha256Hex.empty() && dstHash != orig->sha256Hex);
            if (!srcExists) {
                toCopyBack.push_back({df.relPath, dstHash, dSize, false, 0, 0, 0, 0, {}});
            } else if (!dstChanged) {
                if (!orig->sha256Hex.empty() && srcHash != orig->sha256Hex && srcHash != dstHash) {
                    res.details.push_back(sysclean::i18n::Text(L"源目录文件已发生变更（与目标不同）：") + df.relPath);
                }
            } else {
                // Destination was modified; only safe to copy back if source is still unchanged from journal
                if (srcHash == dstHash) {
                    // Already identical
                } else if (!orig->sha256Hex.empty() && srcHash == orig->sha256Hex) {
                    toCopyBack.push_back({df.relPath, dstHash, dSize, true, sVol, sId, sSize, sMtime, srcHash});
                } else {
                    res.details.push_back(sysclean::i18n::Text(L"源与目标文件同时被修改且内容冲突：") + df.relPath);
                }
            }
        }

        if (!res.details.empty()) {
            journal.phase = MigrationPhase::Conflict;
            journal.lastError = res.details[0];
            std::wstring saveErr;
            bool saved = SaveJournalAtomic(options_, journal, res.journalPath, saveErr);
            res.hasConflict = true;
            res.conflicts = res.details.size();
            res.phase = MigrationPhase::Conflict;
            res.message = sysclean::i18n::Text(L"回滚检测到 ") + std::to_wstring(res.conflicts) + sysclean::i18n::Text(L" 处冲突，已安全停止，未覆盖或删除任何文件。");
            if (!saved) res.details.push_back(sysclean::i18n::Text(L"保存冲突状态日志失败：") + saveErr);
            return res;
        }

        // Verify source free space for copy-back files
        uint64_t needBytes = 0;
        for (const auto& cb : toCopyBack) {
            if (pol->Blocks(JoinPath(journal.sourcePath, cb.relPath), false)) {
                res.hasConflict = true;
                res.message = sysclean::i18n::Text(L"白名单保护，已阻止回滚写入：") + cb.relPath;
                return res;
            }
            if (AddOverflowU64(needBytes, cb.sizeBytes, needBytes)) {
                res.message = sysclean::i18n::Text(L"回滚所需空间计算溢出");
                return res;
            }
        }
        if (needBytes > 0) {
            MigrationVolumeInfo srcVolInfo;
            if (QueryVolumeInfoForPath(journal.sourcePath, srcVolInfo) && srcVolInfo.freeBytes < needBytes) {
                res.message = sysclean::i18n::Text(L"源磁盘可用空间不足，无法拷回目标盘新增/修改文件（需要 ") + FormatBytes(needBytes) + L"）";
                return res;
            }
        }

        // Pass 2: Copy back to a temp file, verify SHA-256 FIRST, then verify source identity before replacing
        uint64_t copiedBytes = 0;
        for (size_t i = 0; i < toCopyBack.size(); ++i) {
            const auto& cb = toCopyBack[i];
            if (cancelFlag.load(std::memory_order_relaxed)) {
                res.cancelled = true;
                res.phase = journal.phase;
                res.message = sysclean::i18n::Text(L"回滚拷回阶段已取消，尚未切回配置");
                return res;
            }
            EmitProgress(onProgress, MigrationPhase::Switching, sysclean::i18n::Text(L"正在安全拷回目标新增/变更文件"),
                         cb.relPath, copiedBytes, needBytes, i, toCopyBack.size());

            std::wstring dstFull = JoinPath(journal.targetPath, cb.relPath);
            std::wstring srcFull = JoinPath(journal.sourcePath, cb.relPath);
            std::wstring tmpSrcPath;
            std::string copiedHash;
            uint32_t outVol = 0;
            uint64_t outId = 0;
            MigrationFileRecord dummy;
            if (!CopyFileToTempWithSha256(dstFull, srcFull, L".sysclean_rb_part", false, dummy, cancelFlag,
                                          nullptr, tmpSrcPath, copiedHash, outVol, outId, cancelled, err)) {
                journal.phase = MigrationPhase::Conflict;
                journal.lastError = sysclean::i18n::Text(L"回滚拷回文件失败：") + cb.relPath + L" - " + err;
                std::wstring saveErr;
                bool saved = SaveJournalAtomic(options_, journal, res.journalPath, saveErr);
                res.cancelled = cancelled;
                res.hasConflict = !cancelled;
                res.phase = journal.phase;
                res.message = journal.lastError;
                if (!saved) res.details.push_back(sysclean::i18n::Text(L"保存冲突状态日志失败：") + saveErr);
                return res;
            }
            if (copiedHash != cb.expectedSha256) {
                DeleteFileW(ToLongPath(tmpSrcPath).c_str());
                journal.phase = MigrationPhase::Conflict;
                journal.lastError = sysclean::i18n::Text(L"回滚拷回文件校验不一致：") + cb.relPath;
                std::wstring saveErr;
                bool saved = SaveJournalAtomic(options_, journal, res.journalPath, saveErr);
                res.hasConflict = true;
                res.phase = MigrationPhase::Conflict;
                res.message = journal.lastError;
                if (!saved) res.details.push_back(sysclean::i18n::Text(L"保存冲突状态日志失败：") + saveErr);
                return res;
            }
            if (cancelFlag.load(std::memory_order_relaxed)) {
                DeleteFileW(ToLongPath(tmpSrcPath).c_str());
                res.cancelled = true;
                res.phase = journal.phase;
                res.message = sysclean::i18n::Text(L"回滚拷回阶段已取消，尚未切回配置");
                return res;
            }

            DWORD moveFlags = MOVEFILE_WRITE_THROUGH;
            if (cb.srcExisted) {
                std::string curSrcHash;
                uint64_t curSize = 0, curMtime = 0, curId = 0;
                uint32_t curVol = 0;
                if (!ComputeFileSha256AndMeta(srcFull, cancelFlag, curSrcHash, curSize, curMtime, curVol, curId, cancelled, err) ||
                    curVol != cb.srcVolSerial || curId != cb.srcFileId ||
                    curSize != cb.srcSize || curMtime != cb.srcMtime || curSrcHash != cb.srcSha256) {
                    DeleteFileW(ToLongPath(tmpSrcPath).c_str());
                    if (cancelled) {
                        res.cancelled = true;
                        res.phase = journal.phase;
                        res.message = sysclean::i18n::Text(L"回滚拷回阶段已取消，尚未切回配置");
                        return res;
                    }
                    journal.phase = MigrationPhase::Conflict;
                    journal.lastError = sysclean::i18n::Text(L"回滚写入前发现源文件已发生变更，已保留原文件：") + cb.relPath;
                    std::wstring saveErr;
                    bool saved = SaveJournalAtomic(options_, journal, res.journalPath, saveErr);
                    res.hasConflict = true;
                    res.phase = MigrationPhase::Conflict;
                    res.message = journal.lastError;
                    if (!saved) res.details.push_back(sysclean::i18n::Text(L"保存冲突状态日志失败：") + saveErr);
                    return res;
                }
                moveFlags |= MOVEFILE_REPLACE_EXISTING;
            }

            if (!MoveFileExW(ToLongPath(tmpSrcPath).c_str(), ToLongPath(srcFull).c_str(), moveFlags)) {
                DWORD moveErr = GetLastError();
                DeleteFileW(ToLongPath(tmpSrcPath).c_str());
                journal.phase = MigrationPhase::Conflict;
                journal.lastError = sysclean::i18n::Text(L"回滚落盘文件失败（可能存在同名新文件）：") + cb.relPath + L" - " + FormatWinError(moveErr);
                std::wstring saveErr;
                bool saved = SaveJournalAtomic(options_, journal, res.journalPath, saveErr);
                res.hasConflict = true;
                res.phase = MigrationPhase::Conflict;
                res.message = journal.lastError;
                if (!saved) res.details.push_back(sysclean::i18n::Text(L"保存冲突状态日志失败：") + saveErr);
                return res;
            }
            copiedBytes += cb.sizeBytes;
            ++res.filesProcessed;
        }
        res.bytesProcessed = copiedBytes;
    }

    // Pass 3: Restore settings back to original state (never wipe source or target blindly!)
    auto backend = ResolveBackend(options_);
    MigrationSettingState prevState;
    prevState.exists = journal.previousSettingExisted;
    prevState.value = journal.previousSettingValue;
    prevState.isExpandSz = journal.previousSettingWasExpandSz;

    std::wstring restoreErr;
    if (!backend.restore(journal.kind, prevState, journal.sourcePath, restoreErr)) {
        journal.phase = MigrationPhase::Conflict;
        journal.lastError = sysclean::i18n::Text(L"恢复原配置失败：") + restoreErr;
        std::wstring saveErr;
        bool saved = SaveJournalAtomic(options_, journal, res.journalPath, saveErr);
        res.hasConflict = true;
        res.phase = MigrationPhase::Conflict;
        res.message = journal.lastError;
        if (!saved) res.details.push_back(sysclean::i18n::Text(L"保存冲突状态日志失败：") + saveErr);
        return res;
    }

    journal.settingsSwitched = false;
    journal.phase = MigrationPhase::RolledBack;
    journal.lastError.clear();
    if (!SaveJournalAtomic(options_, journal, res.journalPath, err)) {
        res.hasConflict = true;
        res.phase = MigrationPhase::Conflict;
        res.message = sysclean::i18n::Text(L"配置已恢复，但写入回滚日志失败：") + err;
        return res;
    }

    res.ok = true;
    res.phase = MigrationPhase::RolledBack;
    res.restartRequired = journal.restartRequired;
    res.restartNote = journal.restartNote;
    res.message = sysclean::i18n::Text(L"已安全回滚并恢复原配置，目标盘中的新增/变更文件已校验拷回（共 ") +
                  std::to_wstring(res.filesProcessed) + sysclean::i18n::Text(L" 个）。原目录与目标目录均已保留，未执行任何盲目删除。");
    return res;
}

