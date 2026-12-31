bool VerifyJournalTrees(
    MigrationJournal& journal,
    const std::atomic<bool>& cancelFlag,
    const MigrationProgressCallback& onProgress,
    bool& outCancelled,
    bool& outHasConflict,
    std::wstring& outErr) {
    outCancelled = false;
    outHasConflict = false;
    outErr.clear();

    uint32_t srcVol = 0, dstVol = 0;
    uint64_t srcId = 0, dstId = 0;
    std::wstring srcFinal, dstFinal;
    if (!GetDirectoryIdentity(journal.sourcePath, srcVol, srcId, srcFinal, outErr)) {
        outHasConflict = true;
        return false;
    }
    if (srcVol != journal.sourceVolumeSerial || srcId != journal.sourceRootFileId) {
        outHasConflict = true;
        outErr = sysclean::i18n::Text(L"源目录身份已变更（卷序列号或目录 ID 不匹配），已停止校验");
        return false;
    }
    if (!GetDirectoryIdentity(journal.targetPath, dstVol, dstId, dstFinal, outErr)) {
        outHasConflict = true;
        return false;
    }
    if (dstVol != journal.targetVolumeSerial || dstId != journal.targetRootFileId) {
        outHasConflict = true;
        outErr = sysclean::i18n::Text(L"目标目录身份已变更（卷序列号或目录 ID 不匹配），已停止校验");
        return false;
    }

    std::vector<MigrationFileRecord> srcFiles, dstFiles;
    TreeScanCounters c1, c2;
    std::vector<std::wstring> blockers;
    if (!EnumerateTreeStrict(journal.sourcePath, cancelFlag, srcFiles, c1, blockers, outCancelled)) {
        if (outCancelled) { outErr = sysclean::i18n::Text(L"校验已取消"); return false; }
        outHasConflict = true;
        outErr = blockers.empty() ? sysclean::i18n::Text(L"源目录枚举失败") : blockers[0];
        return false;
    }
    if (!EnumerateTreeStrict(journal.targetPath, cancelFlag, dstFiles, c2, blockers, outCancelled)) {
        if (outCancelled) { outErr = sysclean::i18n::Text(L"校验已取消"); return false; }
        outHasConflict = true;
        outErr = blockers.empty() ? sysclean::i18n::Text(L"目标目录枚举失败") : blockers[0];
        return false;
    }

    std::unordered_map<std::wstring, const MigrationFileRecord*> srcMap, dstMap;
    for (const auto& f : srcFiles) srcMap.emplace(CanonicalKey(f.relPath), &f);
    for (const auto& f : dstFiles) dstMap.emplace(CanonicalKey(f.relPath), &f);

    size_t expectedSrcCount = 0;
    for (const auto& f : journal.files) {
        if (!f.cleaned) ++expectedSrcCount;
    }

    if (srcFiles.size() != expectedSrcCount || dstFiles.size() != journal.files.size()) {
        outHasConflict = true;
        outErr = sysclean::i18n::Text(L"文件数量不一致（日志=") + std::to_wstring(journal.files.size()) +
                 sysclean::i18n::Text(L"，源=") + std::to_wstring(srcFiles.size()) +
                 sysclean::i18n::Text(L"，目标=") + std::to_wstring(dstFiles.size()) + L"）";
        return false;
    }

    for (const auto& f : journal.files) {
        std::wstring k = CanonicalKey(f.relPath);
        if (!f.cleaned && srcMap.count(k) == 0) {
            outHasConflict = true;
            outErr = sysclean::i18n::Text(L"源目录缺少文件：") + f.relPath;
            return false;
        }
        if (f.cleaned && srcMap.count(k) != 0) {
            outHasConflict = true;
            outErr = sysclean::i18n::Text(L"已清理的源目录文件意外重新出现：") + f.relPath;
            return false;
        }
        if (dstMap.count(k) == 0) {
            outHasConflict = true;
            outErr = sysclean::i18n::Text(L"目标目录缺少文件：") + f.relPath;
            return false;
        }
    }

    uint64_t bytesDone = 0;
    size_t filesDone = 0;
    for (auto& rec : journal.files) {
        if (cancelFlag.load(std::memory_order_relaxed)) {
            outCancelled = true;
            outErr = sysclean::i18n::Text(L"校验已取消");
            return false;
        }
        EmitProgress(onProgress, MigrationPhase::Verifying, sysclean::i18n::Text(L"正在 SHA-256 双向校验"),
                     rec.relPath, bytesDone, journal.totalBytes, filesDone, journal.totalFiles);

        std::wstring srcFull = JoinPath(journal.sourcePath, rec.relPath);
        std::wstring dstFull = JoinPath(journal.targetPath, rec.relPath);

        if (rec.cleaned) {
            std::string dstHash;
            uint64_t dSize = 0, dMtime = 0, dId = 0;
            uint32_t dVol = 0;
            if (!ComputeFileSha256AndMeta(dstFull, cancelFlag, dstHash, dSize, dMtime, dVol, dId, outCancelled, outErr)) {
                if (!outCancelled) outHasConflict = true;
                return false;
            }
            if (dSize != rec.sizeBytes || rec.sha256Hex.empty() || dstHash != rec.sha256Hex) {
                outHasConflict = true;
                outErr = sysclean::i18n::Text(L"SHA-256 校验不一致：") + rec.relPath;
                return false;
            }
            rec.dstVolumeSerial = dVol;
            rec.dstFileId = dId;
            rec.copied = true;
            rec.verified = true;

            bytesDone += rec.sizeBytes;
            ++filesDone;
            continue;
        }

        std::string srcHash, dstHash;
        uint64_t sSize = 0, sMtime = 0, sId = 0, dSize = 0, dMtime = 0, dId = 0;
        uint32_t sVol = 0, dVol = 0;
        if (!ComputeFileSha256AndMeta(srcFull, cancelFlag, srcHash, sSize, sMtime, sVol, sId, outCancelled, outErr)) {
            if (!outCancelled) outHasConflict = true;
            return false;
        }
        if (sSize != rec.sizeBytes || sMtime != rec.lastWriteUnix ||
            sVol != rec.srcVolumeSerial || sId != rec.srcFileId) {
            outHasConflict = true;
            outErr = sysclean::i18n::Text(L"源文件身份或修改时间已变更：") + rec.relPath;
            return false;
        }
        if (!ComputeFileSha256AndMeta(dstFull, cancelFlag, dstHash, dSize, dMtime, dVol, dId, outCancelled, outErr)) {
            if (!outCancelled) outHasConflict = true;
            return false;
        }
        if (dSize != rec.sizeBytes || srcHash != dstHash ||
            (!rec.sha256Hex.empty() && srcHash != rec.sha256Hex)) {
            outHasConflict = true;
            outErr = sysclean::i18n::Text(L"SHA-256 校验不一致：") + rec.relPath;
            return false;
        }
        rec.sha256Hex = srcHash;
        rec.dstVolumeSerial = dVol;
        rec.dstFileId = dId;
        rec.copied = true;
        rec.verified = true;

        bytesDone += rec.sizeBytes;
        ++filesDone;
    }

    EmitProgress(onProgress, MigrationPhase::Verifying, sysclean::i18n::Text(L"SHA-256 双向校验完成"),
                 journal.targetPath, journal.totalBytes, journal.totalBytes, journal.totalFiles, journal.totalFiles);
    return true;
}

bool ValidateTargetPreflight(
    const MigrationOptions& opts,
    const std::wstring& sourcePath,
    const std::wstring& rawTargetPath,
    MigrationVolumeInfo& outSrcVol,
    MigrationVolumeInfo& outDstVol,
    uint32_t& outDstRootVolSerial,
    uint64_t& outDstRootFileId,
    std::vector<std::wstring>& outBlockers) {
    outDstRootVolSerial = 0;
    outDstRootFileId = 0;

    std::wstring targetPath = CleanLocalPath(rawTargetPath);
    if (targetPath.empty() || !IsFixedLocalPath(targetPath) || HasInvalidPathCharsOrSegments(targetPath, true)) {
        outBlockers.push_back(sysclean::i18n::Text(L"目标路径无效，必须是绝对本地固定盘目录路径"));
        return false;
    }
    if (IsDriveRoot(targetPath)) {
        outBlockers.push_back(sysclean::i18n::Text(L"目标不能是磁盘根目录，请选择专用的空子目录"));
        return false;
    }
    if (IsDangerousRootTarget(targetPath)) {
        outBlockers.push_back(sysclean::i18n::Text(L"目标路径属于系统或受保护目录，已拒绝：") + targetPath);
        return false;
    }
    if (LooksLikeCloudPath(targetPath)) {
        outBlockers.push_back(sysclean::i18n::Text(L"目标路径疑似云盘同步目录，已拒绝：") + targetPath);
        return false;
    }
    if (PathsEqualOrOverlap(sourcePath, targetPath)) {
        outBlockers.push_back(sysclean::i18n::Text(L"目标路径与源路径相同或存在包含重叠"));
        return false;
    }

    std::wstring badReparse;
    if (HasReparsePointInExistingAncestors(targetPath, badReparse)) {
        outBlockers.push_back(sysclean::i18n::Text(L"目标路径或其父目录包含重解析点/联接：") + badReparse);
        return false;
    }

    if (!QueryVolumeInfoForPath(sourcePath, outSrcVol)) {
        outBlockers.push_back(sysclean::i18n::Text(L"无法查询源目录所在卷信息"));
        return false;
    }
    if (!QueryVolumeInfoForPath(targetPath, outDstVol)) {
        outBlockers.push_back(sysclean::i18n::Text(L"无法查询目标目录所在卷信息"));
        return false;
    }
    if (!outDstVol.isFixedNtfs) {
        outBlockers.push_back(sysclean::i18n::Text(L"目标磁盘必须是固定本地 NTFS 磁盘（当前：") + outDstVol.fileSystem + L"）");
        return false;
    }
    if (!opts.allowSystemDriveTargetForTest && outDstVol.isSystemDrive) {
        outBlockers.push_back(sysclean::i18n::Text(L"目标不能位于系统盘 (") + outDstVol.rootPath + L")");
        return false;
    }
    if (!opts.allowSameVolumeForTest &&
        !outSrcVol.volumeGuid.empty() && !outDstVol.volumeGuid.empty() &&
        EqualsI(outSrcVol.volumeGuid, outDstVol.volumeGuid)) {
        outBlockers.push_back(sysclean::i18n::Text(L"目标磁盘必须与源目录所在磁盘不同"));
        return false;
    }

    if (PathExistsRaw(targetPath)) {
        DWORD attrs = GetFileAttributesW(ToLongPath(targetPath).c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
            outBlockers.push_back(sysclean::i18n::Text(L"目标路径已存在且不是目录：") + targetPath);
            return false;
        }
        if (IsReparsePoint(attrs) || IsCloudPlaceholder(attrs)) {
            outBlockers.push_back(sysclean::i18n::Text(L"目标目录为重解析点或云占位符：") + targetPath);
            return false;
        }
        bool empty = false;
        std::wstring emptyErr;
        if (!IsDirectoryCompletelyEmpty(targetPath, empty, emptyErr)) {
            outBlockers.push_back(emptyErr);
            return false;
        }
        if (!empty) {
            outBlockers.push_back(sysclean::i18n::Text(L"目标目录非空；请指定一个全新的或空的专用目录：") + targetPath);
            return false;
        }
        std::wstring dstFinal, idErr;
        if (!GetDirectoryIdentity(targetPath, outDstRootVolSerial, outDstRootFileId, dstFinal, idErr)) {
            outBlockers.push_back(idErr);
            return false;
        }
        if (!dstFinal.empty()) {
            uint32_t sVol = 0;
            uint64_t sId = 0;
            std::wstring sFinal, sErr;
            if (GetDirectoryIdentity(sourcePath, sVol, sId, sFinal, sErr) && !sFinal.empty()) {
                if (PathsEqualOrOverlap(sFinal, dstFinal)) {
                    outBlockers.push_back(sysclean::i18n::Text(L"解析真实路径后发现源与目标重叠"));
                    return false;
                }
            }
        }
        std::wstring aclErr;
        if (!CheckDirectoryAclWritable(targetPath, aclErr)) {
            outBlockers.push_back(aclErr);
            return false;
        }
    } else {
        std::wstring ancestor = FindNearestExistingAncestor(targetPath);
        if (ancestor.empty()) {
            outBlockers.push_back(sysclean::i18n::Text(L"无法定位目标路径的有效父目录：") + targetPath);
            return false;
        }
        std::wstring aclErr;
        if (!CheckDirectoryAclWritable(ancestor, aclErr)) {
            outBlockers.push_back(aclErr);
            return false;
        }
    }
    return true;
}

