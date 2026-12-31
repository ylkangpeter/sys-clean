// ---------- BackupManager ----------

BackupManager::BackupManager()
    : backupDir_(TrimTrailingSlash(NormalizeSlashes(Engine::DefaultBackupDirectory()))),
      historyDir_(OperationHistory::DefaultHistoryDirectory()) {}

BackupManager::BackupManager(std::wstring backupDir, std::wstring historyDir)
    : backupDir_(TrimTrailingSlash(NormalizeSlashes(std::move(backupDir)))),
      historyDir_(TrimTrailingSlash(NormalizeSlashes(std::move(historyDir)))) {}

bool BackupManager::ComputeFileSha256(const std::wstring& filePath, std::wstring& outHex, std::wstring& outError) {
    outHex.clear();
    outError.clear();
    std::wstring resolved;
    if (!ResolveFullPathNoAds(filePath, resolved, outError)) {
        return false;
    }
    std::vector<BYTE> bytes;
    uint64_t lastWrite = 0;
    if (!ReadRegularFileBytesNoReparse(resolved, kMaxBackupFileBytes, bytes, lastWrite, outError)) {
        return false;
    }
    return ComputeSha256Bytes(bytes.data(), bytes.size(), outHex, outError);
}

bool BackupManager::IsDigestTrusted(const std::wstring& filePath, const std::wstring& sha256Hex) const {
    if (historyDir_.empty() || sha256Hex.size() != 64) return false;
    OperationHistory history(historyDir_);
    std::wstring needle = ToLowerTrim(sha256Hex);
    std::vector<std::wstring> trusted = history.CollectTrustedBackupDigests(filePath);
    for (const auto& d : trusted) {
        if (d == needle) return true;
    }
    // Also trust if exact recorded digest matches across renamed backup inside same dir?
    // Keep strict path+digest check to prevent spoofing.
    return false;
}

namespace {

using TrustedBackupDigestMap = std::unordered_map<std::wstring, std::unordered_set<std::wstring>>;

bool InspectBackupFileWithTrustedMap(
    const BackupManager& mgr,
    const std::wstring& backupDir,
    const std::wstring& filePath,
    const TrustedBackupDigestMap* trustedMap,
    BackupFileInfo& outInfo,
    std::wstring& outError) {
    outInfo = {};
    outError.clear();

    if (!ValidateExistingDirNoReparse(backupDir, outError)) {
        return false;
    }
    std::wstring resolved;
    if (!IsPathStrictlyInsideDir(backupDir, filePath, resolved, outError)) {
        return false;
    }
    if (GetExtensionLower(resolved) != L".reg") {
        outError = sysclean::i18n::Text(L"仅支持 .reg 注册表备份文件: ") + resolved;
        return false;
    }

    std::vector<BYTE> rawBytes;
    if (!ReadRegularFileBytesNoReparse(resolved, kMaxBackupFileBytes, rawBytes, outInfo.lastWriteUnix, outError)) {
        return false;
    }

    outInfo.filePath = resolved;
    outInfo.fileName = GetFileName(resolved);
    outInfo.fileSizeBytes = rawBytes.size();

    if (!ComputeSha256Bytes(rawBytes.data(), rawBytes.size(), outInfo.sha256Hex, outError)) {
        return false;
    }

    if (trustedMap) {
        const std::wstring key = CanonicalKey(resolved);
        auto it = trustedMap->find(key);
        outInfo.trustedOrigin = (it != trustedMap->end() && it->second.count(ToLowerTrim(outInfo.sha256Hex)) > 0);
    } else {
        outInfo.trustedOrigin = mgr.IsDigestTrusted(resolved, outInfo.sha256Hex);
    }
    if (!outInfo.trustedOrigin) {
        outInfo.warnings.push_back(L"该备份文件的 SHA-256 未在历史记录中登记，来源未知");
    }

    ParsedRegDocument doc;
    ParseRegBytes(rawBytes, outInfo, doc);
    return true;
}

} // namespace

bool BackupManager::InspectFile(const std::wstring& filePath, BackupFileInfo& outInfo, std::wstring& outError) const {
    return InspectBackupFileWithTrustedMap(*this, backupDir_, filePath, nullptr, outInfo, outError);
}

bool BackupManager::Discover(std::vector<BackupFileInfo>& outBackups, std::wstring& outError) const {
    outBackups.clear();
    outError.clear();

    if (backupDir_.empty()) {
        outError = sysclean::i18n::Text(L"备份目录不能为空");
        return false;
    }
    if (!PathExistsRaw(backupDir_)) {
        return true;
    }
    DWORD dirAttrs = GetFileAttributesW(ToLongPath(backupDir_).c_str());
    if (dirAttrs == INVALID_FILE_ATTRIBUTES || IsReparsePoint(dirAttrs) || !(dirAttrs & FILE_ATTRIBUTE_DIRECTORY)) {
        outError = sysclean::i18n::Text(L"备份目录无效或为重解析点: ") + backupDir_;
        return false;
    }

    TrustedBackupDigestMap trustedMap;
    if (!historyDir_.empty()) {
        std::vector<HistoryRecord> records;
        size_t skipped = 0;
        std::wstring histErr;
        if (OperationHistory(historyDir_).LoadAll(records, skipped, histErr)) {
            for (const auto& r : records) {
                if (r.backupSha256.size() != 64 || r.backupFile.empty()) continue;
                std::wstring recResolved;
                std::wstring resolveErr;
                std::wstring recKey = ResolveFullPathNoAds(r.backupFile, recResolved, resolveErr)
                                          ? CanonicalKey(recResolved)
                                          : CanonicalKey(r.backupFile);
                trustedMap[std::move(recKey)].insert(ToLowerTrim(r.backupSha256));
            }
        }
    }

    std::wstring search = JoinPath(ToLongPath(backupDir_), L"*.reg");
    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, 0));
    if (fg.valid()) {
        do {
            if ((wfd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
                continue;
            }
            if (GetExtensionLower(wfd.cFileName) != L".reg") {
                continue;
            }
            std::wstring full = JoinPath(backupDir_, wfd.cFileName);
            BackupFileInfo info;
            std::wstring inspectErr;
            if (InspectBackupFileWithTrustedMap(*this, backupDir_, full, &trustedMap, info, inspectErr)) {
                outBackups.push_back(std::move(info));
            }
        } while (FindNextFileW(fg, &wfd));
    }

    std::stable_sort(outBackups.begin(), outBackups.end(), [](const BackupFileInfo& a, const BackupFileInfo& b) {
        if (a.lastWriteUnix != b.lastWriteUnix) return a.lastWriteUnix > b.lastWriteUnix;
        return ToLower(a.fileName) < ToLower(b.fileName);
    });
    return true;
}

BackupImportResult BackupManager::ImportBackup(
    const std::wstring& filePath,
    const BackupConfirmCallback& confirmFn,
    const BackupConfirmCallback& unknownOriginConfirmFn) const {
    BackupImportResult res;

    if (!confirmFn) {
        res.error = sysclean::i18n::Text(L"导入注册表备份必须提供确认回调");
        return res;
    }

    if (!ValidateExistingDirNoReparse(backupDir_, res.error)) {
        return res;
    }
    std::wstring resolved;
    if (!IsPathStrictlyInsideDir(backupDir_, filePath, resolved, res.error)) {
        return res;
    }
    if (GetExtensionLower(resolved) != L".reg") {
        res.error = sysclean::i18n::Text(L"仅支持导入 .reg 注册表备份文件");
        return res;
    }

    // Read bytes once so inspect, hash check, confirmation, and apply operate on the exact same snapshot.
    std::vector<BYTE> rawBytes;
    BackupFileInfo info;
    if (!ReadRegularFileBytesNoReparse(resolved, kMaxBackupFileBytes, rawBytes, info.lastWriteUnix, res.error)) {
        return res;
    }
    info.filePath = resolved;
    info.fileName = GetFileName(resolved);
    info.fileSizeBytes = rawBytes.size();

    if (!ComputeSha256Bytes(rawBytes.data(), rawBytes.size(), info.sha256Hex, res.error)) {
        return res;
    }
    info.trustedOrigin = IsDigestTrusted(resolved, info.sha256Hex);
    if (!info.trustedOrigin) {
        info.warnings.push_back(L"该备份文件的 SHA-256 未在历史记录中登记，来源未知");
    }

    ParsedRegDocument doc;
    if (!ParseRegBytes(rawBytes, info, doc)) {
        res.error = info.parseError.empty() ? sysclean::i18n::Text(L"备份文件校验未通过，已拒绝导入") : info.parseError;
        return res;
    }
    if (info.hasUnsafeDirectives || !info.isUtf16Le || !info.hasValidHeader) {
        res.error = sysclean::i18n::Text(L"备份文件包含不安全指令或格式无效，已拒绝导入");
        return res;
    }

    // Step 1: Mandatory user confirmation.
    BackupImportConfirmRequest req1;
    req1.info = &info;
    req1.requiresUnknownOriginConfirm = false;
    req1.summary = L"即将导入备份 " + info.fileName + L"（影响 " +
                   FormatCount(info.keyCount) + L" 个键 / " +
                   FormatCount(info.valueCount) + L" 个值），导入前将自动生成新的回滚 .reg 快照。";
    if (!info.trustedOrigin) {
        req1.warning = L"注意：该备份文件来源未知（哈希未匹配历史记录）。";
    }
    if (!confirmFn(req1)) {
        res.cancelled = true;
        res.error = sysclean::i18n::Text(L"用户已取消导入");
        return res;
    }

    // Step 2: Additional explicit confirmation when origin digest is not trusted.
    if (!info.trustedOrigin) {
        BackupImportConfirmRequest req2;
        req2.info = &info;
        req2.requiresUnknownOriginConfirm = true;
        req2.summary = L"二次确认：文件 " + info.fileName + L" 的 SHA-256 (" +
                       info.sha256Hex.substr(0, 16) + L"...) 不在 SysClean 历史信任记录中。";
        req2.warning = L"仅在确认该文件来源可信且已审阅受影响键后继续导入！";
        const BackupConfirmCallback& extraCb = unknownOriginConfirmFn ? unknownOriginConfirmFn : confirmFn;
        if (!extraCb(req2)) {
            res.cancelled = true;
            res.error = sysclean::i18n::Text(L"未知来源备份未通过二次确认，已取消导入");
            return res;
        }
    }

    // Step 3: Mandatory rollback .reg snapshot of current affected values before touching the registry.
    std::wstring rollbackErr;
    if (!CaptureRollbackSnapshot(info, doc, backupDir_, res.rollbackBackupFile, res.notes, rollbackErr)) {
        res.error = rollbackErr.empty() ? sysclean::i18n::Text(L"创建导入前回滚备份失败，已中止导入") : rollbackErr;
        return res;
    }

    // Step 4: Apply parsed values strictly via direct Win32 Registry APIs (never reg.exe / shell).
    for (const auto& sec : doc.sections) {
        std::wstring fullKey = sec.hiveName + L"\\" + sec.subKey;
        HKeyGuard hKey;
        LSTATUS st = RegCreateKeyExW(
            sec.root,
            sec.subKey.c_str(),
            0,
            nullptr,
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            nullptr,
            &hKey,
            nullptr);
        if (st != ERROR_SUCCESS) {
            res.valuesSkipped += sec.values.size() > 0 ? sec.values.size() : 1;
            res.notes.push_back(L"无法创建或打开键 (" + std::to_wstring(st) + L"): " + fullKey);
            continue;
        }
        ++res.keysProcessed;

        for (const auto& val : sec.values) {
            if (val.type == REG_LINK) {
                ++res.valuesSkipped;
                std::wstring disp = val.name.empty() ? L"@" : val.name;
                res.notes.push_back(std::wstring(sysclean::i18n::Text(L"拒绝导入 REG_LINK 注册表链接值")) + L": " + fullKey + L"\\" + disp);
                continue;
            }
            static const BYTE kEmptyByte[1] = {0};
            const BYTE* ptr = val.data.empty() ? kEmptyByte : val.data.data();
            LSTATUS vst = RegSetValueExW(
                hKey,
                val.name.empty() ? nullptr : val.name.c_str(),
                0,
                val.type,
                ptr,
                static_cast<DWORD>(val.data.size()));
            if (vst == ERROR_SUCCESS) {
                ++res.valuesApplied;
            } else {
                ++res.valuesSkipped;
                std::wstring disp = val.name.empty() ? L"@" : val.name;
                res.notes.push_back(L"写入值失败 (" + std::to_wstring(vst) + L"): " + fullKey + L"\\" + disp);
            }
        }
    }

    res.succeeded = (res.valuesSkipped == 0);
    if (!res.succeeded) {
        if (!res.rollbackBackupFile.empty()) {
            res.error = sysclean::i18n::Text(L"部分注册表值写入失败，可使用回滚文件恢复: ") + res.rollbackBackupFile;
        } else {
            res.error = sysclean::i18n::Text(L"部分注册表值写入失败（导入前所有目标键均不存在，未生成 .reg 回滚文件）");
        }
    }

    // Record rollback & import result in configured historyDir_ (stays isolated in tests).
    if (!historyDir_.empty()) {
        OperationHistory history(historyDir_);
        HistoryRecord rec;
        rec.action = L"备份恢复";
        rec.target = info.fileName;
        rec.status = res.succeeded ? L"成功" : L"部分完成";
        rec.itemCount = res.valuesApplied;
        rec.detail = L"导入 " + std::to_wstring(res.keysProcessed) + L" 个键 / " +
                     std::to_wstring(res.valuesApplied) + L" 个值" +
                     (res.rollbackBackupFile.empty()
                          ? std::wstring(L"，导入前目标键均不存在")
                          : (L"，回滚快照: " + GetFileName(res.rollbackBackupFile)));
        rec.backupFile = res.rollbackBackupFile;
        std::wstring histErr;
        history.Append(rec, histErr);
    }

    return res;
}

bool BackupManager::DeleteBackup(const std::wstring& filePath, std::wstring& outError) const {
    outError.clear();
    if (!ValidateExistingDirNoReparse(backupDir_, outError)) {
        return false;
    }
    std::wstring resolved;
    if (!IsPathStrictlyInsideDir(backupDir_, filePath, resolved, outError)) {
        return false;
    }
    if (GetExtensionLower(resolved) != L".reg") {
        outError = sysclean::i18n::Text(L"仅允许删除 .reg 注册表备份文件: ") + resolved;
        return false;
    }

    DWORD attrs = GetFileAttributesW(ToLongPath(resolved).c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        outError = sysclean::i18n::Text(L"备份文件不存在: ") + resolved;
        return false;
    }
    if (IsReparsePoint(attrs)) {
        outError = sysclean::i18n::Text(L"拒绝删除重解析点/符号链接: ") + resolved;
        return false;
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        outError = sysclean::i18n::Text(L"目标路径是目录而非备份文件: ") + resolved;
        return false;
    }

    if (!DeleteFileW(ToLongPath(resolved).c_str())) {
        outError = sysclean::i18n::Text(L"删除备份文件失败 (") + std::to_wstring(GetLastError()) + L"): " + resolved;
        return false;
    }
    return true;
}

