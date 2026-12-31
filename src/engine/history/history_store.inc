// ---------- OperationHistory ----------

std::wstring OperationHistory::DefaultHistoryDirectory() {
    std::wstring localApp = GetKnownFolder(FOLDERID_LocalAppData);
    if (localApp.empty()) {
        localApp = GetEnvVar(L"TEMP");
    }
    return JoinPath(localApp, L"SysClean\\History");
}

OperationHistory::OperationHistory(std::wstring historyDir, int retentionDays)
    : historyDir_(TrimTrailingSlash(NormalizeSlashes(std::move(historyDir)))),
      retentionDays_(retentionDays > 0 ? retentionDays : kDefaultHistoryRetentionDays) {}

std::wstring OperationHistory::SanitizeText(const std::wstring& text, size_t maxLen) {
    if (text.empty()) return {};

    std::wstring s;
    s.reserve(std::min<size_t>(text.size(), maxLen * 2));
    for (wchar_t c : text) {
        if (c == L'\r' || c == L'\n' || c == L'\t') {
            s.push_back(L' ');
        } else if (c < 0x20 || c == 0x7F) {
            continue;
        } else {
            s.push_back(c);
        }
    }

    s = Trim(s);
    RedactSecretKeyValues(s);
    RedactKnownTokenPrefixes(s);
    RedactCommandTails(s);

    if (maxLen > 0 && s.size() > maxLen) {
        size_t cut = maxLen;
        // Avoid splitting a UTF-16 surrogate pair
        if (cut > 0 && s[cut - 1] >= 0xD800 && s[cut - 1] <= 0xDBFF) {
            --cut;
        }
        s.resize(cut);
        s += L"...";
    }
    return s;
}

bool OperationHistory::Append(const HistoryRecord& record, std::wstring& outError) const {
    outError.clear();
    if (historyDir_.empty()) {
        outError = sysclean::i18n::Text(L"历史记录目录不能为空");
        return false;
    }

    MutexLockGuard lock(MakeHistoryLockName(historyDir_));
    if (!lock.locked) {
        outError = sysclean::i18n::Text(L"获取历史记录跨进程锁超时");
        return false;
    }

    if (!EnsureDirRecursiveSafe(historyDir_, outError)) {
        return false;
    }

    HistoryRecord clean = record;
    clean.version = kHistoryFormatVersion;
    if (clean.timestampUnix == 0) {
        clean.timestampUnix = NowUnixSeconds();
    }
    if (clean.timestampLocal.empty()) {
        clean.timestampLocal = FormatUnixLocal(clean.timestampUnix);
    }
    if (clean.id.empty()) {
        std::wstring guid;
        if (GenerateGuidHex(guid)) {
            clean.id = guid.substr(0, 16);
        } else {
            clean.id = std::to_wstring(clean.timestampUnix);
        }
    }
    clean.action = SanitizeText(clean.action, 128);
    clean.target = SanitizeText(clean.target, 512);
    clean.status = SanitizeText(clean.status, 64);
    clean.detail = SanitizeText(clean.detail, 1024);
    // Preserve full backup path verbatim (only strip control chars) so digest trust matching never breaks.
    {
        std::wstring cleanBackup;
        cleanBackup.reserve(clean.backupFile.size());
        for (wchar_t c : clean.backupFile) {
            if (c >= 0x20 && c != 0x7F) {
                cleanBackup.push_back(c);
            }
        }
        clean.backupFile = Trim(cleanBackup);
    }
    clean.backupSha256 = ToLowerTrim(clean.backupSha256);

    if (clean.action.empty()) {
        outError = sysclean::i18n::Text(L"历史记录操作类型不能为空");
        return false;
    }
    if (clean.status.empty()) {
        clean.status = L"未知";
    }

    // Automatically record SHA-256 digest of a regular backup file if not provided.
    if (!clean.backupFile.empty() && clean.backupSha256.empty()) {
        std::wstring resolved;
        std::wstring hashErr;
        if (ResolveFullPathNoAds(clean.backupFile, resolved, hashErr) &&
            EndsWithI(resolved, L".reg") &&
            PathExistsRaw(resolved)) {
            std::wstring computed;
            if (BackupManager::ComputeFileSha256(resolved, computed, hashErr)) {
                clean.backupSha256 = computed;
            }
        }
    }

    std::wstring filePath = JoinPath(historyDir_, MonthlyLogFileName(clean.timestampUnix));
    DWORD attrs = GetFileAttributesW(ToLongPath(filePath).c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && IsReparsePoint(attrs)) {
        outError = sysclean::i18n::Text(L"拒绝写入重解析点日志文件: ") + filePath;
        return false;
    }

    HandleGuard hFile(CreateFileW(
        ToLongPath(filePath).c_str(),
        GENERIC_WRITE,
        FILE_SHARE_READ,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (!hFile.valid()) {
        outError = sysclean::i18n::Text(L"无法打开历史日志文件 (") + std::to_wstring(GetLastError()) + L"): " + filePath;
        return false;
    }

    BY_HANDLE_FILE_INFORMATION info = {};
    if (!GetFileInformationByHandle(hFile, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        outError = sysclean::i18n::Text(L"拒绝写入重解析点日志文件: ") + filePath;
        return false;
    }

    LARGE_INTEGER endPos = {};
    if (!SetFilePointerEx(hFile, endPos, nullptr, FILE_END)) {
        outError = sysclean::i18n::Text(L"定位历史日志文件末尾失败: ") + filePath;
        return false;
    }

    std::string line = SerializeHistoryRecordJson(clean);
    if (!WriteAllBytes(hFile, reinterpret_cast<const BYTE*>(line.data()), line.size(), outError)) {
        return false;
    }
    if (!FlushFileBuffers(hFile)) {
        outError = sysclean::i18n::Text(L"刷新历史日志文件缓冲区失败 (") + std::to_wstring(GetLastError()) + L")";
        return false;
    }

    // Best-effort pruning under the same cross-process lock (ignore prune error on append).
    uint64_t now = NowUnixSeconds();
    if (retentionDays_ > 0 && now > static_cast<uint64_t>(retentionDays_) * kSecondsPerDay) {
        uint64_t cutoff = now - static_cast<uint64_t>(retentionDays_) * kSecondsPerDay;
        std::wstring search = JoinPath(ToLongPath(historyDir_), L"history_*.jsonl");
        WIN32_FIND_DATAW wfd = {};
        FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, 0));
        if (fg.valid()) {
            do {
                if ((wfd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
                    continue;
                }
                int y = 0, m = 0;
                uint64_t endUnix = 0;
                if (ParseMonthlyLogYearMonth(wfd.cFileName, y, m) && MonthEndUnixSeconds(y, m, endUnix) && endUnix < cutoff) {
                    DeleteFileW(ToLongPath(JoinPath(historyDir_, wfd.cFileName)).c_str());
                }
            } while (FindNextFileW(fg, &wfd));
        }
    }

    return true;
}

bool OperationHistory::LoadAll(
    std::vector<HistoryRecord>& outRecords,
    size_t& outSkippedCorruptLines,
    std::wstring& outError) const {
    outRecords.clear();
    outSkippedCorruptLines = 0;
    outError.clear();

    if (historyDir_.empty()) {
        outError = sysclean::i18n::Text(L"历史记录目录不能为空");
        return false;
    }
    if (!PathExistsRaw(historyDir_)) {
        return true; // No history yet
    }
    DWORD dirAttrs = GetFileAttributesW(ToLongPath(historyDir_).c_str());
    if (dirAttrs == INVALID_FILE_ATTRIBUTES || IsReparsePoint(dirAttrs) || !(dirAttrs & FILE_ATTRIBUTE_DIRECTORY)) {
        outError = sysclean::i18n::Text(L"历史记录目录无效或为重解析点: ") + historyDir_;
        return false;
    }

    MutexLockGuard lock(MakeHistoryLockName(historyDir_));
    if (!lock.locked) {
        outError = sysclean::i18n::Text(L"获取历史记录跨进程锁超时");
        return false;
    }

    std::vector<std::wstring> files;
    std::wstring search = JoinPath(ToLongPath(historyDir_), L"history_*.jsonl");
    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, 0));
    if (fg.valid()) {
        do {
            if ((wfd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
                continue;
            }
            int y = 0, m = 0;
            if (ParseMonthlyLogYearMonth(wfd.cFileName, y, m)) {
                files.push_back(JoinPath(historyDir_, wfd.cFileName));
            }
        } while (FindNextFileW(fg, &wfd));
    }

    std::sort(files.begin(), files.end());

    for (const auto& file : files) {
        std::vector<BYTE> bytes;
        uint64_t dummyWrite = 0;
        std::wstring readErr;
        if (!ReadRegularFileBytesNoReparse(file, kMaxHistoryFileBytes, bytes, dummyWrite, readErr)) {
            ++outSkippedCorruptLines;
            continue;
        }
        std::string_view content(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        if (content.size() >= 3 &&
            static_cast<unsigned char>(content[0]) == 0xEF &&
            static_cast<unsigned char>(content[1]) == 0xBB &&
            static_cast<unsigned char>(content[2]) == 0xBF) {
            content.remove_prefix(3);
        }

        size_t start = 0;
        while (start < content.size()) {
            size_t end = content.find('\n', start);
            if (end == std::string_view::npos) end = content.size();
            std::string_view line = content.substr(start, end - start);
            if (!line.empty() && line.back() == '\r') {
                line.remove_suffix(1);
            }
            // Trim ASCII spaces
            while (!line.empty() && (line.front() == ' ' || line.front() == '\t')) line.remove_prefix(1);
            while (!line.empty() && (line.back() == ' ' || line.back() == '\t')) line.remove_suffix(1);

            if (!line.empty()) {
                HistoryRecord rec;
                if (ParseHistoryRecordJsonLine(line, rec)) {
                    outRecords.push_back(std::move(rec));
                } else {
                    ++outSkippedCorruptLines;
                }
            }
            start = (end < content.size()) ? (end + 1) : content.size();
        }
    }

    std::stable_sort(outRecords.begin(), outRecords.end(), [](const HistoryRecord& a, const HistoryRecord& b) {
        if (a.timestampUnix != b.timestampUnix) return a.timestampUnix > b.timestampUnix;
        return a.id > b.id;
    });
    return true;
}

std::vector<HistoryRecord> OperationHistory::Filter(
    const std::vector<HistoryRecord>& records,
    const HistoryFilter& filter) const {
    std::vector<HistoryRecord> out;
    std::wstring searchLow = ToLowerTrim(filter.searchText);
    std::wstring actionLow = ToLowerTrim(filter.actionFilter);
    std::wstring statusLow = ToLowerTrim(filter.statusFilter);

    for (const auto& r : records) {
        if (filter.fromUnix > 0 && r.timestampUnix < filter.fromUnix) continue;
        if (filter.toUnix > 0 && r.timestampUnix > filter.toUnix) continue;

        if (!actionLow.empty() && ToLower(r.action).find(actionLow) == std::wstring::npos) {
            continue;
        }
        if (!statusLow.empty() && ToLower(r.status) != statusLow) {
            continue;
        }
        if (!searchLow.empty()) {
            bool hit = ToLower(r.action).find(searchLow) != std::wstring::npos ||
                       ToLower(r.target).find(searchLow) != std::wstring::npos ||
                       ToLower(r.status).find(searchLow) != std::wstring::npos ||
                       ToLower(r.detail).find(searchLow) != std::wstring::npos ||
                       ToLower(r.backupFile).find(searchLow) != std::wstring::npos ||
                       ToLower(r.id).find(searchLow) != std::wstring::npos;
            if (!hit) continue;
        }

        out.push_back(r);
        if (filter.maxResults > 0 && out.size() >= filter.maxResults) {
            break;
        }
    }
    return out;
}

bool OperationHistory::Query(
    const HistoryFilter& filter,
    std::vector<HistoryRecord>& outRecords,
    size_t& outSkippedCorruptLines,
    std::wstring& outError) const {
    std::vector<HistoryRecord> all;
    if (!LoadAll(all, outSkippedCorruptLines, outError)) {
        return false;
    }
    outRecords = Filter(all, filter);
    return true;
}

std::wstring OperationHistory::FormatDetails(const HistoryRecord& record) {
    std::wstring s;
    s += sysclean::i18n::Text(L"记录ID: ") + record.id + L"\r\n";
    s += sysclean::i18n::Text(L"时间: ") + (record.timestampLocal.empty() ? FormatUnixLocal(record.timestampUnix) : record.timestampLocal) + L"\r\n";
    s += sysclean::i18n::Text(L"操作类型: ") + sysclean::i18n::Display(record.action) + L"\r\n";
    s += sysclean::i18n::Text(L"目标: ") + record.target + L"\r\n";
    s += sysclean::i18n::Text(L"状态: ") + sysclean::i18n::Display(record.status) + L"\r\n";
    s += sysclean::i18n::Text(L"处理数量: ") + FormatCount(static_cast<size_t>(record.itemCount)) + sysclean::i18n::Text(L" 项\r\n");
    s += sysclean::i18n::Text(L"永久释放: ") + FormatBytes(record.bytesFreed) + L"\r\n";
    s += sysclean::i18n::Text(L"移入回收站: ") + FormatBytes(record.bytesRecycled) + L"\r\n";
    if (!record.detail.empty()) {
        s += sysclean::i18n::Text(L"详情: ") + sysclean::i18n::Diagnostic(record.detail) + L"\r\n";
    }
    if (!record.backupFile.empty()) {
        s += sysclean::i18n::Text(L"关联备份: ") + record.backupFile + L"\r\n";
    }
    if (!record.backupSha256.empty()) {
        s += sysclean::i18n::Text(L"备份SHA256: ") + record.backupSha256 + L"\r\n";
    }
    return s;
}

bool OperationHistory::ExportCsv(
    const std::vector<HistoryRecord>& records,
    const std::wstring& outputPath,
    std::wstring& outError) {
    outError.clear();
    std::wstring resolved;
    if (!ResolveFullPathNoAds(outputPath, resolved, outError)) {
        return false;
    }

    std::wstring parent = GetParentDir(resolved);
    if (parent.empty() || !EnsureDirRecursiveSafe(parent, outError)) {
        return false;
    }

    DWORD existingAttrs = GetFileAttributesW(ToLongPath(resolved).c_str());
    if (existingAttrs != INVALID_FILE_ATTRIBUTES) {
        if (IsReparsePoint(existingAttrs)) {
            outError = sysclean::i18n::Text(L"拒绝覆盖重解析点文件: ") + resolved;
            return false;
        }
        if ((existingAttrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            outError = sysclean::i18n::Text(L"导出目标路径是目录: ") + resolved;
            return false;
        }
    }

    std::string csv;
    csv.reserve(records.size() * 256 + 256);
    // UTF-8 BOM for proper Chinese rendering in Excel
    csv.push_back(static_cast<char>(0xEF));
    csv.push_back(static_cast<char>(0xBB));
    csv.push_back(static_cast<char>(0xBF));
    csv += "版本,时间,操作ID,操作类型,目标,状态,数量,释放字节,回收站字节,详情,备份文件,备份SHA256\r\n";

    for (const auto& r : records) {
        std::wstring localTime = r.timestampLocal.empty() ? FormatUnixLocal(r.timestampUnix) : r.timestampLocal;
        csv += std::to_string(r.version);
        csv += ',';
        csv += EscapeCsvCell(localTime);
        csv += ',';
        csv += EscapeCsvCell(r.id);
        csv += ',';
        csv += EscapeCsvCell(r.action);
        csv += ',';
        csv += EscapeCsvCell(r.target);
        csv += ',';
        csv += EscapeCsvCell(r.status);
        csv += ',';
        csv += std::to_string(r.itemCount);
        csv += ',';
        csv += std::to_string(r.bytesFreed);
        csv += ',';
        csv += std::to_string(r.bytesRecycled);
        csv += ',';
        csv += EscapeCsvCell(r.detail);
        csv += ',';
        csv += EscapeCsvCell(r.backupFile);
        csv += ',';
        csv += EscapeCsvCell(r.backupSha256);
        csv += "\r\n";
    }

    std::wstring guid;
    if (!GenerateGuidHex(guid)) {
        outError = sysclean::i18n::Text(L"生成临时导出文件名失败");
        return false;
    }
    std::wstring tmpPath = resolved + L"." + guid.substr(0, 12) + L".tmp";
    {
        HandleGuard hFile(CreateFileW(
            ToLongPath(tmpPath).c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            nullptr));
        if (!hFile.valid()) {
            outError = sysclean::i18n::Text(L"创建临时 CSV 文件失败 (") + std::to_wstring(GetLastError()) + L"): " + tmpPath;
            return false;
        }
        bool ok = WriteAllBytes(hFile, reinterpret_cast<const BYTE*>(csv.data()), csv.size(), outError) &&
                  (FlushFileBuffers(hFile) != FALSE);
        if (!ok) {
            hFile.close();
            DeleteFileW(ToLongPath(tmpPath).c_str());
            if (outError.empty()) outError = sysclean::i18n::Text(L"写入 CSV 缓冲区失败");
            return false;
        }
    }

    if (!MoveFileExW(ToLongPath(tmpPath).c_str(),
                     ToLongPath(resolved).c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        outError = sysclean::i18n::Text(L"提交导出 CSV 文件失败 (") + std::to_wstring(GetLastError()) + L"): " + resolved;
        DeleteFileW(ToLongPath(tmpPath).c_str());
        return false;
    }
    return true;
}

bool OperationHistory::PruneExpired(
    size_t& outRemovedFiles,
    std::wstring& outError,
    uint64_t nowUnixOverride) const {
    outRemovedFiles = 0;
    outError.clear();
    if (historyDir_.empty()) {
        outError = sysclean::i18n::Text(L"历史记录目录不能为空");
        return false;
    }
    if (!PathExistsRaw(historyDir_)) {
        return true;
    }
    DWORD dirAttrs = GetFileAttributesW(ToLongPath(historyDir_).c_str());
    if (dirAttrs == INVALID_FILE_ATTRIBUTES || IsReparsePoint(dirAttrs) || !(dirAttrs & FILE_ATTRIBUTE_DIRECTORY)) {
        outError = sysclean::i18n::Text(L"历史记录目录无效或为重解析点: ") + historyDir_;
        return false;
    }

    MutexLockGuard lock(MakeHistoryLockName(historyDir_));
    if (!lock.locked) {
        outError = sysclean::i18n::Text(L"获取历史记录跨进程锁超时");
        return false;
    }

    uint64_t now = (nowUnixOverride > 0) ? nowUnixOverride : NowUnixSeconds();
    uint64_t retainSec = static_cast<uint64_t>(retentionDays_ > 0 ? retentionDays_ : kDefaultHistoryRetentionDays) * kSecondsPerDay;
    if (now <= retainSec) return true;
    uint64_t cutoff = now - retainSec;

    std::wstring search = JoinPath(ToLongPath(historyDir_), L"history_*.jsonl");
    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, 0));
    if (fg.valid()) {
        do {
            if ((wfd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
                continue;
            }
            int y = 0, m = 0;
            uint64_t endUnix = 0;
            if (ParseMonthlyLogYearMonth(wfd.cFileName, y, m) &&
                MonthEndUnixSeconds(y, m, endUnix) &&
                endUnix < cutoff) {
                std::wstring full = JoinPath(historyDir_, wfd.cFileName);
                if (DeleteFileW(ToLongPath(full).c_str())) {
                    ++outRemovedFiles;
                } else {
                    outError = sysclean::i18n::Text(L"删除过期历史日志失败: ") + full;
                    return false;
                }
            }
        } while (FindNextFileW(fg, &wfd));
    }
    return true;
}

bool OperationHistory::ClearHistory(size_t& outRemovedFiles, std::wstring& outError) const {
    outRemovedFiles = 0;
    outError.clear();
    if (historyDir_.empty()) {
        outError = sysclean::i18n::Text(L"历史记录目录不能为空");
        return false;
    }
    if (!PathExistsRaw(historyDir_)) {
        return true;
    }
    DWORD dirAttrs = GetFileAttributesW(ToLongPath(historyDir_).c_str());
    if (dirAttrs == INVALID_FILE_ATTRIBUTES || IsReparsePoint(dirAttrs) || !(dirAttrs & FILE_ATTRIBUTE_DIRECTORY)) {
        outError = sysclean::i18n::Text(L"历史记录目录无效或为重解析点: ") + historyDir_;
        return false;
    }

    MutexLockGuard lock(MakeHistoryLockName(historyDir_));
    if (!lock.locked) {
        outError = sysclean::i18n::Text(L"获取历史记录跨进程锁超时");
        return false;
    }

    std::wstring search = JoinPath(ToLongPath(historyDir_), L"history_*.jsonl");
    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, 0));
    if (fg.valid()) {
        do {
            if ((wfd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
                continue;
            }
            int y = 0, m = 0;
            if (!ParseMonthlyLogYearMonth(wfd.cFileName, y, m)) {
                continue; // Never delete unrelated files
            }
            std::wstring full = JoinPath(historyDir_, wfd.cFileName);
            if (DeleteFileW(ToLongPath(full).c_str())) {
                ++outRemovedFiles;
            } else {
                outError = sysclean::i18n::Text(L"清理历史日志文件失败 (") + std::to_wstring(GetLastError()) + L"): " + full;
                return false;
            }
        } while (FindNextFileW(fg, &wfd));
    }
    return true;
}

std::vector<std::wstring> OperationHistory::CollectTrustedBackupDigests(const std::wstring& backupPath) const {
    std::vector<std::wstring> digests;
    std::vector<HistoryRecord> records;
    size_t skipped = 0;
    std::wstring err;
    if (!LoadAll(records, skipped, err)) {
        return digests;
    }

    std::wstring targetKey;
    if (!backupPath.empty()) {
        std::wstring resolved;
        if (ResolveFullPathNoAds(backupPath, resolved, err)) {
            targetKey = CanonicalKey(resolved);
        } else {
            targetKey = CanonicalKey(backupPath);
        }
    }

    std::unordered_set<std::wstring> seen;
    for (const auto& r : records) {
        if (r.backupSha256.size() != 64) continue;
        if (!targetKey.empty()) {
            std::wstring recKey;
            std::wstring recResolved;
            if (ResolveFullPathNoAds(r.backupFile, recResolved, err)) {
                recKey = CanonicalKey(recResolved);
            } else {
                recKey = CanonicalKey(r.backupFile);
            }
            if (recKey != targetKey) continue;
        }
        std::wstring low = ToLowerTrim(r.backupSha256);
        if (seen.insert(low).second) {
            digests.push_back(std::move(low));
        }
    }
    return digests;
}

