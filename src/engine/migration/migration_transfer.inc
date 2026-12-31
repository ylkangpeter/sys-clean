bool CheckKindPolicyAndConflicts(MigrationTargetKind kind, std::wstring& outErr) {
    outErr.clear();
    std::wstring profile = GetKnownFolder(FOLDERID_Profile);
    std::wstring roaming = GetKnownFolder(FOLDERID_RoamingAppData);
    std::wstring progData = GetKnownFolder(FOLDERID_ProgramData);
    std::wstring progFiles = GetKnownFolder(FOLDERID_ProgramFiles);

    if (kind == MigrationTargetKind::Downloads) {
        DWORD policyDword = 0;
        if ((ReadRegDword(HKEY_LOCAL_MACHINE, L"Software\\Policies\\Microsoft\\Windows\\Explorer",
                          L"DisablePersonalDirChange", 0, policyDword) && policyDword != 0) ||
            (ReadRegDword(HKEY_CURRENT_USER, L"Software\\Policies\\Microsoft\\Windows\\Explorer",
                          L"DisablePersonalDirChange", 0, policyDword) && policyDword != 0)) {
            outErr = sysclean::i18n::Text(L"检测到组策略限制修改个人目录，已跳过");
            return false;
        }
        return true;
    }

    if (kind == MigrationTargetKind::NpmCache) {
        bool machExists = false, machExp = false;
        std::wstring machVal;
        ReadRegStringWithType(HKEY_LOCAL_MACHINE, kMachineEnvKey, L"NPM_CONFIG_CACHE", machExists, machExp, machVal);
        if (machExists) {
            outErr = sysclean::i18n::Text(L"检测到系统级 NPM_CONFIG_CACHE 托管配置，已跳过");
            return false;
        }
        for (const auto& rc : {
                 JoinPath(progData, L"npm\\npmrc"),
                 JoinPath(roaming, L"npm\\etc\\npmrc"),
                 JoinPath(progFiles, L"nodejs\\node_modules\\npm\\npmrc")}) {
            std::wstring v;
            if (IniOrRcHasKey(rc, {L"cache"}, v)) {
                outErr = sysclean::i18n::Text(L"检测到全局 npmrc 配置 cache=") + v + sysclean::i18n::Text(L"，已跳过");
                return false;
            }
        }
        std::wstring userRcCache;
        if (IniOrRcHasKey(JoinPath(profile, L".npmrc"), {L"cache"}, userRcCache)) {
            outErr = sysclean::i18n::Text(L"检测到用户 .npmrc 中显式配置了 cache=") + userRcCache + sysclean::i18n::Text(L"，避免与环境变量冲突已跳过");
            return false;
        }
        return true;
    }

    if (kind == MigrationTargetKind::PipCache) {
        bool machExists = false, machExp = false;
        std::wstring machVal;
        ReadRegStringWithType(HKEY_LOCAL_MACHINE, kMachineEnvKey, L"PIP_CACHE_DIR", machExists, machExp, machVal);
        if (machExists) {
            outErr = sysclean::i18n::Text(L"检测到系统级 PIP_CACHE_DIR 托管配置，已跳过");
            return false;
        }
        std::wstring globalIniVal;
        if (IniOrRcHasKey(JoinPath(progData, L"pip\\pip.ini"), {L"cache-dir", L"cache_dir"}, globalIniVal)) {
            outErr = sysclean::i18n::Text(L"检测到全局 pip.ini 配置 cache-dir=") + globalIniVal + sysclean::i18n::Text(L"，已跳过");
            return false;
        }
        std::wstring pipConfigEnv = GetEnvVar(L"PIP_CONFIG_FILE");
        if (!pipConfigEnv.empty()) {
            outErr = sysclean::i18n::Text(L"检测到自定义 PIP_CONFIG_FILE 环境变量，无法确定优先级，已跳过");
            return false;
        }
        std::wstring pipNoCache = ToLowerTrim(GetEnvVar(L"PIP_NO_CACHE_DIR"));
        if (pipNoCache == L"1" || pipNoCache == L"true" || pipNoCache == L"yes") {
            outErr = sysclean::i18n::Text(L"检测到 pip 禁用了缓存 (no-cache-dir)，已跳过");
            return false;
        }
        for (const auto& ini : {
                 JoinPath(roaming, L"pip\\pip.ini"),
                 JoinPath(profile, L"pip\\pip.ini"),
                 JoinPath(profile, L".config\\pip\\pip.ini")}) {
            std::wstring v;
            if (IniOrRcHasKey(ini, {L"cache-dir", L"cache_dir"}, v)) {
                outErr = sysclean::i18n::Text(L"检测到 pip.ini 显式配置 cache-dir=") + v + sysclean::i18n::Text(L"，避免冲突已跳过");
                return false;
            }
            if (IniOrRcHasKey(ini, {L"no-cache-dir", L"no_cache_dir"}, v)) {
                std::wstring lv = ToLowerTrim(v);
                if (lv == L"true" || lv == L"1" || lv == L"yes" || lv == L"on") {
                    outErr = sysclean::i18n::Text(L"检测到 pip 禁用了缓存 (no-cache-dir)，已跳过");
                    return false;
                }
            }
        }
        return true;
    }

    return true;
}

// ============================================================================
// Strict Tree Enumeration & Copy Helpers
// ============================================================================

struct TreeScanCounters {
    size_t skippedUnsupported = 0;
    size_t skippedLocked = 0;
    size_t skippedReparse = 0;
    size_t skippedHardlink = 0;
    size_t skippedStreams = 0;
    size_t skippedCloud = 0;
};

bool EnumerateTreeStrictImpl(
    const std::wstring& rootDir,
    const std::wstring& curRel,
    int depth,
    const std::atomic<bool>& cancelFlag,
    std::vector<MigrationFileRecord>& outFiles,
    TreeScanCounters& counters,
    std::vector<std::wstring>& outBlockers,
    bool& outCancelled) {
    if (cancelFlag.load(std::memory_order_relaxed)) {
        outCancelled = true;
        return false;
    }
    if (depth > kMaxTreeDepth) {
        ++counters.skippedUnsupported;
        outBlockers.push_back(sysclean::i18n::Text(L"目录层级超过安全限制 (") + std::to_wstring(kMaxTreeDepth) + L")：" + curRel);
        return false;
    }

    std::wstring curDir = curRel.empty() ? rootDir : JoinPath(rootDir, curRel);
    std::wstring search = JoinPath(ToLongPath(curDir), L"*");
    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH));
    if (!fg.valid()) {
        ++counters.skippedLocked;
        outBlockers.push_back(sysclean::i18n::Text(L"无法枚举目录：") + curDir + L" - " + FormatWinError(GetLastError()));
        return false;
    }

    do {
        if (cancelFlag.load(std::memory_order_relaxed)) {
            outCancelled = true;
            return false;
        }
        const wchar_t* name = wfd.cFileName;
        if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) {
            continue;
        }
        std::wstring childRel = curRel.empty() ? std::wstring(name) : (curRel + L"\\" + name);
        std::wstring childFull = JoinPath(rootDir, childRel);
        if (!IsValidRelativePath(childRel)) {
            ++counters.skippedUnsupported;
            outBlockers.push_back(sysclean::i18n::Text(L"发现非法/不支持的文件名：") + childRel);
            continue;
        }
        if (IsReparsePoint(wfd.dwFileAttributes)) {
            ++counters.skippedReparse;
            outBlockers.push_back(sysclean::i18n::Text(L"检测到符号链接/联接/重解析点，已阻断：") + childRel);
            continue;
        }
        if (IsCloudPlaceholder(wfd.dwFileAttributes)) {
            ++counters.skippedCloud;
            outBlockers.push_back(sysclean::i18n::Text(L"检测到云端占位符文件，已阻断：") + childRel);
            continue;
        }
        if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            bool hasAds = false;
            std::wstring adsErr;
            if (!HasAlternateDataStream(childFull, hasAds, adsErr)) {
                ++counters.skippedUnsupported;
                outBlockers.push_back(adsErr);
            } else if (hasAds) {
                ++counters.skippedStreams;
                outBlockers.push_back(sysclean::i18n::Text(L"检测到目录备用数据流 (ADS)，已阻断：") + childRel);
            }
            EnumerateTreeStrictImpl(rootDir, childRel, depth + 1, cancelFlag, outFiles, counters, outBlockers, outCancelled);
            if (outCancelled) return false;
            continue;
        }
        if (wfd.dwFileAttributes & (FILE_ATTRIBUTE_DEVICE | FILE_ATTRIBUTE_VIRTUAL)) {
            ++counters.skippedUnsupported;
            outBlockers.push_back(sysclean::i18n::Text(L"检测到不支持的特殊文件类型：") + childRel);
            continue;
        }

        if (outFiles.size() >= kMaxFilesPerMigration) {
            ++counters.skippedUnsupported;
            outBlockers.push_back(sysclean::i18n::Text(L"文件数量超过安全上限 (") + std::to_wstring(kMaxFilesPerMigration) + L")");
            return false;
        }

        HANDLE h = CreateFileW(
            ToLongPath(childFull).c_str(),
            GENERIC_READ,
            FILE_SHARE_READ,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            ++counters.skippedLocked;
            outBlockers.push_back(sysclean::i18n::Text(L"文件被锁定或无法读取：") + childRel + L" - " + FormatWinError(GetLastError()));
            continue;
        }
        HandleGuard hg(h);
        BY_HANDLE_FILE_INFORMATION info = {};
        if (!GetFileInformationByHandle(hg, &info)) {
            ++counters.skippedLocked;
            outBlockers.push_back(sysclean::i18n::Text(L"无法获取文件信息：") + childRel);
            continue;
        }
        if (IsReparsePoint(info.dwFileAttributes)) {
            ++counters.skippedReparse;
            outBlockers.push_back(sysclean::i18n::Text(L"检测到重解析点文件，已阻断：") + childRel);
            continue;
        }
        if (IsCloudPlaceholder(info.dwFileAttributes)) {
            ++counters.skippedCloud;
            outBlockers.push_back(sysclean::i18n::Text(L"检测到云端占位符文件，已阻断：") + childRel);
            continue;
        }
        if (info.nNumberOfLinks > 1) {
            ++counters.skippedHardlink;
            outBlockers.push_back(sysclean::i18n::Text(L"检测到硬链接文件（链接数=") + std::to_wstring(info.nNumberOfLinks) + sysclean::i18n::Text(L"），已阻断：") + childRel);
            continue;
        }
        hg.reset();

        bool hasAds = false;
        std::wstring adsErr;
        if (!HasAlternateDataStream(childFull, hasAds, adsErr)) {
            ++counters.skippedUnsupported;
            outBlockers.push_back(adsErr);
            continue;
        }
        if (hasAds) {
            ++counters.skippedStreams;
            outBlockers.push_back(sysclean::i18n::Text(L"检测到备用数据流 (ADS)，已阻断：") + childRel);
            continue;
        }

        MigrationFileRecord rec;
        rec.relPath = childRel;
        rec.sizeBytes = CombineFileSize(info.nFileSizeHigh, info.nFileSizeLow);
        rec.lastWriteUnix = FileTimeToUnixSeconds(info.ftLastWriteTime);
        rec.srcVolumeSerial = info.dwVolumeSerialNumber;
        rec.srcFileId = (static_cast<uint64_t>(info.nFileIndexHigh) << 32) | info.nFileIndexLow;
        outFiles.push_back(std::move(rec));
    } while (FindNextFileW(fg, &wfd));

    DWORD err = GetLastError();
    if (err != ERROR_NO_MORE_FILES && err != ERROR_SUCCESS) {
        ++counters.skippedLocked;
        outBlockers.push_back(sysclean::i18n::Text(L"枚举目录异常中断：") + curDir + L" - " + FormatWinError(err));
        return false;
    }
    return outBlockers.empty();
}

bool EnumerateTreeStrict(
    const std::wstring& rootDir,
    const std::atomic<bool>& cancelFlag,
    std::vector<MigrationFileRecord>& outFiles,
    TreeScanCounters& counters,
    std::vector<std::wstring>& outBlockers,
    bool& outCancelled) {
    outFiles.clear();
    outCancelled = false;
    EnumerateTreeStrictImpl(rootDir, L"", 0, cancelFlag, outFiles, counters, outBlockers, outCancelled);
    std::sort(outFiles.begin(), outFiles.end(), [](const MigrationFileRecord& a, const MigrationFileRecord& b) {
        return CanonicalKey(a.relPath) < CanonicalKey(b.relPath);
    });
    return !outCancelled && outBlockers.empty();
}

bool CopyFileToTempWithSha256(
    const std::wstring& srcPath,
    const std::wstring& dstPath,
    const std::wstring& tmpSuffix,
    bool expectSrcMeta,
    const MigrationFileRecord& expectedSrc,
    const std::atomic<bool>& cancelFlag,
    const std::function<void(uint64_t deltaBytes)>& onBytes,
    std::wstring& outTmpPath,
    std::string& outSha256,
    uint32_t& outDstVolSerial,
    uint64_t& outDstFileId,
    bool& outCancelled,
    std::wstring& outErr) {
    outTmpPath.clear();
    outSha256.clear();
    outDstVolSerial = 0;
    outDstFileId = 0;
    outCancelled = false;
    outErr.clear();

    std::wstring dstParent = GetParentDir(dstPath);
    if (!EnsureDirectoryRecursiveSafe(dstParent, outErr)) return false;

    HANDLE hSrc = CreateFileW(
        ToLongPath(srcPath).c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (hSrc == INVALID_HANDLE_VALUE) {
        outErr = sysclean::i18n::Text(L"无法打开源文件复制（可能被占用或已删除）：") + srcPath + L" - " + FormatWinError(GetLastError());
        return false;
    }
    HandleGuard srcGuard(hSrc);

    BY_HANDLE_FILE_INFORMATION srcInfo = {};
    if (!GetFileInformationByHandle(srcGuard, &srcInfo)) {
        outErr = sysclean::i18n::Text(L"无法读取源文件元数据：") + srcPath;
        return false;
    }
    if (IsReparsePoint(srcInfo.dwFileAttributes) || IsCloudPlaceholder(srcInfo.dwFileAttributes)) {
        outErr = sysclean::i18n::Text(L"源文件变为重解析点或云占位符，已中止：") + srcPath;
        return false;
    }
    if (srcInfo.nNumberOfLinks > 1) {
        outErr = sysclean::i18n::Text(L"源文件变为硬链接，已中止：") + srcPath;
        return false;
    }
    uint64_t srcSize = CombineFileSize(srcInfo.nFileSizeHigh, srcInfo.nFileSizeLow);
    uint64_t srcMtime = FileTimeToUnixSeconds(srcInfo.ftLastWriteTime);
    uint64_t srcId = (static_cast<uint64_t>(srcInfo.nFileIndexHigh) << 32) | srcInfo.nFileIndexLow;
    if (expectSrcMeta) {
        if (srcSize != expectedSrc.sizeBytes || srcMtime != expectedSrc.lastWriteUnix ||
            srcId != expectedSrc.srcFileId || srcInfo.dwVolumeSerialNumber != expectedSrc.srcVolumeSerial) {
            outErr = sysclean::i18n::Text(L"源文件在复制前发生变更，已安全中止：") + expectedSrc.relPath;
            return false;
        }
    }

    std::wstring tmpDst = dstPath + tmpSuffix + L"." + GenerateJournalId();
    HANDLE hDst = CreateFileW(
        ToLongPath(tmpDst).c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (hDst == INVALID_HANDLE_VALUE) {
        outErr = sysclean::i18n::Text(L"无法创建目标临时文件：") + tmpDst + L" - " + FormatWinError(GetLastError());
        return false;
    }
    HandleGuard dstGuard(hDst);

    auto cleanupTemp = [&]() {
        dstGuard.reset();
        DeleteFileW(ToLongPath(tmpDst).c_str());
    };

    BCryptAlgGuard alg;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg.h, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) {
        cleanupTemp();
        outErr = sysclean::i18n::Text(L"初始化 SHA-256 失败");
        return false;
    }
    BCryptHashGuard hash;
    if (!BCRYPT_SUCCESS(BCryptCreateHash(alg, &hash.h, nullptr, 0, nullptr, 0, 0))) {
        cleanupTemp();
        outErr = sysclean::i18n::Text(L"创建 SHA-256 上下文失败");
        return false;
    }

    std::vector<BYTE> buf(kCopyChunkBytes);
    uint64_t copiedTotal = 0;
    while (true) {
        if (cancelFlag.load(std::memory_order_relaxed)) {
            cleanupTemp();
            outCancelled = true;
            outErr = sysclean::i18n::Text(L"已取消复制");
            return false;
        }
        DWORD readBytes = 0;
        if (!ReadFile(srcGuard, buf.data(), static_cast<DWORD>(buf.size()), &readBytes, nullptr)) {
            cleanupTemp();
            outErr = sysclean::i18n::Text(L"读取源文件失败：") + srcPath + L" - " + FormatWinError(GetLastError());
            return false;
        }
        if (readBytes == 0) break;
        if (!BCRYPT_SUCCESS(BCryptHashData(hash, buf.data(), readBytes, 0))) {
            cleanupTemp();
            outErr = sysclean::i18n::Text(L"计算 SHA-256 失败：") + srcPath;
            return false;
        }
        DWORD written = 0;
        if (!WriteFile(dstGuard, buf.data(), readBytes, &written, nullptr) || written != readBytes) {
            cleanupTemp();
            outErr = sysclean::i18n::Text(L"写入目标文件失败（可能是空间不足）：") + dstPath + L" - " + FormatWinError(GetLastError());
            return false;
        }
        copiedTotal += readBytes;
        if (onBytes) onBytes(readBytes);
    }

    BY_HANDLE_FILE_INFORMATION srcAfter = {};
    if (!GetFileInformationByHandle(srcGuard, &srcAfter) ||
        CombineFileSize(srcAfter.nFileSizeHigh, srcAfter.nFileSizeLow) != srcSize ||
        FileTimeToUnixSeconds(srcAfter.ftLastWriteTime) != srcMtime ||
        copiedTotal != srcSize) {
        cleanupTemp();
        outErr = sysclean::i18n::Text(L"源文件在复制过程中发生变更，已安全中止：") + srcPath;
        return false;
    }

    BYTE digest[32] = {};
    if (!BCRYPT_SUCCESS(BCryptFinishHash(hash, digest, sizeof(digest), 0))) {
        cleanupTemp();
        outErr = sysclean::i18n::Text(L"完成 SHA-256 失败：") + srcPath;
        return false;
    }
    SetFileTime(dstGuard, &srcInfo.ftCreationTime, &srcInfo.ftLastAccessTime, &srcInfo.ftLastWriteTime);
    if (!FlushFileBuffers(dstGuard)) {
        cleanupTemp();
        outErr = sysclean::i18n::Text(L"刷盘目标文件失败：") + dstPath + L" - " + FormatWinError(GetLastError());
        return false;
    }

    BY_HANDLE_FILE_INFORMATION dstInfo = {};
    if (!GetFileInformationByHandle(dstGuard, &dstInfo)) {
        cleanupTemp();
        outErr = sysclean::i18n::Text(L"无法获取目标文件标识：") + dstPath;
        return false;
    }
    outDstVolSerial = dstInfo.dwVolumeSerialNumber;
    outDstFileId = (static_cast<uint64_t>(dstInfo.nFileIndexHigh) << 32) | dstInfo.nFileIndexLow;
    dstGuard.reset();

    outTmpPath = std::move(tmpDst);
    outSha256 = BytesToHexLower(digest, sizeof(digest));
    return true;
}

bool CopyFileWithSha256(
    const std::wstring& srcPath,
    const std::wstring& dstPath,
    const std::wstring& tmpSuffix,
    bool expectSrcMeta,
    const MigrationFileRecord& expectedSrc,
    const std::atomic<bool>& cancelFlag,
    const std::function<void(uint64_t deltaBytes)>& onBytes,
    std::string& outSha256,
    uint32_t& outDstVolSerial,
    uint64_t& outDstFileId,
    bool& outCancelled,
    std::wstring& outErr) {
    std::wstring tmpDst;
    if (!CopyFileToTempWithSha256(srcPath, dstPath, tmpSuffix, expectSrcMeta, expectedSrc,
                                  cancelFlag, onBytes, tmpDst, outSha256,
                                  outDstVolSerial, outDstFileId, outCancelled, outErr)) {
        return false;
    }
    if (!MoveFileExW(ToLongPath(tmpDst).c_str(), ToLongPath(dstPath).c_str(),
                     (expectSrcMeta ? 0 : MOVEFILE_REPLACE_EXISTING) | MOVEFILE_WRITE_THROUGH)) {
        outErr = sysclean::i18n::Text(L"原子落盘目标文件失败：") + dstPath + L" - " + FormatWinError(GetLastError());
        DeleteFileW(ToLongPath(tmpDst).c_str());
        outSha256.clear();
        return false;
    }
    return true;
}

void EmitProgress(
    const MigrationProgressCallback& cb,
    MigrationPhase phase,
    const std::wstring& stageText,
    const std::wstring& currentPath,
    uint64_t bytesDone,
    uint64_t bytesTotal,
    size_t filesDone,
    size_t filesTotal) {
    if (!cb) return;
    MigrationProgress p;
    p.phase = phase;
    p.stageText = stageText;
    p.currentPath = currentPath;
    p.bytesDone = bytesDone;
    p.bytesTotal = bytesTotal;
    p.filesDone = filesDone;
    p.filesTotal = filesTotal;
    if (bytesTotal > 0) {
        p.progress01 = std::min(1.0, static_cast<double>(bytesDone) / static_cast<double>(bytesTotal));
    } else if (filesTotal > 0) {
        p.progress01 = std::min(1.0, static_cast<double>(filesDone) / static_cast<double>(filesTotal));
    } else {
        p.progress01 = 1.0;
    }
    cb(p);
}

