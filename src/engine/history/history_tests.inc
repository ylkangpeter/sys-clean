// ---------- Free helper ----------

void RecordOperation(
    const std::wstring& action,
    const std::wstring& target,
    const std::wstring& status,
    uint64_t count,
    uint64_t freed,
    uint64_t recycled,
    const std::wstring& detail,
    const std::wstring& backup) {
    if(suppressHistoryForTests)return;
    try {
        OperationHistory history;
        HistoryRecord rec;
        rec.action = action;
        rec.target = target;
        rec.status = status;
        rec.itemCount = count;
        rec.bytesFreed = freed;
        rec.bytesRecycled = recycled;
        rec.detail = detail;
        rec.backupFile = backup;
        std::wstring ignoredErr;
        history.Append(rec, ignoredErr);
    } catch (...) {
        // Never throw from fire-and-forget operation hook.
    }
}

// ---------- Isolated regression test ----------

bool TestHistory(std::string& error) {
    error.clear();
    auto Fail = [&](const std::string& msg) {
        error = msg;
        return false;
    };

    std::wstring guid;
    if (!GenerateGuidHex(guid)) {
        return Fail("Cannot generate sandbox GUID");
    }
    std::wstring tempRoot = GetEnvVar(L"TEMP");
    if (tempRoot.empty()) {
        return Fail("TEMP environment variable is empty");
    }

    std::wstring sandbox = JoinPath(tempRoot, L"SysClean_HistoryTest_" + guid);
    std::wstring histDir = JoinPath(sandbox, L"History");
    std::wstring backupDir = JoinPath(sandbox, L"Backups");
    std::wstring regSandbox = L"Software\\SysClean_HistoryTest_" + guid;
    std::wstring regTarget = regSandbox + L"\\TargetKey";
    std::wstring regAbsentKey = regSandbox + L"\\AbsentKey";

    std::wstring dirErr;
    if (!EnsureDirRecursiveSafe(histDir, dirErr) || !EnsureDirRecursiveSafe(backupDir, dirErr)) {
        return Fail("Failed to create sandbox directories");
    }

    struct CleanupGuard {
        std::wstring dir;
        std::wstring regKey;
        ~CleanupGuard() {
            std::atomic<bool> cancel{false};
            DeleteStats st;
            if (!dir.empty() && IsDirectoryRaw(dir)) {
                DeleteDirectoryContentsFast(dir, cancel, st, true);
            }
            if (!regKey.empty()) {
                RegDeleteTreeW(HKEY_CURRENT_USER, regKey.c_str());
            }
        }
    } guard{sandbox, regSandbox};

    // 1. OperationHistory append, secret/command stripping, load, filter, search, details
    OperationHistory hist(histDir, 90);
    std::wstring opErr;
    const uint64_t baseTs = 1798329600ULL; // 2026-12-27 00:00:00 UTC

    HistoryRecord r1;
    r1.timestampUnix = baseTs;
    r1.action = L"清理垃圾";
    r1.target = L"C:\\Temp\\demo";
    r1.status = L"成功";
    r1.itemCount = 12;
    r1.bytesFreed = 4096;
    r1.bytesRecycled = 8192;
    r1.detail = L"password=TopSecret123 Bearer eyJhbGciOiJIUzI1NiJ9 api_key=\"myKey99\" powershell -EncodedCommand AAAA";
    if (!hist.Append(r1, opErr)) {
        return Fail("Append r1 failed: " + WideToUtf8(opErr));
    }

    HistoryRecord r2;
    r2.timestampUnix = baseTs + 60;
    r2.action = L"安全扫描";
    r2.target = L"=CMD|' /C calc'!A0";
    r2.status = L"失败";
    r2.detail = L"+1+1,带\"引号\"与逗号";
    if (!hist.Append(r2, opErr)) {
        return Fail("Append r2 failed: " + WideToUtf8(opErr));
    }

    // 2. Corrupt JSONL lines must be skipped gracefully while preserving valid lines
    std::wstring monthFile = JoinPath(histDir, MonthlyLogFileName(baseTs));
    {
        HandleGuard hf(CreateFileW(ToLongPath(monthFile).c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                                   nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!hf.valid()) return Fail("Cannot open monthly log for corruption test");
        LARGE_INTEGER end = {};
        SetFilePointerEx(hf, end, nullptr, FILE_END);
        std::string corrupt =
            "{not json at all\n"
            "{\"v\":99,\"ts\":1798329660,\"action\":\"bad\",\"status\":\"ok\"}\n"
            "{\"v\":1,\"ts\":1798329660,\"action\":\"trunc\n";
        std::wstring werr;
        if (!WriteAllBytes(hf, reinterpret_cast<const BYTE*>(corrupt.data()), corrupt.size(), werr)) {
            return Fail("Failed to inject corrupt lines");
        }
    }

    std::vector<HistoryRecord> loaded;
    size_t skipped = 0;
    if (!hist.LoadAll(loaded, skipped, opErr)) {
        return Fail("LoadAll failed: " + WideToUtf8(opErr));
    }
    if (loaded.size() != 2 || skipped != 3) {
        return Fail("Expected 2 valid and 3 skipped corrupt lines, got valid=" +
                    std::to_string(loaded.size()) + " skipped=" + std::to_string(skipped));
    }
    // Newest first
    if (loaded[0].action != L"安全扫描" || loaded[1].action != L"清理垃圾") {
        return Fail("History sort order mismatch");
    }
    // Secret & command redaction check
    const std::wstring& d1 = loaded[1].detail;
    if (d1.find(L"TopSecret123") != std::wstring::npos ||
        d1.find(L"eyJhbGciOiJIUzI1NiJ9") != std::wstring::npos ||
        d1.find(L"myKey99") != std::wstring::npos ||
        d1.find(L"EncodedCommand") != std::wstring::npos ||
        d1.find(L"***") == std::wstring::npos ||
        d1.find(L"命令行已脱敏") == std::wstring::npos) {
        return Fail("Secret or command sanitization failed: " + WideToUtf8(d1));
    }

    HistoryFilter flt;
    flt.searchText = L"temp\\demo";
    flt.statusFilter = L"成功";
    auto filtered = hist.Filter(loaded, flt);
    if (filtered.size() != 1 || filtered[0].itemCount != 12) {
        return Fail("History filter/search mismatch");
    }
    if (OperationHistory::FormatDetails(filtered[0]).find(L"清理垃圾") == std::wstring::npos) {
        return Fail("FormatDetails missing action text");
    }

    // 3. Safe CSV export (UTF-8 BOM + formula injection neutralization)
    std::wstring csvPath = JoinPath(sandbox, L"export.csv");
    if (!OperationHistory::ExportCsv(loaded, csvPath, opErr)) {
        return Fail("ExportCsv failed: " + WideToUtf8(opErr));
    }
    std::vector<BYTE> csvBytes;
    uint64_t dummyWrite = 0;
    if (!ReadRegularFileBytesNoReparse(csvPath, 1024 * 1024, csvBytes, dummyWrite, opErr)) {
        return Fail("Cannot read exported CSV");
    }
    if (csvBytes.size() < 3 || csvBytes[0] != 0xEF || csvBytes[1] != 0xBB || csvBytes[2] != 0xBF) {
        return Fail("Exported CSV missing UTF-8 BOM");
    }
    std::string csvText(reinterpret_cast<const char*>(csvBytes.data() + 3), csvBytes.size() - 3);
    if (csvText.find("\"'=CMD|' /C calc'!A0\"") == std::string::npos ||
        csvText.find("\"'+1+1,") == std::string::npos ||
        csvText.find("\"\"引号\"\"") == std::string::npos) {
        return Fail("CSV formula neutralization or RFC4180 escaping failed");
    }

    // 4. Retention pruning & ClearHistory must not touch unrelated files
    std::wstring oldLog = JoinPath(histDir, L"history_202501.jsonl");
    std::wstring unrelated = JoinPath(histDir, L"keep_me.txt");
    const char* sampleLine = "{\"v\":1,\"ts\":1735689600,\"action\":\"old\",\"status\":\"ok\"}\n";
    if (!WriteRawFileForTest(oldLog, sampleLine, strlen(sampleLine)) ||
        !WriteRawFileForTest(unrelated, "keep", 4)) {
        return Fail("Failed to create retention fixtures");
    }
    size_t pruned = 0;
    if (!hist.PruneExpired(pruned, opErr, baseTs) || pruned != 1 || PathExistsRaw(oldLog) || !PathExistsRaw(unrelated)) {
        return Fail("PruneExpired mismatch");
    }
    size_t cleared = 0;
    if (!hist.ClearHistory(cleared, opErr) || cleared != 1 || PathExistsRaw(monthFile) || !PathExistsRaw(unrelated)) {
        return Fail("ClearHistory must remove only monthly logs and preserve unrelated files");
    }

    // 5. BackupManager discovery, validation, deletion-directive rejection, corrupt file rejection
    std::wstring validReg = JoinPath(backupDir, L"valid_backup.reg");
    std::wstring untrustedReg = JoinPath(backupDir, L"untrusted_backup.reg");
    std::wstring delKeyReg = JoinPath(backupDir, L"bad_del_key.reg");
    std::wstring delValReg = JoinPath(backupDir, L"bad_del_val.reg");
    std::wstring corruptReg = JoinPath(backupDir, L"corrupt.reg");
    std::wstring outsideReg = JoinPath(sandbox, L"outside.reg");

    std::wstring validRegText =
        L"Windows Registry Editor Version 5.00\r\n\r\n"
        L"[HKEY_CURRENT_USER\\" + regTarget + L"]\r\n"
        L"@=\"默认测试值\"\r\n"
        L"\"ExistingVal\"=\"new_chinese_中文\"\r\n"
        L"\"NewVal\"=\"created_val\"\r\n"
        L"\"NumVal\"=dword:0000007b\r\n"
        L"\"BinVal\"=hex:01,02,ab,\\\r\n"
        L"  cd\r\n\r\n"
        L"[HKEY_CURRENT_USER\\" + regAbsentKey + L"]\r\n"
        L"\"SubStr\"=\"hello\"\r\n\r\n";

    std::wstring untrustedRegText =
        L"Windows Registry Editor Version 5.00\r\n\r\n"
        L"[HKEY_CURRENT_USER\\" + regTarget + L"]\r\n"
        L"\"UntrustedVal\"=\"yes\"\r\n\r\n";

    std::wstring delKeyRegText =
        L"Windows Registry Editor Version 5.00\r\n\r\n"
        L"[-HKEY_CURRENT_USER\\" + regTarget + L"]\r\n\r\n";

    std::wstring delValRegText =
        L"Windows Registry Editor Version 5.00\r\n\r\n"
        L"[HKEY_CURRENT_USER\\" + regTarget + L"]\r\n"
        L"\"ExistingVal\"=-\r\n\r\n";

    if (!WriteUtf16RegForTest(validReg, validRegText) ||
        !WriteUtf16RegForTest(untrustedReg, untrustedRegText) ||
        !WriteUtf16RegForTest(delKeyReg, delKeyRegText) ||
        !WriteUtf16RegForTest(delValReg, delValRegText) ||
        !WriteRawFileForTest(corruptReg, "not utf16", 9) ||
        !WriteUtf16RegForTest(outsideReg, untrustedRegText)) {
        return Fail("Failed to create test .reg files");
    }

    // Seed current HKCU sandbox state before import
    {
        HKeyGuard hSeed;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, regTarget.c_str(), 0, nullptr, 0, KEY_WRITE | KEY_WOW64_64KEY, nullptr, &hSeed, nullptr) != ERROR_SUCCESS) {
            return Fail("Failed to create HKCU sandbox target key");
        }
        const wchar_t* oldVal = L"old_value";
        RegSetValueExW(hSeed, L"ExistingVal", 0, REG_SZ,
                       reinterpret_cast<const BYTE*>(oldVal),
                       static_cast<DWORD>((wcslen(oldVal) + 1) * sizeof(wchar_t)));
        DWORD oldNum = 42;
        RegSetValueExW(hSeed, L"NumVal", 0, REG_DWORD,
                       reinterpret_cast<const BYTE*>(&oldNum), sizeof(DWORD));
    }

    BackupManager bm(backupDir, histDir);
    std::vector<BackupFileInfo> discovered;
    if (!bm.Discover(discovered, opErr) || discovered.size() != 5) {
        return Fail("BackupManager::Discover expected 5 files, got " + std::to_string(discovered.size()));
    }

    // Reject path outside backupDir
    BackupFileInfo outInfo;
    if (bm.InspectFile(outsideReg, outInfo, opErr)) {
        return Fail("InspectFile must reject .reg outside backupDir");
    }
    if (bm.DeleteBackup(outsideReg, opErr)) {
        return Fail("DeleteBackup must reject .reg outside backupDir");
    }

    // Reject deletion directives & corrupt file
    auto alwaysYes = [](const BackupImportConfirmRequest&) { return true; };
    if (bm.ImportBackup(delKeyReg, alwaysYes, alwaysYes).succeeded ||
        bm.ImportBackup(delValReg, alwaysYes, alwaysYes).succeeded ||
        bm.ImportBackup(corruptReg, alwaysYes, alwaysYes).succeeded) {
        return Fail("ImportBackup must reject deletion directives and corrupt files");
    }

    // Unknown origin requires additional confirmation
    bool sawExtraPrompt = false;
    auto cancelExtra = [&](const BackupImportConfirmRequest& req) {
        if (req.requiresUnknownOriginConfirm) sawExtraPrompt = true;
        return false;
    };
    BackupImportResult cancelRes = bm.ImportBackup(validReg, alwaysYes, cancelExtra);
    if (!cancelRes.cancelled || cancelRes.succeeded || !sawExtraPrompt || !cancelRes.rollbackBackupFile.empty()) {
        return Fail("Unknown origin backup must require extra confirmation before modifying registry");
    }

    // Record validReg digest in sandbox OperationHistory so it becomes trusted origin
    std::wstring validSha;
    if (!BackupManager::ComputeFileSha256(validReg, validSha, opErr)) {
        return Fail("ComputeFileSha256 failed");
    }
    HistoryRecord trustRec;
    trustRec.action = L"清理垃圾";
    trustRec.target = L"HKCU sandbox";
    trustRec.status = L"成功";
    trustRec.backupFile = validReg;
    trustRec.backupSha256 = validSha;
    if (!hist.Append(trustRec, opErr)) {
        return Fail("Failed to record trusted backup digest");
    }

    BackupFileInfo validInfo;
    if (!bm.InspectFile(validReg, validInfo, opErr) ||
        !validInfo.isUtf16Le || !validInfo.hasValidHeader ||
        validInfo.hasUnsafeDirectives || !validInfo.trustedOrigin ||
        validInfo.keyCount != 2 || validInfo.valueCount != 6) {
        return Fail("InspectFile metadata mismatch for trusted validReg");
    }

    // Import trusted validReg -> single confirmation only, mandatory rollback with absent notes
    bool sawUnexpectedExtra = false;
    BackupImportResult impRes = bm.ImportBackup(
        validReg,
        alwaysYes,
        [&](const BackupImportConfirmRequest&) {
            sawUnexpectedExtra = true;
            return false;
        });
    if (!impRes.succeeded || sawUnexpectedExtra || impRes.keysProcessed != 2 || impRes.valuesApplied != 6) {
        return Fail("Trusted backup import failed: " + WideToUtf8(impRes.error));
    }
    if (impRes.rollbackBackupFile.empty() || !PathExistsRaw(impRes.rollbackBackupFile)) {
        return Fail("Mandatory rollback .reg file was not created");
    }

    // Verify rollback file contents & absent-target notes
    std::vector<BYTE> rbBytes;
    if (!ReadRegularFileBytesNoReparse(impRes.rollbackBackupFile, 1024 * 1024, rbBytes, dummyWrite, opErr) ||
        rbBytes.size() < 4 || rbBytes[0] != 0xFF || rbBytes[1] != 0xFE) {
        return Fail("Rollback .reg is missing or not UTF-16LE");
    }
    std::wstring rbText(reinterpret_cast<const wchar_t*>(rbBytes.data() + 2), (rbBytes.size() - 2) / sizeof(wchar_t));
    if (rbText.find(L"old_value") == std::wstring::npos ||
        rbText.find(L"dword:0000002a") == std::wstring::npos ||
        rbText.find(L"缺失值") == std::wstring::npos ||
        rbText.find(L"缺失键") == std::wstring::npos ||
        impRes.notes.size() < 2) {
        return Fail("Rollback .reg missing prior values or absent-target notes");
    }

    // Verify imported HKCU sandbox values
    std::wstring gotStr, gotDef, gotSub;
    DWORD gotDword = 0;
    if (!ReadRegString(HKEY_CURRENT_USER, regTarget, L"ExistingVal", KEY_WOW64_64KEY, gotStr) ||
        gotStr != L"new_chinese_中文" ||
        !ReadRegString(HKEY_CURRENT_USER, regTarget, nullptr, KEY_WOW64_64KEY, gotDef) ||
        gotDef != L"默认测试值" ||
        !ReadRegDword(HKEY_CURRENT_USER, regTarget, L"NumVal", KEY_WOW64_64KEY, gotDword) ||
        gotDword != 0x7b ||
        !ReadRegString(HKEY_CURRENT_USER, regAbsentKey, L"SubStr", KEY_WOW64_64KEY, gotSub) ||
        gotSub != L"hello") {
        return Fail("Imported HKCU sandbox registry values mismatch");
    }

    // Verify REG_BINARY line continuation imported accurately
    {
        HKeyGuard hChk;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, regTarget.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hChk) != ERROR_SUCCESS) {
            return Fail("Cannot open HKCU sandbox key to verify REG_BINARY");
        }
        BYTE binBuf[16] = {};
        DWORD binType = 0;
        DWORD binLen = sizeof(binBuf);
        if (RegQueryValueExW(hChk, L"BinVal", nullptr, &binType, binBuf, &binLen) != ERROR_SUCCESS ||
            binType != REG_BINARY || binLen != 4 ||
            binBuf[0] != 0x01 || binBuf[1] != 0x02 || binBuf[2] != 0xAB || binBuf[3] != 0xCD) {
            return Fail("REG_BINARY line-continuation import mismatch");
        }
    }

    // Untrusted import succeeds only when extra confirmation returns true
    BackupImportResult untrustedOk = bm.ImportBackup(untrustedReg, alwaysYes, alwaysYes);
    if (!untrustedOk.succeeded || untrustedOk.rollbackBackupFile.empty() || !PathExistsRaw(untrustedOk.rollbackBackupFile)) {
        return Fail("Untrusted import with double confirmation failed");
    }

    // Individual backup deletion
    if (!bm.DeleteBackup(corruptReg, opErr) || PathExistsRaw(corruptReg) || !PathExistsRaw(validReg)) {
        return Fail("DeleteBackup failed to delete only the specified file");
    }

    return true;
}

