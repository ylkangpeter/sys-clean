
constexpr size_t kMaxHistoryFileBytes = 16ULL * 1024 * 1024;
constexpr size_t kMaxBackupFileBytes = 32ULL * 1024 * 1024;
constexpr size_t kMaxBackupSections = 4096;
constexpr size_t kMaxBackupValues = 20000;
constexpr size_t kMaxPreviewChars = 4096;
constexpr DWORD kHistoryLockTimeoutMs = 10000;
constexpr uint64_t kSecondsPerDay = 86400ULL;

struct HandleGuard {
    HANDLE h = INVALID_HANDLE_VALUE;
    explicit HandleGuard(HANDLE handle = INVALID_HANDLE_VALUE) : h(handle) {}
    ~HandleGuard() {
        if (h != INVALID_HANDLE_VALUE && h != nullptr) CloseHandle(h);
    }
    HandleGuard(const HandleGuard&) = delete;
    HandleGuard& operator=(const HandleGuard&) = delete;
    void close() {
        if (h != INVALID_HANDLE_VALUE && h != nullptr) {
            CloseHandle(h);
            h = INVALID_HANDLE_VALUE;
        }
    }
    bool valid() const { return h != INVALID_HANDLE_VALUE && h != nullptr; }
    operator HANDLE() const { return h; }
};

struct MutexLockGuard {
    HANDLE hMutex = nullptr;
    bool locked = false;

    explicit MutexLockGuard(const std::wstring& mutexName) {
        hMutex = CreateMutexW(nullptr, FALSE, mutexName.c_str());
        if (!hMutex) return;
        DWORD wait = WaitForSingleObject(hMutex, kHistoryLockTimeoutMs);
        if (wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED) {
            locked = true;
        }
    }

    ~MutexLockGuard() {
        if (locked && hMutex) {
            ReleaseMutex(hMutex);
        }
        if (hMutex) {
            CloseHandle(hMutex);
        }
    }

    MutexLockGuard(const MutexLockGuard&) = delete;
    MutexLockGuard& operator=(const MutexLockGuard&) = delete;
};

struct BcryptAlgGuard {
    BCRYPT_ALG_HANDLE h = nullptr;
    ~BcryptAlgGuard() {
        if (h) BCryptCloseAlgorithmProvider(h, 0);
    }
};

struct BcryptHashGuard {
    BCRYPT_HASH_HANDLE h = nullptr;
    ~BcryptHashGuard() {
        if (h) BCryptDestroyHash(h);
    }
};

std::wstring BytesToHexLowerW(const BYTE* data, size_t len) {
    static constexpr wchar_t kHex[] = L"0123456789abcdef";
    std::wstring out;
    out.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out[i * 2] = kHex[(data[i] >> 4) & 0xF];
        out[i * 2 + 1] = kHex[data[i] & 0xF];
    }
    return out;
}

bool ComputeSha256Bytes(const BYTE* data, size_t len, std::wstring& outHex, std::wstring& outError) {
    outHex.clear();
    outError.clear();

    BcryptAlgGuard alg;
    NTSTATUS st = BCryptOpenAlgorithmProvider(&alg.h, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (!BCRYPT_SUCCESS(st) || !alg.h) {
        outError = sysclean::i18n::Text(L"初始化 SHA-256 哈希算法失败");
        return false;
    }

    BcryptHashGuard hash;
    st = BCryptCreateHash(alg.h, &hash.h, nullptr, 0, nullptr, 0, 0);
    if (!BCRYPT_SUCCESS(st) || !hash.h) {
        outError = sysclean::i18n::Text(L"创建 SHA-256 哈希句柄失败");
        return false;
    }

    size_t offset = 0;
    while (offset < len) {
        size_t chunk = std::min<size_t>(len - offset, 64 * 1024 * 1024);
        st = BCryptHashData(hash.h, const_cast<PUCHAR>(data + offset), static_cast<ULONG>(chunk), 0);
        if (!BCRYPT_SUCCESS(st)) {
            outError = sysclean::i18n::Text(L"计算 SHA-256 数据摘要失败");
            return false;
        }
        offset += chunk;
    }

    BYTE digest[32] = {};
    st = BCryptFinishHash(hash.h, digest, sizeof(digest), 0);
    if (!BCRYPT_SUCCESS(st)) {
        outError = sysclean::i18n::Text(L"完成 SHA-256 摘要计算失败");
        return false;
    }

    outHex = BytesToHexLowerW(digest, sizeof(digest));
    return true;
}

std::wstring MakeHistoryLockName(const std::wstring& historyDir) {
    std::string keyUtf8 = WideToUtf8(CanonicalKey(historyDir));
    std::wstring hex;
    std::wstring err;
    if (!ComputeSha256Bytes(reinterpret_cast<const BYTE*>(keyUtf8.data()), keyUtf8.size(), hex, err)) {
        return L"Local\\SysClean_HistoryLock_Default";
    }
    return L"Local\\SysClean_HistoryLock_" + hex.substr(0, 24);
}

bool GenerateGuidHex(std::wstring& outHex) {
    GUID guid = {};
    if (FAILED(CoCreateGuid(&guid))) {
        return false;
    }
    wchar_t buf[40] = {};
    swprintf(buf, 40, L"%08x%04x%04x%02x%02x%02x%02x%02x%02x%02x%02x",
             guid.Data1, guid.Data2, guid.Data3,
             guid.Data4[0], guid.Data4[1], guid.Data4[2], guid.Data4[3],
             guid.Data4[4], guid.Data4[5], guid.Data4[6], guid.Data4[7]);
    outHex = buf;
    return true;
}

bool EnsureDirRecursiveSafe(const std::wstring& dir, std::wstring& outError) {
    if (dir.empty()) {
        outError = sysclean::i18n::Text(L"目录路径不能为空");
        return false;
    }
    std::wstring norm = TrimTrailingSlash(NormalizeSlashes(dir));
    DWORD attrs = GetFileAttributesW(ToLongPath(norm).c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        if (IsReparsePoint(attrs)) {
            outError = sysclean::i18n::Text(L"拒绝使用重解析点/符号链接目录: ") + norm;
            return false;
        }
        if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            return true;
        }
        outError = sysclean::i18n::Text(L"目标路径不是目录: ") + norm;
        return false;
    }

    std::wstring parent = GetParentDir(norm);
    if (!parent.empty() && !EqualsI(parent, norm)) {
        if (!EnsureDirRecursiveSafe(parent, outError)) {
            return false;
        }
    }
    if (CreateDirectoryW(ToLongPath(norm).c_str(), nullptr) != FALSE) {
        return true;
    }
    DWORD err = GetLastError();
    if (err == ERROR_ALREADY_EXISTS) {
        DWORD recheck = GetFileAttributesW(ToLongPath(norm).c_str());
        if (recheck != INVALID_FILE_ATTRIBUTES &&
            !IsReparsePoint(recheck) &&
            (recheck & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            return true;
        }
    }
    outError = sysclean::i18n::Text(L"创建目录失败 (") + std::to_wstring(err) + L"): " + norm;
    return false;
}

bool ResolveFullPathNoAds(const std::wstring& rawPath, std::wstring& outFull, std::wstring& outError) {
    outFull.clear();
    if (rawPath.empty()) {
        outError = sysclean::i18n::Text(L"路径不能为空");
        return false;
    }
    if (rawPath.find(L'\0') != std::wstring::npos) {
        outError = sysclean::i18n::Text(L"路径包含非法空字符");
        return false;
    }
    for (wchar_t c : rawPath) {
        if (c < 0x20) {
            outError = sysclean::i18n::Text(L"路径包含非法控制字符");
            return false;
        }
    }

    std::wstring norm = NormalizeSlashes(rawPath);
    if (StartsWithI(norm, L"\\\\?\\")) {
        norm = norm.substr(4);
    }
    // Reject alternate data streams (allow ':' only as drive letter separator at index 1).
    size_t colonPos = norm.find(L':');
    if (colonPos != std::wstring::npos) {
        if (colonPos != 1 || norm.find(L':', 2) != std::wstring::npos) {
            outError = sysclean::i18n::Text(L"拒绝访问包含备用数据流(ADS)或非法冒号的路径");
            return false;
        }
    }

    DWORD needed = GetFullPathNameW(norm.c_str(), 0, nullptr, nullptr);
    if (needed == 0 || needed > 32768) {
        outError = sysclean::i18n::Text(L"无法解析完整路径");
        return false;
    }
    std::wstring buf(needed, L'\0');
    DWORD written = GetFullPathNameW(norm.c_str(), needed, buf.data(), nullptr);
    if (written == 0 || written >= needed) {
        outError = sysclean::i18n::Text(L"解析完整路径失败");
        return false;
    }
    buf.resize(written);
    outFull = TrimTrailingSlash(NormalizeSlashes(buf));
    return true;
}

bool IsPathStrictlyInsideDir(
    const std::wstring& baseDir,
    const std::wstring& candidatePath,
    std::wstring& outResolvedPath,
    std::wstring& outError) {
    outResolvedPath.clear();
    std::wstring baseFull;
    if (!ResolveFullPathNoAds(baseDir, baseFull, outError)) {
        return false;
    }
    std::wstring candFull;
    if (!ResolveFullPathNoAds(candidatePath, candFull, outError)) {
        return false;
    }

    if (candFull.find(L"..") != std::wstring::npos) {
        // After GetFullPathNameW, genuine traversal segments are already resolved;
        // still guard literal directory name ".." defensively.
        std::wstring fileName = GetFileName(candFull);
        if (fileName == L"..") {
            outError = sysclean::i18n::Text(L"检测到非法路径跳转");
            return false;
        }
    }

    std::wstring candParent = GetParentDir(candFull);
    if (CanonicalKey(candParent) != CanonicalKey(baseFull)) {
        outError = sysclean::i18n::Text(L"备份文件路径不在受信任的备份目录内: ") + candidatePath;
        return false;
    }

    outResolvedPath = candFull;
    return true;
}

bool WriteAllBytes(HANDLE hFile, const BYTE* data, size_t totalBytes, std::wstring& outError) {
    size_t offset = 0;
    while (offset < totalBytes) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(totalBytes - offset, 64 * 1024));
        DWORD written = 0;
        if (!WriteFile(hFile, data + offset, chunk, &written, nullptr) || written == 0) {
            outError = sysclean::i18n::Text(L"写入文件失败 (") + std::to_wstring(GetLastError()) + L")";
            return false;
        }
        offset += written;
    }
    return true;
}

bool ReadRegularFileBytesNoReparse(
    const std::wstring& path,
    size_t maxBytes,
    std::vector<BYTE>& outBytes,
    uint64_t& outLastWriteUnix,
    std::wstring& outError) {
    outBytes.clear();
    outLastWriteUnix = 0;

    HandleGuard hFile(CreateFileW(
        ToLongPath(path).c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr));
    if (!hFile.valid()) {
        outError = sysclean::i18n::Text(L"无法打开文件 (") + std::to_wstring(GetLastError()) + L"): " + path;
        return false;
    }

    BY_HANDLE_FILE_INFORMATION info = {};
    if (!GetFileInformationByHandle(hFile, &info)) {
        outError = sysclean::i18n::Text(L"读取文件属性失败: ") + path;
        return false;
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        outError = sysclean::i18n::Text(L"拒绝读取重解析点/符号链接文件: ") + path;
        return false;
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        outError = sysclean::i18n::Text(L"目标路径是目录而非文件: ") + path;
        return false;
    }

    LARGE_INTEGER sz = {};
    if (!GetFileSizeEx(hFile, &sz) || sz.QuadPart < 0) {
        outError = sysclean::i18n::Text(L"无法获取文件大小: ") + path;
        return false;
    }
    if (static_cast<uint64_t>(sz.QuadPart) > maxBytes) {
        outError = sysclean::i18n::Text(L"文件超过安全大小上限: ") + path;
        return false;
    }

    outLastWriteUnix = FileTimeToUnixSeconds(info.ftLastWriteTime);
    size_t total = static_cast<size_t>(sz.QuadPart);
    outBytes.resize(total);
    size_t offset = 0;
    while (offset < total) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(total - offset, 64 * 1024));
        DWORD readBytes = 0;
        if (!ReadFile(hFile, outBytes.data() + offset, chunk, &readBytes, nullptr) || readBytes == 0) {
            outBytes.clear();
            outError = sysclean::i18n::Text(L"读取文件内容失败 (") + std::to_wstring(GetLastError()) + L"): " + path;
            return false;
        }
        offset += readBytes;
    }
    return true;
}

bool UnixSecondsToUtcSystemTime(uint64_t unixSec, SYSTEMTIME& outSt) {
    constexpr uint64_t kEpochDiff100ns = 116444736000000000ULL;
    if (unixSec > (std::numeric_limits<uint64_t>::max() - kEpochDiff100ns) / 10000000ULL) {
        return false;
    }
    ULARGE_INTEGER uli = {};
    uli.QuadPart = kEpochDiff100ns + unixSec * 10000000ULL;
    FILETIME ft = {};
    ft.dwLowDateTime = uli.LowPart;
    ft.dwHighDateTime = uli.HighPart;
    return FileTimeToSystemTime(&ft, &outSt) != FALSE;
}

std::wstring FormatUnixLocal(uint64_t unixSec) {
    SYSTEMTIME utc = {};
    if (!UnixSecondsToUtcSystemTime(unixSec, utc)) {
        return L"";
    }
    FILETIME ftUtc = {};
    FILETIME ftLocal = {};
    SYSTEMTIME local = {};
    if (!SystemTimeToFileTime(&utc, &ftUtc) ||
        !FileTimeToLocalFileTime(&ftUtc, &ftLocal) ||
        !FileTimeToSystemTime(&ftLocal, &local)) {
        local = utc;
    }
    wchar_t buf[32] = {};
    swprintf(buf, 32, L"%04u-%02u-%02u %02u:%02u:%02u",
             local.wYear, local.wMonth, local.wDay,
             local.wHour, local.wMinute, local.wSecond);
    return buf;
}

std::wstring MonthlyLogFileName(uint64_t unixSec) {
    SYSTEMTIME st = {};
    if (!UnixSecondsToUtcSystemTime(unixSec, st)) {
        GetSystemTime(&st);
    }
    wchar_t buf[32] = {};
    swprintf(buf, 32, L"history_%04u%02u.jsonl", st.wYear, st.wMonth);
    return buf;
}

bool ParseMonthlyLogYearMonth(const std::wstring& fileName, int& outYear, int& outMonth) {
    // Strictly matches "history_YYYYMM.jsonl" (20 chars)
    if (fileName.size() != 20) return false;
    if (!StartsWithI(fileName, L"history_") || !EndsWithI(fileName, L".jsonl")) return false;
    int y = 0;
    int m = 0;
    for (int i = 8; i < 12; ++i) {
        if (fileName[i] < L'0' || fileName[i] > L'9') return false;
        y = y * 10 + (fileName[i] - L'0');
    }
    for (int i = 12; i < 14; ++i) {
        if (fileName[i] < L'0' || fileName[i] > L'9') return false;
        m = m * 10 + (fileName[i] - L'0');
    }
    if (y < 1970 || y > 9999 || m < 1 || m > 12) return false;
    outYear = y;
    outMonth = m;
    return true;
}

bool MonthEndUnixSeconds(int year, int month, uint64_t& outEndUnix) {
    int nextYear = year;
    int nextMonth = month + 1;
    if (nextMonth > 12) {
        nextMonth = 1;
        ++nextYear;
    }
    SYSTEMTIME st = {};
    st.wYear = static_cast<WORD>(nextYear);
    st.wMonth = static_cast<WORD>(nextMonth);
    st.wDay = 1;
    FILETIME ft = {};
    if (!SystemTimeToFileTime(&st, &ft)) return false;
    uint64_t nextStart = FileTimeToUnixSeconds(ft);
    if (nextStart == 0) return false;
    outEndUnix = nextStart - 1;
    return true;
}

// ---------- Secret / command sanitization ----------

bool IsIdentChar(wchar_t c) {
    return iswalnum(c) || c == L'_' || c == L'-';
}

bool MatchesCaseInsensitiveAt(std::wstring_view s, size_t pos, std::wstring_view needle) {
    if (pos + needle.size() > s.size()) return false;
    return _wcsnicmp(s.data() + pos, needle.data(), needle.size()) == 0;
}

void RedactSecretKeyValues(std::wstring& s) {
    static constexpr std::wstring_view kKeys[] = {
        L"client_secret", L"refresh_token", L"access_token", L"private_key",
        L"authorization", L"id_token", L"password", L"api_key",
        L"apikey", L"passwd", L"secret", L"token", L"bearer", L"pwd"
    };

    std::wstring out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        bool matched = false;
        if (i == 0 || !IsIdentChar(s[i - 1])) {
            for (std::wstring_view key : kKeys) {
                if (!MatchesCaseInsensitiveAt(s, i, key)) continue;
                size_t afterKey = i + key.size();
                if (afterKey >= s.size()) continue;

                if (key == L"bearer") {
                    if (!iswspace(s[afterKey])) continue;
                    size_t valStart = afterKey;
                    while (valStart < s.size() && iswspace(s[valStart])) ++valStart;
                    if (valStart >= s.size()) continue;
                    size_t valEnd = valStart;
                    while (valEnd < s.size() && !iswspace(s[valEnd]) &&
                           s[valEnd] != L';' && s[valEnd] != L',' && s[valEnd] != L'"' &&
                           s[valEnd] != L'\'' && s[valEnd] != L')' && s[valEnd] != L']' &&
                           s[valEnd] != L'}') {
                        ++valEnd;
                    }
                    if (valEnd > valStart) {
                        out.append(s, i, valStart - i);
                        out += L"***";
                        i = valEnd;
                        matched = true;
                        break;
                    }
                } else {
                    size_t sepPos = afterKey;
                    while (sepPos < s.size() && s[sepPos] == L' ') ++sepPos;
                    if (sepPos >= s.size() || (s[sepPos] != L'=' && s[sepPos] != L':')) continue;
                    size_t valStart = sepPos + 1;
                    while (valStart < s.size() && s[valStart] == L' ') ++valStart;
                    if (valStart >= s.size()) continue;

                    out.append(s, i, valStart - i);
                    if (s[valStart] == L'"' || s[valStart] == L'\'') {
                        wchar_t q = s[valStart];
                        out.push_back(q);
                        size_t valEnd = valStart + 1;
                        while (valEnd < s.size() && s[valEnd] != q) {
                            if (s[valEnd] == L'\\' && valEnd + 1 < s.size()) valEnd += 2;
                            else ++valEnd;
                        }
                        out += L"***";
                        if (valEnd < s.size() && s[valEnd] == q) {
                            out.push_back(q);
                            ++valEnd;
                        }
                        i = valEnd;
                    } else {
                        size_t valEnd = valStart;
                        while (valEnd < s.size() && !iswspace(s[valEnd]) &&
                               s[valEnd] != L';' && s[valEnd] != L',' && s[valEnd] != L'&' &&
                               s[valEnd] != L'|' && s[valEnd] != L'"' && s[valEnd] != L'\'' &&
                               s[valEnd] != L')' && s[valEnd] != L']' && s[valEnd] != L'}') {
                            ++valEnd;
                        }
                        out += L"***";
                        i = valEnd;
                    }
                    matched = true;
                    break;
                }
            }
        }
        if (!matched) {
            out.push_back(s[i]);
            ++i;
        }
    }
    s.swap(out);
}

void RedactKnownTokenPrefixes(std::wstring& s) {
    struct PrefixRule {
        std::wstring_view prefix;
        size_t minTail;
    };
    static constexpr PrefixRule kRules[] = {
        {L"ghp_", 16},
        {L"gho_", 16},
        {L"ghs_", 16},
        {L"AKIA", 16},
        {L"sk-", 16},
    };

    std::wstring out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        bool matched = false;
        if (i == 0 || !IsIdentChar(s[i - 1])) {
            for (const auto& rule : kRules) {
                if (i + rule.prefix.size() > s.size()) continue;
                // Case-sensitive for token prefixes to avoid false positives on paths.
                if (s.compare(i, rule.prefix.size(), rule.prefix) != 0) continue;
                size_t j = i + rule.prefix.size();
                while (j < s.size() && (iswalnum(s[j]) || s[j] == L'_' || s[j] == L'-')) {
                    ++j;
                }
                if (j - (i + rule.prefix.size()) >= rule.minTail) {
                    out.append(rule.prefix);
                    out += L"***";
                    i = j;
                    matched = true;
                    break;
                }
            }
        }
        if (!matched) {
            out.push_back(s[i]);
            ++i;
        }
    }
    s.swap(out);
}

void RedactCommandTails(std::wstring& s) {
    static constexpr std::wstring_view kCommands[] = {
        L"powershell.exe", L"powershell", L"pwsh.exe", L"pwsh",
        L"wscript.exe", L"wscript", L"cscript.exe", L"cscript",
        L"mshta.exe", L"mshta", L"rundll32.exe", L"rundll32",
        L"regsvr32.exe", L"regsvr32", L"cmd.exe", L"reg.exe",
        L"cmd /c", L"cmd /k", L"reg add", L"reg delete", L"reg import"
    };

    for (size_t i = 0; i < s.size(); ++i) {
        if (i > 0 && (iswalnum(s[i - 1]) || s[i - 1] == L'_' || s[i - 1] == L'-')) {
            continue;
        }
        for (std::wstring_view cmd : kCommands) {
            if (!MatchesCaseInsensitiveAt(s, i, cmd)) continue;
            size_t after = i + cmd.size();
            if (after < s.size() && iswspace(s[after])) {
                size_t nonWs = after;
                while (nonWs < s.size() && iswspace(s[nonWs])) ++nonWs;
                if (nonWs < s.size()) {
                    s = s.substr(0, after) + L" [命令行已脱敏]";
                    return;
                }
            }
        }
    }
}

