
constexpr uint32_t kJournalVersion = 1;
constexpr size_t kMaxJournalBytes = 64ULL * 1024 * 1024;
constexpr size_t kMaxConfigBytes = 1024ULL * 1024;
constexpr size_t kMaxFilesPerMigration = 250000;
constexpr int kMaxTreeDepth = 64;
constexpr DWORD kCopyChunkBytes = 256 * 1024;

constexpr const wchar_t* kDownloadsRegGuid = L"{374DE290-123F-4565-9164-39C4925E467B}";
constexpr const wchar_t* kUserShellFoldersKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders";
constexpr const wchar_t* kUserEnvKey = L"Environment";
constexpr const wchar_t* kMachineEnvKey = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment";

struct HandleGuard {
    HANDLE h = INVALID_HANDLE_VALUE;
    explicit HandleGuard(HANDLE handle = INVALID_HANDLE_VALUE) : h(handle) {}
    ~HandleGuard() {
        if (h != INVALID_HANDLE_VALUE && h != nullptr) CloseHandle(h);
    }
    HandleGuard(const HandleGuard&) = delete;
    HandleGuard& operator=(const HandleGuard&) = delete;
    bool valid() const { return h != INVALID_HANDLE_VALUE && h != nullptr; }
    operator HANDLE() const { return h; }
    void reset(HANDLE handle = INVALID_HANDLE_VALUE) {
        if (h != INVALID_HANDLE_VALUE && h != nullptr) CloseHandle(h);
        h = handle;
    }
};

struct BCryptAlgGuard {
    BCRYPT_ALG_HANDLE h = nullptr;
    ~BCryptAlgGuard() {
        if (h) BCryptCloseAlgorithmProvider(h, 0);
    }
    BCryptAlgGuard() = default;
    BCryptAlgGuard(const BCryptAlgGuard&) = delete;
    BCryptAlgGuard& operator=(const BCryptAlgGuard&) = delete;
    operator BCRYPT_ALG_HANDLE() const { return h; }
};

struct BCryptHashGuard {
    BCRYPT_HASH_HANDLE h = nullptr;
    ~BCryptHashGuard() {
        if (h) BCryptDestroyHash(h);
    }
    BCryptHashGuard() = default;
    BCryptHashGuard(const BCryptHashGuard&) = delete;
    BCryptHashGuard& operator=(const BCryptHashGuard&) = delete;
    operator BCRYPT_HASH_HANDLE() const { return h; }
};

struct CoTaskMemGuard {
    PWSTR p = nullptr;
    ~CoTaskMemGuard() {
        if (p) CoTaskMemFree(p);
    }
    CoTaskMemGuard() = default;
    CoTaskMemGuard(const CoTaskMemGuard&) = delete;
    CoTaskMemGuard& operator=(const CoTaskMemGuard&) = delete;
};

struct LocalMemGuard {
    HLOCAL p = nullptr;
    explicit LocalMemGuard(HLOCAL ptr = nullptr) : p(ptr) {}
    ~LocalMemGuard() {
        if (p) LocalFree(p);
    }
    LocalMemGuard(const LocalMemGuard&) = delete;
    LocalMemGuard& operator=(const LocalMemGuard&) = delete;
};

bool AddOverflowU64(uint64_t a, uint64_t b, uint64_t& out) {
    if (a > std::numeric_limits<uint64_t>::max() - b) return true;
    out = a + b;
    return false;
}

std::string BytesToHexLower(const BYTE* data, size_t len) {
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out[i * 2] = kHex[(data[i] >> 4) & 0x0F];
        out[i * 2 + 1] = kHex[data[i] & 0x0F];
    }
    return out;
}

bool IsValidSha256Hex(const std::string& hex) {
    if (hex.size() != 64) return false;
    for (char c : hex) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

bool IsSafeJournalId(const std::wstring& id) {
    if (id.size() < 8 || id.size() > 64) return false;
    for (wchar_t c : id) {
        bool ok = (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') ||
                  (c >= L'A' && c <= L'F') || c == L'-' || c == L'_';
        if (!ok) return false;
    }
    return true;
}

std::wstring GenerateJournalId() {
    GUID g = {};
    if (SUCCEEDED(CoCreateGuid(&g))) {
        wchar_t buf[64] = {};
        swprintf(buf, 64, L"%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                 static_cast<unsigned long>(g.Data1), g.Data2, g.Data3,
                 g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
                 g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
        return buf;
    }
    wchar_t fallback[64] = {};
    swprintf(fallback, 64, L"mig_%llu_%lu",
             static_cast<unsigned long long>(NowUnixSeconds()),
             static_cast<unsigned long>(GetTickCount64()));
    return fallback;
}

std::wstring FormatWinError(DWORD err) {
    wchar_t* msg = nullptr;
    DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS;
    DWORD len = FormatMessageW(flags, nullptr, err, 0, reinterpret_cast<LPWSTR>(&msg), 0, nullptr);
    std::wstring out;
    if (len > 0 && msg) {
        out = Trim(std::wstring(msg, len));
        LocalFree(msg);
    }
    if (out.empty()) {
        out = sysclean::i18n::Text(L"错误代码 ") + std::to_wstring(err);
    } else {
        out += L" (" + std::to_wstring(err) + L")";
    }
    return out;
}

std::wstring StripExtendedPrefix(std::wstring p) {
    if (StartsWithI(p, L"\\\\?\\UNC\\")) {
        return L"\\\\" + p.substr(8);
    }
    if (StartsWithI(p, L"\\\\?\\")) {
        return p.substr(4);
    }
    return p;
}

std::wstring CleanLocalPath(const std::wstring& raw) {
    return TrimTrailingSlash(NormalizeSlashes(StripExtendedPrefix(Trim(raw))));
}

bool HasInvalidPathCharsOrSegments(const std::wstring& path, bool allowDriveColon) {
    if (path.empty()) return true;
    for (size_t i = 0; i < path.size(); ++i) {
        wchar_t c = path[i];
        if (c < 0x20 || c == L'*' || c == L'?' || c == L'"' || c == L'<' || c == L'>' || c == L'|') {
            return true;
        }
        if (c == L':') {
            if (!(allowDriveColon && i == 1 && iswalpha(path[0]))) return true;
        }
    }
    size_t start = 0;
    if (allowDriveColon && path.size() >= 3 && iswalpha(path[0]) && path[1] == L':' && path[2] == L'\\') {
        start = 3;
    }
    while (start <= path.size()) {
        size_t pos = path.find(L'\\', start);
        std::wstring seg = (pos == std::wstring::npos) ? path.substr(start) : path.substr(start, pos - start);
        if (!seg.empty()) {
            if (seg == L"." || seg == L"..") return true;
            if (seg.back() == L'.' || seg.back() == L' ') return true;
        }
        if (pos == std::wstring::npos) break;
        start = pos + 1;
    }
    return false;
}

bool IsValidRelativePath(const std::wstring& rel) {
    if (rel.empty()) return false;
    if (rel.front() == L'\\' || rel.back() == L'\\' || rel.find(L'/') != std::wstring::npos) return false;
    if (rel.find(L"\\\\") != std::wstring::npos) return false;
    if (HasInvalidPathCharsOrSegments(rel, false)) return false;
    return true;
}

bool IsDriveRoot(const std::wstring& path) {
    std::wstring norm = CleanLocalPath(path);
    return norm.size() == 3 && iswalpha(norm[0]) && norm[1] == L':' && norm[2] == L'\\';
}

bool PathsEqualOrOverlap(const std::wstring& a, const std::wstring& b) {
    std::wstring ka = CanonicalKey(a);
    std::wstring kb = CanonicalKey(b);
    if (ka.empty() || kb.empty()) return false;
    if (ka == kb) return true;
    std::wstring pa = (ka.back() == L'\\') ? ka : (ka + L'\\');
    std::wstring pb = (kb.back() == L'\\') ? kb : (kb + L'\\');
    return StartsWithI(kb, pa) || StartsWithI(ka, pb);
}

bool IsAncestorOf(const std::wstring& parent, const std::wstring& child) {
    std::wstring kp = CanonicalKey(parent);
    std::wstring kc = CanonicalKey(child);
    if (kp.empty() || kc.empty()) return false;
    if (kp == kc) return true;
    std::wstring prefix = (kp.back() == L'\\') ? kp : (kp + L'\\');
    return StartsWithI(kc, prefix);
}

bool IsDangerousRootTarget(const std::wstring& path) {
    std::wstring norm = CleanLocalPath(path);
    if (norm.empty() || IsDriveRoot(norm)) return true;

    std::wstring key = CanonicalKey(norm);
    const wchar_t* sysDirs[] = {
        L"\\$recycle.bin", L"\\system volume information", L"\\recovery", L"\\config.msi"
    };
    if (norm.size() > 3) {
        std::wstring afterDrive = ToLower(norm.substr(2));
        for (const wchar_t* sd : sysDirs) {
            if (afterDrive == sd || StartsWithI(afterDrive, std::wstring(sd) + L"\\")) return true;
        }
    }

    auto matchesProtected = [&](const std::wstring& prot) {
        if (prot.empty()) return false;
        std::wstring pk = CanonicalKey(prot);
        return key == pk;
    };
    auto insideProtected = [&](const std::wstring& prot) {
        if (prot.empty()) return false;
        return IsAncestorOf(prot, norm);
    };

    if (insideProtected(GetWindowsDir())) return true;
    if (insideProtected(GetKnownFolder(FOLDERID_ProgramFiles))) return true;
    if (insideProtected(GetKnownFolder(FOLDERID_ProgramFilesX86))) return true;
    if (insideProtected(GetKnownFolder(FOLDERID_ProgramData))) return true;
    if (matchesProtected(GetKnownFolder(FOLDERID_UserProfiles))) return true;
    if (matchesProtected(GetKnownFolder(FOLDERID_Profile))) return true;
    if (matchesProtected(GetKnownFolder(FOLDERID_LocalAppData))) return true;
    if (matchesProtected(GetKnownFolder(FOLDERID_RoamingAppData))) return true;
    return false;
}

bool LooksLikeCloudPath(const std::wstring& path) {
    std::wstring low = ToLower(path);
    const wchar_t* tokens[] = {
        L"\\onedrive", L"\\dropbox\\", L"\\iclouddrive\\", L"\\google drive\\",
        L"\\googledrive\\", L"\\box\\", L"\\nextcloud\\", L"\\owncloud\\", L"\\baidunetdisk"
    };
    for (const wchar_t* tok : tokens) {
        if (low.find(tok) != std::wstring::npos) return true;
    }
    std::wstring oneDrive = GetEnvVar(L"OneDrive");
    if (!oneDrive.empty() && IsAncestorOf(oneDrive, path)) return true;
    std::wstring oneDriveCom = GetEnvVar(L"OneDriveCommercial");
    if (!oneDriveCom.empty() && IsAncestorOf(oneDriveCom, path)) return true;
    std::wstring oneDriveCon = GetEnvVar(L"OneDriveConsumer");
    if (!oneDriveCon.empty() && IsAncestorOf(oneDriveCon, path)) return true;
    return false;
}

std::wstring GetCurrentUserSidString() {
    HANDLE hTok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok)) return {};
    HandleGuard tok(hTok);

    DWORD needed = 0;
    GetTokenInformation(tok, TokenUser, nullptr, 0, &needed);
    if (needed == 0) return {};
    std::vector<BYTE> buf(needed);
    if (!GetTokenInformation(tok, TokenUser, buf.data(), needed, &needed)) return {};

    auto* tu = reinterpret_cast<const TOKEN_USER*>(buf.data());
    LPWSTR sidStr = nullptr;
    if (!ConvertSidToStringSidW(tu->User.Sid, &sidStr) || !sidStr) return {};
    LocalMemGuard guard(sidStr);
    return std::wstring(sidStr);
}

std::wstring FindNearestExistingAncestor(const std::wstring& path) {
    std::wstring cur = CleanLocalPath(path);
    while (!cur.empty()) {
        if (PathExistsRaw(cur)) return cur;
        std::wstring parent = GetParentDir(cur);
        if (parent.empty() || CanonicalKey(parent) == CanonicalKey(cur)) break;
        cur = parent;
    }
    return {};
}

bool HasReparsePointInExistingAncestors(const std::wstring& path, std::wstring& outBadPath) {
    outBadPath.clear();
    std::wstring cur = CleanLocalPath(path);
    while (!cur.empty()) {
        DWORD attrs = GetFileAttributesW(ToLongPath(cur).c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES && IsReparsePoint(attrs)) {
            outBadPath = cur;
            return true;
        }
        std::wstring parent = GetParentDir(cur);
        if (parent.empty() || CanonicalKey(parent) == CanonicalKey(cur)) break;
        cur = parent;
    }
    return false;
}

bool QueryVolumeInfoForPath(const std::wstring& path, MigrationVolumeInfo& outInfo) {
    outInfo = MigrationVolumeInfo{};
    std::wstring existing = FindNearestExistingAncestor(path);
    if (existing.empty()) return false;

    wchar_t volMount[MAX_PATH] = {};
    if (!GetVolumePathNameW(ToLongPath(existing).c_str(), volMount, MAX_PATH)) {
        return false;
    }
    outInfo.rootPath = CleanLocalPath(volMount);
    if (outInfo.rootPath.size() == 2 && outInfo.rootPath[1] == L':') outInfo.rootPath.push_back(L'\\');
    std::wstring volQueryRoot = volMount;
    if (!volQueryRoot.empty() && volQueryRoot.back() != L'\\') volQueryRoot.push_back(L'\\');

    UINT dtype = GetDriveTypeW(volQueryRoot.c_str());
    wchar_t fsName[64] = {};
    wchar_t label[MAX_PATH] = {};
    DWORD serial = 0;
    DWORD maxComp = 0;
    DWORD fsFlags = 0;
    if (GetVolumeInformationW(volQueryRoot.c_str(), label, MAX_PATH, &serial, &maxComp, &fsFlags, fsName, 64)) {
        outInfo.label = label;
        outInfo.fileSystem = fsName;
        outInfo.volumeSerial = serial;
    }
    wchar_t volGuid[128] = {};
    if (GetVolumeNameForVolumeMountPointW(volQueryRoot.c_str(), volGuid, 128)) {
        outInfo.volumeGuid = volGuid;
    }
    ULARGE_INTEGER freeAvail = {};
    ULARGE_INTEGER total = {};
    if (GetDiskFreeSpaceExW(volQueryRoot.c_str(), &freeAvail, &total, nullptr)) {
        outInfo.freeBytes = freeAvail.QuadPart;
        outInfo.totalBytes = total.QuadPart;
    }
    std::wstring sysRoot = CanonicalKey(GetSystemDriveRoot());
    outInfo.isSystemDrive = (CanonicalKey(outInfo.rootPath) == sysRoot);
    outInfo.isFixedNtfs = (dtype == DRIVE_FIXED) && EqualsI(outInfo.fileSystem, L"NTFS");
    outInfo.eligibleTarget = outInfo.isFixedNtfs && !outInfo.isSystemDrive;
    return true;
}

bool GetDirectoryIdentity(const std::wstring& dirPath, uint32_t& outVolSerial, uint64_t& outFileId, std::wstring& outFinalPath, std::wstring& outErr) {
    outVolSerial = 0;
    outFileId = 0;
    outFinalPath.clear();
    outErr.clear();

    HANDLE h = CreateFileW(
        ToLongPath(dirPath).c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        outErr = sysclean::i18n::Text(L"无法打开目录读取身份信息：") + dirPath + L" - " + FormatWinError(GetLastError());
        return false;
    }
    HandleGuard hg(h);

    BY_HANDLE_FILE_INFORMATION info = {};
    if (!GetFileInformationByHandle(hg, &info)) {
        outErr = sysclean::i18n::Text(L"无法获取目录标识：") + dirPath + L" - " + FormatWinError(GetLastError());
        return false;
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        outErr = sysclean::i18n::Text(L"路径不是目录：") + dirPath;
        return false;
    }
    if (IsReparsePoint(info.dwFileAttributes)) {
        outErr = sysclean::i18n::Text(L"检测到目录为重解析点/符号链接/联接，已拒绝：") + dirPath;
        return false;
    }
    outVolSerial = info.dwVolumeSerialNumber;
    outFileId = (static_cast<uint64_t>(info.nFileIndexHigh) << 32) | info.nFileIndexLow;

    DWORD needed = GetFinalPathNameByHandleW(hg, nullptr, 0, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (needed > 0 && needed < 32768) {
        std::wstring buf(needed + 1, L'\0');
        DWORD len = GetFinalPathNameByHandleW(hg, buf.data(), needed + 1, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (len > 0) {
            buf.resize(len);
            outFinalPath = CleanLocalPath(buf);
        }
    }
    return true;
}

bool CheckDirectoryAclWritable(const std::wstring& dirPath, std::wstring& outErr) {
    outErr.clear();
    std::wstring lp = ToLongPath(dirPath);
    SECURITY_INFORMATION secInfo = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    DWORD needed = 0;
    GetFileSecurityW(lp.c_str(), secInfo, nullptr, 0, &needed);
    DWORD err = GetLastError();
    if (needed == 0) {
        outErr = sysclean::i18n::Text(L"无法读取目录 ACL 安全描述符：") + dirPath + L" - " + FormatWinError(err);
        return false;
    }
    std::vector<BYTE> sdBuf(needed);
    if (!GetFileSecurityW(lp.c_str(), secInfo, sdBuf.data(), needed, &needed)) {
        outErr = sysclean::i18n::Text(L"读取目录 ACL 失败：") + dirPath + L" - " + FormatWinError(GetLastError());
        return false;
    }

    HANDLE hProcTok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &hProcTok)) {
        outErr = sysclean::i18n::Text(L"无法打开当前进程令牌以校验 ACL：") + FormatWinError(GetLastError());
        return false;
    }
    HandleGuard procTok(hProcTok);

    HANDLE hImpTok = nullptr;
    if (!DuplicateToken(procTok, SecurityImpersonation, &hImpTok)) {
        outErr = sysclean::i18n::Text(L"无法复制模拟令牌以校验 ACL：") + FormatWinError(GetLastError());
        return false;
    }
    HandleGuard impTok(hImpTok);

    GENERIC_MAPPING gm = {};
    gm.GenericRead = FILE_GENERIC_READ;
    gm.GenericWrite = FILE_GENERIC_WRITE;
    gm.GenericExecute = FILE_GENERIC_EXECUTE;
    gm.GenericAll = FILE_ALL_ACCESS;

    DWORD desired = FILE_LIST_DIRECTORY | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY;
    MapGenericMask(&desired, &gm);

    std::vector<BYTE> privBuf(sizeof(PRIVILEGE_SET) + 64);
    DWORD privLen = static_cast<DWORD>(privBuf.size());
    DWORD granted = 0;
    BOOL accessStatus = FALSE;

    BOOL ok = AccessCheck(
        sdBuf.data(), impTok, desired, &gm,
        reinterpret_cast<PPRIVILEGE_SET>(privBuf.data()), &privLen, &granted, &accessStatus);
    if (!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER && privLen > 0) {
        privBuf.resize(privLen);
        ok = AccessCheck(
            sdBuf.data(), impTok, desired, &gm,
            reinterpret_cast<PPRIVILEGE_SET>(privBuf.data()), &privLen, &granted, &accessStatus);
    }
    if (!ok) {
        outErr = sysclean::i18n::Text(L"ACL 写入权限检查失败：") + dirPath + L" - " + FormatWinError(GetLastError());
        return false;
    }
    if (!accessStatus || (granted & desired) != desired) {
        outErr = sysclean::i18n::Text(L"当前用户对目标目录没有足够的写入/创建权限 (ACL)：") + dirPath;
        return false;
    }
    return true;
}

bool IsDirectoryCompletelyEmpty(const std::wstring& dirPath, bool& outEmpty, std::wstring& outErr) {
    outEmpty = false;
    outErr.clear();
    std::wstring search = JoinPath(ToLongPath(dirPath), L"*");
    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, 0));
    if (!fg.valid()) {
        outErr = sysclean::i18n::Text(L"无法枚举目标目录：") + dirPath + L" - " + FormatWinError(GetLastError());
        return false;
    }
    do {
        const wchar_t* name = wfd.cFileName;
        if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) {
            continue;
        }
        outEmpty = false;
        return true;
    } while (FindNextFileW(fg, &wfd));

    DWORD err = GetLastError();
    if (err != ERROR_NO_MORE_FILES && err != ERROR_SUCCESS) {
        outErr = sysclean::i18n::Text(L"枚举目标目录中断：") + dirPath + L" - " + FormatWinError(err);
        return false;
    }
    outEmpty = true;
    return true;
}

bool HasAlternateDataStream(const std::wstring& path, bool& outHasAds, std::wstring& outErr) {
    outHasAds = false;
    outErr.clear();
    WIN32_FIND_STREAM_DATA fsd = {};
    HANDLE h = FindFirstStreamW(ToLongPath(path).c_str(), FindStreamInfoStandard, &fsd, 0);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_HANDLE_EOF) {
            return true;
        }
        outErr = sysclean::i18n::Text(L"无法检查文件备用数据流 (ADS)：") + path + L" - " + FormatWinError(err);
        return false;
    }
    FindGuard fg(h);
    do {
        if (!EqualsI(fsd.cStreamName, L"::$DATA")) {
            outHasAds = true;
            return true;
        }
    } while (FindNextStreamW(fg, &fsd));
    DWORD err = GetLastError();
    if (err != ERROR_HANDLE_EOF && err != ERROR_SUCCESS) {
        outErr = sysclean::i18n::Text(L"枚举备用数据流中断：") + path + L" - " + FormatWinError(err);
        return false;
    }
    return true;
}

bool ComputeBufferSha256(const void* data, size_t len, std::string& outHex) {
    outHex.clear();
    BCryptAlgGuard alg;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg.h, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) {
        return false;
    }
    BCryptHashGuard hash;
    if (!BCRYPT_SUCCESS(BCryptCreateHash(alg, &hash.h, nullptr, 0, nullptr, 0, 0))) {
        return false;
    }
    if (len > 0) {
        const BYTE* ptr = static_cast<const BYTE*>(data);
        size_t offset = 0;
        while (offset < len) {
            size_t chunk = std::min<size_t>(len - offset, 16ULL * 1024 * 1024);
            if (!BCRYPT_SUCCESS(BCryptHashData(hash, const_cast<BYTE*>(ptr + offset), static_cast<ULONG>(chunk), 0))) {
                return false;
            }
            offset += chunk;
        }
    }
    BYTE digest[32] = {};
    if (!BCRYPT_SUCCESS(BCryptFinishHash(hash, digest, sizeof(digest), 0))) {
        return false;
    }
    outHex = BytesToHexLower(digest, sizeof(digest));
    return true;
}

bool ComputeFileSha256AndMeta(
    const std::wstring& path,
    const std::atomic<bool>& cancelFlag,
    std::string& outHex,
    uint64_t& outSize,
    uint64_t& outLastWriteUnix,
    uint32_t& outVolSerial,
    uint64_t& outFileId,
    bool& outCancelled,
    std::wstring& outErr,
    HandleGuard* retain = nullptr, DWORD additionalAccess = 0) {
    outHex.clear();
    outSize = 0;
    outLastWriteUnix = 0;
    outVolSerial = 0;
    outFileId = 0;
    outCancelled = false;
    outErr.clear();

    HANDLE h = CreateFileW(
        ToLongPath(path).c_str(),
        GENERIC_READ | additionalAccess,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        outErr = sysclean::i18n::Text(L"无法打开文件读取/校验（可能被占用或无权限）：") + path + L" - " + FormatWinError(GetLastError());
        return false;
    }
    HandleGuard hg(h);

    BY_HANDLE_FILE_INFORMATION info = {};
    if (!GetFileInformationByHandle(hg, &info)) {
        outErr = sysclean::i18n::Text(L"无法读取文件元数据：") + path + L" - " + FormatWinError(GetLastError());
        return false;
    }
    if (IsReparsePoint(info.dwFileAttributes) || IsCloudPlaceholder(info.dwFileAttributes)) {
        outErr = sysclean::i18n::Text(L"检测到重解析点或云占位符文件：") + path;
        return false;
    }
    if (info.nNumberOfLinks > 1) {
        outErr = sysclean::i18n::Text(L"检测到硬链接文件（链接数 > 1），不支持迁移：") + path;
        return false;
    }
    outSize = CombineFileSize(info.nFileSizeHigh, info.nFileSizeLow);
    outLastWriteUnix = FileTimeToUnixSeconds(info.ftLastWriteTime);
    outVolSerial = info.dwVolumeSerialNumber;
    outFileId = (static_cast<uint64_t>(info.nFileIndexHigh) << 32) | info.nFileIndexLow;

    BCryptAlgGuard alg;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg.h, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) {
        outErr = sysclean::i18n::Text(L"初始化 SHA-256 校验器失败");
        return false;
    }
    BCryptHashGuard hash;
    if (!BCRYPT_SUCCESS(BCryptCreateHash(alg, &hash.h, nullptr, 0, nullptr, 0, 0))) {
        outErr = sysclean::i18n::Text(L"创建 SHA-256 上下文失败");
        return false;
    }

    std::vector<BYTE> buf(kCopyChunkBytes);
    while (true) {
        if (cancelFlag.load(std::memory_order_relaxed)) {
            outCancelled = true;
            outErr = sysclean::i18n::Text(L"操作已取消");
            return false;
        }
        DWORD readBytes = 0;
        if (!ReadFile(hg, buf.data(), static_cast<DWORD>(buf.size()), &readBytes, nullptr)) {
            outErr = sysclean::i18n::Text(L"读取文件校验失败：") + path + L" - " + FormatWinError(GetLastError());
            return false;
        }
        if (readBytes == 0) break;
        if (!BCRYPT_SUCCESS(BCryptHashData(hash, buf.data(), readBytes, 0))) {
            outErr = sysclean::i18n::Text(L"计算 SHA-256 失败：") + path;
            return false;
        }
    }

    BY_HANDLE_FILE_INFORMATION after = {};
    if (!GetFileInformationByHandle(hg, &after)) {
        outErr = sysclean::i18n::Text(L"读取校验后元数据失败：") + path;
        return false;
    }
    if (CombineFileSize(after.nFileSizeHigh, after.nFileSizeLow) != outSize ||
        FileTimeToUnixSeconds(after.ftLastWriteTime) != outLastWriteUnix) {
        outErr = sysclean::i18n::Text(L"文件在校验期间发生变化：") + path;
        return false;
    }

    BYTE digest[32] = {};
    if (!BCRYPT_SUCCESS(BCryptFinishHash(hash, digest, sizeof(digest), 0))) {
        outErr = sysclean::i18n::Text(L"完成 SHA-256 校验失败：") + path;
        return false;
    }
    outHex = BytesToHexLower(digest, sizeof(digest));
    if (retain) { retain->reset(hg.h); hg.h = INVALID_HANDLE_VALUE; }
    return true;
}

bool EnsureDirectoryRecursiveSafe(const std::wstring& dirPath, std::wstring& outErr) {
    outErr.clear();
    std::wstring norm = CleanLocalPath(dirPath);
    if (norm.empty()) {
        outErr = sysclean::i18n::Text(L"目录路径为空");
        return false;
    }
    std::wstring badAncestor;
    if (HasReparsePointInExistingAncestors(norm, badAncestor)) {
        outErr = sysclean::i18n::Text(L"路径或其父目录包含重解析点，已拒绝：") + badAncestor;
        return false;
    }
    if (IsDirectoryRaw(norm)) {
        DWORD attrs = GetFileAttributesW(ToLongPath(norm).c_str());
        if (IsReparsePoint(attrs)) {
            outErr = sysclean::i18n::Text(L"目录为重解析点，已拒绝：") + norm;
            return false;
        }
        return true;
    }
    if (PathExistsRaw(norm)) {
        outErr = sysclean::i18n::Text(L"同名文件已存在，无法创建目录：") + norm;
        return false;
    }
    std::wstring parent = GetParentDir(norm);
    if (!parent.empty() && CanonicalKey(parent) != CanonicalKey(norm)) {
        if (!EnsureDirectoryRecursiveSafe(parent, outErr)) return false;
    }
    if (!CreateDirectoryW(ToLongPath(norm).c_str(), nullptr)) {
        DWORD err = GetLastError();
        if (err != ERROR_ALREADY_EXISTS || !IsDirectoryRaw(norm)) {
            outErr = sysclean::i18n::Text(L"创建目录失败：") + norm + L" - " + FormatWinError(err);
            return false;
        }
    }
    DWORD attrs = GetFileAttributesW(ToLongPath(norm).c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || IsReparsePoint(attrs)) {
        outErr = sysclean::i18n::Text(L"创建的目录异常或为重解析点：") + norm;
        return false;
    }
    return true;
}

