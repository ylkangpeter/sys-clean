#include "ui/i18n.hpp"
#include "engine/migration.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <knownfolders.h>
#include <objbase.h>
#include <sddl.h>
#include <shlobj.h>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <cwctype>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace sysclean {

using namespace util;

namespace {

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

bool ReadRegStringWithType(
    HKEY root,
    const std::wstring& subKey,
    const wchar_t* valueName,
    bool& outExists,
    bool& outExpandSz,
    std::wstring& outValue) {
    outExists = false;
    outExpandSz = false;
    outValue.clear();

    HKeyGuard hKey;
    if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return true;
    }
    DWORD type = 0;
    DWORD bytes = 0;
    LSTATUS st = RegQueryValueExW(hKey, valueName, nullptr, &type, nullptr, &bytes);
    if (st == ERROR_FILE_NOT_FOUND) {
        return true;
    }
    if (st != ERROR_SUCCESS) {
        return false;
    }
    outExists = true;
    if (type != REG_SZ && type != REG_EXPAND_SZ) {
        return false;
    }
    outExpandSz = (type == REG_EXPAND_SZ);
    if (bytes == 0) return true;
    std::vector<wchar_t> buf(bytes / sizeof(wchar_t) + 2, L'\0');
    st = RegQueryValueExW(hKey, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &bytes);
    if (st != ERROR_SUCCESS) return false;
    outValue.assign(buf.data());
    return true;
}

bool WriteUserEnvReg(const wchar_t* name, const std::wstring& value, bool isExpandSz, std::wstring& outErr) {
    outErr.clear();
    HKeyGuard hKey;
    LSTATUS st = RegCreateKeyExW(HKEY_CURRENT_USER, kUserEnvKey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &hKey, nullptr);
    if (st != ERROR_SUCCESS) {
        outErr = sysclean::i18n::Text(L"无法打开 HKCU\\Environment：") + FormatWinError(static_cast<DWORD>(st));
        return false;
    }
    DWORD type = isExpandSz ? REG_EXPAND_SZ : REG_SZ;
    DWORD bytes = static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t));
    st = RegSetValueExW(hKey, name, 0, type, reinterpret_cast<const BYTE*>(value.c_str()), bytes);
    if (st != ERROR_SUCCESS) {
        outErr = sysclean::i18n::Text(L"写入用户环境变量失败：") + std::wstring(name) + L" - " + FormatWinError(static_cast<DWORD>(st));
        return false;
    }
    SendMessageTimeoutW(
        HWND_BROADCAST, WM_SETTINGCHANGE, 0,
        reinterpret_cast<LPARAM>(L"Environment"), SMTO_ABORTIFHUNG, 2000, nullptr);
    return true;
}

bool DeleteUserEnvReg(const wchar_t* name, std::wstring& outErr) {
    outErr.clear();
    HKeyGuard hKey;
    LSTATUS st = RegOpenKeyExW(HKEY_CURRENT_USER, kUserEnvKey, 0, KEY_SET_VALUE, &hKey);
    if (st == ERROR_FILE_NOT_FOUND) return true;
    if (st != ERROR_SUCCESS) {
        outErr = sysclean::i18n::Text(L"无法打开 HKCU\\Environment：") + FormatWinError(static_cast<DWORD>(st));
        return false;
    }
    st = RegDeleteValueW(hKey, name);
    if (st != ERROR_SUCCESS && st != ERROR_FILE_NOT_FOUND) {
        outErr = sysclean::i18n::Text(L"删除用户环境变量失败：") + std::wstring(name) + L" - " + FormatWinError(static_cast<DWORD>(st));
        return false;
    }
    SendMessageTimeoutW(
        HWND_BROADCAST, WM_SETTINGCHANGE, 0,
        reinterpret_cast<LPARAM>(L"Environment"), SMTO_ABORTIFHUNG, 2000, nullptr);
    return true;
}

bool ReadTextFileUtf8Limited(const std::wstring& path, std::string& outText) {
    outText.clear();
    HANDLE h = CreateFileW(
        ToLongPath(path).c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    HandleGuard hg(h);
    LARGE_INTEGER sz = {};
    if (!GetFileSizeEx(hg, &sz) || sz.QuadPart < 0 || static_cast<uint64_t>(sz.QuadPart) > kMaxConfigBytes) {
        return false;
    }
    if (sz.QuadPart == 0) return true;
    outText.resize(static_cast<size_t>(sz.QuadPart));
    size_t totalRead = 0;
    while (totalRead < outText.size()) {
        DWORD toRead = static_cast<DWORD>(std::min<size_t>(outText.size() - totalRead, 64 * 1024));
        DWORD got = 0;
        if (!ReadFile(hg, outText.data() + totalRead, toRead, &got, nullptr) || got == 0) {
            return false;
        }
        totalRead += got;
    }
    return true;
}

bool ReadFileBytesLimited(const std::wstring& path, size_t maxBytes, std::string& outData, std::wstring& outErr) {
    outData.clear();
    outErr.clear();
    HANDLE h = CreateFileW(
        ToLongPath(path).c_str(), GENERIC_READ,
        FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        outErr = sysclean::i18n::Text(L"无法读取文件：") + path + L" - " + FormatWinError(GetLastError());
        return false;
    }
    HandleGuard hg(h);
    BY_HANDLE_FILE_INFORMATION info = {};
    if (!GetFileInformationByHandle(hg, &info) || IsReparsePoint(info.dwFileAttributes)) {
        outErr = sysclean::i18n::Text(L"拒绝读取重解析点或异常文件：") + path;
        return false;
    }
    uint64_t sz = CombineFileSize(info.nFileSizeHigh, info.nFileSizeLow);
    if (sz > maxBytes) {
        outErr = sysclean::i18n::Text(L"文件过大，已拒绝读取：") + path;
        return false;
    }
    outData.resize(static_cast<size_t>(sz));
    size_t totalRead = 0;
    while (totalRead < outData.size()) {
        DWORD toRead = static_cast<DWORD>(std::min<size_t>(outData.size() - totalRead, 1024 * 1024));
        DWORD got = 0;
        if (!ReadFile(hg, outData.data() + totalRead, toRead, &got, nullptr) || got == 0) {
            outErr = sysclean::i18n::Text(L"读取文件内容失败：") + path;
            return false;
        }
        totalRead += got;
    }
    return true;
}

bool WriteFileAtomicUtf8(const std::wstring& finalPath, const std::string& content, std::wstring& outErr) {
    outErr.clear();
    std::wstring parent = GetParentDir(finalPath);
    if (!EnsureDirectoryRecursiveSafe(parent, outErr)) return false;

    std::wstring tmpPath;
    HANDLE h = INVALID_HANDLE_VALUE;
    DWORD lastErr = ERROR_SUCCESS;
    for (int attempt = 0; attempt < 4; ++attempt) {
        GUID g = {};
        if (FAILED(CoCreateGuid(&g))) {
            outErr = sysclean::i18n::Text(L"生成临时日志文件名 GUID 失败");
            return false;
        }
        wchar_t suffix[80] = {};
        swprintf(suffix, 80, L".tmp.%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                 static_cast<unsigned long>(g.Data1), g.Data2, g.Data3,
                 g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
                 g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
        tmpPath = finalPath + suffix;
        h = CreateFileW(
            ToLongPath(tmpPath).c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
            nullptr);
        if (h != INVALID_HANDLE_VALUE) break;
        lastErr = GetLastError();
        if (lastErr != ERROR_FILE_EXISTS) break;
    }
    if (h == INVALID_HANDLE_VALUE) {
        outErr = sysclean::i18n::Text(L"创建临时日志失败：") + tmpPath + L" - " + FormatWinError(lastErr);
        return false;
    }
    HandleGuard hg(h);

    size_t writtenTotal = 0;
    while (writtenTotal < content.size()) {
        DWORD toWrite = static_cast<DWORD>(std::min<size_t>(content.size() - writtenTotal, 1024 * 1024));
        DWORD written = 0;
        if (!WriteFile(hg, content.data() + writtenTotal, toWrite, &written, nullptr) || written != toWrite) {
            outErr = sysclean::i18n::Text(L"写入临时日志失败：") + tmpPath + L" - " + FormatWinError(GetLastError());
            hg.reset();
            DeleteFileW(ToLongPath(tmpPath).c_str());
            return false;
        }
        writtenTotal += written;
    }
    if (!FlushFileBuffers(hg)) {
        outErr = sysclean::i18n::Text(L"刷盘临时日志失败：") + tmpPath + L" - " + FormatWinError(GetLastError());
        hg.reset();
        DeleteFileW(ToLongPath(tmpPath).c_str());
        return false;
    }
    hg.reset();

    if (!MoveFileExW(ToLongPath(tmpPath).c_str(), ToLongPath(finalPath).c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        outErr = sysclean::i18n::Text(L"原子替换日志失败：") + finalPath + L" - " + FormatWinError(GetLastError());
        DeleteFileW(ToLongPath(tmpPath).c_str());
        return false;
    }
    return true;
}

bool IniOrRcHasKey(const std::wstring& filePath, const std::vector<std::wstring>& keysLower, std::wstring& outValue) {
    outValue.clear();
    std::string text;
    if (!ReadTextFileUtf8Limited(filePath, text)) return false;
    std::istringstream iss(text);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::wstring wline = Trim(Utf8ToWide(line));
        if (wline.empty() || wline[0] == L'#' || wline[0] == L';' || wline[0] == L'[') continue;
        size_t eq = wline.find(L'=');
        if (eq == std::wstring::npos) eq = wline.find(L':');
        if (eq == std::wstring::npos) continue;
        std::wstring key = ToLowerTrim(wline.substr(0, eq));
        std::wstring val = Trim(StripQuotes(wline.substr(eq + 1)));
        for (const auto& k : keysLower) {
            if (key == k) {
                outValue = val;
                return true;
            }
        }
    }
    return false;
}

const wchar_t* EnvVarNameForKind(MigrationTargetKind kind) {
    switch (kind) {
        case MigrationTargetKind::Downloads: return L"";
        case MigrationTargetKind::NpmCache: return L"NPM_CONFIG_CACHE";
        case MigrationTargetKind::PipCache: return L"PIP_CACHE_DIR";
    }
    return L"";
}

std::wstring RestartNoteForKind(MigrationTargetKind kind) {
    switch (kind) {
        case MigrationTargetKind::Downloads:
            return sysclean::i18n::Text(L"已通过 Windows Known Folder API 切换下载目录；部分已打开的资源管理器或应用需重启/刷新后生效。原目录已保留，确认无误后再单独清理。");
        case MigrationTargetKind::NpmCache:
            return sysclean::i18n::Text(L"已更新用户环境变量 NPM_CONFIG_CACHE。请重启终端、IDE、npm 进程或重新登录 Windows 后新配置才会生效；确认无误前请保留原目录。");
        case MigrationTargetKind::PipCache:
            return sysclean::i18n::Text(L"已更新用户环境变量 PIP_CACHE_DIR。请重启终端、Python/pip、IDE 或重新登录 Windows 后新配置才会生效；确认无误前请保留原目录。");
    }
    return {};
}

bool RealGetCurrentSetting(
    MigrationTargetKind kind,
    std::wstring& outPath,
    MigrationSettingState& outState,
    std::wstring& outErr) {
    outPath.clear();
    outState = MigrationSettingState{};
    outErr.clear();

    if (kind == MigrationTargetKind::Downloads) {
        PWSTR raw = nullptr;
        HRESULT hr = SHGetKnownFolderPath(FOLDERID_Downloads, KF_FLAG_DONT_VERIFY, nullptr, &raw);
        CoTaskMemGuard guard;
        guard.p = raw;
        if (FAILED(hr) || !raw) {
            outErr = sysclean::i18n::Text(L"无法读取 Downloads Known Folder 路径");
            return false;
        }
        outPath = CleanLocalPath(raw);
        bool exists = false, isExp = false;
        std::wstring regVal;
        ReadRegStringWithType(HKEY_CURRENT_USER, kUserShellFoldersKey, kDownloadsRegGuid, exists, isExp, regVal);
        outState.exists = exists;
        outState.isExpandSz = isExp;
        outState.value = regVal.empty() ? outPath : regVal;
        return true;
    }

    const wchar_t* envName = EnvVarNameForKind(kind);
    bool exists = false, isExp = false;
    std::wstring regVal;
    if (!ReadRegStringWithType(HKEY_CURRENT_USER, kUserEnvKey, envName, exists, isExp, regVal)) {
        outErr = sysclean::i18n::Text(L"无法读取用户环境变量注册表项：") + std::wstring(envName);
        return false;
    }
    outState.exists = exists;
    outState.isExpandSz = isExp;
    outState.value = regVal;
    if (exists && !Trim(regVal).empty()) {
        outPath = CleanLocalPath(ExpandEnv(regVal));
        return true;
    }

    std::wstring localApp = GetKnownFolder(FOLDERID_LocalAppData);
    std::wstring roaming = GetKnownFolder(FOLDERID_RoamingAppData);
    if (kind == MigrationTargetKind::NpmCache) {
        std::wstring pLocal = JoinPath(localApp, L"npm-cache");
        std::wstring pRoam = JoinPath(roaming, L"npm-cache");
        if (IsDirectoryRaw(pLocal)) outPath = CleanLocalPath(pLocal);
        else if (IsDirectoryRaw(pRoam)) outPath = CleanLocalPath(pRoam);
        else outPath = CleanLocalPath(pLocal);
    } else {
        outPath = CleanLocalPath(JoinPath(localApp, L"pip\\Cache"));
    }
    return true;
}

bool RealSetPath(
    MigrationTargetKind kind,
    const std::wstring& newPath,
    const MigrationSettingState&,
    std::wstring& outErr) {
    outErr.clear();
    std::wstring norm = CleanLocalPath(newPath);
    if (kind == MigrationTargetKind::Downloads) {
        HRESULT hr = SHSetKnownFolderPath(FOLDERID_Downloads, 0, nullptr, norm.c_str());
        if (FAILED(hr)) {
            outErr = sysclean::i18n::Text(L"SHSetKnownFolderPath(Downloads) 失败，HRESULT=0x") + [&]() {
                wchar_t b[16] = {};
                swprintf(b, 16, L"%08lx", static_cast<unsigned long>(hr));
                return std::wstring(b);
            }();
            return false;
        }
        return true;
    }
    return WriteUserEnvReg(EnvVarNameForKind(kind), norm, false, outErr);
}

bool RealValidateSetting(MigrationTargetKind kind, const std::wstring& expectedPath, std::wstring& outErr) {
    outErr.clear();
    std::wstring expectedKey = CanonicalKey(expectedPath);
    if (kind == MigrationTargetKind::Downloads) {
        PWSTR raw = nullptr;
        HRESULT hr = SHGetKnownFolderPath(FOLDERID_Downloads, KF_FLAG_DONT_VERIFY, nullptr, &raw);
        CoTaskMemGuard guard;
        guard.p = raw;
        if (FAILED(hr) || !raw) {
            outErr = sysclean::i18n::Text(L"校验 Downloads Known Folder 失败");
            return false;
        }
        std::wstring actual = CleanLocalPath(raw);
        if (CanonicalKey(actual) != expectedKey) {
            outErr = sysclean::i18n::Text(L"Downloads 路径校验不一致，当前：") + actual + sysclean::i18n::Text(L"，期望：") + expectedPath;
            return false;
        }
        return true;
    }

    const wchar_t* envName = EnvVarNameForKind(kind);
    bool exists = false, isExp = false;
    std::wstring regVal;
    if (!ReadRegStringWithType(HKEY_CURRENT_USER, kUserEnvKey, envName, exists, isExp, regVal) || !exists) {
        outErr = sysclean::i18n::Text(L"校验用户环境变量失败，未找到：") + std::wstring(envName);
        return false;
    }
    std::wstring actual = CleanLocalPath(ExpandEnv(regVal));
    if (CanonicalKey(actual) != expectedKey) {
        outErr = sysclean::i18n::Text(L"环境变量校验不一致，当前：") + actual + sysclean::i18n::Text(L"，期望：") + expectedPath;
        return false;
    }
    return true;
}

bool RealRestoreSetting(
    MigrationTargetKind kind,
    const MigrationSettingState& prevState,
    const std::wstring& fallbackSource,
    std::wstring& outErr) {
    outErr.clear();
    if (kind == MigrationTargetKind::Downloads) {
        std::wstring restoreTarget = prevState.exists && !Trim(prevState.value).empty()
                                         ? CleanLocalPath(ExpandEnv(prevState.value))
                                         : CleanLocalPath(fallbackSource);
        HRESULT hr = SHSetKnownFolderPath(FOLDERID_Downloads, 0, nullptr, restoreTarget.c_str());
        if (FAILED(hr)) {
            outErr = sysclean::i18n::Text(L"恢复 Downloads Known Folder 失败，HRESULT=0x") + [&]() {
                wchar_t b[16] = {};
                swprintf(b, 16, L"%08lx", static_cast<unsigned long>(hr));
                return std::wstring(b);
            }();
            return false;
        }
        return true;
    }

    const wchar_t* envName = EnvVarNameForKind(kind);
    if (!prevState.exists) {
        return DeleteUserEnvReg(envName, outErr);
    }
    return WriteUserEnvReg(envName, prevState.value, prevState.isExpandSz, outErr);
}

MigrationSettingsBackend ResolveBackend(const MigrationOptions& opts) {
    MigrationSettingsBackend b;
    b.getCurrent = opts.settings.getCurrent ? opts.settings.getCurrent : RealGetCurrentSetting;
    b.setPath = opts.settings.setPath ? opts.settings.setPath : RealSetPath;
    b.validate = opts.settings.validate ? opts.settings.validate : RealValidateSetting;
    b.restore = opts.settings.restore ? opts.settings.restore : RealRestoreSetting;
    return b;
}

bool LoadEffectivePolicy(
    const MigrationOptions& opts,
    ProtectionPolicy& localPolicy,
    const ProtectionPolicy*& outPolicy,
    std::wstring& outErr) {
    outPolicy = nullptr;
    outErr.clear();
    if (opts.policy) {
        outPolicy = opts.policy;
        return true;
    }
    if (!localPolicy.Load(outErr)) {
        if (outErr.empty()) outErr = sysclean::i18n::Text(L"无法加载 ProtectionPolicy 保护策略，已安全中止");
        return false;
    }
    outPolicy = &localPolicy;
    return true;
}

// ============================================================================
// Minimal Strict JSON Parser & Journal Integrity
// ============================================================================

struct JsonValue {
    enum class Type { Null, Bool, UInt, String, Array, Object };
    Type type = Type::Null;
    bool boolVal = false;
    uint64_t uintVal = 0;
    std::string strVal;
    std::vector<JsonValue> arrVal;
    std::map<std::string, JsonValue> objVal;

    const JsonValue* Get(const std::string& key) const {
        if (type != Type::Object) return nullptr;
        auto it = objVal.find(key);
        return (it == objVal.end()) ? nullptr : &it->second;
    }
};

class JsonParser {
public:
    explicit JsonParser(const std::string& s) : s_(s) {}

    bool Parse(JsonValue& out, std::wstring& err) {
        SkipWs();
        if (!ParseValue(out, 0, err)) return false;
        SkipWs();
        if (pos_ != s_.size()) {
            err = sysclean::i18n::Text(L"日志 JSON 包含多余尾随内容");
            return false;
        }
        return true;
    }

private:
    void SkipWs() {
        while (pos_ < s_.size()) {
            char c = s_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') ++pos_;
            else break;
        }
    }

    static void AppendUtf8(std::string& out, uint32_t cp) {
        if (cp <= 0x7F) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            out.push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | ((cp >> 18) & 0x07)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    bool ParseHex4(uint32_t& out) {
        if (pos_ + 4 > s_.size()) return false;
        out = 0;
        for (int i = 0; i < 4; ++i) {
            char c = s_[pos_++];
            out <<= 4;
            if (c >= '0' && c <= '9') out |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') out |= static_cast<uint32_t>(10 + c - 'a');
            else if (c >= 'A' && c <= 'F') out |= static_cast<uint32_t>(10 + c - 'A');
            else return false;
        }
        return true;
    }

    bool ParseString(std::string& out, std::wstring& err) {
        if (pos_ >= s_.size() || s_[pos_] != '"') {
            err = sysclean::i18n::Text(L"日志 JSON 字符串格式错误");
            return false;
        }
        ++pos_;
        out.clear();
        while (pos_ < s_.size()) {
            char c = s_[pos_++];
            if (c == '"') return true;
            if (static_cast<unsigned char>(c) < 0x20) {
                err = sysclean::i18n::Text(L"日志 JSON 字符串包含非法控制字符");
                return false;
            }
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (pos_ >= s_.size()) {
                err = sysclean::i18n::Text(L"日志 JSON 转义不完整");
                return false;
            }
            char e = s_[pos_++];
            switch (e) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    uint32_t cp = 0;
                    if (!ParseHex4(cp) || cp == 0) {
                        err = sysclean::i18n::Text(L"日志 JSON \\u 转义无效");
                        return false;
                    }
                    if (cp >= 0xD800 && cp <= 0xDBFF) {
                        if (pos_ + 2 > s_.size() || s_[pos_] != '\\' || s_[pos_ + 1] != 'u') {
                            err = sysclean::i18n::Text(L"日志 JSON 代理对不完整");
                            return false;
                        }
                        pos_ += 2;
                        uint32_t low = 0;
                        if (!ParseHex4(low) || low < 0xDC00 || low > 0xDFFF) {
                            err = sysclean::i18n::Text(L"日志 JSON 代理对无效");
                            return false;
                        }
                        cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                    } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                        err = sysclean::i18n::Text(L"日志 JSON 代理对无效");
                        return false;
                    }
                    AppendUtf8(out, cp);
                    break;
                }
                default:
                    err = sysclean::i18n::Text(L"日志 JSON 未知转义字符");
                    return false;
            }
        }
        err = sysclean::i18n::Text(L"日志 JSON 字符串未闭合");
        return false;
    }

    bool ParseUInt(uint64_t& out, std::wstring& err) {
        size_t start = pos_;
        uint64_t val = 0;
        while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
            uint64_t digit = static_cast<uint64_t>(s_[pos_] - '0');
            if (val > (std::numeric_limits<uint64_t>::max() - digit) / 10) {
                err = sysclean::i18n::Text(L"日志 JSON 整数溢出");
                return false;
            }
            val = val * 10 + digit;
            ++pos_;
        }
        if (pos_ == start) {
            err = sysclean::i18n::Text(L"日志 JSON 数字无效");
            return false;
        }
        out = val;
        return true;
    }

    bool ParseValue(JsonValue& out, int depth, std::wstring& err) {
        if (depth > 16) {
            err = sysclean::i18n::Text(L"日志 JSON 嵌套过深");
            return false;
        }
        SkipWs();
        if (pos_ >= s_.size()) {
            err = sysclean::i18n::Text(L"日志 JSON 意外结束");
            return false;
        }
        char c = s_[pos_];
        if (c == '"') {
            out.type = JsonValue::Type::String;
            return ParseString(out.strVal, err);
        }
        if (c >= '0' && c <= '9') {
            out.type = JsonValue::Type::UInt;
            return ParseUInt(out.uintVal, err);
        }
        if (s_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            out.type = JsonValue::Type::Bool;
            out.boolVal = true;
            return true;
        }
        if (s_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            out.type = JsonValue::Type::Bool;
            out.boolVal = false;
            return true;
        }
        if (s_.compare(pos_, 4, "null") == 0) {
            pos_ += 4;
            out.type = JsonValue::Type::Null;
            return true;
        }
        if (c == '[') {
            ++pos_;
            out.type = JsonValue::Type::Array;
            SkipWs();
            if (pos_ < s_.size() && s_[pos_] == ']') {
                ++pos_;
                return true;
            }
            while (pos_ < s_.size()) {
                JsonValue elem;
                if (!ParseValue(elem, depth + 1, err)) return false;
                out.arrVal.push_back(std::move(elem));
                SkipWs();
                if (pos_ < s_.size() && s_[pos_] == ',') {
                    ++pos_;
                    continue;
                }
                if (pos_ < s_.size() && s_[pos_] == ']') {
                    ++pos_;
                    return true;
                }
                err = sysclean::i18n::Text(L"日志 JSON 数组格式错误");
                return false;
            }
            err = sysclean::i18n::Text(L"日志 JSON 数组未闭合");
            return false;
        }
        if (c == '{') {
            ++pos_;
            out.type = JsonValue::Type::Object;
            SkipWs();
            if (pos_ < s_.size() && s_[pos_] == '}') {
                ++pos_;
                return true;
            }
            while (pos_ < s_.size()) {
                SkipWs();
                std::string key;
                if (!ParseString(key, err)) return false;
                SkipWs();
                if (pos_ >= s_.size() || s_[pos_] != ':') {
                    err = sysclean::i18n::Text(L"日志 JSON 缺少冒号");
                    return false;
                }
                ++pos_;
                JsonValue val;
                if (!ParseValue(val, depth + 1, err)) return false;
                if (out.objVal.count(key) > 0) {
                    err = sysclean::i18n::Text(L"日志 JSON 包含重复键");
                    return false;
                }
                out.objVal.emplace(std::move(key), std::move(val));
                SkipWs();
                if (pos_ < s_.size() && s_[pos_] == ',') {
                    ++pos_;
                    continue;
                }
                if (pos_ < s_.size() && s_[pos_] == '}') {
                    ++pos_;
                    return true;
                }
                err = sysclean::i18n::Text(L"日志 JSON 对象格式错误");
                return false;
            }
            err = sysclean::i18n::Text(L"日志 JSON 对象未闭合");
            return false;
        }
        err = sysclean::i18n::Text(L"日志 JSON 非法字符");
        return false;
    }

    const std::string& s_;
    size_t pos_ = 0;
};

std::string CanonicalJournalPayload(const MigrationJournal& j) {
    std::ostringstream oss;
    oss << "SYSCLEAN_MIGRATION_V" << j.version << "\n";
    oss << "id=" << JsonEscape(WideToUtf8(j.journalId)) << "\n";
    oss << "sid=" << JsonEscape(WideToUtf8(j.userSid)) << "\n";
    oss << "kind=" << static_cast<int>(j.kind) << "\n";
    oss << "phase=" << static_cast<int>(j.phase) << "\n";
    oss << "src=" << JsonEscape(WideToUtf8(j.sourcePath)) << "\n";
    oss << "dst=" << JsonEscape(WideToUtf8(j.targetPath)) << "\n";
    oss << "srcVolGuid=" << JsonEscape(WideToUtf8(j.sourceVolumeGuid)) << "\n";
    oss << "srcVolSerial=" << j.sourceVolumeSerial << "\n";
    oss << "dstVolGuid=" << JsonEscape(WideToUtf8(j.targetVolumeGuid)) << "\n";
    oss << "dstVolSerial=" << j.targetVolumeSerial << "\n";
    oss << "srcRootId=" << j.sourceRootFileId << "\n";
    oss << "dstRootId=" << j.targetRootFileId << "\n";
    oss << "envVar=" << JsonEscape(WideToUtf8(j.envVarName)) << "\n";
    oss << "prevExists=" << (j.previousSettingExisted ? 1 : 0) << "\n";
    oss << "prevVal=" << JsonEscape(WideToUtf8(j.previousSettingValue)) << "\n";
    oss << "prevExp=" << (j.previousSettingWasExpandSz ? 1 : 0) << "\n";
    oss << "switched=" << (j.settingsSwitched ? 1 : 0) << "\n";
    oss << "restart=" << (j.restartRequired ? 1 : 0) << "\n";
    oss << "totalBytes=" << j.totalBytes << "\n";
    oss << "totalFiles=" << j.totalFiles << "\n";
    oss << "created=" << j.createdUnix << "\n";
    oss << "updated=" << j.updatedUnix << "\n";
    for (const auto& f : j.files) {
        oss << "F|" << JsonEscape(WideToUtf8(f.relPath))
            << "|" << f.sizeBytes
            << "|" << f.lastWriteUnix
            << "|" << f.srcFileId
            << "|" << f.srcVolumeSerial
            << "|" << f.dstFileId
            << "|" << f.dstVolumeSerial
            << "|" << f.sha256Hex
            << "|" << (f.copied ? 1 : 0)
            << "|" << (f.verified ? 1 : 0)
            << "|" << (f.cleaned ? 1 : 0) << "\n";
    }
    return oss.str();
}

bool SerializeJournalJson(MigrationJournal& j, std::string& outJson, std::wstring& outErr) {
    outJson.clear();
    outErr.clear();
    j.updatedUnix = NowUnixSeconds();
    std::string payload = CanonicalJournalPayload(j);
    if (!ComputeBufferSha256(payload.data(), payload.size(), j.integritySha256)) {
        outErr = sysclean::i18n::Text(L"计算迁移日志 SHA-256 完整性摘要失败");
        return false;
    }

    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"version\": " << j.version << ",\n";
    oss << "  \"journalId\": \"" << JsonEscape(WideToUtf8(j.journalId)) << "\",\n";
    oss << "  \"userSid\": \"" << JsonEscape(WideToUtf8(j.userSid)) << "\",\n";
    oss << "  \"kind\": " << static_cast<int>(j.kind) << ",\n";
    oss << "  \"phase\": " << static_cast<int>(j.phase) << ",\n";
    oss << "  \"sourcePath\": \"" << JsonEscape(WideToUtf8(j.sourcePath)) << "\",\n";
    oss << "  \"targetPath\": \"" << JsonEscape(WideToUtf8(j.targetPath)) << "\",\n";
    oss << "  \"sourceVolumeGuid\": \"" << JsonEscape(WideToUtf8(j.sourceVolumeGuid)) << "\",\n";
    oss << "  \"sourceVolumeSerial\": " << j.sourceVolumeSerial << ",\n";
    oss << "  \"targetVolumeGuid\": \"" << JsonEscape(WideToUtf8(j.targetVolumeGuid)) << "\",\n";
    oss << "  \"targetVolumeSerial\": " << j.targetVolumeSerial << ",\n";
    oss << "  \"sourceRootFileId\": " << j.sourceRootFileId << ",\n";
    oss << "  \"targetRootFileId\": " << j.targetRootFileId << ",\n";
    oss << "  \"envVarName\": \"" << JsonEscape(WideToUtf8(j.envVarName)) << "\",\n";
    oss << "  \"previousSettingExisted\": " << (j.previousSettingExisted ? "true" : "false") << ",\n";
    oss << "  \"previousSettingValue\": \"" << JsonEscape(WideToUtf8(j.previousSettingValue)) << "\",\n";
    oss << "  \"previousSettingWasExpandSz\": " << (j.previousSettingWasExpandSz ? "true" : "false") << ",\n";
    oss << "  \"settingsSwitched\": " << (j.settingsSwitched ? "true" : "false") << ",\n";
    oss << "  \"restartRequired\": " << (j.restartRequired ? "true" : "false") << ",\n";
    oss << "  \"restartNote\": \"" << JsonEscape(WideToUtf8(j.restartNote)) << "\",\n";
    oss << "  \"totalBytes\": " << j.totalBytes << ",\n";
    oss << "  \"totalFiles\": " << j.totalFiles << ",\n";
    oss << "  \"createdUnix\": " << j.createdUnix << ",\n";
    oss << "  \"updatedUnix\": " << j.updatedUnix << ",\n";
    oss << "  \"lastError\": \"" << JsonEscape(WideToUtf8(j.lastError)) << "\",\n";
    oss << "  \"integritySha256\": \"" << j.integritySha256 << "\",\n";
    oss << "  \"files\": [\n";
    for (size_t i = 0; i < j.files.size(); ++i) {
        const auto& f = j.files[i];
        oss << "    {"
            << "\"relPath\":\"" << JsonEscape(WideToUtf8(f.relPath)) << "\","
            << "\"sizeBytes\":" << f.sizeBytes << ","
            << "\"lastWriteUnix\":" << f.lastWriteUnix << ","
            << "\"srcFileId\":" << f.srcFileId << ","
            << "\"srcVolumeSerial\":" << f.srcVolumeSerial << ","
            << "\"dstFileId\":" << f.dstFileId << ","
            << "\"dstVolumeSerial\":" << f.dstVolumeSerial << ","
            << "\"sha256Hex\":\"" << f.sha256Hex << "\","
            << "\"copied\":" << (f.copied ? "true" : "false") << ","
            << "\"verified\":" << (f.verified ? "true" : "false") << ","
            << "\"cleaned\":" << (f.cleaned ? "true" : "false")
            << "}" << (i + 1 < j.files.size() ? "," : "") << "\n";
    }
    oss << "  ]\n";
    oss << "}\n";
    outJson = oss.str();
    return true;
}

bool RequireStr(const JsonValue& obj, const char* key, std::wstring& out) {
    const JsonValue* v = obj.Get(key);
    if (!v || v->type != JsonValue::Type::String) return false;
    out = Utf8ToWide(v->strVal);
    return true;
}

bool RequireStrUtf8(const JsonValue& obj, const char* key, std::string& out) {
    const JsonValue* v = obj.Get(key);
    if (!v || v->type != JsonValue::Type::String) return false;
    out = v->strVal;
    return true;
}

bool RequireUInt(const JsonValue& obj, const char* key, uint64_t& out) {
    const JsonValue* v = obj.Get(key);
    if (!v || v->type != JsonValue::Type::UInt) return false;
    out = v->uintVal;
    return true;
}

bool RequireBool(const JsonValue& obj, const char* key, bool& out) {
    const JsonValue* v = obj.Get(key);
    if (!v || v->type != JsonValue::Type::Bool) return false;
    out = v->boolVal;
    return true;
}

bool ValidateJournalStrict(const MigrationJournal& j, std::wstring& outErr) {
    outErr.clear();
    if (j.version != kJournalVersion) {
        outErr = sysclean::i18n::Text(L"不支持的迁移日志版本");
        return false;
    }
    if (!IsSafeJournalId(j.journalId)) {
        outErr = sysclean::i18n::Text(L"迁移日志 ID 非法");
        return false;
    }
    std::wstring currentSid = GetCurrentUserSidString();
    if (currentSid.empty() || !EqualsI(j.userSid, currentSid)) {
        outErr = sysclean::i18n::Text(L"迁移日志用户 SID 与当前登录用户不匹配，已拒绝");
        return false;
    }
    int kindInt = static_cast<int>(j.kind);
    if (kindInt < 0 || kindInt > 2) {
        outErr = sysclean::i18n::Text(L"迁移日志类型无效");
        return false;
    }
    int phaseInt = static_cast<int>(j.phase);
    if (phaseInt < 0 || phaseInt > 10) {
        outErr = sysclean::i18n::Text(L"迁移日志阶段无效");
        return false;
    }
    if (!IsFixedLocalPath(j.sourcePath) || !IsFixedLocalPath(j.targetPath) ||
        IsDriveRoot(j.sourcePath) || IsDriveRoot(j.targetPath) ||
        HasInvalidPathCharsOrSegments(j.sourcePath, true) ||
        HasInvalidPathCharsOrSegments(j.targetPath, true)) {
        outErr = sysclean::i18n::Text(L"迁移日志源/目标路径非法或不是固定本地子目录");
        return false;
    }
    if (PathsEqualOrOverlap(j.sourcePath, j.targetPath)) {
        outErr = sysclean::i18n::Text(L"迁移日志源路径与目标路径重叠");
        return false;
    }
    if (IsDangerousRootTarget(j.targetPath)) {
        outErr = sysclean::i18n::Text(L"迁移日志目标路径指向受保护或系统目录");
        return false;
    }
    if (j.sourceVolumeSerial == 0 || j.sourceRootFileId == 0) {
        outErr = sysclean::i18n::Text(L"迁移日志缺少源目录卷/文件身份信息");
        return false;
    }
    if (j.targetVolumeSerial == 0 || j.targetRootFileId == 0) {
        outErr = sysclean::i18n::Text(L"迁移日志缺少目标目录卷/文件身份信息");
        return false;
    }
    if (j.files.size() > kMaxFilesPerMigration || j.totalFiles != j.files.size()) {
        outErr = sysclean::i18n::Text(L"迁移日志清单数量不一致");
        return false;
    }
    std::unordered_set<std::wstring> seen;
    uint64_t sumBytes = 0;
    for (const auto& f : j.files) {
        if (!IsValidRelativePath(f.relPath)) {
            outErr = sysclean::i18n::Text(L"迁移日志包含非法相对路径：") + f.relPath;
            return false;
        }
        std::wstring key = CanonicalKey(f.relPath);
        if (!seen.insert(key).second) {
            outErr = sysclean::i18n::Text(L"迁移日志包含重复相对路径：") + f.relPath;
            return false;
        }
        if (AddOverflowU64(sumBytes, f.sizeBytes, sumBytes)) {
            outErr = sysclean::i18n::Text(L"迁移日志总字节数溢出");
            return false;
        }
        if ((f.copied || f.verified) && !IsValidSha256Hex(f.sha256Hex)) {
            outErr = sysclean::i18n::Text(L"迁移日志缺少有效的 SHA-256 摘要：") + f.relPath;
            return false;
        }
        if (!f.sha256Hex.empty() && !IsValidSha256Hex(f.sha256Hex)) {
            outErr = sysclean::i18n::Text(L"迁移日志 SHA-256 摘要格式非法：") + f.relPath;
            return false;
        }
    }
    if (sumBytes != j.totalBytes) {
        outErr = sysclean::i18n::Text(L"迁移日志总大小校验不一致");
        return false;
    }
    if (!IsValidSha256Hex(j.integritySha256)) {
        outErr = sysclean::i18n::Text(L"迁移日志缺少完整性校验摘要");
        return false;
    }
    std::string expectedPayload = CanonicalJournalPayload(j);
    std::string computedHex;
    if (!ComputeBufferSha256(expectedPayload.data(), expectedPayload.size(), computedHex) ||
        computedHex != j.integritySha256) {
        outErr = sysclean::i18n::Text(L"迁移日志完整性校验失败（文件可能已被修改或损坏），已拒绝执行");
        return false;
    }
    return true;
}

bool LoadJournalFromFile(const std::wstring& filePath, MigrationJournal& outJournal, std::wstring& outErr) {
    outJournal = MigrationJournal{};
    outErr.clear();

    std::string text;
    if (!ReadFileBytesLimited(filePath, kMaxJournalBytes, text, outErr)) return false;
    JsonValue root;
    JsonParser parser(text);
    if (!parser.Parse(root, outErr) || root.type != JsonValue::Type::Object) {
        if (outErr.empty()) outErr = sysclean::i18n::Text(L"迁移日志根节点不是 JSON 对象");
        return false;
    }

    uint64_t ver = 0, kind = 0, phase = 0, srcVol = 0, dstVol = 0, totalFiles = 0;
    if (!RequireUInt(root, "version", ver) ||
        !RequireStr(root, "journalId", outJournal.journalId) ||
        !RequireStr(root, "userSid", outJournal.userSid) ||
        !RequireUInt(root, "kind", kind) ||
        !RequireUInt(root, "phase", phase) ||
        !RequireStr(root, "sourcePath", outJournal.sourcePath) ||
        !RequireStr(root, "targetPath", outJournal.targetPath) ||
        !RequireStr(root, "sourceVolumeGuid", outJournal.sourceVolumeGuid) ||
        !RequireUInt(root, "sourceVolumeSerial", srcVol) ||
        !RequireStr(root, "targetVolumeGuid", outJournal.targetVolumeGuid) ||
        !RequireUInt(root, "targetVolumeSerial", dstVol) ||
        !RequireUInt(root, "sourceRootFileId", outJournal.sourceRootFileId) ||
        !RequireUInt(root, "targetRootFileId", outJournal.targetRootFileId) ||
        !RequireStr(root, "envVarName", outJournal.envVarName) ||
        !RequireBool(root, "previousSettingExisted", outJournal.previousSettingExisted) ||
        !RequireStr(root, "previousSettingValue", outJournal.previousSettingValue) ||
        !RequireBool(root, "previousSettingWasExpandSz", outJournal.previousSettingWasExpandSz) ||
        !RequireBool(root, "settingsSwitched", outJournal.settingsSwitched) ||
        !RequireBool(root, "restartRequired", outJournal.restartRequired) ||
        !RequireStr(root, "restartNote", outJournal.restartNote) ||
        !RequireUInt(root, "totalBytes", outJournal.totalBytes) ||
        !RequireUInt(root, "totalFiles", totalFiles) ||
        !RequireUInt(root, "createdUnix", outJournal.createdUnix) ||
        !RequireUInt(root, "updatedUnix", outJournal.updatedUnix) ||
        !RequireStr(root, "lastError", outJournal.lastError) ||
        !RequireStrUtf8(root, "integritySha256", outJournal.integritySha256)) {
        outErr = sysclean::i18n::Text(L"迁移日志字段缺失或类型错误");
        return false;
    }
    if (ver > UINT32_MAX || srcVol > UINT32_MAX || dstVol > UINT32_MAX || kind > 2 || phase > 10) {
        outErr = sysclean::i18n::Text(L"迁移日志数值字段超出范围");
        return false;
    }
    outJournal.version = static_cast<uint32_t>(ver);
    outJournal.kind = static_cast<MigrationTargetKind>(kind);
    outJournal.phase = static_cast<MigrationPhase>(phase);
    outJournal.sourceVolumeSerial = static_cast<uint32_t>(srcVol);
    outJournal.targetVolumeSerial = static_cast<uint32_t>(dstVol);
    outJournal.totalFiles = static_cast<size_t>(totalFiles);

    const JsonValue* filesArr = root.Get("files");
    if (!filesArr || filesArr->type != JsonValue::Type::Array) {
        outErr = sysclean::i18n::Text(L"迁移日志缺少 files 数组");
        return false;
    }
    outJournal.files.reserve(filesArr->arrVal.size());
    for (const auto& fv : filesArr->arrVal) {
        if (fv.type != JsonValue::Type::Object) {
            outErr = sysclean::i18n::Text(L"迁移日志 files 元素无效");
            return false;
        }
        MigrationFileRecord rec;
        uint64_t sVol = 0, dVol = 0;
        if (!RequireStr(fv, "relPath", rec.relPath) ||
            !RequireUInt(fv, "sizeBytes", rec.sizeBytes) ||
            !RequireUInt(fv, "lastWriteUnix", rec.lastWriteUnix) ||
            !RequireUInt(fv, "srcFileId", rec.srcFileId) ||
            !RequireUInt(fv, "srcVolumeSerial", sVol) ||
            !RequireUInt(fv, "dstFileId", rec.dstFileId) ||
            !RequireUInt(fv, "dstVolumeSerial", dVol) ||
            !RequireStrUtf8(fv, "sha256Hex", rec.sha256Hex) ||
            !RequireBool(fv, "copied", rec.copied) ||
            !RequireBool(fv, "verified", rec.verified) ||
            !RequireBool(fv, "cleaned", rec.cleaned)) {
            outErr = sysclean::i18n::Text(L"迁移日志 file 记录字段缺失或类型错误");
            return false;
        }
        if (sVol > UINT32_MAX || dVol > UINT32_MAX) {
            outErr = sysclean::i18n::Text(L"迁移日志 file 卷序列号超出范围");
            return false;
        }
        rec.srcVolumeSerial = static_cast<uint32_t>(sVol);
        rec.dstVolumeSerial = static_cast<uint32_t>(dVol);
        outJournal.files.push_back(std::move(rec));
    }

    return ValidateJournalStrict(outJournal, outErr);
}

std::wstring JournalDirForOptions(const MigrationOptions& opts) {
    if (!opts.journalDirOverride.empty()) {
        return CleanLocalPath(opts.journalDirOverride);
    }
    return MigrationEngine::DefaultJournalDirectory();
}

std::wstring JournalFilePath(const MigrationOptions& opts, const std::wstring& journalId) {
    return JoinPath(JournalDirForOptions(opts), journalId + L".json");
}

bool SaveJournalAtomic(const MigrationOptions& opts, MigrationJournal& j, std::wstring& outPath, std::wstring& outErr) {
    outPath = JournalFilePath(opts, j.journalId);
    std::string json;
    if (!SerializeJournalJson(j, json, outErr)) return false;
    return WriteFileAtomicUtf8(outPath, json, outErr);
}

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

} // namespace

// ============================================================================
// MigrationEngine Implementation
// ============================================================================

MigrationEngine::MigrationEngine(MigrationOptions options)
    : options_(std::move(options)) {}

std::wstring MigrationEngine::KindDisplayName(MigrationTargetKind kind) {
    switch (kind) {
        case MigrationTargetKind::Downloads: return sysclean::i18n::Text(L"下载文件夹 (Downloads)");
        case MigrationTargetKind::NpmCache: return sysclean::i18n::Text(L"npm 包缓存");
        case MigrationTargetKind::PipCache: return sysclean::i18n::Text(L"pip 包缓存");
    }
    return sysclean::i18n::Text(L"未知项");
}

std::wstring MigrationEngine::PhaseDisplayName(MigrationPhase phase) {
    switch (phase) {
        case MigrationPhase::Idle: return sysclean::i18n::Text(L"空闲");
        case MigrationPhase::Planned: return sysclean::i18n::Text(L"已规划");
        case MigrationPhase::Copying: return sysclean::i18n::Text(L"复制中");
        case MigrationPhase::Verifying: return sysclean::i18n::Text(L"校验中");
        case MigrationPhase::Switching: return sysclean::i18n::Text(L"切换配置中");
        case MigrationPhase::Switched: return sysclean::i18n::Text(L"已切换（待确认清理原目录）");
        case MigrationPhase::Completed: return sysclean::i18n::Text(L"已完成");
        case MigrationPhase::RolledBack: return sysclean::i18n::Text(L"已回滚");
        case MigrationPhase::Conflict: return sysclean::i18n::Text(L"存在冲突（已阻止）");
        case MigrationPhase::Failed: return sysclean::i18n::Text(L"失败（原目录已保留）");
        case MigrationPhase::Cancelled: return sysclean::i18n::Text(L"已取消");
    }
    return sysclean::i18n::Text(L"未知状态");
}

std::wstring MigrationEngine::DefaultJournalDirectory() {
    std::wstring localApp = GetKnownFolder(FOLDERID_LocalAppData);
    if (localApp.empty()) localApp = GetEnvVar(L"TEMP");
    return JoinPath(localApp, L"SysClean\\Migration");
}

std::vector<MigrationVolumeInfo> MigrationEngine::ListVolumes() const {
    std::vector<MigrationVolumeInfo> out;
    DWORD drives = GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
        if (!(drives & (1U << i))) continue;
        wchar_t root[4] = {static_cast<wchar_t>(L'A' + i), L':', L'\\', L'\0'};
        MigrationVolumeInfo vi;
        if (QueryVolumeInfoForPath(root, vi)) {
            out.push_back(std::move(vi));
        }
    }
    return out;
}

std::vector<MigrationCandidate> MigrationEngine::DiscoverCandidates() const {
    std::vector<MigrationCandidate> result;
    auto pending = LoadPendingJournals(nullptr);
    auto hasPendingKind = [&](MigrationTargetKind k) {
        for (const auto& j : pending) {
            if (j.kind == k) return true;
        }
        return false;
    };

    std::atomic<bool> cancelFalse{false};
    std::wstring sysRoot = GetSystemDriveRoot();
    std::wstring profile = GetKnownFolder(FOLDERID_Profile);
    std::wstring localApp = GetKnownFolder(FOLDERID_LocalAppData);
    std::wstring roaming = GetKnownFolder(FOLDERID_RoamingAppData);
    std::wstring progData = GetKnownFolder(FOLDERID_ProgramData);
    std::wstring progFiles = GetKnownFolder(FOLDERID_ProgramFiles);

    auto backend = ResolveBackend(options_);

    auto finalizeSizeAndVolume = [&](MigrationCandidate& c) {
        c.hasPendingJournal = hasPendingKind(c.kind);
        if (!c.currentPath.empty()) {
            c.onSystemDrive = IsAncestorOf(sysRoot, c.currentPath);
            if (IsDirectoryRaw(c.currentPath)) {
                TreeStats ts = MeasureDirectoryTree(c.currentPath, cancelFalse, 12, 50000);
                c.estimatedBytes = ts.totalBytes;
                c.estimatedFiles = ts.fileCount;
                if (ts.hitLimit) {
                    c.warnings.push_back(sysclean::i18n::Text(L"文件数或层级较大，体积为估算值；执行计划时会进行完整预检。"));
                }
            }
        }
    };

    // 1. Windows Downloads
    {
        MigrationCandidate c;
        c.kind = MigrationTargetKind::Downloads;
        c.name = KindDisplayName(c.kind);
        c.configSource = L"Known Folder API (FOLDERID_Downloads)";
        c.restartNote = RestartNoteForKind(c.kind);

        MigrationSettingState st;
        std::wstring err;
        if (!backend.getCurrent(c.kind, c.currentPath, st, err) || c.currentPath.empty()) {
            c.state = MigrationDetectState::UnsupportedOrUnknown;
            c.statusText = err.empty() ? sysclean::i18n::Text(L"无法识别当前 Downloads 目录") : err;
        } else {
            finalizeSizeAndVolume(c);

            DWORD policyDword = 0;
            bool policyBlocksChange =
                (ReadRegDword(HKEY_LOCAL_MACHINE, L"Software\\Policies\\Microsoft\\Windows\\Explorer",
                              L"DisablePersonalDirChange", 0, policyDword) && policyDword != 0) ||
                (ReadRegDword(HKEY_CURRENT_USER, L"Software\\Policies\\Microsoft\\Windows\\Explorer",
                              L"DisablePersonalDirChange", 0, policyDword) && policyDword != 0);

            DWORD attrs = GetFileAttributesW(ToLongPath(c.currentPath).c_str());
            bool regConflict = false;
            if (st.exists && !Trim(st.value).empty()) {
                std::wstring regExpanded = CleanLocalPath(ExpandEnv(st.value));
                if (CanonicalKey(regExpanded) != CanonicalKey(c.currentPath)) {
                    regConflict = true;
                }
            }

            if (policyBlocksChange) {
                c.state = MigrationDetectState::ManagedOrPolicy;
                c.statusText = sysclean::i18n::Text(L"检测到组策略限制修改个人目录，已跳过");
            } else if (LooksLikeCloudPath(c.currentPath) || IsCloudPlaceholder(attrs)) {
                c.state = MigrationDetectState::CloudRedirected;
                c.statusText = sysclean::i18n::Text(L"检测到云盘重定向或占位符目录，已安全跳过");
            } else if (attrs != INVALID_FILE_ATTRIBUTES && IsReparsePoint(attrs)) {
                c.state = MigrationDetectState::CloudRedirected;
                c.statusText = sysclean::i18n::Text(L"Downloads 为重解析点/符号链接，已安全跳过");
            } else if (!PathExistsRaw(c.currentPath) || !IsDirectoryRaw(c.currentPath)) {
                c.state = MigrationDetectState::Missing;
                c.statusText = sysclean::i18n::Text(L"当前 Downloads 目录不存在，请先修复系统默认位置");
            } else if (IsDangerousRootTarget(c.currentPath) || regConflict) {
                c.state = MigrationDetectState::Conflict;
                c.statusText = regConflict ? sysclean::i18n::Text(L"Known Folder 与 User Shell Folders 注册表配置不一致，已跳过")
                                           : sysclean::i18n::Text(L"Downloads 指向系统/根敏感路径，已安全跳过");
            } else if (!c.onSystemDrive) {
                MigrationVolumeInfo vi;
                QueryVolumeInfoForPath(c.currentPath, vi);
                c.state = vi.isFixedNtfs ? MigrationDetectState::AlreadyMigrated : MigrationDetectState::UnsupportedOrUnknown;
                c.statusText = vi.isFixedNtfs ? sysclean::i18n::Text(L"已位于非系统固定 NTFS 磁盘")
                                              : sysclean::i18n::Text(L"当前位于非固定 NTFS 卷，无法安全迁移");
            } else {
                c.state = MigrationDetectState::Ready;
                c.canMigrate = !c.hasPendingJournal;
                c.statusText = c.hasPendingJournal ? sysclean::i18n::Text(L"存在未完成的迁移日志，请先恢复校验或回滚")
                                                   : sysclean::i18n::Text(L"可安全迁移至其他固定 NTFS 磁盘");
            }
        }
        result.push_back(std::move(c));
    }

    // 2. npm cache
    {
        MigrationCandidate c;
        c.kind = MigrationTargetKind::NpmCache;
        c.name = KindDisplayName(c.kind);
        c.envVarName = L"NPM_CONFIG_CACHE";
        c.restartNote = RestartNoteForKind(c.kind);

        bool machExists = false, machExp = false, userExists = false, userExp = false;
        std::wstring machVal, userVal;
        ReadRegStringWithType(HKEY_LOCAL_MACHINE, kMachineEnvKey, L"NPM_CONFIG_CACHE", machExists, machExp, machVal);
        ReadRegStringWithType(HKEY_CURRENT_USER, kUserEnvKey, L"NPM_CONFIG_CACHE", userExists, userExp, userVal);
        std::wstring procVal = GetEnvVar(L"NPM_CONFIG_CACHE");
        if (procVal.empty()) procVal = GetEnvVar(L"npm_config_cache");

        std::wstring globalRcCache, userRcCache;
        bool hasGlobalRc = false;
        for (const auto& rc : {
                 JoinPath(progData, L"npm\\npmrc"),
                 JoinPath(roaming, L"npm\\etc\\npmrc"),
                 JoinPath(progFiles, L"nodejs\\node_modules\\npm\\npmrc")}) {
            std::wstring v;
            if (IniOrRcHasKey(rc, {L"cache"}, v)) {
                hasGlobalRc = true;
                globalRcCache = v;
                break;
            }
        }
        bool hasUserRc = IniOrRcHasKey(JoinPath(profile, L".npmrc"), {L"cache"}, userRcCache);

        MigrationSettingState st;
        std::wstring err;
        backend.getCurrent(c.kind, c.currentPath, st, err);
        c.configSource = userExists ? sysclean::i18n::Text(L"用户环境变量 NPM_CONFIG_CACHE") : sysclean::i18n::Text(L"默认目录 (%LocalAppData%\\npm-cache)");
        finalizeSizeAndVolume(c);

        std::wstring pLocal = CleanLocalPath(JoinPath(localApp, L"npm-cache"));
        std::wstring pRoam = CleanLocalPath(JoinPath(roaming, L"npm-cache"));
        bool bothDefaultExist = !userExists && IsDirectoryRaw(pLocal) && IsDirectoryRaw(pRoam) &&
                                CanonicalKey(pLocal) != CanonicalKey(pRoam);

        if (machExists || hasGlobalRc) {
            c.state = MigrationDetectState::ManagedOrPolicy;
            c.statusText = machExists ? sysclean::i18n::Text(L"检测到系统级 NPM_CONFIG_CACHE 托管配置，已跳过")
                                      : sysclean::i18n::Text(L"检测到全局 npmrc 配置 cache=") + globalRcCache + sysclean::i18n::Text(L"，已跳过");
        } else if (hasUserRc) {
            c.state = MigrationDetectState::Conflict;
            c.statusText = sysclean::i18n::Text(L"检测到用户 .npmrc 中显式配置了 cache=") + userRcCache + sysclean::i18n::Text(L"，避免与环境变量冲突已跳过");
        } else if (userExists && !procVal.empty() && CanonicalKey(ExpandEnv(userVal)) != CanonicalKey(ExpandEnv(procVal))) {
            c.state = MigrationDetectState::Conflict;
            c.statusText = sysclean::i18n::Text(L"当前进程 NPM_CONFIG_CACHE 与用户注册表不一致，已跳过");
        } else if (!userExists && !procVal.empty()) {
            c.state = MigrationDetectState::Conflict;
            c.statusText = sysclean::i18n::Text(L"检测到临时进程级 NPM_CONFIG_CACHE（未写入用户环境变量），已跳过");
        } else if (bothDefaultExist) {
            c.state = MigrationDetectState::Conflict;
            c.statusText = sysclean::i18n::Text(L"同时存在 LocalAppData 与 Roaming 两个 npm-cache 目录，无法确定当前使用项，已跳过");
        } else if (c.currentPath.empty()) {
            c.state = MigrationDetectState::UnsupportedOrUnknown;
            c.statusText = sysclean::i18n::Text(L"无法确定 npm 缓存路径");
        } else {
            DWORD attrs = GetFileAttributesW(ToLongPath(c.currentPath).c_str());
            if (LooksLikeCloudPath(c.currentPath) || IsCloudPlaceholder(attrs) ||
                (attrs != INVALID_FILE_ATTRIBUTES && IsReparsePoint(attrs))) {
                c.state = MigrationDetectState::CloudRedirected;
                c.statusText = sysclean::i18n::Text(L"npm 缓存位于云盘/重解析点目录，已跳过");
            } else if (!IsDirectoryRaw(c.currentPath)) {
                c.state = MigrationDetectState::Missing;
                c.statusText = sysclean::i18n::Text(L"未检测到现有的 npm 缓存目录");
            } else if (!c.onSystemDrive) {
                MigrationVolumeInfo vi;
                QueryVolumeInfoForPath(c.currentPath, vi);
                c.state = vi.isFixedNtfs ? MigrationDetectState::AlreadyMigrated : MigrationDetectState::UnsupportedOrUnknown;
                c.statusText = vi.isFixedNtfs ? sysclean::i18n::Text(L"已位于非系统固定 NTFS 磁盘")
                                              : sysclean::i18n::Text(L"当前位于非固定 NTFS 卷，无法安全迁移");
            } else {
                c.state = MigrationDetectState::Ready;
                c.canMigrate = !c.hasPendingJournal;
                c.statusText = c.hasPendingJournal ? sysclean::i18n::Text(L"存在未完成的迁移日志，请先恢复校验或回滚")
                                                   : sysclean::i18n::Text(L"可通过用户环境变量 NPM_CONFIG_CACHE 迁移");
            }
        }
        result.push_back(std::move(c));
    }

    // 3. pip cache
    {
        MigrationCandidate c;
        c.kind = MigrationTargetKind::PipCache;
        c.name = KindDisplayName(c.kind);
        c.envVarName = L"PIP_CACHE_DIR";
        c.restartNote = RestartNoteForKind(c.kind);

        bool machExists = false, machExp = false, userExists = false, userExp = false;
        std::wstring machVal, userVal;
        ReadRegStringWithType(HKEY_LOCAL_MACHINE, kMachineEnvKey, L"PIP_CACHE_DIR", machExists, machExp, machVal);
        ReadRegStringWithType(HKEY_CURRENT_USER, kUserEnvKey, L"PIP_CACHE_DIR", userExists, userExp, userVal);
        std::wstring procVal = GetEnvVar(L"PIP_CACHE_DIR");
        std::wstring pipConfigEnv = GetEnvVar(L"PIP_CONFIG_FILE");
        std::wstring pipNoCache = ToLowerTrim(GetEnvVar(L"PIP_NO_CACHE_DIR"));

        std::wstring globalIniVal, userIniVal;
        bool hasGlobalIni = IniOrRcHasKey(JoinPath(progData, L"pip\\pip.ini"), {L"cache-dir", L"cache_dir"}, globalIniVal);
        bool hasUserIni = false;
        bool hasUserNoCache = false;
        for (const auto& ini : {
                 JoinPath(roaming, L"pip\\pip.ini"),
                 JoinPath(profile, L"pip\\pip.ini"),
                 JoinPath(profile, L".config\\pip\\pip.ini")}) {
            std::wstring v;
            if (!hasUserIni && IniOrRcHasKey(ini, {L"cache-dir", L"cache_dir"}, v)) {
                hasUserIni = true;
                userIniVal = v;
            }
            if (!hasUserNoCache && IniOrRcHasKey(ini, {L"no-cache-dir", L"no_cache_dir"}, v)) {
                std::wstring lv = ToLowerTrim(v);
                if (lv == L"true" || lv == L"1" || lv == L"yes" || lv == L"on") {
                    hasUserNoCache = true;
                }
            }
        }

        MigrationSettingState st;
        std::wstring err;
        backend.getCurrent(c.kind, c.currentPath, st, err);
        c.configSource = userExists ? sysclean::i18n::Text(L"用户环境变量 PIP_CACHE_DIR") : sysclean::i18n::Text(L"默认目录 (%LocalAppData%\\pip\\Cache)");
        finalizeSizeAndVolume(c);

        if (machExists || hasGlobalIni) {
            c.state = MigrationDetectState::ManagedOrPolicy;
            c.statusText = machExists ? sysclean::i18n::Text(L"检测到系统级 PIP_CACHE_DIR 托管配置，已跳过")
                                      : sysclean::i18n::Text(L"检测到全局 pip.ini 配置 cache-dir=") + globalIniVal + sysclean::i18n::Text(L"，已跳过");
        } else if (!pipConfigEnv.empty()) {
            c.state = MigrationDetectState::Conflict;
            c.statusText = sysclean::i18n::Text(L"检测到自定义 PIP_CONFIG_FILE 环境变量，无法确定优先级，已跳过");
        } else if (hasUserIni || hasUserNoCache || pipNoCache == L"1" || pipNoCache == L"true" || pipNoCache == L"yes") {
            c.state = MigrationDetectState::Conflict;
            c.statusText = hasUserIni ? sysclean::i18n::Text(L"检测到 pip.ini 显式配置 cache-dir=") + userIniVal + sysclean::i18n::Text(L"，避免冲突已跳过")
                                      : sysclean::i18n::Text(L"检测到 pip 禁用了缓存 (no-cache-dir)，已跳过");
        } else if (userExists && !procVal.empty() && CanonicalKey(ExpandEnv(userVal)) != CanonicalKey(ExpandEnv(procVal))) {
            c.state = MigrationDetectState::Conflict;
            c.statusText = sysclean::i18n::Text(L"当前进程 PIP_CACHE_DIR 与用户注册表不一致，已跳过");
        } else if (!userExists && !procVal.empty()) {
            c.state = MigrationDetectState::Conflict;
            c.statusText = sysclean::i18n::Text(L"检测到临时进程级 PIP_CACHE_DIR（未写入用户环境变量），已跳过");
        } else if (c.currentPath.empty()) {
            c.state = MigrationDetectState::UnsupportedOrUnknown;
            c.statusText = sysclean::i18n::Text(L"无法确定 pip 缓存路径");
        } else {
            DWORD attrs = GetFileAttributesW(ToLongPath(c.currentPath).c_str());
            if (LooksLikeCloudPath(c.currentPath) || IsCloudPlaceholder(attrs) ||
                (attrs != INVALID_FILE_ATTRIBUTES && IsReparsePoint(attrs))) {
                c.state = MigrationDetectState::CloudRedirected;
                c.statusText = sysclean::i18n::Text(L"pip 缓存位于云盘/重解析点目录，已跳过");
            } else if (!IsDirectoryRaw(c.currentPath)) {
                c.state = MigrationDetectState::Missing;
                c.statusText = sysclean::i18n::Text(L"未检测到现有的 pip 缓存目录");
            } else if (!c.onSystemDrive) {
                MigrationVolumeInfo vi;
                QueryVolumeInfoForPath(c.currentPath, vi);
                c.state = vi.isFixedNtfs ? MigrationDetectState::AlreadyMigrated : MigrationDetectState::UnsupportedOrUnknown;
                c.statusText = vi.isFixedNtfs ? sysclean::i18n::Text(L"已位于非系统固定 NTFS 磁盘")
                                              : sysclean::i18n::Text(L"当前位于非固定 NTFS 卷，无法安全迁移");
            } else {
                c.state = MigrationDetectState::Ready;
                c.canMigrate = !c.hasPendingJournal;
                c.statusText = c.hasPendingJournal ? sysclean::i18n::Text(L"存在未完成的迁移日志，请先恢复校验或回滚")
                                                   : sysclean::i18n::Text(L"可通过用户环境变量 PIP_CACHE_DIR 迁移");
            }
        }
        result.push_back(std::move(c));
    }

    return result;
}

std::vector<MigrationGuidanceItem> MigrationEngine::EstimateReadOnlyGuidance(const std::atomic<bool>& cancelFlag) const {
    std::vector<MigrationGuidanceItem> items;
    std::wstring localApp = GetKnownFolder(FOLDERID_LocalAppData);
    std::wstring progData = GetKnownFolder(FOLDERID_ProgramData);
    std::wstring profile = GetKnownFolder(FOLDERID_Profile);

    // 1. Docker Desktop (read-only estimate + guidance)
    if (!cancelFlag.load(std::memory_order_relaxed)) {
        MigrationGuidanceItem d;
        d.id = "docker";
        d.name = sysclean::i18n::Text(L"Docker Desktop 数据盘（仅估算与指引）");
        std::vector<std::wstring> paths = {
            JoinPath(localApp, L"Docker\\wsl"),
            JoinPath(progData, L"DockerDesktop")
        };
        std::unordered_set<std::wstring> seen;
        for (const auto& p : paths) {
            if (cancelFlag.load(std::memory_order_relaxed)) break;
            if (!IsDirectoryRaw(p)) continue;
            if (!seen.insert(CanonicalKey(p)).second) continue;
            TreeStats st = MeasureDirectoryTree(p, cancelFlag, 6, 10000);
            if (st.totalBytes > 0 || st.fileCount > 0) {
                if (!d.detected) d.detectedPath = p;
                else d.detectedPath += L"; " + p;
                d.detected = true;
                d.estimatedBytes += st.totalBytes;
                d.estimatedFiles += st.fileCount;
            }
        }
        d.guidance = sysclean::i18n::Text(L"此项不自动迁移。请在 Docker Desktop → Settings → Resources → Advanced 中修改 Disk image location，或完全退出 Docker 并执行 wsl --shutdown 后手动迁移 vhdx。");
        items.push_back(std::move(d));
    }

    // 2. WSL distros (read-only estimate + guidance)
    if (!cancelFlag.load(std::memory_order_relaxed)) {
        MigrationGuidanceItem w;
        w.id = "wsl";
        w.name = sysclean::i18n::Text(L"WSL 发行版虚拟磁盘（仅估算与指引）");
        std::unordered_set<std::wstring> seen;
        HKeyGuard lxss;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Lxss", 0, KEY_READ, &lxss) == ERROR_SUCCESS) {
            DWORD idx = 0;
            wchar_t subName[256] = {};
            while (!cancelFlag.load(std::memory_order_relaxed)) {
                DWORD subLen = 256;
                if (RegEnumKeyExW(lxss, idx++, subName, &subLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                std::wstring keyPath = std::wstring(L"Software\\Microsoft\\Windows\\CurrentVersion\\Lxss\\") + subName;
                std::wstring distroName, basePath;
                ReadRegString(HKEY_CURRENT_USER, keyPath, L"DistributionName", 0, distroName);
                ReadRegString(HKEY_CURRENT_USER, keyPath, L"BasePath", 0, basePath);
                if (StartsWithI(distroName, L"docker-desktop")) continue;
                basePath = CleanLocalPath(basePath);
                if (basePath.empty() || !IsDirectoryRaw(basePath)) continue;
                if (!seen.insert(CanonicalKey(basePath)).second) continue;
                TreeStats st = MeasureDirectoryTree(basePath, cancelFlag, 4, 2000);
                if (st.totalBytes > 0 || st.fileCount > 0) {
                    if (!w.detected) w.detectedPath = basePath;
                    else w.detectedPath += L"; " + basePath;
                    w.detected = true;
                    w.estimatedBytes += st.totalBytes;
                    w.estimatedFiles += st.fileCount;
                }
            }
        }
        w.guidance = sysclean::i18n::Text(L"此项不自动迁移。建议执行 wsl --shutdown 后使用 wsl --export <发行版> <备份.tar>，再用 wsl --import <发行版> <新盘目录> <备份.tar> --version 2 迁移并在确认可用后注销旧实例。");
        items.push_back(std::move(w));
    }

    // 3. AI Model caches (read-only estimate + guidance)
    if (!cancelFlag.load(std::memory_order_relaxed)) {
        MigrationGuidanceItem a;
        a.id = "ai_models";
        a.name = sysclean::i18n::Text(L"AI 本地模型缓存（仅估算与指引）");
        std::vector<std::wstring> probes = {
            GetEnvVar(L"HF_HOME"),
            JoinPath(profile, L".cache\\huggingface"),
            GetEnvVar(L"OLLAMA_MODELS"),
            JoinPath(profile, L".ollama\\models"),
            JoinPath(profile, L".cache\\torch"),
            JoinPath(profile, L".cache\\whisper"),
            JoinPath(profile, L".lmstudio\\models"),
            GetEnvVar(L"MODELSCOPE_CACHE"),
            JoinPath(profile, L".cache\\modelscope")
        };
        std::unordered_set<std::wstring> seen;
        for (const auto& raw : probes) {
            if (cancelFlag.load(std::memory_order_relaxed)) break;
            std::wstring p = CleanLocalPath(raw);
            if (p.empty() || !IsDirectoryRaw(p)) continue;
            if (!seen.insert(CanonicalKey(p)).second) continue;
            TreeStats st = MeasureDirectoryTree(p, cancelFlag, 8, 15000);
            if (st.totalBytes > 0 || st.fileCount > 0) {
                if (!a.detected) a.detectedPath = p;
                else a.detectedPath += L"; " + p;
                a.detected = true;
                a.estimatedBytes += st.totalBytes;
                a.estimatedFiles += st.fileCount;
            }
        }
        a.guidance = sysclean::i18n::Text(L"此项不自动迁移。建议停止推理/下载进程后，分别配置 HF_HOME、OLLAMA_MODELS、TORCH_HOME、MODELSCOPE_CACHE 或在客户端设置中更改模型目录。");
        items.push_back(std::move(a));
    }

    return items;
}

MigrationPlan MigrationEngine::BuildPlan(
    MigrationTargetKind kind,
    const std::wstring& rawTargetPath,
    const std::atomic<bool>& cancelFlag,
    const std::wstring& sourcePathOverride) const {
    MigrationPlan plan;
    plan.kind = kind;
    plan.envVarName = EnvVarNameForKind(kind);
    plan.restartRequired = true;
    plan.restartNote = RestartNoteForKind(kind);
    plan.targetPath = CleanLocalPath(rawTargetPath);

    auto backend = ResolveBackend(options_);
    MigrationSettingState prevState;
    std::wstring resolvedSource;
    std::wstring err;
    if (!backend.getCurrent(kind, resolvedSource, prevState, err)) {
        plan.blockers.push_back(err.empty() ? sysclean::i18n::Text(L"无法读取当前源配置") : err);
        plan.error = plan.blockers[0];
        return plan;
    }
    plan.sourcePath = sourcePathOverride.empty() ? CleanLocalPath(resolvedSource) : CleanLocalPath(sourcePathOverride);
    plan.previousSettingExisted = prevState.exists;
    plan.previousSettingValue = prevState.value;
    plan.previousSettingWasExpandSz = prevState.isExpandSz;

    if (plan.sourcePath.empty() || !IsFixedLocalPath(plan.sourcePath) || IsDriveRoot(plan.sourcePath)) {
        plan.blockers.push_back(sysclean::i18n::Text(L"源目录路径无效或为磁盘根目录：") + plan.sourcePath);
    } else if (!IsDirectoryRaw(plan.sourcePath)) {
        plan.blockers.push_back(sysclean::i18n::Text(L"源目录不存在或不是目录：") + plan.sourcePath);
    } else if (LooksLikeCloudPath(plan.sourcePath)) {
        plan.blockers.push_back(sysclean::i18n::Text(L"源目录疑似云盘同步目录，已拒绝迁移：") + plan.sourcePath);
    } else if (IsDangerousRootTarget(plan.sourcePath)) {
        plan.blockers.push_back(sysclean::i18n::Text(L"源目录为受保护的系统目录，已拒绝迁移：") + plan.sourcePath);
    }

    std::wstring badSrcReparse;
    if (!plan.sourcePath.empty() && HasReparsePointInExistingAncestors(plan.sourcePath, badSrcReparse)) {
        plan.blockers.push_back(sysclean::i18n::Text(L"源路径或其父目录包含重解析点/联接：") + badSrcReparse);
    }

    // Check ProtectionPolicy
    ProtectionPolicy localPol;
    const ProtectionPolicy* pol = nullptr;
    if (!LoadEffectivePolicy(options_, localPol, pol, err)) {
        plan.blockers.push_back(err);
    } else {
        if (pol->Blocks(plan.sourcePath, true)) {
            plan.blockers.push_back(sysclean::i18n::Text(L"源目录受 ProtectionPolicy 保护，已阻止迁移：") + plan.sourcePath);
        }
        if (!plan.targetPath.empty() && pol->Blocks(plan.targetPath, true)) {
            plan.blockers.push_back(sysclean::i18n::Text(L"目标目录受 ProtectionPolicy 保护，已阻止迁移：") + plan.targetPath);
        }
    }

    // Check existing pending journals for conflicts
    auto pending = LoadPendingJournals(nullptr);
    for (const auto& j : pending) {
        if (j.kind == kind || PathsEqualOrOverlap(j.sourcePath, plan.sourcePath) ||
            PathsEqualOrOverlap(j.targetPath, plan.targetPath)) {
            plan.blockers.push_back(sysclean::i18n::Text(L"已存在未完成的迁移任务（ID=") + j.journalId + sysclean::i18n::Text(L"），请先恢复校验或回滚"));
            break;
        }
    }

    // Source identity
    if (plan.blockers.empty()) {
        std::wstring srcFinal, idErr;
        if (!GetDirectoryIdentity(plan.sourcePath, plan.sourceVolumeSerial, plan.sourceRootFileId, srcFinal, idErr)) {
            plan.blockers.push_back(idErr);
        }
    }

    // Target validation
    MigrationVolumeInfo srcVol, dstVol;
    if (plan.blockers.empty()) {
        ValidateTargetPreflight(options_, plan.sourcePath, plan.targetPath, srcVol, dstVol,
                                plan.targetVolumeSerial, plan.targetRootFileId, plan.blockers);
        plan.sourceVolumeGuid = srcVol.volumeGuid;
        plan.targetVolumeGuid = dstVol.volumeGuid;
        plan.targetFreeBytes = options_.hasTargetFreeBytesOverride ? options_.targetFreeBytesOverride : dstVol.freeBytes;
    }

    // Full strict tree enumeration
    if (plan.blockers.empty()) {
        TreeScanCounters counters;
        bool cancelled = false;
        EnumerateTreeStrict(plan.sourcePath, cancelFlag, plan.files, counters, plan.blockers, cancelled);
        plan.skippedUnsupported = counters.skippedUnsupported;
        plan.skippedLocked = counters.skippedLocked;
        plan.skippedReparse = counters.skippedReparse;
        plan.skippedHardlink = counters.skippedHardlink;
        plan.skippedStreams = counters.skippedStreams;
        plan.skippedCloud = counters.skippedCloud;
        if (cancelled) {
            plan.blockers.push_back(sysclean::i18n::Text(L"预检已取消"));
        }
    }

    // Space calculation & check
    if (plan.blockers.empty()) {
        uint64_t totalBytes = 0;
        for (const auto& f : plan.files) {
            if (AddOverflowU64(totalBytes, f.sizeBytes, totalBytes)) {
                plan.blockers.push_back(sysclean::i18n::Text(L"源目录总大小溢出"));
                break;
            }
        }
        plan.totalBytes = totalBytes;
        plan.totalFiles = plan.files.size();
        if (AddOverflowU64(plan.totalBytes, options_.minFreeBufferBytes, plan.requiredFreeBytes)) {
            plan.requiredFreeBytes = std::numeric_limits<uint64_t>::max();
        }
        if (plan.targetFreeBytes < plan.requiredFreeBytes) {
            plan.blockers.push_back(
                sysclean::i18n::Text(L"目标磁盘可用空间不足：需要 ") + FormatBytes(plan.requiredFreeBytes) +
                sysclean::i18n::Text(L"（含安全余量），当前可用 ") + FormatBytes(plan.targetFreeBytes));
        }
    }

    // Check individual file ProtectionPolicy
    if (plan.blockers.empty() && pol) {
        for (const auto& f : plan.files) {
            if (pol->Blocks(JoinPath(plan.sourcePath, f.relPath), false)) {
                plan.blockers.push_back(sysclean::i18n::Text(L"存在受 ProtectionPolicy 保护的文件，已阻止：") + f.relPath);
                break;
            }
        }
    }

    if (plan.blockers.empty()) {
        plan.ok = true;
    } else {
        plan.ok = false;
        plan.error = plan.blockers[0];
    }
    return plan;
}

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

} // namespace sysclean
