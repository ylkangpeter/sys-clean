#include "ui/i18n.hpp"
#include "engine/history.hpp"
#include "engine/win_utils.hpp"
#include "sysclean/engine.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <knownfolders.h>
#include <objbase.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <limits>
#include <unordered_map>
#include <unordered_set>

namespace sysclean {

using namespace util;

namespace {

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

// ---------- Strict minimal JSON parser / serializer ----------

std::string SerializeHistoryRecordJson(const HistoryRecord& r) {
    std::string out;
    out.reserve(512);
    out += "{\"v\":";
    out += std::to_string(r.version);
    out += ",\"ts\":";
    out += std::to_string(r.timestampUnix);
    out += ",\"local\":\"";
    out += JsonEscape(WideToUtf8(r.timestampLocal));
    out += "\",\"id\":\"";
    out += JsonEscape(WideToUtf8(r.id));
    out += "\",\"action\":\"";
    out += JsonEscape(WideToUtf8(r.action));
    out += "\",\"target\":\"";
    out += JsonEscape(WideToUtf8(r.target));
    out += "\",\"status\":\"";
    out += JsonEscape(WideToUtf8(r.status));
    out += "\",\"count\":";
    out += std::to_string(r.itemCount);
    out += ",\"freed\":";
    out += std::to_string(r.bytesFreed);
    out += ",\"recycled\":";
    out += std::to_string(r.bytesRecycled);
    out += ",\"detail\":\"";
    out += JsonEscape(WideToUtf8(r.detail));
    out += "\",\"backup\":\"";
    out += JsonEscape(WideToUtf8(r.backupFile));
    out += "\",\"backup_sha256\":\"";
    out += JsonEscape(WideToUtf8(r.backupSha256));
    out += "\"}\n";
    return out;
}

class JsonCursor {
public:
    explicit JsonCursor(std::string_view input) : s_(input) {}

    void SkipWs() {
        while (pos_ < s_.size() &&
               (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\r' || s_[pos_] == '\n')) {
            ++pos_;
        }
    }

    bool Consume(char c) {
        SkipWs();
        if (pos_ < s_.size() && s_[pos_] == c) {
            ++pos_;
            return true;
        }
        return false;
    }

    bool AtEnd() {
        SkipWs();
        return pos_ == s_.size();
    }

    bool ParseHex4(uint32_t& outVal) {
        if (pos_ + 4 > s_.size()) return false;
        uint32_t val = 0;
        for (int i = 0; i < 4; ++i) {
            char c = s_[pos_++];
            val <<= 4;
            if (c >= '0' && c <= '9') val |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') val |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') val |= static_cast<uint32_t>(c - 'A' + 10);
            else return false;
        }
        outVal = val;
        return true;
    }

    static void AppendUtf8CodePoint(std::string& out, uint32_t cp) {
        if (cp <= 0x7F) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    bool ParseString(std::string& out) {
        out.clear();
        SkipWs();
        if (pos_ >= s_.size() || s_[pos_] != '"') return false;
        ++pos_;
        while (pos_ < s_.size()) {
            unsigned char ch = static_cast<unsigned char>(s_[pos_++]);
            if (ch == '"') return true;
            if (ch < 0x20) return false;
            if (ch != '\\') {
                out.push_back(static_cast<char>(ch));
                continue;
            }
            if (pos_ >= s_.size()) return false;
            char esc = s_[pos_++];
            switch (esc) {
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
                    if (!ParseHex4(cp) || cp == 0) return false;
                    if (cp >= 0xD800 && cp <= 0xDBFF) {
                        if (pos_ + 2 > s_.size() || s_[pos_] != '\\' || s_[pos_ + 1] != 'u') return false;
                        pos_ += 2;
                        uint32_t low = 0;
                        if (!ParseHex4(low) || low < 0xDC00 || low > 0xDFFF) return false;
                        cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                    } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                        return false;
                    }
                    AppendUtf8CodePoint(out, cp);
                    break;
                }
                default:
                    return false;
            }
        }
        return false;
    }

    bool ParseUint64(uint64_t& out) {
        out = 0;
        SkipWs();
        if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') return false;
        size_t start = pos_;
        uint64_t val = 0;
        if (s_[pos_] == '0') {
            ++pos_;
            if (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') return false;
        } else {
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
                uint64_t digit = static_cast<uint64_t>(s_[pos_++] - '0');
                if (val > (std::numeric_limits<uint64_t>::max() - digit) / 10ULL) return false;
                val = val * 10ULL + digit;
            }
        }
        if (pos_ == start) return false;
        if (pos_ < s_.size() && (s_[pos_] == '.' || s_[pos_] == 'e' || s_[pos_] == 'E')) return false;
        out = val;
        return true;
    }

private:
    std::string_view s_;
    size_t pos_ = 0;
};

bool ParseHistoryRecordJsonLine(std::string_view line, HistoryRecord& out) {
    out = {};
    JsonCursor cur(line);
    if (!cur.Consume('{')) return false;

    bool hasV = false;
    bool hasTs = false;
    bool hasAction = false;
    bool hasStatus = false;
    std::unordered_set<std::string> seenKeys;

    if (cur.Consume('}')) return false; // empty object is invalid

    while (true) {
        std::string key;
        if (!cur.ParseString(key)) return false;
        if (!seenKeys.insert(key).second) return false;
        if (!cur.Consume(':')) return false;

        if (key == "v") {
            uint64_t v = 0;
            if (!cur.ParseUint64(v) || v != kHistoryFormatVersion) return false;
            out.version = static_cast<uint32_t>(v);
            hasV = true;
        } else if (key == "ts") {
            if (!cur.ParseUint64(out.timestampUnix)) return false;
            hasTs = true;
        } else if (key == "count") {
            if (!cur.ParseUint64(out.itemCount)) return false;
        } else if (key == "freed") {
            if (!cur.ParseUint64(out.bytesFreed)) return false;
        } else if (key == "recycled") {
            if (!cur.ParseUint64(out.bytesRecycled)) return false;
        } else if (key == "local" || key == "id" || key == "action" || key == "target" ||
                   key == "status" || key == "detail" || key == "backup" || key == "backup_sha256") {
            std::string valUtf8;
            if (!cur.ParseString(valUtf8)) return false;
            std::wstring valWide = Utf8ToWide(valUtf8);
            if (!valUtf8.empty() && valWide.empty()) return false;
            if (key == "local") out.timestampLocal = std::move(valWide);
            else if (key == "id") out.id = std::move(valWide);
            else if (key == "action") {
                out.action = std::move(valWide);
                hasAction = true;
            } else if (key == "target") out.target = std::move(valWide);
            else if (key == "status") {
                out.status = std::move(valWide);
                hasStatus = true;
            } else if (key == "detail") out.detail = std::move(valWide);
            else if (key == "backup") out.backupFile = std::move(valWide);
            else if (key == "backup_sha256") out.backupSha256 = ToLowerTrim(valWide);
        } else {
            return false;
        }

        if (cur.Consume('}')) break;
        if (!cur.Consume(',')) return false;
    }

    if (!cur.AtEnd()) return false;
    if (!hasV || !hasTs || !hasAction || !hasStatus) return false;
    if (out.action.empty() || out.status.empty()) return false;
    return true;
}

// ---------- Safe CSV helper ----------

bool ValidateExistingDirNoReparse(const std::wstring& dir, std::wstring& outError) {
    if (dir.empty()) {
        outError = sysclean::i18n::Text(L"目录路径不能为空");
        return false;
    }
    DWORD dirAttrs = GetFileAttributesW(ToLongPath(dir).c_str());
    if (dirAttrs == INVALID_FILE_ATTRIBUTES) {
        outError = sysclean::i18n::Text(L"目录不存在或无法访问: ") + dir;
        return false;
    }
    if (IsReparsePoint(dirAttrs) || (dirAttrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        outError = sysclean::i18n::Text(L"拒绝使用重解析点或非目录路径: ") + dir;
        return false;
    }
    return true;
}

std::string EscapeCsvCell(std::wstring_view wideVal) {
    std::string utf8 = WideToUtf8(wideVal);
    for (char& c : utf8) {
        if (c == '\r' || c == '\n') c = ' ';
    }
    bool danger = false;
    if (!utf8.empty()) {
        if (utf8[0] == '\t') {
            danger = true;
        } else {
            for (char c : utf8) {
                if (c == ' ' || c == '\t') continue;
                if (c == '=' || c == '+' || c == '-' || c == '@') {
                    danger = true;
                }
                break;
            }
        }
    }

    std::string safe = danger ? ("'" + utf8) : utf8;
    std::string out;
    out.reserve(safe.size() + 4);
    out.push_back('"');
    for (char c : safe) {
        if (c == '"') {
            out.push_back('"');
            out.push_back('"');
        } else {
            out.push_back(c);
        }
    }
    out.push_back('"');
    return out;
}

// ---------- UTF-16LE .reg parser & serializer ----------

struct ParsedRegValue {
    std::wstring name; // empty means default value (@)
    DWORD type = REG_SZ;
    std::vector<BYTE> data;
};

struct ParsedRegSection {
    HKEY root = nullptr;
    std::wstring hiveName;
    std::wstring subKey;
    std::vector<ParsedRegValue> values;
};

struct ParsedRegDocument {
    std::vector<ParsedRegSection> sections;
    std::wstring utf16Text;
};

bool ParseCanonicalHiveName(std::wstring_view hive, HKEY& outRoot, std::wstring& outCanonical) {
    if (EqualsI(hive, L"HKEY_CURRENT_USER")) {
        outRoot = HKEY_CURRENT_USER;
        outCanonical = L"HKEY_CURRENT_USER";
        return true;
    }
    if (EqualsI(hive, L"HKEY_LOCAL_MACHINE")) {
        outRoot = HKEY_LOCAL_MACHINE;
        outCanonical = L"HKEY_LOCAL_MACHINE";
        return true;
    }
    if (EqualsI(hive, L"HKEY_CLASSES_ROOT")) {
        outRoot = HKEY_CLASSES_ROOT;
        outCanonical = L"HKEY_CLASSES_ROOT";
        return true;
    }
    if (EqualsI(hive, L"HKEY_USERS")) {
        outRoot = HKEY_USERS;
        outCanonical = L"HKEY_USERS";
        return true;
    }
    return false;
}

bool ValidateRegSubKey(std::wstring_view subKey, std::wstring& outError) {
    if (subKey.empty()) {
        outError = sysclean::i18n::Text(L"不允许直接操作注册表根键（子键路径不能为空）");
        return false;
    }
    if (subKey.front() == L'\\' || subKey.back() == L'\\') {
        outError = sysclean::i18n::Text(L"注册表子键路径不能以反斜杠开头或结尾");
        return false;
    }
    bool prevSlash = false;
    for (wchar_t c : subKey) {
        if (c < 0x20) {
            outError = sysclean::i18n::Text(L"注册表子键路径包含非法控制字符");
            return false;
        }
        if (c == L'\\') {
            if (prevSlash) {
                outError = sysclean::i18n::Text(L"注册表子键路径包含空分段(\\\\)");
                return false;
            }
            prevSlash = true;
        } else {
            prevSlash = false;
        }
    }
    return true;
}

int HexNibble(wchar_t c) {
    if (c >= L'0' && c <= L'9') return c - L'0';
    if (c >= L'a' && c <= L'f') return c - L'a' + 10;
    if (c >= L'A' && c <= L'F') return c - L'A' + 10;
    return -1;
}

bool ParseQuotedRegString(std::wstring_view s, size_t& ioPos, std::wstring& outStr, std::wstring& outError) {
    outStr.clear();
    if (ioPos >= s.size() || s[ioPos] != L'"') {
        outError = sysclean::i18n::Text(L"预期双引号开头的字符串");
        return false;
    }
    ++ioPos;
    while (ioPos < s.size()) {
        wchar_t c = s[ioPos++];
        if (c == L'"') {
            return true;
        }
        if (c == L'\\') {
            if (ioPos >= s.size()) {
                outError = sysclean::i18n::Text(L"注册表字符串末尾存在未完成转义符");
                return false;
            }
            wchar_t next = s[ioPos++];
            if (next == L'\\' || next == L'"') {
                outStr.push_back(next);
            } else {
                outError = sysclean::i18n::Text(L"注册表字符串包含不支持的转义序列");
                return false;
            }
        } else if (c < 0x20 && c != L'\t') {
            outError = sysclean::i18n::Text(L"注册表字符串包含非法控制字符");
            return false;
        } else {
            outStr.push_back(c);
        }
    }
    outError = sysclean::i18n::Text(L"注册表字符串缺少结束双引号");
    return false;
}

bool ParseHexByteList(std::wstring_view rhs, std::vector<BYTE>& outBytes, std::wstring& outError) {
    outBytes.clear();
    std::wstring trimmed = Trim(rhs);
    if (trimmed.empty()) return true;

    size_t i = 0;
    while (i < trimmed.size()) {
        while (i < trimmed.size() && iswspace(trimmed[i])) ++i;
        if (i >= trimmed.size()) break;
        if (i + 1 >= trimmed.size()) {
            outError = sysclean::i18n::Text(L"十六进制数据字节不完整");
            return false;
        }
        int hi = HexNibble(trimmed[i]);
        int lo = HexNibble(trimmed[i + 1]);
        if (hi < 0 || lo < 0) {
            outError = sysclean::i18n::Text(L"十六进制数据包含非法字符");
            return false;
        }
        outBytes.push_back(static_cast<BYTE>((hi << 4) | lo));
        i += 2;
        while (i < trimmed.size() && iswspace(trimmed[i])) ++i;
        if (i < trimmed.size()) {
            if (trimmed[i] != L',') {
                outError = sysclean::i18n::Text(L"十六进制字节列表缺少逗号分隔符");
                return false;
            }
            ++i;
            while (i < trimmed.size() && iswspace(trimmed[i])) ++i;
            if (i >= trimmed.size()) {
                outError = sysclean::i18n::Text(L"十六进制字节列表存在多余尾部逗号");
                return false;
            }
        }
    }
    return true;
}

bool ValidateHexTypeAndSize(DWORD type, const std::vector<BYTE>& bytes, std::wstring& outError) {
    const size_t byteCount = bytes.size();
    switch (type) {
        case REG_NONE:
        case REG_BINARY:
        case REG_RESOURCE_LIST:
        case REG_FULL_RESOURCE_DESCRIPTOR:
        case REG_RESOURCE_REQUIREMENTS_LIST:
            return true;
        case REG_DWORD:
        case REG_DWORD_BIG_ENDIAN:
            if (byteCount != sizeof(DWORD)) {
                outError = sysclean::i18n::Text(L"DWORD 值字节长度必须为 4");
                return false;
            }
            return true;
        case REG_QWORD:
            if (byteCount != sizeof(uint64_t)) {
                outError = sysclean::i18n::Text(L"QWORD 值字节长度必须为 8");
                return false;
            }
            return true;
        case REG_LINK:
            outError = sysclean::i18n::Text(L"拒绝导入 REG_LINK 注册表链接值");
            return false;
        case REG_SZ:
        case REG_EXPAND_SZ:
            if (byteCount < sizeof(wchar_t) || (byteCount % sizeof(wchar_t)) != 0) {
                outError = sysclean::i18n::Text(L"字符串类注册表值必须为非空且偶数长度的 UTF-16LE 数据");
                return false;
            }
            if (bytes[byteCount - 2] != 0 || bytes[byteCount - 1] != 0) {
                outError = sysclean::i18n::Text(L"字符串类注册表值缺少 UTF-16LE 结尾空字符");
                return false;
            }
            return true;
        case REG_MULTI_SZ:
            if (byteCount < sizeof(wchar_t) || (byteCount % sizeof(wchar_t)) != 0) {
                outError = sysclean::i18n::Text(L"REG_MULTI_SZ 值必须为非空且偶数长度的 UTF-16LE 数据");
                return false;
            }
            if (byteCount == sizeof(wchar_t)) {
                if (bytes[0] != 0 || bytes[1] != 0) {
                    outError = sysclean::i18n::Text(L"空 REG_MULTI_SZ 值必须为单个 UTF-16LE 空字符");
                    return false;
                }
            } else {
                if (bytes[byteCount - 4] != 0 || bytes[byteCount - 3] != 0 ||
                    bytes[byteCount - 2] != 0 || bytes[byteCount - 1] != 0) {
                    outError = sysclean::i18n::Text(L"REG_MULTI_SZ 值缺少双 UTF-16LE 结尾空字符");
                    return false;
                }
            }
            return true;
        default:
            outError = sysclean::i18n::Text(L"不支持的注册表值类型 (") + std::to_wstring(type) + L")";
            return false;
    }
}

std::wstring EscapeRegStringW(std::wstring_view s) {
    std::wstring out;
    out.reserve(s.size() + 8);
    for (wchar_t c : s) {
        if (c == L'\\' || c == L'"') out.push_back(L'\\');
        out.push_back(c);
    }
    return out;
}

std::wstring FormatHexBytesW(const BYTE* data, DWORD len, const wchar_t* prefix) {
    std::wstring out = prefix;
    wchar_t buf[8] = {};
    for (DWORD i = 0; i < len; ++i) {
        if (i > 0) out.push_back(L',');
        swprintf(buf, 8, L"%02x", data[i]);
        out += buf;
    }
    return out;
}

bool FormatRegValueLine(
    std::wstring_view valName,
    DWORD type,
    const BYTE* data,
    DWORD dataLen,
    std::wstring& outLine,
    std::wstring& outError) {
    outLine.clear();
    if (dataLen > 0 && !data) {
        outError = sysclean::i18n::Text(L"注册表值数据为空指针");
        return false;
    }
    std::wstring prefix = valName.empty()
        ? L"@="
        : (L"\"" + EscapeRegStringW(valName) + L"\"=");

    switch (type) {
        case REG_NONE:
            outLine = prefix + FormatHexBytesW(data, dataLen, L"hex(0):") + L"\r\n";
            return true;
        case REG_SZ: {
            if (dataLen % sizeof(wchar_t) != 0) {
                outError = sysclean::i18n::Text(L"REG_SZ 字节长度非法");
                return false;
            }
            std::wstring_view sv(reinterpret_cast<const wchar_t*>(data), dataLen / sizeof(wchar_t));
            if (!sv.empty() && sv.back() == L'\0') sv.remove_suffix(1);
            bool needsHex = false;
            for (wchar_t c : sv) {
                if (c < 0x20 && c != L'\t') {
                    needsHex = true;
                    break;
                }
            }
            if (needsHex) {
                outLine = prefix + FormatHexBytesW(data, dataLen, L"hex(1):") + L"\r\n";
            } else {
                outLine = prefix + L"\"" + EscapeRegStringW(sv) + L"\"\r\n";
            }
            return true;
        }
        case REG_EXPAND_SZ:
            outLine = prefix + FormatHexBytesW(data, dataLen, L"hex(2):") + L"\r\n";
            return true;
        case REG_BINARY:
            outLine = prefix + FormatHexBytesW(data, dataLen, L"hex:") + L"\r\n";
            return true;
        case REG_DWORD: {
            if (dataLen != sizeof(DWORD)) {
                outError = sysclean::i18n::Text(L"REG_DWORD 字节长度非法");
                return false;
            }
            DWORD dw = 0;
            std::memcpy(&dw, data, sizeof(DWORD));
            wchar_t hexBuf[24] = {};
            swprintf(hexBuf, 24, L"dword:%08x", dw);
            outLine = prefix + hexBuf + L"\r\n";
            return true;
        }
        case REG_DWORD_BIG_ENDIAN:
            outLine = prefix + FormatHexBytesW(data, dataLen, L"hex(5):") + L"\r\n";
            return true;
        case REG_LINK:
            outLine = prefix + FormatHexBytesW(data, dataLen, L"hex(6):") + L"\r\n";
            return true;
        case REG_MULTI_SZ:
            outLine = prefix + FormatHexBytesW(data, dataLen, L"hex(7):") + L"\r\n";
            return true;
        case REG_RESOURCE_LIST:
            outLine = prefix + FormatHexBytesW(data, dataLen, L"hex(8):") + L"\r\n";
            return true;
        case REG_FULL_RESOURCE_DESCRIPTOR:
            outLine = prefix + FormatHexBytesW(data, dataLen, L"hex(9):") + L"\r\n";
            return true;
        case REG_RESOURCE_REQUIREMENTS_LIST:
            outLine = prefix + FormatHexBytesW(data, dataLen, L"hex(a):") + L"\r\n";
            return true;
        case REG_QWORD:
            outLine = prefix + FormatHexBytesW(data, dataLen, L"hex(b):") + L"\r\n";
            return true;
        default:
            outError = sysclean::i18n::Text(L"不支持的注册表值类型 (") + std::to_wstring(type) + L")";
            return false;
    }
}

bool ParseRegBytes(
    const std::vector<BYTE>& rawBytes,
    BackupFileInfo& outInfo,
    ParsedRegDocument& outDoc) {
    outDoc.sections.clear();
    outDoc.utf16Text.clear();
    outInfo.isUtf16Le = false;
    outInfo.hasValidHeader = false;
    outInfo.hasUnsafeDirectives = false;
    outInfo.keyCount = 0;
    outInfo.valueCount = 0;
    outInfo.affectedKeys.clear();
    outInfo.warnings.clear();
    outInfo.parseError.clear();
    outInfo.previewText.clear();

    if (rawBytes.size() < 4) {
        outInfo.parseError = L"备份文件过小或为空";
        return false;
    }
    if (rawBytes[0] != 0xFF || rawBytes[1] != 0xFE) {
        outInfo.parseError = L"备份文件不是有效的 UTF-16LE 编码（缺少 BOM）";
        return false;
    }
    size_t payloadBytes = rawBytes.size() - 2;
    if (payloadBytes % sizeof(wchar_t) != 0) {
        outInfo.parseError = L"UTF-16LE 备份文件字节长度不是偶数，文件可能已损坏";
        return false;
    }
    outInfo.isUtf16Le = true;

    size_t wcharCount = payloadBytes / sizeof(wchar_t);
    outDoc.utf16Text.resize(wcharCount);
    std::memcpy(outDoc.utf16Text.data(), rawBytes.data() + 2, payloadBytes);

    if (outDoc.utf16Text.find(L'\0') != std::wstring::npos) {
        outInfo.parseError = L"备份文件内容包含非法空字符(NUL)";
        return false;
    }

    if (outDoc.utf16Text.size() > kMaxPreviewChars) {
        outInfo.previewText = outDoc.utf16Text.substr(0, kMaxPreviewChars) + L"\r\n...（预览已截断）";
    } else {
        outInfo.previewText = outDoc.utf16Text;
    }

    // Split into lines
    std::vector<std::wstring> lines;
    size_t lineStart = 0;
    for (size_t i = 0; i <= outDoc.utf16Text.size(); ++i) {
        if (i == outDoc.utf16Text.size() || outDoc.utf16Text[i] == L'\n') {
            size_t len = i - lineStart;
            if (len > 0 && outDoc.utf16Text[lineStart + len - 1] == L'\r') {
                --len;
            }
            lines.push_back(outDoc.utf16Text.substr(lineStart, len));
            lineStart = i + 1;
        }
    }

    size_t idx = 0;
    while (idx < lines.size() && Trim(lines[idx]).empty()) {
        ++idx;
    }
    if (idx >= lines.size() || Trim(lines[idx]) != L"Windows Registry Editor Version 5.00") {
        outInfo.parseError = L"缺少有效的 Windows Registry Editor Version 5.00 文件头";
        return false;
    }
    outInfo.hasValidHeader = true;
    ++idx;

    std::unordered_set<std::wstring> uniqueKeys;
    ParsedRegSection* currentSection = nullptr;
    size_t totalValues = 0;

    for (; idx < lines.size(); ++idx) {
        std::wstring line = Trim(lines[idx]);
        if (line.empty()) continue;
        if (line.front() == L';') continue;

        if (line.front() == L'[') {
            if (line.back() != L']' || line.size() < 3) {
                outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行注册表键语法无效";
                return false;
            }
            std::wstring inside = Trim(std::wstring_view(line).substr(1, line.size() - 2));
            if (!inside.empty() && inside.front() == L'-') {
                outInfo.hasUnsafeDirectives = true;
                std::wstring warn = L"检测到危险的键删除指令 ([-...]): " + inside;
                outInfo.warnings.push_back(warn);
                outInfo.parseError = L"拒绝导入包含删除指令的备份文件: " + inside;
                return false;
            }

            size_t slash = inside.find(L'\\');
            if (slash == std::wstring::npos) {
                outInfo.hasUnsafeDirectives = true;
                outInfo.parseError = L"拒绝导入根键或缺少子键路径的节: [" + inside + L"]";
                return false;
            }
            std::wstring hiveRaw = inside.substr(0, slash);
            std::wstring subKey = inside.substr(slash + 1);

            HKEY root = nullptr;
            std::wstring hiveCanon;
            if (!ParseCanonicalHiveName(hiveRaw, root, hiveCanon)) {
                outInfo.hasUnsafeDirectives = true;
                outInfo.parseError = L"不支持或不安全的注册表根键: " + hiveRaw;
                return false;
            }
            std::wstring subErr;
            if (!ValidateRegSubKey(subKey, subErr)) {
                outInfo.hasUnsafeDirectives = true;
                outInfo.parseError = subErr;
                return false;
            }

            if (outDoc.sections.size() >= kMaxBackupSections) {
                outInfo.parseError = L"备份文件包含的注册表键数量超过安全上限";
                return false;
            }

            ParsedRegSection sec;
            sec.root = root;
            sec.hiveName = std::move(hiveCanon);
            sec.subKey = std::move(subKey);
            std::wstring fullDisplay = sec.hiveName + L"\\" + sec.subKey;
            if (uniqueKeys.insert(ToLower(fullDisplay)).second) {
                outInfo.affectedKeys.push_back(fullDisplay);
            }
            outDoc.sections.push_back(std::move(sec));
            currentSection = &outDoc.sections.back();
            ++outInfo.keyCount;
            continue;
        }

        if (!currentSection) {
            outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行在注册表键节之前出现了值定义";
            return false;
        }

        // Parse value name and '='
        std::wstring valName;
        size_t pos = 0;
        if (line.front() == L'@') {
            valName.clear();
            pos = 1;
        } else if (line.front() == L'"') {
            std::wstring strErr;
            if (!ParseQuotedRegString(line, pos, valName, strErr)) {
                outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行值名称无效: " + strErr;
                return false;
            }
            if (valName.empty()) {
                outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行使用了非法空值名称（默认值请使用 @）";
                return false;
            }
        } else {
            outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行存在无法识别的指令";
            return false;
        }

        while (pos < line.size() && iswspace(line[pos])) ++pos;
        if (pos >= line.size() || line[pos] != L'=') {
            outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行缺少 '=' 分隔符";
            return false;
        }
        ++pos;
        std::wstring rhs = Trim(std::wstring_view(line).substr(pos));
        if (rhs.empty()) {
            outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行值数据为空";
            return false;
        }

        // Reject value deletion directives ("name"=- or @=-)
        if (rhs.front() == L'-') {
            outInfo.hasUnsafeDirectives = true;
            std::wstring disp = valName.empty() ? L"@" : valName;
            outInfo.warnings.push_back(L"检测到危险的值删除指令 (=-): " + disp);
            outInfo.parseError = L"拒绝导入包含值删除指令的备份文件: " + disp;
            return false;
        }

        if (totalValues >= kMaxBackupValues) {
            outInfo.parseError = L"备份文件包含的注册表值数量超过安全上限";
            return false;
        }

        ParsedRegValue parsedVal;
        parsedVal.name = std::move(valName);

        if (rhs.front() == L'"') {
            size_t rpos = 0;
            std::wstring strVal;
            std::wstring strErr;
            if (!ParseQuotedRegString(rhs, rpos, strVal, strErr)) {
                outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行字符串值无效: " + strErr;
                return false;
            }
            std::wstring trailing = Trim(std::wstring_view(rhs).substr(rpos));
            if (!trailing.empty()) {
                outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行字符串值后有多余内容";
                return false;
            }
            parsedVal.type = REG_SZ;
            strVal.push_back(L'\0');
            parsedVal.data.resize(strVal.size() * sizeof(wchar_t));
            std::memcpy(parsedVal.data.data(), strVal.data(), parsedVal.data.size());
        } else if (StartsWithI(rhs, L"dword:")) {
            std::wstring hexPart = Trim(std::wstring_view(rhs).substr(6));
            if (hexPart.size() != 8) {
                outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行 dword 值必须为 8 位十六进制";
                return false;
            }
            DWORD dw = 0;
            for (wchar_t c : hexPart) {
                int nib = HexNibble(c);
                if (nib < 0) {
                    outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行 dword 值包含非法十六进制字符";
                    return false;
                }
                dw = (dw << 4) | static_cast<DWORD>(nib);
            }
            parsedVal.type = REG_DWORD;
            parsedVal.data.resize(sizeof(DWORD));
            std::memcpy(parsedVal.data.data(), &dw, sizeof(DWORD));
        } else if (StartsWithI(rhs, L"hex:") || StartsWithI(rhs, L"hex(")) {
            DWORD regType = REG_BINARY;
            std::wstring hexData;
            if (StartsWithI(rhs, L"hex:")) {
                hexData = rhs.substr(4);
            } else {
                size_t closeParen = rhs.find(L"):");
                if (closeParen == std::wstring::npos || closeParen <= 4 || closeParen > 12) {
                    outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行 hex(类型): 语法无效";
                    return false;
                }
                std::wstring typeStr = rhs.substr(4, closeParen - 4);
                DWORD parsedType = 0;
                for (wchar_t c : typeStr) {
                    int nib = HexNibble(c);
                    if (nib < 0) {
                        outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行 hex 类型编号非法";
                        return false;
                    }
                    parsedType = (parsedType << 4) | static_cast<DWORD>(nib);
                }
                regType = parsedType;
                hexData = rhs.substr(closeParen + 2);
            }

            // Handle standard .reg line continuations ending with '\'
            std::wstring combined = Trim(hexData);
            while (!combined.empty() && combined.back() == L'\\') {
                combined.pop_back();
                combined = Trim(combined);
                if (idx + 1 >= lines.size()) {
                    outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行十六进制续行未结束";
                    return false;
                }
                ++idx;
                combined += Trim(lines[idx]);
            }

            std::wstring hexErr;
            if (!ParseHexByteList(combined, parsedVal.data, hexErr) ||
                !ValidateHexTypeAndSize(regType, parsedVal.data, hexErr)) {
                outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行十六进制值无效: " + hexErr;
                return false;
            }
            parsedVal.type = regType;
        } else {
            outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行包含不支持的注册表值类型";
            return false;
        }

        currentSection->values.push_back(std::move(parsedVal));
        ++totalValues;
        ++outInfo.valueCount;
    }

    if (outInfo.keyCount == 0) {
        outInfo.parseError = L"备份文件不包含任何注册表键";
        return false;
    }

    return true;
}

bool WriteUniqueUtf16RegFile(
    const std::wstring& dir,
    const std::wstring& prefix,
    const std::wstring& utf16Text,
    std::wstring& outPath,
    std::wstring& outError) {
    outPath.clear();
    if (!EnsureDirRecursiveSafe(dir, outError)) {
        return false;
    }

    for (int attempt = 0; attempt < 4; ++attempt) {
        std::wstring guid;
        if (!GenerateGuidHex(guid)) {
            outError = sysclean::i18n::Text(L"生成回滚备份文件名 GUID 失败");
            return false;
        }
        std::wstring full = JoinPath(dir, prefix + L"_" + FormatTimestampCompact() + L"_" + guid + L".reg");
        HandleGuard hFile(CreateFileW(
            ToLongPath(full).c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            nullptr));
        if (!hFile.valid()) {
            DWORD err = GetLastError();
            if (err == ERROR_FILE_EXISTS) continue;
            outError = sysclean::i18n::Text(L"创建回滚备份文件失败 (") + std::to_wstring(err) + L"): " + full;
            return false;
        }

        const BYTE bom[2] = {0xFF, 0xFE};
        bool ok = WriteAllBytes(hFile, bom, sizeof(bom), outError) &&
                  WriteAllBytes(hFile,
                                reinterpret_cast<const BYTE*>(utf16Text.data()),
                                utf16Text.size() * sizeof(wchar_t),
                                outError) &&
                  (FlushFileBuffers(hFile) != FALSE);
        if (!ok) {
            if (outError.empty()) {
                outError = sysclean::i18n::Text(L"刷新回滚备份文件缓冲区失败");
            }
            hFile.close();
            DeleteFileW(ToLongPath(full).c_str());
            return false;
        }
        outPath = full;
        return true;
    }
    outError = sysclean::i18n::Text(L"创建唯一回滚备份文件失败（文件名冲突）");
    return false;
}

bool CaptureRollbackSnapshot(
    const BackupFileInfo& info,
    const ParsedRegDocument& doc,
    const std::wstring& backupDir,
    std::wstring& outRollbackPath,
    std::vector<std::wstring>& outNotes,
    std::wstring& outError) {
    outRollbackPath.clear();
    outNotes.clear();

    std::wstring text = L"Windows Registry Editor Version 5.00\r\n";
    text += L"; SysClean 回滚备份（导入前自动捕获当前状态）\r\n";
    text += L"; 源备份文件: " + info.fileName + L"\r\n";
    text += L"; 源SHA256: " + info.sha256Hex + L"\r\n\r\n";

    std::unordered_set<std::wstring> seenAbsentKeys;
    std::unordered_set<std::wstring> seenValues;
    size_t existingSections = 0;

    for (const auto& sec : doc.sections) {
        std::wstring fullKey = sec.hiveName + L"\\" + sec.subKey;
        std::wstring keyLower = ToLower(fullKey);

        HKeyGuard hKey;
        LSTATUS st = RegOpenKeyExW(sec.root, sec.subKey.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hKey);
        if (st == ERROR_FILE_NOT_FOUND) {
            if (seenAbsentKeys.insert(keyLower).second) {
                text += L"; [缺失键] 导入前不存在: " + fullKey + L"\r\n\r\n";
                outNotes.push_back(L"导入前不存在注册表键: " + fullKey);
            }
            continue;
        }
        if (st != ERROR_SUCCESS) {
            outError = sysclean::i18n::Text(L"创建回滚快照失败：无法读取注册表键 (") + std::to_wstring(st) + L"): " + fullKey;
            return false;
        }

        ++existingSections;
        text += L"[" + fullKey + L"]\r\n";
        for (const auto& val : sec.values) {
            std::wstring valKey = keyLower + L"|" + ToLower(val.name);
            if (!seenValues.insert(valKey).second) {
                continue;
            }
            std::wstring displayName = val.name.empty() ? L"@" : val.name;
            const wchar_t* queryName = val.name.empty() ? nullptr : val.name.c_str();
            DWORD curType = 0;
            DWORD curLen = 0;
            LSTATUS qst = RegQueryValueExW(hKey, queryName, nullptr, &curType, nullptr, &curLen);
            if (qst == ERROR_FILE_NOT_FOUND) {
                text += L"; [缺失值] 导入前不存在: " + displayName + L"\r\n";
                outNotes.push_back(L"导入前不存在注册表值: " + fullKey + L"\\" + displayName);
                continue;
            }
            if (qst != ERROR_SUCCESS) {
                outError = sysclean::i18n::Text(L"创建回滚快照失败：无法查询注册表值 (") + std::to_wstring(qst) + L"): " + fullKey + L"\\" + displayName;
                return false;
            }

            std::vector<BYTE> curData(static_cast<size_t>(curLen) + 16, 0);
            DWORD readLen = static_cast<DWORD>(curData.size());
            qst = RegQueryValueExW(hKey, queryName, nullptr, &curType, curData.data(), &readLen);
            if (qst == ERROR_MORE_DATA) {
                curData.assign(static_cast<size_t>(readLen) + 16, 0);
                readLen = static_cast<DWORD>(curData.size());
                qst = RegQueryValueExW(hKey, queryName, nullptr, &curType, curData.data(), &readLen);
            }
            if (qst != ERROR_SUCCESS) {
                outError = sysclean::i18n::Text(L"创建回滚快照失败：无法读取注册表值数据 (") + std::to_wstring(qst) + L"): " + fullKey + L"\\" + displayName;
                return false;
            }

            std::wstring line;
            if (!FormatRegValueLine(val.name, curType, curData.data(), readLen, line, outError)) {
                return false;
            }
            text += line;
        }
        text += L"\r\n";
    }

    if (existingSections == 0) {
        outNotes.push_back(sysclean::i18n::Text(L"导入前所有目标键均不存在，未生成 .reg 回滚文件"));
        return true;
    }

    return WriteUniqueUtf16RegFile(backupDir, L"reg_rollback", text, outRollbackPath, outError);
}

bool WriteRawFileForTest(const std::wstring& path, const void* data, size_t len) {
    HandleGuard h(CreateFileW(ToLongPath(path).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!h.valid()) return false;
    std::wstring err;
    return WriteAllBytes(h, static_cast<const BYTE*>(data), len, err) && (FlushFileBuffers(h) != FALSE);
}

bool WriteUtf16RegForTest(const std::wstring& path, const std::wstring& text) {
    HandleGuard h(CreateFileW(ToLongPath(path).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!h.valid()) return false;
    const BYTE bom[2] = {0xFF, 0xFE};
    std::wstring err;
    return WriteAllBytes(h, bom, sizeof(bom), err) &&
           WriteAllBytes(h, reinterpret_cast<const BYTE*>(text.data()), text.size() * sizeof(wchar_t), err) &&
           (FlushFileBuffers(h) != FALSE);
}

} // namespace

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

} // namespace sysclean
