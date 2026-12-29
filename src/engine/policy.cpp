#include "ui/i18n.hpp"
#include "engine/policy.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>
#include <knownfolders.h>
#include <objbase.h>
#include <shlobj.h>
#include <winioctl.h>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwctype>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace sysclean {

using namespace util;

namespace {

constexpr int kPolicySchemaVersion = 1;
constexpr size_t kMaxPolicyFileBytes = 16u * 1024u * 1024u;
constexpr size_t kMaxEntries = 4096;
constexpr size_t kMaxRules = 256;
constexpr int kMaxRuleDays = 36500;
constexpr uint64_t kMaxRuleMinBytes = (1ULL << 60);
constexpr size_t kMaxNameLen = 128;
constexpr size_t kMaxDistroLen = 128;
constexpr size_t kMaxGlobLen = 128;
constexpr size_t kMaxGlobPatterns = 64;
constexpr int kMaxJsonDepth = 8;
constexpr int kMaxTraversalDepth = 64;
constexpr size_t kMaxExtCheckVisited = 100000;
constexpr int kMaxPreviewDepth = 32;
constexpr size_t kMaxPreviewVisited = 200000;
constexpr size_t kMaxPreviewResults = 10000;

thread_local std::wstring g_storageOverride;

class ScopedStorageOverride {
public:
    explicit ScopedStorageOverride(std::wstring path)
        : prev_(std::move(g_storageOverride)) {
        g_storageOverride = std::move(path);
    }
    ~ScopedStorageOverride() {
        g_storageOverride = std::move(prev_);
    }
    ScopedStorageOverride(const ScopedStorageOverride&) = delete;
    ScopedStorageOverride& operator=(const ScopedStorageOverride&) = delete;

private:
    std::wstring prev_;
};

// -----------------------------------------------------------------------------
// Basic character / string helpers
// -----------------------------------------------------------------------------

bool HasControlChars(std::wstring_view s) {
    for (wchar_t c : s) {
        if (static_cast<unsigned int>(c) < 0x20u) return true;
    }
    return false;
}

std::wstring FoldLowerInvariant(std::wstring_view s) {
    if (s.empty()) return {};
    if (s.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
        return ToLower(s);
    }
    int srcLen = static_cast<int>(s.size());
    int needed = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, s.data(), srcLen, nullptr, 0, nullptr, nullptr, 0);
    if (needed <= 0) {
        return ToLower(s);
    }
    std::wstring out(static_cast<size_t>(needed), L'\0');
    int written = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, s.data(), srcLen, out.data(), needed, nullptr, nullptr, 0);
    if (written <= 0) {
        return ToLower(s);
    }
    out.resize(static_cast<size_t>(written));
    return out;
}

bool EndsWithLower(std::wstring_view nameLower, std::wstring_view extLower) {
    if (extLower.empty() || nameLower.size() < extLower.size()) return false;
    return nameLower.compare(nameLower.size() - extLower.size(), extLower.size(), extLower) == 0;
}

bool IsValidDistroName(std::wstring_view distro) {
    if (distro.empty() || distro.size() > kMaxDistroLen) return false;
    if (HasControlChars(distro)) return false;
    for (wchar_t c : distro) {
        if (c == L'/' || c == L'\\' || c == L':') return false;
    }
    std::wstring trimmed = Trim(distro);
    if (trimmed.empty() || trimmed == L"." || trimmed == L"..") return false;
    return true;
}

bool NormalizeExtension(std::wstring_view raw, std::wstring& outExtLower, std::wstring& err) {
    outExtLower.clear();
    if (HasControlChars(raw)) {
        err = sysclean::i18n::Text(L"扩展名包含非法控制字符");
        return false;
    }
    std::wstring t = Trim(raw);
    if (t.empty()) {
        err = sysclean::i18n::Text(L"保护扩展名不能为空");
        return false;
    }
    if (t.front() != L'.') {
        t.insert(t.begin(), L'.');
    }
    if (t.size() < 2 || t.size() > 64) {
        err = sysclean::i18n::Text(L"保护扩展名长度无效");
        return false;
    }
    if (t.back() == L'.') {
        err = sysclean::i18n::Text(L"保护扩展名格式无效");
        return false;
    }
    for (size_t i = 0; i < t.size(); ++i) {
        wchar_t c = t[i];
        if (c == L'/' || c == L'\\' || c == L'*' || c == L'?' || c == L':' ||
            c == L'"' || c == L'<' || c == L'>' || c == L'|' || iswspace(c)) {
            err = sysclean::i18n::Text(L"保护扩展名包含非法字符");
            return false;
        }
        if (c == L'.' && i > 0 && t[i - 1] == L'.') {
            err = sysclean::i18n::Text(L"保护扩展名不能包含连续点号");
            return false;
        }
    }
    outExtLower = FoldLowerInvariant(t);
    return true;
}

std::wstring StripTrailingDotsSpaces(std::wstring_view seg) {
    size_t end = seg.size();
    while (end > 0 && (seg[end - 1] == L'.' || seg[end - 1] == L' ')) {
        --end;
    }
    return std::wstring(seg.substr(0, end));
}

// -----------------------------------------------------------------------------
// Normalized path representation (Windows case-insensitive, WSL case-sensitive)
// -----------------------------------------------------------------------------

enum class PathDomain {
    Invalid,
    Windows,
    Wsl
};

struct NormalizedPath {
    PathDomain domain = PathDomain::Invalid;
    bool isUnc = false;
    std::wstring distroKey;   // Lowercase WSL distro name (only for Wsl)
    std::wstring key;         // Lowercase Windows path or exact-case POSIX path
    std::wstring display;     // Case-preserved Windows path or exact-case POSIX path
    std::wstring leafName;    // Final segment (case-preserved)
    bool hadDotDot = false;
};

bool NormalizePosixSegments(
    std::wstring_view raw,
    bool convertBackslashes,
    bool rejectDotDot,
    std::wstring& outPosix,
    std::wstring& outLeaf,
    bool& outHadDotDot) {
    outPosix.clear();
    outLeaf.clear();
    outHadDotDot = false;
    if (raw.empty() || HasControlChars(raw)) return false;

    std::wstring s(raw);
    if (convertBackslashes) {
        for (wchar_t& c : s) {
            if (c == L'\\') c = L'/';
        }
    }
    if (s.empty() || s.front() != L'/') return false;

    std::vector<std::wstring> parts;
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && s[i] == L'/') ++i;
        if (i >= s.size()) break;
        size_t j = i;
        while (j < s.size() && s[j] != L'/') ++j;
        std::wstring_view seg(s.data() + i, j - i);
        i = j;
        if (seg == L".") {
            continue;
        }
        if (seg == L"..") {
            outHadDotDot = true;
            if (rejectDotDot || parts.empty()) {
                return false;
            }
            parts.pop_back();
            continue;
        }
        parts.emplace_back(seg);
    }

    if (parts.empty()) {
        outPosix = L"/";
        outLeaf.clear();
        return true;
    }

    for (const auto& p : parts) {
        outPosix.push_back(L'/');
        outPosix += p;
    }
    outLeaf = parts.back();
    return true;
}

std::wstring ExpandShortPathPrefix(std::wstring_view disp) {
    if (disp.size() < 4 || disp.find(L'~') == std::wstring_view::npos) {
        return std::wstring(disp);
    }
    if (!iswalpha(disp[0]) || disp[1] != L':' || disp[2] != L'\\') {
        return std::wstring(disp);
    }

    size_t lastTilde = disp.rfind(L'~');
    size_t prefixEnd = disp.find(L'\\', lastTilde);
    if (prefixEnd == std::wstring_view::npos) {
        prefixEnd = disp.size();
    }

    while (prefixEnd > 3) {
        std::wstring_view prefixView = disp.substr(0, prefixEnd);
        if (prefixView.find(L'~') == std::wstring_view::npos) {
            break;
        }
        std::wstring longInput = ToLongPath(std::wstring(prefixView));
        DWORD needed = GetLongPathNameW(longInput.c_str(), nullptr, 0);
        if (needed > 0) {
            std::wstring buf(static_cast<size_t>(needed), L'\0');
            DWORD written = GetLongPathNameW(longInput.c_str(), buf.data(), needed);
            if (written > 0 && written < needed) {
                buf.resize(static_cast<size_t>(written));
                if (StartsWithI(buf, L"\\\\?\\")) {
                    buf = buf.substr(4);
                }
                if (buf.size() >= 3 && iswalpha(buf[0]) && buf[1] == L':' && buf[2] == L'\\') {
                    buf[0] = static_cast<wchar_t>(towupper(buf[0]));
                }
                buf += disp.substr(prefixEnd);
                return buf;
            }
        }
        size_t prevSlash = prefixView.rfind(L'\\');
        if (prevSlash == std::wstring_view::npos || prevSlash <= 2) {
            break;
        }
        prefixEnd = prevSlash;
    }
    return std::wstring(disp);
}

bool TryParseWslUnc(
    std::wstring_view slashesNormalized,
    bool rejectDotDot,
    std::wstring& outDistro,
    std::wstring& outPosix,
    std::wstring& outLeaf,
    bool& outHadDotDot) {
    std::wstring_view rest;
    if (StartsWithI(slashesNormalized, L"\\\\wsl$\\")) {
        rest = slashesNormalized.substr(7);
    } else if (StartsWithI(slashesNormalized, L"\\\\wsl.localhost\\")) {
        rest = slashesNormalized.substr(16);
    } else {
        return false;
    }

    while (!rest.empty() && rest.front() == L'\\') rest.remove_prefix(1);
    if (rest.empty()) return false;

    size_t sep = rest.find(L'\\');
    std::wstring_view distroPart = (sep == std::wstring_view::npos) ? rest : rest.substr(0, sep);
    if (!IsValidDistroName(distroPart)) return false;

    std::wstring posixRaw = (sep == std::wstring_view::npos) ? L"/" : std::wstring(rest.substr(sep));
    if (!NormalizePosixSegments(posixRaw, true, rejectDotDot, outPosix, outLeaf, outHadDotDot)) {
        return false;
    }
    outDistro.assign(distroPart);
    return true;
}

NormalizedPath ParseAndNormalizePath(
    std::wstring_view rawPath,
    std::wstring_view rawDistro,
    bool rejectDotDot,
    bool allowBareWindowsTrailingDots) {
    NormalizedPath out;
    if (rawPath.empty() || HasControlChars(rawPath) || HasControlChars(rawDistro)) {
        return out;
    }

    std::wstring distro = Trim(rawDistro);
    if (!distro.empty() && !IsValidDistroName(distro)) {
        return out;
    }

    std::wstring s(rawPath);
    // Reject embedded quotes in path
    if (s.find(L'"') != std::wstring::npos) {
        return out;
    }

    // Explicit distro-qualified WSL path
    if (!distro.empty()) {
        std::wstring normSlashes = s;
        for (wchar_t& c : normSlashes) {
            if (c == L'/') c = L'\\';
        }
        // Handle UNC WSL prefix combined with explicit distro
        if (StartsWithI(normSlashes, L"\\\\?\\UNC\\")) {
            normSlashes = L"\\\\" + normSlashes.substr(8);
        }
        if (StartsWithI(normSlashes, L"\\\\wsl$\\") || StartsWithI(normSlashes, L"\\\\wsl.localhost\\")) {
            std::wstring uncDistro;
            std::wstring posix;
            std::wstring leaf;
            bool hadDD = false;
            if (!TryParseWslUnc(normSlashes, rejectDotDot, uncDistro, posix, leaf, hadDD)) {
                return out;
            }
            if (FoldLowerInvariant(uncDistro) != FoldLowerInvariant(distro)) {
                return out; // Distro mismatch -> invalid
            }
            out.domain = PathDomain::Wsl;
            out.distroKey = FoldLowerInvariant(distro);
            out.key = posix;
            out.display = posix;
            out.leafName = leaf;
            out.hadDotDot = hadDD;
            return out;
        }
        std::wstring posix;
        std::wstring leaf;
        bool hadDD = false;
        if (!NormalizePosixSegments(rawPath, false, rejectDotDot, posix, leaf, hadDD)) {
            return out;
        }
        out.domain = PathDomain::Wsl;
        out.distroKey = FoldLowerInvariant(distro);
        out.key = posix;
        out.display = posix;
        out.leafName = leaf;
        out.hadDotDot = hadDD;
        return out;
    }

    // No explicit distro: normalize slashes to backslash for prefix detection
    for (wchar_t& c : s) {
        if (c == L'/') c = L'\\';
    }

    // Strip extended prefixes safely
    if (StartsWithI(s, L"\\\\?\\UNC\\")) {
        s = L"\\\\" + s.substr(8);
    } else if (StartsWithI(s, L"\\\\?\\") || StartsWithI(s, L"\\\\.\\")) {
        std::wstring tail = s.substr(4);
        if (tail.size() >= 3 && iswalpha(tail[0]) && tail[1] == L':' && tail[2] == L'\\') {
            s = std::move(tail);
        } else {
            return out; // Reject device namespaces like \\.\PhysicalDrive0 or \\?\Volume{...}
        }
    }

    // Check WSL UNC prefix
    if (StartsWithI(s, L"\\\\wsl$\\") || StartsWithI(s, L"\\\\wsl.localhost\\")) {
        std::wstring uncDistro;
        std::wstring posix;
        std::wstring leaf;
        bool hadDD = false;
        if (!TryParseWslUnc(s, rejectDotDot, uncDistro, posix, leaf, hadDD)) {
            return out;
        }
        out.domain = PathDomain::Wsl;
        out.distroKey = FoldLowerInvariant(uncDistro);
        out.key = posix;
        out.display = posix;
        out.leafName = leaf;
        out.hadDotDot = hadDD;
        return out;
    }

    // Reject malformed \\wsl$ or \\wsl.localhost without trailing slash
    if (EqualsI(s, L"\\\\wsl$") || EqualsI(s, L"\\\\wsl.localhost")) {
        return out;
    }

    // Reject bare POSIX paths without distro
    if (s.front() == L'\\' && (s.size() == 1 || s[1] != L'\\')) {
        return out;
    }

    // Windows UNC path: \\server\share\...
    if (s.size() >= 2 && s[0] == L'\\' && s[1] == L'\\') {
        size_t i = 2;
        while (i < s.size() && s[i] == L'\\') ++i;
        std::wstring_view body(s.data() + i, s.size() - i);
        std::vector<std::wstring> rawParts;
        size_t pos = 0;
        while (pos < body.size()) {
            while (pos < body.size() && body[pos] == L'\\') ++pos;
            if (pos >= body.size()) break;
            size_t next = body.find(L'\\', pos);
            if (next == std::wstring_view::npos) next = body.size();
            rawParts.emplace_back(body.substr(pos, next - pos));
            pos = next;
        }
        if (rawParts.size() < 2) return out;
        std::wstring server = rawParts[0];
        std::wstring share = rawParts[1];
        if (server.empty() || share.empty() || server.find(L':') != std::wstring::npos || share.find(L':') != std::wstring::npos) {
            return out;
        }
        std::vector<std::wstring> parts;
        for (size_t k = 2; k < rawParts.size(); ++k) {
            const auto& seg = rawParts[k];
            if (seg == L".") continue;
            if (seg == L"..") {
                out.hadDotDot = true;
                if (rejectDotDot || parts.empty()) return out;
                parts.pop_back();
                continue;
            }
            if (seg.find(L':') != std::wstring::npos) return out;
            std::wstring cleaned = allowBareWindowsTrailingDots ? StripTrailingDotsSpaces(seg) : seg;
            if (cleaned.empty()) return out;
            parts.push_back(std::move(cleaned));
        }
        std::wstring disp = L"\\\\" + server + L"\\" + share;
        for (const auto& p : parts) {
            disp.push_back(L'\\');
            disp += p;
        }
        out.domain = PathDomain::Windows;
        out.isUnc = true;
        out.display = std::move(disp);
        out.key = FoldLowerInvariant(out.display);
        out.leafName = parts.empty() ? std::wstring() : parts.back();
        return out;
    }

    // Windows drive-letter absolute path: X:\...
    if (s.size() < 3 || !iswalpha(s[0]) || s[1] != L':' || s[2] != L'\\') {
        return out;
    }

    wchar_t driveChar = static_cast<wchar_t>(towupper(s[0]));
    std::vector<std::wstring> parts;
    size_t pos = 3;
    while (pos < s.size()) {
        while (pos < s.size() && s[pos] == L'\\') ++pos;
        if (pos >= s.size()) break;
        size_t next = s.find(L'\\', pos);
        if (next == std::wstring::npos) next = s.size();
        std::wstring_view seg(s.data() + pos, next - pos);
        pos = next;
        if (seg == L".") continue;
        if (seg == L"..") {
            out.hadDotDot = true;
            if (rejectDotDot || parts.empty()) return out;
            parts.pop_back();
            continue;
        }
        if (seg.find(L':') != std::wstring::npos) return out; // Reject NTFS ADS or bogus colon
        std::wstring cleaned = allowBareWindowsTrailingDots ? StripTrailingDotsSpaces(seg) : std::wstring(seg);
        if (cleaned.empty()) return out;
        parts.push_back(std::move(cleaned));
    }

    std::wstring disp;
    disp.push_back(driveChar);
    disp += L":\\";
    for (size_t k = 0; k < parts.size(); ++k) {
        if (k > 0) disp.push_back(L'\\');
        disp += parts[k];
    }

    if (disp.find(L'~') != std::wstring::npos) {
        disp = ExpandShortPathPrefix(disp);
    }

    std::wstring leaf;
    if (disp.size() > 3) {
        size_t lastSlash = disp.rfind(L'\\');
        if (lastSlash != std::wstring::npos && lastSlash + 1 < disp.size()) {
            leaf = disp.substr(lastSlash + 1);
        }
    }

    out.domain = PathDomain::Windows;
    out.isUnc = false;
    out.display = std::move(disp);
    out.key = FoldLowerInvariant(out.display);
    out.leafName = std::move(leaf);
    return out;
}

bool IsWinDriveRootKey(std::wstring_view key) {
    return key.size() == 3 && iswalpha(key[0]) && key[1] == L':' && key[2] == L'\\';
}

bool IsWinEqualOrUnder(std::wstring_view pathKey, std::wstring_view baseKey) {
    if (pathKey.empty() || baseKey.empty()) return false;
    if (pathKey == baseKey) return true;
    if (baseKey.back() == L'\\') {
        return pathKey.size() > baseKey.size() && pathKey.compare(0, baseKey.size(), baseKey) == 0;
    }
    return pathKey.size() > baseKey.size() &&
           pathKey.compare(0, baseKey.size(), baseKey) == 0 &&
           pathKey[baseKey.size()] == L'\\';
}

bool IsPosixEqualOrUnder(std::wstring_view path, std::wstring_view base) {
    if (path.empty() || base.empty()) return false;
    if (path == base) return true;
    if (base == L"/") {
        return path.size() > 1 && path.front() == L'/';
    }
    return path.size() > base.size() &&
           path.compare(0, base.size(), base) == 0 &&
           path[base.size()] == L'/';
}

// -----------------------------------------------------------------------------
// SysClean data & disallowed root helpers
// -----------------------------------------------------------------------------

const std::vector<std::wstring>& GetSysCleanDataDirKeys() {
    static const auto dataDirs=[] {
    std::vector<std::wstring> keys;
    auto addBase = [&](const std::wstring& localAppData) {
        if (localAppData.empty()) return;
        NormalizedPath np = ParseAndNormalizePath(JoinPath(localAppData, L"SysClean"), L"", true, true);
        if (np.domain == PathDomain::Windows && !np.isUnc) {
            if (std::find(keys.begin(), keys.end(), np.key) == keys.end()) {
                keys.push_back(std::move(np.key));
            }
        }
    };
    addBase(GetKnownFolder(FOLDERID_LocalAppData));
    addBase(GetEnvVar(L"LOCALAPPDATA"));
    return keys;
    }();
    return dataDirs;
}

bool ResolvePolicyFilePath(std::wstring& outDir, std::wstring& outFile, std::wstring& err) {
    outDir.clear();
    outFile.clear();
    if (!g_storageOverride.empty()) {
        NormalizedPath np = ParseAndNormalizePath(g_storageOverride, L"", true, true);
        if (np.domain != PathDomain::Windows || np.isUnc || !IsFixedLocalPath(np.display)) {
            err = sysclean::i18n::Text(L"测试策略存储路径无效");
            return false;
        }
        outFile = np.display;
        outDir = GetParentDir(outFile);
        if (outDir.empty() || !IsFixedLocalPath(outDir)) {
            err = sysclean::i18n::Text(L"测试策略目录路径无效");
            return false;
        }
        return true;
    }

    std::wstring localAppData = GetKnownFolder(FOLDERID_LocalAppData);
    if (localAppData.empty()) {
        localAppData = GetEnvVar(L"LOCALAPPDATA");
    }
    if (localAppData.empty()) {
        err = sysclean::i18n::Text(L"无法定位 LOCALAPPDATA 目录");
        return false;
    }
    NormalizedPath np = ParseAndNormalizePath(JoinPath(localAppData, L"SysClean"), L"", true, true);
    if (np.domain != PathDomain::Windows || np.isUnc || !IsFixedLocalPath(np.display)) {
        err = sysclean::i18n::Text(L"SysClean 本地数据目录无效或非固定本地磁盘");
        return false;
    }
    outDir = np.display;
    outFile = JoinPath(outDir, L"policy.json");
    return true;
}

bool HasReparsePointInExistingPath(const std::wstring& displayWinPath, bool& outFoundReparse, std::wstring& err) {
    outFoundReparse = false;
    NormalizedPath np = ParseAndNormalizePath(displayWinPath, L"", true, true);
    if (np.domain != PathDomain::Windows || np.isUnc) {
        err = sysclean::i18n::Text(L"路径不是有效的本地 Windows 路径");
        return false;
    }

    std::wstring root = np.display.substr(0, 3);
    DWORD rootAttrs = GetFileAttributesW(ToLongPath(root).c_str());
    if (rootAttrs == INVALID_FILE_ATTRIBUTES) {
        DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) return true;
        err = sysclean::i18n::Text(L"无法读取磁盘根目录属性");
        return false;
    }
    if (IsReparsePoint(rootAttrs)) {
        outFoundReparse = true;
        return true;
    }

    if (np.display.size() <= 3) return true;
    size_t pos = 3;
    while (pos <= np.display.size()) {
        size_t next = np.display.find(L'\\', pos);
        std::wstring prefix = (next == std::wstring::npos) ? np.display : np.display.substr(0, next);
        DWORD attrs = GetFileAttributesW(ToLongPath(prefix).c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            DWORD e = GetLastError();
            if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) {
                return true; // Remainder doesn't exist yet
            }
            err = sysclean::i18n::Text(L"无法检查路径属性（拒绝访问或 I/O 错误）");
            return false;
        }
        if (IsReparsePoint(attrs)) {
            outFoundReparse = true;
            return true;
        }
        if (next == std::wstring::npos) break;
        pos = next + 1;
    }
    return true;
}

bool IsDisallowedCustomRuleRoot(const std::wstring& key, std::wstring& outReason) {
    if (IsWinDriveRootKey(key)) {
        outReason = sysclean::i18n::Text(L"不允许将磁盘根目录设为自定义清理规则路径");
        return true;
    }

    // Protect SysClean data directory (exact, descendant, or ancestor)
    for (const auto& scKey : GetSysCleanDataDirKeys()) {
        if (IsWinEqualOrUnder(key, scKey) || IsWinEqualOrUnder(scKey, key)) {
            outReason = sysclean::i18n::Text(L"自定义规则不能包含或位于 SysClean 数据目录内");
            return true;
        }
    }

    auto addKeyIfValid = [](std::vector<std::wstring>& list, const std::wstring& raw) {
        if (raw.empty()) return;
        NormalizedPath np = ParseAndNormalizePath(raw, L"", true, true);
        if (np.domain == PathDomain::Windows && !np.isUnc) {
            if (std::find(list.begin(), list.end(), np.key) == list.end()) {
                list.push_back(std::move(np.key));
            }
        }
    };

    // Trees where both root and descendants are forbidden
    std::vector<std::wstring> forbiddenTrees;
    std::wstring winDir = GetWindowsDir();
    addKeyIfValid(forbiddenTrees, winDir);
    addKeyIfValid(forbiddenTrees, GetKnownFolder(FOLDERID_Windows));
    addKeyIfValid(forbiddenTrees, GetKnownFolder(FOLDERID_System));
    addKeyIfValid(forbiddenTrees, GetKnownFolder(FOLDERID_SystemX86));
    addKeyIfValid(forbiddenTrees, GetKnownFolder(FOLDERID_ProgramFiles));
    addKeyIfValid(forbiddenTrees, GetKnownFolder(FOLDERID_ProgramFilesX86));
    addKeyIfValid(forbiddenTrees, GetEnvVar(L"ProgramFiles"));
    addKeyIfValid(forbiddenTrees, GetEnvVar(L"ProgramFiles(x86)"));
    addKeyIfValid(forbiddenTrees, GetEnvVar(L"ProgramW6432"));

    std::wstring sysDrive = key.substr(0, 3);
    addKeyIfValid(forbiddenTrees, sysDrive + L"Windows");
    addKeyIfValid(forbiddenTrees, sysDrive + L"Program Files");
    addKeyIfValid(forbiddenTrees, sysDrive + L"Program Files (x86)");
    addKeyIfValid(forbiddenTrees, sysDrive + L"Boot");
    addKeyIfValid(forbiddenTrees, sysDrive + L"EFI");
    addKeyIfValid(forbiddenTrees, sysDrive + L"Recovery");
    addKeyIfValid(forbiddenTrees, sysDrive + L"System Volume Information");
    addKeyIfValid(forbiddenTrees, sysDrive + L"$Recycle.Bin");

    for (const auto& t : forbiddenTrees) {
        if (IsWinEqualOrUnder(key, t) || IsWinEqualOrUnder(t, key)) {
            outReason = sysclean::i18n::Text(L"不允许对系统目录或其父目录创建自定义清理规则");
            return true;
        }
    }

    // Whole roots disallowed (exact match, plus disallowing ancestors of profile/users)
    std::vector<std::wstring> forbiddenExactRoots;
    addKeyIfValid(forbiddenExactRoots, GetKnownFolder(FOLDERID_UserProfiles));
    addKeyIfValid(forbiddenExactRoots, GetKnownFolder(FOLDERID_Profile));
    addKeyIfValid(forbiddenExactRoots, GetKnownFolder(FOLDERID_Public));
    addKeyIfValid(forbiddenExactRoots, GetKnownFolder(FOLDERID_ProgramData));
    addKeyIfValid(forbiddenExactRoots, GetKnownFolder(FOLDERID_LocalAppData));
    addKeyIfValid(forbiddenExactRoots, GetKnownFolder(FOLDERID_RoamingAppData));
    addKeyIfValid(forbiddenExactRoots, GetKnownFolder(FOLDERID_LocalAppDataLow));
    addKeyIfValid(forbiddenExactRoots, GetEnvVar(L"USERPROFILE"));
    addKeyIfValid(forbiddenExactRoots, GetEnvVar(L"LOCALAPPDATA"));
    addKeyIfValid(forbiddenExactRoots, GetEnvVar(L"APPDATA"));
    addKeyIfValid(forbiddenExactRoots, GetEnvVar(L"ProgramData"));
    addKeyIfValid(forbiddenExactRoots, sysDrive + L"Users");
    addKeyIfValid(forbiddenExactRoots, sysDrive + L"ProgramData");
    addKeyIfValid(forbiddenExactRoots, sysDrive + L"PerfLogs");

    // Personal library roots (exact whole-library root disallowed)
    addKeyIfValid(forbiddenExactRoots, GetKnownFolder(FOLDERID_Desktop));
    addKeyIfValid(forbiddenExactRoots, GetKnownFolder(FOLDERID_Documents));
    addKeyIfValid(forbiddenExactRoots, GetKnownFolder(FOLDERID_Downloads));
    addKeyIfValid(forbiddenExactRoots, GetKnownFolder(FOLDERID_Pictures));
    addKeyIfValid(forbiddenExactRoots, GetKnownFolder(FOLDERID_Music));
    addKeyIfValid(forbiddenExactRoots, GetKnownFolder(FOLDERID_Videos));
    addKeyIfValid(forbiddenExactRoots, GetKnownFolder(FOLDERID_SavedGames));
    addKeyIfValid(forbiddenExactRoots, GetKnownFolder(FOLDERID_Contacts));
    addKeyIfValid(forbiddenExactRoots, GetKnownFolder(FOLDERID_Favorites));
    addKeyIfValid(forbiddenExactRoots, GetKnownFolder(FOLDERID_Links));
    addKeyIfValid(forbiddenExactRoots, GetKnownFolder(FOLDERID_PublicDesktop));
    addKeyIfValid(forbiddenExactRoots, GetKnownFolder(FOLDERID_PublicDocuments));
    addKeyIfValid(forbiddenExactRoots, GetKnownFolder(FOLDERID_PublicDownloads));
    addKeyIfValid(forbiddenExactRoots, GetKnownFolder(FOLDERID_PublicPictures));
    addKeyIfValid(forbiddenExactRoots, GetKnownFolder(FOLDERID_PublicMusic));
    addKeyIfValid(forbiddenExactRoots, GetKnownFolder(FOLDERID_PublicVideos));
    addKeyIfValid(forbiddenExactRoots, GetEnvVar(L"OneDrive"));
    addKeyIfValid(forbiddenExactRoots, GetEnvVar(L"OneDriveConsumer"));
    addKeyIfValid(forbiddenExactRoots, GetEnvVar(L"OneDriveCommercial"));

    std::wstring profile = GetKnownFolder(FOLDERID_Profile);
    if (profile.empty()) profile = GetEnvVar(L"USERPROFILE");
    if (!profile.empty()) {
        addKeyIfValid(forbiddenExactRoots, JoinPath(profile, L"AppData"));
        addKeyIfValid(forbiddenExactRoots, JoinPath(profile, L"AppData\\Local"));
        addKeyIfValid(forbiddenExactRoots, JoinPath(profile, L"AppData\\Roaming"));
        addKeyIfValid(forbiddenExactRoots, JoinPath(profile, L"AppData\\LocalLow"));
        addKeyIfValid(forbiddenExactRoots, JoinPath(profile, L"Desktop"));
        addKeyIfValid(forbiddenExactRoots, JoinPath(profile, L"Documents"));
        addKeyIfValid(forbiddenExactRoots, JoinPath(profile, L"Downloads"));
        addKeyIfValid(forbiddenExactRoots, JoinPath(profile, L"Pictures"));
        addKeyIfValid(forbiddenExactRoots, JoinPath(profile, L"Music"));
        addKeyIfValid(forbiddenExactRoots, JoinPath(profile, L"Videos"));
    }

    for (const auto& exact : forbiddenExactRoots) {
        if (key == exact) {
            outReason = sysclean::i18n::Text(L"不允许将用户配置根目录、个人库根目录或系统根目录设为规则路径");
            return true;
        }
    }
    return false;
}

// -----------------------------------------------------------------------------
// Validation helpers
// -----------------------------------------------------------------------------

bool ParseGlobList(
    const std::wstring& raw,
    bool requiredNonEmpty,
    std::vector<std::wstring>& outPatterns,
    std::wstring& err) {
    outPatterns.clear();
    if (HasControlChars(raw)) {
        err = sysclean::i18n::Text(L"通配符列表包含非法控制字符");
        return false;
    }

    size_t pos = 0;
    while (pos <= raw.size()) {
        size_t sep = raw.find(L';', pos);
        size_t end = (sep == std::wstring::npos) ? raw.size() : sep;
        std::wstring token = Trim(std::wstring_view(raw.data() + pos, end - pos));
        if (!token.empty()) {
            if (token.size() > kMaxGlobLen) {
                err = sysclean::i18n::Text(L"单个通配符模式过长");
                return false;
            }
            for (wchar_t c : token) {
                if (c == L'\\' || c == L'/' || c == L':' || c == L'"' || c == L'<' || c == L'>' || c == L'|') {
                    err = sysclean::i18n::Text(L"通配符模式只能匹配文件名，不能包含路径分隔符或非法字符");
                    return false;
                }
            }
            outPatterns.push_back(FoldLowerInvariant(token));
            if (outPatterns.size() > kMaxGlobPatterns) {
                err = sysclean::i18n::Text(L"通配符模式数量超过上限");
                return false;
            }
        }
        if (sep == std::wstring::npos) break;
        pos = sep + 1;
    }

    if (requiredNonEmpty && outPatterns.empty()) {
        err = sysclean::i18n::Text(L"包含通配符不能为空，请至少填写一个模式（如 *.log）");
        return false;
    }
    return true;
}

bool MatchGlobLower(std::wstring_view patternLower, std::wstring_view textLower) {
    size_t p = 0;
    size_t t = 0;
    size_t starP = std::wstring_view::npos;
    size_t starT = 0;
    while (t < textLower.size()) {
        if (p < patternLower.size() && (patternLower[p] == L'?' || patternLower[p] == textLower[t])) {
            ++p;
            ++t;
        } else if (p < patternLower.size() && patternLower[p] == L'*') {
            starP = p++;
            starT = t;
        } else if (starP != std::wstring_view::npos) {
            p = starP + 1;
            t = ++starT;
        } else {
            return false;
        }
    }
    while (p < patternLower.size() && patternLower[p] == L'*') {
        ++p;
    }
    return p == patternLower.size();
}

bool MatchesAnyGlobLower(const std::vector<std::wstring>& patternsLower, std::wstring_view textLower) {
    for (const auto& pat : patternsLower) {
        if (MatchGlobLower(pat, textLower)) return true;
    }
    return false;
}

bool ValidateEntry(const ProtectionEntry& entry, std::wstring& err) {
    switch (entry.kind) {
        case ProtectKind::Extension: {
            std::wstring extNorm;
            if (!NormalizeExtension(entry.path, extNorm, err)) return false;
            if (!entry.distro.empty() && !IsValidDistroName(entry.distro)) {
                err = sysclean::i18n::Text(L"保护条目的 WSL 发行版名称无效");
                return false;
            }
            return true;
        }
        case ProtectKind::File:
        case ProtectKind::Directory: {
            if (!entry.distro.empty() && !IsValidDistroName(entry.distro)) {
                err = sysclean::i18n::Text(L"保护条目的 WSL 发行版名称无效");
                return false;
            }
            NormalizedPath np = ParseAndNormalizePath(entry.path, entry.distro, true, false);
            if (np.domain == PathDomain::Invalid) {
                err = sysclean::i18n::Text(L"保护条目的路径格式无效（Windows 需为绝对路径，WSL 需提供发行版与 POSIX 绝对路径）");
                return false;
            }
            return true;
        }
    }
    err = sysclean::i18n::Text(L"未知的保护条目类型");
    return false;
}

// -----------------------------------------------------------------------------
// Extension traversal (never follows junctions, fail closed)
// -----------------------------------------------------------------------------

bool TreeHasProtectedExtensionFailClosed(
    const std::wstring& displayWinPath,
    const std::vector<std::wstring>& protectedExtsLower) {
    if (protectedExtsLower.empty()) return false;

    std::wstring lpRoot = ToLongPath(displayWinPath);
    DWORD rootAttrs = GetFileAttributesW(lpRoot.c_str());
    if (rootAttrs == INVALID_FILE_ATTRIBUTES) {
        DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) {
            return false; // Nothing on disk
        }
        return true; // Fail closed on access denied / I/O error
    }
    if (IsReparsePoint(rootAttrs) || IsCloudPlaceholder(rootAttrs)) {
        return true; // Never follow junction/symlink/placeholder; fail closed
    }
    if (!(rootAttrs & FILE_ATTRIBUTE_DIRECTORY)) {
        return false; // Regular file; direct extension check already ran
    }

    struct StackItem {
        std::wstring path;
        int depth = 0;
    };
    std::vector<StackItem> stack;
    stack.push_back({displayWinPath, 0});
    size_t visited = 0;

    while (!stack.empty()) {
        StackItem cur = std::move(stack.back());
        stack.pop_back();

        std::wstring search = JoinPath(ToLongPath(cur.path), L"*");
        WIN32_FIND_DATAW wfd = {};
        FindGuard fg(FindFirstFileExW(
            search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH));
        if (!fg.valid()) {
            return true; // Fail closed if directory cannot be enumerated
        }

        do {
            const wchar_t* name = wfd.cFileName;
            if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) {
                continue;
            }
            if (++visited > kMaxExtCheckVisited) {
                return true; // Fail closed on traversal cap
            }
            if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes)) {
                return true; // Never follow reparse point; fail closed
            }
            std::wstring child = JoinPath(cur.path, name);
            if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (cur.depth + 1 > kMaxTraversalDepth) {
                    return true; // Fail closed on max depth
                }
                stack.push_back({std::move(child), cur.depth + 1});
            } else {
                std::wstring leafLower = FoldLowerInvariant(StripTrailingDotsSpaces(name));
                for (const auto& ext : protectedExtsLower) {
                    if (EndsWithLower(leafLower, ext)) {
                        return true;
                    }
                }
            }
        } while (FindNextFileW(fg, &wfd));

        DWORD lastErr = GetLastError();
        if (lastErr != ERROR_NO_MORE_FILES && lastErr != ERROR_SUCCESS) {
            return true; // Fail closed on enumeration error
        }
    }

    return false;
}

// -----------------------------------------------------------------------------
// Strict UTF-8 validation & minimal RFC 8259 JSON parser/serializer
// -----------------------------------------------------------------------------

bool Utf8ToWideStrict(std::string_view utf8, std::wstring& out) {
    out.clear();
    if (utf8.empty()) return true;
    if (utf8.size() > static_cast<size_t>(std::numeric_limits<int>::max())) return false;
    int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) return false;
    out.resize(static_cast<size_t>(needed));
    int written = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), out.data(), needed);
    if (written <= 0) {
        out.clear();
        return false;
    }
    out.resize(static_cast<size_t>(written));
    return true;
}

bool WideToUtf8Strict(std::wstring_view wide, std::string& out) {
    out.clear();
    if (wide.empty()) return true;
    if (wide.size() > static_cast<size_t>(std::numeric_limits<int>::max())) return false;
    int needed = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return false;
    out.resize(static_cast<size_t>(needed));
    int written = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), static_cast<int>(wide.size()), out.data(), needed, nullptr, nullptr);
    if (written <= 0) {
        out.clear();
        return false;
    }
    out.resize(static_cast<size_t>(written));
    return true;
}

bool JsonQuoteWide(std::wstring_view w, std::string& out, std::wstring& err) {
    std::string u8;
    if (!WideToUtf8Strict(w, u8)) {
        err = sysclean::i18n::Text(L"策略序列化 UTF-8 编码校验失败");
        return false;
    }
    out = "\"" + JsonEscape(u8) + "\"";
    return true;
}

const char* KindToJson(ProtectKind kind) {
    switch (kind) {
        case ProtectKind::File: return "file";
        case ProtectKind::Directory: return "directory";
        case ProtectKind::Extension: return "extension";
    }
    return "file";
}

bool JsonToKind(std::wstring_view s, ProtectKind& out) {
    if (s == L"file") {
        out = ProtectKind::File;
        return true;
    }
    if (s == L"directory") {
        out = ProtectKind::Directory;
        return true;
    }
    if (s == L"extension") {
        out = ProtectKind::Extension;
        return true;
    }
    return false;
}

class JsonReader {
public:
    explicit JsonReader(std::string_view input) : s_(input) {}

    void SkipWs() {
        while (pos_ < s_.size()) {
            char c = s_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool AtEnd() {
        SkipWs();
        return pos_ >= s_.size();
    }

    bool Consume(char expected) {
        SkipWs();
        if (pos_ < s_.size() && s_[pos_] == expected) {
            ++pos_;
            return true;
        }
        return false;
    }

    bool Peek(char expected) {
        SkipWs();
        return pos_ < s_.size() && s_[pos_] == expected;
    }

    bool ReadBool(bool& out) {
        SkipWs();
        if (s_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            out = true;
            return true;
        }
        if (s_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            out = false;
            return true;
        }
        return false;
    }

    bool ReadUint64(uint64_t& out) {
        SkipWs();
        if (pos_ >= s_.size()) return false;
        if (s_[pos_] < '0' || s_[pos_] > '9') return false;
        size_t start = pos_;
        if (s_[pos_] == '0') {
            ++pos_;
            if (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
                return false; // Disallow leading zeros
            }
        } else {
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        }
        // Reject float/exponent tokens
        if (pos_ < s_.size() && (s_[pos_] == '.' || s_[pos_] == 'e' || s_[pos_] == 'E')) {
            return false;
        }
        uint64_t val = 0;
        for (size_t i = start; i < pos_; ++i) {
            uint64_t d = static_cast<uint64_t>(s_[i] - '0');
            if (val > (std::numeric_limits<uint64_t>::max() - d) / 10ULL) {
                return false;
            }
            val = val * 10ULL + d;
        }
        out = val;
        return true;
    }

    bool ReadInt(int& out) {
        uint64_t u = 0;
        if (!ReadUint64(u)) return false;
        if (u > static_cast<uint64_t>(std::numeric_limits<int>::max())) return false;
        out = static_cast<int>(u);
        return true;
    }

    bool ReadString(std::wstring& out) {
        out.clear();
        if (!Consume('"')) return false;
        std::string utf8Buf;
        while (pos_ < s_.size()) {
            unsigned char c = static_cast<unsigned char>(s_[pos_++]);
            if (c == '"') {
                return Utf8ToWideStrict(utf8Buf, out);
            }
            if (c < 0x20u) {
                return false; // Unescaped control char
            }
            if (c == '\\') {
                if (pos_ >= s_.size()) return false;
                char esc = s_[pos_++];
                switch (esc) {
                    case '"': utf8Buf.push_back('"'); break;
                    case '\\': utf8Buf.push_back('\\'); break;
                    case '/': utf8Buf.push_back('/'); break;
                    case 'b': utf8Buf.push_back('\b'); break;
                    case 'f': utf8Buf.push_back('\f'); break;
                    case 'n': utf8Buf.push_back('\n'); break;
                    case 'r': utf8Buf.push_back('\r'); break;
                    case 't': utf8Buf.push_back('\t'); break;
                    case 'u': {
                        uint16_t u1 = 0;
                        if (!ReadHex4(u1)) return false;
                        uint32_t cp = u1;
                        if (u1 >= 0xD800u && u1 <= 0xDBFFu) {
                            if (pos_ + 2 > s_.size() || s_[pos_] != '\\' || s_[pos_ + 1] != 'u') return false;
                            pos_ += 2;
                            uint16_t u2 = 0;
                            if (!ReadHex4(u2) || u2 < 0xDC00u || u2 > 0xDFFFu) return false;
                            cp = 0x10000u + ((static_cast<uint32_t>(u1 - 0xD800u) << 10) | static_cast<uint32_t>(u2 - 0xDC00u));
                        } else if (u1 >= 0xDC00u && u1 <= 0xDFFFu) {
                            return false; // Lone low surrogate
                        }
                        if (cp == 0) return false; // Reject embedded NUL
                        AppendUtf8CodePoint(cp, utf8Buf);
                        break;
                    }
                    default:
                        return false;
                }
            } else {
                utf8Buf.push_back(static_cast<char>(c));
            }
        }
        return false; // Unterminated string
    }

private:
    bool ReadHex4(uint16_t& out) {
        if (pos_ + 4 > s_.size()) return false;
        uint16_t v = 0;
        for (int i = 0; i < 4; ++i) {
            char c = s_[pos_++];
            v = static_cast<uint16_t>(v << 4);
            if (c >= '0' && c <= '9') v = static_cast<uint16_t>(v | (c - '0'));
            else if (c >= 'a' && c <= 'f') v = static_cast<uint16_t>(v | (10 + c - 'a'));
            else if (c >= 'A' && c <= 'F') v = static_cast<uint16_t>(v | (10 + c - 'A'));
            else return false;
        }
        out = v;
        return true;
    }

    static void AppendUtf8CodePoint(uint32_t cp, std::string& out) {
        if (cp <= 0x7Fu) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FFu) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp <= 0xFFFFu) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }

    std::string_view s_;
    size_t pos_ = 0;
};

bool ParseEntryObject(JsonReader& r, ProtectionEntry& out, std::wstring& err) {
    if (!r.Consume('{')) {
        err = sysclean::i18n::Text(L"保护条目必须是 JSON 对象");
        return false;
    }
    bool hasKind = false, hasPath = false, hasDistro = false, hasEnabled = false;
    bool first = true;
    while (!r.Peek('}')) {
        if (!first && !r.Consume(',')) {
            err = sysclean::i18n::Text(L"保护条目 JSON 语法错误");
            return false;
        }
        first = false;
        std::wstring key;
        if (!r.ReadString(key) || !r.Consume(':')) {
            err = sysclean::i18n::Text(L"保护条目字段名无效");
            return false;
        }
        if (key == L"kind") {
            if (hasKind) { err = sysclean::i18n::Text(L"保护条目包含重复字段 kind"); return false; }
            std::wstring val;
            if (!r.ReadString(val) || !JsonToKind(val, out.kind)) {
                err = sysclean::i18n::Text(L"保护条目 kind 字段无效");
                return false;
            }
            hasKind = true;
        } else if (key == L"path") {
            if (hasPath) { err = sysclean::i18n::Text(L"保护条目包含重复字段 path"); return false; }
            if (!r.ReadString(out.path)) {
                err = sysclean::i18n::Text(L"保护条目 path 字段无效");
                return false;
            }
            hasPath = true;
        } else if (key == L"distro") {
            if (hasDistro) { err = sysclean::i18n::Text(L"保护条目包含重复字段 distro"); return false; }
            if (!r.ReadString(out.distro)) {
                err = sysclean::i18n::Text(L"保护条目 distro 字段无效");
                return false;
            }
            hasDistro = true;
        } else if (key == L"enabled") {
            if (hasEnabled) { err = sysclean::i18n::Text(L"保护条目包含重复字段 enabled"); return false; }
            if (!r.ReadBool(out.enabled)) {
                err = sysclean::i18n::Text(L"保护条目 enabled 字段无效");
                return false;
            }
            hasEnabled = true;
        } else {
            err = sysclean::i18n::Text(L"保护条目包含未知字段");
            return false;
        }
    }
    if (!r.Consume('}')) {
        err = sysclean::i18n::Text(L"保护条目缺少右花括号");
        return false;
    }
    if (!hasKind || !hasPath || !hasDistro || !hasEnabled) {
        err = sysclean::i18n::Text(L"保护条目缺少必要字段");
        return false;
    }
    return ValidateEntry(out, err);
}

bool ParseRuleObject(JsonReader& r, const ProtectionPolicy& policy, CustomRule& out, std::wstring& err) {
    if (!r.Consume('{')) {
        err = sysclean::i18n::Text(L"自定义规则必须是 JSON 对象");
        return false;
    }
    bool hasName = false, hasRoot = false, hasInclude = false, hasExclude = false;
    bool hasDays = false, hasMinBytes = false, hasRecursive = false, hasEnabled = false;
    bool first = true;
    while (!r.Peek('}')) {
        if (!first && !r.Consume(',')) {
            err = sysclean::i18n::Text(L"自定义规则 JSON 语法错误");
            return false;
        }
        first = false;
        std::wstring key;
        if (!r.ReadString(key) || !r.Consume(':')) {
            err = sysclean::i18n::Text(L"自定义规则字段名无效");
            return false;
        }
        if (key == L"name") {
            if (hasName || !r.ReadString(out.name)) { err = sysclean::i18n::Text(L"自定义规则 name 字段无效"); return false; }
            hasName = true;
        } else if (key == L"root") {
            if (hasRoot || !r.ReadString(out.root)) { err = sysclean::i18n::Text(L"自定义规则 root 字段无效"); return false; }
            hasRoot = true;
        } else if (key == L"include") {
            if (hasInclude || !r.ReadString(out.include)) { err = sysclean::i18n::Text(L"自定义规则 include 字段无效"); return false; }
            hasInclude = true;
        } else if (key == L"exclude") {
            if (hasExclude || !r.ReadString(out.exclude)) { err = sysclean::i18n::Text(L"自定义规则 exclude 字段无效"); return false; }
            hasExclude = true;
        } else if (key == L"days") {
            if (hasDays || !r.ReadInt(out.days)) { err = sysclean::i18n::Text(L"自定义规则 days 字段无效"); return false; }
            hasDays = true;
        } else if (key == L"minBytes") {
            if (hasMinBytes || !r.ReadUint64(out.minBytes)) { err = sysclean::i18n::Text(L"自定义规则 minBytes 字段无效"); return false; }
            hasMinBytes = true;
        } else if (key == L"recursive") {
            if (hasRecursive || !r.ReadBool(out.recursive)) { err = sysclean::i18n::Text(L"自定义规则 recursive 字段无效"); return false; }
            hasRecursive = true;
        } else if (key == L"enabled") {
            if (hasEnabled || !r.ReadBool(out.enabled)) { err = sysclean::i18n::Text(L"自定义规则 enabled 字段无效"); return false; }
            hasEnabled = true;
        } else {
            err = sysclean::i18n::Text(L"自定义规则包含未知字段");
            return false;
        }
    }
    if (!r.Consume('}')) {
        err = sysclean::i18n::Text(L"自定义规则缺少右花括号");
        return false;
    }
    if (!hasName || !hasRoot || !hasInclude || !hasExclude ||
        !hasDays || !hasMinBytes || !hasRecursive || !hasEnabled) {
        err = sysclean::i18n::Text(L"自定义规则缺少必要字段");
        return false;
    }
    return policy.ValidateRule(out, err);
}

bool ParsePolicyJson(std::string_view utf8, ProtectionPolicy& outPolicy, std::wstring& err) {
    if (utf8.empty()) {
        err = sysclean::i18n::Text(L"策略文件为空或已损坏");
        return false;
    }
    std::wstring wideCheck;
    if (!Utf8ToWideStrict(utf8, wideCheck)) {
        err = sysclean::i18n::Text(L"策略文件不是有效的 UTF-8 编码");
        return false;
    }

    static_assert(kMaxJsonDepth >= 3, "kMaxJsonDepth must allow root/array/item");
    JsonReader r(utf8);
    if (!r.Consume('{')) {
        err = sysclean::i18n::Text(L"策略文件根节点必须是 JSON 对象");
        return false;
    }

    bool hasVersion = false, hasEntries = false, hasRules = false;
    int version = 0;
    ProtectionPolicy parsed;
    bool first = true;
    while (!r.Peek('}')) {
        if (!first && !r.Consume(',')) {
            err = sysclean::i18n::Text(L"策略文件 JSON 语法错误");
            return false;
        }
        first = false;
        std::wstring key;
        if (!r.ReadString(key) || !r.Consume(':')) {
            err = sysclean::i18n::Text(L"策略文件顶层字段名无效");
            return false;
        }
        if (key == L"version") {
            if (hasVersion || !r.ReadInt(version)) {
                err = sysclean::i18n::Text(L"策略文件 version 字段无效");
                return false;
            }
            if (version != kPolicySchemaVersion) {
                err = sysclean::i18n::Text(L"不支持的策略文件版本");
                return false;
            }
            hasVersion = true;
        } else if (key == L"entries") {
            if (hasEntries || !r.Consume('[')) {
                err = sysclean::i18n::Text(L"策略文件 entries 字段无效");
                return false;
            }
            bool firstItem = true;
            while (!r.Peek(']')) {
                if (!firstItem && !r.Consume(',')) {
                    err = sysclean::i18n::Text(L"entries 数组 JSON 语法错误");
                    return false;
                }
                firstItem = false;
                if (parsed.entries.size() >= kMaxEntries) {
                    err = sysclean::i18n::Text(L"保护条目数量超过上限");
                    return false;
                }
                ProtectionEntry e;
                if (!ParseEntryObject(r, e, err)) return false;
                parsed.entries.push_back(std::move(e));
            }
            if (!r.Consume(']')) {
                err = sysclean::i18n::Text(L"entries 数组缺少右方括号");
                return false;
            }
            hasEntries = true;
        } else if (key == L"rules") {
            if (hasRules || !r.Consume('[')) {
                err = sysclean::i18n::Text(L"策略文件 rules 字段无效");
                return false;
            }
            bool firstItem = true;
            while (!r.Peek(']')) {
                if (!firstItem && !r.Consume(',')) {
                    err = sysclean::i18n::Text(L"rules 数组 JSON 语法错误");
                    return false;
                }
                firstItem = false;
                if (parsed.rules.size() >= kMaxRules) {
                    err = sysclean::i18n::Text(L"自定义规则数量超过上限");
                    return false;
                }
                CustomRule rule;
                if (!ParseRuleObject(r, parsed, rule, err)) return false;
                parsed.rules.push_back(std::move(rule));
            }
            if (!r.Consume(']')) {
                err = sysclean::i18n::Text(L"rules 数组缺少右方括号");
                return false;
            }
            hasRules = true;
        } else {
            err = sysclean::i18n::Text(L"策略文件包含未知顶层字段");
            return false;
        }
    }

    if (!r.Consume('}') || !r.AtEnd()) {
        err = sysclean::i18n::Text(L"策略文件包含多余或未闭合的内容");
        return false;
    }
    if (!hasVersion || !hasEntries || !hasRules) {
        err = sysclean::i18n::Text(L"策略文件缺少必要顶层字段");
        return false;
    }

    outPolicy = std::move(parsed);
    return true;
}

bool SerializePolicyJson(const ProtectionPolicy& policy, std::string& outUtf8, std::wstring& err) {
    outUtf8.clear();
    if (policy.entries.size() > kMaxEntries) {
        err = sysclean::i18n::Text(L"保护条目数量超过上限");
        return false;
    }
    if (policy.rules.size() > kMaxRules) {
        err = sysclean::i18n::Text(L"自定义规则数量超过上限");
        return false;
    }
    for (const auto& e : policy.entries) {
        if (!ValidateEntry(e, err)) return false;
    }
    for (const auto& rule : policy.rules) {
        if (!policy.ValidateRule(rule, err)) return false;
    }

    std::string out;
    std::string quoted;
    out += "{\n";
    out += "  \"version\": " + std::to_string(kPolicySchemaVersion) + ",\n";
    out += "  \"entries\": [";
    for (size_t i = 0; i < policy.entries.size(); ++i) {
        const auto& e = policy.entries[i];
        out += (i == 0) ? "\n" : ",\n";
        out += "    {\n";
        out += "      \"kind\": \"" + std::string(KindToJson(e.kind)) + "\",\n";
        if (!JsonQuoteWide(e.path, quoted, err)) return false;
        out += "      \"path\": " + quoted + ",\n";
        if (!JsonQuoteWide(e.distro, quoted, err)) return false;
        out += "      \"distro\": " + quoted + ",\n";
        out += "      \"enabled\": " + std::string(e.enabled ? "true" : "false") + "\n";
        out += "    }";
    }
    out += policy.entries.empty() ? "],\n" : "\n  ],\n";

    out += "  \"rules\": [";
    for (size_t i = 0; i < policy.rules.size(); ++i) {
        const auto& rule = policy.rules[i];
        out += (i == 0) ? "\n" : ",\n";
        out += "    {\n";
        if (!JsonQuoteWide(rule.name, quoted, err)) return false;
        out += "      \"name\": " + quoted + ",\n";
        if (!JsonQuoteWide(rule.root, quoted, err)) return false;
        out += "      \"root\": " + quoted + ",\n";
        if (!JsonQuoteWide(rule.include, quoted, err)) return false;
        out += "      \"include\": " + quoted + ",\n";
        if (!JsonQuoteWide(rule.exclude, quoted, err)) return false;
        out += "      \"exclude\": " + quoted + ",\n";
        out += "      \"days\": " + std::to_string(rule.days) + ",\n";
        out += "      \"minBytes\": " + std::to_string(rule.minBytes) + ",\n";
        out += "      \"recursive\": " + std::string(rule.recursive ? "true" : "false") + ",\n";
        out += "      \"enabled\": " + std::string(rule.enabled ? "true" : "false") + "\n";
        out += "    }";
    }
    out += policy.rules.empty() ? "]\n" : "\n  ]\n";
    out += "}\n";

    std::wstring verify;
    if (!Utf8ToWideStrict(out, verify)) {
        err = sysclean::i18n::Text(L"策略序列化 UTF-8 编码校验失败");
        return false;
    }
    outUtf8 = std::move(out);
    return true;
}

bool EnsureDirectoryRecursiveSafe(const std::wstring& dir, std::wstring& err) {
    bool foundReparse = false;
    if (!HasReparsePointInExistingPath(dir, foundReparse, err)) return false;
    if (foundReparse) {
        err = sysclean::i18n::Text(L"策略存储目录或其父目录包含重解析点");
        return false;
    }
    DWORD attrs = GetFileAttributesW(ToLongPath(dir).c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        if (!(attrs & FILE_ATTRIBUTE_DIRECTORY) || IsReparsePoint(attrs)) {
            err = sysclean::i18n::Text(L"策略存储路径不是安全的普通目录");
            return false;
        }
        return true;
    }
    std::wstring parent = GetParentDir(dir);
    if (!parent.empty() && parent != dir) {
        if (!EnsureDirectoryRecursiveSafe(parent, err)) return false;
    }
    if (!CreateDirectoryW(ToLongPath(dir).c_str(), nullptr)) {
        DWORD e = GetLastError();
        if (e != ERROR_ALREADY_EXISTS) {
            err = sysclean::i18n::Text(L"无法创建策略存储目录");
            return false;
        }
    }
    attrs = GetFileAttributesW(ToLongPath(dir).c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_DIRECTORY) || IsReparsePoint(attrs)) {
        err = sysclean::i18n::Text(L"创建的策略存储目录校验失败");
        return false;
    }
    return true;
}

bool MakeTempPolicyPath(const std::wstring& targetFile, std::wstring& outTmpPath, std::wstring& err) {
    GUID guid = {};
    wchar_t guidStr[40] = {};
    if (FAILED(CoCreateGuid(&guid)) || !StringFromGUID2(guid, guidStr, 40)) {
        err = sysclean::i18n::Text(L"无法生成临时文件标识");
        return false;
    }
    outTmpPath = targetFile + L"." + std::to_wstring(GetCurrentProcessId()) + L"." + guidStr + L".tmp";
    return true;
}

} // namespace

// -----------------------------------------------------------------------------
// ProtectionPolicy implementation
// -----------------------------------------------------------------------------

bool ProtectionPolicy::Load(std::wstring& err) {
    err.clear();
    std::wstring dir;
    std::wstring file;
    if (!ResolvePolicyFilePath(dir, file, err)) {
        return false;
    }

    bool foundReparse = false;
    if (!HasReparsePointInExistingPath(file, foundReparse, err)) {
        return false;
    }
    if (foundReparse) {
        err = sysclean::i18n::Text(L"策略文件或其目录为重解析点，已拒绝加载");
        return false;
    }

    DWORD dirAttrs = GetFileAttributesW(ToLongPath(dir).c_str());
    if (dirAttrs == INVALID_FILE_ATTRIBUTES) {
        DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) {
            entries.clear();
            rules.clear();
            return true;
        }
        err = sysclean::i18n::Text(L"无法读取策略存储目录");
        return false;
    }
    if (!(dirAttrs & FILE_ATTRIBUTE_DIRECTORY)) {
        err = sysclean::i18n::Text(L"策略存储目录路径被非目录占用");
        return false;
    }

    DWORD fileAttrs = GetFileAttributesW(ToLongPath(file).c_str());
    if (fileAttrs == INVALID_FILE_ATTRIBUTES) {
        DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) {
            entries.clear();
            rules.clear();
            return true;
        }
        err = sysclean::i18n::Text(L"无法读取策略文件属性");
        return false;
    }
    if ((fileAttrs & FILE_ATTRIBUTE_DIRECTORY) || IsReparsePoint(fileAttrs)) {
        err = sysclean::i18n::Text(L"策略文件不是安全的普通文件");
        return false;
    }

    HANDLE h = CreateFileW(
        ToLongPath(file).c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        err = sysclean::i18n::Text(L"无法打开策略文件");
        return false;
    }

    struct HandleGuard {
        HANDLE handle = INVALID_HANDLE_VALUE;
        ~HandleGuard() {
            if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
        }
    } hg{h};

    LARGE_INTEGER fsize = {};
    if (!GetFileSizeEx(h, &fsize) || fsize.QuadPart <= 0 ||
        static_cast<uint64_t>(fsize.QuadPart) > kMaxPolicyFileBytes) {
        err = sysclean::i18n::Text(L"策略文件大小异常或已损坏");
        return false;
    }

    std::string bytes;
    bytes.resize(static_cast<size_t>(fsize.QuadPart));
    size_t totalRead = 0;
    while (totalRead < bytes.size()) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(bytes.size() - totalRead, 1u << 20));
        DWORD readNow = 0;
        if (!ReadFile(h, bytes.data() + totalRead, chunk, &readNow, nullptr) || readNow == 0) {
            err = sysclean::i18n::Text(L"读取策略文件失败");
            return false;
        }
        totalRead += readNow;
    }

    ProtectionPolicy parsed;
    if (!ParsePolicyJson(bytes, parsed, err)) {
        return false;
    }
    entries = std::move(parsed.entries);
    rules = std::move(parsed.rules);
    return true;
}

bool ProtectionPolicy::Save(std::wstring& err) const {
    err.clear();
    std::string utf8;
    if (!SerializePolicyJson(*this, utf8, err)) {
        return false;
    }

    std::wstring dir;
    std::wstring file;
    if (!ResolvePolicyFilePath(dir, file, err)) {
        return false;
    }
    if (!EnsureDirectoryRecursiveSafe(dir, err)) {
        return false;
    }

    DWORD existingAttrs = GetFileAttributesW(ToLongPath(file).c_str());
    if (existingAttrs != INVALID_FILE_ATTRIBUTES) {
        if ((existingAttrs & FILE_ATTRIBUTE_DIRECTORY) || IsReparsePoint(existingAttrs)) {
            err = sysclean::i18n::Text(L"目标策略文件不是安全的普通文件，已拒绝写入");
            return false;
        }
    }

    std::wstring tmpPath;
    if (!MakeTempPolicyPath(file, tmpPath, err)) {
        return false;
    }

    std::wstring lpTmp = ToLongPath(tmpPath);
    HANDLE h = CreateFileW(
        lpTmp.c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        err = sysclean::i18n::Text(L"无法创建策略临时文件");
        return false;
    }

    bool committed = false;
    struct TempFileGuard {
        HANDLE handle = INVALID_HANDLE_VALUE;
        std::wstring path;
        bool* committedPtr = nullptr;
        ~TempFileGuard() {
            if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
            if (committedPtr && !*committedPtr && !path.empty()) {
                DeleteFileW(path.c_str());
            }
        }
    } guard{h, lpTmp, &committed};

    size_t writtenTotal = 0;
    while (writtenTotal < utf8.size()) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(utf8.size() - writtenTotal, 1u << 20));
        DWORD writtenNow = 0;
        if (!WriteFile(h, utf8.data() + writtenTotal, chunk, &writtenNow, nullptr) || writtenNow == 0) {
            err = sysclean::i18n::Text(L"写入策略临时文件失败");
            return false;
        }
        writtenTotal += writtenNow;
    }
    if (!FlushFileBuffers(h)) {
        err = sysclean::i18n::Text(L"刷新策略临时文件到磁盘失败");
        return false;
    }
    CloseHandle(guard.handle);
    guard.handle = INVALID_HANDLE_VALUE;

    if (!MoveFileExW(lpTmp.c_str(), ToLongPath(file).c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        err = sysclean::i18n::Text(L"原子替换策略文件失败");
        return false;
    }
    committed = true;
    return true;
}

bool ProtectionPolicy::Blocks(const std::wstring& path, bool tree, const std::wstring& distro) const {
    NormalizedPath target = ParseAndNormalizePath(path, distro, false, true);
    if (target.domain == PathDomain::Invalid) {
        return true; // Fail closed on empty / malformed / ambiguous path
    }

    // Always protect SysClean data directory on Windows
    if (target.domain == PathDomain::Windows && !target.isUnc) {
        for (const auto& scKey : GetSysCleanDataDirKeys()) {
            if (IsWinEqualOrUnder(target.key, scKey)) {
                return true;
            }
            if (tree && IsWinEqualOrUnder(scKey, target.key)) {
                return true;
            }
        }
    }

    std::vector<std::wstring> applicableExtsLower;

    for (const auto& entry : entries) {
        if (!entry.enabled) continue;

        if (entry.kind == ProtectKind::Extension) {
            std::wstring extNorm;
            std::wstring dummyErr;
            if (!NormalizeExtension(entry.path, extNorm, dummyErr)) {
                return true; // Fail closed on invalid enabled entry
            }
            if (!entry.distro.empty() && !IsValidDistroName(entry.distro)) {
                return true; // Fail closed on invalid distro
            }

            if (target.domain == PathDomain::Windows) {
                if (entry.distro.empty()) {
                    applicableExtsLower.push_back(std::move(extNorm));
                }
            } else if (target.domain == PathDomain::Wsl) {
                if (entry.distro.empty() || FoldLowerInvariant(Trim(entry.distro)) == target.distroKey) {
                    applicableExtsLower.push_back(std::move(extNorm));
                }
            }
            continue;
        }

        // File or Directory protection entry
        std::wstring entryErr;
        if (!ValidateEntry(entry, entryErr)) {
            return true; // Fail closed on invalid enabled entry
        }
        NormalizedPath ep = ParseAndNormalizePath(entry.path, entry.distro, true, true);
        if (ep.domain == PathDomain::Invalid) {
            return true;
        }

        if (ep.domain != target.domain) continue;

        if (target.domain == PathDomain::Windows) {
            if (target.key == ep.key) {
                return true;
            }
            if (entry.kind == ProtectKind::Directory && IsWinEqualOrUnder(target.key, ep.key)) {
                return true;
            }
            if (tree && IsWinEqualOrUnder(ep.key, target.key)) {
                return true;
            }
        } else if (target.domain == PathDomain::Wsl) {
            if (target.distroKey != ep.distroKey) continue;
            if (target.key == ep.key) {
                return true;
            }
            if (entry.kind == ProtectKind::Directory && IsPosixEqualOrUnder(target.key, ep.key)) {
                return true;
            }
            if (tree && IsPosixEqualOrUnder(ep.key, target.key)) {
                return true;
            }
        }
    }

    if (!applicableExtsLower.empty()) {
        // Direct filename extension match
        if (!target.leafName.empty()) {
            std::wstring leafLower = FoldLowerInvariant(target.leafName);
            for (const auto& ext : applicableExtsLower) {
                if (EndsWithLower(leafLower, ext)) {
                    return true;
                }
            }
        }

        if (tree) {
            if (target.domain == PathDomain::Wsl) {
                return true; // Conservatively block WSL tree if any extension rule applies
            }
            if (target.domain == PathDomain::Windows) {
                if (TreeHasProtectedExtensionFailClosed(target.display, applicableExtsLower)) {
                    return true;
                }
            }
        }
    }

    return false;
}

bool ProtectionPolicy::ValidateRule(const CustomRule& rule, std::wstring& err) const {
    err.clear();
    std::wstring trimmedName = Trim(rule.name);
    if (trimmedName.empty() || trimmedName.size() > kMaxNameLen || HasControlChars(rule.name)) {
        err = sysclean::i18n::Text(L"规则名称不能为空且不能包含控制字符（最多 128 字符）");
        return false;
    }
    if (rule.days < 0 || rule.days > kMaxRuleDays) {
        err = sysclean::i18n::Text(L"文件保留天数必须在 0 到 36500 之间");
        return false;
    }
    if (rule.minBytes > kMaxRuleMinBytes) {
        err = sysclean::i18n::Text(L"最小文件大小超出合理范围");
        return false;
    }
    if (rule.root.empty() || HasControlChars(rule.root)) {
        err = sysclean::i18n::Text(L"规则根目录不能为空或包含控制字符");
        return false;
    }
    if (rule.root.find(L'*') != std::wstring::npos || rule.root.find(L'?') != std::wstring::npos) {
        err = sysclean::i18n::Text(L"规则根目录不能包含通配符");
        return false;
    }

    NormalizedPath np = ParseAndNormalizePath(rule.root, L"", true, false);
    if (np.domain != PathDomain::Windows || np.isUnc || !IsFixedLocalPath(np.display)) {
        err = sysclean::i18n::Text(L"自定义规则仅支持 Windows 固定本地磁盘路径");
        return false;
    }

    if (IsDisallowedCustomRuleRoot(np.key, err)) {
        return false;
    }

    bool foundReparse = false;
    if (!HasReparsePointInExistingPath(np.display, foundReparse, err)) {
        return false;
    }
    if (foundReparse) {
        err = sysclean::i18n::Text(L"规则根目录或其父目录包含重解析点/联接点，已拒绝");
        return false;
    }

    std::vector<std::wstring> inc;
    if (!ParseGlobList(rule.include, true, inc, err)) {
        return false;
    }
    std::vector<std::wstring> exc;
    if (!ParseGlobList(rule.exclude, false, exc, err)) {
        return false;
    }
    return true;
}

std::vector<CleanItem> ProtectionPolicy::Preview(
    const CustomRule& rule,
    const std::atomic<bool>& cancel,
    std::wstring& err) const {
    err.clear();
    std::vector<CleanItem> results;
    if (!ValidateRule(rule, err)) {
        return results;
    }
    if (cancel.load(std::memory_order_relaxed)) {
        err = sysclean::i18n::Text(L"预览扫描已取消");
        return results;
    }

    NormalizedPath rootNp = ParseAndNormalizePath(rule.root, L"", true, false);
    if (rootNp.domain != PathDomain::Windows || rootNp.isUnc || !IsFixedLocalPath(rootNp.display)) {
        err = sysclean::i18n::Text(L"自定义规则根目录无效");
        return results;
    }

    bool foundReparse = false;
    if (!HasReparsePointInExistingPath(rootNp.display, foundReparse, err)) {
        return results;
    }
    if (foundReparse) {
        err = sysclean::i18n::Text(L"规则根目录或其父目录包含重解析点，已中止预览");
        return results;
    }

    DWORD rootAttrs = GetFileAttributesW(ToLongPath(rootNp.display).c_str());
    if (rootAttrs == INVALID_FILE_ATTRIBUTES) {
        err = sysclean::i18n::Text(L"规则根目录不存在或无法访问");
        return results;
    }
    if (!(rootAttrs & FILE_ATTRIBUTE_DIRECTORY) || IsReparsePoint(rootAttrs) || IsCloudPlaceholder(rootAttrs)) {
        err = sysclean::i18n::Text(L"规则根目录必须是本地普通目录");
        return results;
    }

    std::vector<std::wstring> incPatterns;
    std::vector<std::wstring> excPatterns;
    if (!ParseGlobList(rule.include, true, incPatterns, err) ||
        !ParseGlobList(rule.exclude, false, excPatterns, err)) {
        return results;
    }

    const int64_t minAgeSeconds = static_cast<int64_t>(rule.days) * 86400LL;
    const std::wstring ruleDetail = sysclean::i18n::Text(L"自定义规则：") + Trim(rule.name);

    struct StackItem {
        std::wstring dir;
        int depth = 0;
    };
    std::vector<StackItem> stack;
    stack.push_back({rootNp.display, 0});
    size_t visited = 0;

    while (!stack.empty()) {
        if (cancel.load(std::memory_order_relaxed)) {
            err = sysclean::i18n::Text(L"预览扫描已取消");
            results.clear();
            return results;
        }
        StackItem cur = std::move(stack.back());
        stack.pop_back();

        std::wstring search = JoinPath(ToLongPath(cur.dir), L"*");
        WIN32_FIND_DATAW wfd = {};
        FindGuard fg(FindFirstFileExW(
            search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH));
        if (!fg.valid()) {
            if (cur.depth == 0) {
                err = sysclean::i18n::Text(L"无法枚举规则根目录");
                results.clear();
                return results;
            }
            continue;
        }

        do {
            if (cancel.load(std::memory_order_relaxed)) {
                err = sysclean::i18n::Text(L"预览扫描已取消");
                results.clear();
                return results;
            }
            const wchar_t* name = wfd.cFileName;
            if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) {
                continue;
            }
            if (++visited > kMaxPreviewVisited) {
                err = sysclean::i18n::Text(L"预览扫描达到文件数量上限，结果已截断");
                break;
            }
            if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes)) {
                continue; // Never traverse or list reparse points / cloud placeholders
            }

            std::wstring fullPath = JoinPath(cur.dir, name);
            if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (rule.recursive && cur.depth + 1 <= kMaxPreviewDepth) {
                    stack.push_back({std::move(fullPath), cur.depth + 1});
                }
                continue; // Individual files only
            }

            std::wstring nameLower = FoldLowerInvariant(name);
            if (!MatchesAnyGlobLower(incPatterns, nameLower)) {
                continue;
            }
            if (!excPatterns.empty() && MatchesAnyGlobLower(excPatterns, nameLower)) {
                continue;
            }

            uint64_t fileSize = CombineFileSize(wfd.nFileSizeHigh, wfd.nFileSizeLow);
            if (fileSize < rule.minBytes) {
                continue;
            }
            int64_t ageSec = AgeSeconds(wfd.ftLastWriteTime);
            if (ageSec < minAgeSeconds) {
                continue;
            }
            if (Blocks(fullPath, false)) {
                continue;
            }

            CleanItem item;
            item.path = std::move(fullPath);
            item.detail = ruleDetail;
            item.sizeBytes = fileSize;
            item.lastModifiedUnix = FileTimeToUnixSeconds(wfd.ftLastWriteTime);
            item.actionKind = ItemActionKind::RemoveFile;
            item.selected = false;
            item.cleaned = false;
            results.push_back(std::move(item));

            if (results.size() >= kMaxPreviewResults) {
                err = sysclean::i18n::Text(L"预览扫描达到结果数量上限，结果已截断");
                break;
            }
        } while (FindNextFileW(fg, &wfd));

        if (results.size() >= kMaxPreviewResults || visited > kMaxPreviewVisited) {
            break;
        }
    }

    std::sort(results.begin(), results.end(), [](const CleanItem& a, const CleanItem& b) {
        return FoldLowerInvariant(a.path) < FoldLowerInvariant(b.path);
    });
    return results;
}

// -----------------------------------------------------------------------------
// Isolated regression test suite (no real settings writes)
// -----------------------------------------------------------------------------

namespace {

struct TestMountPointBuffer {
    DWORD ReparseTag;
    WORD ReparseDataLength;
    WORD Reserved;
    WORD SubstituteNameOffset;
    WORD SubstituteNameLength;
    WORD PrintNameOffset;
    WORD PrintNameLength;
    WCHAR PathBuffer[1];
};

bool WriteTestFileWithAge(const std::wstring& path, const std::string& content, int64_t ageSeconds) {
    std::wstring lp = ToLongPath(path);
    HANDLE h = CreateFileW(lp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL ok = content.empty()
                  ? TRUE
                  : WriteFile(h, content.data(), static_cast<DWORD>(content.size()), &written, nullptr);
    if (ok && ageSeconds > 0) {
        FILETIME ftNow = {};
        GetSystemTimeAsFileTime(&ftNow);
        ULARGE_INTEGER uli = {};
        uli.LowPart = ftNow.dwLowDateTime;
        uli.HighPart = ftNow.dwHighDateTime;
        uint64_t delta100ns = static_cast<uint64_t>(ageSeconds) * 10000000ULL;
        if (uli.QuadPart > delta100ns) uli.QuadPart -= delta100ns;
        FILETIME ftOld = {};
        ftOld.dwLowDateTime = uli.LowPart;
        ftOld.dwHighDateTime = uli.HighPart;
        SetFileTime(h, &ftOld, &ftOld, &ftOld);
    }
    CloseHandle(h);
    return ok != FALSE && written == content.size();
}

bool ReadAllBytesRaw(const std::wstring& path, std::string& out) {
    out.clear();
    HANDLE h = CreateFileW(ToLongPath(path).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz = {};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || sz.QuadPart > 1024 * 1024) {
        CloseHandle(h);
        return false;
    }
    out.resize(static_cast<size_t>(sz.QuadPart));
    DWORD read = 0;
    BOOL ok = out.empty() ? TRUE : ReadFile(h, out.data(), static_cast<DWORD>(out.size()), &read, nullptr);
    CloseHandle(h);
    return ok != FALSE && read == out.size();
}

bool CreateTestJunction(const std::wstring& linkDir, const std::wstring& targetDir) {
    std::wstring lpLink = ToLongPath(linkDir);
    if (!CreateDirectoryW(lpLink.c_str(), nullptr) && !IsDirectoryRaw(linkDir)) {
        return false;
    }
    HANDLE h = CreateFileW(
        lpLink.c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        RemoveDirectoryW(lpLink.c_str());
        return false;
    }

    std::wstring print = TrimTrailingSlash(NormalizeSlashes(targetDir));
    std::wstring subst = L"\\??\\" + print;
    const WORD substBytes = static_cast<WORD>(subst.size() * sizeof(wchar_t));
    const WORD printBytes = static_cast<WORD>(print.size() * sizeof(wchar_t));
    const WORD printOffset = static_cast<WORD>(substBytes + sizeof(wchar_t));
    const WORD dataLen = static_cast<WORD>(8 + printOffset + printBytes + sizeof(wchar_t));
    const DWORD totalLen = static_cast<DWORD>(8 + dataLen);

    std::vector<BYTE> buf(totalLen, 0);
    auto* rb = reinterpret_cast<TestMountPointBuffer*>(buf.data());
    rb->ReparseTag = IO_REPARSE_TAG_MOUNT_POINT;
    rb->ReparseDataLength = dataLen;
    rb->Reserved = 0;
    rb->SubstituteNameOffset = 0;
    rb->SubstituteNameLength = substBytes;
    rb->PrintNameOffset = printOffset;
    rb->PrintNameLength = printBytes;
    const DWORD pathOffset = static_cast<DWORD>(offsetof(TestMountPointBuffer, PathBuffer));
    std::memcpy(buf.data() + pathOffset, subst.c_str(), substBytes);
    std::memcpy(buf.data() + pathOffset + printOffset, print.c_str(), printBytes);

    DWORD retBytes = 0;
    BOOL ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, buf.data(), totalLen, nullptr, 0, &retBytes, nullptr);
    CloseHandle(h);
    if (!ok) {
        RemoveDirectoryW(lpLink.c_str());
        return false;
    }
    return true;
}

size_t CountTmpFilesInDir(const std::wstring& dir) {
    size_t count = 0;
    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileW(JoinPath(ToLongPath(dir), L"*.tmp").c_str(), &wfd));
    if (!fg.valid()) return 0;
    do {
        if (!(wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) ++count;
    } while (FindNextFileW(fg, &wfd));
    return count;
}

bool ContainsItemPath(const std::vector<CleanItem>& items, const std::wstring& path) {
    NormalizedPath targetNp = ParseAndNormalizePath(path, L"", false, true);
    std::wstring targetKey = !targetNp.key.empty() ? targetNp.key : FoldLowerInvariant(TrimTrailingSlash(NormalizeSlashes(path)));
    for (const auto& it : items) {
        NormalizedPath itNp = ParseAndNormalizePath(it.path, L"", false, true);
        std::wstring itKey = !itNp.key.empty() ? itNp.key : FoldLowerInvariant(TrimTrailingSlash(NormalizeSlashes(it.path)));
        if (itKey == targetKey) return true;
    }
    return false;
}

} // namespace

bool WithSyntheticPolicyForTest(const std::wstring& privateFixtureFile, const std::function<bool()>& test) {
    if(privateFixtureFile.empty() || !test)return false;
    ScopedStorageOverride fixture(privateFixtureFile);
    return test();
}

bool TestPolicy(std::string& error) {
    error.clear();
    auto Fail = [&](const std::string& msg) -> bool {
        error = "[TestPolicy] " + msg;
        return false;
    };

    GUID guid = {};
    wchar_t guidBuf[40] = {};
    if (FAILED(CoCreateGuid(&guid)) || !StringFromGUID2(guid, guidBuf, 40)) {
        return Fail("Cannot generate sandbox GUID");
    }

    std::wstring tempRoot = GetEnvVar(L"TEMP");
    if (tempRoot.empty() || !IsFixedLocalPath(tempRoot)) {
        return Fail("TEMP is missing or not a fixed local path");
    }

    std::wstring sandbox = JoinPath(tempRoot, L"SysClean_PolicyTest_" + std::wstring(guidBuf));
    if (!CreateDirectoryW(ToLongPath(sandbox).c_str(), nullptr)) {
        return Fail("Failed to create isolated sandbox directory");
    }

    struct SandboxGuard {
        std::wstring root;
        std::vector<std::wstring> junctions;
        ~SandboxGuard() {
            for (auto it = junctions.rbegin(); it != junctions.rend(); ++it) {
                RemoveDirectoryW(ToLongPath(*it).c_str());
            }
            if (!root.empty() && IsDirectoryRaw(root)) {
                std::atomic<bool> c{false};
                DeleteStats ds;
                DeleteDirectoryContentsFast(root, c, ds, true);
            }
        }
    } guard{sandbox, {}};

    std::wstring storeDir = JoinPath(sandbox, L"store");
    std::wstring storeFile = JoinPath(storeDir, L"policy.json");
    std::wstring previewRoot = JoinPath(sandbox, L"preview_root");
    std::wstring previewSub = JoinPath(previewRoot, L"sub");
    std::wstring outsideDir = JoinPath(sandbox, L"outside");
    std::wstring extCleanDir = JoinPath(sandbox, L"ext_clean");
    std::wstring extDirtyDir = JoinPath(sandbox, L"ext_dirty");
    std::wstring extDirtyNested = JoinPath(extDirtyDir, L"nested");
    std::wstring extJuncHost = JoinPath(sandbox, L"ext_junc_host");

    for (const auto& d : {storeDir, previewRoot, previewSub, outsideDir, extCleanDir, extDirtyDir, extDirtyNested, extJuncHost}) {
        if (!CreateDirectoryW(ToLongPath(d).c_str(), nullptr)) {
            return Fail("Failed to create fixture subdirectory");
        }
    }

    ScopedStorageOverride storageGuard(storeFile);
    std::wstring err;

    // 1. Missing policy file loads cleanly as empty
    {
        ProtectionPolicy p;
        p.entries.push_back({ProtectKind::Extension, L".tmp", L"", true});
        if (!p.Load(err) || !p.entries.empty() || !p.rules.empty()) {
            return Fail("Missing policy file should load as empty valid policy");
        }
    }

    // 2. Roundtrip Save/Load (UTF-8 Chinese, Windows + WSL + Extension + CustomRule)
    std::wstring protectedFile = JoinPath(previewRoot, L"protected_old.tmp");
    std::wstring protectedDir = JoinPath(sandbox, L"机密目录");
    CreateDirectoryW(ToLongPath(protectedDir).c_str(), nullptr);

    {
        ProtectionPolicy p;
        p.entries.push_back({ProtectKind::File, protectedFile, L"", true});
        p.entries.push_back({ProtectKind::Directory, protectedDir, L"", true});
        p.entries.push_back({ProtectKind::File, L"/home/Alice/Key.pem", L"Ubuntu", true});
        p.entries.push_back({ProtectKind::Extension, L"kdbx", L"", true});
        p.entries.push_back({ProtectKind::Extension, L".db", L"Ubuntu", false});

        CustomRule r;
        r.name = L"清理旧日志";
        r.root = previewRoot;
        r.include = L"*.log;*.tmp";
        r.exclude = L"keep_*";
        r.days = 7;
        r.minBytes = 100;
        r.recursive = true;
        r.enabled = true;
        p.rules.push_back(r);

        if (!p.Save(err)) {
            return Fail("Save failed: " + WideToUtf8(err));
        }
        if (CountTmpFilesInDir(storeDir) != 0) {
            return Fail("Atomic save left temporary .tmp file behind");
        }

        std::string rawJson;
        if (!ReadAllBytesRaw(storeFile, rawJson) ||
            rawJson.find("\"version\": 1") == std::string::npos ||
            rawJson.find(WideToUtf8(L"清理旧日志")) == std::string::npos) {
            return Fail("Saved policy JSON missing version or UTF-8 content");
        }

        ProtectionPolicy loaded;
        if (!loaded.Load(err)) {
            return Fail("Load roundtrip failed: " + WideToUtf8(err));
        }
        if (loaded.entries.size() != 5 || loaded.rules.size() != 1) {
            return Fail("Roundtrip entry/rule count mismatch");
        }
        if (loaded.entries[2].path != L"/home/Alice/Key.pem" ||
            loaded.entries[2].distro != L"Ubuntu" ||
            loaded.entries[4].enabled != false ||
            loaded.rules[0].name != L"清理旧日志" ||
            loaded.rules[0].days != 7 ||
            loaded.rules[0].minBytes != 100) {
            return Fail("Roundtrip field mismatch");
        }
    }

    // 3. Fail-closed validation on corrupted Load & invalid Save (without overwriting valid file)
    {
        ProtectionPolicy badSave;
        CustomRule badRule;
        badRule.name = L"Bad";
        badRule.root = L"C:\\";
        badRule.include = L"*.log";
        badSave.rules.push_back(badRule);
        if (badSave.Save(err)) {
            return Fail("Save accepted disallowed drive root rule");
        }

        ProtectionPolicy badEntry;
        badEntry.entries.push_back({ProtectKind::File, L"/home/u/no_distro.txt", L"", true});
        if (badEntry.Save(err)) {
            return Fail("Save accepted bare POSIX path without distro");
        }

        // Valid saved file must still load cleanly after rejected saves
        ProtectionPolicy intact;
        if (!intact.Load(err) || intact.rules.size() != 1) {
            return Fail("Failed Save corrupted existing valid policy file");
        }

        std::string origBytes;
        ReadAllBytesRaw(storeFile, origBytes);

        const std::vector<std::string> badPayloads = {
            "",
            "{bad",
            "{\"version\": 1, \"entries\": [], \"rules\": []} trailing",
            "{\"version\": 99, \"entries\": [], \"rules\": []}",
            "{\"entries\": [], \"rules\": []}",
            "{\"version\": 1, \"entries\": [], \"rules\": [], \"extra\": 1}",
            "{\"version\": 1, \"entries\": [{\"kind\": \"bogus\", \"path\": \"a\", \"distro\": \"\", \"enabled\": true}], \"rules\": []}",
            "{\"version\": 1, \"entries\": [{\"kind\": \"extension\", \"path\": \"a/b\", \"distro\": \"\", \"enabled\": true}], \"rules\": []}",
            std::string("\xFF\xFE\x00\x00", 4)
        };
        for (const auto& payload : badPayloads) {
            if (!WriteTestFileWithAge(storeFile, payload, 0)) {
                return Fail("Failed to write corrupted payload fixture");
            }
            ProtectionPolicy p = intact;
            if (p.Load(err) || p.rules.size() != 1) {
                return Fail("Corrupted policy payload did not fail closed or mutated existing state");
            }
        }
        WriteTestFileWithAge(storeFile, origBytes, 0);

        // Directory in place of policy file fails closed
        std::wstring dirStoreFile = JoinPath(sandbox, L"dir_as_file");
        CreateDirectoryW(ToLongPath(dirStoreFile).c_str(), nullptr);
        ScopedStorageOverride dirGuard(dirStoreFile);
        ProtectionPolicy dp;
        if (dp.Load(err) || dp.Save(err)) {
            return Fail("Directory as policy file did not fail closed");
        }
    }

    // 4. Built-in SysClean data protection (read-only checks)
    {
        std::wstring localAppData = GetKnownFolder(FOLDERID_LocalAppData);
        if (localAppData.empty()) localAppData = GetEnvVar(L"LOCALAPPDATA");
        if (!localAppData.empty()) {
            std::wstring scDir = JoinPath(localAppData, L"SysClean");
            ProtectionPolicy empty;
            if (!empty.Blocks(scDir, false) ||
                !empty.Blocks(JoinPath(scDir, L"policy.json"), false) ||
                !empty.Blocks(scDir, true) ||
                !empty.Blocks(localAppData, true)) {
                return Fail("SysClean data directory or ancestor tree was not protected");
            }
            CustomRule scRule;
            scRule.name = L"SC";
            scRule.root = scDir;
            scRule.include = L"*";
            if (empty.ValidateRule(scRule, err)) {
                return Fail("ValidateRule allowed SysClean data directory");
            }
            scRule.root = localAppData;
            if (empty.ValidateRule(scRule, err)) {
                return Fail("ValidateRule allowed parent of SysClean data directory");
            }
        }
    }

    // 5. Windows Blocks semantics: case-insensitive, normalization, ancestor tree, boundary, fail-closed
    {
        ProtectionPolicy p;
        p.entries.push_back({ProtectKind::File, protectedFile, L"", true});
        p.entries.push_back({ProtectKind::Directory, protectedDir, L"", true});
        p.entries.push_back({ProtectKind::Directory, JoinPath(sandbox, L"disabled_dir"), L"", false});

        std::wstring upperSlashes = protectedFile;
        std::replace(upperSlashes.begin(), upperSlashes.end(), L'\\', L'/');
        std::transform(upperSlashes.begin(), upperSlashes.end(), upperSlashes.begin(),
                       [](wchar_t c) { return static_cast<wchar_t>(towupper(c)); });

        if (!p.Blocks(upperSlashes, false)) return Fail("Case-insensitive forward-slash Windows file not blocked");
        if (!p.Blocks(L"\\\\?\\" + protectedFile, false)) return Fail("Extended-length Windows path not blocked");
        if (!p.Blocks(protectedFile + L".", false)) return Fail("Trailing-dot Windows path not blocked");
        if (!p.Blocks(JoinPath(previewRoot, L"sub\\..\\protected_old.tmp"), false)) return Fail("Dot-dot Windows path not blocked");
        if (p.Blocks(previewRoot, false)) return Fail("Ancestor dir without tree=true should not be blocked");
        if (!p.Blocks(previewRoot, true)) return Fail("Ancestor dir with tree=true containing protected file was not blocked");
        if (!p.Blocks(JoinPath(protectedDir, L"child.txt"), false)) return Fail("Descendant of protected dir not blocked");
        if (p.Blocks(protectedDir + L"2\\other.txt", false)) return Fail("Prefix collision falsely blocked sibling directory");
        if (p.Blocks(JoinPath(sandbox, L"disabled_dir\\a.txt"), false)) return Fail("Disabled entry should not block");
        if (!p.Blocks(L"", false)) return Fail("Empty path did not fail closed");
        if (!p.Blocks(protectedFile + L":ads", false)) return Fail("ADS path did not fail closed");
        if (!p.Blocks(L"/home/alice/no_distro", false, L"")) return Fail("Bare POSIX path without distro did not fail closed");
    }

    // 6. WSL Blocks semantics: case-sensitive path, distro-qualified, conservative extension tree
    {
        ProtectionPolicy p;
        p.entries.push_back({ProtectKind::File, L"/home/Alice/Key.pem", L"Ubuntu", true});
        p.entries.push_back({ProtectKind::Directory, L"/srv/Data", L"Debian", true});
        p.entries.push_back({ProtectKind::Extension, L".db", L"Ubuntu", true});

        if (!p.Blocks(L"/home/Alice/Key.pem", false, L"Ubuntu")) return Fail("WSL exact match not blocked");
        if (!p.Blocks(L"/home/Alice/Key.pem", false, L"ubuntu")) return Fail("WSL distro case-insensitive match failed");
        if (!p.Blocks(L"\\\\wsl$\\Ubuntu\\home\\Alice\\Key.pem", false)) return Fail("WSL $ UNC path not blocked");
        if (!p.Blocks(L"\\\\wsl.localhost\\Ubuntu\\home\\Alice\\Key.pem", false)) return Fail("WSL localhost UNC path not blocked");
        if (p.Blocks(L"/home/alice/Key.pem", false, L"Ubuntu")) return Fail("WSL POSIX path should be case-sensitive");
        if (p.Blocks(L"/home/Alice/key.pem", false, L"Ubuntu")) return Fail("WSL POSIX filename should be case-sensitive");
        if (p.Blocks(L"/home/Alice/Key.pem", false, L"Debian")) return Fail("WSL other distro should not be blocked");
        if (p.Blocks(L"/home/Alice", false, L"Ubuntu")) return Fail("WSL ancestor without tree=true should not be blocked");
        if (!p.Blocks(L"/home/Alice", true, L"Ubuntu")) return Fail("WSL ancestor with tree=true not blocked");
        if (!p.Blocks(L"/srv/Data/sub/file", false, L"Debian")) return Fail("WSL protected dir descendant not blocked");
        if (!p.Blocks(L"/tmp/anydir", true, L"Ubuntu")) return Fail("WSL tree with applicable distro extension rule not conservatively blocked");
        if (p.Blocks(L"/tmp/anydir", true, L"Debian")) return Fail("WSL tree should not be blocked by another distro's extension rule");

        p.entries.push_back({ProtectKind::Extension, L".kdbx", L"", true});
        if (!p.Blocks(L"/tmp/anydir", true, L"Debian")) return Fail("WSL tree not conservatively blocked by global extension rule");
        if (!p.Blocks(L"/home/u/vault.kdbx", false, L"Debian")) return Fail("WSL file matching global extension not blocked");
    }

    // 7. Windows Extension traversal + junction fail-closed
    {
        std::wstring cleanTmp = JoinPath(extCleanDir, L"a.tmp");
        std::wstring dirtySecret = JoinPath(extDirtyNested, L"secret.kdbx");
        WriteTestFileWithAge(cleanTmp, "ok", 0);
        WriteTestFileWithAge(dirtySecret, "secret", 0);

        ProtectionPolicy p;
        p.entries.push_back({ProtectKind::Extension, L".kdbx", L"", true});

        if (p.Blocks(extCleanDir, true)) return Fail("Clean Windows dir falsely blocked by extension rule");
        if (p.Blocks(extDirtyDir, false)) return Fail("Windows dir without tree=true should not be blocked by descendant extension");
        if (!p.Blocks(extDirtyDir, true)) return Fail("Windows dir with nested protected extension not blocked");
        if (!p.Blocks(dirtySecret, false)) return Fail("Windows file with protected extension not blocked");

        std::wstring extJunc = JoinPath(extJuncHost, L"junc_link");
        if (CreateTestJunction(extJunc, extCleanDir)) {
            guard.junctions.push_back(extJunc);
            if (!p.Blocks(extJunc, true)) return Fail("Junction root did not fail closed on extension check");
            if (!p.Blocks(extJuncHost, true)) return Fail("Tree containing junction did not fail closed on extension check");
        }
    }

    // 8. ValidateRule disallow matrix
    {
        ProtectionPolicy p;
        auto checkDisallowed = [&](const std::wstring& name, const std::wstring& root,
                                   const std::wstring& inc, int days) -> bool {
            CustomRule r{name, root, inc, L"", days, 0, true, true};
            return !p.ValidateRule(r, err);
        };

        if (!checkDisallowed(L"R", L"C:\\", L"*", 1)) return Fail("Drive root allowed");
        if (!checkDisallowed(L"R", GetWindowsDir(), L"*", 1)) return Fail("Windows root allowed");
        if (!checkDisallowed(L"R", JoinPath(GetWindowsDir(), L"System32"), L"*", 1)) return Fail("System32 allowed");
        if (!checkDisallowed(L"R", L"\\\\server\\share\\dir", L"*", 1)) return Fail("UNC root allowed");
        if (!checkDisallowed(L"R", L"\\\\wsl$\\Ubuntu\\tmp", L"*", 1)) return Fail("WSL root allowed");
        if (!checkDisallowed(L"R", L"relative\\dir", L"*", 1)) return Fail("Relative root allowed");
        if (!checkDisallowed(L"R", JoinPath(previewRoot, L"..\\outside"), L"*", 1)) return Fail("Dot-dot root allowed");
        if (!checkDisallowed(L"", previewRoot, L"*", 1)) return Fail("Empty rule name allowed");
        if (!checkDisallowed(L"R", previewRoot, L"", 1)) return Fail("Empty include allowed");
        if (!checkDisallowed(L"R", previewRoot, L"sub/*.log", 1)) return Fail("Include with slash allowed");
        if (!checkDisallowed(L"R", previewRoot, L"*.log", -1)) return Fail("Negative days allowed");
        if (!checkDisallowed(L"R", previewRoot, L"*.log", kMaxRuleDays + 1)) return Fail("Excessive days allowed");

        std::wstring profile = GetKnownFolder(FOLDERID_Profile);
        if (!profile.empty() && !checkDisallowed(L"R", profile, L"*", 1)) return Fail("User profile root allowed");
        std::wstring docs = GetKnownFolder(FOLDERID_Documents);
        if (!docs.empty() && !checkDisallowed(L"R", docs, L"*", 1)) return Fail("Documents library root allowed");
        std::wstring dls = GetKnownFolder(FOLDERID_Downloads);
        if (!dls.empty() && !checkDisallowed(L"R", dls, L"*", 1)) return Fail("Downloads library root allowed");
    }

    // 9. Preview matching, age/size/include/exclude/recursive/protection/unselected/reparse/cancel
    {
        const int64_t tenDays = 10LL * 86400LL;
        std::string big(1024, 'L');
        std::string small(10, 's');

        std::wstring fOldBig = JoinPath(previewRoot, L"old_big.log");
        std::wstring fOldSmall = JoinPath(previewRoot, L"old_small.log");
        std::wstring fNewBig = JoinPath(previewRoot, L"new_big.log");
        std::wstring fKeep = JoinPath(previewRoot, L"keep_old.log");
        std::wstring fTxt = JoinPath(previewRoot, L"old_big.txt");
        std::wstring fDeep = JoinPath(previewSub, L"deep_old.tmp");
        std::wstring fOutside = JoinPath(outsideDir, L"outside_old.log");

        if (!WriteTestFileWithAge(fOldBig, big, tenDays) ||
            !WriteTestFileWithAge(fOldSmall, small, tenDays) ||
            !WriteTestFileWithAge(fNewBig, big, 0) ||
            !WriteTestFileWithAge(fKeep, big, tenDays) ||
            !WriteTestFileWithAge(fTxt, big, tenDays) ||
            !WriteTestFileWithAge(protectedFile, big, tenDays) ||
            !WriteTestFileWithAge(fDeep, big, tenDays) ||
            !WriteTestFileWithAge(fOutside, big, tenDays)) {
            return Fail("Failed to create preview fixture files");
        }

        std::wstring previewJunc = JoinPath(previewRoot, L"junc_out");
        bool hasJunc = CreateTestJunction(previewJunc, outsideDir);
        if (hasJunc) {
            guard.junctions.push_back(previewJunc);
        }

        ProtectionPolicy p;
        p.entries.push_back({ProtectKind::File, protectedFile, L"", true});

        CustomRule r;
        r.name = L"Logs";
        r.root = previewRoot;
        r.include = L"*.log;*.tmp";
        r.exclude = L"keep_*";
        r.days = 7;
        r.minBytes = 100;
        r.recursive = true;
        r.enabled = true;

        std::atomic<bool> cancel{false};
        auto items = p.Preview(r, cancel, err);
        if (!err.empty()) return Fail("Preview failed unexpectedly: " + WideToUtf8(err));
        if (items.size() != 2 || !ContainsItemPath(items, fOldBig) || !ContainsItemPath(items, fDeep)) {
            return Fail("Preview recursive match set mismatch");
        }
        if (ContainsItemPath(items, protectedFile) || ContainsItemPath(items, fOutside)) {
            return Fail("Preview leaked protected file or traversed junction");
        }
        for (const auto& it : items) {
            if (it.selected || it.actionKind != ItemActionKind::RemoveFile) {
                return Fail("Preview items must default unselected and be RemoveFile");
            }
        }

        // Non-recursive
        r.recursive = false;
        auto flatItems = p.Preview(r, cancel, err);
        if (flatItems.size() != 1 || !ContainsItemPath(flatItems, fOldBig)) {
            return Fail("Preview non-recursive match set mismatch");
        }

        // Direct junction root rejected
        if (hasJunc) {
            CustomRule jRule = r;
            jRule.root = previewJunc;
            if (p.ValidateRule(jRule, err) || !p.Preview(jRule, cancel, err).empty()) {
                return Fail("Preview/ValidateRule allowed junction root");
            }
        }

        // Cancel respected
        std::atomic<bool> cancelTrue{true};
        auto cancelled = p.Preview(r, cancelTrue, err);
        if (!cancelled.empty()) return Fail("Preview ignored pre-set cancel flag");
    }

    return true;
}

} // namespace sysclean
