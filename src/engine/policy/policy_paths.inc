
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

