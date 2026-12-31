constexpr uint64_t kSecondsPerDay = 86400ULL;
constexpr size_t kDefaultMeasureMaxFiles = 30000;
constexpr int kDefaultMeasureMaxDepth = 10;
constexpr size_t kMaxOldLogFilesPerRoot = 1500;
constexpr int kMaxOldLogDepth = 5;

struct WinResolvedRoots {
    std::wstring userProfile;
    std::wstring localAppData;
    std::wstring roamingAppData;
};

WinResolvedRoots ResolveWinRoots(
    const std::wstring& overrideProfile,
    const std::wstring& overrideLocal,
    const std::wstring& overrideRoaming) {
    WinResolvedRoots r;
    r.userProfile = overrideProfile.empty() ? GetKnownFolder(FOLDERID_Profile) : TrimTrailingSlash(NormalizeSlashes(overrideProfile));
    r.localAppData = overrideLocal.empty() ? GetKnownFolder(FOLDERID_LocalAppData) : TrimTrailingSlash(NormalizeSlashes(overrideLocal));
    r.roamingAppData = overrideRoaming.empty() ? GetKnownFolder(FOLDERID_RoamingAppData) : TrimTrailingSlash(NormalizeSlashes(overrideRoaming));
    return r;
}

std::vector<std::wstring> SplitSegments(const std::wstring& path, wchar_t sep) {
    std::vector<std::wstring> out;
    size_t start = 0;
    while (start <= path.size()) {
        size_t pos = path.find(sep, start);
        std::wstring seg = (pos == std::wstring::npos) ? path.substr(start) : path.substr(start, pos - start);
        if (!seg.empty()) out.push_back(std::move(seg));
        if (pos == std::wstring::npos) break;
        start = pos + 1;
    }
    return out;
}

std::vector<std::string> SplitLinesUtf8(const std::string& text) {
    std::vector<std::string> lines;
    size_t start = 0;
    while (start <= text.size()) {
        size_t nl = text.find('\n', start);
        std::string line = (nl == std::string::npos) ? text.substr(start) : text.substr(start, nl - start);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(std::move(line));
        if (nl == std::string::npos) break;
        start = nl + 1;
    }
    return lines;
}

uint64_t ParseUint64Strict(const std::string& s) {
    if (s.empty()) return 0;
    char* end = nullptr;
    unsigned long long v = std::strtoull(s.c_str(), &end, 10);
    return (end && end != s.c_str()) ? static_cast<uint64_t>(v) : 0;
}

uint64_t ParseDockerSizeBytes(const std::string& raw) {
    std::string s = raw;
    size_t paren = s.find('(');
    if (paren != std::string::npos) s.resize(paren);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.pop_back();
    size_t i = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
    s = s.substr(i);
    if (s.empty()) return 0;

    char* end = nullptr;
    double val = std::strtod(s.c_str(), &end);
    if (!end || end == s.c_str() || val <= 0.0 || !std::isfinite(val)) return 0;
    std::string unit = end;
    while (!unit.empty() && (unit.front() == ' ' || unit.front() == '\t')) unit.erase(unit.begin());
    std::transform(unit.begin(), unit.end(), unit.begin(), [](unsigned char c) {
        return static_cast<char>(c >= 'A' && c <= 'Z' ? (c - 'A' + 'a') : c);
    });
    if (unit == "tb" || unit == "tib") return static_cast<uint64_t>(val * 1024.0 * 1024.0 * 1024.0 * 1024.0);
    if (unit == "gb" || unit == "gib") return static_cast<uint64_t>(val * 1024.0 * 1024.0 * 1024.0);
    if (unit == "mb" || unit == "mib") return static_cast<uint64_t>(val * 1024.0 * 1024.0);
    if (unit == "kb" || unit == "kib") return static_cast<uint64_t>(val * 1024.0);
    return static_cast<uint64_t>(val);
}

bool IsSafeSingleSegment(std::wstring_view seg) {
    if (seg.empty() || seg.size() > 128) return false;
    if (seg == L"." || seg == L"..") return false;
    for (wchar_t c : seg) {
        if (c < 0x20 || c == L'/' || c == L'\\' || c == L':' || c == L'*' ||
            c == L'?' || c == L'"' || c == L'<' || c == L'>' || c == L'|') {
            return false;
        }
    }
    return true;
}

bool IsSafeLinuxUserSegment(std::wstring_view seg) {
    if (seg.empty() || seg.size() > 64) return false;
    if (seg == L"." || seg == L"..") return false;
    for (wchar_t c : seg) {
        bool ok = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
                  (c >= L'0' && c <= L'9') || c == L'.' || c == L'_' || c == L'-';
        if (!ok) return false;
    }
    return true;
}

bool HasDotDotSegment(const std::wstring& path, wchar_t sep) {
    for (const auto& seg : SplitSegments(path, sep)) {
        if (seg == L"..") return true;
    }
    return false;
}

bool HasReparsePointOnSelfOrAncestor(const std::wstring& path) {
    if (path.empty()) return true;
    std::wstring cur = TrimTrailingSlash(NormalizeSlashes(path));
    if (StartsWithI(cur, L"\\\\?\\")) {
        cur = cur.substr(4);
    }
    for (;;) {
        if (cur.empty()) return false;
        DWORD attrs = GetFileAttributesW(ToLongPath(cur).c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            return true;
        }
        if (IsReparsePoint(attrs)) {
            return true;
        }
        if (cur.size() <= 3 && iswalpha(cur[0]) && cur[1] == L':') {
            break;
        }
        std::wstring parent = GetParentDir(cur);
        if (parent.empty() || parent.size() >= cur.size()) {
            break;
        }
        cur = std::move(parent);
    }
    return false;
}

bool IsExactWinChildPath(const std::wstring& candidate, const std::wstring& root, std::wstring_view relSuffix) {
    if (root.empty() || relSuffix.empty()) return false;
    std::wstring expected = CanonicalKey(JoinPath(root, std::wstring(relSuffix)));
    return CanonicalKey(candidate) == expected;
}

bool IsStrictWinDescendant(const std::wstring& candidate, const std::wstring& root, std::wstring_view relLogDir) {
    if (root.empty() || relLogDir.empty()) return false;
    std::wstring base = CanonicalKey(JoinPath(root, std::wstring(relLogDir)));
    std::wstring key = CanonicalKey(candidate);
    if (key.size() <= base.size() + 1) return false;
    return key.compare(0, base.size(), base) == 0 && key[base.size()] == L'\\';
}

bool MatchJetBrainsWinPath(
    const std::wstring& candidate,
    const std::wstring& localAppData,
    bool isOldLog) {
    if (localAppData.empty()) return false;
    std::wstring base = CanonicalKey(JoinPath(localAppData, L"JetBrains"));
    std::wstring key = CanonicalKey(candidate);
    if (key.size() <= base.size() + 1) return false;
    if (key.compare(0, base.size(), base) != 0 || key[base.size()] != L'\\') return false;
    auto segs = SplitSegments(key.substr(base.size() + 1), L'\\');
    if (segs.size() < 2 || !IsSafeSingleSegment(segs[0])) return false;
    if (!isOldLog) {
        if (segs.size() != 2) return false;
        return segs[1] == L"caches" || segs[1] == L"tmp" || segs[1] == L"httpfilesystem";
    }
    return segs.size() >= 3 && segs[1] == L"log";
}

struct WinCacheRule {
    DevToolId tool;
    enum class Base { Profile, Local, Roaming } base;
    const wchar_t* relPath;
    const wchar_t* detail;
};

struct WinLogRule {
    DevToolId tool;
    enum class Base { Profile, Local, Roaming } base;
    const wchar_t* relPath;
    const wchar_t* extFilter; // empty = any regular file, e.g. L".log"
    const wchar_t* detail;
};

constexpr WinCacheRule kWinCacheRules[] = {
    {DevToolId::Agy, WinCacheRule::Base::Profile, L".gemini\\antigravity-cli\\cache", L"agy 市场与下载缓存"},
    {DevToolId::Codex, WinCacheRule::Base::Profile, L".codex\\cache", L"Codex 可重建缓存（保留历史/会话/配置）"},
    {DevToolId::Codex, WinCacheRule::Base::Profile, L".codex\\tmp", L"Codex 临时缓存目录"},

    {DevToolId::Agy, WinCacheRule::Base::Profile, L".agy\\cache", L"agy 可重建缓存（保留会话/配置）"},
    {DevToolId::Agy, WinCacheRule::Base::Profile, L".agy\\tmp", L"agy 临时缓存目录"},
    {DevToolId::Agy, WinCacheRule::Base::Local, L"agy\\Cache", L"agy 本地缓存"},
    {DevToolId::Agy, WinCacheRule::Base::Roaming, L"agy\\Cache", L"agy 应用缓存"},
    {DevToolId::Agy, WinCacheRule::Base::Roaming, L"agy\\Code Cache", L"agy 代码缓存"},
    {DevToolId::Agy, WinCacheRule::Base::Roaming, L"agy\\GPUCache", L"agy GPU 缓存"},

    {DevToolId::ClaudeCode, WinCacheRule::Base::Profile, L".claude\\cache", L"Claude Code 可重建缓存（保留聊天/会话/配置）"},
    {DevToolId::ClaudeCode, WinCacheRule::Base::Profile, L".cache\\claude", L"Claude 缓存目录"},
    {DevToolId::ClaudeCode, WinCacheRule::Base::Profile, L".cache\\claude-cli-nodejs", L"Claude Code CLI 缓存"},
    {DevToolId::ClaudeCode, WinCacheRule::Base::Local, L"claude-cli-nodejs\\Cache", L"Claude Code Node 缓存"},
    {DevToolId::ClaudeCode, WinCacheRule::Base::Local, L"AnthropicClaude\\Cache", L"Claude 本地缓存"},
    {DevToolId::ClaudeCode, WinCacheRule::Base::Roaming, L"Claude\\Cache", L"Claude 应用缓存"},
    {DevToolId::ClaudeCode, WinCacheRule::Base::Roaming, L"Claude\\Code Cache", L"Claude 代码缓存"},
    {DevToolId::ClaudeCode, WinCacheRule::Base::Roaming, L"Claude\\GPUCache", L"Claude GPU 缓存"},

    {DevToolId::Cursor, WinCacheRule::Base::Profile, L".cursor\\cache", L"Cursor 可重建缓存"},
    {DevToolId::Cursor, WinCacheRule::Base::Roaming, L"Cursor\\Cache", L"Cursor 应用缓存"},
    {DevToolId::Cursor, WinCacheRule::Base::Roaming, L"Cursor\\CachedData", L"Cursor 编译字节码缓存"},
    {DevToolId::Cursor, WinCacheRule::Base::Roaming, L"Cursor\\CachedExtensionVSIXs", L"Cursor 扩展安装包缓存"},
    {DevToolId::Cursor, WinCacheRule::Base::Roaming, L"Cursor\\Code Cache", L"Cursor 代码缓存"},
    {DevToolId::Cursor, WinCacheRule::Base::Roaming, L"Cursor\\GPUCache", L"Cursor GPU 缓存"},
    {DevToolId::Cursor, WinCacheRule::Base::Roaming, L"Cursor\\Crashpad\\reports", L"Cursor 崩溃报告缓存"},

    {DevToolId::Antigravity, WinCacheRule::Base::Profile, L".antigravity\\cache", L"Antigravity 可重建缓存"},
    {DevToolId::Antigravity, WinCacheRule::Base::Roaming, L"Antigravity\\Cache", L"Antigravity 应用缓存"},
    {DevToolId::Antigravity, WinCacheRule::Base::Roaming, L"Antigravity\\CachedData", L"Antigravity 编译字节码缓存"},
    {DevToolId::Antigravity, WinCacheRule::Base::Roaming, L"Antigravity\\CachedExtensionVSIXs", L"Antigravity 扩展包缓存"},
    {DevToolId::Antigravity, WinCacheRule::Base::Roaming, L"Antigravity\\Code Cache", L"Antigravity 代码缓存"},
    {DevToolId::Antigravity, WinCacheRule::Base::Roaming, L"Antigravity\\GPUCache", L"Antigravity GPU 缓存"},
    {DevToolId::Antigravity, WinCacheRule::Base::Roaming, L"Antigravity\\Crashpad\\reports", L"Antigravity 崩溃报告缓存"},

    {DevToolId::VsCode, WinCacheRule::Base::Roaming, L"Code\\Cache", L"VS Code 应用缓存"},
    {DevToolId::VsCode, WinCacheRule::Base::Roaming, L"Code\\CachedData", L"VS Code 编译字节码缓存"},
    {DevToolId::VsCode, WinCacheRule::Base::Roaming, L"Code\\CachedExtensionVSIXs", L"VS Code 扩展安装包缓存"},
    {DevToolId::VsCode, WinCacheRule::Base::Roaming, L"Code\\Code Cache", L"VS Code 代码缓存"},
    {DevToolId::VsCode, WinCacheRule::Base::Roaming, L"Code\\GPUCache", L"VS Code GPU 缓存"},
    {DevToolId::VsCode, WinCacheRule::Base::Roaming, L"Code\\Crashpad\\reports", L"VS Code 崩溃报告缓存"},

    {DevToolId::Pip, WinCacheRule::Base::Local, L"pip\\Cache", L"pip 下载与 wheel 缓存"},
    {DevToolId::Uv, WinCacheRule::Base::Local, L"uv\\cache", L"uv 包下载与构建缓存"},

    {DevToolId::Conda, WinCacheRule::Base::Local, L"conda\\conda\\cache", L"Conda 索引缓存（不触碰 envs）"},
    {DevToolId::Conda, WinCacheRule::Base::Local, L"conda\\pkgs\\cache", L"Conda repodata 缓存（不触碰硬链接包）"},
    {DevToolId::Conda, WinCacheRule::Base::Profile, L".conda\\pkgs\\cache", L"Conda 用户 repodata 缓存（不触碰硬链接包）"},

    {DevToolId::Npm, WinCacheRule::Base::Local, L"npm-cache\\_cacache", L"npm HTTP 内容缓存"},
    {DevToolId::Npm, WinCacheRule::Base::Roaming, L"npm-cache\\_cacache", L"npm (Roaming) HTTP 缓存"},

    {DevToolId::Pnpm, WinCacheRule::Base::Local, L"pnpm-cache", L"pnpm 元数据与下载缓存（保留 store）"},
    {DevToolId::Pnpm, WinCacheRule::Base::Local, L"pnpm\\cache", L"pnpm 缓存目录（保留 store）"},

    {DevToolId::Yarn, WinCacheRule::Base::Local, L"Yarn\\Cache", L"Yarn 包下载缓存"},
    {DevToolId::Yarn, WinCacheRule::Base::Local, L"Yarn\\Berry\\cache", L"Yarn Berry 包缓存"},

    {DevToolId::Cargo, WinCacheRule::Base::Profile, L".cargo\\registry\\cache", L"Cargo .crate 压缩包缓存（保留配置/密钥）"},

    {DevToolId::Go, WinCacheRule::Base::Local, L"go-build", L"Go 编译构建缓存"},
    {DevToolId::Go, WinCacheRule::Base::Profile, L"go\\pkg\\mod\\cache\\download", L"Go 模块下载缓存"},

    {DevToolId::Gradle, WinCacheRule::Base::Profile, L".gradle\\caches", L"Gradle 构建与依赖缓存"},
    {DevToolId::Gradle, WinCacheRule::Base::Profile, L".gradle\\.tmp", L"Gradle 临时文件缓存"},

    {DevToolId::Maven, WinCacheRule::Base::Profile, L".m2\\cache", L"Maven 可重建缓存（本地 repository 仅报告）"},

    {DevToolId::Docker, WinCacheRule::Base::Roaming, L"Docker Desktop\\Cache", L"Docker Desktop UI 缓存（不触碰卷/镜像）"},
    {DevToolId::Docker, WinCacheRule::Base::Roaming, L"Docker Desktop\\Code Cache", L"Docker Desktop 代码缓存"},
    {DevToolId::Docker, WinCacheRule::Base::Roaming, L"Docker Desktop\\GPUCache", L"Docker Desktop GPU 缓存"},
    {DevToolId::Docker, WinCacheRule::Base::Roaming, L"Docker Desktop\\Crashpad\\reports", L"Docker Desktop 崩溃报告缓存"},
};

constexpr WinLogRule kWinLogRules[] = {
    {DevToolId::Codex, WinLogRule::Base::Profile, L".codex\\log", L"", L"Codex 超过 30 天的旧日志"},
    {DevToolId::Codex, WinLogRule::Base::Profile, L".codex\\logs", L"", L"Codex 超过 30 天的旧日志"},
    {DevToolId::Agy, WinLogRule::Base::Profile, L".agy\\logs", L"", L"agy 超过 30 天的旧日志"},
    {DevToolId::Agy, WinLogRule::Base::Roaming, L"agy\\logs", L"", L"agy 应用超过 30 天的旧日志"},
    {DevToolId::ClaudeCode, WinLogRule::Base::Profile, L".claude\\logs", L"", L"Claude Code 超过 30 天的旧日志"},
    {DevToolId::ClaudeCode, WinLogRule::Base::Roaming, L"Claude\\logs", L"", L"Claude 桌面端超过 30 天的旧日志"},
    {DevToolId::Cursor, WinLogRule::Base::Profile, L".cursor\\logs", L"", L"Cursor 超过 30 天的旧日志"},
    {DevToolId::Cursor, WinLogRule::Base::Roaming, L"Cursor\\logs", L"", L"Cursor 应用超过 30 天的旧日志"},
    {DevToolId::Antigravity, WinLogRule::Base::Profile, L".antigravity\\logs", L"", L"Antigravity 超过 30 天的旧日志"},
    {DevToolId::Antigravity, WinLogRule::Base::Profile, L".gemini\\antigravity\\logs", L"", L"Antigravity 运行超过 30 天的旧日志"},
    {DevToolId::Antigravity, WinLogRule::Base::Profile, L".gemini\\antigravity-cli\\log", L"", L"Antigravity CLI 超过 30 天的旧日志"},
    {DevToolId::Antigravity, WinLogRule::Base::Profile, L".gemini\\antigravity-cli\\logs", L"", L"Antigravity CLI 超过 30 天的旧日志"},
    {DevToolId::Antigravity, WinLogRule::Base::Roaming, L"Antigravity\\logs", L"", L"Antigravity 应用超过 30 天的旧日志"},
    {DevToolId::VsCode, WinLogRule::Base::Roaming, L"Code\\logs", L"", L"VS Code 超过 30 天的旧日志"},
    {DevToolId::Npm, WinLogRule::Base::Local, L"npm-cache\\_logs", L"", L"npm 超过 30 天的旧日志"},
    {DevToolId::Npm, WinLogRule::Base::Roaming, L"npm-cache\\_logs", L"", L"npm (Roaming) 超过 30 天的旧日志"},
    {DevToolId::Gradle, WinLogRule::Base::Profile, L".gradle\\daemon", L".log", L"Gradle Daemon 超过 30 天的旧日志"},
    {DevToolId::Docker, WinLogRule::Base::Local, L"Docker\\log", L"", L"Docker Desktop 超过 30 天的旧日志"},
};

std::wstring SelectBase(const WinResolvedRoots& roots, WinCacheRule::Base base) {
    switch (base) {
        case WinCacheRule::Base::Profile: return roots.userProfile;
        case WinCacheRule::Base::Local: return roots.localAppData;
        case WinCacheRule::Base::Roaming: return roots.roamingAppData;
    }
    return {};
}

std::wstring SelectLogBase(const WinResolvedRoots& roots, WinLogRule::Base base) {
    switch (base) {
        case WinLogRule::Base::Profile: return roots.userProfile;
        case WinLogRule::Base::Local: return roots.localAppData;
        case WinLogRule::Base::Roaming: return roots.roamingAppData;
    }
    return {};
}

struct WslCacheSuffix {
    DevToolId tool;
    const wchar_t* suffix;
    const wchar_t* detail;
};

struct WslLogSuffix {
    DevToolId tool;
    const wchar_t* suffix;
    const wchar_t* detail;
};

constexpr WslCacheSuffix kWslCacheSuffixes[] = {
    {DevToolId::Agy, L"/.gemini/antigravity-cli/cache", L"agy WSL 市场与下载缓存"},
    {DevToolId::Codex, L"/.codex/cache", L"Codex WSL 缓存"},
    {DevToolId::Codex, L"/.codex/tmp", L"Codex WSL 临时缓存"},
    {DevToolId::Agy, L"/.agy/cache", L"agy WSL 缓存"},
    {DevToolId::Agy, L"/.agy/tmp", L"agy WSL 临时缓存"},
    {DevToolId::ClaudeCode, L"/.claude/cache", L"Claude Code WSL 缓存"},
    {DevToolId::ClaudeCode, L"/.cache/claude", L"Claude WSL 缓存目录"},
    {DevToolId::ClaudeCode, L"/.cache/claude-cli-nodejs", L"Claude Code CLI WSL 缓存"},
    {DevToolId::Cursor, L"/.cursor/cache", L"Cursor WSL 缓存"},
    {DevToolId::Antigravity, L"/.antigravity/cache", L"Antigravity WSL 缓存"},
    {DevToolId::VsCode, L"/.vscode-server/data/CachedExtensionVSIXs", L"VS Code Server 扩展安装包缓存"},
    {DevToolId::Pip, L"/.cache/pip", L"pip WSL 下载缓存"},
    {DevToolId::Uv, L"/.cache/uv", L"uv WSL 包缓存"},
    {DevToolId::Conda, L"/.cache/conda", L"Conda WSL 索引缓存"},
    {DevToolId::Conda, L"/.conda/pkgs/cache", L"Conda WSL repodata 缓存"},
    {DevToolId::Npm, L"/.npm/_cacache", L"npm WSL 包缓存"},
    {DevToolId::Pnpm, L"/.cache/pnpm", L"pnpm WSL 元数据缓存"},
    {DevToolId::Yarn, L"/.cache/yarn", L"Yarn WSL 包缓存"},
    {DevToolId::Yarn, L"/.yarn/berry/cache", L"Yarn Berry WSL 包缓存"},
    {DevToolId::Cargo, L"/.cargo/registry/cache", L"Cargo WSL .crate 缓存"},
    {DevToolId::Cargo, L"/.cache/cargo", L"Cargo WSL 缓存目录"},
    {DevToolId::Go, L"/.cache/go-build", L"Go WSL 编译缓存"},
    {DevToolId::Go, L"/go/pkg/mod/cache/download", L"Go WSL 模块下载缓存"},
    {DevToolId::Gradle, L"/.gradle/caches", L"Gradle WSL 构建缓存"},
    {DevToolId::Gradle, L"/.gradle/.tmp", L"Gradle WSL 临时缓存"},
    {DevToolId::Maven, L"/.m2/cache", L"Maven WSL 缓存（repository 仅报告）"},
};

constexpr WslLogSuffix kWslLogSuffixes[] = {
    {DevToolId::Codex, L"/.codex/log", L"Codex WSL 超过 30 天的旧日志"},
    {DevToolId::Codex, L"/.codex/logs", L"Codex WSL 超过 30 天的旧日志"},
    {DevToolId::Agy, L"/.agy/logs", L"agy WSL 超过 30 天的旧日志"},
    {DevToolId::ClaudeCode, L"/.claude/logs", L"Claude Code WSL 超过 30 天的旧日志"},
    {DevToolId::Cursor, L"/.cursor/logs", L"Cursor WSL 超过 30 天的旧日志"},
    {DevToolId::Cursor, L"/.cursor-server/data/logs", L"Cursor Server 超过 30 天的旧日志"},
    {DevToolId::Antigravity, L"/.antigravity/logs", L"Antigravity WSL 超过 30 天的旧日志"},
    {DevToolId::Antigravity, L"/.antigravity-server/data/logs", L"Antigravity Server 超过 30 天的旧日志"},
    {DevToolId::Antigravity, L"/.gemini/antigravity/logs", L"Antigravity 运行超过 30 天的旧日志"},
    {DevToolId::Antigravity, L"/.gemini/antigravity-cli/log", L"Antigravity CLI 超过 30 天的旧日志"},
    {DevToolId::Antigravity, L"/.gemini/antigravity-cli/logs", L"Antigravity CLI 超过 30 天的旧日志"},
    {DevToolId::VsCode, L"/.vscode-server/data/logs", L"VS Code Server 超过 30 天的旧日志"},
    {DevToolId::Npm, L"/.npm/_logs", L"npm WSL 超过 30 天的旧日志"},
    {DevToolId::Gradle, L"/.gradle/daemon", L"Gradle Daemon WSL 超过 30 天的旧日志"},
};

std::wstring MakeTargetId(DevScope scope, const std::wstring& distro, const std::wstring& path) {
    if (scope == DevScope::Wsl) {
        return L"wsl|" + ToLower(distro) + L"|" + path;
    }
    return L"win|" + CanonicalKey(path);
}

std::wstring MakeValidationToken(const std::wstring& distro, const std::wstring& path, DevItemKind kind) {
    return L"v1|" + ToLower(distro) + L"|" + std::to_wstring(static_cast<int>(kind)) + L"|" + path;
}

std::wstring ExtractWslHomeRelative(const std::wstring& posixPath) {
    if (StartsWithI(posixPath, L"/root/")) {
        return posixPath.substr(5); // keeps leading '/'
    }
    if (posixPath.rfind(L"/home/", 0) == 0) {
        size_t nextSlash = posixPath.find(L'/', 6);
        if (nextSlash == std::wstring::npos || nextSlash == 6) return {};
        std::wstring user = posixPath.substr(6, nextSlash - 6);
        if (!IsSafeLinuxUserSegment(user)) return {};
        return posixPath.substr(nextSlash); // keeps leading '/'
    }
    return {};
}

bool MatchJetBrainsWslRel(const std::wstring& rel, bool isOldLog) {
    const std::wstring prefix = L"/.cache/JetBrains/";
    if (rel.rfind(prefix, 0) != 0) return false;
    auto segs = SplitSegments(rel.substr(prefix.size()), L'/');
    if (segs.size() < 2 || !IsSafeSingleSegment(segs[0])) return false;
    if (!isOldLog) {
        if (segs.size() != 2) return false;
        return segs[1] == L"caches" || segs[1] == L"tmp" || segs[1] == L"httpFileSystem";
    }
    return segs.size() >= 3 && segs[1] == L"log";
}

bool DetectToolFromWslRel(const std::wstring& rel, bool isOldLog, DevToolId& outTool) {
    if (!isOldLog) {
        for (const auto& rule : kWslCacheSuffixes) {
            if (rel == rule.suffix) {
                outTool = rule.tool;
                return true;
            }
        }
        if (MatchJetBrainsWslRel(rel, false)) {
            outTool = DevToolId::JetBrains;
            return true;
        }
        return false;
    }
    for (const auto& rule : kWslLogSuffixes) {
        std::wstring pref = std::wstring(rule.suffix) + L"/";
        if (rel.rfind(pref, 0) == 0 && rel.size() > pref.size()) {
            outTool = rule.tool;
            return true;
        }
    }
    if (MatchJetBrainsWslRel(rel, true)) {
        outTool = DevToolId::JetBrains;
        return true;
    }
    return false;
}

bool IsPolicyBlocked(
    const ProtectionPolicy& policy,
    const std::wstring& path,
    bool isDirectory,
    const std::wstring& distro) {
    return policy.Blocks(path, isDirectory, distro);
}

void ApplyPolicyBlockState(const ProtectionPolicy& policy, DevTarget& target) {
    if (IsPolicyBlocked(policy, target.path, target.isDirectory, target.distro)) {
        target.blockedByPolicy = true;
        target.blockedReason = sysclean::i18n::Text(L"已被保护策略阻止");
        target.canClean = false;
        target.selected = false;
    }
}

