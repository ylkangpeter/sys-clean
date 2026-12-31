#include "ui/i18n.hpp"
#include "engine/development.hpp"
#include "engine/history.hpp"
#include "engine/win_utils.hpp"
#include "sysclean/engine.hpp"
#include "sysclean/wsl_manager.hpp"

#include <windows.h>
#include <knownfolders.h>
#include <objbase.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace sysclean {

using namespace util;

namespace {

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

struct GroupKey {
    DevToolId tool;
    DevScope scope;
    std::wstring distro;
    bool operator<(const GroupKey& o) const {
        if (scope != o.scope) return static_cast<int>(scope) < static_cast<int>(o.scope);
        if (distro != o.distro) return distro < o.distro;
        return static_cast<int>(tool) < static_cast<int>(o.tool);
    }
};

void AddTargetToGroupMap(
    std::map<GroupKey, DevToolGroup>& groupMap,
    std::unordered_set<std::wstring>& seenKeys,
    size_t& dedupedCount,
    DevTarget&& target) {
    std::wstring dedupeKey = MakeTargetId(target.scope, target.distro, target.path);
    if (!seenKeys.insert(dedupeKey).second) {
        ++dedupedCount;
        return;
    }
    target.id = dedupeKey;
    GroupKey gk{target.tool, target.scope, target.distro};
    auto& grp = groupMap[gk];
    if (grp.items.empty() && grp.title.empty()) {
        grp.tool = target.tool;
        grp.scope = target.scope;
        grp.distro = target.distro;
        std::wstring baseTitle = DevEnvironmentScanner::ToolDisplayName(target.tool);
        if (target.scope == DevScope::Wsl) {
            grp.title = baseTitle + L" (WSL: " + target.distro + L")";
            grp.subtitle = sysclean::i18n::Text(L"WSL 发行版开发缓存与旧日志（清理需显式确认）");
        } else if (target.scope == DevScope::Project) {
            grp.title = sysclean::i18n::Text(L"项目目录检查（仅报告）");
            grp.subtitle = sysclean::i18n::Text(L"依赖、构建产物、虚拟环境与模型文件仅报告，不自动删除");
        } else {
            grp.title = baseTitle;
            grp.subtitle = sysclean::i18n::Text(L"Windows 可重建缓存与 30 天以上旧日志（回收站模式）");
        }
    }
    grp.items.push_back(std::move(target));
}

bool ContainsModelFilesBounded(
    const std::wstring& dirPath,
    const std::atomic<bool>& cancelFlag) {
    std::deque<std::pair<std::wstring, int>> queue;
    queue.emplace_back(dirPath, 0);
    size_t visitedFiles = 0;
    size_t visitedDirs = 0;
    while (!queue.empty() && visitedDirs < 16 && visitedFiles < 200) {
        if (cancelFlag.load(std::memory_order_relaxed)) return false;
        auto [cur, depth] = queue.front();
        queue.pop_front();
        ++visitedDirs;

        std::wstring search = JoinPath(ToLongPath(cur), L"*");
        WIN32_FIND_DATAW wfd = {};
        FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, 0));
        if (!fg.valid()) continue;
        do {
            if (cancelFlag.load(std::memory_order_relaxed)) return false;
            const wchar_t* name = wfd.cFileName;
            if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) continue;
            if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes)) continue;
            if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (depth < 2) queue.emplace_back(JoinPath(cur, name), depth + 1);
            } else {
                ++visitedFiles;
                std::wstring ext = GetExtensionLower(name);
                if (ext == L".gguf" || ext == L".safetensors" || ext == L".ckpt" ||
                    ext == L".pt" || ext == L".pth" || ext == L".onnx" || ext == L".ggml") {
                    return true;
                }
                if (ext == L".bin" && CombineFileSize(wfd.nFileSizeHigh, wfd.nFileSizeLow) >= 64ULL * 1024 * 1024) {
                    return true;
                }
            }
        } while (FindNextFileW(fg, &wfd) && visitedFiles < 200);
    }
    return false;
}

bool ClassifyProjectSubdir(
    const std::wstring& dirName,
    const std::wstring& fullPath,
    const std::atomic<bool>& cancelFlag,
    DevItemKind& outKind,
    std::wstring& outDetail) {
    std::wstring low = ToLower(dirName);
    if (low == L"node_modules" || low == L".pnpm-store" || low == L"bower_components" ||
        low == L"pods" || low == L".pub-cache") {
        outKind = DevItemKind::ProjectDependencies;
        outDetail = sysclean::i18n::Text(L"项目依赖目录（仅报告，不自动删除）");
        return true;
    }
    if (low == L".venv" || low == L"venv" || low == L".conda" || low == L"conda-envs") {
        outKind = DevItemKind::VirtualEnv;
        outDetail = sysclean::i18n::Text(L"Python/Conda 虚拟环境（仅报告，不自动删除）");
        return true;
    }
    if (low == L"env") {
        if (PathExistsRaw(JoinPath(fullPath, L"pyvenv.cfg")) || PathExistsRaw(JoinPath(fullPath, L"conda-meta"))) {
            outKind = DevItemKind::VirtualEnv;
            outDetail = sysclean::i18n::Text(L"虚拟环境目录（仅报告，不自动删除）");
            return true;
        }
        return false;
    }
    if (low == L"dist" || low == L"build" || low == L"out" || low == L"target" ||
        low == L".next" || low == L".nuxt" || low == L".svelte-kit" || low == L".turbo" ||
        low == L".vite" || low == L"__pycache__" || low == L".pytest_cache" ||
        low == L".mypy_cache" || low == L".ruff_cache" || low == L".gradle" ||
        StartsWithI(low, L"cmake-build-")) {
        outKind = DevItemKind::BuildArtifacts;
        outDetail = sysclean::i18n::Text(L"项目构建/测试产物目录（仅报告，不自动删除）");
        return true;
    }
    if (low == L"models" || low == L"checkpoints" || low == L"weights") {
        if (ContainsModelFilesBounded(fullPath, cancelFlag)) {
            outKind = DevItemKind::ModelData;
            outDetail = sysclean::i18n::Text(L"模型权重目录（仅报告，严禁自动删除）");
            return true;
        }
    }
    return false;
}

void ScanOldLogsInDir(
    const std::wstring& rootDir,
    DevToolId tool,
    const wchar_t* extFilter,
    const std::wstring& detailPrefix,
    int minAgeDays,
    const ProtectionPolicy& policy,
    const std::atomic<bool>& cancelFlag,
    std::map<GroupKey, DevToolGroup>& groupMap,
    std::unordered_set<std::wstring>& seenKeys,
    size_t& dedupedCount,
    uint64_t& liveBytes) {
    if (rootDir.empty() || cancelFlag.load(std::memory_order_relaxed)) return;
    DWORD rootAttrs = GetFileAttributesW(ToLongPath(rootDir).c_str());
    if (rootAttrs == INVALID_FILE_ATTRIBUTES || IsReparsePoint(rootAttrs) ||
        IsCloudPlaceholder(rootAttrs) || !(rootAttrs & FILE_ATTRIBUTE_DIRECTORY) ||
        HasReparsePointOnSelfOrAncestor(rootDir)) {
        return;
    }

    const int64_t minAgeSec = static_cast<int64_t>(std::max(kDevOldLogDays, minAgeDays)) * static_cast<int64_t>(kSecondsPerDay);
    std::deque<std::pair<std::wstring, int>> queue;
    queue.emplace_back(rootDir, 0);
    size_t scannedFiles = 0;

    while (!queue.empty() && scannedFiles < kMaxOldLogFilesPerRoot) {
        if (cancelFlag.load(std::memory_order_relaxed)) break;
        auto [cur, depth] = queue.front();
        queue.pop_front();

        std::wstring search = JoinPath(ToLongPath(cur), L"*");
        WIN32_FIND_DATAW wfd = {};
        FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH));
        if (!fg.valid()) continue;

        do {
            if (cancelFlag.load(std::memory_order_relaxed)) break;
            const wchar_t* name = wfd.cFileName;
            if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) continue;
            if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes)) continue;

            std::wstring full = JoinPath(cur, name);
            if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (depth < kMaxOldLogDepth) queue.emplace_back(full, depth + 1);
                continue;
            }
            ++scannedFiles;
            if (extFilter && extFilter[0] != L'\0' && !EqualsI(GetExtensionLower(name), extFilter)) {
                continue;
            }
            if (!EndsWithI(name, L".log")) continue;
            if (AgeSeconds(wfd.ftLastWriteTime) < minAgeSec) continue;
            if (DevEnvironmentScanner::IsForbiddenDevPath(full, DevScope::Windows)) continue;

            uint64_t sz = CombineFileSize(wfd.nFileSizeHigh, wfd.nFileSizeLow);
            DevTarget t;
            t.tool = tool;
            t.toolName = DevEnvironmentScanner::ToolDisplayName(tool);
            t.scope = DevScope::Windows;
            t.kind = DevItemKind::OldLogFile;
            t.path = full;
            t.categoryLabel = DevEnvironmentScanner::KindDisplayName(t.kind);
            t.detail = detailPrefix + L" · " + FormatBytes(sz);
            t.sizeBytes = sz;
            t.fileCount = 1;
            t.lastModifiedUnix = FileTimeToUnixSeconds(wfd.ftLastWriteTime);
            t.isDirectory = false;
            t.isOldLog = true;
            t.minAgeDays = std::max(kDevOldLogDays, minAgeDays);
            t.reportOnly = false;
            t.canClean = true;
            t.scannedItem.path = t.path;
            t.scannedItem.sizeBytes = t.sizeBytes;
            t.scannedItem.lastModifiedUnix = t.lastModifiedUnix;
            if (!PopulateCleanItemIdentity(t.scannedItem,&cancelFlag)) continue;
            ApplyPolicyBlockState(policy, t);
            t.selected = t.canClean;
            if (t.canClean) liveBytes += t.sizeBytes;
            AddTargetToGroupMap(groupMap, seenKeys, dedupedCount, std::move(t));
        } while (FindNextFileW(fg, &wfd) && scannedFiles < kMaxOldLogFilesPerRoot);
    }
}

void AddWindowsCacheDir(
    const std::wstring& dirPath,
    DevToolId tool,
    const std::wstring& detail,
    const ProtectionPolicy& policy,
    const std::atomic<bool>& cancelFlag,
    std::map<GroupKey, DevToolGroup>& groupMap,
    std::unordered_set<std::wstring>& seenKeys,
    size_t& dedupedCount,
    uint64_t& liveBytes) {
    if (dirPath.empty() || cancelFlag.load(std::memory_order_relaxed)) return;
    DWORD attrs = GetFileAttributesW(ToLongPath(dirPath).c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || IsReparsePoint(attrs) ||
        IsCloudPlaceholder(attrs) || !(attrs & FILE_ATTRIBUTE_DIRECTORY) ||
        HasReparsePointOnSelfOrAncestor(dirPath)) {
        return;
    }
    if (DevEnvironmentScanner::IsForbiddenDevPath(dirPath, DevScope::Windows)) return;

    TreeStats st = MeasureDirectoryTree(dirPath, cancelFlag, kDefaultMeasureMaxDepth, kDefaultMeasureMaxFiles);
    if (st.totalBytes == 0 && st.fileCount == 0) return;

    DevTarget t;
    t.tool = tool;
    t.toolName = DevEnvironmentScanner::ToolDisplayName(tool);
    t.scope = DevScope::Windows;
    t.kind = DevItemKind::CacheDirectory;
    t.path = dirPath;
    t.categoryLabel = DevEnvironmentScanner::KindDisplayName(t.kind);
    t.detail = detail + L" · " + FormatCount(st.fileCount) + sysclean::i18n::Text(L" 个文件") + (st.hitLimit ? sysclean::i18n::Text(L"（达到统计上限）") : L"");
    t.sizeBytes = st.totalBytes;
    t.fileCount = st.fileCount;
    t.lastModifiedUnix = st.newestWriteUnix;
    t.isDirectory = true;
    t.isOldLog = false;
    t.reportOnly = false;
    t.scannedItem.path = t.path;
    t.scannedItem.actionKind = ItemActionKind::ClearDirectoryContents;
    t.scannedItem.sizeBytes = t.sizeBytes;
    t.scannedItem.lastModifiedUnix = t.lastModifiedUnix;
    t.canClean = !st.hitLimit && PopulateCleanItemIdentity(t.scannedItem,&cancelFlag);
    t.reportOnly = !t.canClean;
    ApplyPolicyBlockState(policy, t);
    t.selected = t.canClean;
    if (t.canClean) liveBytes += t.sizeBytes;
    AddTargetToGroupMap(groupMap, seenKeys, dedupedCount, std::move(t));
}

void AddWindowsReportDir(
    const std::wstring& dirPath,
    DevToolId tool,
    DevScope scope,
    DevItemKind kind,
    const std::wstring& detail,
    const std::atomic<bool>& cancelFlag,
    std::map<GroupKey, DevToolGroup>& groupMap,
    std::unordered_set<std::wstring>& seenKeys,
    size_t& dedupedCount) {
    if (dirPath.empty() || cancelFlag.load(std::memory_order_relaxed)) return;
    DWORD attrs = GetFileAttributesW(ToLongPath(dirPath).c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || IsReparsePoint(attrs) ||
        IsCloudPlaceholder(attrs) || !(attrs & FILE_ATTRIBUTE_DIRECTORY) ||
        HasReparsePointOnSelfOrAncestor(dirPath)) {
        return;
    }

    TreeStats st = MeasureDirectoryTree(dirPath, cancelFlag, kDefaultMeasureMaxDepth, kDefaultMeasureMaxFiles);
    if (st.totalBytes == 0 && st.fileCount == 0) return;

    DevTarget t;
    t.tool = tool;
    t.toolName = DevEnvironmentScanner::ToolDisplayName(tool);
    t.scope = scope;
    t.kind = kind;
    t.path = dirPath;
    t.categoryLabel = DevEnvironmentScanner::KindDisplayName(kind);
    t.detail = detail + L" · " + FormatCount(st.fileCount) + sysclean::i18n::Text(L" 个文件") + (st.hitLimit ? sysclean::i18n::Text(L"（达到统计上限）") : L"");
    t.sizeBytes = st.totalBytes;
    t.fileCount = st.fileCount;
    t.lastModifiedUnix = st.newestWriteUnix;
    t.isDirectory = true;
    t.reportOnly = true;
    t.canClean = false;
    t.selected = false;
    AddTargetToGroupMap(groupMap, seenKeys, dedupedCount, std::move(t));
}

std::string BuildWslScanScript(int minAgeDays, bool includeDockerReport) {
    int mtimeArg = std::max(kDevOldLogDays, minAgeDays) - 1;
    std::ostringstream s;
    s << "for home in /root /home/*; do\n"
      << "  [ -d \"$home\" ] && [ ! -L \"$home\" ] || continue\n"
      << "  hcanon=$(readlink -f -- \"$home\" 2>/dev/null || true)\n"
      << "  [ \"$hcanon\" = \"$home\" ] || continue\n"
      << "  hdev=$(stat -c %d -- \"$home\" 2>/dev/null || echo '')\n"
      << "  [ -n \"$hdev\" ] || continue\n"
      << "  check_cache() {\n"
      << "    p=\"$1\"\n"
      << "    [ -d \"$p\" ] && [ ! -L \"$p\" ] || return 0\n"
      << "    cp=$(readlink -f -- \"$p\" 2>/dev/null || true)\n"
      << "    [ \"$cp\" = \"$p\" ] || return 0\n"
      << "    pd=$(stat -c %d -- \"$p\" 2>/dev/null || echo '')\n"
      << "    [ \"$pd\" = \"$hdev\" ] || return 0\n"
      << "    sz=$(du -P -x -sb -- \"$p\" 2>/dev/null | cut -f1)\n"
      << "    [ \"${sz:-0}\" -gt 0 ] && printf 'CACHE\\t%s\\t%s\\n' \"$sz\" \"$p\"\n"
      << "  }\n"
      << "  check_logs() {\n"
      << "    d=\"$1\"; ext=\"$2\"\n"
      << "    [ -d \"$d\" ] && [ ! -L \"$d\" ] || return 0\n"
      << "    cd=$(readlink -f -- \"$d\" 2>/dev/null || true)\n"
      << "    [ \"$cd\" = \"$d\" ] || return 0\n"
      << "    dd=$(stat -c %d -- \"$d\" 2>/dev/null || echo '')\n"
      << "    [ \"$dd\" = \"$hdev\" ] || return 0\n"
      << "    if [ -n \"$ext\" ]; then\n"
      << "      find -P \"$d\" -xdev -maxdepth 5 -type f -name \"$ext\" -mtime +" << mtimeArg << " -printf 'OLDLOG\\t%s\\t%T@\\t%p\\n' 2>/dev/null | head -n 500\n"
      << "    else\n"
      << "      find -P \"$d\" -xdev -maxdepth 5 -type f -mtime +" << mtimeArg << " -printf 'OLDLOG\\t%s\\t%T@\\t%p\\n' 2>/dev/null | head -n 500\n"
      << "    fi\n"
      << "  }\n";
    for (const auto& rule : kWslCacheSuffixes) {
        s << "  check_cache \"$home" << WideToUtf8(rule.suffix) << "\"\n";
    }
    s << "  if [ -d \"$home/.cache/JetBrains\" ] && [ ! -L \"$home/.cache/JetBrains\" ]; then\n"
      << "    for ide in \"$home/.cache/JetBrains\"/*; do\n"
      << "      [ -d \"$ide\" ] && [ ! -L \"$ide\" ] || continue\n"
      << "      check_cache \"$ide/caches\"\n"
      << "      check_cache \"$ide/tmp\"\n"
      << "      check_cache \"$ide/httpFileSystem\"\n"
      << "      check_logs \"$ide/log\" '*.log'\n"
      << "    done\n"
      << "  fi\n";
    for (const auto& rule : kWslLogSuffixes) {
        const char* ext = "*.log";
        s << "  check_logs \"$home" << WideToUtf8(rule.suffix) << "\" '" << ext << "'\n";
    }
    s << "  if [ -d \"$home/.m2/repository\" ] && [ ! -L \"$home/.m2/repository\" ]; then\n"
      << "    sz=$(du -P -x -sb -- \"$home/.m2/repository\" 2>/dev/null | cut -f1)\n"
      << "    [ \"${sz:-0}\" -gt 0 ] && printf 'REPORT_REPO\\t%s\\t%s\\n' \"$sz\" \"$home/.m2/repository\"\n"
      << "  fi\n"
      << "done\n";
    if (includeDockerReport) {
        s << "if command -v docker >/dev/null 2>&1; then\n"
          << "  docker system df --format 'DOCKER\\t{{.Type}}\\t{{.Reclaimable}}' 2>/dev/null || true\n"
          << "fi\n";
    }
    return s.str();
}

std::string BuildWslCleanScript(const DevTarget& target, int minAgeDays) {
    std::string u8Path = WideToUtf8(target.path);
    std::string homePath;
    if (u8Path.rfind("/root/", 0) == 0) {
        homePath = "/root";
    } else if (u8Path.rfind("/home/", 0) == 0) {
        size_t nextSlash = u8Path.find('/', 6);
        if (nextSlash != std::string::npos && nextSlash > 6) {
            homePath = u8Path.substr(0, nextSlash);
        }
    }
    if (homePath.empty()) {
        return "exit 2";
    }
    std::string qPath = DevEnvironmentScanner::EscapePosixSingleQuote(u8Path);
    std::string qHome = DevEnvironmentScanner::EscapePosixSingleQuote(homePath);
    // A mounted Windows drive under a cache path must never be treated as Linux cache.
    const std::string prefix = "p=" + qPath + "; home=" + qHome + "; "
        "[ -d \"$home\" ] && [ ! -L \"$home\" ] || exit 2; "
        "hcanon=$(readlink -f -- \"$home\" 2>/dev/null || true); "
        "[ \"$hcanon\" = \"$home\" ] || exit 2; "
        "hdev=$(stat -c %d -- \"$home\") || exit 2; "
        "dev=$(stat -c %d -- \"$p\") || exit 2; "
        "[ \"$dev\" = \"$hdev\" ] || exit 2; ";
    if (target.isOldLog) {
        int mtimeArg = std::max(kDevOldLogDays, minAgeDays) - 1;
        return prefix +
               "[ -f \"$p\" ] && [ ! -L \"$p\" ] || exit 2; "
               "rp=$(readlink -f -- \"$p\" 2>/dev/null || true); "
               "[ \"$rp\" = \"$p\" ] || exit 3; "
               "cnt=$(find -P \"$p\" -maxdepth 0 -xdev -type f -mtime +" + std::to_string(mtimeArg) + " -delete -printf 1 2>/dev/null) || exit 4; "
               "[ \"${cnt:-0}\" -ge 1 ]";
    }
    return prefix +
           "[ -d \"$p\" ] && [ ! -L \"$p\" ] || exit 2; "
           "rp=$(readlink -f -- \"$p\" 2>/dev/null || true); "
           "[ \"$rp\" = \"$p\" ] || exit 3; "
           "find -P \"$p\" -xdev -mindepth 1 -delete 2>/dev/null";
}

bool WriteSandboxFileWithAge(const std::wstring& path, size_t sizeBytes, int64_t ageDays) {
    std::wstring parent = GetParentDir(path);
    if (!parent.empty()) {
        std::vector<std::wstring> chain;
        std::wstring cur = parent;
        while (!cur.empty() && !PathExistsRaw(cur)) {
            chain.push_back(cur);
            std::wstring next = GetParentDir(cur);
            if (next == cur) break;
            cur = next;
        }
        for (auto it = chain.rbegin(); it != chain.rend(); ++it) {
            CreateDirectoryW(it->c_str(), nullptr);
        }
    }
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    std::vector<char> buf(sizeBytes, 'D');
    DWORD written = 0;
    BOOL ok = WriteFile(h, buf.data(), static_cast<DWORD>(buf.size()), &written, nullptr);
    if (ageDays > 0) {
        FILETIME ftNow = {};
        GetSystemTimeAsFileTime(&ftNow);
        ULARGE_INTEGER uli = {};
        uli.LowPart = ftNow.dwLowDateTime;
        uli.HighPart = ftNow.dwHighDateTime;
        uint64_t delta = static_cast<uint64_t>(ageDays) * kSecondsPerDay * 10000000ULL;
        if (uli.QuadPart > delta) uli.QuadPart -= delta;
        FILETIME ftOld = {uli.LowPart, uli.HighPart};
        SetFileTime(h, &ftOld, &ftOld, &ftOld);
    }
    CloseHandle(h);
    return ok != FALSE;
}

} // namespace

// ---------- DevToolGroup helpers ----------

uint64_t DevToolGroup::SelectedBytes() const {
    uint64_t sum = 0;
    for (const auto& it : items) {
        if (it.selected && it.canClean && !it.cleaned) sum += it.sizeBytes;
    }
    return sum;
}

size_t DevToolGroup::SelectedCount() const {
    size_t count = 0;
    for (const auto& it : items) {
        if (it.selected && it.canClean && !it.cleaned) ++count;
    }
    return count;
}

bool DevToolGroup::HasSelectedWsl() const {
    for (const auto& it : items) {
        if (it.selected && it.canClean && !it.cleaned && it.scope == DevScope::Wsl) return true;
    }
    return false;
}

int DevToolGroup::CheckState() const {
    size_t eligible = 0;
    size_t selected = 0;
    for (const auto& it : items) {
        if (it.canClean && !it.cleaned) {
            ++eligible;
            if (it.selected) ++selected;
        }
    }
    if (eligible == 0 || selected == 0) return 0;
    if (selected == eligible) return 2;
    return 1;
}

// ---------- DevScanResult helpers ----------

void DevScanResult::RecalculateTotals() {
    totalCleanableBytes = 0;
    totalReportOnlyBytes = 0;
    totalBlockedBytes = 0;
    totalItemCount = 0;

    for (auto& g : groups) {
        g.cleanableBytes = 0;
        g.reportOnlyBytes = 0;
        g.blockedBytes = 0;
        g.itemCount = g.items.size();
        g.cleanableCount = 0;
        g.reportOnlyCount = 0;
        for (const auto& it : g.items) {
            if (it.blockedByPolicy) {
                g.blockedBytes += it.sizeBytes;
                totalBlockedBytes += it.sizeBytes;
            } else if (it.reportOnly || !it.canClean) {
                g.reportOnlyBytes += it.sizeBytes;
                ++g.reportOnlyCount;
                totalReportOnlyBytes += it.sizeBytes;
            } else {
                g.cleanableBytes += it.sizeBytes;
                ++g.cleanableCount;
                totalCleanableBytes += it.sizeBytes;
            }
        }
        totalItemCount += g.itemCount;
    }
}

uint64_t DevScanResult::TotalSelectedBytes() const {
    uint64_t sum = 0;
    for (const auto& g : groups) sum += g.SelectedBytes();
    return sum;
}

size_t DevScanResult::TotalSelectedCount() const {
    size_t count = 0;
    for (const auto& g : groups) count += g.SelectedCount();
    return count;
}

bool DevScanResult::HasSelectedWsl() const {
    for (const auto& g : groups) {
        if (g.HasSelectedWsl()) return true;
    }
    return false;
}

std::wstring DevScanResult::FormatSummary() const {
    std::wstring s = sysclean::i18n::Text(L"开发环境扫描") + std::wstring(cancelled ? sysclean::i18n::Text(L"已取消") : sysclean::i18n::Text(L"完成")) +
                     sysclean::i18n::Text(L"：可清理 ") + FormatBytes(totalCleanableBytes) +
                     sysclean::i18n::Text(L"，仅报告 ") + FormatBytes(totalReportOnlyBytes);
    if (totalBlockedBytes > 0) {
        s += sysclean::i18n::Text(L"，策略保护 ") + FormatBytes(totalBlockedBytes);
    }
    s += sysclean::i18n::Text(L"，共 ") + FormatCount(totalItemCount) + sysclean::i18n::Text(L" 项");
    if (dedupedCount > 0) {
        s += sysclean::i18n::Text(L"（去重 ") + FormatCount(dedupedCount) + sysclean::i18n::Text(L" 项）");
    }
    if (projectLimitHit) {
        s += sysclean::i18n::Text(L" · 项目扫描达到上限");
    }
    return s;
}

std::wstring DevCleanResult::FormatSummary() const {
    std::wstring s = cancelled ? sysclean::i18n::Text(L"开发清理已取消：") : sysclean::i18n::Text(L"开发清理完成：");
    s += sysclean::i18n::Text(L"回收站 ") + FormatBytes(bytesRecycled) + L" (" + FormatCount(itemsRecycled) + sysclean::i18n::Text(L" 项)");
    if (bytesWslFreed > 0 || itemsWslCleaned > 0) {
        s += sysclean::i18n::Text(L"，WSL 释放 ") + FormatBytes(bytesWslFreed) + L" (" + FormatCount(itemsWslCleaned) + sysclean::i18n::Text(L" 项)");
    }
    if (itemsSkippedPolicy > 0) s += sysclean::i18n::Text(L"，策略跳过 ") + FormatCount(itemsSkippedPolicy);
    if (itemsSkippedUnsafe > 0) s += sysclean::i18n::Text(L"，安全拦截 ") + FormatCount(itemsSkippedUnsafe);
    if (itemsSkippedUnconfirmed > 0) s += sysclean::i18n::Text(L"，未确认跳过 ") + FormatCount(itemsSkippedUnconfirmed);
    if (errorsCount > 0) s += sysclean::i18n::Text(L"，错误 ") + FormatCount(errorsCount);
    return s;
}

// ---------- Static metadata & validators ----------

std::wstring DevEnvironmentScanner::ToolDisplayName(DevToolId tool) {
    switch (tool) {
        case DevToolId::Codex: return L"Codex";
        case DevToolId::Agy: return L"agy";
        case DevToolId::ClaudeCode: return L"Claude Code";
        case DevToolId::Cursor: return L"Cursor";
        case DevToolId::Antigravity: return L"Antigravity";
        case DevToolId::VsCode: return L"VS Code";
        case DevToolId::JetBrains: return L"JetBrains";
        case DevToolId::Pip: return L"pip";
        case DevToolId::Uv: return L"uv";
        case DevToolId::Conda: return L"Conda";
        case DevToolId::Npm: return L"npm";
        case DevToolId::Pnpm: return L"pnpm";
        case DevToolId::Yarn: return L"Yarn";
        case DevToolId::Cargo: return L"Cargo";
        case DevToolId::Go: return L"Go";
        case DevToolId::Gradle: return L"Gradle";
        case DevToolId::Maven: return L"Maven";
        case DevToolId::Docker: return L"Docker";
        case DevToolId::Project: return sysclean::i18n::Text(L"项目目录");
        case DevToolId::Count: break;
    }
    return sysclean::i18n::Text(L"开发工具");
}

std::wstring DevEnvironmentScanner::ScopeDisplayName(DevScope scope) {
    switch (scope) {
        case DevScope::Windows: return L"Windows";
        case DevScope::Wsl: return L"WSL";
        case DevScope::Project: return sysclean::i18n::Text(L"项目");
    }
    return sysclean::i18n::Text(L"未知");
}

std::wstring DevEnvironmentScanner::KindDisplayName(DevItemKind kind) {
    switch (kind) {
        case DevItemKind::CacheDirectory: return sysclean::i18n::Text(L"可重建缓存");
        case DevItemKind::OldLogFile: return sysclean::i18n::Text(L"过期日志 (>30天)");
        case DevItemKind::OldLogDirectory: return sysclean::i18n::Text(L"过期日志目录 (>30天)");
        case DevItemKind::ProjectDependencies: return sysclean::i18n::Text(L"项目依赖（仅报告）");
        case DevItemKind::BuildArtifacts: return sysclean::i18n::Text(L"构建产物（仅报告）");
        case DevItemKind::VirtualEnv: return sysclean::i18n::Text(L"虚拟环境（仅报告）");
        case DevItemKind::ModelData: return sysclean::i18n::Text(L"模型数据（仅报告）");
        case DevItemKind::DockerReclaimable: return sysclean::i18n::Text(L"Docker 可回收（仅报告）");
        case DevItemKind::LocalRepositoryReport: return sysclean::i18n::Text(L"本地仓库（仅报告）");
    }
    return sysclean::i18n::Text(L"未知");
}

std::wstring DevEnvironmentScanner::StatusDisplayName(DevCleanStatus status) {
    switch (status) {
        case DevCleanStatus::Cleaned: return sysclean::i18n::Text(L"已清理");
        case DevCleanStatus::Recycled: return sysclean::i18n::Text(L"已移入回收站");
        case DevCleanStatus::SkippedUnselected: return sysclean::i18n::Text(L"未选中");
        case DevCleanStatus::SkippedReportOnly: return sysclean::i18n::Text(L"仅报告未删除");
        case DevCleanStatus::SkippedPolicyBlocked: return sysclean::i18n::Text(L"保护策略阻止");
        case DevCleanStatus::SkippedUnsafePath: return sysclean::i18n::Text(L"安全校验拒绝");
        case DevCleanStatus::SkippedUnconfirmedWsl: return sysclean::i18n::Text(L"WSL 未确认跳过");
        case DevCleanStatus::SkippedNotFound: return sysclean::i18n::Text(L"路径已不存在");
        case DevCleanStatus::SkippedLocked: return sysclean::i18n::Text(L"文件被占用");
        case DevCleanStatus::SkippedUnsupported: return sysclean::i18n::Text(L"不支持回收站");
        case DevCleanStatus::Cancelled: return sysclean::i18n::Text(L"已取消");
        case DevCleanStatus::Failed: return sysclean::i18n::Text(L"失败");
    }
    return sysclean::i18n::Text(L"未知");
}

std::vector<std::wstring> DevEnvironmentScanner::ListAvailableWslDistros() {
    std::vector<std::wstring> out;
    for (const auto& d : ListWslDistros(false)) {
        if (IsSafeWslDistroName(d.name)) {
            out.push_back(d.name);
        }
    }
    return out;
}

bool DevEnvironmentScanner::IsSafeWslDistroName(std::wstring_view distro) {
    return util::IsSafeWslDistroName(distro);
}

bool DevEnvironmentScanner::IsSafePosixPathSyntax(std::string_view path) {
    if (path.empty() || path.size() > 512 || path.front() != '/') return false;
    if (path.size() > 1 && path.back() == '/') return false;
    for (unsigned char c : path) {
        if (c < 0x20 || c == 0x7F) return false;
    }
    if (path.find("//") != std::string_view::npos) return false;
    if (path.find('\t') != std::string_view::npos) return false;

    static const char* kForbiddenPrefixes[] = {
        "/mnt/", "/proc/", "/sys/", "/dev/", "/run/",
        "/boot/", "/etc/", "/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/"
    };
    for (const char* pref : kForbiddenPrefixes) {
        size_t len = std::strlen(pref);
        if (path.compare(0, len, pref) == 0 ||
            (path.size() + 1 == len && path.compare(0, path.size(), pref, path.size()) == 0)) {
            return false;
        }
    }

    size_t start = 1;
    while (start <= path.size()) {
        size_t slash = path.find('/', start);
        std::string_view seg = (slash == std::string_view::npos)
                                   ? path.substr(start)
                                   : path.substr(start, slash - start);
        if (seg == "." || seg == "..") return false;
        if (slash == std::string_view::npos) break;
        start = slash + 1;
    }
    return true;
}

std::string DevEnvironmentScanner::EscapePosixSingleQuote(std::string_view s) {
    std::string out = "'";
    out.reserve(s.size() + 2);
    for (char c : s) {
        if (c == '\'') out += "'\\''";
        else out.push_back(c);
    }
    out.push_back('\'');
    return out;
}

bool DevEnvironmentScanner::IsForbiddenDevPath(const std::wstring& path, DevScope scope) {
    if (path.empty()) return true;
    wchar_t sep = (scope == DevScope::Wsl) ? L'/' : L'\\';
    std::wstring norm = (scope == DevScope::Wsl) ? path : NormalizeSlashes(path);
    auto segs = SplitSegments(ToLower(norm), sep);
    if (segs.empty()) return true;

    static const std::unordered_set<std::wstring> kForbiddenSegments = {
        L"history", L"sessions", L"session", L"chat", L"chats",
        L"conversations", L"conversation", L"transcripts", L"transcript",
        L"config", L"configs", L"settings", L"keys", L"key",
        L".ssh", L"ssh", L".gnupg", L"gnupg",
        L"credentials", L"credential", L"auth", L"tokens", L"token",
        L"secrets", L"secret", L"models", L"model", L"weights", L"checkpoints",
        L"volumes", L"volume", L"repositories", L"repository", L"repos", L".git",
        L"database", L"databases", L"globalstorage", L"workspacestorage",
        L"extensions", L"plugins", L"memories", L"memory", L"userdata",
        L"cookies", L"bookmarks", L"brain", L"annotations", L"implicit",
        L"indexeddb", L"localstorage", L"backups", L"backup"
    };

    for (const auto& seg : segs) {
        if (kForbiddenSegments.count(seg) > 0) return true;
    }

    const std::wstring& leaf = segs.back();
    static const std::unordered_set<std::wstring> kForbiddenFiles = {
        L".env", L".npmrc", L".pypirc", L".gitconfig", L".netrc",
        L"config.json", L"config.toml", L"settings.json", L"auth.json",
        L"credentials.json", L"credentials.toml", L"history.jsonl",
        L"id_rsa", L"id_ed25519", L"id_ecdsa", L"known_hosts", L"authorized_keys"
    };
    if (kForbiddenFiles.count(leaf) > 0) return true;

    if (EndsWithI(leaf, L".pem") || EndsWithI(leaf, L".key") || EndsWithI(leaf, L".pfx") ||
        EndsWithI(leaf, L".kdbx") || EndsWithI(leaf, L".sqlite") || EndsWithI(leaf, L".sqlite3") ||
        EndsWithI(leaf, L".db") || EndsWithI(leaf, L".gguf") || EndsWithI(leaf, L".safetensors") ||
        EndsWithI(leaf, L".onnx") || EndsWithI(leaf, L".ckpt") ||
        EndsWithI(leaf, L".vhdx") || EndsWithI(leaf, L".vhd")) {
        return true;
    }
    return false;
}

bool DevEnvironmentScanner::IsSafeWindowsDevCachePath(
    const std::wstring& path,
    DevToolId tool,
    bool isOldLog,
    const std::wstring& userProfile,
    const std::wstring& localAppData,
    const std::wstring& roamingAppData) {
    if (path.empty() || !IsFixedLocalPath(path)) return false;
    if (HasDotDotSegment(NormalizeSlashes(path), L'\\')) return false;
    if (IsForbiddenDevPath(path, DevScope::Windows)) return false;

    WinResolvedRoots roots = ResolveWinRoots(userProfile, localAppData, roamingAppData);
    if (!isOldLog) {
        for (const auto& rule : kWinCacheRules) {
            if (rule.tool != tool) continue;
            if (IsExactWinChildPath(path, SelectBase(roots, rule.base), rule.relPath)) {
                return true;
            }
        }
        if (tool == DevToolId::JetBrains && MatchJetBrainsWinPath(path, roots.localAppData, false)) {
            return true;
        }
        return false;
    }

    if (!EndsWithI(path, L".log")) return false;
    for (const auto& rule : kWinLogRules) {
        if (rule.tool != tool) continue;
        if (IsStrictWinDescendant(path, SelectLogBase(roots, rule.base), rule.relPath)) {
            if (rule.extFilter && rule.extFilter[0] != L'\0' && !EqualsI(GetExtensionLower(path), rule.extFilter)) {
                continue;
            }
            return true;
        }
    }
    if (tool == DevToolId::JetBrains && MatchJetBrainsWinPath(path, roots.localAppData, true)) {
        return true;
    }
    return false;
}

bool DevEnvironmentScanner::IsSafeWslDevPath(
    const std::wstring& distro,
    const std::wstring& posixPath,
    DevToolId tool,
    bool isOldLog) {
    if (!IsSafeWslDistroName(distro)) return false;
    std::string u8 = WideToUtf8(posixPath);
    if (!IsSafePosixPathSyntax(u8)) return false;
    if (IsForbiddenDevPath(posixPath, DevScope::Wsl)) return false;

    std::wstring rel = ExtractWslHomeRelative(posixPath);
    if (rel.empty()) return false;
    DevToolId matchedTool = DevToolId::Count;
    if (!DetectToolFromWslRel(rel, isOldLog, matchedTool)) return false;
    if (matchedTool != tool) return false;
    if (isOldLog && !EndsWithI(posixPath, L".log")) return false;
    return true;
}

// ---------- Scan ----------

DevScanResult DevEnvironmentScanner::Scan(
    const DevScanOptions& options,
    std::atomic<bool>& cancelFlag,
    DevProgressCallback onProgress) const {
    auto t0 = std::chrono::steady_clock::now();
    DevScanResult result;
    std::map<GroupKey, DevToolGroup> groupMap;
    std::unordered_set<std::wstring> seenKeys;
    uint64_t liveBytes = 0;

    auto report = [&](const std::wstring& phase, const std::wstring& target, double p01) {
        if (onProgress) {
            onProgress({phase, target, p01, liveBytes});
        }
    };

    if (cancelFlag.load(std::memory_order_relaxed)) {
        result.cancelled = true;
        return result;
    }

    ProtectionPolicy defaultPolicy;
    const ProtectionPolicy* policy = options.policy;
    if (!policy) {
        std::wstring pErr;
        if (!defaultPolicy.Load(pErr)) {
            result.warnings.push_back(sysclean::i18n::Text(L"加载保护策略失败，已中止扫描：") + pErr);
            auto t1 = std::chrono::steady_clock::now();
            result.durationSeconds = std::chrono::duration<double>(t1 - t0).count();
            report(sysclean::i18n::Text(L"扫描已中止"), pErr, 1.0);
            return result;
        }
        policy = &defaultPolicy;
    }

    const int minAgeDays = std::max(kDevOldLogDays, options.oldLogDays);
    if (options.oldLogDays < kDevOldLogDays) {
        result.notes.push_back(sysclean::i18n::Text(L"旧日志清理阈值已安全锁定为至少 30 天"));
    }

    // 1. Windows caches & old logs
    if (options.scanWindows) {
        WinResolvedRoots roots = ResolveWinRoots(
            options.overrideUserProfile, options.overrideLocalAppData, options.overrideRoamingAppData);

        report(sysclean::i18n::Text(L"正在扫描 Windows 开发缓存"), sysclean::i18n::Text(L"AI 工具 / IDE / 包管理器"), 0.15);
        for (const auto& rule : kWinCacheRules) {
            if (cancelFlag.load(std::memory_order_relaxed)) break;
            std::wstring base = SelectBase(roots, rule.base);
            if (base.empty()) continue;
            std::wstring full = JoinPath(base, rule.relPath);
            AddWindowsCacheDir(full, rule.tool, sysclean::i18n::Text(rule.detail), *policy, cancelFlag, groupMap, seenKeys, result.dedupedCount, liveBytes);
        }

        // JetBrains per-IDE caches & logs
        if (!roots.localAppData.empty() && !cancelFlag.load(std::memory_order_relaxed)) {
            std::wstring jbRoot = JoinPath(roots.localAppData, L"JetBrains");
            DWORD jbAttrs = GetFileAttributesW(ToLongPath(jbRoot).c_str());
            if (jbAttrs != INVALID_FILE_ATTRIBUTES && !IsReparsePoint(jbAttrs) && (jbAttrs & FILE_ATTRIBUTE_DIRECTORY)) {
                std::wstring search = JoinPath(ToLongPath(jbRoot), L"*");
                WIN32_FIND_DATAW wfd = {};
                FindGuard fg(FindFirstFileW(search.c_str(), &wfd));
                if (fg.valid()) {
                    do {
                        if (cancelFlag.load(std::memory_order_relaxed)) break;
                        if (!(wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                        if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes)) continue;
                        std::wstring ideName = wfd.cFileName;
                        if (!IsSafeSingleSegment(ideName)) continue;
                        std::wstring ideDir = JoinPath(jbRoot, ideName);
                        for (const wchar_t* sub : {L"caches", L"tmp", L"httpFileSystem"}) {
                            AddWindowsCacheDir(
                                JoinPath(ideDir, sub),
                                DevToolId::JetBrains,
                                L"JetBrains (" + ideName + L") " + sub + sysclean::i18n::Text(L" 缓存"),
                                *policy, cancelFlag, groupMap, seenKeys, result.dedupedCount, liveBytes);
                        }
                        ScanOldLogsInDir(
                            JoinPath(ideDir, L"log"),
                            DevToolId::JetBrains,
                            L"",
                            L"JetBrains (" + ideName + sysclean::i18n::Text(L") 超过 30 天旧日志"),
                            minAgeDays, *policy, cancelFlag, groupMap, seenKeys, result.dedupedCount, liveBytes);
                    } while (FindNextFileW(fg, &wfd));
                }
            }
        }

        // Windows old logs (30+ days)
        report(sysclean::i18n::Text(L"正在扫描 Windows 旧日志 (30+ 天)"), L"Codex / agy / Claude / IDE / npm / Gradle / Docker", 0.35);
        for (const auto& rule : kWinLogRules) {
            if (cancelFlag.load(std::memory_order_relaxed)) break;
            std::wstring base = SelectLogBase(roots, rule.base);
            if (base.empty()) continue;
            ScanOldLogsInDir(
                JoinPath(base, rule.relPath),
                rule.tool,
                rule.extFilter,
                sysclean::i18n::Text(rule.detail),
                minAgeDays, *policy, cancelFlag, groupMap, seenKeys, result.dedupedCount, liveBytes);
        }

        // Maven local repository: REPORT-ONLY (repositories never deleted)
        if (!roots.userProfile.empty() && !cancelFlag.load(std::memory_order_relaxed)) {
            AddWindowsReportDir(
                JoinPath(roots.userProfile, L".m2\\repository"),
                DevToolId::Maven,
                DevScope::Windows,
                DevItemKind::LocalRepositoryReport,
                sysclean::i18n::Text(L"Maven 本地仓库（仅报告，严禁自动删除）"),
                cancelFlag, groupMap, seenKeys, result.dedupedCount);
        }
    }

    if (cancelFlag.load(std::memory_order_relaxed)) {
        result.cancelled = true;
    }

    // 2. Bounded project root report-only scan
    if (!result.cancelled && !options.projectRoot.empty()) {
        std::wstring root = TrimTrailingSlash(NormalizeSlashes(options.projectRoot));
        DWORD rootAttrs = GetFileAttributesW(ToLongPath(root).c_str());
        if (!IsFixedLocalPath(root) || rootAttrs == INVALID_FILE_ATTRIBUTES ||
            IsReparsePoint(rootAttrs) || IsCloudPlaceholder(rootAttrs) ||
            !(rootAttrs & FILE_ATTRIBUTE_DIRECTORY)) {
            result.warnings.push_back(sysclean::i18n::Text(L"项目目录无效、不存在或为符号链接/云占位目录，已跳过：") + root);
        } else {
            report(sysclean::i18n::Text(L"正在检查项目目录（仅报告）"), root, 0.55);
            const int maxDepth = std::clamp(options.projectMaxDepth, 1, 12);
            const size_t maxDirs = std::clamp<size_t>(options.projectMaxDirs, 1, 20000);
            const size_t maxFiles = std::clamp<size_t>(options.projectMaxFiles, 100, 200000);
            const auto maxDur = std::chrono::milliseconds(std::clamp<uint32_t>(options.projectMaxDurationMs, 500, 60000));
            const auto projStart = std::chrono::steady_clock::now();

            std::deque<std::pair<std::wstring, int>> queue;
            queue.emplace_back(root, 0);
            size_t visitedDirs = 0;
            size_t visitedFiles = 0;

            while (!queue.empty()) {
                if (cancelFlag.load(std::memory_order_relaxed)) {
                    result.cancelled = true;
                    break;
                }
                if (visitedDirs >= maxDirs || visitedFiles >= maxFiles ||
                    (std::chrono::steady_clock::now() - projStart) >= maxDur) {
                    result.projectLimitHit = true;
                    break;
                }
                auto [cur, depth] = queue.front();
                queue.pop_front();
                ++visitedDirs;

                std::wstring search = JoinPath(ToLongPath(cur), L"*");
                WIN32_FIND_DATAW wfd = {};
                FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH));
                if (!fg.valid()) continue;

                do {
                    if (cancelFlag.load(std::memory_order_relaxed)) {
                        result.cancelled = true;
                        break;
                    }
                    const wchar_t* name = wfd.cFileName;
                    if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) continue;
                    if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes)) continue;

                    std::wstring full = JoinPath(cur, name);
                    if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                        if (EqualsI(name, L".git")) continue;
                        DevItemKind kind = DevItemKind::BuildArtifacts;
                        std::wstring detail;
                        if (ClassifyProjectSubdir(name, full, cancelFlag, kind, detail)) {
                            AddWindowsReportDir(full, DevToolId::Project, DevScope::Project, kind, detail, cancelFlag, groupMap, seenKeys, result.dedupedCount);
                            continue; // Do not descend inside matched dependency/build/venv/model dir
                        }
                        if (depth < maxDepth) {
                            if (visitedDirs + queue.size() < maxDirs) {
                                queue.emplace_back(full, depth + 1);
                            } else {
                                result.projectLimitHit = true;
                            }
                        } else {
                            result.projectLimitHit = true;
                        }
                    } else {
                        ++visitedFiles;
                        if (visitedFiles >= maxFiles) {
                            result.projectLimitHit = true;
                            break;
                        }
                    }
                } while (FindNextFileW(fg, &wfd));
            }
            if (result.projectLimitHit) {
                result.notes.push_back(sysclean::i18n::Text(L"项目目录扫描已达到安全上限（深度/目录/文件/时间），仅报告已发现内容"));
            }
        }
    }

    // 3. User-triggered WSL distro scan
    if (!result.cancelled && options.scanWsl) {
        std::vector<std::wstring> distros = options.wslDistros;
        if (distros.empty()) {
            if (options.wslListDistrosFn) {
                distros = options.wslListDistrosFn();
            } else {
                for (const auto& d : ListWslDistros(false)) {
                    if (d.isRunning && IsSafeWslDistroName(d.name)) {
                        distros.push_back(d.name);
                    }
                }
            }
        }

        const std::string scanScript = BuildWslScanScript(minAgeDays, options.includeDockerReport);
        DevWslCommandFn execFn = options.wslExecFn;
        if (!execFn) execFn = RunWslCommandUtf8;
        const uint32_t timeoutMs = std::clamp<uint32_t>(options.wslTimeoutMs, 2000, 60000);

        for (size_t di = 0; di < distros.size(); ++di) {
            if (cancelFlag.load(std::memory_order_relaxed)) {
                result.cancelled = true;
                break;
            }
            const std::wstring& distro = distros[di];
            if (!IsSafeWslDistroName(distro)) {
                result.warnings.push_back(sysclean::i18n::Text(L"已跳过不安全的 WSL 发行版名称：") + distro);
                continue;
            }

            report(sysclean::i18n::Text(L"正在扫描 WSL 开发缓存"), distro, 0.75 + (0.20 * static_cast<double>(di) / std::max<size_t>(1, distros.size())));
            std::string out, err;
            if (!execFn(distro, scanScript, out, err, cancelFlag, timeoutMs)) {
                if (cancelFlag.load(std::memory_order_relaxed)) {
                    result.cancelled = true;
                    break;
                }
                result.warnings.push_back(sysclean::i18n::Text(L"WSL 发行版扫描失败或超时 (") + distro + L")：" + Utf8ToWide(err));
                continue;
            }

            result.scannedDistros.push_back(distro);
            uint64_t dockerReclaimable = 0;

            for (const auto& line : SplitLinesUtf8(out)) {
                if (cancelFlag.load(std::memory_order_relaxed)) {
                    result.cancelled = true;
                    break;
                }
                size_t t1 = line.find('\t');
                if (t1 == std::string::npos) continue;
                size_t t2 = line.find('\t', t1 + 1);
                if (t2 == std::string::npos) continue;

                std::string tag = line.substr(0, t1);
                if (tag == "CACHE") {
                    uint64_t sz = ParseUint64Strict(line.substr(t1 + 1, t2 - t1 - 1));
                    std::wstring wPath = Utf8ToWide(line.substr(t2 + 1));
                    if (sz == 0 || !IsSafePosixPathSyntax(line.substr(t2 + 1))) continue;
                    std::wstring rel = ExtractWslHomeRelative(wPath);
                    DevToolId tool = DevToolId::Count;
                    if (!DetectToolFromWslRel(rel, false, tool)) continue;
                    if (!IsSafeWslDevPath(distro, wPath, tool, false)) continue;

                    DevTarget t;
                    t.tool = tool;
                    t.toolName = ToolDisplayName(tool);
                    t.scope = DevScope::Wsl;
                    t.kind = DevItemKind::CacheDirectory;
                    t.distro = distro;
                    t.path = wPath;
                    t.categoryLabel = KindDisplayName(t.kind);
                    t.detail = sysclean::i18n::Text(L"WSL 可重建缓存（清理需显式确认）");
                    t.sizeBytes = sz;
                    t.isDirectory = true;
                    t.isOldLog = false;
                    t.reportOnly = false;
                    t.canClean = true;
                    t.requiresExplicitConfirm = true;
                    t.validationToken = MakeValidationToken(distro, wPath, t.kind);
                    ApplyPolicyBlockState(*policy, t);
                    t.selected = false; // WSL requires explicit user opt-in/confirmation
                    if (t.canClean) liveBytes += t.sizeBytes;
                    AddTargetToGroupMap(groupMap, seenKeys, result.dedupedCount, std::move(t));
                } else if (tag == "OLDLOG") {
                    size_t t3 = line.find('\t', t2 + 1);
                    if (t3 == std::string::npos) continue;
                    uint64_t sz = ParseUint64Strict(line.substr(t1 + 1, t2 - t1 - 1));
                    uint64_t mtime = ParseUint64Strict(line.substr(t2 + 1, t3 - t2 - 1));
                    std::string u8Path = line.substr(t3 + 1);
                    if (!IsSafePosixPathSyntax(u8Path)) continue;
                    std::wstring wPath = Utf8ToWide(u8Path);
                    std::wstring rel = ExtractWslHomeRelative(wPath);
                    DevToolId tool = DevToolId::Count;
                    if (!DetectToolFromWslRel(rel, true, tool)) continue;
                    if (!IsSafeWslDevPath(distro, wPath, tool, true)) continue;

                    DevTarget t;
                    t.tool = tool;
                    t.toolName = ToolDisplayName(tool);
                    t.scope = DevScope::Wsl;
                    t.kind = DevItemKind::OldLogFile;
                    t.distro = distro;
                    t.path = wPath;
                    t.categoryLabel = KindDisplayName(t.kind);
                    t.detail = sysclean::i18n::Text(L"WSL 超过 30 天旧日志（清理需显式确认）");
                    t.sizeBytes = sz;
                    t.fileCount = 1;
                    t.lastModifiedUnix = mtime;
                    t.isDirectory = false;
                    t.isOldLog = true;
                    t.minAgeDays = minAgeDays;
                    t.reportOnly = false;
                    t.canClean = true;
                    t.requiresExplicitConfirm = true;
                    t.validationToken = MakeValidationToken(distro, wPath, t.kind);
                    ApplyPolicyBlockState(*policy, t);
                    t.selected = false;
                    if (t.canClean) liveBytes += t.sizeBytes;
                    AddTargetToGroupMap(groupMap, seenKeys, result.dedupedCount, std::move(t));
                } else if (tag == "REPORT_REPO") {
                    uint64_t sz = ParseUint64Strict(line.substr(t1 + 1, t2 - t1 - 1));
                    std::string u8Path = line.substr(t2 + 1);
                    if (sz == 0 || !IsSafePosixPathSyntax(u8Path)) continue;
                    DevTarget t;
                    t.tool = DevToolId::Maven;
                    t.toolName = ToolDisplayName(DevToolId::Maven);
                    t.scope = DevScope::Wsl;
                    t.kind = DevItemKind::LocalRepositoryReport;
                    t.distro = distro;
                    t.path = Utf8ToWide(u8Path);
                    t.categoryLabel = KindDisplayName(t.kind);
                    t.detail = sysclean::i18n::Text(L"WSL Maven 本地仓库（仅报告，严禁自动删除）");
                    t.sizeBytes = sz;
                    t.isDirectory = true;
                    t.reportOnly = true;
                    t.canClean = false;
                    t.selected = false;
                    AddTargetToGroupMap(groupMap, seenKeys, result.dedupedCount, std::move(t));
                } else if (tag == "DOCKER") {
                    dockerReclaimable += ParseDockerSizeBytes(line.substr(t2 + 1));
                }
            }

            if (options.includeDockerReport && dockerReclaimable > 0) {
                DevTarget t;
                t.tool = DevToolId::Docker;
                t.toolName = ToolDisplayName(DevToolId::Docker);
                t.scope = DevScope::Wsl;
                t.kind = DevItemKind::DockerReclaimable;
                t.distro = distro;
                t.path = L"docker://reclaimable/" + distro;
                t.categoryLabel = KindDisplayName(t.kind);
                t.detail = sysclean::i18n::Text(L"Docker 可回收空间统计（仅报告，不自动删除镜像/卷）");
                t.sizeBytes = dockerReclaimable;
                t.reportOnly = true;
                t.canClean = false;
                t.selected = false;
                AddTargetToGroupMap(groupMap, seenKeys, result.dedupedCount, std::move(t));
            }
        }
    }

    // Finalize sorted grouped list
    result.groups.reserve(groupMap.size());
    for (auto& kv : groupMap) {
        auto& grp = kv.second;
        std::sort(grp.items.begin(), grp.items.end(), [](const DevTarget& a, const DevTarget& b) {
            if (a.canClean != b.canClean) return a.canClean > b.canClean;
            if (a.sizeBytes != b.sizeBytes) return a.sizeBytes > b.sizeBytes;
            return a.path < b.path;
        });
        result.groups.push_back(std::move(grp));
    }

    result.RecalculateTotals();
    auto t1 = std::chrono::steady_clock::now();
    result.durationSeconds = std::chrono::duration<double>(t1 - t0).count();
    report(result.cancelled ? sysclean::i18n::Text(L"扫描已取消") : sysclean::i18n::Text(L"开发环境扫描完成"), result.FormatSummary(), 1.0);
    return result;
}

// ---------- Clean ----------

DevCleanResult DevEnvironmentScanner::Clean(
    DevScanResult& scanResult,
    const DevCleanOptions& options,
    std::atomic<bool>& cancelFlag,
    DevProgressCallback onProgress) const {
    auto t0 = std::chrono::steady_clock::now();
    DevCleanResult out;

    if (cancelFlag.load(std::memory_order_relaxed)) {
        out.cancelled = true;
        out.notes.push_back(sysclean::i18n::Text(L"操作已取消，未执行任何清理"));
        return out;
    }

    ProtectionPolicy defaultPolicy;
    const ProtectionPolicy* policy = options.policy;
    if (!policy) {
        std::wstring pErr;
        if (!defaultPolicy.Load(pErr)) {
            ++out.errorsCount;
            out.notes.push_back(sysclean::i18n::Text(L"加载保护策略失败，已中止清理：") + pErr);
            auto t1 = std::chrono::steady_clock::now();
            out.durationSeconds = std::chrono::duration<double>(t1 - t0).count();
            if (onProgress) {
                onProgress({sysclean::i18n::Text(L"开发清理已中止"), out.FormatSummary(), 1.0, 0});
            }
            return out;
        }
        policy = &defaultPolicy;
    }

    const int minAgeDays = std::max(kDevOldLogDays, options.oldLogDays);
    DevHistoryRecordFn historyFn = options.historyRecordFn;
    if (!historyFn) historyFn = RecordOperation;

    // Collect & revalidate selected targets
    std::vector<DevTarget*> winTargets;
    std::vector<DevTarget*> wslTargets;

    for (auto& grp : scanResult.groups) {
        for (auto& t : grp.items) {
            if (!t.selected || t.cleaned) continue;

            DevCleanItemResult res;
            res.id = t.id;
            res.toolName = t.toolName;
            res.scope = t.scope;
            res.distro = t.distro;
            res.path = t.path;

            if (t.reportOnly || !t.canClean) {
                res.status = DevCleanStatus::SkippedReportOnly;
                res.message = sysclean::i18n::Text(L"仅报告项目或不可清理项，已跳过");
                ++out.itemsSkippedReportOnly;
                t.selected = false;
                out.items.push_back(std::move(res));
                continue;
            }

            if (IsPolicyBlocked(*policy, t.path, t.isDirectory, t.distro)) {
                t.blockedByPolicy = true;
                t.blockedReason = sysclean::i18n::Text(L"已被保护策略阻止");
                t.canClean = false;
                t.selected = false;
                res.status = DevCleanStatus::SkippedPolicyBlocked;
                res.message = sysclean::i18n::Text(L"执行前复检被保护策略阻止");
                ++out.itemsSkippedPolicy;
                out.items.push_back(std::move(res));
                continue;
            }

            if (t.scope == DevScope::Project) {
                res.status = DevCleanStatus::SkippedReportOnly;
                res.message = sysclean::i18n::Text(L"项目目录内容仅报告，不执行删除");
                ++out.itemsSkippedReportOnly;
                t.selected = false;
                out.items.push_back(std::move(res));
                continue;
            }

            if (t.scope == DevScope::Windows) {
                if (!IsSafeWindowsDevCachePath(
                        t.path, t.tool, t.isOldLog,
                        options.overrideUserProfile, options.overrideLocalAppData, options.overrideRoamingAppData)) {
                    res.status = DevCleanStatus::SkippedUnsafePath;
                    res.message = sysclean::i18n::Text(L"未通过 Windows 安全路径复检");
                    ++out.itemsSkippedUnsafe;
                    t.selected = false;
                    out.items.push_back(std::move(res));
                    continue;
                }
                DWORD attrs = GetFileAttributesW(ToLongPath(t.path).c_str());
                if (attrs == INVALID_FILE_ATTRIBUTES) {
                    res.status = DevCleanStatus::SkippedNotFound;
                    res.message = sysclean::i18n::Text(L"目标路径已不存在");
                    ++out.itemsSkippedNotFound;
                    t.selected = false;
                    out.items.push_back(std::move(res));
                    continue;
                }
                if (IsReparsePoint(attrs) || IsCloudPlaceholder(attrs) ||
                    HasReparsePointOnSelfOrAncestor(t.path) ||
                    bool(attrs & FILE_ATTRIBUTE_DIRECTORY) != t.isDirectory || t.isDirectory == t.isOldLog) {
                    res.status = DevCleanStatus::SkippedUnsafePath;
                    res.message = sysclean::i18n::Text(L"拒绝清理符号链接/联接点/云占位目标");
                    ++out.itemsSkippedUnsafe;
                    t.selected = false;
                    out.items.push_back(std::move(res));
                    continue;
                }
                if (t.isOldLog) {
                    WIN32_FILE_ATTRIBUTE_DATA fad = {};
                    if (!GetFileAttributesExW(ToLongPath(t.path).c_str(), GetFileExInfoStandard, &fad) ||
                        AgeSeconds(fad.ftLastWriteTime) < static_cast<int64_t>(minAgeDays) * static_cast<int64_t>(kSecondsPerDay)) {
                        res.status = DevCleanStatus::SkippedUnsafePath;
                        res.message = sysclean::i18n::Text(L"日志文件未满 30 天，已跳过");
                        ++out.itemsSkippedUnsafe;
                        t.selected = false;
                        out.items.push_back(std::move(res));
                        continue;
                    }
                } else if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
                    res.status = DevCleanStatus::SkippedUnsafePath;
                    res.message = sysclean::i18n::Text(L"预期缓存目录但实际不是目录");
                    ++out.itemsSkippedUnsafe;
                    t.selected = false;
                    out.items.push_back(std::move(res));
                    continue;
                }
                if (t.path != t.scannedItem.path || !VerifyCleanItemIdentity(t.scannedItem,&cancelFlag)) {
                    res.status = DevCleanStatus::SkippedUnsafePath;
                    res.message = sysclean::i18n::Text(L"部分项目在扫描后发生变化或被替换，已安全跳过");
                    ++out.itemsSkippedUnsafe;
                    t.selected = false;
                    out.items.push_back(std::move(res));
                    continue;
                }
                winTargets.push_back(&t);
            } else if (t.scope == DevScope::Wsl) {
                if (t.isDirectory == t.isOldLog || t.validationToken != MakeValidationToken(t.distro, t.path, t.kind) ||
                    !IsSafeWslDevPath(t.distro, t.path, t.tool, t.isOldLog)) {
                    res.status = DevCleanStatus::SkippedUnsafePath;
                    res.message = sysclean::i18n::Text(L"未通过 WSL 发行版精确安全路径复检");
                    ++out.itemsSkippedUnsafe;
                    t.selected = false;
                    out.items.push_back(std::move(res));
                    continue;
                }
                wslTargets.push_back(&t);
            }
        }
    }

    // 1. Clean Windows targets via Engine::Clean (RECYCLE BIN ONLY)
    if (!winTargets.empty() && !cancelFlag.load(std::memory_order_relaxed)) {
        if (onProgress) {
            onProgress({sysclean::i18n::Text(L"正在通过回收站清理 Windows 开发缓存"), FormatCount(winTargets.size()) + sysclean::i18n::Text(L" 项"), 0.25, 0});
        }
        ScanReport winReport;
        winReport.isAdmin = Engine::IsRunningAsAdmin();
        RuleResult rule;
        rule.id = "dev_env_windows_clean";
        rule.category = CategoryId::DevCaches;
        rule.name = sysclean::i18n::Text(L"开发环境缓存与旧日志");
        rule.risk = RiskLevel::Safe;
        for (DevTarget* t : winTargets) {
            CleanItem ci = t->scannedItem;
            ci.detail = t->detail;
            ci.sizeBytes = t->sizeBytes;
            ci.lastModifiedUnix = t->lastModifiedUnix;
            ci.actionKind = t->isDirectory ? ItemActionKind::ClearDirectoryContents : ItemActionKind::RemoveFile;
            ci.selected = true;
            rule.items.push_back(std::move(ci));
        }
        winReport.rules.push_back(std::move(rule));

        CleanOptions engOpts;
        engOpts.useRecycleBin = true; // Strictly recycle bin ONLY on Windows!
        engOpts.dryRun = options.dryRun;
        engOpts.backupRegistry = false;

        Engine engine;
        CleanReport engRep = engine.Clean(winReport, engOpts, cancelFlag);
        out.bytesRecycled += engRep.bytesRecycled;
        out.itemsRecycled += engRep.itemsRecycled;
        out.itemsSkippedLocked += engRep.itemsSkippedLocked;
        out.itemsSkippedUnsupported += engRep.itemsSkippedUnsupported;
        out.errorsCount += engRep.errorsCount;
        out.itemsSkippedUnsafe += engRep.itemsSkippedChanged + engRep.itemsSkippedProtectedAtClean;
        if (engRep.cancelled) out.cancelled = true;
        for (const auto& n : engRep.notes) out.notes.push_back(n);

        const auto& cleanedItems = winReport.rules[0].items;
        for (size_t i = 0; i < winTargets.size() && i < cleanedItems.size(); ++i) {
            DevTarget* t = winTargets[i];
            const auto& ci = cleanedItems[i];
            DevCleanItemResult res;
            res.id = t->id;
            res.toolName = t->toolName;
            res.scope = t->scope;
            res.path = t->path;
            if (options.dryRun) {
                res.status = DevCleanStatus::Recycled;
                res.bytesHandled = t->sizeBytes;
                res.message = sysclean::i18n::Text(L"演练模式：将移入回收站");
            } else if (ci.cleaned) {
                t->cleaned = true;
                t->selected = false;
                res.status = DevCleanStatus::Recycled;
                res.bytesHandled = t->sizeBytes;
                res.message = sysclean::i18n::Text(L"已移入回收站");
            } else if (engRep.cancelled) {
                res.status = DevCleanStatus::Cancelled;
                res.message = sysclean::i18n::Text(L"已取消，未处理");
            } else {
                t->selected = false;
                std::wstring shellPath;
                RecycleItemStatus rReason = RecycleItemStatus::Failed;
                if (!IsPathSupportedForRecycleBin(t->path, shellPath, rReason, true)) {
                    if (rReason == RecycleItemStatus::SkippedUnsupported) {
                        res.status = DevCleanStatus::SkippedUnsupported;
                        res.message = sysclean::i18n::Text(L"不支持回收站");
                    } else if (rReason == RecycleItemStatus::SkippedLocked) {
                        res.status = DevCleanStatus::SkippedLocked;
                        res.message = sysclean::i18n::Text(L"文件被占用");
                    } else {
                        res.status = DevCleanStatus::Failed;
                        res.message = sysclean::i18n::Text(L"失败");
                    }
                } else if (engRep.itemsSkippedUnsupported > 0 && engRep.itemsSkippedLocked == 0 && engRep.errorsCount == 0) {
                    res.status = DevCleanStatus::SkippedUnsupported;
                    res.message = sysclean::i18n::Text(L"不支持回收站");
                } else if (engRep.errorsCount > 0 && engRep.itemsSkippedLocked == 0 && engRep.itemsSkippedUnsupported == 0) {
                    res.status = DevCleanStatus::Failed;
                    res.message = sysclean::i18n::Text(L"失败");
                } else if (engRep.itemsSkippedLocked > 0 && engRep.itemsSkippedUnsupported == 0 && engRep.errorsCount == 0) {
                    res.status = DevCleanStatus::SkippedLocked;
                    res.message = sysclean::i18n::Text(L"文件被占用");
                } else if (engRep.errorsCount > 0) {
                    res.status = DevCleanStatus::Failed;
                    res.message = sysclean::i18n::Text(L"未能全部移入回收站（存在错误、占用或不支持的项目）");
                } else if (engRep.itemsSkippedUnsupported > 0) {
                    res.status = DevCleanStatus::SkippedUnsupported;
                    res.message = sysclean::i18n::Text(L"未能全部移入回收站（部分项目不支持回收站）");
                } else {
                    res.status = DevCleanStatus::SkippedLocked;
                    res.message = sysclean::i18n::Text(L"未能全部移入回收站（可能被占用、含符号链接或不支持回收站）");
                }
            }
            out.items.push_back(std::move(res));
        }
    }

    // 2. Clean WSL targets (ONLY with explicit confirmation)
    if (!wslTargets.empty() && !cancelFlag.load(std::memory_order_relaxed)) {
        bool confirmed = options.confirmWslClean;
        if (confirmed && options.wslConfirmCallback) {
            std::vector<DevTarget> copy;
            copy.reserve(wslTargets.size());
            for (DevTarget* t : wslTargets) copy.push_back(*t);
            confirmed = options.wslConfirmCallback(copy);
        }

        if (!confirmed) {
            out.notes.push_back(sysclean::i18n::Text(L"WSL 清理需要调用方显式确认，已安全跳过 ") + FormatCount(wslTargets.size()) + sysclean::i18n::Text(L" 项"));
            for (DevTarget* t : wslTargets) {
                DevCleanItemResult res;
                res.id = t->id;
                res.toolName = t->toolName;
                res.scope = t->scope;
                res.distro = t->distro;
                res.path = t->path;
                res.status = DevCleanStatus::SkippedUnconfirmedWsl;
                res.message = sysclean::i18n::Text(L"缺少显式确认，未执行 WSL 清理");
                ++out.itemsSkippedUnconfirmed;
                out.items.push_back(std::move(res));
            }
        } else {
            DevWslCommandFn execFn = options.wslExecFn;
            if (!execFn) execFn = RunWslCommandUtf8;
            const uint32_t timeoutMs = std::clamp<uint32_t>(options.wslTimeoutMs, 2000, 60000);
            std::map<std::wstring, std::pair<uint64_t, uint64_t>> distroStats; // distro -> (count, freed)
            std::map<std::wstring, size_t> distroErrors;

            for (size_t i = 0; i < wslTargets.size(); ++i) {
                if (cancelFlag.load(std::memory_order_relaxed)) {
                    out.cancelled = true;
                    DevCleanItemResult res;
                    res.id = wslTargets[i]->id;
                    res.toolName = wslTargets[i]->toolName;
                    res.scope = wslTargets[i]->scope;
                    res.distro = wslTargets[i]->distro;
                    res.path = wslTargets[i]->path;
                    res.status = DevCleanStatus::Cancelled;
                    res.message = sysclean::i18n::Text(L"已取消");
                    out.items.push_back(std::move(res));
                    continue;
                }

                DevTarget* t = wslTargets[i];
                if (onProgress) {
                    double p = 0.55 + (0.40 * static_cast<double>(i) / std::max<size_t>(1, wslTargets.size()));
                    onProgress({sysclean::i18n::Text(L"正在清理 WSL 开发缓存 (") + t->distro + L")", t->path, p, out.bytesRecycled + out.bytesWslFreed});
                }

                DevCleanItemResult res;
                res.id = t->id;
                res.toolName = t->toolName;
                res.scope = t->scope;
                res.distro = t->distro;
                res.path = t->path;

                if (options.dryRun) {
                    res.status = DevCleanStatus::Cleaned;
                    res.bytesHandled = t->sizeBytes;
                    res.message = sysclean::i18n::Text(L"演练模式：将清理 WSL 缓存/旧日志");
                    out.items.push_back(std::move(res));
                    continue;
                }

                std::string cmd = BuildWslCleanScript(*t, minAgeDays);
                std::string stdOut, stdErr;
                if (execFn(t->distro, cmd, stdOut, stdErr, cancelFlag, timeoutMs)) {
                    t->cleaned = true;
                    t->selected = false;
                    out.bytesWslFreed += t->sizeBytes;
                    ++out.itemsWslCleaned;
                    auto& st = distroStats[t->distro];
                    st.first += 1;
                    st.second += t->sizeBytes;
                    res.status = DevCleanStatus::Cleaned;
                    res.bytesHandled = t->sizeBytes;
                    res.message = sysclean::i18n::Text(L"WSL 清理成功");
                } else if (cancelFlag.load(std::memory_order_relaxed)) {
                    out.cancelled = true;
                    res.status = DevCleanStatus::Cancelled;
                    res.message = sysclean::i18n::Text(L"已取消");
                } else {
                    ++out.errorsCount;
                    distroErrors[t->distro] += 1;
                    res.status = DevCleanStatus::Failed;
                    res.message = sysclean::i18n::Text(L"WSL 清理失败：") + Utf8ToWide(stdErr);
                }
                out.items.push_back(std::move(res));
            }

            // Record WSL operation history (Windows Engine::Clean already logs)
            if (!options.dryRun && historyFn) {
                std::unordered_set<std::wstring> touchedDistros;
                for (const auto& kv : distroStats) touchedDistros.insert(kv.first);
                for (const auto& kv : distroErrors) touchedDistros.insert(kv.first);
                for (const auto& d : touchedDistros) {
                    auto st = distroStats[d];
                    size_t errs = distroErrors[d];
                    std::wstring status = out.cancelled ? L"已取消"
                                                        : (errs == 0 ? L"成功" : (st.first > 0 ? L"部分成功" : L"失败"));
                    std::wstring detail = sysclean::i18n::Text(L"开发环境清理：成功 ") + FormatCount(st.first) + sysclean::i18n::Text(L" 项，释放 ") +
                                          FormatBytes(st.second) + sysclean::i18n::Text(L"，失败 ") + FormatCount(errs) + sysclean::i18n::Text(L" 项");
                    historyFn(L"开发缓存清理(WSL)", d, status, st.first, st.second, 0, detail, L"");
                }
            }
        }
    }

    scanResult.RecalculateTotals();
    auto t1 = std::chrono::steady_clock::now();
    out.durationSeconds = std::chrono::duration<double>(t1 - t0).count();
    if (onProgress) {
        onProgress({out.cancelled ? sysclean::i18n::Text(L"开发清理已取消") : sysclean::i18n::Text(L"开发清理完成"), out.FormatSummary(), 1.0, out.bytesRecycled + out.bytesWslFreed});
    }
    return out;
}

// ---------- Isolated Regression Tests ----------

bool TestDevelopment(std::string& error) {
    error.clear();
    auto Fail = [&](const std::string& msg) -> bool {
        error = msg;
        return false;
    };

    // 1. Static validator & escaping tests
    if (!DevEnvironmentScanner::IsSafeWslDistroName(L"Ubuntu-24.04") ||
        DevEnvironmentScanner::IsSafeWslDistroName(L"Ubuntu 24.04") ||
        DevEnvironmentScanner::IsSafeWslDistroName(L"\"Ubuntu\"") ||
        DevEnvironmentScanner::IsSafeWslDistroName(L"Ubuntu;rm")) {
        return Fail("IsSafeWslDistroName validation mismatch");
    }
    if (!DevEnvironmentScanner::IsSafePosixPathSyntax("/home/dev/.cache/pip") ||
        DevEnvironmentScanner::IsSafePosixPathSyntax("/mnt/c/Windows/Temp") ||
        DevEnvironmentScanner::IsSafePosixPathSyntax("/home/dev/../etc/passwd") ||
        DevEnvironmentScanner::IsSafePosixPathSyntax("/home/dev/bad\npath") ||
        DevEnvironmentScanner::IsSafePosixPathSyntax("relative/path")) {
        return Fail("IsSafePosixPathSyntax validation mismatch");
    }
    if (DevEnvironmentScanner::EscapePosixSingleQuote("a'b") != "'a'\\''b'") {
        return Fail("EscapePosixSingleQuote failed");
    }
    if (!DevEnvironmentScanner::IsForbiddenDevPath(L"C:\\Users\\a\\.codex\\history.jsonl", DevScope::Windows) ||
        !DevEnvironmentScanner::IsForbiddenDevPath(L"/home/dev/.ssh/id_rsa", DevScope::Wsl) ||
        !DevEnvironmentScanner::IsForbiddenDevPath(L"/home/dev/.claude/conversations/c.json", DevScope::Wsl) ||
        !DevEnvironmentScanner::IsForbiddenDevPath(L"C:\\Users\\a\\.m2\\repository\\a.jar", DevScope::Windows) ||
        !DevEnvironmentScanner::IsForbiddenDevPath(L"C:\\Users\\a\\.cargo\\credentials.toml", DevScope::Windows) ||
        DevEnvironmentScanner::IsForbiddenDevPath(L"C:\\Users\\a\\.cache\\pip", DevScope::Windows)) {
        return Fail("IsForbiddenDevPath mismatch");
    }
    if (!DevEnvironmentScanner::IsSafeWslDevPath(L"Ubuntu", L"/home/dev/.cache/pip", DevToolId::Pip, false) ||
        !DevEnvironmentScanner::IsSafeWslDevPath(L"Ubuntu", L"/home/dev/.cache/JetBrains/CLion2024/caches", DevToolId::JetBrains, false) ||
        !DevEnvironmentScanner::IsSafeWslDevPath(L"Ubuntu", L"/home/dev/.gemini/antigravity-cli/cache", DevToolId::Agy, false) ||
        DevEnvironmentScanner::IsSafeWslDevPath(L"Ubuntu", L"/home/dev/.codex/log/notes.txt", DevToolId::Codex, true) ||
        !DevEnvironmentScanner::IsSafeWslDevPath(L"Ubuntu", L"/home/dev/.codex/log/old.log", DevToolId::Codex, true) ||
        !DevEnvironmentScanner::IsSafeWslDevPath(L"Ubuntu", L"/home/dev/.codex/logs/old.log", DevToolId::Codex, true) ||
        DevEnvironmentScanner::IsSafeWslDevPath(L"Ubuntu", L"/home/dev/.codex/history.jsonl", DevToolId::Codex, true) ||
        DevEnvironmentScanner::IsSafeWslDevPath(L"Ubuntu", L"/home/dev/.m2/repository", DevToolId::Maven, false) ||
        DevEnvironmentScanner::IsSafeWslDevPath(L"Ubuntu", L"/mnt/c/Users/dev/.cache/pip", DevToolId::Pip, false)) {
        return Fail("IsSafeWslDevPath mismatch");
    }

    // 2. Create isolated temp sandbox
    GUID guid{};
    wchar_t guidBuf[40]{};
    if (FAILED(CoCreateGuid(&guid)) || !StringFromGUID2(guid, guidBuf, 40)) {
        return Fail("Cannot allocate sandbox GUID");
    }
    std::wstring tempRoot = GetEnvVar(L"TEMP");
    std::wstring sandbox = JoinPath(tempRoot, L"SysClean_DevTest_" + std::wstring(guidBuf));
    if (tempRoot.empty() || !CreateDirectoryW(sandbox.c_str(), nullptr)) {
        return Fail("Cannot create sandbox directory");
    }
    struct SandboxGuard {
        std::wstring dir;
        ~SandboxGuard() {
            std::atomic<bool> never{false};
            DeleteStats st;
            if (!dir.empty() && IsDirectoryRaw(dir)) {
                DeleteDirectoryContentsFast(dir, never, st, true);
            }
        }
    } guard{sandbox};

    std::wstring profile = JoinPath(sandbox, L"profile");
    std::wstring localApp = JoinPath(sandbox, L"local");
    std::wstring roamingApp = JoinPath(sandbox, L"roaming");
    std::wstring project = JoinPath(sandbox, L"project");

    bool fixturesOk =
        WriteSandboxFileWithAge(JoinPath(localApp, L"pip\\Cache\\w.whl"), 4096, 1) &&
        WriteSandboxFileWithAge(JoinPath(localApp, L"uv\\cache\\p.bin"), 4096, 1) &&
        WriteSandboxFileWithAge(JoinPath(localApp, L"npm-cache\\_cacache\\x"), 4096, 1) &&
        WriteSandboxFileWithAge(JoinPath(localApp, L"JetBrains\\CLion2024\\caches\\idx"), 4096, 1) &&
        WriteSandboxFileWithAge(JoinPath(roamingApp, L"Code\\Cache\\c.dat"), 4096, 1) &&
        WriteSandboxFileWithAge(JoinPath(roamingApp, L"Code\\logs\\old.log"), 4096, 45) &&
        WriteSandboxFileWithAge(JoinPath(roamingApp, L"Code\\logs\\fresh.log"), 4096, 5) &&
        WriteSandboxFileWithAge(JoinPath(profile, L".codex\\logs\\old_codex.log"), 4096, 35) &&
        WriteSandboxFileWithAge(JoinPath(profile, L".codex\\history.jsonl"), 1024, 90) &&
        WriteSandboxFileWithAge(JoinPath(profile, L".claude\\conversations\\chat.json"), 1024, 90) &&
        WriteSandboxFileWithAge(JoinPath(profile, L".cargo\\credentials.toml"), 1024, 90) &&
        WriteSandboxFileWithAge(JoinPath(profile, L".m2\\repository\\dep.jar"), 4096, 90) &&
        WriteSandboxFileWithAge(JoinPath(project, L"node_modules\\pkg\\index.js"), 4096, 1) &&
        WriteSandboxFileWithAge(JoinPath(project, L"dist\\bundle.js"), 4096, 1) &&
        WriteSandboxFileWithAge(JoinPath(project, L".venv\\pyvenv.cfg"), 128, 1) &&
        WriteSandboxFileWithAge(JoinPath(project, L".venv\\lib.py"), 4096, 1) &&
        WriteSandboxFileWithAge(JoinPath(project, L"models\\llm.gguf"), 4096, 1) &&
        WriteSandboxFileWithAge(JoinPath(project, L"src\\main.cpp"), 1024, 1);
    if (!fixturesOk) {
        return Fail("Failed to create dev test fixture files");
    }

    // 3. Policy blocking pip cache at scan time
    ProtectionPolicy policy;
    ProtectionEntry pipBlock;
    pipBlock.kind = ProtectKind::Directory;
    pipBlock.path = JoinPath(localApp, L"pip\\Cache");
    pipBlock.enabled = true;
    policy.entries.push_back(pipBlock);

    // 4. Mock WSL runner (returns valid + malicious + docker + repo)
    size_t wslExecCleanCalls = 0;
    std::vector<std::string> wslCleanCmds;
    std::wstring recordedWslDistro;
    uint64_t recordedWslCount = 0;
    uint64_t recordedWslFreed = 0;

    DevWslCommandFn mockWslExec = [&](const std::wstring& distro,
                                      const std::string& cmd,
                                      std::string& outStdout,
                                      std::string& outStderr,
                                      const std::atomic<bool>&,
                                      uint32_t) -> bool {
        if (cmd.find("check_cache") != std::string::npos) {
            outStdout =
                "CACHE\t8192\t/home/dev/.cache/pip\n"
                "CACHE\t9999\t/home/dev/.ssh\n"
                "CACHE\t9999\t/mnt/c/Windows/Temp\n"
                "OLDLOG\t4096\t1700000000\t/home/dev/.codex/logs/old.log\n"
                "OLDLOG\t9999\t1700000000\t/home/dev/.codex/history.jsonl\n"
                "REPORT_REPO\t16384\t/home/dev/.m2/repository\n"
                "DOCKER\tImages\t2.5MB (50%)\n";
            return true;
        }
        ++wslExecCleanCalls;
        wslCleanCmds.push_back(cmd);
        outStdout.clear();
        outStderr.clear();
        return distro == L"Ubuntu-Test";
    };

    DevEnvironmentScanner scanner;
    DevScanOptions scanOpts;
    scanOpts.scanWindows = true;
    scanOpts.scanWsl = true;
    scanOpts.projectRoot = project;
    scanOpts.overrideUserProfile = profile;
    scanOpts.overrideLocalAppData = localApp;
    scanOpts.overrideRoamingAppData = roamingApp;
    scanOpts.policy = &policy;
    scanOpts.wslListDistrosFn = []() { return std::vector<std::wstring>{L"Ubuntu-Test"}; };
    scanOpts.wslExecFn = mockWslExec;

    std::atomic<bool> cancel{false};
    DevScanResult scanRes = scanner.Scan(scanOpts, cancel);

    bool foundPipBlocked = false, foundUv = false, foundOldLog = false, foundFreshLog = false;
    bool foundForbidden = false, foundMavenReport = false;
    bool foundProjDeps = false, foundProjBuild = false, foundProjVenv = false, foundProjModel = false;
    bool foundWslPip = false, foundWslUnsafe = false, foundDockerReport = false;

    for (const auto& g : scanRes.groups) {
        for (const auto& it : g.items) {
            if (it.scope == DevScope::Windows) {
                if (it.tool == DevToolId::Pip && it.blockedByPolicy && !it.canClean) foundPipBlocked = true;
                if (it.tool == DevToolId::Uv && it.canClean) foundUv = true;
                if (EndsWithI(it.path, L"old.log") && it.canClean) foundOldLog = true;
                if (EndsWithI(it.path, L"fresh.log")) foundFreshLog = true;
                if (EndsWithI(it.path, L"history.jsonl") || EndsWithI(it.path, L"chat.json") || EndsWithI(it.path, L"credentials.toml")) {
                    foundForbidden = true;
                }
                if (it.tool == DevToolId::Maven && it.reportOnly && !it.canClean) foundMavenReport = true;
            } else if (it.scope == DevScope::Project) {
                if (it.kind == DevItemKind::ProjectDependencies && it.reportOnly && !it.canClean) foundProjDeps = true;
                if (it.kind == DevItemKind::BuildArtifacts && it.reportOnly && !it.canClean) foundProjBuild = true;
                if (it.kind == DevItemKind::VirtualEnv && it.reportOnly && !it.canClean) foundProjVenv = true;
                if (it.kind == DevItemKind::ModelData && it.reportOnly && !it.canClean) foundProjModel = true;
            } else if (it.scope == DevScope::Wsl) {
                if (it.tool == DevToolId::Pip && it.path == L"/home/dev/.cache/pip" && it.canClean) foundWslPip = true;
                if (it.path == L"/home/dev/.ssh" || it.path == L"/mnt/c/Windows/Temp" || it.path == L"/home/dev/.codex/history.jsonl") {
                    foundWslUnsafe = true;
                }
                if (it.tool == DevToolId::Docker && it.reportOnly && !it.canClean) foundDockerReport = true;
            }
        }
    }

    if (!foundPipBlocked || !foundUv || !foundOldLog || foundFreshLog || foundForbidden || !foundMavenReport) {
        return Fail("Windows scan classification/safety mismatch");
    }
    if (!foundProjDeps || !foundProjBuild || !foundProjVenv || !foundProjModel) {
        return Fail("Project report-only classification mismatch");
    }
    if (!foundWslPip || foundWslUnsafe || !foundDockerReport) {
        return Fail("WSL scan safety/report mismatch");
    }

    // 5. Bounded project scan test
    DevScanOptions limitOpts = scanOpts;
    limitOpts.scanWindows = false;
    limitOpts.scanWsl = false;
    limitOpts.projectMaxDirs = 1;
    DevScanResult limitRes = scanner.Scan(limitOpts, cancel);
    if (!limitRes.projectLimitHit) {
        return Fail("Project scan bound limit did not trigger");
    }

    // 6. Block uv cache AFTER scan to verify execution-time policy revalidation
    ProtectionEntry uvBlock;
    uvBlock.kind = ProtectKind::Directory;
    uvBlock.path = JoinPath(localApp, L"uv\\cache");
    uvBlock.enabled = true;
    policy.entries.push_back(uvBlock);

    // Select WSL pip item, verify unconfirmed clean skips it
    for (auto& g : scanRes.groups) {
        for (auto& it : g.items) {
            if (it.scope == DevScope::Wsl && it.path == L"/home/dev/.cache/pip") {
                it.selected = true;
            }
        }
    }

    std::vector<std::wstring> mockRecycled;
    ScopedRecycleExecutorOverride recycleOverride(
        [&](const std::vector<std::wstring>& paths,
            const std::atomic<bool>&,
            const std::function<void(size_t, HRESULT, bool)>& onVerified) -> HRESULT {
            for (size_t i = 0; i < paths.size(); ++i) {
                mockRecycled.push_back(paths[i]);
                onVerified(i, S_OK, true);
            }
            return S_OK;
        });

    DevCleanOptions unconfOpts;
    unconfOpts.confirmWslClean = false;
    unconfOpts.policy = &policy;
    unconfOpts.overrideUserProfile = profile;
    unconfOpts.overrideLocalAppData = localApp;
    unconfOpts.overrideRoamingAppData = roamingApp;
    unconfOpts.wslExecFn = mockWslExec;
    unconfOpts.historyRecordFn = [&](const std::wstring&, const std::wstring& target, const std::wstring&,
                                     uint64_t count, uint64_t freed, uint64_t, const std::wstring&, const std::wstring&) {
        recordedWslDistro = target;
        recordedWslCount = count;
        recordedWslFreed = freed;
    };

    DevCleanResult cleanUnconf = scanner.Clean(scanRes, unconfOpts, cancel);
    if (cleanUnconf.itemsSkippedPolicy == 0 || cleanUnconf.itemsSkippedUnconfirmed == 0 || wslExecCleanCalls != 0) {
        return Fail("Policy revalidation or WSL unconfirmed guard failed");
    }
    if (mockRecycled.empty()) {
        return Fail("Windows recycle executor was not invoked");
    }
    for (const auto& rp : mockRecycled) {
        if (rp.find(L"uv\\cache") != std::wstring::npos ||
            rp.find(L"pip\\Cache") != std::wstring::npos ||
            rp.find(L"fresh.log") != std::wstring::npos ||
            rp.find(L"history.jsonl") != std::wstring::npos ||
            rp.find(L"node_modules") != std::wstring::npos) {
            return Fail("Forbidden or blocked path reached Windows recycle executor");
        }
    }

    // 7. Tamper a WSL target path and verify exact-path rejection; run confirmed clean for valid WSL target
    for (auto& g : scanRes.groups) {
        for (auto& it : g.items) {
            if (it.scope == DevScope::Wsl && it.path == L"/home/dev/.cache/pip") {
                it.selected = true;
            }
            if (it.scope == DevScope::Wsl && it.path == L"/home/dev/.codex/logs/old.log") {
                it.path = L"/home/dev/.codex/history.jsonl"; // tampered!
                it.selected = true;
            }
        }
    }
    DevCleanOptions confOpts = unconfOpts;
    confOpts.confirmWslClean = true;
    DevCleanResult cleanConf = scanner.Clean(scanRes, confOpts, cancel);
    if (cleanConf.itemsWslCleaned != 1 || cleanConf.itemsSkippedUnsafe == 0 || wslExecCleanCalls != 1) {
        return Fail("WSL confirmed clean or tamper check failed");
    }
    if (wslCleanCmds.empty() ||
        wslCleanCmds[0].find("'/home/dev/.cache/pip'") == std::string::npos ||
        wslCleanCmds[0].find("readlink -f") == std::string::npos) {
        return Fail("WSL clean command missing safe quoting or symlink recheck");
    }
    if (recordedWslDistro != L"Ubuntu-Test" || recordedWslCount != 1 || recordedWslFreed != 8192) {
        return Fail("WSL history RecordOperation hook mismatch");
    }

    // 8. Cancellation check
    std::atomic<bool> preCancel{true};
    DevScanResult cancelScan = scanner.Scan(scanOpts, preCancel);
    if (!cancelScan.cancelled) {
        return Fail("Pre-cancelled Scan did not report cancelled");
    }
    DevCleanResult cancelClean = scanner.Clean(scanRes, confOpts, preCancel);
    if (!cancelClean.cancelled) {
        return Fail("Pre-cancelled Clean did not report cancelled");
    }

    return true;
}

} // namespace sysclean
