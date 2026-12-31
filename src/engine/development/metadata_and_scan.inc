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

