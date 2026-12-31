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

