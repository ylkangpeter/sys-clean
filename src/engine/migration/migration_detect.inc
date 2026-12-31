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

