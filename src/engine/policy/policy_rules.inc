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

