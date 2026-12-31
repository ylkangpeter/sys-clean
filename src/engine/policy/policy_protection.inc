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

