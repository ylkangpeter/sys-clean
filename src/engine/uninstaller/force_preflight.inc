ForcePreflightResult PreflightForceUninstall(
    const InstalledAppInfo& app,
    const std::vector<InstalledAppInfo>& fullInventory,
    const ForceUninstallHooks* hooks) {
    ForcePreflightResult pf;

    auto isSelf = [&](const InstalledAppInfo& other) -> bool {
        if (&other == &app) return true;
        if (!app.uniqueId.empty() && !other.uniqueId.empty()) {
            return EqualsI(app.uniqueId, other.uniqueId);
        }
        if (app.uniqueId.empty() && other.uniqueId.empty()) {
            return other.source == app.source &&
                   EqualsI(other.displayName, app.displayName) &&
                   EqualsI(other.displayVersion, app.displayVersion) &&
                   EqualsI(other.packageId, app.packageId) &&
                   CanonicalKey(other.installLocation) == CanonicalKey(app.installLocation) &&
                   EqualsI(other.regPath, app.regPath);
        }
        return false;
    };

    if (app.source == AppSourceKind::MsixAppx) {
        if (!IsSafePackageFullName(app.packageId)) {
            pf.hasUnsafePath = true;
            pf.reason = sysclean::i18n::Text(L"MSIX 包完整标识为空或包含非法字符，无法调用系统包管理器");
            return pf;
        }
        for (const auto& other : fullInventory) {
            if (isSelf(other)) continue;
            if (other.source == AppSourceKind::MsixAppx && !other.packageId.empty() &&
                EqualsI(other.packageId, app.packageId)) {
                pf.hasPathConflict = true;
                pf.conflictAppId = other.displayName;
                pf.conflictTarget = other.packageId;
                pf.reason = sysclean::i18n::Text(L"发现重复的 MSIX 包盘点项「") + other.displayName + sysclean::i18n::Text(L"」，已中止以免误操作");
                return pf;
            }
        }
        pf.safe = true;
        return pf;
    }

    if (app.source == AppSourceKind::Win32Msi && !app.uniqueId.empty()) {
        auto normalizePathSet = [](const std::vector<std::wstring>& paths) {
            std::vector<std::wstring> out;
            out.reserve(paths.size());
            for (const auto& p : paths) {
                if (p.empty()) continue;
                std::wstring clean = TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(p))));
                if (!clean.empty()) out.push_back(CanonicalKey(clean));
            }
            std::sort(out.begin(), out.end());
            out.erase(std::unique(out.begin(), out.end()), out.end());
            return out;
        };
        auto regKeyOrRaw = [](const std::wstring& r, bool wow32) {
            if (Trim(r).empty()) return std::wstring{};
            std::wstring nr = NormalizeRegKeyForCompare(r, wow32);
            return nr.empty() ? ToLower(Trim(r)) : nr;
        };
        auto normalizeRegSet = [&](const std::vector<std::wstring>& regs, bool wow32) {
            std::vector<std::wstring> out;
            out.reserve(regs.size());
            for (const auto& r : regs) {
                std::wstring k = regKeyOrRaw(r, wow32);
                if (!k.empty()) out.push_back(std::move(k));
            }
            std::sort(out.begin(), out.end());
            out.erase(std::unique(out.begin(), out.end()), out.end());
            return out;
        };

        std::wstring appLocKey = app.installLocation.empty()
                                     ? L""
                                     : CanonicalKey(TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(app.installLocation)))));
        std::wstring appRegKey = regKeyOrRaw(app.regPath, app.isWow32);
        std::vector<std::wstring> appExtraPaths = normalizePathSet(app.extraPaths);
        std::vector<std::wstring> appExtraRegs = normalizeRegSet(app.extraRegPaths, app.isWow32);

        for (const auto& other : fullInventory) {
            if (&other == &app) continue;
            if (other.uniqueId.empty() || !EqualsI(app.uniqueId, other.uniqueId)) continue;

            std::wstring otherLocKey = other.installLocation.empty()
                                           ? L""
                                           : CanonicalKey(TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(other.installLocation)))));
            std::wstring otherRegKey = regKeyOrRaw(other.regPath, other.isWow32);
            bool verMismatch = !EqualsI(Trim(other.displayVersion), Trim(app.displayVersion));
            bool locMismatch = (otherLocKey != appLocKey);
            bool regMismatch = (otherRegKey != appRegKey);
            bool extraPathMismatch = (normalizePathSet(other.extraPaths) != appExtraPaths);
            bool extraRegMismatch = (normalizeRegSet(other.extraRegPaths, other.isWow32) != appExtraRegs);

            if (other.source != app.source || verMismatch || locMismatch || regMismatch ||
                extraPathMismatch || extraRegMismatch) {
                pf.hasPathConflict = locMismatch || extraPathMismatch;
                pf.hasRegistryConflict = regMismatch || extraRegMismatch;
                pf.hasUnsafePath = (!pf.hasPathConflict && !pf.hasRegistryConflict);
                pf.conflictAppId = other.displayName;
                pf.conflictTarget = other.uniqueId;
                pf.reason = sysclean::i18n::Text(L"实时盘点显示同 ID 的 Win32 应用条目已变更（版本/安装目录/卸载键或附加目标不一致），已拒绝陈旧卸载目标");
                return pf;
            }
        }
    }

    if (app.installLocation.empty() && app.regPath.empty() && app.extraPaths.empty() && app.extraRegPaths.empty()) {
        pf.hasUnsafePath = true;
        pf.reason = sysclean::i18n::Text(L"缺少可清理的安装路径或卸载注册表项");
        return pf;
    }

    std::vector<std::wstring> myCanonPaths;
    auto validateAndCollectPath = [&](const std::wstring& raw, bool expectDir) -> bool {
        if (raw.empty()) return true;
        std::wstring reason;
        bool isRep = false;
        if (!IsSafeTargetPath(raw, expectDir, hooks, reason, isRep)) {
            pf.hasReparseConflict = isRep;
            pf.hasUnsafePath = !isRep;
            pf.conflictTarget = raw;
            pf.reason = reason;
            return false;
        }
        std::wstring clean = TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(raw))));
        myCanonPaths.push_back(CanonicalKey(clean));
        std::wstring resolved = ResolveFinalPathCanonical(clean);
        if (!resolved.empty() && resolved != myCanonPaths.back()) {
            myCanonPaths.push_back(resolved);
        }
        return true;
    };

    if (!validateAndCollectPath(app.installLocation, !app.isSingleFileTarget)) return pf;
    for (const auto& extra : app.extraPaths) {
        if (!validateAndCollectPath(extra, IsDirectoryRaw(extra))) return pf;
    }

    std::vector<std::wstring> myRegs;
    auto validateAndCollectReg = [&](const std::wstring& rawReg) -> bool {
        if (rawReg.empty()) return true;
        std::wstring exp = FormatExplicitRegistryPath(rawReg, app.isWow32);
        std::wstring reason;
        if (!IsSafeUninstallRegistryPath(exp, reason)) {
            pf.hasUnsafePath = true;
            pf.conflictTarget = exp;
            pf.reason = reason;
            return false;
        }
        std::wstring norm = NormalizeRegKeyForCompare(exp, app.isWow32);
        if (norm.empty()) {
            pf.hasUnsafePath = true;
            pf.conflictTarget = rawReg;
            pf.reason = sysclean::i18n::Text(L"无法解析注册表路径: ") + rawReg;
            return false;
        }
        myRegs.push_back(norm);
        return true;
    };

    if (!validateAndCollectReg(app.regPath)) return pf;
    for (const auto& er : app.extraRegPaths) {
        if (!validateAndCollectReg(er)) return pf;
    }

    std::vector<std::wstring> allOtherCanonPaths;
    for (const auto& other : fullInventory) {
        if (isSelf(other)) continue;

        std::vector<std::wstring> otherPaths;
        auto pushOtherPath = [&](const std::wstring& raw) {
            if (raw.empty()) return;
            std::wstring clean = TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(raw))));
            if (!IsFixedLocalPath(clean)) return;
            std::wstring ck = CanonicalKey(clean);
            otherPaths.push_back(ck);
            allOtherCanonPaths.push_back(ck);
            std::wstring res = ResolveFinalPathCanonical(clean);
            if (!res.empty() && res != ck) {
                otherPaths.push_back(res);
                allOtherCanonPaths.push_back(res);
            }
        };

        pushOtherPath(other.installLocation);
        for (const auto& ox : other.extraPaths) pushOtherPath(ox);

        for (const auto& mp : myCanonPaths) {
            for (const auto& op : otherPaths) {
                std::wstring rel;
                if (PathsConflict(mp, op, rel)) {
                    pf.hasPathConflict = true;
                    pf.conflictAppId = other.displayName;
                    pf.conflictTarget = op;
                    pf.reason = rel + sysclean::i18n::Text(L"：与「") + other.displayName + L"」(" + op + sysclean::i18n::Text(L") 冲突");
                    return pf;
                }
            }
        }

        if (other.source != AppSourceKind::MsixAppx && !myRegs.empty()) {
            std::vector<std::wstring> otherRegs;
            auto pushOtherReg = [&](const std::wstring& r) {
                std::wstring nr = NormalizeRegKeyForCompare(r, other.isWow32);
                if (!nr.empty()) otherRegs.push_back(nr);
            };
            pushOtherReg(other.regPath);
            for (const auto& oer : other.extraRegPaths) pushOtherReg(oer);

            for (const auto& mr : myRegs) {
                for (const auto& orReg : otherRegs) {
                    if (RegistryPathsOverlap(mr, orReg)) {
                        pf.hasRegistryConflict = true;
                        pf.conflictAppId = other.displayName;
                        pf.conflictTarget = orReg;
                        pf.reason = sysclean::i18n::Text(L"卸载注册表项与「") + other.displayName + sysclean::i18n::Text(L"」重叠: ") + orReg;
                        return pf;
                    }
                }
            }
        }
    }

    std::wstring nestedReason;
    if (!app.installLocation.empty() && !app.isSingleFileTarget &&
        CheckNestedReparsePointConflict(app.installLocation, allOtherCanonPaths, nestedReason)) {
        pf.hasReparseConflict = true;
        pf.conflictTarget = app.installLocation;
        pf.reason = nestedReason;
        return pf;
    }
    for (const auto& extra : app.extraPaths) {
        if (!extra.empty() && IsDirectoryRaw(extra) &&
            CheckNestedReparsePointConflict(extra, allOtherCanonPaths, nestedReason)) {
            pf.hasReparseConflict = true;
            pf.conflictTarget = extra;
            pf.reason = nestedReason;
            return pf;
        }
    }

    pf.safe = true;
    return pf;
}

BatchOldVersionPlan PlanBatchVersionsOnly(const std::vector<InstalledAppInfo>& familyMembers) {
    BatchOldVersionPlan plan;
    if (familyMembers.empty()) return plan;
    plan.familyKey = familyMembers[0].familyKey;
    plan.roles.assign(familyMembers.size(), VersionRole::Unknown);

    for (const auto& m : familyMembers) {
        if (!HasParseableVersion(m.displayVersion)) continue;
        if (!plan.hasKnownNewest || CompareVersionStrings(m.displayVersion, plan.newestVersion) > 0) {
            plan.newestVersion = m.displayVersion;
            plan.hasKnownNewest = true;
        }
    }

    size_t primaryNewestIdx = static_cast<size_t>(-1);
    if (plan.hasKnownNewest) {
        for (size_t i = 0; i < familyMembers.size(); ++i) {
            if (!HasParseableVersion(familyMembers[i].displayVersion)) continue;
            if (CompareVersionStrings(familyMembers[i].displayVersion, plan.newestVersion) == 0) {
                if (primaryNewestIdx == static_cast<size_t>(-1) ||
                    (familyMembers[primaryNewestIdx].source == AppSourceKind::OrphanVersion &&
                     familyMembers[i].source != AppSourceKind::OrphanVersion)) {
                    primaryNewestIdx = i;
                }
            }
        }
    }

    for (size_t i = 0; i < familyMembers.size(); ++i) {
        const auto& m = familyMembers[i];
        if (!HasParseableVersion(m.displayVersion) || !plan.hasKnownNewest) {
            plan.roles[i] = VersionRole::Unknown;
            plan.guardedIndices.push_back(i);
            plan.skippedIndices.push_back({i, m.displayName + sysclean::i18n::Text(L": 版本号未知，受保护不自动清理")});
            continue;
        }

        int cmp = CompareVersionStrings(m.displayVersion, plan.newestVersion);
        if (cmp >= 0) {
            if (i == primaryNewestIdx) {
                plan.roles[i] = VersionRole::Newest;
                plan.guardedIndices.push_back(i);
            } else {
                plan.roles[i] = VersionRole::TiedNewest;
                plan.guardedIndices.push_back(i);
                plan.skippedIndices.push_back({i, m.displayName + L" (v" + m.displayVersion + sysclean::i18n::Text(L"): 与最新版版本并列，受保护不自动清理")});
            }
            continue;
        }

        plan.roles[i] = VersionRole::Older;
        plan.cleanableIndices.push_back(i);
    }
    return plan;
}

BatchOldVersionPlan PlanBatchOldVersionCleanup(
    const std::vector<InstalledAppInfo>& familyMembers,
    const std::vector<InstalledAppInfo>& fullInventory,
    const ForceUninstallHooks* hooks) {
    BatchOldVersionPlan plan = PlanBatchVersionsOnly(familyMembers);
    if (plan.cleanableIndices.empty()) return plan;

    std::vector<size_t> safeIndices;
    safeIndices.reserve(plan.cleanableIndices.size());
    for (size_t idx : plan.cleanableIndices) {
        const auto& m = familyMembers[idx];
        ForcePreflightResult pf = PreflightForceUninstall(m, fullInventory, hooks);
        if (!pf.safe) {
            plan.skippedIndices.push_back({idx, m.displayName + L" (v" + m.displayVersion + L"): " + pf.reason});
        } else {
            safeIndices.push_back(idx);
        }
    }
    plan.cleanableIndices = std::move(safeIndices);
    return plan;
}

BatchLiveValidationResult ValidateBatchTargetInLiveInventory(
    const InstalledAppInfo& target,
    const std::vector<InstalledAppInfo>& plannedBatchTargets,
    const std::vector<InstalledAppInfo>& liveInventory) {
    BatchLiveValidationResult out;
    if (!HasParseableVersion(target.displayVersion)) {
        out.reason = sysclean::i18n::Text(L"目标版本号未知，受保护跳过");
        return out;
    }

    auto matchesIdentity = [](const InstalledAppInfo& a, const InstalledAppInfo& b) -> bool {
        if (!a.uniqueId.empty() && !b.uniqueId.empty()) {
            return EqualsI(a.uniqueId, b.uniqueId);
        }
        return a.source == b.source &&
               EqualsI(a.displayName, b.displayName) &&
               EqualsI(a.displayVersion, b.displayVersion) &&
               CanonicalKey(a.installLocation) == CanonicalKey(b.installLocation) &&
               EqualsI(a.regPath, b.regPath);
    };

    if (target.source == AppSourceKind::Win32Msi) {
        const InstalledAppInfo* liveSelf = nullptr;
        for (const auto& entry : liveInventory) {
            if (!target.uniqueId.empty() && !entry.uniqueId.empty()) {
                if (EqualsI(target.uniqueId, entry.uniqueId)) {
                    liveSelf = &entry;
                    break;
                }
            } else if (matchesIdentity(target, entry)) {
                liveSelf = &entry;
                break;
            }
        }
        if (!liveSelf) {
            out.reason = sysclean::i18n::Text(L"实时盘点中未找到该 Win32 条目（可能已被卸载或替换），已跳过");
            return out;
        }
        if (!EqualsI(liveSelf->displayVersion, target.displayVersion) ||
            CanonicalKey(liveSelf->installLocation) != CanonicalKey(target.installLocation) ||
            NormalizeRegKeyForCompare(liveSelf->regPath, liveSelf->isWow32) !=
                NormalizeRegKeyForCompare(target.regPath, target.isWow32)) {
            out.reason = sysclean::i18n::Text(L"实时盘点显示该 Win32 条目的版本或安装路径已变更，已跳过陈旧条目");
            return out;
        }
    }

    bool hasNewerRetained = false;
    for (const auto& entry : liveInventory) {
        if (entry.familyKey != target.familyKey) continue;
        bool inBatch = false;
        for (const auto& b : plannedBatchTargets) {
            if (matchesIdentity(entry, b)) {
                inBatch = true;
                break;
            }
        }
        if (inBatch) continue;
        if (!HasParseableVersion(entry.displayVersion)) continue;
        if (CompareVersionStrings(entry.displayVersion, target.displayVersion) > 0) {
            hasNewerRetained = true;
            break;
        }
    }

    if (!hasNewerRetained) {
        out.reason = sysclean::i18n::Text(L"实时盘点中已无更的新保留版本，当前版本不再满足旧版清理条件，已保护跳过");
        return out;
    }

    out.valid = true;
    return out;
}

OfficialUninstallResult RunOfficialUninstall(
    const InstalledAppInfo& app,
    std::atomic<bool>& cancelFlag,
    const ForceUninstallHooks* hooks) {
    OfficialUninstallResult res;
    if (app.source == AppSourceKind::MsixAppx) {
        uint32_t timeoutMs = hooks ? hooks->msixTimeoutMs : 30000;
        MsixCommandOutcome msix = RunSystemMsixRemove(app, timeoutMs, cancelFlag, hooks);
        res.launched = msix.launched;
        res.exitCode = msix.exitCode;
        res.timedOut = msix.timedOut;
        res.cancelled = msix.cancelled;
        res.stillPresent = msix.stillPresentAfter;
        if (!msix.launched) {
            res.message = msix.errorMessage.empty() ? sysclean::i18n::Text(L"无法启动系统包管理卸载命令") : msix.errorMessage;
        } else if (msix.cancelled) {
            res.message = sysclean::i18n::Text(L"MSIX 官方卸载已取消");
        } else if (msix.timedOut) {
            res.message = msix.errorMessage;
        } else if (msix.exitCode == 0 && !msix.stillPresentAfter) {
            res.message = sysclean::i18n::Text(L"MSIX 官方卸载已完成并通过 Get-AppxPackage 校验移除");
        } else {
            res.message = msix.errorMessage.empty()
                              ? (sysclean::i18n::Text(L"MSIX 官方卸载或校验失败（退出码 ") + std::to_wstring(msix.exitCode) + L"）")
                              : msix.errorMessage;
        }
        return res;
    }

    std::wstring cmd = ExpandEnv(Trim(app.uninstallCommand));
    std::wstring appNameForCreate;
    if (app.source == AppSourceKind::CliPackage) {
        if (!IsValidNpmPackageName(app.packageId)) {
            res.launched = false;
            res.stillPresent = CheckAppStillPresent(app);
            res.message = sysclean::i18n::Text(L"npm 包名称包含非法字符，已拒绝执行官方卸载");
            return res;
        }
        std::wstring roaming = GetKnownFolder(FOLDERID_RoamingAppData);
        std::wstring npmRoot = roaming.empty() ? L"" : JoinPath(roaming, L"npm");
        std::wstring reparseAt;
        if (!NpmPackageDirectoryMatches(npmRoot, app.packageId, app.installLocation) ||
            !IsDirectoryRaw(app.installLocation) ||
            HasReparsePointOnSelfOrAncestor(app.installLocation, reparseAt)) {
            res.stillPresent = true;
            res.message = sysclean::i18n::Text(L"npm 包目录与包名不匹配或路径不安全，已拒绝执行官方卸载");
            return res;
        }
        std::wstring manifest = JoinPath(app.installLocation, L"package.json");
        WIN32_FILE_ATTRIBUTE_DATA manifestData = {};
        if (!GetFileAttributesExW(ToLongPath(manifest).c_str(), GetFileExInfoStandard, &manifestData) ||
            (manifestData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || IsReparsePoint(manifestData.dwFileAttributes) ||
            CombineFileSize(manifestData.nFileSizeHigh, manifestData.nFileSizeLow) > 2ULL * 1024 * 1024) {
            res.stillPresent = true;
            res.message = sysclean::i18n::Text(L"npm 包清单不可用，已拒绝执行官方卸载");
            return res;
        }
        std::ifstream manifestStream(manifest.c_str(), std::ios::binary);
        std::string manifestContent(static_cast<size_t>(CombineFileSize(manifestData.nFileSizeHigh, manifestData.nFileSizeLow)), '\0');
        if (manifestStream) manifestStream.read(manifestContent.data(), static_cast<std::streamsize>(manifestContent.size()));
        bool manifestMatches = false;
        try {
            manifestMatches = manifestStream && EqualsI(Utf8ToWide(ExtractJsonStringField(manifestContent, "name")), app.packageId);
        } catch (...) {}
        if (!manifestMatches) {
            res.stillPresent = true;
            res.message = sysclean::i18n::Text(L"npm 包清单与包名不匹配，已拒绝执行官方卸载");
            return res;
        }
        std::wstring cmdExe = ResolveSystemBinaryPath(L"cmd.exe");
        // npm.cmd may be user-controlled. Launch only with the limited token below.
        std::wstring npmCmd;
        std::vector<std::wstring> npmDirs = {
            JoinPath(GetKnownFolder(FOLDERID_ProgramFiles), L"nodejs"),
            JoinPath(GetKnownFolder(FOLDERID_ProgramFilesX86), L"nodejs"),
            npmRoot
        };
        for (const auto& dir : npmDirs) {
            if (!IsFixedLocalPath(dir) || HasReparsePointOnSelfOrAncestor(dir, reparseAt)) continue;
            std::wstring candidate = JoinPath(dir, L"npm.cmd");
            DWORD attrs = GetFileAttributesW(ToLongPath(candidate).c_str());
            if (attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY) && !IsReparsePoint(attrs)) {
                npmCmd = candidate;
                break;
            }
        }
        if (cmdExe.empty() || npmCmd.empty() || npmCmd.find_first_of(L"%!") != std::wstring::npos ||
            npmRoot.find_first_of(L"%!") != std::wstring::npos) {
            res.launched = false;
            res.stillPresent = CheckAppStillPresent(app);
            res.message = sysclean::i18n::Text(L"未在受信任目录找到系统 cmd.exe 或 npm.cmd，建议使用“强力删除”");
            return res;
        }
        appNameForCreate = cmdExe;
        cmd = L"\"" + cmdExe + L"\" /d /v:off /c \"\"" + npmCmd + L"\" --prefix \"" + npmRoot +
              L"\" uninstall --global -- " + app.packageId + L"\"";
    } else if (cmd.empty()) {
        res.launched = false;
        res.stillPresent = CheckAppStillPresent(app);
        res.message = sysclean::i18n::Text(L"该条目缺少官方卸载程序，建议直接使用“强力删除”");
        return res;
    }

    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};
    LPCWSTR appNamePtr = appNameForCreate.empty() ? nullptr : appNameForCreate.c_str();
    BOOL created = FALSE;
    DWORD launchError = ERROR_SUCCESS;
    if (app.source == AppSourceKind::CliPackage) {
        HANDLE currentToken = nullptr;
        HANDLE linkedToken = nullptr;
        TOKEN_ELEVATION elevation = {};
        DWORD bytes = 0;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &currentToken) &&
            GetTokenInformation(currentToken, TokenElevation, &elevation, sizeof(elevation), &bytes)) {
            if (!elevation.TokenIsElevated) {
                created = CreateProcessW(appNamePtr, cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi);
                if (!created) launchError = GetLastError();
            } else {
                TOKEN_LINKED_TOKEN linked = {};
                if (GetTokenInformation(currentToken, TokenLinkedToken, &linked, sizeof(linked), &bytes)) {
                    linkedToken = linked.LinkedToken;
                    TOKEN_ELEVATION limited = {};
                    DWORD currentSize = 0, linkedSize = 0;
                    GetTokenInformation(currentToken, TokenUser, nullptr, 0, &currentSize);
                    GetTokenInformation(linkedToken, TokenUser, nullptr, 0, &linkedSize);
                    std::vector<BYTE> currentUser(currentSize), linkedUser(linkedSize);
                    if (currentSize && linkedSize &&
                        GetTokenInformation(currentToken, TokenUser, currentUser.data(), currentSize, &bytes) &&
                        GetTokenInformation(linkedToken, TokenUser, linkedUser.data(), linkedSize, &bytes) &&
                        EqualSid(reinterpret_cast<TOKEN_USER*>(currentUser.data())->User.Sid,
                                 reinterpret_cast<TOKEN_USER*>(linkedUser.data())->User.Sid) &&
                        GetTokenInformation(linkedToken, TokenElevation, &limited, sizeof(limited), &bytes) &&
                        !limited.TokenIsElevated) {
                        created = CreateProcessWithTokenW(linkedToken, 0, appNamePtr, cmd.data(), 0, nullptr, nullptr, &si, &pi);
                        if (!created) launchError = GetLastError();
                    }
                }
            }
        }
        if (linkedToken) CloseHandle(linkedToken);
        if (currentToken) CloseHandle(currentToken);
        if (!created && launchError == ERROR_SUCCESS) launchError = ERROR_ACCESS_DENIED;
    } else {
        created = CreateProcessW(appNamePtr, cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi);
        if (!created) launchError = GetLastError();
    }
    if (!created) {
        DWORD err = launchError;
        res.launched = false;
        res.stillPresent = CheckAppStillPresent(app);
        res.message = sysclean::i18n::Text(L"无法启动官方卸载程序，错误码 ") + std::to_wstring(err);
        return res;
    }

    res.launched = true;
    bool waitFailed = false;
    DWORD waitErr = 0;
    while (true) {
        DWORD wait = WaitForSingleObject(pi.hProcess, 200);
        if (wait == WAIT_OBJECT_0) break;
        if (wait == WAIT_FAILED) {
            waitFailed = true;
            waitErr = GetLastError();
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 1500);
            break;
        }
        if (cancelFlag.load(std::memory_order_relaxed)) {
            res.cancelled = true;
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 1500);
            break;
        }
    }
    DWORD exitCode = 0;
    bool gotExit = (GetExitCodeProcess(pi.hProcess, &exitCode) != FALSE);
    res.exitCode = gotExit ? exitCode : static_cast<uint32_t>(-1);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    if (res.cancelled) {
        res.stillPresent = CheckAppStillPresent(app);
        res.message = sysclean::i18n::Text(L"官方卸载已取消");
        return res;
    }
    if (waitFailed || !gotExit) {
        res.stillPresent = CheckAppStillPresent(app);
        res.message = waitFailed
                          ? (sysclean::i18n::Text(L"等待官方卸载进程失败，错误码 ") + std::to_wstring(waitErr))
                          : sysclean::i18n::Text(L"无法读取官方卸载进程退出码");
        return res;
    }

    // Wait up to 1.5s for async stub uninstallers to finish cleanup
    for (int i = 0; i < 6 && !cancelFlag.load(); ++i) {
        if (!CheckAppStillPresent(app)) break;
        Sleep(250);
    }
    res.stillPresent = CheckAppStillPresent(app);
    if (!res.stillPresent && exitCode == 0) {
        res.message = sysclean::i18n::Text(L"官方卸载已完成");
    } else if (res.stillPresent) {
        res.message = sysclean::i18n::Text(L"官方卸载退出码 ") + std::to_wstring(exitCode) + sysclean::i18n::Text(L"，但程序目录或注册表条目仍存在");
    } else {
        res.message = sysclean::i18n::Text(L"官方卸载已退出（代码 ") + std::to_wstring(exitCode) + L"）";
    }
    return res;
}

