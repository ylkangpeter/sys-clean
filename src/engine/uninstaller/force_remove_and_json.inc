ForceRemoveResult ForceManualUninstallApp(
    const InstalledAppInfo& app,
    const std::wstring& backupDir,
    std::atomic<bool>& cancelFlag) {
    if (app.uniqueId.empty()) {
        ForceRemoveResult res;
        res.abortedByPreflight = true;
        res.conflictReason = sysclean::i18n::Text(L"缺少有效的应用唯一标识，无法通过实时盘点安全核验目标");
        res.message = sysclean::i18n::Text(L"安全预检未通过，已跳过清理: ") + res.conflictReason;
        return res;
    }
    AppInventoryReport inv = ScanAllInstalledApps(cancelFlag);
    return ForceManualUninstallApp(app, backupDir, inv.apps, cancelFlag, nullptr);
}

ForceRemoveResult ForceManualUninstallApp(
    const InstalledAppInfo& app,
    const std::wstring& backupDir,
    const std::vector<InstalledAppInfo>& fullInventory,
    std::atomic<bool>& cancelFlag,
    const ForceUninstallHooks* hooks) {
    ForceRemoveResult res;
    ComGuard com(COINIT_APARTMENTTHREADED);

    if (cancelFlag.load(std::memory_order_relaxed)) {
        res.cancelled = true;
        res.message = sysclean::i18n::Text(L"操作已取消");
        return res;
    }

    // The UI uses this overload directly after refreshing the inventory.
    if (!app.uniqueId.empty() && std::none_of(fullInventory.begin(), fullInventory.end(),
            [&](const InstalledAppInfo& entry) {
                return entry.source == app.source && EqualsI(entry.uniqueId, app.uniqueId);
            })) {
        res.abortedByPreflight = true;
        res.conflictReason = sysclean::i18n::Text(L"实时盘点中已找不到该应用，请重新扫描");
        res.message = res.conflictReason;
        return res;
    }

    // Step 1: Full inventory preflight & safety validation BEFORE any side effects
    ForcePreflightResult pf = PreflightForceUninstall(app, fullInventory, hooks);
    if (!pf.safe) {
        res.abortedByPreflight = true;
        res.conflictReason = pf.reason;
        res.message = sysclean::i18n::Text(L"安全预检未通过，已跳过清理: ") + pf.reason;
        return res;
    }

    // Step 2: MSIX uses ONLY system package management; never manually touch WindowsApps/data/registry
    if (app.source == AppSourceKind::MsixAppx) {
        uint32_t timeoutMs = hooks ? hooks->msixTimeoutMs : 30000;
        MsixCommandOutcome msix = RunSystemMsixRemove(app, timeoutMs, cancelFlag, hooks);
        res.cancelled = msix.cancelled;
        res.timedOut = msix.timedOut;
        res.succeeded = msix.launched && !msix.cancelled && !msix.timedOut &&
                        msix.exitCode == 0 && !msix.stillPresentAfter;
        if (res.succeeded) {
            res.message = sysclean::i18n::Text(L"MSIX 包已通过系统包管理器卸载并经 Get-AppxPackage 校验移除（未手动触碰共享用户数据与 WindowsApps）");
        } else if (!msix.errorMessage.empty()) {
            res.message = msix.errorMessage;
        } else {
            res.message = sysclean::i18n::Text(L"MSIX 卸载或校验失败（退出码 ") + std::to_wstring(msix.exitCode) + L"）";
        }
        return res;
    }

    ProtectionPolicy protection;
    std::wstring policyError;
    auto blocked=[&](const std::wstring& path){
        return !path.empty() && protection.Blocks(path,IsDirectoryRaw(path));
    };
    if(!protection.Load(policyError)||blocked(app.installLocation)||
       std::any_of(app.extraPaths.begin(),app.extraPaths.end(),blocked)){
        res.abortedByPreflight=true;
        res.message=policyError.empty()?sysclean::i18n::Text(L"白名单保护了安装目录或附加路径，跳过整个应用"):policyError;
        res.conflictReason=res.message;
        return res;
    }

    // Step 3: Complete registry backup BEFORE process termination or any deletion
    {
        std::vector<CleanItem> bkpItems;
        auto pushRegBackup = [&](const std::wstring& rawReg) {
            if (rawReg.empty()) return;
            CleanItem ci;
            ci.path = FormatExplicitRegistryPath(rawReg, app.isWow32);
            ci.actionKind = ItemActionKind::DeleteRegistryKey;
            bkpItems.push_back(std::move(ci));
        };
        pushRegBackup(app.regPath);
        for (const auto& er : app.extraRegPaths) {
            pushRegBackup(er);
        }
        if (!bkpItems.empty()) {
            res.regBackupAttempted = true;
            std::wstring bkpErr;
            bool ok = false;
            if (hooks && hooks->exportRegistryBackup) {
                ok = hooks->exportRegistryBackup(bkpItems, backupDir, res.regBackupFile, bkpErr);
            } else {
                ok = scanners::ExportRegistryBackup(bkpItems, backupDir, res.regBackupFile, bkpErr);
            }

            bool backupFileValid = ok && !res.regBackupFile.empty();
            if (backupFileValid && !(hooks && hooks->skipRealMutations)) {
                WIN32_FILE_ATTRIBUTE_DATA fad = {};
                if (!GetFileAttributesExW(ToLongPath(res.regBackupFile).c_str(), GetFileExInfoStandard, &fad) ||
                    CombineFileSize(fad.nFileSizeHigh, fad.nFileSizeLow) <= 2) {
                    backupFileValid = false;
                    if (bkpErr.empty()) bkpErr = sysclean::i18n::Text(L"生成的 .reg 备份文件为空或不可读取");
                }
            }

            if (!backupFileValid) {
                res.abortedByBackup = true;
                res.regBackupSucceeded = false;
                res.regBackupFile.clear();
                res.succeeded = false;
                res.message = sysclean::i18n::Text(L"注册表备份失败，已安全中止（未终止进程或删除任何文件）") +
                              (bkpErr.empty() ? L"" : (L": " + bkpErr));
                return res;
            }
            res.regBackupSucceeded = true;
        }
    }

    if (cancelFlag.load(std::memory_order_relaxed)) {
        res.cancelled = true;
        res.message = sysclean::i18n::Text(L"操作已取消（已完成注册表备份，未执行删除）");
        return res;
    }

    if (hooks && hooks->skipRealMutations) {
        res.succeeded = true;
        res.regKeyRemoved = !app.regPath.empty();
        res.message = sysclean::i18n::Text(L"预检与备份校验通过（测试模式未执行真实删除）");
        return res;
    }

    // Step 4: Terminate running processes holding files inside validated target
    if (!app.installLocation.empty() && PathExistsRaw(app.installLocation)) {
        res.processesTerminated = TerminateProcessesFromTarget(app.installLocation, app.isSingleFileTarget);
    }

    if (cancelFlag.load(std::memory_order_relaxed)) {
        res.cancelled = true;
        res.message = sysclean::i18n::Text(L"操作已取消");
        return res;
    }

    // Step 5: Delete validated target files/directories & extra paths
    bool targetCleanOrScheduled = true;
    if (app.isSingleFileTarget) {
        if (!app.installLocation.empty() && PathExistsRaw(app.installLocation)) {
            ClearReadOnlyAttributesRecursive(app.installLocation, cancelFlag);
            DeleteStats ds;
            if (DeleteSingleFileFast(app.installLocation, ds)) {
                res.filesRemoved += ds.filesDeleted;
                res.bytesReclaimed += ds.bytesDeleted;
            } else if (MoveFileExW(ToLongPath(app.installLocation).c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) {
                res.scheduledRebootDelete = true;
            } else {
                targetCleanOrScheduled = false;
            }
        }
    } else if (!app.installLocation.empty() && IsDirectoryRaw(app.installLocation)) {
        ClearReadOnlyAttributesRecursive(app.installLocation, cancelFlag);
        DeleteStats ds;
        DeleteDirectoryContentsFast(app.installLocation, cancelFlag, ds, true);
        res.filesRemoved += ds.filesDeleted;
        res.bytesReclaimed += ds.bytesDeleted;
        if (!cancelFlag.load(std::memory_order_relaxed) && IsDirectoryRaw(app.installLocation)) {
            bool targetSched = false;
            targetCleanOrScheduled=ScheduleDeleteRemainingOnReboot(app.installLocation, cancelFlag, targetSched);
            if (targetSched) res.scheduledRebootDelete = true;
            else targetCleanOrScheduled = false;
        }
    }

    bool extrasCleanOrScheduled = true;
    for (const auto& extra : app.extraPaths) {
        if (cancelFlag.load(std::memory_order_relaxed)) break;
        if (extra.empty() || !PathExistsRaw(extra)) continue;
        if (IsDirectoryRaw(extra)) {
            ClearReadOnlyAttributesRecursive(extra, cancelFlag);
            DeleteStats ds;
            DeleteDirectoryContentsFast(extra, cancelFlag, ds, true);
            res.filesRemoved += ds.filesDeleted;
            res.bytesReclaimed += ds.bytesDeleted;
            if (IsDirectoryRaw(extra)) {
                bool extraSched = false;
                if(!ScheduleDeleteRemainingOnReboot(extra,cancelFlag,extraSched))extrasCleanOrScheduled=false;
                if (extraSched) res.scheduledRebootDelete = true;
                else extrasCleanOrScheduled = false;
            }
        } else {
            ClearReadOnlyAttributesRecursive(extra, cancelFlag);
            DeleteStats ds;
            if (DeleteSingleFileFast(extra, ds)) {
                res.filesRemoved += ds.filesDeleted;
                res.bytesReclaimed += ds.bytesDeleted;
            } else if (MoveFileExW(ToLongPath(extra).c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) {
                res.scheduledRebootDelete = true;
            } else {
                extrasCleanOrScheduled = false;
            }
        }
    }

    // Step 6: Delete Uninstall registry key(s) respecting WOW64 view
    auto deleteOneRegKey = [&](const std::wstring& fullRegPath) -> bool {
        if (fullRegPath.empty()) return false;
        std::wstring explicitReg = FormatExplicitRegistryPath(fullRegPath, app.isWow32);
        HKEY root = nullptr;
        std::wstring sub;
        if (!ParseRegistryPath(explicitReg, root, sub)) return false;
        REGSAM wow = KEY_WOW64_64KEY;
        if (ToLower(explicitReg).find(L"\\wow6432node\\") == std::wstring::npos && app.isWow32) {
            wow = KEY_WOW64_32KEY;
        }
        size_t slash = sub.rfind(L'\\');
        if (slash == std::wstring::npos || slash + 1 >= sub.size()) return false;
        std::wstring parentSub = sub.substr(0, slash);
        std::wstring leafKey = sub.substr(slash + 1);
        HKeyGuard hParent;
        if (RegOpenKeyExW(root, parentSub.c_str(), 0, KEY_ENUMERATE_SUB_KEYS | DELETE | KEY_SET_VALUE | wow, &hParent) != ERROR_SUCCESS) {
            return false;
        }
        LSTATUS st1 = RegDeleteTreeW(hParent, leafKey.c_str());
        LSTATUS st2 = RegDeleteKeyExW(hParent, leafKey.c_str(), wow, 0);
        return (st1 == ERROR_SUCCESS || st2 == ERROR_SUCCESS || st2 == ERROR_FILE_NOT_FOUND);
    };

    if (!cancelFlag.load(std::memory_order_relaxed) && !app.regPath.empty()) {
        res.regKeyRemoved = deleteOneRegKey(app.regPath);
    }
    bool extraRegsRemoved = true;
    for (const auto& er : app.extraRegPaths) {
        if (cancelFlag.load(std::memory_order_relaxed)) break;
        if (!er.empty() && !deleteOneRegKey(er)) extraRegsRemoved = false;
    }

    // Step 7: Clean orphaned Desktop & Start Menu shortcuts pointing into target
    if (!cancelFlag.load(std::memory_order_relaxed) && !app.installLocation.empty()) {
        std::wstring prefixKey = CanonicalKey(app.installLocation);
        if (!app.isSingleFileTarget && !prefixKey.empty() && prefixKey.back() != L'\\') {
            prefixKey.push_back(L'\\');
        }
        for (const auto& scDir : {GetKnownFolder(FOLDERID_Desktop), GetKnownFolder(FOLDERID_PublicDesktop),
                                  GetKnownFolder(FOLDERID_Programs), GetKnownFolder(FOLDERID_CommonPrograms)}) {
            RemoveMatchingShortcutsInDir(scDir, prefixKey, app.isSingleFileTarget, 0, res.shortcutsRemoved, protection);
        }
    }

    if (cancelFlag.load(std::memory_order_relaxed)) {
        res.cancelled = true;
        res.succeeded = false;
        res.message = sysclean::i18n::Text(L"操作已取消，部分项可能未完成清理");
        return res;
    }

    bool targetGone = app.installLocation.empty() || !PathExistsRaw(app.installLocation);
    bool regsGone = (app.regPath.empty() || res.regKeyRemoved) && extraRegsRemoved;
    res.succeeded = (targetGone || (targetCleanOrScheduled && res.scheduledRebootDelete)) &&
                    extrasCleanOrScheduled && regsGone;
    if (res.succeeded && res.scheduledRebootDelete) {
        res.message = sysclean::i18n::Text(L"已清理大部分文件，剩余被锁定组件已计划重启后自动删除");
    } else if (res.succeeded) {
        res.message = sysclean::i18n::Text(L"强力删除完成：移除 ") + std::to_wstring(res.filesRemoved) + sysclean::i18n::Text(L" 个文件、释放 ") +
                      FormatBytes(res.bytesReclaimed) + sysclean::i18n::Text(L"，清理快捷方式 ") + std::to_wstring(res.shortcutsRemoved) + sysclean::i18n::Text(L" 个");
    } else if (res.scheduledRebootDelete && (!regsGone || !extrasCleanOrScheduled)) {
        res.message = sysclean::i18n::Text(L"强力删除未完全成功：部分锁定文件已计划重启删除，但仍有附加路径或注册表项未能移除");
    } else {
        res.message = sysclean::i18n::Text(L"强力删除未完全成功，仍有目标文件或注册表项未能移除");
    }
    return res;
}

ScanReport ScanPostUninstallResidue(const InstalledAppInfo& app, std::atomic<bool>& cancelFlag) {
    ScanReport rep;
    if (app.source == AppSourceKind::MsixAppx) {
        return rep;
    }
    std::wstring familyRaw = app.familyKey.empty() ? app.displayName : app.familyKey;
    for (const wchar_t* prefix : {L"win32:", L"cli:", L"runner:", L"msix:"}) {
        if (StartsWithI(familyRaw, prefix)) {
            familyRaw = familyRaw.substr(wcslen(prefix));
            break;
        }
    }
    std::wstring token = NormalizeAppToken(familyRaw);
    if (token.size() < 4) return rep;

    RuleResult rule;
    rule.id = "app_uninstall_residue";
    rule.category = CategoryId::InstallLeftovers;
    rule.name = sysclean::i18n::Text(L"卸载残留: ") + app.displayName;
    rule.description = sysclean::i18n::Text(L"卸载后定向追踪到的 AppData / ProgramData 配置与缓存残留");
    rule.risk = RiskLevel::Moderate;

    bool hasSiblings = (app.siblingVersionCount > 1);
    for (const auto& root : {GetKnownFolder(FOLDERID_RoamingAppData), GetKnownFolder(FOLDERID_LocalAppData), GetKnownFolder(FOLDERID_ProgramData)}) {
        if (root.empty() || !IsDirectoryRaw(root)) continue;
        WIN32_FIND_DATAW wfd = {};
        FindGuard fg(FindFirstFileW(JoinPath(root, L"*").c_str(), &wfd));
        if (!fg.valid()) continue;
        do {
            if (cancelFlag.load(std::memory_order_relaxed)) break;
            if (!(wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            std::wstring name = wfd.cFileName;
            if (name[0] == L'.' || IsProtectedDirectoryName(name)) continue;
            if (NormalizeAppToken(name) == token) {
                std::wstring full = JoinPath(root, name);
                TreeStats st = MeasureDirectoryTree(full, cancelFlag, 4, 2500);
                if (st.hitLimit || cancelFlag.load()) continue;
                CleanItem ci;
                ci.path = full;
                ci.sizeBytes = st.totalBytes;
                ci.actionKind = ItemActionKind::DeleteDirectoryTree;
                ci.detail = hasSiblings
                                ? sysclean::i18n::Text(L"同系列仍有其他版本并存，共享配置目录默认保留（如需彻底清空可手动勾选）")
                                : sysclean::i18n::Text(L"匹配软件名的配置/缓存残留");
                ci.lastModifiedUnix = st.newestWriteUnix;
                if (!PopulateCleanItemIdentity(ci,&cancelFlag)) continue;
                ci.selected = !hasSiblings;
                rule.items.push_back(std::move(ci));
            }
        } while (FindNextFileW(fg, &wfd));
    }

    if (!rule.items.empty()) rep.rules.push_back(std::move(rule));
    return rep;
}

std::string AppInventoryToJson(const AppInventoryReport& report, const std::wstring& filterKeyword) {
    std::wstring q = ToLowerTrim(filterKeyword);
    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"durationSeconds\": " << report.durationSeconds << ",\n";
    oss << "  \"totalApps\": " << report.apps.size() << ",\n";
    oss << "  \"multiVersionAppCount\": " << report.multiVersionAppCount << ",\n";
    oss << "  \"apps\": [\n";

    bool first = true;
    for (const auto& a : report.apps) {
        if (!q.empty()) {
            std::wstring hay = ToLower(a.displayName + L" " + a.packageId + L" " + a.familyKey + L" " + a.installLocation);
            if (hay.find(q) == std::wstring::npos) continue;
        }
        if (!first) oss << ",\n";
        first = false;
        oss << "    { \"displayName\": \"" << JsonEscape(WideToUtf8(a.displayName))
            << "\", \"familyKey\": \"" << JsonEscape(WideToUtf8(a.familyKey))
            << "\", \"packageId\": \"" << JsonEscape(WideToUtf8(a.packageId))
            << "\", \"version\": \"" << JsonEscape(WideToUtf8(a.displayVersion))
            << "\", \"source\": " << static_cast<int>(a.source)
            << ", \"installLocation\": \"" << JsonEscape(WideToUtf8(a.installLocation))
            << "\", \"estimatedBytes\": " << a.estimatedBytes
            << ", \"siblingVersionCount\": " << a.siblingVersionCount
            << ", \"uninstallerMissing\": " << (a.uninstallerMissing ? "true" : "false")
            << " }";
    }
    oss << "\n  ]\n}\n";
    return oss.str();
}

