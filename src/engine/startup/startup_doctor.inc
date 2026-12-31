static bool IsServiceConfigDenyTarget(PSID sid) {
    return IsWellKnownSid(sid, WinWorldSid) ||
           IsWellKnownSid(sid, WinBuiltinAdministratorsSid) ||
           IsWellKnownSid(sid, WinLocalSystemSid);
}

bool DaclHasServiceConfigDenyAce(PSECURITY_DESCRIPTOR pSd) {
    if (!pSd) return false;
    BOOL present = FALSE;
    BOOL defaulted = FALSE;
    PACL pDacl = nullptr;
    if (!GetSecurityDescriptorDacl(pSd, &present, &pDacl, &defaulted) || !present || !pDacl) {
        return false;
    }
    ACL_SIZE_INFORMATION asi = {};
    if (!GetAclInformation(pDacl, &asi, sizeof(asi), AclSizeInformation)) {
        return false;
    }
    for (DWORD i = 0; i < asi.AceCount; ++i) {
        LPVOID pAce = nullptr;
        if (!GetAce(pDacl, i, &pAce) || !pAce) continue;
        auto* hdr = reinterpret_cast<PACE_HEADER>(pAce);
        if (hdr->AceType == ACCESS_DENIED_ACE_TYPE) {
            auto* deny = reinterpret_cast<ACCESS_DENIED_ACE*>(pAce);
            if (hdr->AceSize >= sizeof(ACCESS_DENIED_ACE) &&
                (deny->Mask & SERVICE_CHANGE_CONFIG) != 0 &&
                IsServiceConfigDenyTarget(reinterpret_cast<PSID>(&deny->SidStart))) {
                return true;
            }
        }
    }
    return false;
}

bool BuildSdWithoutServiceConfigDenyAce(PSECURITY_DESCRIPTOR pInputSd, std::vector<BYTE>& outSelfRelativeSd, bool& outModified) {
    outSelfRelativeSd.clear();
    outModified = false;
    if (!pInputSd) return false;

    BOOL present = FALSE;
    BOOL defaulted = FALSE;
    PACL pDacl = nullptr;
    if (!GetSecurityDescriptorDacl(pInputSd, &present, &pDacl, &defaulted) || !present || !pDacl) {
        return false;
    }
    if (pDacl->AclSize == 0) return false;

    std::vector<BYTE> aclCopy(pDacl->AclSize);
    memcpy(aclCopy.data(), pDacl, pDacl->AclSize);
    PACL pNewAcl = reinterpret_cast<PACL>(aclCopy.data());

    ACL_SIZE_INFORMATION asi = {};
    if (!GetAclInformation(pNewAcl, &asi, sizeof(asi), AclSizeInformation)) {
        return false;
    }

    constexpr ACCESS_MASK kDenyMaskToClear = SERVICE_CHANGE_CONFIG;
    for (int i = static_cast<int>(asi.AceCount) - 1; i >= 0; --i) {
        LPVOID pAce = nullptr;
        if (!GetAce(pNewAcl, static_cast<DWORD>(i), &pAce) || !pAce) continue;
        auto* hdr = reinterpret_cast<PACE_HEADER>(pAce);
        if (hdr->AceType == ACCESS_DENIED_ACE_TYPE && hdr->AceSize >= sizeof(ACCESS_DENIED_ACE)) {
            auto* deny = reinterpret_cast<ACCESS_DENIED_ACE*>(pAce);
            PSID pSid = reinterpret_cast<PSID>(&deny->SidStart);
            if ((deny->Mask & kDenyMaskToClear) != 0 && IsServiceConfigDenyTarget(pSid)) {
                deny->Mask &= ~kDenyMaskToClear;
                outModified = true;
                if (deny->Mask == 0) {
                    DeleteAce(pNewAcl, static_cast<DWORD>(i));
                }
            }
        }
    }

    SECURITY_DESCRIPTOR absSd = {};
    if (!InitializeSecurityDescriptor(&absSd, SECURITY_DESCRIPTOR_REVISION)) {
        return false;
    }
    if (!SetSecurityDescriptorDacl(&absSd, TRUE, pNewAcl, defaulted)) {
        return false;
    }
    SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
    DWORD revision = 0;
    if (GetSecurityDescriptorControl(pInputSd, &ctrl, &revision)) {
        constexpr SECURITY_DESCRIPTOR_CONTROL kPreservedFlags =
            SE_DACL_AUTO_INHERIT_REQ | SE_DACL_AUTO_INHERITED | SE_DACL_PROTECTED;
        SetSecurityDescriptorControl(&absSd, kPreservedFlags, ctrl & kPreservedFlags);
    }

    DWORD needed = 0;
    MakeSelfRelativeSD(&absSd, nullptr, &needed);
    if (needed == 0) return false;
    outSelfRelativeSd.resize(needed);
    if (!MakeSelfRelativeSD(&absSd, outSelfRelativeSd.data(), &needed)) {
        outSelfRelativeSd.clear();
        return false;
    }
    return true;
}

bool SetStartupItemEnabled(StartupItem& item, bool enable, std::wstring& outError, bool allowClearSelfDefenseDacl) {
    item.daclRestoreFailed = false;
    outError.clear();
    if (item.channel == StartupChannel::RegistryRun || item.channel == StartupChannel::StartupFolder) {
        HKEY root = item.isMachineScope ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;
        if (WriteStartupApprovedEnabled(root, ApprovedSubKey(item.channel, item.isWow32), item.valueName, enable, outError)) {
            item.enabled = enable;
            return true;
        }
        return false;
    }
    if (item.channel == StartupChannel::ScheduledTask) {
        ComGuard com(COINIT_APARTMENTTHREADED);
        ITaskService* svc = nullptr;
        if (FAILED(CoCreateInstance(kClsidTaskScheduler, nullptr, CLSCTX_INPROC_SERVER, kIidTaskService, reinterpret_cast<void**>(&svc))) || !svc) {
            outError = sysclean::i18n::Text(L"无法连接到 Windows 计划任务服务");
            return false;
        }
        VARIANT empty;
        VariantInit(&empty);
        bool ok = false;
        if (SUCCEEDED(svc->Connect(empty, empty, empty, empty))) {
            size_t slash = item.location.rfind(L'\\');
            std::wstring folderPath = (slash == 0 || slash == std::wstring::npos) ? L"\\" : item.location.substr(0, slash);
            std::wstring taskName = (slash == std::wstring::npos) ? item.location : item.location.substr(slash + 1);
            BSTR bf = SysAllocString(folderPath.c_str());
            BSTR bt = SysAllocString(taskName.c_str());
            ITaskFolder* folder = nullptr;
            if (SUCCEEDED(svc->GetFolder(bf, &folder)) && folder) {
                IRegisteredTask* task = nullptr;
                if (SUCCEEDED(folder->GetTask(bt, &task)) && task) {
                    if (SUCCEEDED(task->put_Enabled(enable ? VARIANT_TRUE : VARIANT_FALSE))) {
                        item.enabled = enable;
                        ok = true;
                    } else {
                        outError = sysclean::i18n::Text(L"修改计划任务状态失败（需要管理员权限）");
                    }
                    task->Release();
                }
                folder->Release();
            }
            SysFreeString(bf);
            SysFreeString(bt);
        }
        svc->Release();
        return ok;
    }
    if (item.channel == StartupChannel::ThirdPartyService) {
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!scm) {
            outError = sysclean::i18n::Text(L"无法打开服务管理器，错误码 ") + std::to_wstring(GetLastError());
            return false;
        }
        auto applyStartType = [&](SC_HANDLE hSvc) -> bool {
            BOOL ok = ChangeServiceConfigW(hSvc, SERVICE_NO_CHANGE, enable ? SERVICE_AUTO_START : SERVICE_DEMAND_START,
                                           SERVICE_NO_CHANGE, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
            if (!ok) {
                DWORD err = GetLastError();
                outError = sysclean::i18n::Text(L"更改服务启动类型失败，错误码 ") + std::to_wstring(err) +
                           (err == ERROR_ACCESS_DENIED ? sysclean::i18n::Text(L"（可能被内核安全驱动如火绒/Sysdiag 拦截）") : L"");
                return false;
            }
            item.enabled = enable;
            return true;
        };

        auto isSystemProtectedService = [&](SC_HANDLE scmHandle, const std::wstring& svcName, std::wstring& outReason) -> bool {
            SC_HANDLE hCfg = OpenServiceW(scmHandle, svcName.c_str(), SERVICE_QUERY_CONFIG);
            if (!hCfg) {
                outReason = sysclean::i18n::Text(L"无法查询服务二进制路径，已安全拒绝修改: ") + svcName;
                return true; // fail closed
            }
            DWORD cfgNeed = 0;
            QueryServiceConfigW(hCfg, nullptr, 0, &cfgNeed);
            std::wstring binPath;
            if (cfgNeed > 0 && cfgNeed < 65536) {
                std::vector<BYTE> cfgBuf(cfgNeed);
                auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(cfgBuf.data());
                if (QueryServiceConfigW(hCfg, cfg, cfgNeed, &cfgNeed) && cfg->lpBinaryPathName) {
                    binPath = cfg->lpBinaryPathName;
                }
            }
            CloseServiceHandle(hCfg);

            std::wstring trimmed = Trim(binPath);
            if (trimmed.empty()) {
                outReason = sysclean::i18n::Text(L"服务二进制路径为空，已安全拒绝修改: ") + svcName;
                return true;
            }
            std::wstring lowTrimmed = ToLower(trimmed);
            if (lowTrimmed.find(L"svchost.exe") != std::wstring::npos) {
                outReason = sysclean::i18n::Text(L"拒绝修改 svchost.exe 托管的系统服务: ") + svcName;
                return true;
            }
            std::wstring exe = ExpandEnv(ExtractExecutableFromCommand(trimmed));
            if (exe.empty()) {
                outReason = sysclean::i18n::Text(L"无法解析服务可执行文件路径，已安全拒绝修改: ") + svcName;
                return true;
            }
            std::wstring normExe = NormalizeSlashes(exe);
            if (StartsWithI(normExe, L"\\SystemRoot\\") ||
                StartsWithI(normExe, L"System32\\") ||
                StartsWithI(normExe, L"SysWOW64\\")) {
                outReason = sysclean::i18n::Text(L"拒绝修改 Windows 系统目录服务的安全描述符: ") + svcName;
                return true;
            }
            std::wstring sysRoot = GetWindowsDir();
            if (!sysRoot.empty()) {
                std::wstring normSysRoot = TrimTrailingSlash(NormalizeSlashes(sysRoot)) + L"\\";
                if (StartsWithI(normExe, normSysRoot)) {
                    outReason = sysclean::i18n::Text(L"拒绝修改 Windows 系统目录服务的安全描述符: ") + svcName;
                    return true;
                }
            }
            return false;
        };

        std::wstring guardReason;
        if (isSystemProtectedService(scm, item.valueName, guardReason)) {
            CloseServiceHandle(scm);
            outError = guardReason;
            return false;
        }

        SC_HANDLE hSvc = OpenServiceW(scm, item.valueName.c_str(), SERVICE_CHANGE_CONFIG);
        if (hSvc) {
            bool ok = applyStartType(hSvc);
            CloseServiceHandle(hSvc);
            CloseServiceHandle(scm);
            return ok;
        }

        DWORD openErr = GetLastError();
        if (openErr != ERROR_ACCESS_DENIED) {
            CloseServiceHandle(scm);
            outError = sysclean::i18n::Text(L"打开服务配置失败，错误码 ") + std::to_wstring(openErr);
            return false;
        }

        bool isPpl = true;
        bool hasDenyDacl = false;
        InspectServiceProtection(scm, item.valueName, isPpl, hasDenyDacl);
        item.isPplProtected = isPpl;
        item.hasDenyConfigDacl = hasDenyDacl;

        if (isPpl) {
            CloseServiceHandle(scm);
            outError = sysclean::i18n::Text(L"该服务受 Windows PPL 内核保护或无法验证保护状态，禁止修改启动类型");
            return false;
        }

        if (DetectGovernanceStatus().PolicyMutationBlocked()) {
            CloseServiceHandle(scm);
            outError = sysclean::i18n::Text(L"当前设备处于企业/域/MDM 托管状态，已禁止自动修改服务 DACL 权限");
            return false;
        }

        if (!hasDenyDacl) {
            CloseServiceHandle(scm);
            outError = sysclean::i18n::Text(L"打开服务配置被拒绝 (ERROR_ACCESS_DENIED / 5)，可能被安全软件自保护驱动（如火绒/Sysdiag）拦截");
            return false;
        }

        if (!allowClearSelfDefenseDacl) {
            CloseServiceHandle(scm);
            outError = sysclean::i18n::Text(L"服务 DACL 含厂商防修改拒绝项 (Deny SERVICE_CHANGE_CONFIG)，需确认后移除拒绝项");
            return false;
        }

        SC_HANDLE hDac = OpenServiceW(scm, item.valueName.c_str(), READ_CONTROL | WRITE_DAC);
        if (!hDac) {
            DWORD dacErr = GetLastError();
            CloseServiceHandle(scm);
            outError = sysclean::i18n::Text(L"无法获取服务 WRITE_DAC 权限，错误码 ") + std::to_wstring(dacErr) +
                       sysclean::i18n::Text(L"（可能被安全软件内核驱动拦截）");
            return false;
        }

        DWORD sdNeed = 0;
        QueryServiceObjectSecurity(hDac, DACL_SECURITY_INFORMATION, nullptr, 0, &sdNeed);
        std::vector<BYTE> originalSdBuf(sdNeed);
        if (sdNeed == 0 || !QueryServiceObjectSecurity(hDac, DACL_SECURITY_INFORMATION, originalSdBuf.data(), sdNeed, &sdNeed)) {
            DWORD qErr = GetLastError();
            CloseServiceHandle(hDac);
            CloseServiceHandle(scm);
            outError = sysclean::i18n::Text(L"读取服务 DACL 失败，错误码 ") + std::to_wstring(qErr);
            return false;
        }

        std::vector<BYTE> newSd;
        bool modified = false;
        if (!BuildSdWithoutServiceConfigDenyAce(originalSdBuf.data(), newSd, modified) || !modified) {
            CloseServiceHandle(hDac);
            CloseServiceHandle(scm);
            outError = sysclean::i18n::Text(L"未能解析或移除服务 DACL 中的拒绝配置项");
            return false;
        }

        // Persist recovery information before changing access. History flushes on append
        // and caps each detail at 1024 characters. Never save a truncated descriptor.
        HistoryRecord recovery;
        recovery.action = L"Service DACL";
        recovery.target = item.valueName;
        recovery.status = L"SDDL";
        LPWSTR originalSddl = nullptr;
        if (ConvertSecurityDescriptorToStringSecurityDescriptorW(originalSdBuf.data(), SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION, &originalSddl, nullptr)) {
            recovery.detail = originalSddl;
            LocalFree(originalSddl);
        }
        std::wstring historyError;
        if (recovery.detail.empty() || recovery.detail.size() > 1024 ||
            !OperationHistory().Append(recovery, historyError)) {
            CloseServiceHandle(hDac);
            CloseServiceHandle(scm);
            outError = sysclean::i18n::Text(L"无法完整保存原始服务 DACL，已取消修改。") + historyError;
            return false;
        }

        if (!SetServiceObjectSecurity(hDac, DACL_SECURITY_INFORMATION, reinterpret_cast<PSECURITY_DESCRIPTOR>(newSd.data()))) {
            DWORD sErr = GetLastError();
            CloseServiceHandle(hDac);
            CloseServiceHandle(scm);
            outError = sysclean::i18n::Text(L"写入服务 DACL 失败，错误码 ") + std::to_wstring(sErr) +
                       sysclean::i18n::Text(L"（可能被厂商或安全软件驱动拦截）");
            return false;
        }

        SC_HANDLE hSvcRetry = OpenServiceW(scm, item.valueName.c_str(), SERVICE_CHANGE_CONFIG);
        DWORD retryErr = hSvcRetry ? ERROR_SUCCESS : GetLastError();

        // An open service handle retains its granted access after the DACL is restored.
        // Restore before changing the start type to minimize the permission change window.
        bool restored = SetServiceObjectSecurity(hDac, DACL_SECURITY_INFORMATION,
            reinterpret_cast<PSECURITY_DESCRIPTOR>(originalSdBuf.data())) != FALSE;
        DWORD restoreErr = restored ? ERROR_SUCCESS : GetLastError();
        if (!restored) {
            item.daclRestoreFailed = true;
            item.hasDenyConfigDacl = false;
            outError = sysclean::i18n::Text(L"警告：恢复原始服务 DACL 失败，错误码 ") + std::to_wstring(restoreErr);
            outError += sysclean::i18n::Text(L"；原始 DACL (SDDL): ") + recovery.detail;
        } else {
            item.hasDenyConfigDacl = true;
            if (!hSvcRetry) {
                outError = sysclean::i18n::Text(L"已临时移除 DACL 拒绝项，但重新打开服务配置仍失败，错误码 ") + std::to_wstring(retryErr);
            }
        }
        bool ok = restored && hSvcRetry && applyStartType(hSvcRetry);
        if (hSvcRetry) CloseServiceHandle(hSvcRetry);
        CloseServiceHandle(hDac);
        CloseServiceHandle(scm);
        return ok;
    }
    return false;
}

std::vector<RegistryDoctorItem> ScanRegistryDoctor(std::atomic<bool>& cancelFlag) {
    std::vector<RegistryDoctorItem> out;
    ScanContextMenuRoot(L"*\\shellex\\ContextMenuHandlers", sysclean::i18n::Text(L"文件右键"), out);
    ScanContextMenuRoot(L"Directory\\shellex\\ContextMenuHandlers", sysclean::i18n::Text(L"目录右键"), out);
    ScanContextMenuRoot(L"Directory\\Background\\shellex\\ContextMenuHandlers", sysclean::i18n::Text(L"空白处右键"), out);
    ScanContextMenuRoot(L"Folder\\shellex\\ContextMenuHandlers", sysclean::i18n::Text(L"文件夹右键"), out);
    ScanPathEnvHive(HKEY_CURRENT_USER, L"HKCU", L"Environment", out);
    ScanPathEnvHive(HKEY_LOCAL_MACHINE, L"HKLM", L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment", out);
    if (!cancelFlag.load()) ScanFirewallDeadRules(cancelFlag, out);
    if (!cancelFlag.load()) ScanBrokenFileAssocs(out);
    return out;
}

bool ToggleContextMenuHandler(RegistryDoctorItem& item, bool enable, std::wstring& outError) {
    outError.clear();
    HKEY root = nullptr;
    std::wstring sub;
    if (!ParseRegistryPath(item.regPath, root, sub)) {
        outError = sysclean::i18n::Text(L"无效的注册表路径");
        return false;
    }
    HKeyGuard hKey;
    LSTATUS st = RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ | KEY_SET_VALUE, &hKey);
    if (st != ERROR_SUCCESS) {
        outError = sysclean::i18n::Text(L"无法打开右键菜单注册表键，错误码 ") + std::to_wstring(st);
        return false;
    }
    std::wstring newVal = enable ? item.valueName : (L"-" + item.valueName);
    st = RegSetValueExW(hKey, nullptr, 0, REG_SZ, reinterpret_cast<const BYTE*>(newVal.c_str()),
                        static_cast<DWORD>((newVal.size() + 1) * sizeof(wchar_t)));
    if (st != ERROR_SUCCESS) {
        outError = sysclean::i18n::Text(L"修改右键菜单状态失败，错误码 ") + std::to_wstring(st);
        return false;
    }
    item.isDisabled = !enable;
    return true;
}

bool FixRegistryDoctorItems(
    std::vector<RegistryDoctorItem>& items,
    const std::wstring& backupDir,
    std::wstring& outBackupFile,
    size_t& outFixedCount,
    std::wstring& outError) {
    outBackupFile.clear();
    outFixedCount = 0;
    outError.clear();

    auto extractPathEntry = [](const RegistryDoctorItem& it) -> std::wstring {
        const std::wstring deadPrefix = sysclean::i18n::Text(L"目录已不存在: ");
        const std::wstring dupPrefix = sysclean::i18n::Text(L"重复条目: ");
        if (it.isDead && StartsWithI(it.targetDetail, deadPrefix)) {
            return Trim(it.targetDetail.substr(deadPrefix.size()));
        }
        if (it.isDuplicate && StartsWithI(it.targetDetail, dupPrefix)) {
            return Trim(it.targetDetail.substr(dupPrefix.size()));
        }
        size_t colon = it.targetDetail.find(L": ");
        if (colon != std::wstring::npos) {
            return Trim(it.targetDetail.substr(colon + 2));
        }
        return Trim(it.targetDetail);
    };

    auto canCleanDoctorItem = [](const RegistryDoctorItem& it) -> bool {
        return it.kind != DoctorItemKind::ContextMenuHandler || it.isDead;
    };

    std::vector<CleanItem> backupTargets;
    size_t selectedCount = 0;
    std::unordered_set<std::wstring> userDeadKeys, userDupKeys;
    std::unordered_set<std::wstring> sysDeadKeys, sysDupKeys;
    for (auto& it : items) {
        if (!it.selected) continue;
        if (!canCleanDoctorItem(it)) {
            it.selected = false;
            continue;
        }
        ++selectedCount;
        CleanItem ci;
        ci.path = it.regPath;
        ci.valueName = it.valueName;
        if (it.kind == DoctorItemKind::FirewallDeadRule || it.kind == DoctorItemKind::PathDeadOrDuplicate) {
            ci.actionKind = ItemActionKind::DeleteRegistryValue;
            if (it.kind == DoctorItemKind::PathDeadOrDuplicate) {
                std::wstring entry = extractPathEntry(it);
                std::wstring key = CanonicalKey(ExpandEnv(StripQuotes(entry)));
                if (!key.empty()) {
                    bool isUser = StartsWithI(it.regPath, L"HKCU\\");
                    if (it.isDuplicate && !it.isDead) {
                        (isUser ? userDupKeys : sysDupKeys).insert(key);
                    } else {
                        (isUser ? userDeadKeys : sysDeadKeys).insert(key);
                    }
                }
            }
        } else {
            ci.actionKind = ItemActionKind::DeleteRegistryKey;
        }
        backupTargets.push_back(std::move(ci));
    }
    if (backupTargets.empty()) return true;

    if (!scanners::ExportRegistryBackup(backupTargets, backupDir, outBackupFile, outError)) {
        return false;
    }

    // Apply selective PATH sanitizations atomically (preserving unchecked entries)
    auto cleanSelectedEnvPath = [&](HKEY root, const std::wstring& subKey,
                                    const std::unordered_set<std::wstring>& deadToRemove,
                                    const std::unordered_set<std::wstring>& dupToRemove,
                                    std::unordered_set<std::wstring>& removedDead,
                                    std::unordered_set<std::wstring>& removedDup) -> bool {
        if (deadToRemove.empty() && dupToRemove.empty()) return false;
        std::wstring raw;
        if (!ReadRegString(root, subKey, L"Path", 0, raw)) return false;

        std::unordered_set<std::wstring> seen;
        std::vector<std::wstring> kept;
        bool changed = false;

        size_t start = 0;
        while (start <= raw.size()) {
            size_t semi = raw.find(L';', start);
            std::wstring entry = Trim(semi == std::wstring::npos ? raw.substr(start) : raw.substr(start, semi - start));
            if (!entry.empty()) {
                std::wstring key = CanonicalKey(ExpandEnv(StripQuotes(entry)));
                if (deadToRemove.count(key) > 0) {
                    removedDead.insert(key);
                    changed = true;
                } else if (!seen.insert(key).second) {
                    if (dupToRemove.count(key) > 0) {
                        removedDup.insert(key);
                        changed = true;
                    } else {
                        kept.push_back(entry);
                    }
                } else {
                    kept.push_back(entry);
                }
            }
            if (semi == std::wstring::npos) break;
            start = semi + 1;
        }

        if (!changed) return false;

        std::wstring cleaned;
        for (size_t i = 0; i < kept.size(); ++i) {
            if (i > 0) cleaned.push_back(L';');
            cleaned += kept[i];
        }
        HKeyGuard hKey;
        if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_SET_VALUE, &hKey) != ERROR_SUCCESS) {
            removedDead.clear();
            removedDup.clear();
            return false;
        }
        LSTATUS st = RegSetValueExW(hKey, L"Path", 0, REG_EXPAND_SZ,
                                    reinterpret_cast<const BYTE*>(cleaned.c_str()),
                                    static_cast<DWORD>((cleaned.size() + 1) * sizeof(wchar_t)));
        if (st != ERROR_SUCCESS) {
            removedDead.clear();
            removedDup.clear();
            return false;
        }
        return true;
    };

    std::unordered_set<std::wstring> userRemovedDead, userRemovedDup;
    std::unordered_set<std::wstring> sysRemovedDead, sysRemovedDup;
    bool userPathOk = cleanSelectedEnvPath(HKEY_CURRENT_USER, L"Environment",
                                           userDeadKeys, userDupKeys, userRemovedDead, userRemovedDup);
    bool sysPathOk = cleanSelectedEnvPath(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
                                          sysDeadKeys, sysDupKeys, sysRemovedDead, sysRemovedDup);
    if (userPathOk || sysPathOk) {
        DWORD_PTR resMsg = 0;
        SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, reinterpret_cast<LPARAM>(L"Environment"),
                            SMTO_ABORTIFHUNG, 1000, &resMsg);
    }

    std::vector<bool> fixedMask(items.size(), false);
    for (size_t idx = 0; idx < items.size(); ++idx) {
        auto& it = items[idx];
        if (!it.selected) continue;
        if (!canCleanDoctorItem(it)) {
            it.selected = false;
            continue;
        }
        if (it.kind == DoctorItemKind::PathDeadOrDuplicate) {
            std::wstring entry = extractPathEntry(it);
            std::wstring key = CanonicalKey(ExpandEnv(StripQuotes(entry)));
            bool isUser = StartsWithI(it.regPath, L"HKCU\\");
            bool fixed = false;
            if (it.isDuplicate && !it.isDead) {
                fixed = isUser ? (userPathOk && userRemovedDup.count(key) > 0)
                               : (sysPathOk && sysRemovedDup.count(key) > 0);
            } else {
                fixed = isUser ? (userPathOk && userRemovedDead.count(key) > 0)
                               : (sysPathOk && sysRemovedDead.count(key) > 0);
            }
            if (fixed) {
                ++outFixedCount;
                it.selected = false;
                fixedMask[idx] = true;
            }
            continue;
        }
        HKEY root = nullptr;
        std::wstring sub;
        if (!ParseRegistryPath(it.regPath, root, sub) || sub.empty()) continue;
        if (it.kind == DoctorItemKind::FirewallDeadRule) {
            HKeyGuard hKey;
            if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_SET_VALUE, &hKey) == ERROR_SUCCESS) {
                if (RegDeleteValueW(hKey, it.valueName.c_str()) == ERROR_SUCCESS) {
                    ++outFixedCount;
                    it.selected = false;
                    fixedMask[idx] = true;
                }
            }
        } else {
            if (RegDeleteTreeW(root, sub.c_str()) == ERROR_SUCCESS) {
                ++outFixedCount;
                it.selected = false;
                fixedMask[idx] = true;
            }
        }
    }
    if (outFixedCount > 0) {
        std::vector<RegistryDoctorItem> remaining;
        remaining.reserve(items.size() - outFixedCount);
        for (size_t idx = 0; idx < items.size(); ++idx) {
            if (!fixedMask[idx]) remaining.push_back(std::move(items[idx]));
        }
        items = std::move(remaining);
    }
    if (selectedCount > 0 && outFixedCount == 0) {
        outError = sysclean::i18n::Text(L"所选注册表异常项均未能修复");
        return false;
    }
    return true;
}

StartupMgrReport ScanStartupAndComponents(std::atomic<bool>& cancelFlag) {
    auto t0 = std::chrono::steady_clock::now();
    StartupMgrReport rep;
    rep.startupItems = ScanStartupItems(cancelFlag);
    if (!cancelFlag.load()) rep.doctorItems = ScanRegistryDoctor(cancelFlag);
    rep.durationSeconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return rep;
}

std::string StartupMgrReportToJson(const StartupMgrReport& report) {
    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"durationSeconds\": " << report.durationSeconds << ",\n";
    oss << "  \"startupCount\": " << report.startupItems.size() << ",\n";
    oss << "  \"doctorItemCount\": " << report.doctorItems.size() << ",\n";
    oss << "  \"sampleStartup\": [\n";
    size_t maxS = std::min<size_t>(report.startupItems.size(), 15);
    for (size_t i = 0; i < maxS; ++i) {
        const auto& s = report.startupItems[i];
        oss << "    { \"name\": \"" << JsonEscape(WideToUtf8(s.name))
            << "\", \"channel\": " << static_cast<int>(s.channel)
            << ", \"enabled\": " << (s.enabled ? "true" : "false")
            << ", \"missing\": " << (s.fileMissing ? "true" : "false") << " }"
            << (i + 1 < maxS ? "," : "") << "\n";
    }
    oss << "  ]\n}\n";
    return oss.str();
}

