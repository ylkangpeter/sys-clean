// ---------- Public API ----------

GovernanceStatus DetectGovernanceStatus() {
    GovernanceStatus st;
    LPWSTR nameBuf = nullptr;
    NETSETUP_JOIN_STATUS joinStatus = NetSetupUnknownStatus;
    if (NetGetJoinInformation(nullptr, &nameBuf, &joinStatus) == NERR_Success) {
        st.domainQueryKnown = joinStatus == NetSetupDomainName ||
                              joinStatus == NetSetupWorkgroupName || joinStatus == NetSetupUnjoined;
        st.isDomainJoined = (joinStatus == NetSetupDomainName);
        if (nameBuf) {
            if(st.isDomainJoined) st.domainOrOrgName = nameBuf;
            NetApiBufferFree(nameBuf);
        }
    }

    // NetGetAadJoinInformation is Windows 10+ and may not be declared by
    // every MinGW SDK. Resolve only the known local Netapi32 exports; the
    // documented DSREG_JOIN_INFO begins with DSREG_JOIN_TYPE (32-bit enum).
    // Read only that field, never account email, tenant ID or enrollment URLs.
    HMODULE netapi=GetModuleHandleW(L"netapi32.dll");
    using GetJoin=HRESULT (WINAPI*)(LPCWSTR,void**);
    using FreeJoin=void (WINAPI*)(void*);
    auto getJoin=netapi?reinterpret_cast<GetJoin>(GetProcAddress(netapi,"NetGetAadJoinInformation")):nullptr;
    auto freeJoin=netapi?reinterpret_cast<FreeJoin>(GetProcAddress(netapi,"NetFreeAadJoinInformation")):nullptr;
    if(getJoin&&freeJoin){
        void* info=nullptr;
        const HRESULT hr=getJoin(nullptr,&info);
        if(SUCCEEDED(hr)){
            if(!info)st.cloudJoinQueryKnown=true;
            else {
                // DSREG_UNKNOWN_JOIN=0, DSREG_DEVICE_JOIN=1, DSREG_WORKPLACE_JOIN=2.
                uint32_t kind=0;std::memcpy(&kind,info,sizeof(kind));
                st.cloudJoinQueryKnown=kind==1||kind==2;
                st.isCloudDeviceJoined=kind==1;
                st.hasWorkAccount=kind==2;
            }
        }
        if(info)freeJoin(info);
    }

    const std::wstring enrollBase = L"SOFTWARE\\Microsoft\\Enrollments";
    HKeyGuard hEn;
    LONG opened=RegOpenKeyExW(HKEY_LOCAL_MACHINE,enrollBase.c_str(),0,KEY_READ|KEY_WOW64_64KEY,&hEn);
    if(opened==ERROR_FILE_NOT_FOUND||opened==ERROR_PATH_NOT_FOUND)st.mdmQueryKnown=true;
    if(opened==ERROR_SUCCESS){
        constexpr DWORD limit=512;
        bool complete=true,ended=false;
        for(DWORD i=0;i<limit;++i){
            wchar_t sub[256] = {};
            DWORD len=static_cast<DWORD>(std::size(sub));
            LONG result=RegEnumKeyExW(hEn,i,sub,&len,nullptr,nullptr,nullptr,nullptr);
            if(result==ERROR_NO_MORE_ITEMS){ended=true;break;}
            if(result!=ERROR_SUCCESS){complete=false;break;}
            HKeyGuard child;
            if(RegOpenKeyExW(hEn,sub,0,KEY_QUERY_VALUE,&child)!=ERROR_SUCCESS){complete=false;continue;}
            // UPN presence is evidence only. Do not retrieve or expose the
            // actual username. Provider ID and enrollment state can be stale.
            DWORD upnBytes=0,upnType=0;
            LONG upnResult=RegQueryValueExW(child,L"UPN",nullptr,&upnType,nullptr,&upnBytes);
            bool upnObserved=upnResult==ERROR_SUCCESS&&(upnType==REG_SZ||upnType==REG_EXPAND_SZ)&&upnBytes>sizeof(wchar_t);
            if(upnResult!=ERROR_SUCCESS&&upnResult!=ERROR_FILE_NOT_FOUND)complete=false;
            wchar_t providerBuf[256]={};
            DWORD providerBytes=sizeof(providerBuf),providerType=0;
            LONG providerResult=RegQueryValueExW(child,L"ProviderID",nullptr,&providerType,
                reinterpret_cast<LPBYTE>(providerBuf),&providerBytes);
            std::wstring provider;
            if(providerResult==ERROR_SUCCESS && providerType==REG_SZ &&
                providerBytes>=sizeof(wchar_t)&&providerBytes<=sizeof(providerBuf)&&providerBytes%sizeof(wchar_t)==0){
                providerBuf[std::size(providerBuf)-1]=0;provider=providerBuf;
            }else if(providerResult!=ERROR_FILE_NOT_FOUND){complete=false;}
            DWORD enrollState=0,stateBytes=sizeof(enrollState),stateType=0;
            LONG stateResult=RegQueryValueExW(child,L"EnrollmentState",nullptr,&stateType,
                reinterpret_cast<LPBYTE>(&enrollState),&stateBytes);
            if(stateResult!=ERROR_SUCCESS&&stateResult!=ERROR_FILE_NOT_FOUND)complete=false;
            std::wstring lowProv=ToLowerTrim(provider);
            bool isBuiltinAuthority=(lowProv==L"local authority"||lowProv==L"cloud authority"||
                lowProv==L"deploy authority"||lowProv==L"local_enrollment");
            bool activeIndicator=stateResult==ERROR_SUCCESS&&stateType==REG_DWORD&&stateBytes==sizeof(enrollState)&&enrollState==1;
            if(upnObserved||(!provider.empty()&&!isBuiltinAuthority&&activeIndicator))st.isMdmEnrolled=true;
        }
        st.mdmQueryKnown=complete&&ended;
    }
    return st;
}

SecurityAuditReport RunSecurityAudit(std::atomic<bool>& cancelFlag) {
    auto t0 = std::chrono::steady_clock::now();
    SecurityAuditReport rep;
    rep.governance = DetectGovernanceStatus();

    AuditInjectedDlls(rep);
    if (!cancelFlag.load()) AuditGlobalHotkeysAndInput(rep);
    if (!cancelFlag.load()) AuditBrowserAndOsPolicies(rep);
    if (!cancelFlag.load()) AuditRemoteTcpAndPersistence(rep);

    rep.durationSeconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return rep;
}

bool RemediateSecurityFinding(
    SecurityFinding& finding,
    const std::wstring& backupDir,
    std::wstring& outBackupFile,
    std::wstring& outError) {
    outBackupFile.clear();
    outError.clear();
    if(DetectGovernanceStatus().PolicyMutationBlocked()){
        outError=sysclean::i18n::Text(L"仍有组织管理信号或管理状态未确认，禁止自动修改策略。");
        return false;
    }
    if (!finding.canRemediate) {
        outError = sysclean::i18n::Text(L"该项为只读审计项或受企业策略管控，不支持直接修改");
        return false;
    }

    if (finding.remediationKind == AuditRemediationKind::ClearShortcutHotkey) {
        ComGuard com(COINIT_APARTMENTTHREADED);
        IShellLinkW* psl = nullptr;
        if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW, reinterpret_cast<void**>(&psl))) || !psl) {
            outError = sysclean::i18n::Text(L"COM ShellLink 初始化失败");
            return false;
        }
        bool ok = false;
        IPersistFile* ppf = nullptr;
        if (SUCCEEDED(psl->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(&ppf))) && ppf) {
            if (SUCCEEDED(ppf->Load(finding.targetPath.c_str(), STGM_READWRITE))) {
                psl->SetHotkey(0);
                ok = SUCCEEDED(ppf->Save(finding.targetPath.c_str(), TRUE));
            }
            ppf->Release();
        }
        psl->Release();
        if (ok) finding.remediated = true;
        else outError = sysclean::i18n::Text(L"清除快捷方式热键失败");
        return ok;
    }

    CleanItem ci;
    ci.path = finding.targetPath;
    ci.valueName = finding.valueName;
    ci.actionKind = (finding.remediationKind == AuditRemediationKind::DeleteRegKey)
                        ? ItemActionKind::DeleteRegistryKey
                        : ItemActionKind::DeleteRegistryValue;
    if (!scanners::ExportRegistryBackup({ci}, backupDir, outBackupFile, outError)) {
        return false;
    }

    HKEY root = nullptr;
    std::wstring sub;
    if (!ParseRegistryPath(finding.targetPath, root, sub)) {
        outError = sysclean::i18n::Text(L"无效的注册表路径");
        return false;
    }
    if (finding.remediationKind == AuditRemediationKind::DeleteRegKey) {
        LSTATUS st = RegDeleteTreeW(root, sub.c_str());
        if (st == ERROR_SUCCESS || st == ERROR_FILE_NOT_FOUND) {
            finding.remediated = true;
            return true;
        }
        outError = sysclean::i18n::Text(L"删除注册表键失败，错误码 ") + std::to_wstring(st);
        return false;
    }
    HKeyGuard hKey;
    LSTATUS st = RegOpenKeyExW(root, sub.c_str(), 0, KEY_SET_VALUE, &hKey);
    if (st == ERROR_SUCCESS) {
        st = RegDeleteValueW(hKey, finding.valueName.c_str());
        if (st == ERROR_SUCCESS || st == ERROR_FILE_NOT_FOUND) {
            finding.remediated = true;
            return true;
        }
    }
    outError = sysclean::i18n::Text(L"删除注册表值失败，错误码 ") + std::to_wstring(st);
    return false;
}

std::string SecurityAuditToJson(const SecurityAuditReport& report) {
    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"isDomainJoined\": " << (report.governance.isDomainJoined ? "true" : "false") << ",\n";
    oss << "  \"isMdmEnrolled\": " << (report.governance.isMdmEnrolled ? "true" : "false") << ",\n";
    oss << "  \"isEnterpriseManaged\": " << (report.governance.IsEnterpriseManaged() ? "true" : "false") << ",\n";
    oss << "  \"domainQueryKnown\": " << (report.governance.domainQueryKnown ? "true" : "false") << ",\n";
    oss << "  \"mdmQueryKnown\": " << (report.governance.mdmQueryKnown ? "true" : "false") << ",\n";
    oss << "  \"cloudJoinQueryKnown\": " << (report.governance.cloudJoinQueryKnown ? "true" : "false") << ",\n";
    oss << "  \"isCloudDeviceJoined\": " << (report.governance.isCloudDeviceJoined ? "true" : "false") << ",\n";
    oss << "  \"hasWorkAccount\": " << (report.governance.hasWorkAccount ? "true" : "false") << ",\n";
    oss << "  \"policyMutationBlocked\": " << (report.governance.PolicyMutationBlocked() ? "true" : "false") << ",\n";
    oss << "  \"durationSeconds\": " << report.durationSeconds << ",\n";
    oss << "  \"loaded3rdPartyDllCount\": " << report.loaded3rdPartyDllCount << ",\n";
    oss << "  \"occupiedHotkeyCount\": " << report.occupiedHotkeyCount << ",\n";
    oss << "  \"browserPolicyCount\": " << report.browserPolicyCount << ",\n";
    oss << "  \"externalTcpCount\": " << report.externalTcpCount << ",\n";
    oss << "  \"suspiciousRootCaCount\": " << report.suspiciousRootCaCount << ",\n";
    oss << "  \"findingCount\": " << report.findings.size() << ",\n";
    oss << "  \"highRiskCount\": " << report.HighRiskCount() << "\n";
    oss << "}\n";
    return oss.str();
}

