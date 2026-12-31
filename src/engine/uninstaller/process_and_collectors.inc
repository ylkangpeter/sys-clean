bool CheckAppStillPresent(const InstalledAppInfo& app) {
    if (app.source == AppSourceKind::MsixAppx) {
        if (!app.packageId.empty()) {
            const std::wstring hkcuPkg =
                L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Packages\\" +
                app.packageId;
            HKeyGuard hCu;
            LSTATUS stCu = RegOpenKeyExW(HKEY_CURRENT_USER, hkcuPkg.c_str(), 0, KEY_READ, &hCu);
            if (stCu == ERROR_SUCCESS || stCu == ERROR_ACCESS_DENIED) return true;
            if (app.isMachineScope) {
                const std::wstring hklmPkg =
                    L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\Applications\\" +
                    app.packageId;
                HKeyGuard hLm;
                LSTATUS stLm = RegOpenKeyExW(HKEY_LOCAL_MACHINE, hklmPkg.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hLm);
                if (stLm == ERROR_SUCCESS || stLm == ERROR_ACCESS_DENIED) return true;
            }
        }
        return !app.installLocation.empty() && IsDirectoryRaw(app.installLocation);
    }
    if (!app.regPath.empty()) {
        HKEY root = nullptr;
        std::wstring sub;
        if (ParseRegistryPath(app.regPath, root, sub)) {
            REGSAM wow = app.isWow32 ? KEY_WOW64_32KEY : KEY_WOW64_64KEY;
            if (ToLower(app.regPath).find(L"\\wow6432node\\") != std::wstring::npos) {
                wow = KEY_WOW64_64KEY;
            }
            HKeyGuard h;
            LSTATUS st = RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ | wow, &h);
            if (st == ERROR_SUCCESS || st == ERROR_ACCESS_DENIED) return true;
        }
    }
    if (!app.installLocation.empty() && PathExistsRaw(app.installLocation)) {
        return true;
    }
    return false;
}

void ClearReadOnlyAttributesRecursive(const std::wstring& path, const std::atomic<bool>& cancelFlag, int depth = 0) {
    if (depth > 20 || cancelFlag.load(std::memory_order_relaxed)) return;
    std::wstring lp = ToLongPath(path);
    DWORD attrs = GetFileAttributesW(lp.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || IsReparsePoint(attrs)) return;
    if (attrs & FILE_ATTRIBUTE_READONLY) {
        SetFileAttributesW(lp.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
    }
    if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) return;

    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileW(JoinPath(lp, L"*").c_str(), &wfd));
    if (!fg.valid()) return;
    do {
        const wchar_t* n = wfd.cFileName;
        if (n[0] == L'.' && (n[1] == L'\0' || (n[1] == L'.' && n[2] == L'\0'))) continue;
        std::wstring child = JoinPath(path, n);
        if (IsReparsePoint(wfd.dwFileAttributes)) continue;
        if (wfd.dwFileAttributes & FILE_ATTRIBUTE_READONLY) {
            SetFileAttributesW(ToLongPath(child).c_str(), wfd.dwFileAttributes & ~FILE_ATTRIBUTE_READONLY);
        }
        if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            ClearReadOnlyAttributesRecursive(child, cancelFlag, depth + 1);
        }
    } while (FindNextFileW(fg, &wfd));
}

size_t TerminateProcessesFromTarget(const std::wstring& targetPath, bool isSingleFile) {
    if (targetPath.empty()) return 0;
    std::wstring targetKey = CanonicalKey(targetPath);
    if (!isSingleFile && !targetKey.empty() && targetKey.back() != L'\\') {
        targetKey.push_back(L'\\');
    }

    size_t killed = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    DWORD myPid = GetCurrentProcessId();
    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID <= 4 || pe.th32ProcessID == myPid) continue;
            HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
            if (!hProc) continue;
            std::wstring imgBuf(4096, L'\0');
            DWORD imgLen = static_cast<DWORD>(imgBuf.size());
            bool gotImg = false;
            while (true) {
                if (QueryFullProcessImageNameW(hProc, 0, imgBuf.data(), &imgLen)) {
                    imgBuf.resize(imgLen);
                    gotImg = true;
                    break;
                }
                if (GetLastError() == ERROR_INSUFFICIENT_BUFFER && imgBuf.size() < 32768) {
                    imgBuf.resize(std::min<size_t>(imgBuf.size() * 2, 32768));
                    imgLen = static_cast<DWORD>(imgBuf.size());
                    continue;
                }
                break;
            }
            if (gotImg && !imgBuf.empty()) {
                std::wstring imgKey = CanonicalKey(imgBuf);
                bool matches = isSingleFile ? (imgKey == targetKey) : StartsWithI(imgKey, targetKey);
                if (matches && !IsCriticalProcessName(imgBuf)) {
                    if (TerminateProcess(hProc, 1)) {
                        WaitForSingleObject(hProc, 1500);
                        ++killed;
                    }
                }
            }
            CloseHandle(hProc);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);

    // Also inspect via Restart Manager for DLLs/files held open by other apps
    std::wstring rmErr;
    auto locks = InspectLockingProcesses(targetPath, rmErr);
    for (const auto& lp : locks) {
        if (lp.canTerminate) {
            std::wstring terr;
            if (TerminateLockingProcess(lp.pid, terr, lp.processStartTime)) ++killed;
        }
    }
    return killed;
}

void RemoveMatchingShortcutsInDir(
    const std::wstring& dirPath,
    const std::wstring& targetPrefixKey,
    bool isSingleFile,
    int depth,
    size_t& outRemoved, const ProtectionPolicy& protection) {
    if (dirPath.empty() || depth > 4 || !IsDirectoryRaw(dirPath)) return;
    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileW(JoinPath(dirPath, L"*").c_str(), &wfd));
    if (!fg.valid()) return;

    do {
        const wchar_t* n = wfd.cFileName;
        if (n[0] == L'.' && (n[1] == L'\0' || (n[1] == L'.' && n[2] == L'\0'))) continue;
        if (IsReparsePoint(wfd.dwFileAttributes)) continue;
        std::wstring full = JoinPath(dirPath, n);
        if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            RemoveMatchingShortcutsInDir(full, targetPrefixKey, isSingleFile, depth + 1, outRemoved, protection);
            continue;
        }
        if (!EqualsI(GetExtensionLower(full), L".lnk")) continue;

        IShellLinkW* psl = nullptr;
        if (SUCCEEDED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER,
                                       IID_IShellLinkW, reinterpret_cast<void**>(&psl))) && psl) {
            IPersistFile* ppf = nullptr;
            if (SUCCEEDED(psl->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(&ppf))) && ppf) {
                if (SUCCEEDED(ppf->Load(full.c_str(), STGM_READ))) {
                    wchar_t tgt[MAX_PATH] = {};
                    if (SUCCEEDED(psl->GetPath(tgt, MAX_PATH, nullptr, SLGP_RAWPATH)) && tgt[0] != L'\0') {
                        std::wstring tk = CanonicalKey(ExpandEnv(tgt));
                        bool hit = isSingleFile ? (tk == targetPrefixKey) : StartsWithI(tk, targetPrefixKey);
                        if (hit) {
                            ppf->Release();
                            psl->Release();
                            if (!protection.Blocks(full) && DeleteFileW(ToLongPath(full).c_str())) ++outRemoved;
                            continue;
                        }
                    }
                }
                ppf->Release();
            }
            psl->Release();
        }
    } while (FindNextFileW(fg, &wfd));
}

bool ScheduleDeleteRemainingOnReboot(const std::wstring& dirPath, const std::atomic<bool>& cancelFlag,
                                     bool& anyScheduled, int depth = 0) {
    if(depth>128||cancelFlag.load())return false;
    WIN32_FIND_DATAW fd{};
    FindGuard fg(FindFirstFileW(JoinPath(ToLongPath(dirPath),L"*").c_str(),&fd));
    if(!fg.valid())return false;
    bool complete=true;
    do{
        if(cancelFlag.load())return false;
        std::wstring name=fd.cFileName;
        if(name==L"."||name==L"..")continue;
        auto child=JoinPath(dirPath,name);
        if(IsReparsePoint(fd.dwFileAttributes)||IsCloudPlaceholder(fd.dwFileAttributes)){
            complete=false;
        }else if(fd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY){
            if(!ScheduleDeleteRemainingOnReboot(child,cancelFlag,anyScheduled,depth+1))complete=false;
        }else if(MoveFileExW(ToLongPath(child).c_str(),nullptr,MOVEFILE_DELAY_UNTIL_REBOOT)){
            anyScheduled=true;
        }else complete=false;
    }while(FindNextFileW(fg,&fd));
    if(GetLastError()!=ERROR_NO_MORE_FILES||!complete||cancelFlag.load())return false;
    if(!MoveFileExW(ToLongPath(dirPath).c_str(),nullptr,MOVEFILE_DELAY_UNTIL_REBOOT))return false;
    anyScheduled=true;
    return true;
}

void CollectWin32AppsFromHive(
    HKEY root,
    bool isMachine,
    bool isWow32,
    const std::atomic<bool>& cancelFlag,
    std::unordered_set<std::wstring>& claimedLocations,
    std::vector<InstalledAppInfo>& out,
    const std::wstring& baseKey = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall") {
    REGSAM wow = isWow32 ? KEY_WOW64_32KEY : KEY_WOW64_64KEY;
    HKeyGuard hBase;
    if (RegOpenKeyExW(root, baseKey.c_str(), 0, KEY_READ | wow, &hBase) != ERROR_SUCCESS) return;

    wchar_t subName[256] = {};
    for (DWORD i = 0; i < 4096 && !cancelFlag.load(std::memory_order_relaxed); ++i) {
        DWORD len = 256;
        if (RegEnumKeyExW(hBase, i, subName, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        std::wstring keyName(subName, len);
        std::wstring fullSub = baseKey + L"\\" + keyName;

        DWORD sysComp = 0;
        if (ReadRegDword(root, fullSub, L"SystemComponent", wow, sysComp) && sysComp == 1) continue;

        std::wstring displayName;
        if (!ReadRegString(root, fullSub, L"DisplayName", wow, displayName) || displayName.empty()) continue;

        InstalledAppInfo info;
        info.source = AppSourceKind::Win32Msi;
        info.isMachineScope = isMachine;
        info.isWow32 = isWow32;
        info.displayName = Trim(displayName);
        info.packageId = keyName;
        info.regPath = FormatExplicitRegistryPath((isMachine ? L"HKLM\\" : L"HKCU\\") + fullSub, isWow32);
        info.uniqueId = std::wstring(isMachine ? L"HKLM:" : L"HKCU:") + (isWow32 ? L"32:" : L"64:") + ToLower(keyName);

        std::wstring rawUninst;
        ReadRegString(root, fullSub, L"UninstallString", wow, rawUninst);
        if (Trim(rawUninst).empty()) {
            ReadRegString(root, fullSub, L"QuietUninstallString", wow, rawUninst);
        }
        rawUninst = ExpandEnv(Trim(rawUninst));
        info.uninstallCommand = NormalizeMsiUninstallCommand(rawUninst, info.isMsi);
        info.uninstallerMissing = CheckUninstallerBinaryMissing(info.uninstallCommand, info.isMsi, info.source);

        ReadRegString(root, fullSub, L"Publisher", wow, info.publisher);
        ReadRegString(root, fullSub, L"DisplayVersion", wow, info.displayVersion);
        ReadRegString(root, fullSub, L"InstallDate", wow, info.installDate);

        std::wstring loc;
        ReadRegString(root, fullSub, L"InstallLocation", wow, loc);
        loc = TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(loc))));
        if (loc.empty() || !IsDirectoryRaw(loc)) {
            std::wstring exe = ExtractExecutableFromCommand(info.uninstallCommand);
            if (!exe.empty() && IsFixedLocalPath(exe)) {
                std::wstring parent = GetParentDir(exe);
                if (IsSafeDedicatedAppDir(parent) && IsDirectoryRaw(parent)) loc = parent;
            }
        }
        if (loc.empty() || !IsDirectoryRaw(loc)) {
            std::wstring icon;
            if (ReadRegString(root, fullSub, L"DisplayIcon", wow, icon) && !icon.empty()) {
                std::wstring iconPath = ExpandEnv(StripIconIndex(icon));
                if (IsFixedLocalPath(iconPath)) {
                    std::wstring parent = GetParentDir(iconPath);
                    if (IsSafeDedicatedAppDir(parent) && IsDirectoryRaw(parent)) loc = parent;
                }
            }
        }
        info.installLocation = loc;
        if (!loc.empty()) claimedLocations.insert(CanonicalKey(loc));

        DWORD estKb = 0;
        if (ReadRegDword(root, fullSub, L"EstimatedSize", wow, estKb) && estKb > 0) {
            info.estimatedBytes = static_cast<uint64_t>(estKb) * 1024ULL;
        } else if (!loc.empty() && IsDirectoryRaw(loc) && IsSafeDedicatedAppDir(loc)) {
            TreeStats st = MeasureDirectoryTree(loc, cancelFlag, 4, 2500);
            info.estimatedBytes = st.totalBytes;
        }

        out.push_back(std::move(info));
    }
}

void DiscoverSiblingOrphanVersions(
    const std::unordered_set<std::wstring>& claimedLocations,
    const std::atomic<bool>& cancelFlag,
    std::vector<InstalledAppInfo>& apps) {
    std::unordered_set<std::wstring> scannedParents;
    std::vector<InstalledAppInfo> orphans;

    for (const auto& app : apps) {
        if (cancelFlag.load(std::memory_order_relaxed)) break;
        if (app.source != AppSourceKind::Win32Msi || app.installLocation.empty()) continue;
        std::wstring leaf = GetFileName(app.installLocation);
        if (!IsVersionLikeDirName(leaf)) continue;
        std::wstring parent = GetParentDir(app.installLocation);
        if (parent.empty() || !IsSafeDedicatedAppDir(parent) || !IsDirectoryRaw(parent)) continue;
        if (!scannedParents.insert(CanonicalKey(parent)).second) continue;

        WIN32_FIND_DATAW wfd = {};
        FindGuard fg(FindFirstFileW(JoinPath(parent, L"*").c_str(), &wfd));
        if (!fg.valid()) continue;
        do {
            if (!(wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            if (IsReparsePoint(wfd.dwFileAttributes)) continue;
            std::wstring sub = wfd.cFileName;
            if (sub[0] == L'.' && (sub[1] == L'\0' || (sub[1] == L'.' && sub[2] == L'\0'))) continue;
            if (!IsVersionLikeDirName(sub)) continue;
            std::wstring full = JoinPath(parent, sub);
            if (claimedLocations.count(CanonicalKey(full)) > 0) continue;

            InstalledAppInfo o;
            o.source = AppSourceKind::OrphanVersion;
            o.displayName = app.displayName + L" (旧版残留)";
            o.packageId = app.packageId + L":" + sub;
            o.publisher = app.publisher;
            o.displayVersion = sub;
            o.installLocation = full;
            o.isMachineScope = app.isMachineScope;
            o.uniqueId = L"ORPHAN:" + CanonicalKey(full);

            for (const wchar_t* uName : {L"Uninstall.exe", L"unins000.exe", L"uninstall.exe"}) {
                std::wstring cand = JoinPath(full, uName);
                if (PathExistsRaw(cand)) {
                    o.uninstallCommand = L"\"" + cand + L"\"";
                    break;
                }
            }
            o.uninstallerMissing = o.uninstallCommand.empty();
            TreeStats st = MeasureDirectoryTree(full, cancelFlag, 4, 2500);
                if (st.hitLimit || cancelFlag.load()) continue;
            o.estimatedBytes = st.totalBytes;
            orphans.push_back(std::move(o));
        } while (FindNextFileW(fg, &wfd));
    }
    for (auto& o : orphans) apps.push_back(std::move(o));
}

void CollectMsixApps(const std::atomic<bool>& cancelFlag, std::vector<InstalledAppInfo>& out) {
    std::unordered_set<std::wstring> seenFull;
    std::wstring localPkgsRoot = JoinPath(GetKnownFolder(FOLDERID_LocalAppData), L"Packages");

    auto tryAddPackage = [&](const std::wstring& fullName, const std::wstring& regDisplayName,
                             const std::wstring& rootFolder, const std::wstring& regPath, bool isMachine) {
        if (fullName.empty() || !seenFull.insert(ToLower(fullName)).second) return;
        auto parsed = ParseMsixFullName(fullName);
        if (!parsed.valid || IsSystemFrameworkMsix(parsed.name)) return;
        {
            std::wstring lowFull = ToLower(fullName);
            if (lowFull.find(L"_neutral_~_") != std::wstring::npos ||
                lowFull.find(L"_neutral_split.") != std::wstring::npos ||
                EndsWithI(lowFull, L"_cw5n1h2txyewy") ||
                StartsWithI(parsed.name, L"Microsoft.Ink.Handwriting.")) {
                return;
            }
        }

        InstalledAppInfo info;
        info.source = AppSourceKind::MsixAppx;
        info.uniqueId = L"MSIX:" + ToLower(fullName);
        info.packageId = fullName;
        info.displayVersion = parsed.version;
        info.isMachineScope = isMachine;
        info.regPath = regPath;
        info.installLocation = rootFolder.empty()
                                   ? JoinPath(GetEnvVar(L"ProgramFiles") + L"\\WindowsApps", fullName)
                                   : TrimTrailingSlash(NormalizeSlashes(rootFolder));
        {
            std::wstring canonLoc = CanonicalKey(info.installLocation);
            std::wstring winCanon = CanonicalKey(GetWindowsDir()) + L"\\";
            if (EndsWithI(info.installLocation, L"\\AppxMetadata") || StartsWithI(canonLoc, winCanon)) return;
        }
        info.uninstallCommand = L"powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command \"Remove-AppxPackage -Package '" + fullName + L"'\"";

        std::wstring cleanDisp = Trim(regDisplayName);
        if (cleanDisp.empty() || cleanDisp.front() == L'@' || StartsWithI(cleanDisp, L"ms-resource:")) {
            info.displayName = parsed.name;
        } else if (ToLower(cleanDisp).find(ToLower(parsed.name)) == std::wstring::npos &&
                   ToLower(parsed.name).find(ToLower(cleanDisp)) == std::wstring::npos) {
            info.displayName = cleanDisp + L" (" + parsed.name + L")";
        } else {
            info.displayName = cleanDisp;
        }

        size_t dot = parsed.name.find(L'.');
        info.publisher = (dot != std::wstring::npos) ? parsed.name.substr(0, dot) : L"Store / MSIX";

        if (!info.installLocation.empty() && IsDirectoryRaw(info.installLocation)) {
            TreeStats st = MeasureDirectoryTree(info.installLocation, cancelFlag, 3, 1000);
            info.estimatedBytes = st.totalBytes;
        }
        // Only measure shared family data folder for display fallback; never add to extraPaths to prevent shared family data loss
        if (info.estimatedBytes == 0 && !parsed.pubId.empty() && !localPkgsRoot.empty()) {
            std::wstring dataDir = JoinPath(localPkgsRoot, parsed.name + L"_" + parsed.pubId);
            if (IsDirectoryRaw(dataDir)) {
                TreeStats st = MeasureDirectoryTree(dataDir, cancelFlag, 4, 1500);
                info.estimatedBytes = st.totalBytes;
            }
        }
        out.push_back(std::move(info));
    };

    // 1. HKCU AppModel Repository Packages
    const std::wstring hkcuPkgBase = L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Packages";
    {
        HKeyGuard hKey;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, hkcuPkgBase.c_str(), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            wchar_t sub[512] = {};
            for (DWORD i = 0; i < 4096 && !cancelFlag.load(std::memory_order_relaxed); ++i) {
                DWORD len = 512;
                if (RegEnumKeyExW(hKey, i, sub, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                std::wstring fullName(sub, len);
                std::wstring subPath = hkcuPkgBase + L"\\" + fullName;
                DWORD nonRem = 0;
                if (ReadRegDword(HKEY_CURRENT_USER, subPath, L"NonRemovable", 0, nonRem) && nonRem == 1) continue;
                std::wstring disp, rootDir;
                ReadRegString(HKEY_CURRENT_USER, subPath, L"DisplayName", 0, disp);
                ReadRegString(HKEY_CURRENT_USER, subPath, L"PackageRootFolder", 0, rootDir);
                tryAddPackage(fullName, disp, rootDir, L"", false);
            }
        }
    }

    // 2. HKLM AllUserStore Applications
    const std::wstring hklmPkgBase = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\Applications";
    {
        HKeyGuard hKey;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, hklmPkgBase.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS) {
            wchar_t sub[512] = {};
            for (DWORD i = 0; i < 4096 && !cancelFlag.load(std::memory_order_relaxed); ++i) {
                DWORD len = 512;
                if (RegEnumKeyExW(hKey, i, sub, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                std::wstring fullName(sub, len);
                std::wstring subPath = hklmPkgBase + L"\\" + fullName;
                std::wstring pathVal;
                ReadRegString(HKEY_LOCAL_MACHINE, subPath, L"Path", KEY_WOW64_64KEY, pathVal);
                std::wstring rootDir;
                if (!pathVal.empty()) rootDir = GetParentDir(pathVal);
                tryAddPackage(fullName, L"", rootDir, L"", true);
            }
        }
    }

    // 3. Direct WindowsApps directory enumeration (catches staged/old side-by-side versions when readable)
    std::wstring winApps = JoinPath(GetEnvVar(L"ProgramFiles"), L"WindowsApps");
    if (!winApps.empty() && IsDirectoryRaw(winApps)) {
        WIN32_FIND_DATAW wfd = {};
        FindGuard fg(FindFirstFileW(JoinPath(winApps, L"*").c_str(), &wfd));
        if (fg.valid()) {
            do {
                if (cancelFlag.load(std::memory_order_relaxed)) break;
                if (!(wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                std::wstring name = wfd.cFileName;
                if (name[0] == L'.') continue;
                if (name.find(L"__") == std::wstring::npos) continue;
                tryAddPackage(name, L"", JoinPath(winApps, name), L"", true);
            } while (FindNextFileW(fg, &wfd));
        }
    }
}

std::string ExtractJsonStringField(const std::string& json, const char* fieldName) {
    std::string pattern = std::string("\"") + fieldName + "\"\\s*:\\s*\"([^\"]+)\"";
    std::regex re(pattern);
    std::smatch m;
    if (std::regex_search(json, m, re) && m.size() >= 2) {
        return m[1].str();
    }
    return {};
}

bool IsValidNpmPackageName(std::wstring_view name) {
    if (name.empty() || name.size() > 214) return false;
    if (name.front() == L'-' || name.front() == L'.' || name.front() == L'_') return false;
    if (name.back() == L'.') return false;
    if (name.find(L"..") != std::wstring_view::npos) return false;
    size_t slashCount = 0;
    for (size_t i = 0; i < name.size(); ++i) {
        wchar_t c = name[i];
        if (c == L'/') {
            ++slashCount;
            if (slashCount > 1 || name.front() != L'@' || i <= 1 || i + 1 >= name.size()) return false;
            continue;
        }
        if (c == L'@') {
            if (i != 0) return false;
            continue;
        }
        bool ok = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
                  (c >= L'0' && c <= L'9') || c == L'-' || c == L'_' || c == L'.' || c == L'~';
        if (!ok) return false;
    }
    if (name.front() == L'@' && slashCount != 1) return false;
    if (slashCount) {
        size_t slash = name.find(L'/');
        if (name[1] == L'-' || name[1] == L'.' || name[1] == L'_' ||
            name[slash - 1] == L'.' || name[slash + 1] == L'-' ||
            name[slash + 1] == L'.' || name[slash + 1] == L'_') return false;
    }
    return true;
}

// npm uninstall acts on the package name, so never accept a manifest for a
// different directory or a stale entry pointing outside this user's prefix.
bool NpmPackageDirectoryMatches(const std::wstring& root, const std::wstring& name,
                                const std::wstring& path) {
    if (root.empty() || path.empty() || !IsValidNpmPackageName(name)) return false;
    std::wstring expected = JoinPath(JoinPath(root, L"node_modules"), name);
    return EqualsI(CanonicalKey(expected), CanonicalKey(path));
}

bool IsValidNpmBinName(std::wstring_view bin) {
    if (bin.empty() || bin.size() > 128) return false;
    if (bin == L"." || bin == L".." || bin.find(L"..") != std::wstring_view::npos) return false;
    if (bin.front() == L' ' || bin.back() == L' ' || bin.back() == L'.') return false;
    for (wchar_t c : bin) {
        if (c < 0x20 || c == L'/' || c == L'\\' || c == L':' || c == L'*' ||
            c == L'?' || c == L'"' || c == L'<' || c == L'>' || c == L'|') {
            return false;
        }
    }
    return true;
}

std::vector<std::wstring> ExtractNpmBinNames(const std::string& json, const std::wstring& fallbackName) {
    std::vector<std::wstring> bins;
    try {
        // Object form: "bin": { "codex": "bin/codex.js" }
        std::regex objRe("\"bin\"\\s*:\\s*\\{([^}]*)\\}");
        std::smatch om;
        if (std::regex_search(json, om, objRe) && om.size() >= 2) {
            std::string inner = om[1].str();
            std::regex kvRe("\"([^\"]+)\"\\s*:");
            auto begin = std::sregex_iterator(inner.begin(), inner.end(), kvRe);
            auto end = std::sregex_iterator();
            for (auto it = begin; it != end; ++it) {
                std::wstring candidate = Utf8ToWide((*it)[1].str());
                if (IsValidNpmBinName(candidate)) bins.push_back(std::move(candidate));
            }
        } else {
            std::string single = ExtractJsonStringField(json, "bin");
            if (!single.empty() && !fallbackName.empty()) {
                size_t slash = fallbackName.rfind(L'/');
                std::wstring candidate = (slash == std::wstring::npos) ? fallbackName : fallbackName.substr(slash + 1);
                if (IsValidNpmBinName(candidate)) bins.push_back(std::move(candidate));
            }
        }
    } catch (...) {
        bins.clear();
    }
    return bins;
}

void CollectNpmAndCodexCli(const std::atomic<bool>& cancelFlag, std::vector<InstalledAppInfo>& out) {
    std::wstring roaming = GetKnownFolder(FOLDERID_RoamingAppData);
    std::wstring npmRoot = JoinPath(roaming, L"npm");
    std::wstring npmRootCanon = CanonicalKey(npmRoot);
    std::wstring nodeMods = JoinPath(npmRoot, L"node_modules");

    auto addNpmPackageDir = [&](const std::wstring& pkgDir) {
        std::wstring pjPath = JoinPath(pkgDir, L"package.json");
        WIN32_FILE_ATTRIBUTE_DATA fad = {};
        if (!GetFileAttributesExW(ToLongPath(pjPath).c_str(), GetFileExInfoStandard, &fad)) return;
        if ((fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || IsReparsePoint(fad.dwFileAttributes)) return;
        uint64_t pjSize = CombineFileSize(fad.nFileSizeHigh, fad.nFileSizeLow);
        if (pjSize == 0 || pjSize > 2ULL * 1024 * 1024) return;

        std::ifstream ifs(pjPath.c_str(), std::ios::binary);
        if (!ifs) return;
        std::string content(static_cast<size_t>(pjSize), '\0');
        ifs.read(content.data(), static_cast<std::streamsize>(pjSize));
        content.resize(static_cast<size_t>(ifs.gcount()));

        std::string nameUtf8;
        std::string verUtf8;
        try {
            nameUtf8 = ExtractJsonStringField(content, "name");
            verUtf8 = ExtractJsonStringField(content, "version");
        } catch (...) {
            return;
        }
        if (nameUtf8.empty() || nameUtf8 == "npm") return;

        std::wstring pkgName = Utf8ToWide(nameUtf8);
        if (!NpmPackageDirectoryMatches(npmRoot, pkgName, pkgDir)) return;

        InstalledAppInfo info;
        info.source = AppSourceKind::CliPackage;
        info.displayName = pkgName;
        info.packageId = pkgName;
        info.displayVersion = Utf8ToWide(verUtf8);
        info.publisher = L"npm global";
        info.installLocation = pkgDir;
        info.uniqueId = L"NPM:" + ToLower(info.displayName);
        info.uninstallCommand = L"npm uninstall -g " + info.packageId;

        auto bins = ExtractNpmBinNames(content, info.displayName);
        for (const auto& b : bins) {
            if (!IsValidNpmBinName(b)) continue;
            for (const wchar_t* ext : {L"", L".cmd", L".ps1", L".exe"}) {
                std::wstring shim = JoinPath(npmRoot, b + ext);
                if (!PathExistsRaw(shim) || IsDirectoryRaw(shim)) continue;
                std::wstring reparseAt;
                if (HasReparsePointOnSelfOrAncestor(shim, reparseAt)) continue;
                if (!EqualsI(CanonicalKey(GetParentDir(shim)), npmRootCanon)) continue;
                std::wstring resolvedShim = ResolveFinalPathCanonical(shim);
                if (resolvedShim.empty() || !EqualsI(CanonicalKey(GetParentDir(resolvedShim)), npmRootCanon)) continue;
                info.extraPaths.push_back(shim);
            }
        }
        TreeStats st = MeasureDirectoryTree(pkgDir, cancelFlag, 4, 2500);
        info.estimatedBytes = st.totalBytes;
        out.push_back(std::move(info));
    };

    if (IsDirectoryRaw(nodeMods)) {
        WIN32_FIND_DATAW wfd = {};
        FindGuard fg(FindFirstFileW(JoinPath(nodeMods, L"*").c_str(), &wfd));
        if (fg.valid()) {
            do {
                if (cancelFlag.load(std::memory_order_relaxed)) break;
                if (!(wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                std::wstring name = wfd.cFileName;
                if (name[0] == L'.') continue;
                std::wstring full = JoinPath(nodeMods, name);
                if (name[0] == L'@') {
                    WIN32_FIND_DATAW sub = {};
                    FindGuard sfg(FindFirstFileW(JoinPath(full, L"*").c_str(), &sub));
                    if (sfg.valid()) {
                        do {
                            if (!(sub.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                            std::wstring sname = sub.cFileName;
                            if (sname[0] == L'.') continue;
                            addNpmPackageDir(JoinPath(full, sname));
                        } while (FindNextFileW(sfg, &sub));
                    }
                } else {
                    addNpmPackageDir(full);
                }
            } while (FindNextFileW(fg, &wfd));
        }
    }

    // Collect accumulated versioned Codex sandbox runner binaries
    std::wstring userProfile = GetEnvVar(L"USERPROFILE");
    std::wstring sandboxBin = JoinPath(userProfile, L".codex\\.sandbox-bin");
    if (!userProfile.empty() && IsDirectoryRaw(sandboxBin)) {
        WIN32_FIND_DATAW wfd = {};
        FindGuard fg(FindFirstFileW(JoinPath(sandboxBin, L"codex-command-runner-*.exe").c_str(), &wfd));
        if (fg.valid()) {
            do {
                if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                std::wstring fname = wfd.cFileName;
                std::wstring ver = fname;
                const std::wstring prefix = L"codex-command-runner-";
                if (StartsWithI(ver, prefix)) ver = ver.substr(prefix.size());
                if (EndsWithI(ver, L".exe")) ver = ver.substr(0, ver.size() - 4);

                InstalledAppInfo info;
                info.source = AppSourceKind::OrphanVersion;
                info.isSingleFileTarget = true;
                info.displayName = L"Codex Sandbox Runner";
                info.packageId = L"codex-command-runner";
                info.publisher = L"OpenAI Codex CLI";
                info.displayVersion = ver;
                info.installLocation = JoinPath(sandboxBin, fname);
                info.uniqueId = L"CODEXBIN:" + CanonicalKey(info.installLocation);
                info.estimatedBytes = CombineFileSize(wfd.nFileSizeHigh, wfd.nFileSizeLow);
                info.uninstallerMissing = true;
                out.push_back(std::move(info));
            } while (FindNextFileW(fg, &wfd));
        }
    }
}

