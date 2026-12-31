bool ReadRegStringWithType(
    HKEY root,
    const std::wstring& subKey,
    const wchar_t* valueName,
    bool& outExists,
    bool& outExpandSz,
    std::wstring& outValue) {
    outExists = false;
    outExpandSz = false;
    outValue.clear();

    HKeyGuard hKey;
    if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return true;
    }
    DWORD type = 0;
    DWORD bytes = 0;
    LSTATUS st = RegQueryValueExW(hKey, valueName, nullptr, &type, nullptr, &bytes);
    if (st == ERROR_FILE_NOT_FOUND) {
        return true;
    }
    if (st != ERROR_SUCCESS) {
        return false;
    }
    outExists = true;
    if (type != REG_SZ && type != REG_EXPAND_SZ) {
        return false;
    }
    outExpandSz = (type == REG_EXPAND_SZ);
    if (bytes == 0) return true;
    std::vector<wchar_t> buf(bytes / sizeof(wchar_t) + 2, L'\0');
    st = RegQueryValueExW(hKey, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &bytes);
    if (st != ERROR_SUCCESS) return false;
    outValue.assign(buf.data());
    return true;
}

bool WriteUserEnvReg(const wchar_t* name, const std::wstring& value, bool isExpandSz, std::wstring& outErr) {
    outErr.clear();
    HKeyGuard hKey;
    LSTATUS st = RegCreateKeyExW(HKEY_CURRENT_USER, kUserEnvKey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &hKey, nullptr);
    if (st != ERROR_SUCCESS) {
        outErr = sysclean::i18n::Text(L"无法打开 HKCU\\Environment：") + FormatWinError(static_cast<DWORD>(st));
        return false;
    }
    DWORD type = isExpandSz ? REG_EXPAND_SZ : REG_SZ;
    DWORD bytes = static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t));
    st = RegSetValueExW(hKey, name, 0, type, reinterpret_cast<const BYTE*>(value.c_str()), bytes);
    if (st != ERROR_SUCCESS) {
        outErr = sysclean::i18n::Text(L"写入用户环境变量失败：") + std::wstring(name) + L" - " + FormatWinError(static_cast<DWORD>(st));
        return false;
    }
    SendMessageTimeoutW(
        HWND_BROADCAST, WM_SETTINGCHANGE, 0,
        reinterpret_cast<LPARAM>(L"Environment"), SMTO_ABORTIFHUNG, 2000, nullptr);
    return true;
}

bool DeleteUserEnvReg(const wchar_t* name, std::wstring& outErr) {
    outErr.clear();
    HKeyGuard hKey;
    LSTATUS st = RegOpenKeyExW(HKEY_CURRENT_USER, kUserEnvKey, 0, KEY_SET_VALUE, &hKey);
    if (st == ERROR_FILE_NOT_FOUND) return true;
    if (st != ERROR_SUCCESS) {
        outErr = sysclean::i18n::Text(L"无法打开 HKCU\\Environment：") + FormatWinError(static_cast<DWORD>(st));
        return false;
    }
    st = RegDeleteValueW(hKey, name);
    if (st != ERROR_SUCCESS && st != ERROR_FILE_NOT_FOUND) {
        outErr = sysclean::i18n::Text(L"删除用户环境变量失败：") + std::wstring(name) + L" - " + FormatWinError(static_cast<DWORD>(st));
        return false;
    }
    SendMessageTimeoutW(
        HWND_BROADCAST, WM_SETTINGCHANGE, 0,
        reinterpret_cast<LPARAM>(L"Environment"), SMTO_ABORTIFHUNG, 2000, nullptr);
    return true;
}

bool ReadTextFileUtf8Limited(const std::wstring& path, std::string& outText) {
    outText.clear();
    HANDLE h = CreateFileW(
        ToLongPath(path).c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    HandleGuard hg(h);
    LARGE_INTEGER sz = {};
    if (!GetFileSizeEx(hg, &sz) || sz.QuadPart < 0 || static_cast<uint64_t>(sz.QuadPart) > kMaxConfigBytes) {
        return false;
    }
    if (sz.QuadPart == 0) return true;
    outText.resize(static_cast<size_t>(sz.QuadPart));
    size_t totalRead = 0;
    while (totalRead < outText.size()) {
        DWORD toRead = static_cast<DWORD>(std::min<size_t>(outText.size() - totalRead, 64 * 1024));
        DWORD got = 0;
        if (!ReadFile(hg, outText.data() + totalRead, toRead, &got, nullptr) || got == 0) {
            return false;
        }
        totalRead += got;
    }
    return true;
}

bool ReadFileBytesLimited(const std::wstring& path, size_t maxBytes, std::string& outData, std::wstring& outErr) {
    outData.clear();
    outErr.clear();
    HANDLE h = CreateFileW(
        ToLongPath(path).c_str(), GENERIC_READ,
        FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        outErr = sysclean::i18n::Text(L"无法读取文件：") + path + L" - " + FormatWinError(GetLastError());
        return false;
    }
    HandleGuard hg(h);
    BY_HANDLE_FILE_INFORMATION info = {};
    if (!GetFileInformationByHandle(hg, &info) || IsReparsePoint(info.dwFileAttributes)) {
        outErr = sysclean::i18n::Text(L"拒绝读取重解析点或异常文件：") + path;
        return false;
    }
    uint64_t sz = CombineFileSize(info.nFileSizeHigh, info.nFileSizeLow);
    if (sz > maxBytes) {
        outErr = sysclean::i18n::Text(L"文件过大，已拒绝读取：") + path;
        return false;
    }
    outData.resize(static_cast<size_t>(sz));
    size_t totalRead = 0;
    while (totalRead < outData.size()) {
        DWORD toRead = static_cast<DWORD>(std::min<size_t>(outData.size() - totalRead, 1024 * 1024));
        DWORD got = 0;
        if (!ReadFile(hg, outData.data() + totalRead, toRead, &got, nullptr) || got == 0) {
            outErr = sysclean::i18n::Text(L"读取文件内容失败：") + path;
            return false;
        }
        totalRead += got;
    }
    return true;
}

bool WriteFileAtomicUtf8(const std::wstring& finalPath, const std::string& content, std::wstring& outErr) {
    outErr.clear();
    std::wstring parent = GetParentDir(finalPath);
    if (!EnsureDirectoryRecursiveSafe(parent, outErr)) return false;

    std::wstring tmpPath;
    HANDLE h = INVALID_HANDLE_VALUE;
    DWORD lastErr = ERROR_SUCCESS;
    for (int attempt = 0; attempt < 4; ++attempt) {
        GUID g = {};
        if (FAILED(CoCreateGuid(&g))) {
            outErr = sysclean::i18n::Text(L"生成临时日志文件名 GUID 失败");
            return false;
        }
        wchar_t suffix[80] = {};
        swprintf(suffix, 80, L".tmp.%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                 static_cast<unsigned long>(g.Data1), g.Data2, g.Data3,
                 g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
                 g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
        tmpPath = finalPath + suffix;
        h = CreateFileW(
            ToLongPath(tmpPath).c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
            nullptr);
        if (h != INVALID_HANDLE_VALUE) break;
        lastErr = GetLastError();
        if (lastErr != ERROR_FILE_EXISTS) break;
    }
    if (h == INVALID_HANDLE_VALUE) {
        outErr = sysclean::i18n::Text(L"创建临时日志失败：") + tmpPath + L" - " + FormatWinError(lastErr);
        return false;
    }
    HandleGuard hg(h);

    size_t writtenTotal = 0;
    while (writtenTotal < content.size()) {
        DWORD toWrite = static_cast<DWORD>(std::min<size_t>(content.size() - writtenTotal, 1024 * 1024));
        DWORD written = 0;
        if (!WriteFile(hg, content.data() + writtenTotal, toWrite, &written, nullptr) || written != toWrite) {
            outErr = sysclean::i18n::Text(L"写入临时日志失败：") + tmpPath + L" - " + FormatWinError(GetLastError());
            hg.reset();
            DeleteFileW(ToLongPath(tmpPath).c_str());
            return false;
        }
        writtenTotal += written;
    }
    if (!FlushFileBuffers(hg)) {
        outErr = sysclean::i18n::Text(L"刷盘临时日志失败：") + tmpPath + L" - " + FormatWinError(GetLastError());
        hg.reset();
        DeleteFileW(ToLongPath(tmpPath).c_str());
        return false;
    }
    hg.reset();

    if (!MoveFileExW(ToLongPath(tmpPath).c_str(), ToLongPath(finalPath).c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        outErr = sysclean::i18n::Text(L"原子替换日志失败：") + finalPath + L" - " + FormatWinError(GetLastError());
        DeleteFileW(ToLongPath(tmpPath).c_str());
        return false;
    }
    return true;
}

bool IniOrRcHasKey(const std::wstring& filePath, const std::vector<std::wstring>& keysLower, std::wstring& outValue) {
    outValue.clear();
    std::string text;
    if (!ReadTextFileUtf8Limited(filePath, text)) return false;
    std::istringstream iss(text);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::wstring wline = Trim(Utf8ToWide(line));
        if (wline.empty() || wline[0] == L'#' || wline[0] == L';' || wline[0] == L'[') continue;
        size_t eq = wline.find(L'=');
        if (eq == std::wstring::npos) eq = wline.find(L':');
        if (eq == std::wstring::npos) continue;
        std::wstring key = ToLowerTrim(wline.substr(0, eq));
        std::wstring val = Trim(StripQuotes(wline.substr(eq + 1)));
        for (const auto& k : keysLower) {
            if (key == k) {
                outValue = val;
                return true;
            }
        }
    }
    return false;
}

const wchar_t* EnvVarNameForKind(MigrationTargetKind kind) {
    switch (kind) {
        case MigrationTargetKind::Downloads: return L"";
        case MigrationTargetKind::NpmCache: return L"NPM_CONFIG_CACHE";
        case MigrationTargetKind::PipCache: return L"PIP_CACHE_DIR";
    }
    return L"";
}

std::wstring RestartNoteForKind(MigrationTargetKind kind) {
    switch (kind) {
        case MigrationTargetKind::Downloads:
            return sysclean::i18n::Text(L"已通过 Windows Known Folder API 切换下载目录；部分已打开的资源管理器或应用需重启/刷新后生效。原目录已保留，确认无误后再单独清理。");
        case MigrationTargetKind::NpmCache:
            return sysclean::i18n::Text(L"已更新用户环境变量 NPM_CONFIG_CACHE。请重启终端、IDE、npm 进程或重新登录 Windows 后新配置才会生效；确认无误前请保留原目录。");
        case MigrationTargetKind::PipCache:
            return sysclean::i18n::Text(L"已更新用户环境变量 PIP_CACHE_DIR。请重启终端、Python/pip、IDE 或重新登录 Windows 后新配置才会生效；确认无误前请保留原目录。");
    }
    return {};
}

bool RealGetCurrentSetting(
    MigrationTargetKind kind,
    std::wstring& outPath,
    MigrationSettingState& outState,
    std::wstring& outErr) {
    outPath.clear();
    outState = MigrationSettingState{};
    outErr.clear();

    if (kind == MigrationTargetKind::Downloads) {
        PWSTR raw = nullptr;
        HRESULT hr = SHGetKnownFolderPath(FOLDERID_Downloads, KF_FLAG_DONT_VERIFY, nullptr, &raw);
        CoTaskMemGuard guard;
        guard.p = raw;
        if (FAILED(hr) || !raw) {
            outErr = sysclean::i18n::Text(L"无法读取 Downloads Known Folder 路径");
            return false;
        }
        outPath = CleanLocalPath(raw);
        bool exists = false, isExp = false;
        std::wstring regVal;
        ReadRegStringWithType(HKEY_CURRENT_USER, kUserShellFoldersKey, kDownloadsRegGuid, exists, isExp, regVal);
        outState.exists = exists;
        outState.isExpandSz = isExp;
        outState.value = regVal.empty() ? outPath : regVal;
        return true;
    }

    const wchar_t* envName = EnvVarNameForKind(kind);
    bool exists = false, isExp = false;
    std::wstring regVal;
    if (!ReadRegStringWithType(HKEY_CURRENT_USER, kUserEnvKey, envName, exists, isExp, regVal)) {
        outErr = sysclean::i18n::Text(L"无法读取用户环境变量注册表项：") + std::wstring(envName);
        return false;
    }
    outState.exists = exists;
    outState.isExpandSz = isExp;
    outState.value = regVal;
    if (exists && !Trim(regVal).empty()) {
        outPath = CleanLocalPath(ExpandEnv(regVal));
        return true;
    }

    std::wstring localApp = GetKnownFolder(FOLDERID_LocalAppData);
    std::wstring roaming = GetKnownFolder(FOLDERID_RoamingAppData);
    if (kind == MigrationTargetKind::NpmCache) {
        std::wstring pLocal = JoinPath(localApp, L"npm-cache");
        std::wstring pRoam = JoinPath(roaming, L"npm-cache");
        if (IsDirectoryRaw(pLocal)) outPath = CleanLocalPath(pLocal);
        else if (IsDirectoryRaw(pRoam)) outPath = CleanLocalPath(pRoam);
        else outPath = CleanLocalPath(pLocal);
    } else {
        outPath = CleanLocalPath(JoinPath(localApp, L"pip\\Cache"));
    }
    return true;
}

bool RealSetPath(
    MigrationTargetKind kind,
    const std::wstring& newPath,
    const MigrationSettingState&,
    std::wstring& outErr) {
    outErr.clear();
    std::wstring norm = CleanLocalPath(newPath);
    if (kind == MigrationTargetKind::Downloads) {
        HRESULT hr = SHSetKnownFolderPath(FOLDERID_Downloads, 0, nullptr, norm.c_str());
        if (FAILED(hr)) {
            outErr = sysclean::i18n::Text(L"SHSetKnownFolderPath(Downloads) 失败，HRESULT=0x") + [&]() {
                wchar_t b[16] = {};
                swprintf(b, 16, L"%08lx", static_cast<unsigned long>(hr));
                return std::wstring(b);
            }();
            return false;
        }
        return true;
    }
    return WriteUserEnvReg(EnvVarNameForKind(kind), norm, false, outErr);
}

bool RealValidateSetting(MigrationTargetKind kind, const std::wstring& expectedPath, std::wstring& outErr) {
    outErr.clear();
    std::wstring expectedKey = CanonicalKey(expectedPath);
    if (kind == MigrationTargetKind::Downloads) {
        PWSTR raw = nullptr;
        HRESULT hr = SHGetKnownFolderPath(FOLDERID_Downloads, KF_FLAG_DONT_VERIFY, nullptr, &raw);
        CoTaskMemGuard guard;
        guard.p = raw;
        if (FAILED(hr) || !raw) {
            outErr = sysclean::i18n::Text(L"校验 Downloads Known Folder 失败");
            return false;
        }
        std::wstring actual = CleanLocalPath(raw);
        if (CanonicalKey(actual) != expectedKey) {
            outErr = sysclean::i18n::Text(L"Downloads 路径校验不一致，当前：") + actual + sysclean::i18n::Text(L"，期望：") + expectedPath;
            return false;
        }
        return true;
    }

    const wchar_t* envName = EnvVarNameForKind(kind);
    bool exists = false, isExp = false;
    std::wstring regVal;
    if (!ReadRegStringWithType(HKEY_CURRENT_USER, kUserEnvKey, envName, exists, isExp, regVal) || !exists) {
        outErr = sysclean::i18n::Text(L"校验用户环境变量失败，未找到：") + std::wstring(envName);
        return false;
    }
    std::wstring actual = CleanLocalPath(ExpandEnv(regVal));
    if (CanonicalKey(actual) != expectedKey) {
        outErr = sysclean::i18n::Text(L"环境变量校验不一致，当前：") + actual + sysclean::i18n::Text(L"，期望：") + expectedPath;
        return false;
    }
    return true;
}

bool RealRestoreSetting(
    MigrationTargetKind kind,
    const MigrationSettingState& prevState,
    const std::wstring& fallbackSource,
    std::wstring& outErr) {
    outErr.clear();
    if (kind == MigrationTargetKind::Downloads) {
        std::wstring restoreTarget = prevState.exists && !Trim(prevState.value).empty()
                                         ? CleanLocalPath(ExpandEnv(prevState.value))
                                         : CleanLocalPath(fallbackSource);
        HRESULT hr = SHSetKnownFolderPath(FOLDERID_Downloads, 0, nullptr, restoreTarget.c_str());
        if (FAILED(hr)) {
            outErr = sysclean::i18n::Text(L"恢复 Downloads Known Folder 失败，HRESULT=0x") + [&]() {
                wchar_t b[16] = {};
                swprintf(b, 16, L"%08lx", static_cast<unsigned long>(hr));
                return std::wstring(b);
            }();
            return false;
        }
        return true;
    }

    const wchar_t* envName = EnvVarNameForKind(kind);
    if (!prevState.exists) {
        return DeleteUserEnvReg(envName, outErr);
    }
    return WriteUserEnvReg(envName, prevState.value, prevState.isExpandSz, outErr);
}

MigrationSettingsBackend ResolveBackend(const MigrationOptions& opts) {
    MigrationSettingsBackend b;
    b.getCurrent = opts.settings.getCurrent ? opts.settings.getCurrent : RealGetCurrentSetting;
    b.setPath = opts.settings.setPath ? opts.settings.setPath : RealSetPath;
    b.validate = opts.settings.validate ? opts.settings.validate : RealValidateSetting;
    b.restore = opts.settings.restore ? opts.settings.restore : RealRestoreSetting;
    return b;
}

bool LoadEffectivePolicy(
    const MigrationOptions& opts,
    ProtectionPolicy& localPolicy,
    const ProtectionPolicy*& outPolicy,
    std::wstring& outErr) {
    outPolicy = nullptr;
    outErr.clear();
    if (opts.policy) {
        outPolicy = opts.policy;
        return true;
    }
    if (!localPolicy.Load(outErr)) {
        if (outErr.empty()) outErr = sysclean::i18n::Text(L"无法加载 ProtectionPolicy 保护策略，已安全中止");
        return false;
    }
    outPolicy = &localPolicy;
    return true;
}

