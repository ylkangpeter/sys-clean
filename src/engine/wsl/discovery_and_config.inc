// ---------- Comment-Preserving IniDocument ----------

IniDocument IniDocument::Parse(const std::string& utf8Text) {
    IniDocument doc;
    if (utf8Text.empty()) return doc;
    IniSection current;
    current.name.clear();
    bool hasCurrent = false;

    for (const auto& lineUtf8 : SplitLines(utf8Text)) {
        std::wstring line = Utf8ToWide(lineUtf8);
        std::wstring trimmed = Trim(line);
        if (trimmed.size() >= 2 && trimmed.front() == L'[' && trimmed.back() == L']') {
            if (hasCurrent || !current.rawLines.empty()) {
                doc.sections.push_back(std::move(current));
            }
            current = {};
            current.name = Trim(trimmed.substr(1, trimmed.size() - 2));
            hasCurrent = true;
        } else {
            current.rawLines.push_back(line);
            hasCurrent = true;
        }
    }
    if (hasCurrent || !current.rawLines.empty()) {
        doc.sections.push_back(std::move(current));
    }
    return doc;
}

std::string IniDocument::Serialize(bool useCrLf) const {
    const char* nl = useCrLf ? "\r\n" : "\n";
    std::string out;
    for (size_t si = 0; si < sections.size(); ++si) {
        const auto& sec = sections[si];
        if (!sec.name.empty()) {
            out += "[" + WideToUtf8(sec.name) + "]" + nl;
        }
        for (const auto& line : sec.rawLines) {
            out += WideToUtf8(line) + nl;
        }
        if (si + 1 < sections.size() && (sec.rawLines.empty() || !Trim(sec.rawLines.back()).empty())) {
            out += nl;
        }
    }
    return out;
}

std::wstring IniDocument::GetValue(const std::wstring& section, const std::wstring& key, const std::wstring& fallback) const {
    for (const auto& sec : sections) {
        if (!EqualsI(sec.name, section)) continue;
        for (const auto& line : sec.rawLines) {
            std::wstring t = Trim(line);
            if (t.empty() || t.front() == L'#' || t.front() == L';') continue;
            size_t eq = t.find(L'=');
            if (eq == std::wstring::npos) continue;
            std::wstring k = Trim(t.substr(0, eq));
            if (EqualsI(k, key)) {
                return Trim(t.substr(eq + 1));
            }
        }
    }
    return fallback;
}

void IniDocument::SetValue(const std::wstring& section, const std::wstring& key, const std::wstring& value) {
    std::wstring safeSec = SanitizeIniField(section);
    std::wstring safeKey = SanitizeIniField(key);
    std::wstring safeVal = SanitizeIniField(value);
    if (safeKey.empty()) return;
    for (auto& sec : sections) {
        if (!EqualsI(sec.name, safeSec)) continue;
        for (auto& line : sec.rawLines) {
            std::wstring t = Trim(line);
            if (t.empty() || t.front() == L'#' || t.front() == L';') continue;
            size_t eq = t.find(L'=');
            if (eq == std::wstring::npos) continue;
            std::wstring k = Trim(t.substr(0, eq));
            if (EqualsI(k, safeKey)) {
                line = safeKey + L"=" + safeVal;
                return;
            }
        }
        sec.rawLines.push_back(safeKey + L"=" + safeVal);
        return;
    }
    IniSection newSec;
    newSec.name = safeSec;
    newSec.rawLines.push_back(safeKey + L"=" + safeVal);
    sections.push_back(std::move(newSec));
}

void IniDocument::RemoveKey(const std::wstring& section, const std::wstring& key) {
    for (auto& sec : sections) {
        if (!EqualsI(sec.name, section)) continue;
        sec.rawLines.erase(
            std::remove_if(sec.rawLines.begin(), sec.rawLines.end(), [&](const std::wstring& line) {
                std::wstring t = Trim(line);
                if (t.empty() || t.front() == L'#' || t.front() == L';') return false;
                size_t eq = t.find(L'=');
                if (eq == std::wstring::npos) return false;
                return EqualsI(Trim(t.substr(0, eq)), key);
            }),
            sec.rawLines.end());
    }
}

// ---------- WSL Subprocess & Discovery ----------

bool RunWslTransportSelfTest() {
    std::atomic<bool> cancel{false};
    std::string output, error;
    const auto find = ResolveSystemBinaryPath(L"findstr.exe");
    const auto ping = ResolveSystemBinaryPath(L"ping.exe");
    if (find.empty() || ping.empty()) return false;
    std::string lines;
    for (int i = 0; i < 8192; ++i) lines += "sysclean-test-line\r\n";
    lines += "sysclean-test-end\r\n";
    if (!RunProcessCaptureUtf8(find, L"\"" + find + L"\" sysclean", output, error, cancel, 10000, lines) ||
        output.find("sysclean-test-end") == std::string::npos) return false;
    // This child ignores stdin, so an oversized write must not outlive the deadline.
    const auto start = GetTickCount64();
    const bool completed = RunProcessCaptureUtf8(ping, L"\"" + ping + L"\" -n 6 127.0.0.1",
                                                  output, error, cancel, 250, std::string(1024 * 1024, 'x'));
    return !completed && GetTickCount64() - start < 3500;
}

bool RunWslCommandUtf8(
    const std::wstring& distroName,
    const std::string& shellCmd,
    std::string& outStdout,
    std::string& outStderr,
    const std::atomic<bool>& cancelFlag,
    uint32_t timeoutMs) {
    // Strip any accidental CR from shell script before sending to Linux `sh -s`
    std::string lfScript;
    lfScript.reserve(shellCmd.size());
    for (char c : shellCmd) {
        if (c != '\r') lfScript.push_back(c);
    }
    // Strict allowlist prevents flag injection (e.g. leading '-') and quoting bugs in wsl.exe.
    if (!IsSafeWslDistroName(distroName)) {
        outStderr = "unsupported distro name";
        return false;
    }
    std::wstring wslExe = ResolveSystemBinaryPath(L"wsl.exe");
    if (wslExe.empty()) {
        outStderr = "wsl.exe not found in System32";
        return false;
    }
    std::wstring cmd = L"\"" + wslExe + L"\" -d " + distroName + L" -u root -- sh -s";
    return RunProcessCaptureUtf8(wslExe, cmd, outStdout, outStderr, cancelFlag, timeoutMs, lfScript);
}

std::vector<WslDistroInfo> ListWslDistros(bool probeLinuxDf) {
    std::vector<WslDistroInfo> list;
    const std::wstring baseKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Lxss";
    std::wstring defaultGuid;
    ReadRegString(HKEY_CURRENT_USER, baseKey, L"DefaultDistribution", 0, defaultGuid);

    std::unordered_set<std::wstring> runningSet;
    {
        std::wstring wslExe = ResolveSystemBinaryPath(L"wsl.exe");
        std::atomic<bool> never{false};
        std::string out, err;
        if (!wslExe.empty() &&
            RunProcessCaptureUtf8(wslExe, L"\"" + wslExe + L"\" --list --running --quiet", out, err, never, 5000, {}, true)) {
            std::wstring decoded = DecodeWslListOutput(out);
            size_t start = 0;
            while (start <= decoded.size()) {
                size_t nl = decoded.find(L'\n', start);
                std::wstring line = (nl == std::wstring::npos) ? decoded.substr(start) : decoded.substr(start, nl - start);
                std::wstring w = ToLowerTrim(line);
                if (!w.empty()) runningSet.insert(w);
                if (nl == std::wstring::npos) break;
                start = nl + 1;
            }
        }
    }

    HKeyGuard hBase;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, baseKey.c_str(), 0, KEY_READ, &hBase) != ERROR_SUCCESS) {
        return list;
    }

    wchar_t subName[128] = {};
    for (DWORD i = 0; i < 64; ++i) {
        DWORD len = 128;
        if (RegEnumKeyExW(hBase, i, subName, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        std::wstring guid(subName, len);
        if (guid.empty() || guid.front() != L'{') continue;
        std::wstring full = baseKey + L"\\" + guid;

        WslDistroInfo d;
        d.guid = guid;
        if (!ReadRegString(HKEY_CURRENT_USER, full, L"DistributionName", 0, d.name) || d.name.empty()) continue;
        ReadRegString(HKEY_CURRENT_USER, full, L"BasePath", 0, d.basePath);
        if (StartsWithI(d.basePath, L"\\\\?\\")) d.basePath = d.basePath.substr(4);
        std::wstring vhdName = L"ext4.vhdx";
        ReadRegString(HKEY_CURRENT_USER, full, L"VhdFileName", 0, vhdName);
        DWORD ver = 2, uid = 0;
        ReadRegDword(HKEY_CURRENT_USER, full, L"Version", 0, ver);
        ReadRegDword(HKEY_CURRENT_USER, full, L"DefaultUid", 0, uid);
        d.version = ver;
        d.defaultUid = uid;
        d.isDefault = EqualsI(guid, defaultGuid);
        d.isRunning = runningSet.count(ToLower(d.name)) > 0;
        if (!d.basePath.empty()) {
            d.vhdxPath = JoinPath(d.basePath, vhdName);
            WIN32_FILE_ATTRIBUTE_DATA fad = {};
            if (GetFileAttributesExW(ToLongPath(d.vhdxPath).c_str(), GetFileExInfoStandard, &fad)) {
                d.vhdxBytes = CombineFileSize(fad.nFileSizeHigh, fad.nFileSizeLow);
            }
        }

        if (probeLinuxDf && d.isRunning) {
            std::atomic<bool> never{false};
            std::string out, err;
            if (RunWslCommandUtf8(d.name, "df -P -B1 / | tail -n 1", out, err, never, 8000)) {
                std::istringstream iss(out);
                std::string fs;
                uint64_t totalB = 0, usedB = 0;
                if (iss >> fs >> totalB >> usedB) {
                    d.linuxTotalBytes = totalB;
                    d.linuxUsedBytes = usedB;
                    if (d.vhdxBytes > d.linuxUsedBytes + 256ULL * 1024 * 1024) {
                        d.reclaimableVhdxBytes = d.vhdxBytes - d.linuxUsedBytes;
                    }
                }
            }
        }
        list.push_back(std::move(d));
    }

    std::sort(list.begin(), list.end(), [](const WslDistroInfo& a, const WslDistroInfo& b) {
        if (a.isDefault != b.isDefault) return a.isDefault;
        return a.name < b.name;
    });
    return list;
}

// ---------- .wslconfig & /etc/wsl.conf ----------

WslGlobalConfig LoadGlobalWslConfig() {
    WslGlobalConfig cfg;
    std::wstring profile = GetKnownFolder(FOLDERID_Profile);
    cfg.filePath = JoinPath(profile, L".wslconfig");

    HANDLE hFile = CreateFileW(cfg.filePath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER sz = {};
        GetFileSizeEx(hFile, &sz);
        if (sz.QuadPart > 0 && sz.QuadPart < 256 * 1024) {
            std::string text(static_cast<size_t>(sz.QuadPart), '\0');
            DWORD read = 0;
            if (ReadFile(hFile, text.data(), static_cast<DWORD>(text.size()), &read, nullptr)) {
                text.resize(read);
                cfg.raw = IniDocument::Parse(text);
            }
        }
        CloseHandle(hFile);
    }

    cfg.memory = cfg.raw.GetValue(L"wsl2", L"memory");
    cfg.processors = cfg.raw.GetValue(L"wsl2", L"processors");
    cfg.swap = cfg.raw.GetValue(L"wsl2", L"swap");
    cfg.autoMemoryReclaim = cfg.raw.GetValue(L"experimental", L"autoMemoryReclaim");
    cfg.sparseVhd = ParseBoolStr(cfg.raw.GetValue(L"experimental", L"sparseVhd"), false);
    cfg.networkingMode = cfg.raw.GetValue(L"wsl2", L"networkingMode");
    cfg.dnsTunneling = ParseBoolStr(cfg.raw.GetValue(L"wsl2", L"dnsTunneling"), false);
    cfg.autoProxy = ParseBoolStr(cfg.raw.GetValue(L"wsl2", L"autoProxy"), false);
    cfg.guiApplications = ParseBoolStr(cfg.raw.GetValue(L"wsl2", L"guiApplications"), true);
    return cfg;
}

bool SaveGlobalWslConfig(const WslGlobalConfig& cfg, std::wstring& outError) {
    outError.clear();
    IniDocument doc = cfg.raw;
    if (!cfg.memory.empty()) doc.SetValue(L"wsl2", L"memory", cfg.memory); else doc.RemoveKey(L"wsl2", L"memory");
    if (!cfg.processors.empty()) doc.SetValue(L"wsl2", L"processors", cfg.processors); else doc.RemoveKey(L"wsl2", L"processors");
    if (!cfg.swap.empty()) doc.SetValue(L"wsl2", L"swap", cfg.swap); else doc.RemoveKey(L"wsl2", L"swap");
    if (!cfg.networkingMode.empty()) doc.SetValue(L"wsl2", L"networkingMode", cfg.networkingMode); else doc.RemoveKey(L"wsl2", L"networkingMode");
    doc.SetValue(L"wsl2", L"dnsTunneling", FormatBoolStr(cfg.dnsTunneling));
    doc.SetValue(L"wsl2", L"autoProxy", FormatBoolStr(cfg.autoProxy));
    doc.SetValue(L"wsl2", L"guiApplications", FormatBoolStr(cfg.guiApplications));
    if (!cfg.autoMemoryReclaim.empty()) doc.SetValue(L"experimental", L"autoMemoryReclaim", cfg.autoMemoryReclaim);
    else doc.RemoveKey(L"experimental", L"autoMemoryReclaim");
    doc.SetValue(L"experimental", L"sparseVhd", FormatBoolStr(cfg.sparseVhd));

    if (cfg.filePath.empty()) {
        outError = sysclean::i18n::Text(L"无法确定 .wslconfig 路径");
        return false;
    }
    if (PathExistsRaw(cfg.filePath)) {
        CopyFileW(cfg.filePath.c_str(), (cfg.filePath + L".bak").c_str(), FALSE);
    }

    std::string serialized = doc.Serialize(true);
    HANDLE hFile = CreateFileW(cfg.filePath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        outError = sysclean::i18n::Text(L"无法写入 ") + cfg.filePath;
        return false;
    }
    DWORD written = 0;
    BOOL ok = WriteFile(hFile, serialized.data(), static_cast<DWORD>(serialized.size()), &written, nullptr);
    CloseHandle(hFile);
    if (!ok) outError = sysclean::i18n::Text(L"写入 .wslconfig 失败");
    return ok != FALSE;
}

WslDistroConf LoadDistroWslConf(const std::wstring& distroName, const std::atomic<bool>& cancelFlag) {
    WslDistroConf conf;
    std::string out, err;
    if (RunWslCommandUtf8(distroName, "cat /etc/wsl.conf 2>/dev/null || true", out, err, cancelFlag, 10000)) {
        conf.raw = IniDocument::Parse(out);
    }
    conf.bootSystemd = ParseBoolStr(conf.raw.GetValue(L"boot", L"systemd"), true);
    conf.bootCommand = conf.raw.GetValue(L"boot", L"command");
    conf.interopEnabled = ParseBoolStr(conf.raw.GetValue(L"interop", L"enabled"), true);
    conf.appendWindowsPath = ParseBoolStr(conf.raw.GetValue(L"interop", L"appendWindowsPath"), true);
    conf.automountEnabled = ParseBoolStr(conf.raw.GetValue(L"automount", L"enabled"), true);
    conf.generateResolvConf = ParseBoolStr(conf.raw.GetValue(L"network", L"generateResolvConf"), true);
    return conf;
}

bool SaveDistroWslConf(const std::wstring& distroName, const WslDistroConf& conf, std::wstring& outError) {
    outError.clear();
    IniDocument doc = conf.raw;
    doc.SetValue(L"boot", L"systemd", FormatBoolStr(conf.bootSystemd));
    if (!conf.bootCommand.empty()) doc.SetValue(L"boot", L"command", conf.bootCommand);
    else doc.RemoveKey(L"boot", L"command");
    doc.SetValue(L"interop", L"enabled", FormatBoolStr(conf.interopEnabled));
    doc.SetValue(L"interop", L"appendWindowsPath", FormatBoolStr(conf.appendWindowsPath));
    doc.SetValue(L"automount", L"enabled", FormatBoolStr(conf.automountEnabled));
    doc.SetValue(L"network", L"generateResolvConf", FormatBoolStr(conf.generateResolvConf));

    // MUST use LF (\n) line endings for Linux /etc/wsl.conf!
    std::string lfText = doc.Serialize(false);
    std::string cmd = "cp -f /etc/wsl.conf /etc/wsl.conf.bak 2>/dev/null || true; printf '%s' " +
                      EscapeShSingleQuotes(lfText) + " > /etc/wsl.conf";
    std::atomic<bool> never{false};
    std::string out, err;
    if (!RunWslCommandUtf8(distroName, cmd, out, err, never, 12000)) {
        outError = sysclean::i18n::Text(L"保存 /etc/wsl.conf 失败: ") + Utf8ToWide(err);
        return false;
    }
    return true;
}

