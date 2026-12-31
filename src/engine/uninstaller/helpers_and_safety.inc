bool IsVersionLikeDirName(const std::wstring& name) {
    if (name.empty()) return false;
    std::wstring low = ToLower(name);
    if (StartsWithI(low, L"app-") && low.size() > 4 && std::iswdigit(low[4])) return true;
    if (low[0] == L'v' && low.size() >= 3 && std::iswdigit(low[1]) && low.find(L'.') != std::wstring::npos) return true;
    if (std::iswdigit(low[0]) && low.find(L'.') != std::wstring::npos) return true;
    return false;
}

bool PathEqualsAny(const std::wstring& canonTarget, const std::vector<std::wstring>& forbidden) {
    for (const auto& f : forbidden) {
        if (!f.empty() && canonTarget == CanonicalKey(f)) return true;
    }
    return false;
}

bool IsSystemFrameworkMsix(const std::wstring& pkgName) {
    static const wchar_t* kSkipPrefixes[] = {
        L"Microsoft.Windows.",
        L"Microsoft.UI.",
        L"Microsoft.VCLibs.",
        L"Microsoft.NET.Native.",
        L"Microsoft.Services.Store.",
        L"Microsoft.ApplicationCompatibilityEnhancements",
        L"Microsoft.SecHealthUI",
        L"Microsoft.DesktopAppInstaller",
        L"Microsoft.DirectX",
        L"Microsoft.WindowsAppRuntime",
        L"Microsoft.WinJS",
        L"Microsoft.WebpImageExtension",
        L"Microsoft.HEIFImageExtension",
        L"Microsoft.VP9VideoExtensions",
        L"Microsoft.AV1VideoExtension",
        L"Microsoft.HEVCVideoExtension",
        L"Microsoft.RawImageExtension",
        L"Microsoft.MPEG2VideoExtension",
        L"Windows.CBSPreview",
        L"Windows.PrintDialog",
        L"Windows.ImmersiveControlPanel"
    };
    for (const wchar_t* p : kSkipPrefixes) {
        if (StartsWithI(pkgName, p)) return true;
    }
    return false;
}

struct ParsedMsixName {
    std::wstring name;
    std::wstring version;
    std::wstring arch;
    std::wstring pubId;
    bool valid = false;
};

ParsedMsixName ParseMsixFullName(const std::wstring& fullName) {
    ParsedMsixName out;
    // Format: Name_Version_Arch_ResourceId_PublisherId
    size_t lastUs = fullName.rfind(L"__");
    if (lastUs != std::wstring::npos) {
        out.pubId = fullName.substr(lastUs + 2);
        std::wstring left = fullName.substr(0, lastUs);
        size_t p2 = left.rfind(L'_');
        if (p2 == std::wstring::npos) return out;
        out.arch = left.substr(p2 + 1);
        std::wstring left2 = left.substr(0, p2);
        size_t p1 = left2.rfind(L'_');
        if (p1 == std::wstring::npos) return out;
        out.version = left2.substr(p1 + 1);
        out.name = left2.substr(0, p1);
        out.valid = !out.name.empty() && !out.version.empty();
        return out;
    }
    // Fallback with single underscores
    std::vector<std::wstring> parts;
    size_t start = 0;
    while (start <= fullName.size()) {
        size_t us = fullName.find(L'_', start);
        parts.push_back(us == std::wstring::npos ? fullName.substr(start) : fullName.substr(start, us - start));
        if (us == std::wstring::npos) break;
        start = us + 1;
    }
    if (parts.size() >= 4) {
        out.name = parts[0];
        out.version = parts[1];
        out.arch = parts[2];
        out.pubId = parts.back();
        out.valid = !out.name.empty() && !out.version.empty();
    }
    return out;
}

std::wstring StripEmbeddedVersionSuffix(const std::wstring& name) {
    for (size_t i = 0; i < name.size(); ++i) {
        if (name[i] != L'.') continue;
        size_t j = i + 1;
        if (j < name.size() && (name[j] == L'v' || name[j] == L'V')) ++j;
        if (j >= name.size() || !std::iswdigit(name[j])) continue;
        bool ok = true;
        for (size_t k = j; k < name.size(); ++k) {
            wchar_t c = name[k];
            if (!(std::iswdigit(c) || c == L'.' || c == L'-')) { ok = false; break; }
        }
        if (ok) return name.substr(0, i);
    }
    return name;
}

std::wstring StripArchSuffixes(std::wstring low, std::wstring* outArch) {
    std::wstring arch;
    if (low.find(L"arm64") != std::wstring::npos) arch = L"_arm64";
    else if (low.find(L"x64") != std::wstring::npos || low.find(L"64-bit") != std::wstring::npos) arch = L"_x64";
    else if (low.find(L"x86") != std::wstring::npos || low.find(L"32-bit") != std::wstring::npos) arch = L"_x86";
    for (const wchar_t* suf : {L" (x64)", L" (x86)", L" (arm64)", L" x64", L" x86", L" (64-bit)", L" (32-bit)"}) {
        size_t p = low.find(suf);
        if (p != std::wstring::npos) low.erase(p, wcslen(suf));
    }
    if (outArch) *outArch = arch;
    return low;
}

std::wstring StripTrailingVersionTokens(std::wstring low) {
    low = Trim(low);
    while (!low.empty()) {
        size_t sp = low.rfind(L' ');
        if (sp == std::wstring::npos) break;
        std::wstring tail = low.substr(sp + 1);
        bool verLike = IsVersionLikeDirName(tail) ||
                       (!tail.empty() && std::all_of(tail.begin(), tail.end(), [](wchar_t c) { return std::iswdigit(c) || c == L'.'; })) ||
                       tail == L"-";
        if (verLike) low = Trim(low.substr(0, sp));
        else break;
    }
    return low;
}

std::wstring ComputeAppFamilyKey(const InstalledAppInfo& app) {
    if (app.source == AppSourceKind::MsixAppx) {
        auto parsed = ParseMsixFullName(app.packageId);
        std::wstring base = StripEmbeddedVersionSuffix(parsed.valid ? parsed.name : app.packageId);
        return L"msix:" + NormalizeAppToken(base) + L"_" + ToLower(parsed.arch);
    }
    if (app.source == AppSourceKind::CliPackage) {
        return L"cli:" + ToLower(Trim(app.packageId));
    }
    if (app.packageId == L"codex-command-runner") {
        return L"runner:codex-command-runner";
    }
    std::wstring low = ToLower(Trim(app.displayName));
    size_t orphanTag = low.find(L"(旧版残留)");
    if (orphanTag != std::wstring::npos) low.erase(orphanTag, wcslen(L"(旧版残留)"));
    std::wstring arch;
    low = StripArchSuffixes(low, &arch);
    low = StripTrailingVersionTokens(low);
    std::wstring tok = NormalizeAppToken(low);
    if (tok.empty()) tok = ToLower(app.displayName);
    return L"win32:" + tok + arch;
}

std::wstring ComputeGroupTitle(const std::wstring& displayName) {
    std::wstring s = displayName;
    size_t t = s.find(L"(旧版残留)");
    if (t != std::wstring::npos) s.erase(t, wcslen(L"(旧版残留)"));
    s = Trim(s);
    std::wstring archSuffix;
    for (const wchar_t* suf : {L"(x64)", L"(x86)", L"(arm64)", L"(64-bit)", L"(32-bit)"}) {
        if (EndsWithI(s, suf)) {
            archSuffix = suf;
            s = Trim(s.substr(0, s.size() - wcslen(suf)));
            break;
        }
    }
    s = StripTrailingVersionTokens(s);
    if (!archSuffix.empty()) s += L" " + archSuffix;
    return s.empty() ? displayName : s;
}

std::wstring NormalizeMsiUninstallCommand(const std::wstring& cmd, bool& outIsMsi) {
    outIsMsi = false;
    if (cmd.empty()) return cmd;
    std::wstring low = ToLower(cmd);
    if (low.find(L"msiexec") == std::wstring::npos) return cmd;
    outIsMsi = true;
    if (low.find(L"/x") != std::wstring::npos || low.find(L"-x") != std::wstring::npos) {
        return cmd;
    }
    std::wstring fixed = cmd;
    size_t pos = low.find(L"/i{");
    if (pos == std::wstring::npos) pos = low.find(L"/i {");
    if (pos != std::wstring::npos) {
        fixed[pos + 1] = L'X';
        return fixed;
    }
    pos = low.find(L"-i{");
    if (pos != std::wstring::npos) {
        fixed[pos + 1] = L'X';
    }
    return fixed;
}

std::wstring StripIconIndex(std::wstring val) {
    val = Trim(val);
    size_t comma = val.rfind(L',');
    if (comma != std::wstring::npos && comma + 1 < val.size()) {
        bool allDigits = true;
        for (size_t i = comma + 1; i < val.size(); ++i) {
            if (!std::iswdigit(val[i]) && val[i] != L'-') { allDigits = false; break; }
        }
        if (allDigits) val = val.substr(0, comma);
    }
    return StripQuotes(Trim(val));
}

bool CheckUninstallerBinaryMissing(const std::wstring& cmd, bool isMsi, AppSourceKind source) {
    if (source == AppSourceKind::MsixAppx || source == AppSourceKind::CliPackage) return false;
    if (cmd.empty()) return true;
    if (isMsi) return false;
    std::wstring exe = ExtractExecutableFromCommand(cmd);
    if (exe.empty()) return false; // System host like rundll32/cmd/powershell
    if (!IsFixedLocalPath(exe)) return false;
    return !PathExistsWithWow64Check(exe);
}

bool IsSafePackageFullName(const std::wstring& pkgId) {
    if (pkgId.empty() || pkgId.size() > 260) return false;
    for (wchar_t c : pkgId) {
        bool ok = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
                  (c >= L'0' && c <= L'9') || c == L'.' || c == L'_' ||
                  c == L'-' || c == L'+' || c == L'~';
        if (!ok) return false;
    }
    return true;
}

std::wstring EscapePsSingleQuoted(const std::wstring& s) {
    std::wstring out;
    out.reserve(s.size() + 4);
    for (wchar_t c : s) {
        if (c == L'\'') out += L"''";
        else out.push_back(c);
    }
    return out;
}

bool HasReparsePointOnSelfOrAncestor(const std::wstring& rawPath, std::wstring& outReparseAt) {
    outReparseAt.clear();
    std::wstring cur = TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(rawPath))));
    if (cur.size() < 3 || !IsFixedLocalPath(cur)) return false;
    while (cur.size() > 3) {
        DWORD attrs = GetFileAttributesW(ToLongPath(cur).c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES && IsReparsePoint(attrs)) {
            outReparseAt = cur;
            return true;
        }
        std::wstring parent = GetParentDir(cur);
        if (parent.empty() || parent == cur) break;
        cur = parent;
    }
    return false;
}

std::wstring ResolveFinalPathCanonical(const std::wstring& rawPath) {
    std::wstring clean = TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(rawPath))));
    if (clean.empty() || !IsFixedLocalPath(clean)) return {};
    HANDLE h = CreateFileW(
        ToLongPath(clean).c_str(),
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    wchar_t buf[1024] = {};
    DWORD len = GetFinalPathNameByHandleW(h, buf, 1024, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    CloseHandle(h);
    if (len == 0 || len >= 1024) return {};
    std::wstring resolved(buf, len);
    std::wstring canon = CanonicalKey(resolved);
    return IsFixedLocalPath(canon) ? canon : std::wstring{};
}

std::wstring NormalizeRegKeyForCompare(const std::wstring& fullRegPath, bool isWow32) {
    std::wstring explicitPath = FormatExplicitRegistryPath(fullRegPath, isWow32);
    if (explicitPath.empty()) return {};
    HKEY root = nullptr;
    std::wstring sub;
    if (!ParseRegistryPath(explicitPath, root, sub)) return {};
    sub = TrimTrailingSlash(NormalizeSlashes(sub));
    while (!sub.empty() && sub.front() == L'\\') sub.erase(sub.begin());
    std::wstring prefix;
    if (root == HKEY_LOCAL_MACHINE) prefix = L"hklm";
    else if (root == HKEY_CURRENT_USER) prefix = L"hkcu";
    else if (root == HKEY_CLASSES_ROOT) prefix = L"hkcr";
    else if (root == HKEY_USERS) prefix = L"hku";
    else return {};
    return prefix + L"\\" + ToLower(sub);
}

bool RegistryPathsOverlap(const std::wstring& normA, const std::wstring& normB) {
    if (normA.empty() || normB.empty()) return false;
    if (normA == normB) return true;
    return StartsWithI(normB, normA + L"\\") || StartsWithI(normA, normB + L"\\");
}

bool IsSafeUninstallRegistryPath(const std::wstring& fullRegPath, std::wstring& outReason) {
    if (fullRegPath.empty()) return true;
    HKEY root = nullptr;
    std::wstring sub;
    if (!ParseRegistryPath(fullRegPath, root, sub)) {
        outReason = sysclean::i18n::Text(L"无效的注册表路径: ") + fullRegPath;
        return false;
    }
    sub = TrimTrailingSlash(NormalizeSlashes(sub));
    while (!sub.empty() && sub.front() == L'\\') sub.erase(sub.begin());
    if (sub.find(L'\\') == std::wstring::npos) {
        outReason = sysclean::i18n::Text(L"受保护的顶层注册表键: ") + fullRegPath;
        return false;
    }
    std::wstring lowSub = ToLower(sub);
    static const wchar_t* kProtectedSubKeys[] = {
        L"software",
        L"software\\classes",
        L"software\\microsoft",
        L"software\\microsoft\\windows",
        L"software\\microsoft\\windows\\currentversion",
        L"software\\microsoft\\windows\\currentversion\\uninstall",
        L"software\\wow6432node",
        L"software\\wow6432node\\microsoft",
        L"software\\wow6432node\\microsoft\\windows",
        L"software\\wow6432node\\microsoft\\windows\\currentversion",
        L"software\\wow6432node\\microsoft\\windows\\currentversion\\uninstall",
        L"software\\microsoft\\windows\\currentversion\\appx",
        L"software\\microsoft\\windows\\currentversion\\appx\\appxalluserstore",
        L"software\\microsoft\\windows\\currentversion\\appx\\appxalluserstore\\applications"
    };
    for (const wchar_t* pk : kProtectedSubKeys) {
        if (lowSub == pk) {
            outReason = sysclean::i18n::Text(L"受保护的公共注册表容器键: ") + fullRegPath;
            return false;
        }
    }
    return true;
}

bool PathsConflict(const std::wstring& canonA, const std::wstring& canonB, std::wstring& outRelation) {
    if (canonA.empty() || canonB.empty()) return false;
    if (canonA == canonB) {
        outRelation = sysclean::i18n::Text(L"路径完全相同");
        return true;
    }
    std::wstring prefA = (canonA.back() == L'\\') ? canonA : (canonA + L"\\");
    std::wstring prefB = (canonB.back() == L'\\') ? canonB : (canonB + L"\\");
    if (StartsWithI(canonB, prefA)) {
        outRelation = sysclean::i18n::Text(L"目标路径包含其他已安装应用的子目录(父目录冲突)");
        return true;
    }
    if (StartsWithI(canonA, prefB)) {
        outRelation = sysclean::i18n::Text(L"目标路径位于其他已安装应用目录内(子目录冲突)");
        return true;
    }
    return false;
}

size_t CountBackslashes(const std::wstring& canon) {
    size_t slashes = 0;
    for (wchar_t c : canon) {
        if (c == L'\\') ++slashes;
    }
    return slashes;
}

bool IsCriticalProcessName(const std::wstring& exePath) {
    std::wstring exe = ToLower(GetFileName(exePath));
    static const std::unordered_set<std::wstring> kCritical = {
        L"csrss.exe", L"smss.exe", L"lsass.exe", L"services.exe",
        L"wininit.exe", L"winlogon.exe", L"svchost.exe", L"dwm.exe",
        L"explorer.exe", L"system", L"fontdrvhost.exe", L"sihost.exe"
    };
    return kCritical.count(exe) > 0;
}

bool IsSafeTargetPath(
    const std::wstring& rawPath,
    bool isDirectoryTarget,
    const ForceUninstallHooks* hooks,
    std::wstring& outReason,
    bool& outIsReparse) {
    outIsReparse = false;
    std::wstring clean = TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(rawPath))));
    if (clean.empty() || !IsFixedLocalPath(clean)) {
        outReason = sysclean::i18n::Text(L"目标路径不是有效的本地固定磁盘路径: ") + rawPath;
        return false;
    }

    if (hooks && hooks->customReparseOrSafetyCheck) {
        std::wstring hookReason;
        if (!hooks->customReparseOrSafetyCheck(clean, hookReason)) {
            outIsReparse = (hookReason.find(L"重解析") != std::wstring::npos ||
                            hookReason.find(L"reparse") != std::wstring::npos ||
                            hookReason.find(L"符号链接") != std::wstring::npos);
            outReason = hookReason.empty() ? (sysclean::i18n::Text(L"安全策略拒绝路径: ") + clean) : hookReason;
            return false;
        }
    }

    std::wstring reparseAt;
    if (HasReparsePointOnSelfOrAncestor(clean, reparseAt)) {
        outIsReparse = true;
        outReason = sysclean::i18n::Text(L"检测到重解析点/符号链接/联接点，已中止以防跨目录误删: ") + reparseAt;
        return false;
    }

    std::wstring canon = CanonicalKey(clean);
    std::wstring winDir = GetWindowsDir();
    std::wstring winCanon = winDir.empty() ? L"" : CanonicalKey(winDir);
    auto checkNotWindowsOrShallow = [&](const std::wstring& c) -> bool {
        if (c.size() <= 3 || CountBackslashes(c) < 2) {
            outReason = sysclean::i18n::Text(L"路径层级过浅，拒绝操作根目录或顶层目录: ") + clean;
            return false;
        }
        if (!winCanon.empty() && (c == winCanon || StartsWithI(c, winCanon + L"\\"))) {
            outReason = sysclean::i18n::Text(L"禁止操作 Windows 系统目录内路径: ") + clean;
            return false;
        }
        return true;
    };

    if (!checkNotWindowsOrShallow(canon)) return false;

    std::wstring resolved = ResolveFinalPathCanonical(clean);
    if (resolved.empty() && PathExistsRaw(clean)) {
        outReason = sysclean::i18n::Text(L"无法解析目标真实路径，已中止操作: ") + clean;
        return false;
    }
    if (!resolved.empty() && resolved != canon) {
        if (!checkNotWindowsOrShallow(resolved)) return false;
        if (isDirectoryTarget && !IsSafeDedicatedAppDir(resolved)) {
            outReason = sysclean::i18n::Text(L"解析后的真实目录属于受保护路径: ") + resolved;
            return false;
        }
    }

    if (isDirectoryTarget) {
        if (!IsSafeDedicatedAppDir(clean)) {
            outReason = sysclean::i18n::Text(L"目标目录属于受保护的系统或公共容器目录: ") + clean;
            return false;
        }
    } else {
        if (IsSystemHostBinary(clean) || IsCriticalProcessName(clean)) {
            outReason = sysclean::i18n::Text(L"禁止删除系统关键可执行文件: ") + clean;
            return false;
        }
    }
    return true;
}

bool CheckNestedReparsePointConflict(
    const std::wstring& dirPath,
    const std::vector<std::wstring>& otherCanonPaths,
    std::wstring& outReason) {
    if (dirPath.empty() || !IsDirectoryRaw(dirPath)) return false;
    std::wstring selfCanon = CanonicalKey(dirPath);
    std::wstring selfPrefix = (selfCanon.back() == L'\\') ? selfCanon : (selfCanon + L"\\");
    std::wstring winDir = GetWindowsDir();
    std::wstring winCanon = winDir.empty() ? L"" : CanonicalKey(winDir);

    struct Frame { std::wstring path; int depth; };
    std::vector<Frame> stack;
    stack.push_back({dirPath, 0});
    size_t visited = 0;

    while (!stack.empty() && visited < 1500) {
        Frame f = std::move(stack.back());
        stack.pop_back();
        if (f.depth > 6) {
            outReason = sysclean::i18n::Text(L"目录层级过深，无法完整核验嵌套重解析点: ") + f.path;
            return true;
        }

        WIN32_FIND_DATAW wfd = {};
        FindGuard fg(FindFirstFileW(JoinPath(ToLongPath(f.path), L"*").c_str(), &wfd));
        if (!fg.valid()) continue;

        do {
            const wchar_t* n = wfd.cFileName;
            if (n[0] == L'.' && (n[1] == L'\0' || (n[1] == L'.' && n[2] == L'\0'))) continue;
            if (++visited >= 1500) break;
            std::wstring child = JoinPath(f.path, n);
            if (IsReparsePoint(wfd.dwFileAttributes)) {
                std::wstring resolved = ResolveFinalPathCanonical(child);
                if (!resolved.empty()) {
                    if (!winCanon.empty() && (resolved == winCanon || StartsWithI(resolved, winCanon + L"\\"))) {
                        outReason = sysclean::i18n::Text(L"目录内包含指向 Windows 系统目录的重解析点: ") + child;
                        return true;
                    }
                    std::wstring rel;
                    for (const auto& op : otherCanonPaths) {
                        if (PathsConflict(resolved, op, rel)) {
                            outReason = sysclean::i18n::Text(L"目录内重解析点指向其他应用路径 (") + child + L" -> " + resolved + L")";
                            return true;
                        }
                    }
                    if (!StartsWithI(resolved, selfPrefix) && resolved != selfCanon && !IsSafeDedicatedAppDir(resolved)) {
                        outReason = sysclean::i18n::Text(L"目录内包含指向受保护目录的重解析点: ") + child;
                        return true;
                    }
                }
                continue;
            }
            if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                stack.push_back({std::move(child), f.depth + 1});
            }
        } while (FindNextFileW(fg, &wfd));
    }
    return false;
}

MsixCommandOutcome RunSystemMsixRemove(
    const InstalledAppInfo& app,
    uint32_t timeoutMs,
    std::atomic<bool>& cancelFlag,
    const ForceUninstallHooks* hooks) {
    if (hooks && hooks->removeMsixPackage) {
        return hooks->removeMsixPackage(app, app.isMachineScope, timeoutMs, cancelFlag);
    }

    MsixCommandOutcome out;
    if (!IsSafePackageFullName(app.packageId)) {
        out.stillPresentAfter = true;
        out.errorMessage = sysclean::i18n::Text(L"MSIX 包完整名称非法或为空: ") + app.packageId;
        return out;
    }

    auto parsed = ParseMsixFullName(app.packageId);
    std::wstring escapedFull = EscapePsSingleQuoted(app.packageId);
    std::wstring scopeFlag = app.isMachineScope ? L"-AllUsers " : L"";

    std::wstring getCmd = L"Get-AppxPackage " + scopeFlag;
    if (parsed.valid && IsSafePackageFullName(parsed.name)) {
        getCmd += L"-Name '" + EscapePsSingleQuoted(parsed.name) + L"' ";
    }
    getCmd += L"-ErrorAction Stop | Where-Object { $_.PackageFullName -eq '" + escapedFull + L"' }";

    wchar_t sysBuf[MAX_PATH] = {};
    UINT sysLen = GetSystemDirectoryW(sysBuf, MAX_PATH);
    if (sysLen == 0 || sysLen >= MAX_PATH) {
        out.launched = false;
        out.stillPresentAfter = true;
        out.errorMessage = sysclean::i18n::Text(L"无法获取 Windows 系统目录路径以定位 PowerShell");
        return out;
    }
    std::wstring psExe = JoinPath(std::wstring(sysBuf, sysLen), L"WindowsPowerShell\\v1.0\\powershell.exe");
    if (!PathExistsRaw(psExe)) {
        out.launched = false;
        out.stillPresentAfter = true;
        out.errorMessage = sysclean::i18n::Text(L"未找到系统 PowerShell 可执行文件: ") + psExe;
        return out;
    }

    std::wstring cmd =
        L"\"" + psExe + L"\" -NoProfile -NonInteractive -WindowStyle Hidden -Command \""
        L"$ErrorActionPreference = 'Stop'; "
        L"Remove-AppxPackage " + scopeFlag + L"-Package '" + escapedFull + L"' -ErrorAction Stop; "
        L"$rem = @(" + getCmd + L"); "
        L"if ($rem.Count -gt 0) { exit 2 }\"";

    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(psExe.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        DWORD err = GetLastError();
        out.launched = false;
        out.stillPresentAfter = true;
        out.errorMessage = sysclean::i18n::Text(L"无法启动系统包管理命令 Remove-AppxPackage，错误码 ") + std::to_wstring(err);
        return out;
    }

    out.launched = true;
    ULONGLONG startMs = GetTickCount64();
    bool waitFailed = false;
    bool exitCodeReadFailed = false;
    while (true) {
        DWORD wait = WaitForSingleObject(pi.hProcess, 100);
        if (wait == WAIT_OBJECT_0) {
            DWORD code = 0;
            if (!GetExitCodeProcess(pi.hProcess, &code)) {
                exitCodeReadFailed = true;
                out.exitCode = static_cast<uint32_t>(-1);
                out.errorMessage = sysclean::i18n::Text(L"无法读取 MSIX 系统包管理器退出码，状态未明（已按失败中止）");
            } else {
                out.exitCode = code;
            }
            break;
        }
        if (wait == WAIT_FAILED) {
            DWORD werr = GetLastError();
            waitFailed = true;
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 1500);
            out.exitCode = static_cast<uint32_t>(-1);
            out.errorMessage = sysclean::i18n::Text(L"等待 MSIX 系统包管理器进程失败，错误码 ") + std::to_wstring(werr);
            break;
        }
        if (cancelFlag.load(std::memory_order_relaxed)) {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 1500);
            out.cancelled = true;
            out.exitCode = 1;
            out.errorMessage = sysclean::i18n::Text(L"MSIX 卸载已取消");
            break;
        }
        if (timeoutMs > 0 && (GetTickCount64() - startMs) >= timeoutMs) {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 1500);
            out.timedOut = true;
            out.exitCode = 1;
            out.errorMessage = sysclean::i18n::Text(L"MSIX 系统包管理器执行超时（已超过 ") + std::to_wstring(timeoutMs / 1000) + sysclean::i18n::Text(L" 秒）");
            break;
        }
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    // Fail closed unless Remove-AppxPackage AND Get-AppxPackage verification both exited 0 without errors
    if (out.cancelled || out.timedOut || waitFailed || exitCodeReadFailed || out.exitCode != 0) {
        out.stillPresentAfter = true;
        if (out.errorMessage.empty()) {
            if (out.exitCode == 2) {
                out.errorMessage = sysclean::i18n::Text(L"Remove-AppxPackage 已运行，但 Get-AppxPackage 校验发现目标完整包仍存在于指定作用域中");
            } else {
                out.errorMessage = sysclean::i18n::Text(L"MSIX 系统包管理器卸载或 Get-AppxPackage 校验失败（退出码 ") + std::to_wstring(out.exitCode) + L"）";
            }
        }
    } else {
        out.stillPresentAfter = false;
    }
    return out;
}

