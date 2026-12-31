// ---------- Public API ----------

struct ParsedVersionTokens {
    std::vector<unsigned long long> nums;
    bool preRelease = false;
    bool valid = false;
};

ParsedVersionTokens ParseVersionTokens(std::wstring_view raw) {
    ParsedVersionTokens out;
    std::wstring t = Trim(raw);
    if (t.empty()) return out;
    if (StartsWithI(t, L"app-")) {
        t = t.substr(4);
    } else if ((t[0] == L'v' || t[0] == L'V') && t.size() > 1 && std::iswdigit(t[1])) {
        t = t.substr(1);
    }

    size_t i = 0;
    while (i < t.size()) {
        if (t[i] == L'-' || t[i] == L'+') {
            if (out.nums.empty()) return out; // Unparseable if no numeric component before '-' / '+'
            out.preRelease = (t[i] == L'-');
            break;
        }
        if (std::iswdigit(t[i])) {
            unsigned long long n = 0;
            while (i < t.size() && std::iswdigit(t[i])) {
                unsigned digit = static_cast<unsigned>(t[i] - L'0');
                if (n > (std::numeric_limits<unsigned long long>::max() - digit) / 10ULL) {
                    out.nums.clear();
                    out.valid = false;
                    return out;
                }
                n = n * 10ULL + digit;
                ++i;
            }
            out.nums.push_back(n);
        } else {
            ++i;
        }
    }
    out.valid = !out.nums.empty();
    return out;
}

bool HasParseableVersion(const std::wstring& version) {
    return ParseVersionTokens(version).valid;
}

std::wstring FormatExplicitRegistryPath(const std::wstring& regPath, bool isWow32) {
    std::wstring clean = Trim(regPath);
    if (clean.empty()) return {};
    HKEY root = nullptr;
    std::wstring sub;
    if (!ParseRegistryPath(clean, root, sub)) return clean;
    sub = TrimTrailingSlash(NormalizeSlashes(sub));
    while (!sub.empty() && sub.front() == L'\\') sub.erase(sub.begin());

    if (root == HKEY_LOCAL_MACHINE && isWow32) {
        std::wstring low = ToLower(sub);
        if (StartsWithI(low, L"software\\") && !StartsWithI(low, L"software\\wow6432node\\") &&
            low.find(L"\\wow6432node\\") == std::wstring::npos) {
            sub = L"SOFTWARE\\WOW6432Node\\" + sub.substr(9);
        }
    }

    std::wstring hivePrefix;
    if (root == HKEY_LOCAL_MACHINE) hivePrefix = L"HKLM\\";
    else if (root == HKEY_CURRENT_USER) hivePrefix = L"HKCU\\";
    else if (root == HKEY_CLASSES_ROOT) hivePrefix = L"HKCR\\";
    else if (root == HKEY_USERS) hivePrefix = L"HKU\\";
    else return clean;
    return hivePrefix + sub;
}

int CompareVersionStrings(const std::wstring& a, const std::wstring& b) {
    ParsedVersionTokens pa = ParseVersionTokens(a);
    ParsedVersionTokens pb = ParseVersionTokens(b);
    size_t n = std::max(pa.nums.size(), pb.nums.size());
    for (size_t i = 0; i < n; ++i) {
        unsigned long long x = i < pa.nums.size() ? pa.nums[i] : 0;
        unsigned long long y = i < pb.nums.size() ? pb.nums[i] : 0;
        if (x != y) return x > y ? 1 : -1;
    }
    if (pa.preRelease != pb.preRelease) return pa.preRelease ? -1 : 1;
    return 0;
}

bool IsSafeDedicatedAppDir(const std::wstring& path) {
    std::wstring clean = TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(path))));
    if (clean.empty() || !IsFixedLocalPath(clean)) return false;
    // Reject traversal segments before canonicalization
    if (clean.find(L"\\..\\") != std::wstring::npos || EndsWithI(clean, L"\\..")) return false;
    DWORD fullLen = GetFullPathNameW(clean.c_str(), 0, nullptr, nullptr);
    if (fullLen > 0 && fullLen < 32768) {
        std::wstring full(fullLen, L'\0');
        DWORD written = GetFullPathNameW(clean.c_str(), fullLen, full.data(), nullptr);
        if (written > 0 && written < fullLen) {
            full.resize(written);
            clean = TrimTrailingSlash(NormalizeSlashes(full));
        }
    }

    std::wstring reparseAt;
    if (HasReparsePointOnSelfOrAncestor(clean, reparseAt)) return false;

    // Must not be a drive root (e.g. "C:") or shallow top-level dir like "C:\Users"
    std::wstring canon = CanonicalKey(clean);
    if (canon.size() <= 3) return false;

    std::wstring winDir = GetWindowsDir();
    if (!winDir.empty()) {
        std::wstring winCanon = CanonicalKey(winDir);
        if (canon == winCanon || StartsWithI(canon, winCanon + L"\\")) return false;
    }

    std::wstring sysRoot = GetSystemDriveRoot();
    std::wstring pf = GetEnvVar(L"ProgramFiles");
    std::wstring pf86 = GetEnvVar(L"ProgramFiles(x86)");
    std::wstring pd = GetKnownFolder(FOLDERID_ProgramData);
    std::wstring userProf = GetEnvVar(L"USERPROFILE");
    std::wstring usersRoot = userProf.empty() ? JoinPath(sysRoot, L"Users") : GetParentDir(userProf);
    std::wstring localApp = GetKnownFolder(FOLDERID_LocalAppData);
    std::wstring roaming = GetKnownFolder(FOLDERID_RoamingAppData);
    std::wstring npmRoot = roaming.empty() ? L"" : JoinPath(roaming, L"npm");
    std::wstring nodeMods = npmRoot.empty() ? L"" : JoinPath(npmRoot, L"node_modules");

    std::vector<std::wstring> forbidden = {
        JoinPath(sysRoot, L"Users"),
        usersRoot,
        usersRoot.empty() ? L"" : JoinPath(usersRoot, L"Public"),
        usersRoot.empty() ? L"" : JoinPath(usersRoot, L"Default"),
        pf,
        pf86,
        pf.empty() ? L"" : JoinPath(pf, L"Common Files"),
        pf86.empty() ? L"" : JoinPath(pf86, L"Common Files"),
        pf.empty() ? L"" : JoinPath(pf, L"WindowsApps"),
        pd,
        pd.empty() ? L"" : JoinPath(pd, L"Microsoft"),
        pd.empty() ? L"" : JoinPath(pd, L"Package Cache"),
        userProf,
        GetKnownFolder(FOLDERID_Desktop),
        GetKnownFolder(FOLDERID_Documents),
        GetKnownFolder(FOLDERID_Downloads),
        GetKnownFolder(FOLDERID_Pictures),
        GetKnownFolder(FOLDERID_Videos),
        GetKnownFolder(FOLDERID_Music),
        GetEnvVar(L"OneDrive"),
        userProf.empty() ? L"" : JoinPath(userProf, L"AppData"),
        localApp,
        localApp.empty() ? L"" : JoinPath(localApp, L"Microsoft"),
        localApp.empty() ? L"" : JoinPath(localApp, L"Package Cache"),
        localApp.empty() ? L"" : JoinPath(localApp, L"Programs"),
        localApp.empty() ? L"" : JoinPath(localApp, L"Packages"),
        roaming,
        roaming.empty() ? L"" : JoinPath(roaming, L"Microsoft"),
        npmRoot,
        nodeMods,
        userProf.empty() ? L"" : JoinPath(userProf, L".codex"),
        userProf.empty() ? L"" : JoinPath(userProf, L".codex\\.sandbox-bin")
    };
    if (PathEqualsAny(canon, forbidden)) return false;

    // Also reject direct @scope container under npm\node_modules (must point to @scope\pkg)
    if (!nodeMods.empty()) {
        std::wstring nmCanon = CanonicalKey(nodeMods) + L"\\";
        if (StartsWithI(canon, nmCanon)) {
            std::wstring rel = canon.substr(nmCanon.size());
            if (!rel.empty() && rel[0] == L'@' && rel.find(L'\\') == std::wstring::npos) {
                return false;
            }
        }
    }

    // Require at least 2 path segments below drive root (e.g. C:\Vendor\App)
    size_t slashes = 0;
    for (wchar_t c : canon) {
        if (c == L'\\') ++slashes;
    }
    if (slashes < 2) return false;

    return true;
}

AppInventoryReport ScanAllInstalledApps(std::atomic<bool>& cancelFlag) {
    auto t0 = std::chrono::steady_clock::now();
    AppInventoryReport report;
    std::unordered_set<std::wstring> claimedLocations;

    CollectWin32AppsFromHive(HKEY_LOCAL_MACHINE, true, false, cancelFlag, claimedLocations, report.apps);
    if (!cancelFlag.load()) CollectWin32AppsFromHive(HKEY_LOCAL_MACHINE, true, true, cancelFlag, claimedLocations, report.apps);
    if (!cancelFlag.load()) CollectWin32AppsFromHive(HKEY_CURRENT_USER, false, false, cancelFlag, claimedLocations, report.apps);
    if (!cancelFlag.load()) {
        CollectWin32AppsFromHive(HKEY_CURRENT_USER, false, true, cancelFlag, claimedLocations, report.apps,
                                 L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall");
    }

    // Mirror registry entry deduplication across Win32/MSI entries
    {
        std::unordered_map<std::wstring, size_t> sigToIdx;
        std::vector<InstalledAppInfo> deduped;
        deduped.reserve(report.apps.size());
        for (auto& a : report.apps) {
            if (a.source == AppSourceKind::Win32Msi) {
                std::wstring locKey = a.installLocation.empty() ? ToLower(a.packageId) : CanonicalKey(a.installLocation);
                std::wstring sig = ToLower(a.displayName) + L"|" + ToLower(a.displayVersion) + L"|" +
                                   locKey + L"|" + ToLower(a.uninstallCommand);
                auto it = sigToIdx.find(sig);
                if (it != sigToIdx.end()) {
                    auto& existing = deduped[it->second];
                    std::wstring expReg = FormatExplicitRegistryPath(a.regPath, a.isWow32);
                    std::wstring expExisting = FormatExplicitRegistryPath(existing.regPath, existing.isWow32);
                    if (!expReg.empty() && !EqualsI(expReg, expExisting)) {
                        bool already = false;
                        for (const auto& er : existing.extraRegPaths) {
                            if (EqualsI(er, expReg)) { already = true; break; }
                        }
                        if (!already) existing.extraRegPaths.push_back(expReg);
                    }
                    continue;
                }
                sigToIdx[sig] = deduped.size();
            }
            deduped.push_back(std::move(a));
        }
        report.apps = std::move(deduped);
    }

    if (!cancelFlag.load()) DiscoverSiblingOrphanVersions(claimedLocations, cancelFlag, report.apps);
    if (!cancelFlag.load()) CollectMsixApps(cancelFlag, report.apps);
    if (!cancelFlag.load()) CollectNpmAndCodexCli(cancelFlag, report.apps);

    // Compute strict per-product family keys and sibling version counts
    std::unordered_map<std::wstring, size_t> familyCounts;
    std::unordered_map<std::wstring, uint64_t> familyBytes;
    std::unordered_map<std::wstring, std::wstring> familyTitle;
    for (auto& app : report.apps) {
        app.familyKey = ComputeAppFamilyKey(app);
        ++familyCounts[app.familyKey];
        familyBytes[app.familyKey] += app.estimatedBytes;
        if (app.source != AppSourceKind::OrphanVersion || app.packageId == L"codex-command-runner") {
            auto& t = familyTitle[app.familyKey];
            if (app.displayName.size() > t.size()) t = app.displayName;
        }
    }
    for (auto& app : report.apps) {
        app.siblingVersionCount = familyCounts[app.familyKey];
        auto it = familyTitle.find(app.familyKey);
        std::wstring base = (it != familyTitle.end()) ? it->second : app.displayName;
        app.groupDisplayName = (app.source == AppSourceKind::Win32Msi || app.source == AppSourceKind::OrphanVersion)
                                   && app.packageId != L"codex-command-runner"
                                   ? ComputeGroupTitle(base) : base;
    }
    for (const auto& kv : familyCounts) {
        if (kv.second >= 2) ++report.multiVersionAppCount;
    }

    std::sort(report.apps.begin(), report.apps.end(), [&](const InstalledAppInfo& a, const InstalledAppInfo& b) {
        bool am = a.siblingVersionCount >= 2;
        bool bm = b.siblingVersionCount >= 2;
        if (am != bm) return am > bm;
        if (a.familyKey != b.familyKey) {
            uint64_t fa = familyBytes[a.familyKey], fb = familyBytes[b.familyKey];
            if (fa != fb) return fa > fb;
            return a.familyKey < b.familyKey;
        }
        int c = CompareVersionStrings(a.displayVersion, b.displayVersion);
        if (c != 0) return c > 0;
        bool ao = a.source == AppSourceKind::OrphanVersion;
        bool bo = b.source == AppSourceKind::OrphanVersion;
        if (ao != bo) return bo;
        return a.uniqueId < b.uniqueId;
    });

    report.durationSeconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return report;
}

