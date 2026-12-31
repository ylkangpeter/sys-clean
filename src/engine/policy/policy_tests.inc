// -----------------------------------------------------------------------------
// Isolated regression test suite (no real settings writes)
// -----------------------------------------------------------------------------

namespace {

struct TestMountPointBuffer {
    DWORD ReparseTag;
    WORD ReparseDataLength;
    WORD Reserved;
    WORD SubstituteNameOffset;
    WORD SubstituteNameLength;
    WORD PrintNameOffset;
    WORD PrintNameLength;
    WCHAR PathBuffer[1];
};

bool WriteTestFileWithAge(const std::wstring& path, const std::string& content, int64_t ageSeconds) {
    std::wstring lp = ToLongPath(path);
    HANDLE h = CreateFileW(lp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL ok = content.empty()
                  ? TRUE
                  : WriteFile(h, content.data(), static_cast<DWORD>(content.size()), &written, nullptr);
    if (ok && ageSeconds > 0) {
        FILETIME ftNow = {};
        GetSystemTimeAsFileTime(&ftNow);
        ULARGE_INTEGER uli = {};
        uli.LowPart = ftNow.dwLowDateTime;
        uli.HighPart = ftNow.dwHighDateTime;
        uint64_t delta100ns = static_cast<uint64_t>(ageSeconds) * 10000000ULL;
        if (uli.QuadPart > delta100ns) uli.QuadPart -= delta100ns;
        FILETIME ftOld = {};
        ftOld.dwLowDateTime = uli.LowPart;
        ftOld.dwHighDateTime = uli.HighPart;
        SetFileTime(h, &ftOld, &ftOld, &ftOld);
    }
    CloseHandle(h);
    return ok != FALSE && written == content.size();
}

bool ReadAllBytesRaw(const std::wstring& path, std::string& out) {
    out.clear();
    HANDLE h = CreateFileW(ToLongPath(path).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz = {};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || sz.QuadPart > 1024 * 1024) {
        CloseHandle(h);
        return false;
    }
    out.resize(static_cast<size_t>(sz.QuadPart));
    DWORD read = 0;
    BOOL ok = out.empty() ? TRUE : ReadFile(h, out.data(), static_cast<DWORD>(out.size()), &read, nullptr);
    CloseHandle(h);
    return ok != FALSE && read == out.size();
}

bool CreateTestJunction(const std::wstring& linkDir, const std::wstring& targetDir) {
    std::wstring lpLink = ToLongPath(linkDir);
    if (!CreateDirectoryW(lpLink.c_str(), nullptr) && !IsDirectoryRaw(linkDir)) {
        return false;
    }
    HANDLE h = CreateFileW(
        lpLink.c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        RemoveDirectoryW(lpLink.c_str());
        return false;
    }

    std::wstring print = TrimTrailingSlash(NormalizeSlashes(targetDir));
    std::wstring subst = L"\\??\\" + print;
    const WORD substBytes = static_cast<WORD>(subst.size() * sizeof(wchar_t));
    const WORD printBytes = static_cast<WORD>(print.size() * sizeof(wchar_t));
    const WORD printOffset = static_cast<WORD>(substBytes + sizeof(wchar_t));
    const WORD dataLen = static_cast<WORD>(8 + printOffset + printBytes + sizeof(wchar_t));
    const DWORD totalLen = static_cast<DWORD>(8 + dataLen);

    std::vector<BYTE> buf(totalLen, 0);
    auto* rb = reinterpret_cast<TestMountPointBuffer*>(buf.data());
    rb->ReparseTag = IO_REPARSE_TAG_MOUNT_POINT;
    rb->ReparseDataLength = dataLen;
    rb->Reserved = 0;
    rb->SubstituteNameOffset = 0;
    rb->SubstituteNameLength = substBytes;
    rb->PrintNameOffset = printOffset;
    rb->PrintNameLength = printBytes;
    const DWORD pathOffset = static_cast<DWORD>(offsetof(TestMountPointBuffer, PathBuffer));
    std::memcpy(buf.data() + pathOffset, subst.c_str(), substBytes);
    std::memcpy(buf.data() + pathOffset + printOffset, print.c_str(), printBytes);

    DWORD retBytes = 0;
    BOOL ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, buf.data(), totalLen, nullptr, 0, &retBytes, nullptr);
    CloseHandle(h);
    if (!ok) {
        RemoveDirectoryW(lpLink.c_str());
        return false;
    }
    return true;
}

size_t CountTmpFilesInDir(const std::wstring& dir) {
    size_t count = 0;
    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileW(JoinPath(ToLongPath(dir), L"*.tmp").c_str(), &wfd));
    if (!fg.valid()) return 0;
    do {
        if (!(wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) ++count;
    } while (FindNextFileW(fg, &wfd));
    return count;
}

bool ContainsItemPath(const std::vector<CleanItem>& items, const std::wstring& path) {
    NormalizedPath targetNp = ParseAndNormalizePath(path, L"", false, true);
    std::wstring targetKey = !targetNp.key.empty() ? targetNp.key : FoldLowerInvariant(TrimTrailingSlash(NormalizeSlashes(path)));
    for (const auto& it : items) {
        NormalizedPath itNp = ParseAndNormalizePath(it.path, L"", false, true);
        std::wstring itKey = !itNp.key.empty() ? itNp.key : FoldLowerInvariant(TrimTrailingSlash(NormalizeSlashes(it.path)));
        if (itKey == targetKey) return true;
    }
    return false;
}

} // namespace

bool WithSyntheticPolicyForTest(const std::wstring& privateFixtureFile, const std::function<bool()>& test) {
    if(privateFixtureFile.empty() || !test)return false;
    ScopedStorageOverride fixture(privateFixtureFile);
    return test();
}

bool TestPolicy(std::string& error) {
    error.clear();
    auto Fail = [&](const std::string& msg) -> bool {
        error = "[TestPolicy] " + msg;
        return false;
    };

    GUID guid = {};
    wchar_t guidBuf[40] = {};
    if (FAILED(CoCreateGuid(&guid)) || !StringFromGUID2(guid, guidBuf, 40)) {
        return Fail("Cannot generate sandbox GUID");
    }

    std::wstring tempRoot = GetEnvVar(L"TEMP");
    if (tempRoot.empty() || !IsFixedLocalPath(tempRoot)) {
        return Fail("TEMP is missing or not a fixed local path");
    }

    std::wstring sandbox = JoinPath(tempRoot, L"SysClean_PolicyTest_" + std::wstring(guidBuf));
    if (!CreateDirectoryW(ToLongPath(sandbox).c_str(), nullptr)) {
        return Fail("Failed to create isolated sandbox directory");
    }

    struct SandboxGuard {
        std::wstring root;
        std::vector<std::wstring> junctions;
        ~SandboxGuard() {
            for (auto it = junctions.rbegin(); it != junctions.rend(); ++it) {
                RemoveDirectoryW(ToLongPath(*it).c_str());
            }
            if (!root.empty() && IsDirectoryRaw(root)) {
                std::atomic<bool> c{false};
                DeleteStats ds;
                DeleteDirectoryContentsFast(root, c, ds, true);
            }
        }
    } guard{sandbox, {}};

    std::wstring storeDir = JoinPath(sandbox, L"store");
    std::wstring storeFile = JoinPath(storeDir, L"policy.json");
    std::wstring previewRoot = JoinPath(sandbox, L"preview_root");
    std::wstring previewSub = JoinPath(previewRoot, L"sub");
    std::wstring outsideDir = JoinPath(sandbox, L"outside");
    std::wstring extCleanDir = JoinPath(sandbox, L"ext_clean");
    std::wstring extDirtyDir = JoinPath(sandbox, L"ext_dirty");
    std::wstring extDirtyNested = JoinPath(extDirtyDir, L"nested");
    std::wstring extJuncHost = JoinPath(sandbox, L"ext_junc_host");

    for (const auto& d : {storeDir, previewRoot, previewSub, outsideDir, extCleanDir, extDirtyDir, extDirtyNested, extJuncHost}) {
        if (!CreateDirectoryW(ToLongPath(d).c_str(), nullptr)) {
            return Fail("Failed to create fixture subdirectory");
        }
    }

    ScopedStorageOverride storageGuard(storeFile);
    std::wstring err;

    // 1. Missing policy file loads cleanly as empty
    {
        ProtectionPolicy p;
        p.entries.push_back({ProtectKind::Extension, L".tmp", L"", true});
        if (!p.Load(err) || !p.entries.empty() || !p.rules.empty()) {
            return Fail("Missing policy file should load as empty valid policy");
        }
    }

    // 2. Roundtrip Save/Load (UTF-8 Chinese, Windows + WSL + Extension + CustomRule)
    std::wstring protectedFile = JoinPath(previewRoot, L"protected_old.tmp");
    std::wstring protectedDir = JoinPath(sandbox, L"机密目录");
    CreateDirectoryW(ToLongPath(protectedDir).c_str(), nullptr);

    {
        ProtectionPolicy p;
        p.entries.push_back({ProtectKind::File, protectedFile, L"", true});
        p.entries.push_back({ProtectKind::Directory, protectedDir, L"", true});
        p.entries.push_back({ProtectKind::File, L"/home/Alice/Key.pem", L"Ubuntu", true});
        p.entries.push_back({ProtectKind::Extension, L"kdbx", L"", true});
        p.entries.push_back({ProtectKind::Extension, L".db", L"Ubuntu", false});

        CustomRule r;
        r.name = L"清理旧日志";
        r.root = previewRoot;
        r.include = L"*.log;*.tmp";
        r.exclude = L"keep_*";
        r.days = 7;
        r.minBytes = 100;
        r.recursive = true;
        r.enabled = true;
        p.rules.push_back(r);

        if (!p.Save(err)) {
            return Fail("Save failed: " + WideToUtf8(err));
        }
        if (CountTmpFilesInDir(storeDir) != 0) {
            return Fail("Atomic save left temporary .tmp file behind");
        }

        std::string rawJson;
        if (!ReadAllBytesRaw(storeFile, rawJson) ||
            rawJson.find("\"version\": 1") == std::string::npos ||
            rawJson.find(WideToUtf8(L"清理旧日志")) == std::string::npos) {
            return Fail("Saved policy JSON missing version or UTF-8 content");
        }

        ProtectionPolicy loaded;
        if (!loaded.Load(err)) {
            return Fail("Load roundtrip failed: " + WideToUtf8(err));
        }
        if (loaded.entries.size() != 5 || loaded.rules.size() != 1) {
            return Fail("Roundtrip entry/rule count mismatch");
        }
        if (loaded.entries[2].path != L"/home/Alice/Key.pem" ||
            loaded.entries[2].distro != L"Ubuntu" ||
            loaded.entries[4].enabled != false ||
            loaded.rules[0].name != L"清理旧日志" ||
            loaded.rules[0].days != 7 ||
            loaded.rules[0].minBytes != 100) {
            return Fail("Roundtrip field mismatch");
        }
    }

    // 3. Fail-closed validation on corrupted Load & invalid Save (without overwriting valid file)
    {
        ProtectionPolicy badSave;
        CustomRule badRule;
        badRule.name = L"Bad";
        badRule.root = L"C:\\";
        badRule.include = L"*.log";
        badSave.rules.push_back(badRule);
        if (badSave.Save(err)) {
            return Fail("Save accepted disallowed drive root rule");
        }

        ProtectionPolicy badEntry;
        badEntry.entries.push_back({ProtectKind::File, L"/home/u/no_distro.txt", L"", true});
        if (badEntry.Save(err)) {
            return Fail("Save accepted bare POSIX path without distro");
        }

        // Valid saved file must still load cleanly after rejected saves
        ProtectionPolicy intact;
        if (!intact.Load(err) || intact.rules.size() != 1) {
            return Fail("Failed Save corrupted existing valid policy file");
        }

        std::string origBytes;
        ReadAllBytesRaw(storeFile, origBytes);

        const std::vector<std::string> badPayloads = {
            "",
            "{bad",
            "{\"version\": 1, \"entries\": [], \"rules\": []} trailing",
            "{\"version\": 99, \"entries\": [], \"rules\": []}",
            "{\"entries\": [], \"rules\": []}",
            "{\"version\": 1, \"entries\": [], \"rules\": [], \"extra\": 1}",
            "{\"version\": 1, \"entries\": [{\"kind\": \"bogus\", \"path\": \"a\", \"distro\": \"\", \"enabled\": true}], \"rules\": []}",
            "{\"version\": 1, \"entries\": [{\"kind\": \"extension\", \"path\": \"a/b\", \"distro\": \"\", \"enabled\": true}], \"rules\": []}",
            std::string("\xFF\xFE\x00\x00", 4)
        };
        for (const auto& payload : badPayloads) {
            if (!WriteTestFileWithAge(storeFile, payload, 0)) {
                return Fail("Failed to write corrupted payload fixture");
            }
            ProtectionPolicy p = intact;
            if (p.Load(err) || p.rules.size() != 1) {
                return Fail("Corrupted policy payload did not fail closed or mutated existing state");
            }
        }
        WriteTestFileWithAge(storeFile, origBytes, 0);

        // Directory in place of policy file fails closed
        std::wstring dirStoreFile = JoinPath(sandbox, L"dir_as_file");
        CreateDirectoryW(ToLongPath(dirStoreFile).c_str(), nullptr);
        ScopedStorageOverride dirGuard(dirStoreFile);
        ProtectionPolicy dp;
        if (dp.Load(err) || dp.Save(err)) {
            return Fail("Directory as policy file did not fail closed");
        }
    }

    // 4. Built-in SysClean data protection (read-only checks)
    {
        std::wstring localAppData = GetKnownFolder(FOLDERID_LocalAppData);
        if (localAppData.empty()) localAppData = GetEnvVar(L"LOCALAPPDATA");
        if (!localAppData.empty()) {
            std::wstring scDir = JoinPath(localAppData, L"SysClean");
            ProtectionPolicy empty;
            if (!empty.Blocks(scDir, false) ||
                !empty.Blocks(JoinPath(scDir, L"policy.json"), false) ||
                !empty.Blocks(scDir, true) ||
                !empty.Blocks(localAppData, true)) {
                return Fail("SysClean data directory or ancestor tree was not protected");
            }
            CustomRule scRule;
            scRule.name = L"SC";
            scRule.root = scDir;
            scRule.include = L"*";
            if (empty.ValidateRule(scRule, err)) {
                return Fail("ValidateRule allowed SysClean data directory");
            }
            scRule.root = localAppData;
            if (empty.ValidateRule(scRule, err)) {
                return Fail("ValidateRule allowed parent of SysClean data directory");
            }
        }
    }

    // 5. Windows Blocks semantics: case-insensitive, normalization, ancestor tree, boundary, fail-closed
    {
        ProtectionPolicy p;
        p.entries.push_back({ProtectKind::File, protectedFile, L"", true});
        p.entries.push_back({ProtectKind::Directory, protectedDir, L"", true});
        p.entries.push_back({ProtectKind::Directory, JoinPath(sandbox, L"disabled_dir"), L"", false});

        std::wstring upperSlashes = protectedFile;
        std::replace(upperSlashes.begin(), upperSlashes.end(), L'\\', L'/');
        std::transform(upperSlashes.begin(), upperSlashes.end(), upperSlashes.begin(),
                       [](wchar_t c) { return static_cast<wchar_t>(towupper(c)); });

        if (!p.Blocks(upperSlashes, false)) return Fail("Case-insensitive forward-slash Windows file not blocked");
        if (!p.Blocks(L"\\\\?\\" + protectedFile, false)) return Fail("Extended-length Windows path not blocked");
        if (!p.Blocks(protectedFile + L".", false)) return Fail("Trailing-dot Windows path not blocked");
        if (!p.Blocks(JoinPath(previewRoot, L"sub\\..\\protected_old.tmp"), false)) return Fail("Dot-dot Windows path not blocked");
        if (p.Blocks(previewRoot, false)) return Fail("Ancestor dir without tree=true should not be blocked");
        if (!p.Blocks(previewRoot, true)) return Fail("Ancestor dir with tree=true containing protected file was not blocked");
        if (!p.Blocks(JoinPath(protectedDir, L"child.txt"), false)) return Fail("Descendant of protected dir not blocked");
        if (p.Blocks(protectedDir + L"2\\other.txt", false)) return Fail("Prefix collision falsely blocked sibling directory");
        if (p.Blocks(JoinPath(sandbox, L"disabled_dir\\a.txt"), false)) return Fail("Disabled entry should not block");
        if (!p.Blocks(L"", false)) return Fail("Empty path did not fail closed");
        if (!p.Blocks(protectedFile + L":ads", false)) return Fail("ADS path did not fail closed");
        if (!p.Blocks(L"/home/alice/no_distro", false, L"")) return Fail("Bare POSIX path without distro did not fail closed");
    }

    // 6. WSL Blocks semantics: case-sensitive path, distro-qualified, conservative extension tree
    {
        ProtectionPolicy p;
        p.entries.push_back({ProtectKind::File, L"/home/Alice/Key.pem", L"Ubuntu", true});
        p.entries.push_back({ProtectKind::Directory, L"/srv/Data", L"Debian", true});
        p.entries.push_back({ProtectKind::Extension, L".db", L"Ubuntu", true});

        if (!p.Blocks(L"/home/Alice/Key.pem", false, L"Ubuntu")) return Fail("WSL exact match not blocked");
        if (!p.Blocks(L"/home/Alice/Key.pem", false, L"ubuntu")) return Fail("WSL distro case-insensitive match failed");
        if (!p.Blocks(L"\\\\wsl$\\Ubuntu\\home\\Alice\\Key.pem", false)) return Fail("WSL $ UNC path not blocked");
        if (!p.Blocks(L"\\\\wsl.localhost\\Ubuntu\\home\\Alice\\Key.pem", false)) return Fail("WSL localhost UNC path not blocked");
        if (p.Blocks(L"/home/alice/Key.pem", false, L"Ubuntu")) return Fail("WSL POSIX path should be case-sensitive");
        if (p.Blocks(L"/home/Alice/key.pem", false, L"Ubuntu")) return Fail("WSL POSIX filename should be case-sensitive");
        if (p.Blocks(L"/home/Alice/Key.pem", false, L"Debian")) return Fail("WSL other distro should not be blocked");
        if (p.Blocks(L"/home/Alice", false, L"Ubuntu")) return Fail("WSL ancestor without tree=true should not be blocked");
        if (!p.Blocks(L"/home/Alice", true, L"Ubuntu")) return Fail("WSL ancestor with tree=true not blocked");
        if (!p.Blocks(L"/srv/Data/sub/file", false, L"Debian")) return Fail("WSL protected dir descendant not blocked");
        if (!p.Blocks(L"/tmp/anydir", true, L"Ubuntu")) return Fail("WSL tree with applicable distro extension rule not conservatively blocked");
        if (p.Blocks(L"/tmp/anydir", true, L"Debian")) return Fail("WSL tree should not be blocked by another distro's extension rule");

        p.entries.push_back({ProtectKind::Extension, L".kdbx", L"", true});
        if (!p.Blocks(L"/tmp/anydir", true, L"Debian")) return Fail("WSL tree not conservatively blocked by global extension rule");
        if (!p.Blocks(L"/home/u/vault.kdbx", false, L"Debian")) return Fail("WSL file matching global extension not blocked");
    }

    // 7. Windows Extension traversal + junction fail-closed
    {
        std::wstring cleanTmp = JoinPath(extCleanDir, L"a.tmp");
        std::wstring dirtySecret = JoinPath(extDirtyNested, L"secret.kdbx");
        WriteTestFileWithAge(cleanTmp, "ok", 0);
        WriteTestFileWithAge(dirtySecret, "secret", 0);

        ProtectionPolicy p;
        p.entries.push_back({ProtectKind::Extension, L".kdbx", L"", true});

        if (p.Blocks(extCleanDir, true)) return Fail("Clean Windows dir falsely blocked by extension rule");
        if (p.Blocks(extDirtyDir, false)) return Fail("Windows dir without tree=true should not be blocked by descendant extension");
        if (!p.Blocks(extDirtyDir, true)) return Fail("Windows dir with nested protected extension not blocked");
        if (!p.Blocks(dirtySecret, false)) return Fail("Windows file with protected extension not blocked");

        std::wstring extJunc = JoinPath(extJuncHost, L"junc_link");
        if (CreateTestJunction(extJunc, extCleanDir)) {
            guard.junctions.push_back(extJunc);
            if (!p.Blocks(extJunc, true)) return Fail("Junction root did not fail closed on extension check");
            if (!p.Blocks(extJuncHost, true)) return Fail("Tree containing junction did not fail closed on extension check");
        }
    }

    // 8. ValidateRule disallow matrix
    {
        ProtectionPolicy p;
        auto checkDisallowed = [&](const std::wstring& name, const std::wstring& root,
                                   const std::wstring& inc, int days) -> bool {
            CustomRule r{name, root, inc, L"", days, 0, true, true};
            return !p.ValidateRule(r, err);
        };

        if (!checkDisallowed(L"R", L"C:\\", L"*", 1)) return Fail("Drive root allowed");
        if (!checkDisallowed(L"R", GetWindowsDir(), L"*", 1)) return Fail("Windows root allowed");
        if (!checkDisallowed(L"R", JoinPath(GetWindowsDir(), L"System32"), L"*", 1)) return Fail("System32 allowed");
        if (!checkDisallowed(L"R", L"\\\\server\\share\\dir", L"*", 1)) return Fail("UNC root allowed");
        if (!checkDisallowed(L"R", L"\\\\wsl$\\Ubuntu\\tmp", L"*", 1)) return Fail("WSL root allowed");
        if (!checkDisallowed(L"R", L"relative\\dir", L"*", 1)) return Fail("Relative root allowed");
        if (!checkDisallowed(L"R", JoinPath(previewRoot, L"..\\outside"), L"*", 1)) return Fail("Dot-dot root allowed");
        if (!checkDisallowed(L"", previewRoot, L"*", 1)) return Fail("Empty rule name allowed");
        if (!checkDisallowed(L"R", previewRoot, L"", 1)) return Fail("Empty include allowed");
        if (!checkDisallowed(L"R", previewRoot, L"sub/*.log", 1)) return Fail("Include with slash allowed");
        if (!checkDisallowed(L"R", previewRoot, L"*.log", -1)) return Fail("Negative days allowed");
        if (!checkDisallowed(L"R", previewRoot, L"*.log", kMaxRuleDays + 1)) return Fail("Excessive days allowed");

        std::wstring profile = GetKnownFolder(FOLDERID_Profile);
        if (!profile.empty() && !checkDisallowed(L"R", profile, L"*", 1)) return Fail("User profile root allowed");
        std::wstring docs = GetKnownFolder(FOLDERID_Documents);
        if (!docs.empty() && !checkDisallowed(L"R", docs, L"*", 1)) return Fail("Documents library root allowed");
        std::wstring dls = GetKnownFolder(FOLDERID_Downloads);
        if (!dls.empty() && !checkDisallowed(L"R", dls, L"*", 1)) return Fail("Downloads library root allowed");
    }

    // 9. Preview matching, age/size/include/exclude/recursive/protection/unselected/reparse/cancel
    {
        const int64_t tenDays = 10LL * 86400LL;
        std::string big(1024, 'L');
        std::string small(10, 's');

        std::wstring fOldBig = JoinPath(previewRoot, L"old_big.log");
        std::wstring fOldSmall = JoinPath(previewRoot, L"old_small.log");
        std::wstring fNewBig = JoinPath(previewRoot, L"new_big.log");
        std::wstring fKeep = JoinPath(previewRoot, L"keep_old.log");
        std::wstring fTxt = JoinPath(previewRoot, L"old_big.txt");
        std::wstring fDeep = JoinPath(previewSub, L"deep_old.tmp");
        std::wstring fOutside = JoinPath(outsideDir, L"outside_old.log");

        if (!WriteTestFileWithAge(fOldBig, big, tenDays) ||
            !WriteTestFileWithAge(fOldSmall, small, tenDays) ||
            !WriteTestFileWithAge(fNewBig, big, 0) ||
            !WriteTestFileWithAge(fKeep, big, tenDays) ||
            !WriteTestFileWithAge(fTxt, big, tenDays) ||
            !WriteTestFileWithAge(protectedFile, big, tenDays) ||
            !WriteTestFileWithAge(fDeep, big, tenDays) ||
            !WriteTestFileWithAge(fOutside, big, tenDays)) {
            return Fail("Failed to create preview fixture files");
        }

        std::wstring previewJunc = JoinPath(previewRoot, L"junc_out");
        bool hasJunc = CreateTestJunction(previewJunc, outsideDir);
        if (hasJunc) {
            guard.junctions.push_back(previewJunc);
        }

        ProtectionPolicy p;
        p.entries.push_back({ProtectKind::File, protectedFile, L"", true});

        CustomRule r;
        r.name = L"Logs";
        r.root = previewRoot;
        r.include = L"*.log;*.tmp";
        r.exclude = L"keep_*";
        r.days = 7;
        r.minBytes = 100;
        r.recursive = true;
        r.enabled = true;

        std::atomic<bool> cancel{false};
        auto items = p.Preview(r, cancel, err);
        if (!err.empty()) return Fail("Preview failed unexpectedly: " + WideToUtf8(err));
        if (items.size() != 2 || !ContainsItemPath(items, fOldBig) || !ContainsItemPath(items, fDeep)) {
            return Fail("Preview recursive match set mismatch");
        }
        if (ContainsItemPath(items, protectedFile) || ContainsItemPath(items, fOutside)) {
            return Fail("Preview leaked protected file or traversed junction");
        }
        for (const auto& it : items) {
            if (it.selected || it.actionKind != ItemActionKind::RemoveFile) {
                return Fail("Preview items must default unselected and be RemoveFile");
            }
        }

        // Non-recursive
        r.recursive = false;
        auto flatItems = p.Preview(r, cancel, err);
        if (flatItems.size() != 1 || !ContainsItemPath(flatItems, fOldBig)) {
            return Fail("Preview non-recursive match set mismatch");
        }

        // Direct junction root rejected
        if (hasJunc) {
            CustomRule jRule = r;
            jRule.root = previewJunc;
            if (p.ValidateRule(jRule, err) || !p.Preview(jRule, cancel, err).empty()) {
                return Fail("Preview/ValidateRule allowed junction root");
            }
        }

        // Cancel respected
        std::atomic<bool> cancelTrue{true};
        auto cancelled = p.Preview(r, cancelTrue, err);
        if (!cancelled.empty()) return Fail("Preview ignored pre-set cancel flag");
    }

    return true;
}

