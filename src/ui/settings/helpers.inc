constexpr uint64_t kMaxPreviewAgeSeconds = 600; // 10 minutes
constexpr int kMaxRuleDays = 36500;

struct ScopedFlag {
    bool& flag;
    bool prev;
    explicit ScopedFlag(bool& f) : flag(f), prev(f) { flag = true; }
    ~ScopedFlag() { flag = prev; }
    ScopedFlag(const ScopedFlag&) = delete;
    ScopedFlag& operator=(const ScopedFlag&) = delete;
};

// Control IDs
enum CtrlId : int {
    kBtnTabProtect = 1001,
    kBtnTabRules,
    kLblModeHint,

    // Protection view
    kLblSearch = 1101,
    kEdtSearch,
    kLblProtectCount,
    kBtnProtectNew,
    kBtnProtectToggle,
    kBtnProtectDelete,
    kListProtect,
    kLblProtectEditorTitle,
    kLblKind,
    kCmbKind,
    kLblDistro,
    kEdtDistro,
    kChkProtectEnabled,
    kLblPath,
    kEdtPath,
    kBtnBrowseFile,
    kBtnBrowseDir,
    kLblProtectTip,
    kBtnProtectSave,
    kBtnProtectCancel,
    kLblProtectMsg,

    // Rules view
    kLblRuleCount = 1201,
    kBtnRuleNew,
    kBtnRuleDup,
    kBtnRuleToggle,
    kBtnRuleDelete,
    kBtnRuleReload,
    kListRules,
    kLblRuleName,
    kEdtRuleName,
    kLblRuleRoot,
    kEdtRuleRoot,
    kBtnRuleBrowse,
    kLblRuleInc,
    kEdtRuleInc,
    kLblRuleExc,
    kEdtRuleExc,
    kLblRuleDays,
    kEdtRuleDays,
    kLblRuleMin,
    kEdtRuleMin,
    kChkRuleRecursive,
    kChkRuleEnabled,
    kLblRuleHint,
    kBtnRulePreview,
    kBtnRuleCancel,
    kBtnRuleSave,
    kLblPreviewSummary,
    kBtnPrevClear,
    kBtnPrevExec,
    kListPreview,
    kBtnRuleBack,
    kLblRuleSteps,
    kBtnRuleConditions,
    kLblRuleConditionsSummary,

    // Footer
    kLblStatus = 1301,
    kBtnClose
};

// ---------------------------------------------------------------------------
// Pure model & validation helpers (shared by UI and TestSettingsUI)
// ---------------------------------------------------------------------------

bool HasControlChars(std::wstring_view s) {
    for (wchar_t ch : s) {
        if (ch < 32) return true;
    }
    return false;
}

bool ContainsAny(std::wstring_view s, std::wstring_view chars) {
    for (wchar_t ch : s) {
        if (chars.find(ch) != std::wstring_view::npos) return true;
    }
    return false;
}

std::wstring ProtectKindLabel(ProtectKind kind) {
    switch (kind) {
        case ProtectKind::File: return sysclean::i18n::Text(L"文件");
        case ProtectKind::Directory: return sysclean::i18n::Text(L"目录");
        case ProtectKind::Extension: return sysclean::i18n::Text(L"扩展名");
    }
    return sysclean::i18n::Text(L"文件");
}

bool IsDriveRoot(std::wstring_view p) {
    return p.size() == 3 && std::iswalpha(p[0]) && p[1] == L':' && (p[2] == L'\\' || p[2] == L'/');
}

bool IsWindowsDriveAbsPath(std::wstring_view p) {
    return p.size() >= 3 && std::iswalpha(p[0]) && p[1] == L':' && p[2] == L'\\';
}

bool IsUncPath(std::wstring_view p) {
    return p.size() >= 5 && p[0] == L'\\' && p[1] == L'\\' && p[2] != L'\\';
}

bool ValidateAndNormalizeProtection(const ProtectionEntry& in, ProtectionEntry& out, std::wstring& err) {
    out = in;
    out.distro = Trim(in.distro);
    out.path = Trim(StripQuotes(Trim(in.path)));

    if (!out.distro.empty()) {
        if (out.distro.size() > 128 || HasControlChars(out.distro) ||
            ContainsAny(out.distro, L"\\/*?:\"<>|")) {
            err = sysclean::i18n::Text(L"WSL 发行版名称包含非法字符或过长。");
            return false;
        }
    }

    if (out.path.empty()) {
        err = (out.kind == ProtectKind::Extension)
                  ? sysclean::i18n::Text(L"请输入要保护的文件扩展名（例如 .log 或 log）。")
                  : sysclean::i18n::Text(L"请输入要保护的绝对路径。");
        return false;
    }

    if (HasControlChars(out.path)) {
        err = sysclean::i18n::Text(L"输入内容包含不可见控制字符。");
        return false;
    }

    if (out.kind == ProtectKind::Extension) {
        std::wstring ext = ToLower(out.path);
        if (ext[0] != L'.') ext.insert(ext.begin(), L'.');
        if (ext.size() < 2 || ext.back() == L'.' ||
            ext.find(L"..") != std::wstring::npos ||
            ContainsAny(ext, L"\\/*?:\"<>| \t")) {
            err = sysclean::i18n::Text(L"扩展名格式无效：不能包含路径分隔符、通配符或空白字符。");
            return false;
        }
        out.path = ext;
        return true;
    }

    if (ContainsAny(out.path, L"*?\"<>|")) {
        err = sysclean::i18n::Text(L"保护路径不能包含通配符或非法字符（* ? \" < > |）。");
        return false;
    }

    // POSIX path allowed only when a WSL distro is specified
    if (out.path[0] == L'/') {
        if (out.distro.empty()) {
            err = sysclean::i18n::Text(L"使用 Linux 绝对路径（/ 开头）时必须填写对应的 WSL 发行版名称。");
            return false;
        }
        if (out.path.find(L'\\') != std::wstring::npos) {
            err = sysclean::i18n::Text(L"WSL Linux 路径不能包含反斜杠。");
            return false;
        }
        while (out.path.size() > 1 && out.path.back() == L'/') {
            out.path.pop_back();
        }
        return true;
    }

    std::wstring norm = NormalizeSlashes(out.path);
    if (norm.size() == 2 && std::iswalpha(norm[0]) && norm[1] == L':') {
        norm.push_back(L'\\');
    }

    // Ensure colon only appears as drive specifier at index 1
    for (size_t i = 0; i < norm.size(); ++i) {
        if (norm[i] == L':' && !(i == 1 && std::iswalpha(norm[0]))) {
            err = sysclean::i18n::Text(L"路径中包含非法冒号位置。");
            return false;
        }
    }

    if (!IsWindowsDriveAbsPath(norm) && !IsUncPath(norm)) {
        err = sysclean::i18n::Text(L"请输入有效的绝对路径（例如 C:\\Folder\\File 或 \\\\server\\share）。");
        return false;
    }

    if (!IsDriveRoot(norm)) {
        norm = TrimTrailingSlash(norm);
    }

    if (out.kind == ProtectKind::File && IsDriveRoot(norm)) {
        err = sysclean::i18n::Text(L"磁盘根目录不能作为文件保护项，请选择“目录”类型。");
        return false;
    }

    out.path = norm;
    return true;
}

std::wstring ProtectionIdentityKey(const ProtectionEntry& e) {
    std::wstring kindStr = std::to_wstring(static_cast<int>(e.kind));
    std::wstring distroKey = ToLowerTrim(e.distro);
    std::wstring pathKey = (!distroKey.empty() && !e.path.empty() && e.path[0] == L'/')
                               ? e.path
                               : ToLowerTrim(e.path);
    return kindStr + L"|" + distroKey + L"|" + pathKey;
}

bool HasDuplicateProtection(const std::vector<ProtectionEntry>& entries,
                            const ProtectionEntry& candidate,
                            int ignoreIndex = -1) {
    std::wstring candKey = ProtectionIdentityKey(candidate);
    for (size_t i = 0; i < entries.size(); ++i) {
        if (static_cast<int>(i) == ignoreIndex) continue;
        if (ProtectionIdentityKey(entries[i]) == candKey) return true;
    }
    return false;
}

bool MatchesProtectionFilter(const ProtectionEntry& e, std::wstring_view queryLower) {
    if (queryLower.empty()) return true;
    if (ToLower(e.path).find(queryLower) != std::wstring::npos) return true;
    if (ToLower(e.distro).find(queryLower) != std::wstring::npos) return true;
    if (ToLower(ProtectKindLabel(e.kind)).find(queryLower) != std::wstring::npos) return true;
    std::wstring state = e.enabled ? sysclean::i18n::Text(L"已启用") : sysclean::i18n::Text(L"已停用");
    return ToLower(state).find(queryLower) != std::wstring::npos;
}

bool ParseRuleDays(const std::wstring& raw, int& outDays, std::wstring& err) {
    std::wstring s = Trim(raw);
    if (s.empty()) {
        err = sysclean::i18n::Text(L"天数不能为空（请输入 0 至 36500 的整数）。");
        return false;
    }
    uint64_t val = 0;
    for (wchar_t ch : s) {
        if (ch < L'0' || ch > L'9') {
            err = sysclean::i18n::Text(L"天数必须是有效的非负整数。");
            return false;
        }
        val = val * 10 + static_cast<uint64_t>(ch - L'0');
        if (val > static_cast<uint64_t>(kMaxRuleDays)) {
            err = sysclean::i18n::Text(L"天数超出允许范围（0 至 36500）。");
            return false;
        }
    }
    outDays = static_cast<int>(val);
    return true;
}

bool ParseRuleSize(const std::wstring& raw, uint64_t& outBytes, std::wstring& err) {
    std::wstring s = Trim(raw);
    if (s.empty()) {
        outBytes = 0;
        return true;
    }

    size_t i = 0;
    uint64_t num = 0;
    constexpr uint64_t kMaxU64 = (std::numeric_limits<uint64_t>::max)();
    while (i < s.size() && s[i] >= L'0' && s[i] <= L'9') {
        uint64_t digit = static_cast<uint64_t>(s[i] - L'0');
        if (num > (kMaxU64 - digit) / 10) {
            err = sysclean::i18n::Text(L"最小文件大小数值过大，超出范围。");
            return false;
        }
        num = num * 10 + digit;
        ++i;
    }
    if (i == 0) {
        err = sysclean::i18n::Text(L"最小文件大小格式无效（示例：0、1024、512KB、10MB、1GB）。");
        return false;
    }

    std::wstring unit = ToLower(Trim(std::wstring_view(s).substr(i)));
    uint64_t mult = 1;
    if (unit.empty() || unit == L"b") {
        mult = 1;
    } else if (unit == L"k" || unit == L"kb" || unit == L"kib") {
        mult = 1024ULL;
    } else if (unit == L"m" || unit == L"mb" || unit == L"mib") {
        mult = 1024ULL * 1024ULL;
    } else if (unit == L"g" || unit == L"gb" || unit == L"gib") {
        mult = 1024ULL * 1024ULL * 1024ULL;
    } else if (unit == L"t" || unit == L"tb" || unit == L"tib") {
        mult = 1024ULL * 1024ULL * 1024ULL * 1024ULL;
    } else {
        err = sysclean::i18n::Text(L"不支持的大小单位（支持 B / KB / MB / GB / TB）。");
        return false;
    }

    if (mult > 1 && num > kMaxU64 / mult) {
        err = sysclean::i18n::Text(L"最小文件大小换算为字节后超出范围。");
        return false;
    }
    outBytes = num * mult;
    return true;
}

std::wstring FormatRuleConditions(const CustomRule& r) {
    return L">=" + std::to_wstring(r.days) + sysclean::i18n::Text(L"天 · >=") + FormatBytes(r.minBytes) +
           (r.recursive ? sysclean::i18n::Text(L" · 递归") : sysclean::i18n::Text(L" · 仅当层"));
}

std::wstring RuleMatchFingerprint(const CustomRule& r) {
    std::wstring rootNorm = TrimTrailingSlash(NormalizeSlashes(Trim(StripQuotes(Trim(r.root)))));
    if (rootNorm.size() == 2 && std::iswalpha(rootNorm[0]) && rootNorm[1] == L':') {
        rootNorm.push_back(L'\\');
    }
    return ToLower(rootNorm) + L"|" +
           ToLowerTrim(r.include) + L"|" +
           ToLowerTrim(r.exclude) + L"|" +
           std::to_wstring(r.days) + L"|" +
           std::to_wstring(r.minBytes) + L"|" +
           (r.recursive ? L"1" : L"0");
}

bool ValidateRuleFields(const CustomRule& r, std::wstring& err) {
    if (Trim(r.name).empty()) {
        err = sysclean::i18n::Text(L"规则名称不能为空。");
        return false;
    }
    if (HasControlChars(r.name) || HasControlChars(r.root) ||
        HasControlChars(r.include) || HasControlChars(r.exclude)) {
        err = sysclean::i18n::Text(L"规则字段包含非法控制字符。");
        return false;
    }
    std::wstring root = Trim(StripQuotes(Trim(r.root)));
    if (root.empty()) {
        err = sysclean::i18n::Text(L"规则根目录不能为空。");
        return false;
    }
    std::wstring norm = NormalizeSlashes(root);
    if (norm.size() == 2 && std::iswalpha(norm[0]) && norm[1] == L':') {
        norm.push_back(L'\\');
    }
    if (!IsWindowsDriveAbsPath(norm) && !IsUncPath(norm)) {
        err = sysclean::i18n::Text(L"规则根目录必须是有效的 Windows 绝对路径。");
        return false;
    }
    if (r.days < 0 || r.days > kMaxRuleDays) {
        err = sysclean::i18n::Text(L"天数必须在 0 至 36500 之间。");
        return false;
    }
    return true;
}

std::wstring FormatUnixLocal(uint64_t unixSec) {
    if (unixSec == 0) return L"-";
    uint64_t fileTicks = (unixSec + 11644473600ULL) * 10000000ULL;
    FILETIME utcFt{};
    utcFt.dwLowDateTime = static_cast<DWORD>(fileTicks & 0xFFFFFFFFULL);
    utcFt.dwHighDateTime = static_cast<DWORD>((fileTicks >> 32) & 0xFFFFFFFFULL);
    SYSTEMTIME utcSt{}, localSt{};
    if (!FileTimeToSystemTime(&utcFt, &utcSt)) return L"-";
    if (!SystemTimeToTzSpecificLocalTime(nullptr, &utcSt, &localSt)) {
        localSt = utcSt;
    }
    wchar_t buf[64]{};
    swprintf_s(buf, L"%04u-%02u-%02u %02u:%02u:%02u",
               localSt.wYear, localSt.wMonth, localSt.wDay,
               localSt.wHour, localSt.wMinute, localSt.wSecond);
    return buf;
}

// ---------------------------------------------------------------------------
// File identity snapshot & preview row models
// ---------------------------------------------------------------------------

struct FileIdentity {
    bool valid = false;
    DWORD volumeSerial = 0;
    DWORD fileIndexHigh = 0;
    DWORD fileIndexLow = 0;
    uint64_t sizeBytes = 0;
    uint64_t creationTimeRaw = 0;
    DWORD lastWriteLow = 0;
    DWORD lastWriteHigh = 0;
    uint64_t lastWriteUnix = 0;
};

struct PreviewRow {
    std::wstring path;
    uint64_t sizeBytes = 0;
    uint64_t lastModifiedUnix = 0;
    FileIdentity identity{};
    bool eligible = false;
    bool checked = false;
    std::wstring skipReason;
};

struct PreviewSummary {
    size_t totalCount = 0;
    size_t eligibleCount = 0;
    uint64_t eligibleBytes = 0;
    size_t skippedCount = 0;
    size_t checkedCount = 0;
    uint64_t checkedBytes = 0;
};

PreviewSummary ComputePreviewSummary(const std::vector<PreviewRow>& rows) {
    PreviewSummary s;
    s.totalCount = rows.size();
    for (const auto& r : rows) {
        if (r.eligible) {
            ++s.eligibleCount;
            s.eligibleBytes += r.sizeBytes;
            if (r.checked) {
                ++s.checkedCount;
                s.checkedBytes += r.sizeBytes;
            }
        } else {
            ++s.skippedCount;
        }
    }
    return s;
}

bool CanCheckPreviewRow(const PreviewRow& row) {
    return row.eligible && row.identity.valid;
}

std::vector<size_t> CollectExecutableRowIndices(const std::vector<PreviewRow>& rows) {
    std::vector<size_t> out;
    for (size_t i = 0; i < rows.size(); ++i) {
        if (rows[i].checked && CanCheckPreviewRow(rows[i])) {
            out.push_back(i);
        }
    }
    return out;
}

bool IsPreviewFresh(uint64_t nowUnix, uint64_t previewUnix, uint64_t maxAgeSec = kMaxPreviewAgeSeconds) {
    if (previewUnix == 0 || nowUnix < previewUnix) return false;
    return (nowUnix - previewUnix) <= maxAgeSec;
}

bool VerifyIdentityMatchesAndConstraints(const FileIdentity& expected,
                                         const FileIdentity& current,
                                         const CustomRule& rule,
                                         int64_t currentAgeSeconds,
                                         std::wstring& outReason) {
    if (!expected.valid || !current.valid) {
        outReason = sysclean::i18n::Text(L"缺少有效文件身份快照");
        return false;
    }
    if (expected.creationTimeRaw != current.creationTimeRaw || expected.volumeSerial != current.volumeSerial ||
        expected.fileIndexHigh != current.fileIndexHigh ||
        expected.fileIndexLow != current.fileIndexLow) {
        outReason = sysclean::i18n::Text(L"文件已被替换或移动（身份不一致）");
        return false;
    }
    if (expected.sizeBytes != current.sizeBytes) {
        outReason = sysclean::i18n::Text(L"文件大小已变化");
        return false;
    }
    if (expected.lastWriteLow != current.lastWriteLow ||
        expected.lastWriteHigh != current.lastWriteHigh) {
        outReason = sysclean::i18n::Text(L"文件修改时间已变化");
        return false;
    }
    if (current.sizeBytes < rule.minBytes) {
        outReason = sysclean::i18n::Text(L"不再满足最小文件大小要求");
        return false;
    }
    int64_t minAgeSec = static_cast<int64_t>(rule.days) * 86400LL;
    if (currentAgeSeconds < minAgeSec) {
        outReason = sysclean::i18n::Text(L"不再满足最小天数要求");
        return false;
    }
    return true;
}

bool CaptureFileIdentity(const std::wstring& path,
                         FileIdentity& outId,
                         int64_t& outAgeSec,
                         std::wstring& outReason) {
    outId = {};
    outAgeSec = 0;

    std::wstring longPath = ToLongPath(path);
    HANDLE h = CreateFileW(
        longPath.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        outReason = sysclean::i18n::Text(L"文件不存在或无法读取属性");
        return false;
    }

    BY_HANDLE_FILE_INFORMATION info{};
    BOOL ok = GetFileInformationByHandle(h, &info);
    CloseHandle(h);
    if (!ok) {
        outReason = sysclean::i18n::Text(L"无法获取文件身份信息");
        return false;
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        outReason = sysclean::i18n::Text(L"目标是目录而非单个文件");
        return false;
    }
    if (IsReparsePoint(info.dwFileAttributes)) {
        outReason = sysclean::i18n::Text(L"重解析点/符号链接已安全跳过");
        return false;
    }
    if (IsCloudPlaceholder(info.dwFileAttributes)) {
        outReason = sysclean::i18n::Text(L"云端占位文件已安全跳过");
        return false;
    }

    outId.valid = true;
    outId.volumeSerial = info.dwVolumeSerialNumber;
    outId.fileIndexHigh = info.nFileIndexHigh;
    outId.fileIndexLow = info.nFileIndexLow;
    outId.sizeBytes = CombineFileSize(info.nFileSizeHigh, info.nFileSizeLow);
    outId.creationTimeRaw = CombineFileSize(info.ftCreationTime.dwHighDateTime, info.ftCreationTime.dwLowDateTime);
    outId.lastWriteLow = info.ftLastWriteTime.dwLowDateTime;
    outId.lastWriteHigh = info.ftLastWriteTime.dwHighDateTime;
    outId.lastWriteUnix = FileTimeToUnixSeconds(info.ftLastWriteTime);
    outAgeSec = AgeSeconds(info.ftLastWriteTime);
    return true;
}

std::wstring BrowseSingleFile(HWND owner) {
    std::wstring result;
    IFileOpenDialog* dlg = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg)))) {
        dlg->SetOptions(FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_FILEMUSTEXIST);
        IShellItem* item = nullptr;
        if (SUCCEEDED(dlg->Show(owner)) && SUCCEEDED(dlg->GetResult(&item))) {
            PWSTR path = nullptr;
            if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path))) {
                result = path;
                CoTaskMemFree(path);
            }
            item->Release();
        }
        dlg->Release();
    }
    return result;
}

std::wstring FormatPreviewSummaryText(const PreviewSummary& s, bool hasPreview) {
    if (!hasPreview) {
        return sysclean::i18n::Text(L"尚未预览：请编辑或选择规则后点击「预览匹配文件」。");
    }
    return sysclean::i18n::Text(L"共 ") + FormatCount(s.totalCount) + sysclean::i18n::Text(L" 项 · 可清理 ") + FormatCount(s.eligibleCount) +
           sysclean::i18n::Text(L" 项（") + FormatBytes(s.eligibleBytes) + sysclean::i18n::Text(L"）· 安全跳过 ") + FormatCount(s.skippedCount) +
           sysclean::i18n::Text(L" 项 · 已勾选 ") + FormatCount(s.checkedCount) + sysclean::i18n::Text(L" 项（") + FormatBytes(s.checkedBytes) + L"）";
}

// ---------------------------------------------------------------------------
// SettingsWindow (ToolWindow modal surface)
// ---------------------------------------------------------------------------

