#include "ui/i18n.hpp"
#include "ui/tool_window.hpp"
#include "engine/policy.hpp"
#include "engine/win_utils.hpp"
#include "sysclean/engine.hpp"

#include <windows.h>
#include <commctrl.h>
#include <shobjidl.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cwctype>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace sysclean::ui {

using namespace util;

namespace {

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

class SettingsWindow final : public ToolWindow {
public:
    explicit SettingsWindow(bool smoke) : smoke_(smoke) {}
    SIZE designSize() const override {return {1000,648};}
    bool consumePolicyChanged() override {
        bool changed = policyModified_;
        policyModified_ = false;
        return changed;
    }
    void onLayout() override {
        if (ctl(kListProtect)) ResizeLists();
    }
    bool canLeave() override {
        if(!protectDirty_ && !ruleDirty_) return true;
        if(!confirm(sysclean::i18n::Text(L"有未保存的编辑。放弃更改并离开？"))) return false;
        if(protectDirty_) { ResetProtectEditor(); protectEditorVisible_=false; UpdateProtectKindControls(); }
        if(ruleDirty_ && rulesViewCreated_) { ResetRuleEditor(); ruleEditorVisible_=false; UpdateRuleVisibility(); }
        protectDirty_=ruleDirty_=false;
        return true;
    }

    void init() override {
        // Top mode switch bar
        button(kBtnTabProtect, sysclean::i18n::Text(L"白名单（保护项）"), 16, 12, 190, 32);
        button(kBtnTabRules, sysclean::i18n::Text(L"自定义清理规则"), 214, 12, 190, 32);
        label(kLblModeHint, L"", 418, 19, 566, 22);

        // --- View 1: 白名单 ---
        label(kLblSearch, sysclean::i18n::Text(L"搜索："), 16, 61, 58, 22);
        edit(kEdtSearch, L"", 76, 56, 280, 32);
        SendMessageW(ctl(kEdtSearch), EM_SETCUEBANNER, TRUE,
                     reinterpret_cast<LPARAM>(sysclean::i18n::Text(L"搜索路径、类型、发行版或状态")));
        label(kLblProtectCount, sysclean::i18n::Text(L"共 0 项"), 368, 61, 300, 22);
        button(kBtnProtectNew, sysclean::i18n::Text(L"新建"), 688, 56, 84, 32);
        button(kBtnProtectToggle, sysclean::i18n::Text(L"启用/停用"), 780, 56, 112, 32);
        button(kBtnProtectDelete, sysclean::i18n::Text(L"删除"), 900, 56, 84, 32);

        list(kListProtect, 16, 98, 552, 484, {
            {sysclean::i18n::Text(L"状态"), 88},
            {sysclean::i18n::Text(L"类型"), 90},
            {sysclean::i18n::Text(L"路径 / 扩展名"), 260},
            {sysclean::i18n::Text(L"WSL 发行版"), 140}
        }, false, true, 2);

        // Initially hidden right-side Whitelist editor controls
        label(kLblProtectEditorTitle, sysclean::i18n::Text(L"新增保护项"), 584, 98, 400, 24, false);
        label(kLblKind, sysclean::i18n::Text(L"保护类型："), 584, 130, 400, 20, false);
        HWND cmb = add(kCmbKind, L"COMBOBOX", L"", 584, 152, 400, 160, WS_TABSTOP | CBS_DROPDOWNLIST | WS_VSCROLL, false);
        SendMessageW(cmb, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(sysclean::i18n::Text(L"文件")));
        SendMessageW(cmb, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(sysclean::i18n::Text(L"目录")));
        SendMessageW(cmb, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(sysclean::i18n::Text(L"扩展名")));
        SendMessageW(cmb, CB_SETCURSEL, 0, 0);

        label(kLblPath, sysclean::i18n::Text(L"文件路径："), 584, 194, 400, 20, false);
        edit(kEdtPath, L"", 584, 216, 280, 34, false);
        button(kBtnBrowseFile, sysclean::i18n::Text(L"浏览文件"), 872, 216, 112, 34, false);
        button(kBtnBrowseDir, sysclean::i18n::Text(L"浏览目录"), 872, 216, 112, 34, false);

        label(kLblDistro, sysclean::i18n::Text(L"WSL 发行版（可选）："), 584, 266, 400, 20, false);
        edit(kEdtDistro, L"", 584, 288, 400, 34, false);
        SendMessageW(ctl(kEdtDistro), EM_SETCUEBANNER, TRUE,
                     reinterpret_cast<LPARAM>(sysclean::i18n::Text(L"示例：Ubuntu（可选）")));
        add(kChkProtectEnabled, L"BUTTON", sysclean::i18n::Text(L"启用此保护"), 584, 336, 240, 24, WS_TABSTOP | BS_AUTOCHECKBOX, false);
        SendMessageW(ctl(kChkProtectEnabled), BM_SETCHECK, BST_CHECKED, 0);

        label(kLblProtectTip, sysclean::i18n::Text(L"提示：文件/目录需为绝对路径（WSL 项可填 / 开头路径）；扩展名示例：.log 或 log。"), 584, 372, 400, 68, false);
        button(kBtnProtectSave, sysclean::i18n::Text(L"保存保护项"), 584, 456, 194, 34, false);
        button(kBtnProtectCancel, sysclean::i18n::Text(L"取消编辑"), 790, 456, 194, 34, false);
        label(kLblProtectMsg, L"", 584, 502, 400, 76, false);

        // --- Footer ---
        label(kLblStatus, sysclean::i18n::Text(L"就绪。"), 16, 602, isEmbedded() ? 968 : 864, 24);
        button(kBtnClose, sysclean::i18n::Text(L"关闭"), 892, 598, 92, 32, !isEmbedded());

        // Load policy safely (skip disk I/O in smoke mode)
        if (!smoke_) {
            LoadPolicy(false);
        } else {
            set(kLblStatus, sysclean::i18n::Text(L"烟雾检查模式：已跳过磁盘读写、预览扫描与清理操作。"));
        }

        RefreshProtectList();
        ResetProtectEditor();
        anchor({kListProtect}, 0, 0, 0, 1);
        anchor({kLblModeHint, kLblProtectCount}, 0, 0, 1, 0);
        anchor({kBtnProtectNew, kBtnProtectToggle, kBtnProtectDelete}, 1, 0, 0, 0);
        anchor({kLblProtectEditorTitle, kLblKind, kCmbKind, kLblDistro, kEdtDistro, kChkProtectEnabled,
                kLblPath, kEdtPath, kLblProtectTip, kLblProtectMsg, kBtnBrowseFile, kBtnBrowseDir, kBtnProtectSave, kBtnProtectCancel}, 1, 0, 0, 0);
        anchor({kLblStatus}, 0, 1, 1, 0);
        anchor({kBtnClose}, 1, 1, 0, 0);
        highlight(kBtnProtectSave);
        SwitchView(0);
    }

    void EnsureRulesViewCreated() {
        if (rulesViewCreated_) return;
        rulesViewCreated_ = true;

        // --- View 2: 自定义规则 (lazily created on first SwitchView(1)) ---
        label(kLblRuleCount, sysclean::i18n::Text(L"共 0 条规则（不会自动运行）"), 16, 61, 450, 22, false);
        button(kBtnRuleNew, sysclean::i18n::Text(L"新建"), 488, 56, 80, 32, false);
        button(kBtnRuleDup, sysclean::i18n::Text(L"复制"), 576, 56, 80, 32, false);
        button(kBtnRuleToggle, sysclean::i18n::Text(L"启用/停用"), 664, 56, 112, 32, false);
        button(kBtnRuleDelete, sysclean::i18n::Text(L"删除"), 784, 56, 80, 32, false);
        button(kBtnRuleReload, sysclean::i18n::Text(L"重载"), 872, 56, 112, 32, false);

        list(kListRules, 16, 98, 968, 484, {
            {sysclean::i18n::Text(L"状态"), 80},
            {sysclean::i18n::Text(L"规则名称"), 172},
            {sysclean::i18n::Text(L"根目录"), 336},
            {sysclean::i18n::Text(L"包含"), 110},
            {sysclean::i18n::Text(L"排除"), 100},
            {sysclean::i18n::Text(L"条件"), 160}
        }, false, false, 2);

        // Rule editor header (shared by Stage 0 and Stage 1)
        button(kBtnRuleBack, sysclean::i18n::Text(L"返回规则列表"), 16, 56, 148, 32, false);
        label(kLblRuleSteps, sysclean::i18n::Text(L"① 设置条件（当前）  →  ② 预览匹配文件  →  ③ 保存"), 178, 62, 806, 22, false);

        // Rule editor Stage 0: Conditions
        label(kLblRuleName, sysclean::i18n::Text(L"规则名称："), 16, 108, 280, 20, false);
        edit(kEdtRuleName, L"", 16, 130, 280, 34, false);
        label(kLblRuleRoot, sysclean::i18n::Text(L"根目录："), 312, 108, 544, 20, false);
        edit(kEdtRuleRoot, L"", 312, 130, 552, 34, false);
        button(kBtnRuleBrowse, sysclean::i18n::Text(L"浏览目录"), 872, 130, 112, 34, false);

        label(kLblRuleInc, sysclean::i18n::Text(L"包含通配："), 16, 180, 260, 20, false);
        edit(kEdtRuleInc, L"*", 16, 202, 260, 34, false);
        label(kLblRuleExc, sysclean::i18n::Text(L"排除通配："), 292, 180, 260, 20, false);
        edit(kEdtRuleExc, L"", 292, 202, 260, 34, false);
        SendMessageW(ctl(kEdtRuleExc), EM_SETCUEBANNER, TRUE,
                     reinterpret_cast<LPARAM>(sysclean::i18n::Text(L"示例：archive*")));
        label(kLblRuleDays, sysclean::i18n::Text(L"天数>="), 568, 180, 160, 20, false);
        edit(kEdtRuleDays, L"30", 568, 202, 160, 34, false);
        label(kLblRuleMin, sysclean::i18n::Text(L"大小>="), 744, 180, 240, 20, false);
        edit(kEdtRuleMin, L"0", 744, 202, 240, 34, false);
        SendMessageW(ctl(kEdtRuleMin), EM_SETCUEBANNER, TRUE,
                     reinterpret_cast<LPARAM>(sysclean::i18n::Text(L"示例：0 / 512KB / 10MB")));

        add(kChkRuleRecursive, L"BUTTON", sysclean::i18n::Text(L"递归子目录"), 16, 256, 168, 24, WS_TABSTOP | BS_AUTOCHECKBOX, false);
        SendMessageW(ctl(kChkRuleRecursive), BM_SETCHECK, BST_CHECKED, 0);
        add(kChkRuleEnabled, L"BUTTON", sysclean::i18n::Text(L"启用规则"), 196, 256, 132, 24, WS_TABSTOP | BS_AUTOCHECKBOX, false);
        SendMessageW(ctl(kChkRuleEnabled), BM_SETCHECK, BST_CHECKED, 0);
        label(kLblRuleHint, sysclean::i18n::Text(L"修改匹配条件后须重新预览方可保存。"), 16, 294, 720, 32, false);
        button(kBtnRulePreview, sysclean::i18n::Text(L"预览匹配文件"), 824, 252, 160, 36, false);

        // Rule editor Stage 1: Preview & Save
        button(kBtnRuleConditions, sysclean::i18n::Text(L"修改条件"), 16, 98, 140, 32, false);
        label(kLblRuleConditionsSummary, L"", 168, 104, 816, 22, false);
        label(kLblPreviewSummary, FormatPreviewSummaryText({}, false), 16, 142, 636, 22, false);
        button(kBtnPrevClear, sysclean::i18n::Text(L"清空勾选"), 660, 136, 112, 32, false);
        button(kBtnPrevExec, sysclean::i18n::Text(L"移入回收站（已选 0）"), 780, 136, 204, 32, false);

        list(kListPreview, 16, 176, 968, 360, {
            {sysclean::i18n::Text(L"文件路径"), 420},
            {sysclean::i18n::Text(L"状态"), 88},
            {sysclean::i18n::Text(L"大小"), 96},
            {sysclean::i18n::Text(L"修改时间"), 152},
            {sysclean::i18n::Text(L"校验 / 跳过原因"), 200}
        }, true, false, 0);
        button(kBtnRuleCancel, sysclean::i18n::Text(L"取消预览"), 656, 548, 112, 34, false);
        button(kBtnRuleSave, sysclean::i18n::Text(L"保存规则（需预览）"), 776, 548, 208, 34, false);

        EnableWindow(ctl(kBtnRuleCancel), FALSE);
        EnableWindow(ctl(kBtnRuleSave), FALSE);
        EnableWindow(ctl(kBtnPrevExec), FALSE);

        anchor({kListRules, kListPreview}, 0, 0, 1, 1);
        anchor({kLblRuleCount, kLblRuleSteps, kLblRuleConditionsSummary, kLblPreviewSummary, kLblRuleHint, kEdtRuleRoot}, 0, 0, 1, 0);
        anchor({kBtnRuleNew, kBtnRuleDup, kBtnRuleToggle, kBtnRuleDelete, kBtnRuleReload,
                kBtnRuleBrowse, kBtnRulePreview, kBtnPrevClear, kBtnPrevExec}, 1, 0, 0, 0);
        anchor({kBtnRuleSave, kBtnRuleCancel}, 1, 1, 0, 0);
        highlight(kBtnRulePreview);

        RefreshRuleList();
        ResetRuleEditor();
        // Position the newly created controls to match current client size and scroll offset.
        SendMessageW(hwnd, WM_SIZE, SIZE_RESTORED, 0);
    }

    void onAsyncFailed() override {
        UpdateBusyState(false);
        set(kLblStatus, sysclean::i18n::Text(L"后台操作失败，请检查文件和可用资源。"));
    }

    void command(int id, int code) override {
        if (updatingUi_) return;
        if ((code==EN_CHANGE && (id==kEdtPath || id==kEdtDistro)) ||
            (code==CBN_SELCHANGE && id==kCmbKind) || (code==BN_CLICKED && id==kChkProtectEnabled)) protectDirty_=true;
        if ((code==EN_CHANGE && (id==kEdtRuleName || id==kEdtRuleRoot || id==kEdtRuleInc || id==kEdtRuleExc || id==kEdtRuleDays || id==kEdtRuleMin)) ||
            (code==BN_CLICKED && (id==kChkRuleRecursive || id==kChkRuleEnabled))) ruleDirty_=true;

        switch (id) {
            case kBtnTabProtect:
                if(activeView_!=0 && !canLeave()) return;
                SwitchView(0);
                return;
            case kBtnTabRules:
                if(activeView_!=1 && !canLeave()) return;
                SwitchView(1);
                return;
            case kBtnClose:
                if (busy()) {
                    cancel.store(true);
                    set(kLblStatus, sysclean::i18n::Text(L"正在取消后台任务，请稍候..."));
                    return;
                }
                if(isEmbedded()) PostMessageW(GetParent(hwnd), WM_APP+650, 0, 0);
                else PostMessageW(hwnd, WM_CLOSE, 0, 0);
                return;

            // --- Protection view ---
            case kEdtSearch:
                if (code == EN_CHANGE) RefreshProtectList();
                return;
            case kBtnProtectNew:
                if(!canLeave()) return;
                ResetProtectEditor();
                protectEditorVisible_=true;
                UpdateProtectKindControls();
                SetFocus(ctl(kEdtPath));
                return;
            case kBtnProtectToggle:
                if(!canLeave()) return;
                ToggleSelectedProtection();
                return;
            case kBtnProtectDelete:
                if(!canLeave()) return;
                DeleteSelectedProtection();
                return;
            case kCmbKind:
                if (code == CBN_SELCHANGE) UpdateProtectKindControls();
                return;
            case kBtnBrowseFile: {
                if (busy()) return;
                std::wstring chosen = BrowseSingleFile(hwnd);
                if (!chosen.empty()) {
                    ScopedFlag guard(updatingUi_);
                    SendMessageW(ctl(kCmbKind), CB_SETCURSEL, 0, 0);
                    set(kEdtPath, chosen);
                    protectDirty_=true;
                    UpdateProtectKindControls();
                }
                return;
            }
            case kBtnBrowseDir: {
                if (busy()) return;
                std::wstring chosen = folder();
                if (!chosen.empty()) {
                    ScopedFlag guard(updatingUi_);
                    SendMessageW(ctl(kCmbKind), CB_SETCURSEL, 1, 0);
                    set(kEdtPath, chosen);
                    protectDirty_=true;
                    UpdateProtectKindControls();
                }
                return;
            }
            case kBtnProtectSave:
                SaveProtectionFromEditor();
                return;
            case kBtnProtectCancel:
                if(!canLeave()) return;
                ResetProtectEditor(); protectEditorVisible_=false; UpdateProtectKindControls();
                return;

            // --- Rules view ---
            case kBtnRuleNew:
                if (busy()) return;
                ResetRuleEditor();
                ruleEditorVisible_=true; ruleStage_=0; UpdateRuleVisibility();
                SetFocus(ctl(kEdtRuleName));
                return;
            case kBtnRuleBack:
                if(busy() || !canLeave()) return;
                ruleEditorVisible_=false; UpdateRuleVisibility(); return;
            case kBtnRuleConditions:
                if(!busy()) {ruleStage_=0; UpdateRuleVisibility();}
                return;
            case kBtnRuleDup:
                if (busy()) return;
                DuplicateSelectedRule();
                return;
            case kBtnRuleToggle:
                if (busy()) return;
                ToggleSelectedRule();
                return;
            case kBtnRuleDelete:
                if (busy()) return;
                DeleteSelectedRule();
                return;
            case kBtnRuleReload:
                if (busy()) return;
                if (smoke_) {
                    set(kLblStatus, sysclean::i18n::Text(L"烟雾检查模式：已跳过重载。"));
                    return;
                }
                LoadPolicy(true);
                RefreshProtectList();
                RefreshRuleList();
                InvalidatePreview(sysclean::i18n::Text(L"已重新加载策略配置，请重新预览匹配文件。"));
                return;
            case kBtnRuleBrowse: {
                if (busy()) return;
                std::wstring chosen = folder();
                if (!chosen.empty()) {
                    ScopedFlag guard(updatingUi_);
                    set(kEdtRuleRoot, chosen);
                    ruleDirty_=true;
                    OnRuleMatchFieldChanged();
                }
                return;
            }
            case kEdtRuleRoot:
            case kEdtRuleInc:
            case kEdtRuleExc:
            case kEdtRuleDays:
            case kEdtRuleMin:
                if (code == EN_CHANGE) OnRuleMatchFieldChanged();
                return;
            case kChkRuleRecursive:
                if (code == BN_CLICKED) OnRuleMatchFieldChanged();
                return;
            case kBtnRulePreview:
                StartRulePreview();
                return;
            case kBtnRuleCancel:
                if (busy()) {
                    cancel.store(true);
                    set(kLblStatus, sysclean::i18n::Text(L"正在取消后台操作..."));
                }
                return;
            case kBtnRuleSave:
                SaveRuleFromEditor();
                return;
            case kBtnPrevClear:
                ClearPreviewChecks();
                return;
            case kBtnPrevExec:
                ExecuteCheckedPreviewItems();
                return;
            default:
                break;
        }
    }

    bool message(UINT msg,WPARAM,LPARAM lp,LRESULT& result) override {
        if(msg==WM_NOTIFY && lp && !updatingUi_) {
            auto* nm=reinterpret_cast<NMHDR*>(lp);
            if(nm->idFrom==kListProtect && nm->code==LVN_ITEMCHANGING && protectDirty_) {
                auto* change=reinterpret_cast<NMLISTVIEW*>(nm);
                if((change->uChanged&LVIF_STATE) && (change->uNewState&LVIS_SELECTED) &&
                   !(change->uOldState&LVIS_SELECTED) && change->iItem>=0 &&
                   change->iItem<static_cast<int>(filteredProtectIdx_.size()) &&
                   static_cast<int>(filteredProtectIdx_[change->iItem])!=editingProtectIdx_ && !canLeave()) {
                    result=TRUE; return true;
                }
            }
        }
        return false;
    }

    void notify(NMHDR* nm) override {
        if (!nm || updatingUi_) return;

        if (nm->idFrom == kListProtect && nm->code == LVN_ITEMCHANGED) {
            auto* lvn = reinterpret_cast<NMLISTVIEW*>(nm);
            if ((lvn->uChanged & LVIF_STATE) &&
                (lvn->uNewState & LVIS_SELECTED) &&
                !(lvn->uOldState & LVIS_SELECTED) &&
                lvn->iItem >= 0 && lvn->iItem < static_cast<int>(filteredProtectIdx_.size())) {
                size_t idx=filteredProtectIdx_[static_cast<size_t>(lvn->iItem)];
                if(!protectDirty_ || static_cast<int>(idx)!=editingProtectIdx_) LoadProtectEditor(idx);
            }
            return;
        }

        if (nm->idFrom == kListRules && nm->code == NM_DBLCLK) {
            auto* item = reinterpret_cast<NMITEMACTIVATE*>(nm);
            if (!busy() && item->iItem >= 0 && item->iItem < static_cast<int>(policy_.rules.size()))
                LoadRuleEditor(static_cast<size_t>(item->iItem));
            return;
        }
        if (nm->idFrom == kListRules && nm->code == LVN_KEYDOWN) {
            auto* key=reinterpret_cast<NMLVKEYDOWN*>(nm);
            int index=selected(kListRules);
            if(key->wVKey==VK_RETURN && !busy() && index>=0 && index<static_cast<int>(policy_.rules.size()))
                LoadRuleEditor(static_cast<size_t>(index));
            return;
        }

        if (nm->idFrom == kListPreview && nm->code == LVN_ITEMCHANGED) {
            auto* lvn = reinterpret_cast<NMLISTVIEW*>(nm);
            if ((lvn->uChanged & LVIF_STATE) &&
                ((lvn->uNewState ^ lvn->uOldState) & LVIS_STATEIMAGEMASK) &&
                lvn->iItem >= 0 && lvn->iItem < static_cast<int>(previewRows_.size())) {
                bool wantChecked = ((lvn->uNewState & LVIS_STATEIMAGEMASK) >> 12) == 2;
                size_t idx = static_cast<size_t>(lvn->iItem);
                if (wantChecked && !CanCheckPreviewRow(previewRows_[idx])) {
                    ScopedFlag guard(updatingUi_);
                    ListView_SetCheckState(ctl(kListPreview), lvn->iItem, FALSE);
                    previewRows_[idx].checked = false;
                    set(kLblStatus, sysclean::i18n::Text(L"该项不可勾选：") + previewRows_[idx].skipReason);
                } else {
                    previewRows_[idx].checked = wantChecked;
                }
                UpdatePreviewSummaryAndButtons();
            }
            return;
        }
    }

private:
    void ResizeLists() {
        ResizeProtectList();
        fitListColumns(ctl(kListRules), 2);
        fitListColumns(ctl(kListPreview), 0);
    }

    void ResizeProtectList() {
        HWND list = ctl(kListProtect);
        if (!list) return;
        RECT client{};
        GetClientRect(hwnd, &client);
        int cw = isEmbedded() ? (std::max)(px(1000), static_cast<int>(client.right))
                              : (std::max)(px(640), static_cast<int>(client.right));
        int scrollX = isEmbedded() ? GetScrollPos(hwnd, SB_HORZ) : 0;
        int scrollY = isEmbedded() ? GetScrollPos(hwnd, SB_VERT) : 0;
        int pad = px(16);
        int editorW = px(400);
        int gap = px(16);
        int top = px(98);
        RECT cur{};
        GetWindowRect(list, &cur);
        MapWindowPoints(nullptr, hwnd, reinterpret_cast<POINT*>(&cur), 2);
        int h = (std::max)(px(180), static_cast<int>(cur.bottom - cur.top));
        // Editor is right-anchored with left edge at (cw - 416) px
        int w = protectEditorVisible_ ? (std::max)(px(240), cw - pad - px(416) - gap)
                                      : (std::max)(px(240), cw - pad * 2);
        MoveWindow(list, pad - scrollX, top - scrollY, w, h, TRUE);
        fitListColumns(list, 2);

        // Match path edit width to whether a browse button is visible
        HWND edt = ctl(kEdtPath);
        if (edt) {
            int sel = static_cast<int>(SendMessageW(ctl(kCmbKind), CB_GETCURSEL, 0, 0));
            RECT er{}; GetWindowRect(edt, &er);
            MapWindowPoints(nullptr, hwnd, reinterpret_cast<POINT*>(&er), 2);
            int targetW = (sel == 2) ? editorW : px(280);
            MoveWindow(edt, er.left, er.top, targetW, er.bottom - er.top, TRUE);
        }
    }
    bool protectDirty_=false, ruleDirty_=false;
    bool protectEditorVisible_=false;
    bool ruleEditorVisible_=false;
    bool rulesViewCreated_=false;
    bool policyModified_=false;
    int ruleStage_=0;
    bool smoke_ = false;
    int activeView_ = 0;
    bool updatingUi_ = false;


    ProtectionPolicy policy_;
    std::vector<size_t> filteredProtectIdx_;
    int editingProtectIdx_ = -1;

    int editingRuleIdx_ = -1;
    bool ruleIsNewOrDup_ = true;

    // Preview state
    std::vector<PreviewRow> previewRows_;
    bool hasPreview_ = false;
    std::wstring previewFingerprint_;
    CustomRule previewRuleSnapshot_;
    uint64_t previewCreatedUnix_ = 0;

    // Async transfer buffers (written ONLY by worker before completion signal, read ONLY by UI in done())
    std::vector<PreviewRow> pendingPreviewRows_;
    std::wstring pendingPreviewErr_;
    std::wstring pendingPreviewFp_;
    CustomRule pendingPreviewRule_;
    bool pendingPreviewCancelled_ = false;
    bool pendingPreviewRuleValid_ = false;

    CleanReport pendingCleanReport_;
    size_t pendingRevalSkipped_ = 0;
    std::vector<std::wstring> pendingRevalNotes_;
    bool pendingCleanRan_ = false;
    bool pendingCleanCancelled_ = false;
    std::wstring pendingCleanErr_;

    void SwitchView(int view) {
        if (view == 1) EnsureRulesViewCreated();
        activeView_ = view;
        highlight(kBtnTabProtect, view == 0);
        highlight(kBtnTabRules, view == 1);
        bool showProtect = (view == 0);
        auto vis = [](HWND h, bool show) {
            if (h) ShowWindow(h, show ? SW_SHOW : SW_HIDE);
        };

        for (int id = kLblSearch; id <= kLblProtectMsg; ++id) vis(ctl(id), showProtect);
        if (rulesViewCreated_) {
            for (int id = kLblRuleCount; id <= kLblRuleConditionsSummary; ++id) vis(ctl(id), !showProtect);
        }
        if(showProtect) UpdateProtectKindControls();
        else UpdateRuleVisibility();

        if (showProtect) {
            set(kLblModeHint, sysclean::i18n::Text(L"保护项阻止自动和手动清理。"));
        } else {
            set(kLblModeHint, sysclean::i18n::Text(L"规则不会自动运行。"));
        }
        UpdateBusyState(busy());
        ResizeLists();
    }

    void UpdateRuleStepsAndConditions() {
        if (!ctl(kLblRuleSteps)) return;
        bool valid = IsCurrentEditorPreviewValid();
        if (ruleStage_ == 0) {
            set(kLblRuleSteps, sysclean::i18n::Text(L"① 设置条件（当前）  →  ② 预览匹配文件  →  ③ 保存"));
        } else if (valid) {
            set(kLblRuleSteps, sysclean::i18n::Text(L"① 设置条件  →  ② 预览匹配文件  →  ③ 保存（可保存）"));
        } else {
            set(kLblRuleSteps, sysclean::i18n::Text(L"① 设置条件  →  ② 预览匹配文件（当前）  →  ③ 保存"));
        }
        if (ctl(kLblRuleConditionsSummary)) {
            std::wstring name = Trim(text(kEdtRuleName));
            std::wstring inc = Trim(text(kEdtRuleInc));
            std::wstring exc = Trim(text(kEdtRuleExc));
            std::wstring days = Trim(text(kEdtRuleDays));
            std::wstring minSz = Trim(text(kEdtRuleMin));
            std::wstring parts;
            auto appendPart = [&parts](const std::wstring& piece) {
                if (!parts.empty()) parts += L"  ·  ";
                parts += piece;
            };
            if (!name.empty()) appendPart(std::wstring(sysclean::i18n::Text(L"编辑规则：")) + name);
            if (!inc.empty() && inc != L"*") appendPart(std::wstring(sysclean::i18n::Text(L"包含：")) + inc);
            if (!exc.empty()) appendPart(std::wstring(sysclean::i18n::Text(L"已排除 ")) + exc);
            if (!minSz.empty()) appendPart(std::wstring(sysclean::i18n::Text(L"最小大小 ")) + minSz);
            if (!days.empty()) appendPart(std::wstring(sysclean::i18n::Text(L"最小天数 ")) + days);
            set(kLblRuleConditionsSummary, parts);
        }
    }

    void UpdateRuleVisibility() {
        if (!rulesViewCreated_) return;
        bool rules=activeView_==1;
        for(int id=kLblRuleCount;id<=kListRules;++id) ShowWindow(ctl(id),rules && !ruleEditorVisible_?SW_SHOW:SW_HIDE);
        bool editing=rules && ruleEditorVisible_;
        for(int id : {kBtnRuleBack,kLblRuleSteps}) ShowWindow(ctl(id),editing?SW_SHOW:SW_HIDE);
        for(int id=kLblRuleName;id<=kBtnRulePreview;++id) ShowWindow(ctl(id),editing && ruleStage_==0?SW_SHOW:SW_HIDE);
        for(int id : {kBtnRuleCancel,kBtnRuleSave,kLblPreviewSummary,kBtnPrevClear,kListPreview,kBtnRuleConditions,kLblRuleConditionsSummary})
            ShowWindow(ctl(id),editing && ruleStage_==1?SW_SHOW:SW_HIDE);
        if(editing) {
            UpdateRuleStepsAndConditions();
            UpdatePreviewSummaryAndButtons();
            ResizeLists();
        }
    }

    void UpdateBusyState(bool isBusy) {
        EnableWindow(ctl(kBtnTabProtect), !isBusy);
        EnableWindow(ctl(kBtnTabRules), !isBusy);
        if (!rulesViewCreated_) return;
        EnableWindow(ctl(kBtnRulePreview), !isBusy);
        EnableWindow(ctl(kBtnRuleCancel), isBusy);
        EnableWindow(ctl(kBtnRuleNew), !isBusy);
        EnableWindow(ctl(kBtnRuleDup), !isBusy);
        EnableWindow(ctl(kBtnRuleToggle), !isBusy);
        EnableWindow(ctl(kBtnRuleDelete), !isBusy);
        EnableWindow(ctl(kBtnRuleReload), !isBusy);
        EnableWindow(ctl(kBtnRuleBrowse), !isBusy);
        EnableWindow(ctl(kBtnPrevClear), !isBusy && hasPreview_);
        if (isBusy) {
            EnableWindow(ctl(kBtnRuleSave), FALSE);
            EnableWindow(ctl(kBtnPrevExec), FALSE);
        } else {
            UpdateRuleSaveButton();
            UpdatePreviewSummaryAndButtons();
        }
    }

    void LoadPolicy(bool showMsg) {
        std::wstring err;
        ProtectionPolicy loaded;
        if (loaded.Load(err)) {
            policy_ = std::move(loaded);
            if (showMsg) set(kLblStatus, sysclean::i18n::Text(L"已重新加载策略配置。"));
        } else {
            if (err.empty()) err = sysclean::i18n::Text(L"未能加载策略配置，已使用当前空策略。");
            set(kLblStatus, err);
            if (showMsg && !smoke_) info(err);
        }
    }

    bool SavePolicyWithMessage(std::wstring& err) {
        if (smoke_) {
            err = sysclean::i18n::Text(L"烟雾检查模式：已跳过保存。");
            return false;
        }
        bool ok = policy_.Save(err);
        if (ok) policyModified_ = true;
        return ok;
    }

    // -----------------------------------------------------------------------
    // Protection View
    // -----------------------------------------------------------------------

    void RefreshProtectList() {
        ScopedFlag guard(updatingUi_);
        std::wstring queryLower = ToLowerTrim(text(kEdtSearch));
        HWND lv = ctl(kListProtect);
        SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
        clear(kListProtect);
        filteredProtectIdx_.clear();

        size_t enabledTotal = 0;
        for (size_t i = 0; i < policy_.entries.size(); ++i) {
            const auto& e = policy_.entries[i];
            if (e.enabled) ++enabledTotal;
            if (!MatchesProtectionFilter(e, queryLower)) continue;
            filteredProtectIdx_.push_back(i);
            row(kListProtect, {
                e.enabled ? sysclean::i18n::Text(L"已启用") : sysclean::i18n::Text(L"已停用"),
                ProtectKindLabel(e.kind),
                e.path,
                e.distro.empty() ? sysclean::i18n::Text(L"Windows / 全局") : e.distro
            });
        }
        SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
        fitListColumns(lv, 2);
        InvalidateRect(lv, nullptr, FALSE);

        set(kLblProtectCount,
            sysclean::i18n::Text(L"显示 ") + FormatCount(filteredProtectIdx_.size()) + L" / " +
            FormatCount(policy_.entries.size()) + sysclean::i18n::Text(L" 项（已启用 ") +
            FormatCount(enabledTotal) + sysclean::i18n::Text(L" 项）"));
    }

    void UpdateProtectKindControls() {
        int sel = static_cast<int>(SendMessageW(ctl(kCmbKind), CB_GETCURSEL, 0, 0));
        bool showEditor = protectEditorVisible_ && activeView_ == 0;
        for(int id : {kLblProtectEditorTitle,kLblKind,kCmbKind,kChkProtectEnabled,kLblPath,kEdtPath,kLblProtectTip,kBtnProtectSave,kBtnProtectCancel,kLblProtectMsg})
            ShowWindow(ctl(id), showEditor ? SW_SHOW : SW_HIDE);
        bool showDistro = showEditor && (sel != 2 || !Trim(text(kEdtDistro)).empty());
        ShowWindow(ctl(kLblDistro), showDistro ? SW_SHOW : SW_HIDE);
        ShowWindow(ctl(kEdtDistro), showDistro ? SW_SHOW : SW_HIDE);
        ShowWindow(ctl(kBtnBrowseFile), showEditor && sel == 0 ? SW_SHOW : SW_HIDE);
        ShowWindow(ctl(kBtnBrowseDir), showEditor && sel == 1 ? SW_SHOW : SW_HIDE);
        if (sel == 1) {
            set(kLblPath, sysclean::i18n::Text(L"目录路径："));
            SendMessageW(ctl(kEdtPath), EM_SETCUEBANNER, TRUE,
                         reinterpret_cast<LPARAM>(sysclean::i18n::Text(L"示例：D:\\Projects")));
        } else if (sel == 2) {
            set(kLblPath, sysclean::i18n::Text(L"扩展名："));
            SendMessageW(ctl(kEdtPath), EM_SETCUEBANNER, TRUE,
                         reinterpret_cast<LPARAM>(sysclean::i18n::Text(L"示例：.log 或 log")));
        } else {
            set(kLblPath, sysclean::i18n::Text(L"文件路径："));
            SendMessageW(ctl(kEdtPath), EM_SETCUEBANNER, TRUE,
                         reinterpret_cast<LPARAM>(sysclean::i18n::Text(L"示例：C:\\Keep\\file.txt")));
        }
        ResizeProtectList();
    }

    void ResetProtectEditor() {
        protectDirty_=false;
        ScopedFlag guard(updatingUi_);
        editingProtectIdx_ = -1;
        set(kLblProtectEditorTitle, sysclean::i18n::Text(L"新增保护项"));
        SendMessageW(ctl(kCmbKind), CB_SETCURSEL, 0, 0);
        set(kEdtPath, L"");
        set(kEdtDistro, L"");
        SendMessageW(ctl(kChkProtectEnabled), BM_SETCHECK, BST_CHECKED, 0);
        set(kLblProtectMsg, L"");
        UpdateProtectKindControls();
    }

    void LoadProtectEditor(size_t idx) {
        if (idx >= policy_.entries.size()) return;
        protectEditorVisible_=true;
        protectDirty_=false;
        ScopedFlag guard(updatingUi_);
        const auto& e = policy_.entries[idx];
        editingProtectIdx_ = static_cast<int>(idx);
        set(kLblProtectEditorTitle, sysclean::i18n::Text(L"编辑保护项 #") + std::to_wstring(idx + 1));
        int kindSel = 0;
        if (e.kind == ProtectKind::Directory) kindSel = 1;
        else if (e.kind == ProtectKind::Extension) kindSel = 2;
        SendMessageW(ctl(kCmbKind), CB_SETCURSEL, kindSel, 0);
        set(kEdtPath, e.path);
        set(kEdtDistro, e.distro);
        SendMessageW(ctl(kChkProtectEnabled), BM_SETCHECK, e.enabled ? BST_CHECKED : BST_UNCHECKED, 0);
        set(kLblProtectMsg, L"");
        UpdateProtectKindControls();
    }

    void SaveProtectionFromEditor() {
        ProtectionEntry raw;
        int kindSel = static_cast<int>(SendMessageW(ctl(kCmbKind), CB_GETCURSEL, 0, 0));
        if (kindSel == 1) raw.kind = ProtectKind::Directory;
        else if (kindSel == 2) raw.kind = ProtectKind::Extension;
        else raw.kind = ProtectKind::File;
        raw.path = text(kEdtPath);
        raw.distro = text(kEdtDistro);
        raw.enabled = (SendMessageW(ctl(kChkProtectEnabled), BM_GETCHECK, 0, 0) == BST_CHECKED);

        ProtectionEntry normalized;
        std::wstring err;
        if (!ValidateAndNormalizeProtection(raw, normalized, err)) {
            set(kLblProtectMsg, sysclean::i18n::Text(L"校验失败：") + err);
            set(kLblStatus, err);
            return;
        }
        if (HasDuplicateProtection(policy_.entries, normalized, editingProtectIdx_)) {
            err = sysclean::i18n::Text(L"已存在相同的保护项（类型、路径/扩展名与 WSL 发行版重复）。");
            set(kLblProtectMsg, sysclean::i18n::Text(L"校验失败：") + err);
            set(kLblStatus, err);
            return;
        }

        if (smoke_) {
            set(kLblProtectMsg, sysclean::i18n::Text(L"校验通过（烟雾模式未写入磁盘）。"));
            return;
        }

        bool isEdit = (editingProtectIdx_ >= 0 && editingProtectIdx_ < static_cast<int>(policy_.entries.size()));
        ProtectionEntry backup{};
        if (isEdit) {
            backup = policy_.entries[static_cast<size_t>(editingProtectIdx_)];
            policy_.entries[static_cast<size_t>(editingProtectIdx_)] = normalized;
        } else {
            policy_.entries.push_back(normalized);
        }

        if (!SavePolicyWithMessage(err)) {
            if (isEdit) policy_.entries[static_cast<size_t>(editingProtectIdx_)] = backup;
            else policy_.entries.pop_back();
            set(kLblProtectMsg, sysclean::i18n::Text(L"保存失败：") + err);
            set(kLblStatus, sysclean::i18n::Text(L"保存保护项失败：") + err);
            info(sysclean::i18n::Text(L"保存保护项失败：\n") + err);
            return;
        }

        RefreshProtectList();
        protectDirty_=false;
        protectEditorVisible_=false;
        UpdateProtectKindControls();
        set(kLblProtectMsg, isEdit ? sysclean::i18n::Text(L"已更新并保存保护项。") : sysclean::i18n::Text(L"已添加并保存新保护项。"));
        set(kLblStatus, isEdit ? sysclean::i18n::Text(L"保护项已保存。") : sysclean::i18n::Text(L"已新增保护项。"));
        if (!isEdit) ResetProtectEditor();
    }

    int SelectedProtectPolicyIndex() const {
        int rowIdx = selected(kListProtect);
        if (rowIdx < 0 || rowIdx >= static_cast<int>(filteredProtectIdx_.size())) return -1;
        return static_cast<int>(filteredProtectIdx_[static_cast<size_t>(rowIdx)]);
    }

    void ToggleSelectedProtection() {
        int idx = SelectedProtectPolicyIndex();
        if (idx < 0) {
            set(kLblProtectMsg, sysclean::i18n::Text(L"请先在列表中选择一项保护记录。"));
            return;
        }
        if (smoke_) {
            set(kLblProtectMsg, sysclean::i18n::Text(L"烟雾检查模式：已跳过切换保存。"));
            return;
        }
        auto& entry = policy_.entries[static_cast<size_t>(idx)];
        entry.enabled = !entry.enabled;
        std::wstring err;
        if (!SavePolicyWithMessage(err)) {
            entry.enabled = !entry.enabled;
            set(kLblProtectMsg, sysclean::i18n::Text(L"保存失败：") + err);
            info(sysclean::i18n::Text(L"切换保护项状态失败：\n") + err);
            return;
        }
        RefreshProtectList();
        if (editingProtectIdx_ == idx) LoadProtectEditor(static_cast<size_t>(idx));
        set(kLblProtectMsg, entry.enabled ? sysclean::i18n::Text(L"已启用选中保护项。") : sysclean::i18n::Text(L"已停用选中保护项。"));
    }

    void DeleteSelectedProtection() {
        int idx = SelectedProtectPolicyIndex();
        if (idx < 0) {
            set(kLblProtectMsg, sysclean::i18n::Text(L"请先在列表中选择要删除的保护项。"));
            return;
        }
        if (smoke_) {
            set(kLblProtectMsg, sysclean::i18n::Text(L"烟雾检查模式：已跳过删除。"));
            return;
        }
        const auto target = policy_.entries[static_cast<size_t>(idx)];
        if (!confirm(sysclean::i18n::Text(L"确认删除以下保护项吗？\n\n类型：") + ProtectKindLabel(target.kind) +
                     sysclean::i18n::Text(L"\n内容：") + target.path +
                     (target.distro.empty() ? L"" : (sysclean::i18n::Text(L"\nWSL 发行版：") + target.distro)) +
                     sysclean::i18n::Text(L"\n\n删除后，自动和手动清理将不再保护此对象；此操作不会删除其指向的文件或目录。"))) {
            return;
        }
        policy_.entries.erase(policy_.entries.begin() + idx);
        std::wstring err;
        if (!SavePolicyWithMessage(err)) {
            policy_.entries.insert(policy_.entries.begin() + idx, target);
            set(kLblProtectMsg, sysclean::i18n::Text(L"删除失败：") + err);
            info(sysclean::i18n::Text(L"删除保护项失败：\n") + err);
            return;
        }
        RefreshProtectList();
        protectEditorVisible_ = false;
        ResetProtectEditor();
        set(kLblProtectMsg, sysclean::i18n::Text(L"已删除保护项。"));
    }

    // -----------------------------------------------------------------------
    // Custom Rules View
    // -----------------------------------------------------------------------

    void RefreshRuleList() {
        if (!rulesViewCreated_) return;
        ScopedFlag guard(updatingUi_);
        HWND lv = ctl(kListRules);
        SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
        clear(kListRules);
        for (const auto& r : policy_.rules) {
            row(kListRules, {
                r.enabled ? sysclean::i18n::Text(L"已启用") : sysclean::i18n::Text(L"已停用"),
                r.name,
                r.root,
                r.include.empty() ? L"*" : r.include,
                r.exclude,
                FormatRuleConditions(r)
            });
        }
        SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
        fitListColumns(lv, 2);
        InvalidateRect(lv, nullptr, FALSE);
        set(kLblRuleCount, sysclean::i18n::Text(L"共 ") + FormatCount(policy_.rules.size()) + sysclean::i18n::Text(L" 条规则（不会自动运行）") + sysclean::i18n::Text(L" · 双击或按 Enter 编辑"));
    }

    bool ReadRuleFromEditor(CustomRule& out, std::wstring& err) const {
        out.name = Trim(text(kEdtRuleName));
        out.root = Trim(StripQuotes(Trim(text(kEdtRuleRoot))));
        out.include = Trim(text(kEdtRuleInc));
        out.exclude = Trim(text(kEdtRuleExc));
        out.recursive = (SendMessageW(ctl(kChkRuleRecursive), BM_GETCHECK, 0, 0) == BST_CHECKED);
        out.enabled = (SendMessageW(ctl(kChkRuleEnabled), BM_GETCHECK, 0, 0) == BST_CHECKED);

        if (!ParseRuleDays(text(kEdtRuleDays), out.days, err)) return false;
        if (!ParseRuleSize(text(kEdtRuleMin), out.minBytes, err)) return false;
        if (!ValidateRuleFields(out, err)) return false;
        return true;
    }

    std::wstring TryComputeEditorFingerprint() const {
        CustomRule r;
        std::wstring err;
        if (!ReadRuleFromEditor(r, err)) return L"";
        return RuleMatchFingerprint(r);
    }

    bool IsCurrentEditorPreviewValid() const {
        if (!hasPreview_ || previewFingerprint_.empty()) return false;
        std::wstring curFp = TryComputeEditorFingerprint();
        return !curFp.empty() && curFp == previewFingerprint_;
    }

    void UpdateRuleSaveButton() {
        bool ready = !busy() && IsCurrentEditorPreviewValid();
        EnableWindow(ctl(kBtnRuleSave), ready);
        set(kBtnRuleSave, ready ? sysclean::i18n::Text(L"保存规则") : sysclean::i18n::Text(L"保存规则（需预览）"));
        UpdateRuleStepsAndConditions();
    }

    void InvalidatePreview(const std::wstring& hint) {
        hasPreview_ = false;
        previewFingerprint_.clear();
        previewCreatedUnix_ = 0;
        previewRows_.clear();
        {
            ScopedFlag guard(updatingUi_);
            clear(kListPreview);
        }
        set(kLblPreviewSummary, hint.empty() ? FormatPreviewSummaryText({}, false) : hint);
        UpdateRuleSaveButton();
        UpdatePreviewSummaryAndButtons();
    }

    void OnRuleMatchFieldChanged() {
        if (hasPreview_ && !IsCurrentEditorPreviewValid()) {
            InvalidatePreview(sysclean::i18n::Text(L"匹配条件已变更，请重新点击「预览匹配文件」后再保存或执行。"));
        } else {
            UpdateRuleSaveButton();
        }
    }

    void ResetRuleEditor() {
        ruleDirty_=false;
        ScopedFlag guard(updatingUi_);
        editingRuleIdx_ = -1;
        ruleIsNewOrDup_ = true;
        set(kEdtRuleName, L"");
        set(kEdtRuleRoot, L"");
        set(kEdtRuleInc, L"*");
        set(kEdtRuleExc, L"");
        set(kEdtRuleDays, L"30");
        set(kEdtRuleMin, L"0");
        SendMessageW(ctl(kChkRuleRecursive), BM_SETCHECK, BST_CHECKED, 0);
        SendMessageW(ctl(kChkRuleEnabled), BM_SETCHECK, BST_CHECKED, 0);
        InvalidatePreview(sysclean::i18n::Text(L"新建规则：填写后请先点击「预览匹配文件」，确认无误后再保存。"));
    }

    void LoadRuleEditor(size_t idx) {
        if (idx >= policy_.rules.size()) return;
        ruleEditorVisible_=true; ruleStage_=0; UpdateRuleVisibility();
        ruleDirty_=false;
        ScopedFlag guard(updatingUi_);
        const auto& r = policy_.rules[idx];
        editingRuleIdx_ = static_cast<int>(idx);
        ruleIsNewOrDup_ = false;
        set(kEdtRuleName, r.name);
        set(kEdtRuleRoot, r.root);
        set(kEdtRuleInc, r.include);
        set(kEdtRuleExc, r.exclude);
        set(kEdtRuleDays, std::to_wstring(r.days));
        set(kEdtRuleMin, std::to_wstring(r.minBytes));
        SendMessageW(ctl(kChkRuleRecursive), BM_SETCHECK, r.recursive ? BST_CHECKED : BST_UNCHECKED, 0);
        SendMessageW(ctl(kChkRuleEnabled), BM_SETCHECK, r.enabled ? BST_CHECKED : BST_UNCHECKED, 0);
        InvalidatePreview(sysclean::i18n::Text(L"已载入规则「") + r.name + sysclean::i18n::Text(L"」：修改或保存前请先点击「预览匹配文件」。"));
    }

    void DuplicateSelectedRule() {
        int idx = selected(kListRules);
        if (idx < 0 || idx >= static_cast<int>(policy_.rules.size())) {
            set(kLblStatus, sysclean::i18n::Text(L"请先选择要复制的规则。"));
            return;
        }
        ruleEditorVisible_=true; ruleStage_=0; ruleDirty_=true; UpdateRuleVisibility();
        ScopedFlag guard(updatingUi_);
        const auto& r = policy_.rules[static_cast<size_t>(idx)];
        editingRuleIdx_ = -1;
        ruleIsNewOrDup_ = true;
        set(kEdtRuleName, r.name + sysclean::i18n::Text(L" (副本)"));
        set(kEdtRuleRoot, r.root);
        set(kEdtRuleInc, r.include);
        set(kEdtRuleExc, r.exclude);
        set(kEdtRuleDays, std::to_wstring(r.days));
        set(kEdtRuleMin, std::to_wstring(r.minBytes));
        SendMessageW(ctl(kChkRuleRecursive), BM_SETCHECK, r.recursive ? BST_CHECKED : BST_UNCHECKED, 0);
        SendMessageW(ctl(kChkRuleEnabled), BM_SETCHECK, BST_CHECKED, 0);
        InvalidatePreview(sysclean::i18n::Text(L"已复制规则到编辑区：保存前必须先点击「预览匹配文件」。"));
    }

    void ToggleSelectedRule() {
        int idx = selected(kListRules);
        if (idx < 0 || idx >= static_cast<int>(policy_.rules.size())) {
            set(kLblStatus, sysclean::i18n::Text(L"请先选择要启用/停用的规则。"));
            return;
        }
        if (smoke_) {
            set(kLblStatus, sysclean::i18n::Text(L"烟雾检查模式：已跳过切换保存。"));
            return;
        }
        auto& r = policy_.rules[static_cast<size_t>(idx)];
        r.enabled = !r.enabled;
        std::wstring err;
        if (!SavePolicyWithMessage(err)) {
            r.enabled = !r.enabled;
            set(kLblStatus, sysclean::i18n::Text(L"保存失败：") + err);
            info(sysclean::i18n::Text(L"切换规则状态失败：\n") + err);
            return;
        }
        RefreshRuleList();
        if (editingRuleIdx_ == idx) {
            ScopedFlag guard(updatingUi_);
            SendMessageW(ctl(kChkRuleEnabled), BM_SETCHECK, r.enabled ? BST_CHECKED : BST_UNCHECKED, 0);
        }
        set(kLblStatus, r.enabled ? sysclean::i18n::Text(L"已启用规则（不会自动执行）。") : sysclean::i18n::Text(L"已停用规则。"));
    }

    void DeleteSelectedRule() {
        int idx = selected(kListRules);
        if (idx < 0 || idx >= static_cast<int>(policy_.rules.size())) {
            set(kLblStatus, sysclean::i18n::Text(L"请先选择要删除的规则。"));
            return;
        }
        if (smoke_) {
            set(kLblStatus, sysclean::i18n::Text(L"烟雾检查模式：已跳过删除。"));
            return;
        }
        const CustomRule backup = policy_.rules[static_cast<size_t>(idx)];
        if (!confirm(sysclean::i18n::Text(L"确认删除自定义规则「") + backup.name + sysclean::i18n::Text(L"」吗？"))) {
            return;
        }
        policy_.rules.erase(policy_.rules.begin() + idx);
        std::wstring err;
        if (!SavePolicyWithMessage(err)) {
            policy_.rules.insert(policy_.rules.begin() + idx, backup);
            set(kLblStatus, sysclean::i18n::Text(L"删除失败：") + err);
            info(sysclean::i18n::Text(L"删除规则失败：\n") + err);
            return;
        }
        RefreshRuleList();
        ResetRuleEditor();
        set(kLblStatus, sysclean::i18n::Text(L"已删除规则「") + backup.name + L"」。");
    }

    void SaveRuleFromEditor() {
        CustomRule rule;
        std::wstring err;
        if (!ReadRuleFromEditor(rule, err)) {
            set(kLblStatus, err);
            if (!smoke_) info(sysclean::i18n::Text(L"规则校验失败：\n") + err);
            return;
        }
        if (!IsCurrentEditorPreviewValid()) {
            set(kLblStatus, sysclean::i18n::Text(L"保存前必须针对当前匹配条件执行一次成功的预览。"));
            UpdateRuleSaveButton();
            return;
        }
        if (!policy_.ValidateRule(rule, err)) {
            set(kLblStatus, sysclean::i18n::Text(L"策略校验失败：") + err);
            if (!smoke_) info(sysclean::i18n::Text(L"策略校验失败：\n") + err);
            return;
        }
        if (smoke_) {
            set(kLblStatus, sysclean::i18n::Text(L"烟雾检查模式：已跳过保存规则。"));
            return;
        }

        bool isEdit = (!ruleIsNewOrDup_ && editingRuleIdx_ >= 0 &&
                       editingRuleIdx_ < static_cast<int>(policy_.rules.size()));
        CustomRule backup{};
        if (isEdit) {
            backup = policy_.rules[static_cast<size_t>(editingRuleIdx_)];
            policy_.rules[static_cast<size_t>(editingRuleIdx_)] = rule;
        } else {
            policy_.rules.push_back(rule);
            editingRuleIdx_ = static_cast<int>(policy_.rules.size()) - 1;
            ruleIsNewOrDup_ = false;
        }

        if (!SavePolicyWithMessage(err)) {
            if (isEdit) policy_.rules[static_cast<size_t>(editingRuleIdx_)] = backup;
            else {
                policy_.rules.pop_back();
                editingRuleIdx_ = -1;
                ruleIsNewOrDup_ = true;
            }
            set(kLblStatus, sysclean::i18n::Text(L"保存规则失败：") + err);
            info(sysclean::i18n::Text(L"保存规则失败：\n") + err);
            return;
        }

        RefreshRuleList();
        set(kLblStatus, sysclean::i18n::Text(L"规则「") + rule.name + sysclean::i18n::Text(L"」已保存（规则不会自动执行）。"));
        ruleDirty_=false;
        ruleEditorVisible_=false; UpdateRuleVisibility();
    }

    // -----------------------------------------------------------------------
    // Async Preview
    // -----------------------------------------------------------------------

    void StartRulePreview() {
        if (busy()) return;
        if (smoke_) {
            set(kLblStatus, sysclean::i18n::Text(L"烟雾检查模式：已跳过预览扫描。"));
            return;
        }

        CustomRule rule;
        std::wstring err;
        if (!ReadRuleFromEditor(rule, err)) {
            set(kLblStatus, err);
            info(sysclean::i18n::Text(L"无法预览：\n") + err);
            return;
        }

        ProtectionPolicy policyCopy = policy_;
        std::wstring fp = RuleMatchFingerprint(rule);

        ruleStage_=1; UpdateRuleVisibility();

        InvalidatePreview(sysclean::i18n::Text(L"正在异步预览匹配文件，请稍候..."));
        set(kLblStatus, sysclean::i18n::Text(L"正在扫描预览规则「") + rule.name + L"」...");
        pendingPreviewRows_.clear();
        pendingPreviewErr_.clear();
        pendingPreviewFp_ = fp;
        pendingPreviewRule_ = rule;
        pendingPreviewCancelled_ = false;
        pendingPreviewRuleValid_ = false;
        UpdateBusyState(true);

        async(
            [this, policyCopy, rule]() {
                std::wstring errLocal;
                if (!policyCopy.ValidateRule(rule, errLocal)) {
                    pendingPreviewErr_ = errLocal.empty() ? sysclean::i18n::Text(L"规则校验未通过。") : errLocal;
                    pendingPreviewRuleValid_ = false;
                    return;
                }
                pendingPreviewRuleValid_ = true;

                std::vector<CleanItem> items = policyCopy.Preview(rule, cancel, errLocal);
                pendingPreviewErr_ = errLocal;
                if (cancel.load(std::memory_order_relaxed)) {
                    pendingPreviewCancelled_ = true;
                    return;
                }

                std::vector<PreviewRow> rows;
                rows.reserve(items.size());
                int64_t minAgeSec = static_cast<int64_t>(rule.days) * 86400LL;

                for (const auto& item : items) {
                    if (cancel.load(std::memory_order_relaxed)) {
                        pendingPreviewCancelled_ = true;
                        break;
                    }
                    PreviewRow pr;
                    pr.path = item.path;
                    pr.sizeBytes = item.sizeBytes;
                    pr.lastModifiedUnix = item.lastModifiedUnix;
                    pr.checked = false; // MUST default to unchecked

                    if (item.actionKind != ItemActionKind::RemoveFile) {
                        pr.eligible = false;
                        pr.skipReason = sysclean::i18n::Text(L"安全跳过：仅支持单个文件");
                        rows.push_back(std::move(pr));
                        continue;
                    }
                    if (policyCopy.Blocks(item.path, false)) {
                        pr.eligible = false;
                        pr.skipReason = sysclean::i18n::Text(L"安全跳过：命中白名单保护");
                        rows.push_back(std::move(pr));
                        continue;
                    }

                    std::wstring shellPath;
                    RecycleItemStatus rcStatus = RecycleItemStatus::Failed;
                    if (!IsPathSupportedForRecycleBin(item.path, shellPath, rcStatus, true)) {
                        pr.eligible = false;
                        pr.skipReason = sysclean::i18n::Text(L"安全跳过：路径不支持回收站或不存在");
                        rows.push_back(std::move(pr));
                        continue;
                    }

                    FileIdentity id{};
                    int64_t ageSec = 0;
                    std::wstring idReason;
                    if (!CaptureFileIdentity(item.path, id, ageSec, idReason)) {
                        pr.eligible = false;
                        pr.skipReason = sysclean::i18n::Text(L"安全跳过：") + idReason;
                        rows.push_back(std::move(pr));
                        continue;
                    }

                    if (id.sizeBytes < rule.minBytes) {
                        pr.eligible = false;
                        pr.sizeBytes = id.sizeBytes;
                        pr.lastModifiedUnix = id.lastWriteUnix;
                        pr.skipReason = sysclean::i18n::Text(L"安全跳过：小于规则最小大小");
                        rows.push_back(std::move(pr));
                        continue;
                    }
                    if (ageSec < minAgeSec) {
                        pr.eligible = false;
                        pr.sizeBytes = id.sizeBytes;
                        pr.lastModifiedUnix = id.lastWriteUnix;
                        pr.skipReason = sysclean::i18n::Text(L"安全跳过：未达到规则最小天数");
                        rows.push_back(std::move(pr));
                        continue;
                    }

                    pr.eligible = true;
                    pr.identity = id;
                    pr.sizeBytes = id.sizeBytes;
                    pr.lastModifiedUnix = id.lastWriteUnix;
                    pr.skipReason = sysclean::i18n::Text(L"可勾选（默认未选）");
                    rows.push_back(std::move(pr));
                }

                pendingPreviewRows_ = std::move(rows);
            },
            [this]() {
                if (!IsWindow(hwnd)) return;
                if (pendingPreviewCancelled_) {
                    InvalidatePreview(sysclean::i18n::Text(L"预览已取消。"));
                    set(kLblStatus, sysclean::i18n::Text(L"预览操作已取消。"));
                    UpdateBusyState(false);
                    return;
                }
                if (!pendingPreviewRuleValid_ || !pendingPreviewErr_.empty()) {
                    InvalidatePreview(sysclean::i18n::Text(L"预览失败：") + pendingPreviewErr_);
                    set(kLblStatus, sysclean::i18n::Text(L"预览校验失败：") + pendingPreviewErr_);
                    UpdateBusyState(false);
                    return;
                }

                previewRows_ = std::move(pendingPreviewRows_);
                previewFingerprint_ = pendingPreviewFp_;
                previewRuleSnapshot_ = pendingPreviewRule_;
                previewCreatedUnix_ = NowUnixSeconds();
                hasPreview_ = true;

                PopulatePreviewList();
                UpdateBusyState(false);

                std::wstring status = sysclean::i18n::Text(L"预览完成，所有项目默认未勾选。");
                if (!pendingPreviewErr_.empty()) {
                    status += sysclean::i18n::Text(L" 提示：") + pendingPreviewErr_;
                }
                set(kLblStatus, status);
            });
    }

    void PopulatePreviewList() {
        if (!rulesViewCreated_) return;
        ScopedFlag guard(updatingUi_);
        HWND lv = ctl(kListPreview);
        SendMessageW(lv, WM_SETREDRAW, FALSE, 0);
        clear(kListPreview);
        for (size_t i = 0; i < previewRows_.size(); ++i) {
            const auto& pr = previewRows_[i];
            int rIdx = row(kListPreview, {
                pr.path,
                pr.eligible ? sysclean::i18n::Text(L"可清理") : sysclean::i18n::Text(L"已跳过"),
                FormatBytes(pr.sizeBytes),
                FormatUnixLocal(pr.lastModifiedUnix),
                pr.skipReason
            });
            ListView_SetCheckState(lv, rIdx, FALSE);
        }
        SendMessageW(lv, WM_SETREDRAW, TRUE, 0);
        fitListColumns(lv, 0);
        InvalidateRect(lv, nullptr, FALSE);
        UpdatePreviewSummaryAndButtons();
    }

    void ClearPreviewChecks() {
        ScopedFlag guard(updatingUi_);
        HWND lv = ctl(kListPreview);
        for (size_t i = 0; i < previewRows_.size(); ++i) {
            previewRows_[i].checked = false;
            ListView_SetCheckState(lv, static_cast<int>(i), FALSE);
        }
        UpdatePreviewSummaryAndButtons();
    }

    void UpdatePreviewSummaryAndButtons() {
        PreviewSummary s = ComputePreviewSummary(previewRows_);
        set(kLblPreviewSummary, FormatPreviewSummaryText(s, hasPreview_));
        set(kBtnPrevExec, sysclean::i18n::Text(L"移入回收站（已选 ") + FormatCount(s.checkedCount) + L"）");
        bool canExec = !busy() && hasPreview_ && IsCurrentEditorPreviewValid() && s.checkedCount > 0;
        EnableWindow(ctl(kBtnPrevExec), canExec);
        ShowWindow(ctl(kBtnPrevExec), activeView_==1 && ruleEditorVisible_ && ruleStage_==1 && s.checkedCount>0?SW_SHOW:SW_HIDE);
        EnableWindow(ctl(kBtnPrevClear), !busy() && hasPreview_ && s.checkedCount > 0);
    }

    // -----------------------------------------------------------------------
    // Fresh Revalidation + Recycle Bin Execution
    // -----------------------------------------------------------------------

    void ExecuteCheckedPreviewItems() {
        if (busy()) return;
        if (smoke_) {
            set(kLblStatus, sysclean::i18n::Text(L"烟雾检查模式：已跳过执行。"));
            return;
        }
        if (!hasPreview_ || !IsCurrentEditorPreviewValid()) {
            set(kLblStatus, sysclean::i18n::Text(L"预览已失效或规则条件已修改，请重新预览。"));
            UpdatePreviewSummaryAndButtons();
            return;
        }
        if (!IsPreviewFresh(NowUnixSeconds(), previewCreatedUnix_, kMaxPreviewAgeSeconds)) {
            InvalidatePreview(sysclean::i18n::Text(L"预览结果已过期（超过 10 分钟），请重新预览后再执行。"));
            set(kLblStatus, sysclean::i18n::Text(L"预览已过期，请重新预览。"));
            return;
        }

        std::vector<size_t> checkedIdx = CollectExecutableRowIndices(previewRows_);
        if (checkedIdx.empty()) {
            set(kLblStatus, sysclean::i18n::Text(L"未勾选任何可清理文件。"));
            return;
        }

        uint64_t checkedBytes = 0;
        std::vector<PreviewRow> selectedSnapshot;
        selectedSnapshot.reserve(checkedIdx.size());
        for (size_t i : checkedIdx) {
            checkedBytes += previewRows_[i].sizeBytes;
            selectedSnapshot.push_back(previewRows_[i]);
        }

        std::wstring confirmMsg =
            sysclean::i18n::Text(L"即将把规则「") + previewRuleSnapshot_.name + sysclean::i18n::Text(L"」中明确勾选的 ") +
            FormatCount(selectedSnapshot.size()) + sysclean::i18n::Text(L" 个文件（共 ") + FormatBytes(checkedBytes) +
            sysclean::i18n::Text(L"）移入回收站。\n\n"
            L"• 执行前将重新校验每个文件的身份、大小、修改时间与白名单保护。\n"
            L"• 仅使用回收站模式（useRecycleBin = true），不会永久删除。\n"
            L"• 自定义规则不会自动运行。\n\n"
            L"确认继续吗？");
        if (!confirm(confirmMsg)) {
            return;
        }

        ProtectionPolicy policyCopy = policy_;
        CustomRule ruleCopy = previewRuleSnapshot_;
        pendingCleanReport_ = {};
        pendingRevalSkipped_ = 0;
        pendingRevalNotes_.clear();
        pendingCleanRan_ = false;
        pendingCleanCancelled_ = false;
        pendingCleanErr_.clear();

        set(kLblStatus, sysclean::i18n::Text(L"正在重新校验文件身份并移入回收站..."));
        UpdateBusyState(true);

        async(
            [this, policyCopy, ruleCopy, selectedSnapshot]() {
                std::wstring errLocal;
                if (!policyCopy.ValidateRule(ruleCopy, errLocal)) {
                    pendingCleanErr_ = sysclean::i18n::Text(L"规则校验失败，已中止执行：") + errLocal;
                    return;
                }

                ScanReport report;
                RuleResult rr;
                rr.id = "custom_rule_exec";
                rr.category = CategoryId::SysTemp;
                rr.name = ruleCopy.name;
                rr.description = sysclean::i18n::Text(L"自定义规则手动勾选执行");
                rr.risk = RiskLevel::Moderate;

                size_t skipped = 0;
                std::vector<std::wstring> notes;

                for (const auto& snap : selectedSnapshot) {
                    if (cancel.load(std::memory_order_relaxed)) {
                        pendingCleanCancelled_ = true;
                        break;
                    }
                    if (policyCopy.Blocks(snap.path, false)) {
                        ++skipped;
                        if (notes.size() < 5) notes.push_back(sysclean::i18n::Text(L"白名单跳过: ") + GetFileName(snap.path));
                        continue;
                    }

                    std::wstring shellPath;
                    RecycleItemStatus rcStatus = RecycleItemStatus::Failed;
                    if (!IsPathSupportedForRecycleBin(snap.path, shellPath, rcStatus, true)) {
                        ++skipped;
                        if (notes.size() < 5) notes.push_back(sysclean::i18n::Text(L"不支持回收站或缺失: ") + GetFileName(snap.path));
                        continue;
                    }

                    FileIdentity freshId{};
                    int64_t ageSec = 0;
                    std::wstring reason;
                    if (!CaptureFileIdentity(snap.path, freshId, ageSec, reason)) {
                        ++skipped;
                        if (notes.size() < 5) notes.push_back(reason + L": " + GetFileName(snap.path));
                        continue;
                    }
                    if (!VerifyIdentityMatchesAndConstraints(snap.identity, freshId, ruleCopy, ageSec, reason)) {
                        ++skipped;
                        if (notes.size() < 5) notes.push_back(reason + L": " + GetFileName(snap.path));
                        continue;
                    }

                    CleanItem ci;
                    ci.path = snap.path;
                    ci.detail = sysclean::i18n::Text(L"自定义规则：") + ruleCopy.name;
                    ci.volumeSerial = freshId.volumeSerial;
                    ci.fileIndex = CombineFileSize(freshId.fileIndexHigh,freshId.fileIndexLow);
                    ci.creationTimeRaw = freshId.creationTimeRaw;
                    ci.writeTimeRaw = CombineFileSize(freshId.lastWriteHigh,freshId.lastWriteLow);
                    ci.hasIdentity = freshId.valid;
                    ci.sizeBytes = freshId.sizeBytes;
                    ci.lastModifiedUnix = freshId.lastWriteUnix;
                    ci.actionKind = ItemActionKind::RemoveFile;
                    ci.selected = true;
                    ci.cleaned = false;
                    rr.items.push_back(std::move(ci));
                }

                pendingRevalSkipped_ = skipped;
                pendingRevalNotes_ = std::move(notes);

                if (pendingCleanCancelled_ || rr.items.empty()) {
                    return;
                }

                report.rules.push_back(std::move(rr));
                CleanOptions opts;
                opts.useRecycleBin = true;
                opts.dryRun = false;
                opts.backupRegistry = false;

                Engine engine;
                pendingCleanReport_ = engine.Clean(report, opts, cancel);
                pendingRevalSkipped_ += pendingCleanReport_.itemsSkippedChanged + pendingCleanReport_.itemsSkippedProtectedAtClean;
                pendingCleanRan_ = true;
            },
            [this]() {
                if (!IsWindow(hwnd)) return;

                if (!pendingCleanErr_.empty()) {
                    set(kLblStatus, pendingCleanErr_);
                    UpdateBusyState(false);
                    info(pendingCleanErr_);
                    return;
                }

                // Invalidate executed preview so user cannot blindly re-run stale items
                InvalidatePreview(sysclean::i18n::Text(L"执行已完成。如需继续清理，请重新点击「预览匹配文件」。"));
                UpdateBusyState(false);

                std::wstring summary;
                if (pendingCleanCancelled_) {
                    summary = sysclean::i18n::Text(L"操作已取消。");
                } else if (!pendingCleanRan_) {
                    summary = sysclean::i18n::Text(L"没有任何文件通过执行前重新校验。\n校验跳过：") +
                              FormatCount(pendingRevalSkipped_) + sysclean::i18n::Text(L" 项。");
                } else {
                    const auto& r = pendingCleanReport_;
                    summary = sysclean::i18n::Text(L"已移入回收站：") + FormatCount(r.itemsRecycled) + sysclean::i18n::Text(L" 项（") +
                              FormatBytes(r.bytesRecycled) + sysclean::i18n::Text(L"）\n"
                              L"校验跳过（变更/保护/条件不符）：") + FormatCount(pendingRevalSkipped_) + sysclean::i18n::Text(L" 项\n"
                              L"占用/权限跳过：") + FormatCount(r.itemsSkippedLocked) + sysclean::i18n::Text(L" 项\n"
                              L"回收站不支持跳过：") + FormatCount(r.itemsSkippedUnsupported) + sysclean::i18n::Text(L" 项\n"
                              L"错误数：") + FormatCount(r.errorsCount) + sysclean::i18n::Text(L" 项");
                    if (r.cancelled) summary += sysclean::i18n::Text(L"\n状态：部分执行后已取消。");
                    for (const auto& n : r.notes) {
                        summary += L"\n• " + n;
                    }
                }
                for (const auto& n : pendingRevalNotes_) {
                    summary += L"\n• " + n;
                }

                set(kLblStatus, sysclean::i18n::Text(L"移入回收站 ") + FormatCount(pendingCleanReport_.itemsRecycled) +
                                sysclean::i18n::Text(L" 项（") + FormatBytes(pendingCleanReport_.bytesRecycled) +
                                sysclean::i18n::Text(L"），校验跳过 ") + FormatCount(pendingRevalSkipped_) +
                                sysclean::i18n::Text(L" 项，锁定 ") + FormatCount(pendingCleanReport_.itemsSkippedLocked) +
                                sysclean::i18n::Text(L" 项，错误 ") + FormatCount(pendingCleanReport_.errorsCount) + sysclean::i18n::Text(L" 项。"));
                info(summary);
            });
    }
};

} // namespace

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

void ShowSettings(HWND parent, bool dark, bool smoke) {
    SettingsWindow win(smoke);
    win.show(parent, dark, sysclean::i18n::Text(L"SysClean 设置 — 白名单与自定义规则"), 1000, 700, smoke);
}
std::unique_ptr<ToolWindow> MakeSettings(bool smoke) { return std::make_unique<SettingsWindow>(smoke); }

bool TestSettingsUI(std::string& error) {
    auto fail = [&](const std::string& msg) {
        error = msg;
        return false;
    };

    // 1. Protection entry validation & normalization
    {
        ProtectionEntry in{}, out{};
        std::wstring err;

        in = {ProtectKind::File, L"  \"C:/Users/Test/keep.txt\"  ", L"", true};
        if (!ValidateAndNormalizeProtection(in, out, err) || out.path != L"C:\\Users\\Test\\keep.txt") {
            return fail("Expected valid file path to normalize slashes and strip quotes.");
        }

        in = {ProtectKind::Directory, L"D:\\Projects\\Demo\\", L"", true};
        if (!ValidateAndNormalizeProtection(in, out, err) || out.path != L"D:\\Projects\\Demo") {
            return fail("Expected directory trailing slash to be trimmed.");
        }

        in = {ProtectKind::Directory, L"C:\\", L"", true};
        if (!ValidateAndNormalizeProtection(in, out, err) || out.path != L"C:\\") {
            return fail("Expected drive root directory to keep trailing slash.");
        }

        in = {ProtectKind::File, L"C:\\", L"", true};
        if (ValidateAndNormalizeProtection(in, out, err)) {
            return fail("Drive root should be rejected for File protection kind.");
        }

        in = {ProtectKind::File, L"relative\\file.txt", L"", true};
        if (ValidateAndNormalizeProtection(in, out, err)) {
            return fail("Relative Windows path should be rejected.");
        }

        in = {ProtectKind::File, L"C:\\temp\\*.log", L"", true};
        if (ValidateAndNormalizeProtection(in, out, err)) {
            return fail("Wildcard path should be rejected.");
        }

        in = {ProtectKind::Extension, L"  LOG  ", L"", true};
        if (!ValidateAndNormalizeProtection(in, out, err) || out.path != L".log") {
            return fail("Extension should normalize to lowercase with leading dot.");
        }

        in = {ProtectKind::Extension, L".", L"", true};
        if (ValidateAndNormalizeProtection(in, out, err)) {
            return fail("Bare dot extension should be rejected.");
        }

        in = {ProtectKind::Extension, L"a/b", L"", true};
        if (ValidateAndNormalizeProtection(in, out, err)) {
            return fail("Extension containing slash should be rejected.");
        }

        in = {ProtectKind::Directory, L"/home/user/data/", L"Ubuntu", true};
        if (!ValidateAndNormalizeProtection(in, out, err) || out.path != L"/home/user/data" || out.distro != L"Ubuntu") {
            return fail("POSIX path with valid WSL distro should succeed.");
        }

        in = {ProtectKind::Directory, L"/home/user/data", L"", true};
        if (ValidateAndNormalizeProtection(in, out, err)) {
            return fail("POSIX path without WSL distro should be rejected.");
        }

        in = {ProtectKind::Directory, L"/home/user", L"Ubuntu/22", true};
        if (ValidateAndNormalizeProtection(in, out, err)) {
            return fail("Invalid WSL distro name should be rejected.");
        }

        std::vector<ProtectionEntry> list = {
            {ProtectKind::Extension, L".log", L"", true},
            {ProtectKind::File, L"C:\\Keep\\a.txt", L"", true}
        };
        if (!HasDuplicateProtection(list, {ProtectKind::Extension, L".LOG", L"", true})) {
            return fail("Case-insensitive duplicate extension should be detected.");
        }
        if (HasDuplicateProtection(list, {ProtectKind::Extension, L".LOG", L"", true}, 0)) {
            return fail("Self index should be ignored in duplicate check.");
        }
        if (!MatchesProtectionFilter(list[1], L"keep")) {
            return fail("Protection filter should match path substring.");
        }
        if (MatchesProtectionFilter(list[1], L"nonexistent")) {
            return fail("Protection filter should reject non-matching query.");
        }
    }

    // 2. Rule days & size parsing + validation + fingerprint
    {
        int days = -1;
        uint64_t bytes = 0;
        std::wstring err;

        if (!ParseRuleDays(L"0", days, err) || days != 0) return fail("ParseRuleDays failed for 0.");
        if (!ParseRuleDays(L" 30 ", days, err) || days != 30) return fail("ParseRuleDays failed for 30.");
        if (ParseRuleDays(L"-5", days, err)) return fail("ParseRuleDays should reject negative values.");
        if (ParseRuleDays(L"12d", days, err)) return fail("ParseRuleDays should reject non-digit suffix.");
        if (ParseRuleDays(L"40000", days, err)) return fail("ParseRuleDays should reject values > 36500.");

        if (!ParseRuleSize(L"", bytes, err) || bytes != 0) return fail("ParseRuleSize empty should yield 0.");
        if (!ParseRuleSize(L"1024", bytes, err) || bytes != 1024) return fail("ParseRuleSize failed for bytes.");
        if (!ParseRuleSize(L"2 KB", bytes, err) || bytes != 2048) return fail("ParseRuleSize failed for KB.");
        if (!ParseRuleSize(L"3MB", bytes, err) || bytes != 3ULL * 1024 * 1024) return fail("ParseRuleSize failed for MB.");
        if (!ParseRuleSize(L"1gb", bytes, err) || bytes != 1024ULL * 1024 * 1024) return fail("ParseRuleSize failed for gb.");
        if (ParseRuleSize(L"abc", bytes, err)) return fail("ParseRuleSize should reject garbage.");
        if (ParseRuleSize(L"10XB", bytes, err)) return fail("ParseRuleSize should reject unknown units.");

        CustomRule r1{L"日志清理", L"C:\\Logs", L"*.log", L"keep*.log", 30, 1024, true, true};
        if (!ValidateRuleFields(r1, err)) return fail("Expected valid rule to pass ValidateRuleFields.");

        CustomRule r2 = r1;
        r2.name = L"不同名称";
        r2.enabled = false;
        if (RuleMatchFingerprint(r1) != RuleMatchFingerprint(r2)) {
            return fail("Fingerprint should match when only name/enabled differ.");
        }

        CustomRule r3 = r1;
        r3.days = 15;
        if (RuleMatchFingerprint(r1) == RuleMatchFingerprint(r3)) {
            return fail("Fingerprint must change when days change.");
        }

        CustomRule r4 = r1;
        r4.minBytes = 2048;
        if (RuleMatchFingerprint(r1) == RuleMatchFingerprint(r4)) {
            return fail("Fingerprint must change when minBytes change.");
        }

        CustomRule r5 = r1;
        r5.recursive = false;
        if (RuleMatchFingerprint(r1) == RuleMatchFingerprint(r5)) {
            return fail("Fingerprint must change when recursive changes.");
        }

        CustomRule bad = r1;
        bad.root = L"logs";
        if (ValidateRuleFields(bad, err)) return fail("Relative rule root should be rejected.");
    }

    // 3. Preview model, safety skip guard, freshness & identity revalidation
    {
        FileIdentity id{true, 111, 22, 33, 4096, 100, 200, 1700000000};
        PreviewRow eligibleUnchecked{L"C:\\Logs\\a.log", 4096, 1700000000, id, true, false, L""};
        PreviewRow eligibleChecked{L"C:\\Logs\\b.log", 2048, 1700000000, id, true, true, L""};
        PreviewRow skippedRow{L"C:\\Logs\\keep.log", 1024, 1700000000, {}, false, true, L"白名单保护"};

        std::vector<PreviewRow> rows = {eligibleUnchecked, eligibleChecked, skippedRow};
        if (CanCheckPreviewRow(skippedRow)) {
            return fail("Safety-skipped row must not be checkable.");
        }

        PreviewSummary s = ComputePreviewSummary(rows);
        if (s.totalCount != 3 || s.eligibleCount != 2 || s.skippedCount != 1 ||
            s.checkedCount != 1 || s.checkedBytes != 2048 || s.eligibleBytes != 6144) {
            return fail("ComputePreviewSummary returned incorrect counts or bytes.");
        }

        auto execIdx = CollectExecutableRowIndices(rows);
        if (execIdx.size() != 1 || execIdx[0] != 1) {
            return fail("CollectExecutableRowIndices must only include explicitly checked eligible rows.");
        }

        if (!IsPreviewFresh(1700000300, 1700000000, 600)) {
            return fail("Expected recent preview to be fresh.");
        }
        if (IsPreviewFresh(1700000700, 1700000000, 600)) {
            return fail("Expected expired preview not to be fresh.");
        }
        if (IsPreviewFresh(1699999999, 1700000000, 600)) {
            return fail("Expected clock-skewed preview not to be fresh.");
        }

        CustomRule rule{L"R", L"C:\\Logs", L"*.log", L"", 7, 1024, true, true};
        std::wstring reason;
        if (!VerifyIdentityMatchesAndConstraints(id, id, rule, 8 * 86400LL, reason)) {
            return fail("Identical file identity meeting constraints should pass verification.");
        }

        FileIdentity changedIdx = id;
        changedIdx.fileIndexLow += 1;
        if (VerifyIdentityMatchesAndConstraints(id, changedIdx, rule, 8 * 86400LL, reason)) {
            return fail("Changed file index must fail identity verification.");
        }

        FileIdentity changedSize = id;
        changedSize.sizeBytes += 1;
        if (VerifyIdentityMatchesAndConstraints(id, changedSize, rule, 8 * 86400LL, reason)) {
            return fail("Changed size must fail identity verification.");
        }

        FileIdentity changedTime = id;
        changedTime.lastWriteLow += 1;
        if (VerifyIdentityMatchesAndConstraints(id, changedTime, rule, 8 * 86400LL, reason)) {
            return fail("Changed write time must fail identity verification.");
        }

        if (VerifyIdentityMatchesAndConstraints(id, id, rule, 6 * 86400LL, reason)) {
            return fail("File younger than rule days must fail verification.");
        }
    }

    error.clear();
    return true;
}

} // namespace sysclean::ui
