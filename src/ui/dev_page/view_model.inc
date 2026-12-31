enum DevFilterMode : int {
    kFilterAll = 0, kFilterCleanable, kFilterPreviewOnly, kFilterBlocked,
    kFilterWindows, kFilterWsl, kFilterProject
};

struct DevDisplayRow { bool isGroup = false; size_t groupIdx = 0; size_t itemIdx = 0; };
struct DevConfirmSummary {
    std::wstring message;
    bool hasWsl = false;
    size_t winCount = 0, wslCount = 0;
    uint64_t winBytes = 0, wslBytes = 0;
};
struct GroupSelStats { size_t changed = 0, skipped = 0; };

int ClampOldLogDays(int days) { return (std::max)(kDevOldLogDays, days); }

bool IsPreviewOnlyTarget(const DevTarget& t) {
    if (t.reportOnly || !t.canClean) return true;
    return t.kind == DevItemKind::ProjectDependencies ||
           t.kind == DevItemKind::LocalRepositoryReport ||
           t.kind == DevItemKind::DockerReclaimable ||
           t.kind == DevItemKind::ModelData;
}

bool IsSelectableForClean(const DevTarget& t) {
    return !t.cleaned && !t.blockedByPolicy && !IsPreviewOnlyTarget(t);
}

std::wstring FormatAgeText(uint64_t lastModUnix, uint64_t nowUnix) {
    if (!lastModUnix || !nowUnix || lastModUnix > nowUnix) return sysclean::i18n::Text(L"未知");
    uint64_t days = (nowUnix - lastModUnix) / 86400ULL;
    if (days == 0) return sysclean::i18n::Text(L"今日");
    if (days < 60) return std::to_wstring(days) + sysclean::i18n::Text(L" 天前");
    if (days < 730) return std::to_wstring(days / 30) + sysclean::i18n::Text(L" 个月前");
    return std::to_wstring(days / 365) + sysclean::i18n::Text(L" 年前");
}

std::wstring FormatRiskBadge(const DevTarget& t) {
    if (t.cleaned) return sysclean::i18n::Text(L"已清理");
    if (t.blockedByPolicy) return sysclean::i18n::Text(L"策略已阻止");
    if (IsPreviewOnlyTarget(t)) return sysclean::i18n::Text(L"仅预览（只读）");
    if (t.scope == DevScope::Wsl) return sysclean::i18n::Text(L"高风险 · WSL永久删除");
    return t.isOldLog ? sysclean::i18n::Text(L"低风险 · 旧日志回收") : sysclean::i18n::Text(L"低风险 · 回收站");
}

std::wstring FormatScopeCell(DevScope s, const std::wstring& distro) {
    return s == DevScope::Wsl ? (distro.empty() ? L"WSL" : L"WSL: " + distro)
                              : DevEnvironmentScanner::ScopeDisplayName(s);
}

bool TargetMatchesFilter(const DevTarget& t, int mode) {
    switch (mode) {
        case kFilterCleanable:   return IsSelectableForClean(t);
        case kFilterPreviewOnly: return IsPreviewOnlyTarget(t);
        case kFilterBlocked:     return t.blockedByPolicy;
        case kFilterWindows:     return t.scope == DevScope::Windows;
        case kFilterWsl:         return t.scope == DevScope::Wsl;
        case kFilterProject:     return t.scope == DevScope::Project;
        default:                 return true;
    }
}

std::vector<DevDisplayRow> BuildDevDisplayRows(const DevScanResult& scan, int mode) {
    std::vector<DevDisplayRow> rows;
    for (size_t gi = 0; gi < scan.groups.size(); ++gi) {
        const auto& g = scan.groups[gi];
        std::vector<size_t> matched;
        for (size_t ii = 0; ii < g.items.size(); ++ii)
            if (TargetMatchesFilter(g.items[ii], mode)) matched.push_back(ii);
        if (matched.empty()) continue;
        rows.push_back({true, gi, 0});
        if (g.expanded)
            for (size_t ii : matched) rows.push_back({false, gi, ii});
    }
    return rows;
}

bool SetItemSelection(DevTarget& item, bool select, std::wstring& outReason) {
    outReason.clear();
    if (!select) { bool c = item.selected; item.selected = false; return c; }
    if (item.cleaned) { item.selected = false; outReason = sysclean::i18n::Text(L"该项已完成清理。"); return false; }
    if (item.blockedByPolicy) {
        item.selected = false;
        outReason = sysclean::i18n::Text(L"该项被保护策略阻止") + (item.blockedReason.empty() ? L"。" : L"：" + item.blockedReason);
        return false;
    }
    if (IsPreviewOnlyTarget(item)) {
        item.selected = false;
        outReason = item.kind == DevItemKind::ProjectDependencies   ? sysclean::i18n::Text(L"项目依赖目录仅预览，禁止清理。")
                  : item.kind == DevItemKind::LocalRepositoryReport ? sysclean::i18n::Text(L"本地仓库报告仅审计，禁止清理。")
                  : item.kind == DevItemKind::DockerReclaimable     ? sysclean::i18n::Text(L"Docker 可回收项仅预览。")
                  : item.kind == DevItemKind::ModelData             ? sysclean::i18n::Text(L"AI 模型数据仅预览，禁止删除。")
                                                                    : sysclean::i18n::Text(L"该项仅预览（只读），禁止勾选。");
        return false;
    }
    bool c = !item.selected; item.selected = true; return c;
}

GroupSelStats SetGroupSelection(DevToolGroup& g, bool select) {
    GroupSelStats st;
    for (auto& it : g.items) {
        if (!select) { if (it.selected) { it.selected = false; ++st.changed; } continue; }
        if (IsSelectableForClean(it)) { if (!it.selected) { it.selected = true; ++st.changed; } }
        else if (!it.cleaned) { it.selected = false; ++st.skipped; }
    }
    return st;
}

DevConfirmSummary BuildCleanConfirmMessage(const DevScanResult& scan) {
    DevConfirmSummary cs;
    std::vector<std::wstring> distros;
    for (const auto& g : scan.groups) {
        for (const auto& it : g.items) {
            if (!it.selected || !IsSelectableForClean(it)) continue;
            if (it.scope == DevScope::Wsl) {
                cs.hasWsl = true; ++cs.wslCount; cs.wslBytes += it.sizeBytes;
                std::wstring d = it.distro.empty() ? sysclean::i18n::Text(L"(未命名)") : it.distro;
                if (std::find(distros.begin(), distros.end(), d) == distros.end()) distros.push_back(d);
            } else { ++cs.winCount; cs.winBytes += it.sizeBytes; }
        }
    }
    std::wstring msg = sysclean::i18n::Text(L"确认执行所选开发环境缓存清理？\n\n");
    if (cs.winCount > 0)
        msg += sysclean::i18n::Text(L"• Windows 安全回收：") + std::to_wstring(cs.winCount) + sysclean::i18n::Text(L" 项，约 ") +
               util::FormatBytes(cs.winBytes) + sysclean::i18n::Text(L"（仅移入回收站，可还原）\n");
    if (cs.hasWsl) {
        std::wstring joined;
        for (size_t i = 0; i < distros.size(); ++i) joined += (i ? L"、" : L"") + distros[i];
        msg += sysclean::i18n::Text(L"\n⚠【WSL 不可逆删除警告】\n• 涉及发行版：") + joined +
               sysclean::i18n::Text(L"\n• 待清理：") + std::to_wstring(cs.wslCount) + sysclean::i18n::Text(L" 项，约 ") + util::FormatBytes(cs.wslBytes) +
               sysclean::i18n::Text(L"\n• WSL 删除将永久移除目标缓存/旧日志，无法通过回收站恢复！\n• 请确认已关闭相关构建进程且无重要数据。\n");
    }
    msg += sysclean::i18n::Text(L"\n是否立即继续？");
    cs.message = std::move(msg);
    return cs;
}

std::wstring FormatCleanErrorsSummary(const DevCleanResult& res) {
    std::wstring out; size_t n = 0;
    for (const auto& it : res.items) {
        bool bad = it.status == DevCleanStatus::Failed || it.status == DevCleanStatus::SkippedLocked ||
                   it.status == DevCleanStatus::SkippedUnsafePath || it.status == DevCleanStatus::SkippedPolicyBlocked ||
                   it.status == DevCleanStatus::SkippedUnconfirmedWsl || it.status == DevCleanStatus::SkippedUnsupported;
        if (!bad) continue;
        if (n >= 60) { out += sysclean::i18n::Text(L"...（其余异常已省略）\r\n"); break; }
        out += L"[" + DevEnvironmentScanner::StatusDisplayName(it.status) + L"] ";
        if (it.scope == DevScope::Wsl && !it.distro.empty()) out += L"(" + it.distro + L") ";
        out += it.path + (it.message.empty() ? L"" : L" — " + it.message) + L"\r\n";
        ++n;
    }
    return out;
}

void RecordDevHistory(const std::wstring& a, const std::wstring& t, const std::wstring& s,
                      uint64_t cnt, uint64_t freed, uint64_t rec,
                      const std::wstring& d, const std::wstring& b) {
    RecordOperation(a, t, s, cnt, freed, rec, d, b);
}

int ParseDaysText(const std::wstring& s) {
    std::wstring t = util::Trim(s);
    if (t.empty()) return kDevOldLogDays;
    wchar_t* end = nullptr;
    long v = std::wcstol(t.c_str(), &end, 10);
    return end == t.c_str() ? kDevOldLogDays : ClampOldLogDays(static_cast<int>(v));
}

