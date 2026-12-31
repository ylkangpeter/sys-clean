enum MigCtlId : int {
    kLblTitle = 2001, kLblBanner, kBtnStep1, kBtnStep2, kBtnStep3, kBtnStep4,
    kLblCandTitle, kListCand, kLblGuidTitle, kListGuid, kBtnRefresh,
    kLblTargetInfo, kListVol, kLblDst, kEditDst, kBtnBrowseDst, kBtnPreflight, kEditPlan,
    kLblExecHint, kBtnStartMig, kProgress, kLblProgText, kEditExecLog,
    kLblPendTitle, kBtnPendRefresh, kListPend, kBtnResumeVerify, kBtnRollback, kBtnCleanupSrc, kBtnCopyPend, kEditPendDetail,
    kBtnPrev, kBtnNext, kBtnCancelMig, kLblFooter
};
constexpr UINT_PTR kMigTimerId = 2;

enum MigContextCmd : UINT {
    kCmdCandCopyPath = 6101,
    kCmdCandResetCols,
    kCmdGuidCopyPath = 6201,
    kCmdGuidResetCols,
    kCmdVolCopyRoot = 6301,
    kCmdVolCopyGuid,
    kCmdVolResetCols,
    kCmdPendCopyId = 6401,
    kCmdPendCopySrc,
    kCmdPendCopyDst,
    kCmdPendOpenSrc,
    kCmdPendOpenDst,
    kCmdPendResetCols
};

bool CopyMigText(HWND owner, const std::wstring& value) {
    if (value.empty() || !OpenClipboard(owner)) return false;
    EmptyClipboard();
    const size_t bytes = (value.size() + 1) * sizeof(wchar_t);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!mem) { CloseClipboard(); return false; }
    void* dst = GlobalLock(mem);
    if (!dst) { GlobalFree(mem); CloseClipboard(); return false; }
    memcpy(dst, value.c_str(), bytes);
    GlobalUnlock(mem);
    if (!SetClipboardData(CF_UNICODETEXT, mem)) { GlobalFree(mem); CloseClipboard(); return false; }
    CloseClipboard();
    return true;
}

void ApplyStaticEllipsis(HWND h, LONG_PTR styleFlag) {
    if (h) SetWindowLongPtrW(h, GWL_STYLE, GetWindowLongPtrW(h, GWL_STYLE) | styleFlag);
}

void RightAlignCols(HWND listView, std::initializer_list<int> cols) {
    if (!listView) return;
    for (int col : cols) {
        LVCOLUMNW lvc{};
        lvc.mask = LVCF_FMT;
        if (ListView_GetColumn(listView, col, &lvc)) {
            lvc.fmt = (lvc.fmt & ~LVCFMT_JUSTIFYMASK) | LVCFMT_RIGHT;
            ListView_SetColumn(listView, col, &lvc);
        }
    }
}

void SetSortArrow(HWND listView, int sortCol, bool asc) {
    HWND header = listView ? ListView_GetHeader(listView) : nullptr;
    if (!header) return;
    const int n = Header_GetItemCount(header);
    for (int i = 0; i < n; ++i) {
        HDITEMW hdi{};
        hdi.mask = HDI_FORMAT;
        if (!Header_GetItem(header, i, &hdi)) continue;
        hdi.fmt &= ~(HDF_SORTUP | HDF_SORTDOWN);
        if (i == sortCol) hdi.fmt |= asc ? HDF_SORTUP : HDF_SORTDOWN;
        Header_SetItem(header, i, &hdi);
    }
}

void ResetCols(HWND listView, const std::vector<int>& widths, int dpi) {
    if (!listView) return;
    for (size_t i = 0; i < widths.size(); ++i) {
        ListView_SetColumnWidth(listView, static_cast<int>(i), MulDiv(widths[i], dpi, 96));
    }
}

std::wstring DetectStateText(MigrationDetectState st) {
    switch (st) {
        case MigrationDetectState::Ready:                return sysclean::i18n::Text(L"可迁移");
        case MigrationDetectState::AlreadyMigrated:      return sysclean::i18n::Text(L"已迁移");
        case MigrationDetectState::ManagedOrPolicy:      return sysclean::i18n::Text(L"策略托管");
        case MigrationDetectState::CloudRedirected:      return sysclean::i18n::Text(L"云盘重定向");
        case MigrationDetectState::Conflict:             return sysclean::i18n::Text(L"存在冲突");
        case MigrationDetectState::UnsupportedOrUnknown: return sysclean::i18n::Text(L"不支持/未知");
        case MigrationDetectState::Missing:              return sysclean::i18n::Text(L"目录不存在");
        default:                                         return sysclean::i18n::Text(L"未知");
    }
}

std::wstring SuggestedSubfolder(MigrationTargetKind k) {
    return k == MigrationTargetKind::Downloads ? L"Downloads"
         : k == MigrationTargetKind::NpmCache  ? L"npm-cache"
         : k == MigrationTargetKind::PipCache  ? L"pip-cache" : L"Migrated";
}

bool CanCleanupJournal(const MigrationJournal& j) {
    return j.phase == MigrationPhase::Switched || j.phase == MigrationPhase::Completed;
}

bool CanResumeJournal(const MigrationJournal& j) {
    return j.phase == MigrationPhase::Planned || j.phase == MigrationPhase::Copying ||
           j.phase == MigrationPhase::Verifying || j.phase == MigrationPhase::Switching ||
           j.phase == MigrationPhase::Switched || j.phase == MigrationPhase::Cancelled ||
           j.phase == MigrationPhase::Failed;
}

bool CanRollbackJournal(const MigrationJournal& j) {
    return j.phase != MigrationPhase::RolledBack && j.phase != MigrationPhase::Idle;
}

