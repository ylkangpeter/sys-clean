    int startupChannelFilter_ = -1;
    int startupDetail_ = -1;
    int securityDetail_ = -1;

    struct UninstVisualGroup {
        std::wstring key;
        std::wstring title;
        std::vector<size_t> idx;
        uint64_t total = 0;
    };
    uint64_t uninstReportVersion_ = 0;
    bool uninstGroupsValid_ = false;
    uint64_t uninstGroupsVersion_ = 0;
    size_t uninstGroupsAppCount_ = 0;
    UninstFilter uninstGroupsFilter_ = UninstFilter::All;
    UninstSort uninstGroupsSort_ = UninstSort::MultiThenSize;
    std::wstring uninstGroupsQueryLower_;
    std::vector<UninstVisualGroup> uninstGroupsCache_;
