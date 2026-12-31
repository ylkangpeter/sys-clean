    struct SpaceUiCache {
        // Treemap
        std::wstring mapKey;
        TreemapLayout treemap;
        // Subtree stats
        std::wstring statsKey;
        SubtreeFileStats stats;
        // Growth
        std::wstring growthKey;
        GrowthReport growth;
        // Trend
        std::wstring trendKey;
        SpaceTrend trend;
        // Last displayed filtered hotspots (for selection / click / double-click)
        std::wstring filteredHotspotsKey;
        std::vector<GrowthHotspot> filteredHotspots;
        // Cached Mode 0 sorted children list
        std::wstring sortedChildrenKey;
        std::vector<uint32_t> sortedChildren;
        // Last selected/hovered metadata for Open/Copy buttons
        std::wstring selectedPath;
        bool selectedIsFile = false;
        bool selectedIsValid = false;
    };
    SpaceUiCache spaceCache_;
    bool dupViewCandidates_ = false;
    int spaceSelectedNode_ = -1;
    int spaceViewMode_ = 0; // 0 = Detail list, 1 = Inline treemap, 2 = Inline growth
    bool spaceTreemapDiff_ = false;
    bool spaceDetailLarge_ = false; // false = File types, true = Top 100
    int spaceSplitPct_ = 64; // Default 64% treemap when net width >= 1080
    int spaceGrowthFilter_ = 0; // 0 = All, 1 = Growth, 2 = Shrink, 3 = Added/Removed
    bool spaceGrowthThrOpen_ = false;
    bool spaceGrowthThrAdded_ = true;
    uint32_t spaceGrowthThrAbsMiB_ = 1024;
    uint32_t spaceGrowthThrRelMiB_ = 256;
    double spaceGrowthThrRelPct_ = 50.0;
    uint32_t spaceGrowthAppliedAbsMiB_ = 1024;
    uint32_t spaceGrowthAppliedRelMiB_ = 256;
    double spaceGrowthAppliedRelPct_ = 50.0;
    bool spaceGrowthAppliedAdded_ = true;
    int spaceGrowthSource_ = -1;
    int spaceGrowthSelectedIdx_ = -1;
    int spaceSelectedMapIdx_ = -1;
    int dupSelectedLargeIdx_ = -1;
    bool HandleSpaceViewDoubleClick(const HitRect& hit);
