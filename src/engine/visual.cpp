#include "ui/i18n.hpp"
#include "engine/visual.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cwctype>
#include <initializer_list>
#include <limits>
#include <unordered_map>
#include <unordered_set>

namespace sysclean {

namespace {

#include "engine/visual/helpers_and_layout_core.inc"

} // namespace

#include "engine/visual/treemap_and_stats.inc"
#include "engine/visual/growth_and_trends.inc"
#include "engine/visual/tests.inc"

} // namespace sysclean
