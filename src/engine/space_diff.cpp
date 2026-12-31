#include "ui/i18n.hpp"
#include "sysclean/space_diff.hpp"
#include "sysclean/wsl_manager.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>
#include <knownfolders.h>

#include <algorithm>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <deque>
#include <limits>
#include <mutex>
#include <sstream>
#include <thread>
#include <unordered_map>

namespace sysclean {

using namespace util;

#include "engine/space_diff/space_snapshot.inc"
#include "engine/space_diff/space_compare.inc"

} // namespace sysclean
