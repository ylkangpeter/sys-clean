#include "ui/i18n.hpp"
#include "engine/development.hpp"
#include "engine/history.hpp"
#include "engine/win_utils.hpp"
#include "sysclean/engine.hpp"
#include "sysclean/wsl_manager.hpp"

#include <windows.h>
#include <knownfolders.h>
#include <objbase.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace sysclean {

using namespace util;

namespace {

#include "engine/development/rules_and_policies.inc"
#include "engine/development/scan_helpers.inc"

} // namespace

#include "engine/development/metadata_and_scan.inc"
#include "engine/development/clean_and_tests.inc"

} // namespace sysclean
