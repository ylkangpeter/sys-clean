#include "ui/i18n.hpp"
#include "engine/history.hpp"
#include "engine/policy.hpp"
#include "sysclean/app_uninstaller.hpp"
#include "engine/scanners.hpp"
#include "engine/win_utils.hpp"
#include "sysclean/dup_finder.hpp"

#include <windows.h>
#include <knownfolders.h>
#include <objbase.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <tlhelp32.h>

#include <algorithm>
#include <chrono>
#include <cwctype>
#include <fstream>
#include <regex>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace sysclean {

using namespace util;

namespace {

#include "engine/uninstaller/helpers_and_safety.inc"
#include "engine/uninstaller/process_and_collectors.inc"

} // namespace

#include "engine/uninstaller/public_inventory.inc"
#include "engine/uninstaller/force_preflight.inc"
#include "engine/uninstaller/force_remove_and_json.inc"

} // namespace sysclean
