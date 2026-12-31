#include "ui/i18n.hpp"
#include "engine/protected_cleanup.hpp"
#include "engine/history.hpp"
#include "sysclean/wsl_manager.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>
#include <knownfolders.h>
#include <virtdisk.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace sysclean {

using namespace util;

namespace {

#include "engine/wsl/helpers_and_process.inc"

} // namespace

#include "engine/wsl/discovery_and_config.inc"
#include "engine/wsl/systemd_services.inc"
#include "engine/wsl/cleanup_compact_and_report.inc"

} // namespace sysclean
