#include "ui/i18n.hpp"
#include "sysclean/startup_mgr.hpp"
#include "sysclean/security_audit.hpp"
#include "engine/scanners.hpp"
#include "engine/history.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>
#include <knownfolders.h>
#include <objbase.h>
#include <oleauto.h>
#include <sddl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <taskschd.h>
#include <winsvc.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <sstream>
#include <unordered_set>

namespace sysclean {

using namespace util;

#include "engine/startup/startup_scan.inc"
#include "engine/startup/startup_doctor.inc"

} // namespace sysclean
