#include <winsock2.h>
#include "ui/i18n.hpp"
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <knownfolders.h>
#include <lm.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <softpub.h>
#include <tlhelp32.h>
#include <wbemidl.h>
#include <wincrypt.h>
#include <winsvc.h>
#include <wintrust.h>

#include "sysclean/security_audit.hpp"
#include "engine/scanners.hpp"
#include "engine/win_utils.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace sysclean {

using namespace util;

#include "engine/security/security_checks.inc"
#include "engine/security/security_remediate.inc"

} // namespace sysclean
