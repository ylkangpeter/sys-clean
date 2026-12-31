#include "ui/i18n.hpp"
#include "engine/policy.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>
#include <knownfolders.h>
#include <objbase.h>
#include <shlobj.h>
#include <winioctl.h>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwctype>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace sysclean {

using namespace util;

namespace {
#include "engine/policy/policy_paths.inc"
#include "engine/policy/policy_rules.inc"
#include "engine/policy/policy_json.inc"
} // namespace

#include "engine/policy/policy_protection.inc"
#include "engine/policy/policy_tests.inc"
} // namespace sysclean
