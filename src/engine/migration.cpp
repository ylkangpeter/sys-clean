#include "ui/i18n.hpp"
#include "engine/migration.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <knownfolders.h>
#include <objbase.h>
#include <sddl.h>
#include <shlobj.h>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <cwctype>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace sysclean {

using namespace util;

namespace {
#include "engine/migration/migration_win_helpers.inc"
#include "engine/migration/migration_settings.inc"
#include "engine/migration/migration_json_journal.inc"
#include "engine/migration/migration_transfer.inc"
#include "engine/migration/migration_verify_preflight.inc"
} // namespace

#include "engine/migration/migration_detect.inc"
#include "engine/migration/migration_execute.inc"
#include "engine/migration/migration_cleanup_rollback.inc"
#include "engine/migration/migration_tests.inc"
} // namespace sysclean
