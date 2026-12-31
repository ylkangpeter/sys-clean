#include "ui/i18n.hpp"
#include "engine/history.hpp"
#include "engine/win_utils.hpp"
#include "sysclean/engine.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <knownfolders.h>
#include <objbase.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <limits>
#include <unordered_map>
#include <unordered_set>

namespace sysclean {

using namespace util;

namespace {
#include "engine/history/history_utils.inc"
#include "engine/history/history_json_csv.inc"
#include "engine/history/history_reg_parser.inc"
} // namespace

#include "engine/history/history_store.inc"
#include "engine/history/history_backup.inc"
#include "engine/history/history_tests.inc"
} // namespace sysclean
