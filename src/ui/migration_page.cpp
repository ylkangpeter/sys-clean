#include "ui/i18n.hpp"
#include "engine/history.hpp"
#include "engine/migration.hpp"
#include "engine/win_utils.hpp"
#include "ui/tool_window.hpp"

#include <shellapi.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace sysclean::ui {
namespace {

#include "ui/migration_page/helpers.inc"

class MigrationPageWindow final : public ToolWindow {
#include "ui/migration_page/views.inc"
#include "ui/migration_page/actions.inc"
};

} // namespace

void ShowMigration(HWND parent, bool dark, bool smoke) {
    MigrationPageWindow win(smoke);
    win.show(parent, dark, sysclean::i18n::Text(L"SysClean — 数据迁移向导"), 896, 528, smoke);
}
std::unique_ptr<ToolWindow> MakeMigration(bool smoke) { return std::make_unique<MigrationPageWindow>(smoke); }

} // namespace sysclean::ui
