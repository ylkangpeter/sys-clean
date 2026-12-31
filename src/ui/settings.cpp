#include "ui/i18n.hpp"
#include "ui/tool_window.hpp"
#include "engine/policy.hpp"
#include "engine/win_utils.hpp"
#include "sysclean/engine.hpp"

#include <windows.h>
#include <commctrl.h>
#include <shobjidl.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cwctype>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace sysclean::ui {

using namespace util;

namespace {

#include "ui/settings/helpers.inc"

class SettingsWindow final : public ToolWindow {
#include "ui/settings/views.inc"
#include "ui/settings/protection_rules.inc"
#include "ui/settings/preview.inc"
};

} // namespace

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

void ShowSettings(HWND parent, bool dark, bool smoke) {
    SettingsWindow win(smoke);
    win.show(parent, dark, sysclean::i18n::Text(L"SysClean 设置 — 白名单与自定义规则"), 1000, 700, smoke);
}
std::unique_ptr<ToolWindow> MakeSettings(bool smoke) { return std::make_unique<SettingsWindow>(smoke); }

bool TestSettingsUI(std::string& error) {
    auto fail = [&](const std::string& msg) {
        error = msg;
        return false;
    };

    // 1. Protection entry validation & normalization
    {
        ProtectionEntry in{}, out{};
        std::wstring err;

        in = {ProtectKind::File, L"  \"C:/Users/Test/keep.txt\"  ", L"", true};
        if (!ValidateAndNormalizeProtection(in, out, err) || out.path != L"C:\\Users\\Test\\keep.txt") {
            return fail("Expected valid file path to normalize slashes and strip quotes.");
        }

        in = {ProtectKind::Directory, L"D:\\Projects\\Demo\\", L"", true};
        if (!ValidateAndNormalizeProtection(in, out, err) || out.path != L"D:\\Projects\\Demo") {
            return fail("Expected directory trailing slash to be trimmed.");
        }

        in = {ProtectKind::Directory, L"C:\\", L"", true};
        if (!ValidateAndNormalizeProtection(in, out, err) || out.path != L"C:\\") {
            return fail("Expected drive root directory to keep trailing slash.");
        }

        in = {ProtectKind::File, L"C:\\", L"", true};
        if (ValidateAndNormalizeProtection(in, out, err)) {
            return fail("Drive root should be rejected for File protection kind.");
        }

        in = {ProtectKind::File, L"relative\\file.txt", L"", true};
        if (ValidateAndNormalizeProtection(in, out, err)) {
            return fail("Relative Windows path should be rejected.");
        }

        in = {ProtectKind::File, L"C:\\temp\\*.log", L"", true};
        if (ValidateAndNormalizeProtection(in, out, err)) {
            return fail("Wildcard path should be rejected.");
        }

        in = {ProtectKind::Extension, L"  LOG  ", L"", true};
        if (!ValidateAndNormalizeProtection(in, out, err) || out.path != L".log") {
            return fail("Extension should normalize to lowercase with leading dot.");
        }

        in = {ProtectKind::Extension, L".", L"", true};
        if (ValidateAndNormalizeProtection(in, out, err)) {
            return fail("Bare dot extension should be rejected.");
        }

        in = {ProtectKind::Extension, L"a/b", L"", true};
        if (ValidateAndNormalizeProtection(in, out, err)) {
            return fail("Extension containing slash should be rejected.");
        }

        in = {ProtectKind::Directory, L"/home/user/data/", L"Ubuntu", true};
        if (!ValidateAndNormalizeProtection(in, out, err) || out.path != L"/home/user/data" || out.distro != L"Ubuntu") {
            return fail("POSIX path with valid WSL distro should succeed.");
        }

        in = {ProtectKind::Directory, L"/home/user/data", L"", true};
        if (ValidateAndNormalizeProtection(in, out, err)) {
            return fail("POSIX path without WSL distro should be rejected.");
        }

        in = {ProtectKind::Directory, L"/home/user", L"Ubuntu/22", true};
        if (ValidateAndNormalizeProtection(in, out, err)) {
            return fail("Invalid WSL distro name should be rejected.");
        }

        std::vector<ProtectionEntry> list = {
            {ProtectKind::Extension, L".log", L"", true},
            {ProtectKind::File, L"C:\\Keep\\a.txt", L"", true}
        };
        if (!HasDuplicateProtection(list, {ProtectKind::Extension, L".LOG", L"", true})) {
            return fail("Case-insensitive duplicate extension should be detected.");
        }
        if (HasDuplicateProtection(list, {ProtectKind::Extension, L".LOG", L"", true}, 0)) {
            return fail("Self index should be ignored in duplicate check.");
        }
        if (!MatchesProtectionFilter(list[1], L"keep")) {
            return fail("Protection filter should match path substring.");
        }
        if (MatchesProtectionFilter(list[1], L"nonexistent")) {
            return fail("Protection filter should reject non-matching query.");
        }
    }

    // 2. Rule days & size parsing + validation + fingerprint
    {
        int days = -1;
        uint64_t bytes = 0;
        std::wstring err;

        if (!ParseRuleDays(L"0", days, err) || days != 0) return fail("ParseRuleDays failed for 0.");
        if (!ParseRuleDays(L" 30 ", days, err) || days != 30) return fail("ParseRuleDays failed for 30.");
        if (ParseRuleDays(L"-5", days, err)) return fail("ParseRuleDays should reject negative values.");
        if (ParseRuleDays(L"12d", days, err)) return fail("ParseRuleDays should reject non-digit suffix.");
        if (ParseRuleDays(L"40000", days, err)) return fail("ParseRuleDays should reject values > 36500.");

        if (!ParseRuleSize(L"", bytes, err) || bytes != 0) return fail("ParseRuleSize empty should yield 0.");
        if (!ParseRuleSize(L"1024", bytes, err) || bytes != 1024) return fail("ParseRuleSize failed for bytes.");
        if (!ParseRuleSize(L"2 KB", bytes, err) || bytes != 2048) return fail("ParseRuleSize failed for KB.");
        if (!ParseRuleSize(L"3MB", bytes, err) || bytes != 3ULL * 1024 * 1024) return fail("ParseRuleSize failed for MB.");
        if (!ParseRuleSize(L"1gb", bytes, err) || bytes != 1024ULL * 1024 * 1024) return fail("ParseRuleSize failed for gb.");
        if (ParseRuleSize(L"abc", bytes, err)) return fail("ParseRuleSize should reject garbage.");
        if (ParseRuleSize(L"10XB", bytes, err)) return fail("ParseRuleSize should reject unknown units.");

        CustomRule r1{L"日志清理", L"C:\\Logs", L"*.log", L"keep*.log", 30, 1024, true, true};
        if (!ValidateRuleFields(r1, err)) return fail("Expected valid rule to pass ValidateRuleFields.");

        CustomRule r2 = r1;
        r2.name = L"不同名称";
        r2.enabled = false;
        if (RuleMatchFingerprint(r1) != RuleMatchFingerprint(r2)) {
            return fail("Fingerprint should match when only name/enabled differ.");
        }

        CustomRule r3 = r1;
        r3.days = 15;
        if (RuleMatchFingerprint(r1) == RuleMatchFingerprint(r3)) {
            return fail("Fingerprint must change when days change.");
        }

        CustomRule r4 = r1;
        r4.minBytes = 2048;
        if (RuleMatchFingerprint(r1) == RuleMatchFingerprint(r4)) {
            return fail("Fingerprint must change when minBytes change.");
        }

        CustomRule r5 = r1;
        r5.recursive = false;
        if (RuleMatchFingerprint(r1) == RuleMatchFingerprint(r5)) {
            return fail("Fingerprint must change when recursive changes.");
        }

        CustomRule bad = r1;
        bad.root = L"logs";
        if (ValidateRuleFields(bad, err)) return fail("Relative rule root should be rejected.");
    }

    // 3. Preview model, safety skip guard, freshness & identity revalidation
    {
        FileIdentity id{true, 111, 22, 33, 4096, 100, 200, 1700000000};
        PreviewRow eligibleUnchecked{L"C:\\Logs\\a.log", 4096, 1700000000, id, true, false, L""};
        PreviewRow eligibleChecked{L"C:\\Logs\\b.log", 2048, 1700000000, id, true, true, L""};
        PreviewRow skippedRow{L"C:\\Logs\\keep.log", 1024, 1700000000, {}, false, true, L"白名单保护"};

        std::vector<PreviewRow> rows = {eligibleUnchecked, eligibleChecked, skippedRow};
        if (CanCheckPreviewRow(skippedRow)) {
            return fail("Safety-skipped row must not be checkable.");
        }

        PreviewSummary s = ComputePreviewSummary(rows);
        if (s.totalCount != 3 || s.eligibleCount != 2 || s.skippedCount != 1 ||
            s.checkedCount != 1 || s.checkedBytes != 2048 || s.eligibleBytes != 6144) {
            return fail("ComputePreviewSummary returned incorrect counts or bytes.");
        }

        auto execIdx = CollectExecutableRowIndices(rows);
        if (execIdx.size() != 1 || execIdx[0] != 1) {
            return fail("CollectExecutableRowIndices must only include explicitly checked eligible rows.");
        }

        if (!IsPreviewFresh(1700000300, 1700000000, 600)) {
            return fail("Expected recent preview to be fresh.");
        }
        if (IsPreviewFresh(1700000700, 1700000000, 600)) {
            return fail("Expected expired preview not to be fresh.");
        }
        if (IsPreviewFresh(1699999999, 1700000000, 600)) {
            return fail("Expected clock-skewed preview not to be fresh.");
        }

        CustomRule rule{L"R", L"C:\\Logs", L"*.log", L"", 7, 1024, true, true};
        std::wstring reason;
        if (!VerifyIdentityMatchesAndConstraints(id, id, rule, 8 * 86400LL, reason)) {
            return fail("Identical file identity meeting constraints should pass verification.");
        }

        FileIdentity changedIdx = id;
        changedIdx.fileIndexLow += 1;
        if (VerifyIdentityMatchesAndConstraints(id, changedIdx, rule, 8 * 86400LL, reason)) {
            return fail("Changed file index must fail identity verification.");
        }

        FileIdentity changedSize = id;
        changedSize.sizeBytes += 1;
        if (VerifyIdentityMatchesAndConstraints(id, changedSize, rule, 8 * 86400LL, reason)) {
            return fail("Changed size must fail identity verification.");
        }

        FileIdentity changedTime = id;
        changedTime.lastWriteLow += 1;
        if (VerifyIdentityMatchesAndConstraints(id, changedTime, rule, 8 * 86400LL, reason)) {
            return fail("Changed write time must fail identity verification.");
        }

        if (VerifyIdentityMatchesAndConstraints(id, id, rule, 6 * 86400LL, reason)) {
            return fail("File younger than rule days must fail verification.");
        }
    }

    error.clear();
    return true;
}

} // namespace sysclean::ui
