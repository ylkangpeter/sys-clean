#pragma once

#include "sysclean/types.hpp"
#include "engine/win_utils.hpp"

#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace sysclean {

struct CategoryParseResult {
    bool ok = true;
    bool hasExplicitInput = false;
    std::set<CategoryId> categories;
    std::vector<std::string> invalidTokens;
    std::string errorMessage;
};

// Shared strict validator for CLI (--category=...) and C ABI (categoryFilterCsv).
// When allowEmptyAll is true (C ABI null/"" contract), an empty string succeeds with
// an empty category set (meaning all categories). When allowEmptyAll is false (explicit
// CLI --category=), an empty string is rejected. Any non-empty string with empty or
// unknown tokens (e.g. ",", "sys_temp,", "sys_temp,bad") is always rejected.
inline CategoryParseResult ValidateAndParseCategoryCsv(std::string_view csv, bool allowEmptyAll) {
    CategoryParseResult res;
    if (csv.empty()) {
        if (allowEmptyAll) {
            res.ok = true;
            res.hasExplicitInput = false;
            return res;
        }
        res.ok = false;
        res.hasExplicitInput = true;
        res.invalidTokens.emplace_back("");
        res.errorMessage = "Category list cannot be empty.";
        return res;
    }

    res.hasExplicitInput = true;
    size_t start = 0;
    while (true) {
        size_t comma = csv.find(',', start);
        std::string_view token = (comma == std::string_view::npos)
            ? csv.substr(start)
            : csv.substr(start, comma - start);
        if (token.empty()) {
            res.invalidTokens.emplace_back("");
        } else {
            CategoryId cat = CategoryId::SysTemp;
            if (TryParseCategorySlug(token, cat)) {
                res.categories.insert(cat);
            } else {
                res.invalidTokens.emplace_back(token);
            }
        }
        if (comma == std::string_view::npos) break;
        start = comma + 1;
    }

    if (!res.invalidTokens.empty()) {
        res.ok = false;
        res.categories.clear();
        res.errorMessage = "Invalid or empty category token(s) in category filter.";
    }
    return res;
}

inline std::string BuildCliOrApiErrorJson(
    std::string_view code,
    std::string_view message,
    const std::vector<std::string>& invalidTokens = {}) {
    std::string out = "{\n  \"ok\": false,\n  \"error\": {\n";
    out += "    \"code\": \"" + util::JsonEscape(code) + "\",\n";
    out += "    \"message\": \"" + util::JsonEscape(message) + "\"";
    if (!invalidTokens.empty()) {
        out += ",\n    \"invalidTokens\": [";
        for (size_t i = 0; i < invalidTokens.size(); ++i) {
            if (i > 0) out += ", ";
            out += "\"" + util::JsonEscape(invalidTokens[i]) + "\"";
        }
        out += "]";
    }
    out += "\n  }\n}";
    return out;
}

struct CliArgOptions {
    bool isGuiMode = false;
    bool doScan = false;
    bool doClean = false;
    bool doJson = false;
    bool doSelfTest = false;
    bool doIntegrationTest = false;
    bool doSmokeUi = false;
    bool doHelp = false;
    bool dryRun = false;
    bool useRecycle = false;
    bool includeModerate = false;
    bool allowNonAdmin = false;
    bool doSnapshot = false;
    bool doDiff = false;
    bool doDuplicates = false;
    bool verifyDuplicateContent = false;
    bool doApps = false;
    bool doStartup = false;
    bool doSecurityAudit = false;
    bool doWslInfo = false;
    std::wstring snapTarget;
    std::wstring appFilter;
    std::wstring diffOldPath;
    std::wstring diffNewPath;
    std::set<CategoryId> filterCats;
    std::wstring forwardedArgs;
    std::string errCode;
    std::string errMsg;
    std::vector<std::string> invalidTokens;
};

inline std::wstring QuoteWindowsCliArg(const std::wstring& arg) {
    if (!arg.empty() && arg.find_first_of(L" \t\n\v\"") == std::wstring::npos) {
        return arg;
    }
    std::wstring out;
    out.push_back(L'"');
    for (auto it = arg.begin(); ; ++it) {
        size_t numBackslashes = 0;
        while (it != arg.end() && *it == L'\\') {
            ++it;
            ++numBackslashes;
        }
        if (it == arg.end()) {
            out.append(numBackslashes * 2, L'\\');
            break;
        } else if (*it == L'"') {
            out.append(numBackslashes * 2 + 1, L'\\');
            out.push_back(L'"');
        } else {
            out.append(numBackslashes, L'\\');
            out.push_back(*it);
        }
    }
    out.push_back(L'"');
    return out;
}

inline CliArgOptions ParseAndValidateCliArgs(int argc, const wchar_t* const* argv) {
    CliArgOptions opts;
    opts.isGuiMode = (!argv || argc <= 1);

    bool hasExplicitCategory = false;
    bool hasCleanFlag = false;
    bool hasTargetFlag = false;
    bool hasFilterFlag = false;

    auto setErr = [&](std::string code, std::string msg, std::vector<std::string> tokens = {}) {
        if (opts.errCode.empty()) {
            opts.errCode = std::move(code);
            opts.errMsg = std::move(msg);
            opts.invalidTokens = std::move(tokens);
        }
    };

    for (int i = 1; i < argc; ++i) {
        std::wstring arg = argv ? argv[i] : L"";
        if (i > 1) opts.forwardedArgs.push_back(L' ');
        opts.forwardedArgs += QuoteWindowsCliArg(arg);

        if (arg == L"--scan") opts.doScan = true;
        else if (arg == L"--clean") opts.doClean = true;
        else if (arg == L"--snapshot") opts.doSnapshot = true;
        else if (arg == L"--duplicates") opts.doDuplicates = true;
        else if (arg == L"--verify-content") opts.verifyDuplicateContent = true;
        else if (arg == L"--apps") opts.doApps = true;
        else if (arg == L"--startup") opts.doStartup = true;
        else if (arg == L"--security-audit") opts.doSecurityAudit = true;
        else if (arg == L"--wsl-info") opts.doWslInfo = true;
        else if (arg == L"--diff") {
            opts.doDiff = true;
            if (i + 2 < argc && argv) {
                opts.diffOldPath = argv[i + 1];
                opts.diffNewPath = argv[i + 2];
                for (int k = 1; k <= 2; ++k) {
                    std::wstring p = argv[i + k];
                    opts.forwardedArgs.push_back(L' ');
                    opts.forwardedArgs += QuoteWindowsCliArg(p);
                }
                i += 2;
            } else {
                setErr("invalid_arguments", "Missing arguments for --diff <old.scsnap> <new.scsnap>.");
            }
        }
        else if (arg == L"--json") opts.doJson = true;
        else if (arg == L"--self-test") opts.doSelfTest = true;
        else if (arg == L"--self-test-integration") opts.doIntegrationTest = true;
        else if (arg == L"--smoke-ui") opts.doSmokeUi = true;
        else if (arg == L"--allow-non-admin") opts.allowNonAdmin = true;
        else if (arg == L"--help" || arg == L"-h" || arg == L"/?") opts.doHelp = true;
        else if (arg == L"--dry-run") { opts.dryRun = true; hasCleanFlag = true; }
        else if (arg == L"--recycle") { opts.useRecycle = true; hasCleanFlag = true; }
        else if (arg == L"--include-moderate") { opts.includeModerate = true; hasCleanFlag = true; }
        else if (util::StartsWithI(arg, L"--target=")) {
            hasTargetFlag = true;
            opts.snapTarget = arg.substr(9);
            if (opts.snapTarget.empty()) {
                setErr("invalid_arguments", "--target= requires a non-empty path.");
            }
        }
        else if (util::EqualsI(arg, L"--target")) {
            hasTargetFlag = true;
            setErr("invalid_arguments", "Malformed --target flag: expected --target=<path>.");
        }
        else if (util::StartsWithI(arg, L"--filter=")) {
            hasFilterFlag = true;
            opts.appFilter = arg.substr(9);
        }
        else if (util::EqualsI(arg, L"--filter")) {
            hasFilterFlag = true;
            setErr("invalid_arguments", "Malformed --filter flag: expected --filter=<keyword>.");
        }
        else if (util::StartsWithI(arg, L"--category=")) {
            hasExplicitCategory = true;
            std::string rawCsv = util::WideToUtf8(arg.substr(11));
            auto parsed = ValidateAndParseCategoryCsv(rawCsv, false);
            if (!parsed.ok) {
                setErr("invalid_category", parsed.errorMessage, parsed.invalidTokens);
            } else {
                opts.filterCats.insert(parsed.categories.begin(), parsed.categories.end());
            }
        }
        else if (util::EqualsI(arg, L"--category")) {
            hasExplicitCategory = true;
            setErr("invalid_category", "Malformed --category flag: expected --category=<slug[,slug...]>.");
        }
        else {
            std::string utf8Arg = util::WideToUtf8(arg);
            setErr("unknown_flag", "Unknown or malformed CLI argument: " + utf8Arg, {utf8Arg});
        }
    }

    if (!opts.isGuiMode) {
        int actionModeCount =
            (opts.doScan ? 1 : 0) +
            (opts.doClean ? 1 : 0) +
            (opts.doSnapshot ? 1 : 0) +
            (opts.doDiff ? 1 : 0) +
            (opts.doDuplicates ? 1 : 0) +
            (opts.doApps ? 1 : 0) +
            (opts.doStartup ? 1 : 0) +
            (opts.doSecurityAudit ? 1 : 0) +
            (opts.doWslInfo ? 1 : 0) +
            (opts.doSelfTest ? 1 : 0) +
            (opts.doIntegrationTest ? 1 : 0) +
            (opts.doSmokeUi ? 1 : 0);

        if (opts.doClean && (actionModeCount > 1 || opts.doHelp)) {
            setErr("conflicting_modes", "--clean cannot be combined with another command mode.");
        } else if (actionModeCount > 1) {
            setErr("conflicting_modes", "Multiple command modes cannot be combined.");
        }

        if (opts.doClean && (hasTargetFlag || hasFilterFlag)) {
            setErr("invalid_clean_flag", "--clean cannot be combined with --target= or --filter=.");
        }
        if (hasCleanFlag && !opts.doClean) {
            setErr("invalid_clean_flag", "Clean-only flags (--dry-run, --recycle, --include-moderate) require --clean.");
        }
        if (hasTargetFlag && !opts.doSnapshot && !opts.doDuplicates) {
            setErr("invalid_arguments", "--target= requires --snapshot or --duplicates.");
        }
        if (opts.doDuplicates && !opts.doHelp && (!hasTargetFlag || opts.snapTarget.empty())) {
            setErr("invalid_arguments", "--duplicates requires an explicit --target=<absolute local path>.");
        }
        if (opts.verifyDuplicateContent && !opts.doDuplicates) {
            setErr("invalid_arguments", "--verify-content requires --duplicates.");
        }
        if (hasFilterFlag && !opts.doApps) {
            setErr("invalid_arguments", "--filter= requires --apps.");
        }
        if (hasExplicitCategory && !opts.doScan && !opts.doClean) {
            setErr("invalid_arguments", "--category requires --scan or --clean.");
        }
        if (opts.errCode.empty() && !opts.doHelp && actionModeCount == 0) {
            setErr("invalid_arguments", "No command mode specified.");
        }
    }

    return opts;
}

} // namespace sysclean
