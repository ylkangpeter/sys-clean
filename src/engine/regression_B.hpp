#pragma once

#include "sysclean/capi.h"
#include "sysclean/engine.hpp"
#include "sysclean/types.hpp"
#include "engine/category_filter.hpp"
#include "engine/scanners.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <string>
#include <vector>

namespace sysclean {

namespace regression_b_detail {

inline bool WriteBytesToFile(const std::wstring& path, const std::string& bytes) {
    HANDLE h = CreateFileW(
        util::ToLongPath(path).c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL ok = WriteFile(h, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr);
    CloseHandle(h);
    return ok != FALSE && written == bytes.size();
}

inline bool ReadUtf16LeRegFile(const std::wstring& path, std::wstring& outContent) {
    outContent.clear();
    HANDLE h = CreateFileW(
        util::ToLongPath(path).c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER sz = {};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 2 || sz.QuadPart > 16 * 1024 * 1024) {
        CloseHandle(h);
        return false;
    }
    std::vector<BYTE> raw(static_cast<size_t>(sz.QuadPart));
    DWORD read = 0;
    BOOL ok = ReadFile(h, raw.data(), static_cast<DWORD>(raw.size()), &read, nullptr);
    CloseHandle(h);
    if (!ok || read != raw.size()) return false;
    if (raw[0] != 0xFF || raw[1] != 0xFE) return false;
    if ((raw.size() - 2) % sizeof(wchar_t) != 0) return false;

    outContent.resize((raw.size() - 2) / sizeof(wchar_t));
    if (!outContent.empty()) {
        std::memcpy(outContent.data(), raw.data() + 2, raw.size() - 2);
    }
    return true;
}

inline size_t CountFilesInDir(const std::wstring& dirPath) {
    size_t count = 0;
    WIN32_FIND_DATAW wfd = {};
    util::FindGuard fg(FindFirstFileW(util::JoinPath(util::ToLongPath(dirPath), L"*").c_str(), &wfd));
    if (!fg.valid()) return 0;
    do {
        const wchar_t* n = wfd.cFileName;
        if (n[0] == L'.' && (n[1] == L'\0' || (n[1] == L'.' && n[2] == L'\0'))) continue;
        if ((wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            ++count;
        }
    } while (FindNextFileW(fg, &wfd));
    return count;
}

inline bool SetRegValueRaw(
    HKEY hKey,
    const wchar_t* name,
    DWORD type,
    const void* data,
    DWORD byteCount) {
    return RegSetValueExW(
               hKey,
               name,
               0,
               type,
               static_cast<const BYTE*>(data),
               byteCount) == ERROR_SUCCESS;
}

} // namespace regression_b_detail

inline bool RunRegressionB(std::string& error, const std::wstring& runId) {
    error.clear();

    auto Fail = [&](const std::string& msg) -> bool {
        error = msg;
        return false;
    };

    // ---- 1. Shared CLI / C ABI Category Validator & Error JSON ----
    {
        auto pEmptyAllow = ValidateAndParseCategoryCsv("", true);
        if (!pEmptyAllow.ok || pEmptyAllow.hasExplicitInput || !pEmptyAllow.categories.empty()) {
            return Fail("ValidateAndParseCategoryCsv(\"\", true) did not preserve empty-all contract");
        }

        auto pEmptyStrict = ValidateAndParseCategoryCsv("", false);
        if (pEmptyStrict.ok || !pEmptyStrict.hasExplicitInput || pEmptyStrict.invalidTokens.empty()) {
            return Fail("ValidateAndParseCategoryCsv(\"\", false) must reject empty explicit --category");
        }

        auto pValidMulti = ValidateAndParseCategoryCsv("sys_temp,win_deep,registry_leftovers", false);
        if (!pValidMulti.ok || pValidMulti.categories.size() != 3 ||
            pValidMulti.categories.count(CategoryId::SysTemp) == 0 ||
            pValidMulti.categories.count(CategoryId::WinDeep) == 0 ||
            pValidMulti.categories.count(CategoryId::RegistryLeftovers) == 0) {
            return Fail("ValidateAndParseCategoryCsv failed on valid comma-separated categories");
        }

        const char* kBadCsvCases[] = {
            "unknown_cat",
            "sys_temp,unknown_cat",
            "unknown_cat,win_deep",
            ",",
            "sys_temp,",
            ",sys_temp",
            "sys_temp,,win_deep",
            " ",
            " sys_temp",
            "SYS_TEMP"
        };
        for (const char* badCsv : kBadCsvCases) {
            for (bool allowEmpty : {true, false}) {
                auto p = ValidateAndParseCategoryCsv(badCsv, allowEmpty);
                if (p.ok || !p.categories.empty() || p.invalidTokens.empty()) {
                    return Fail(std::string("ValidateAndParseCategoryCsv failed to reject bad CSV: '") + badCsv + "'");
                }
            }
        }

        std::string errJson = BuildCliOrApiErrorJson("invalid_category", "Bad \"quote\"\\slash", {"bad"});
        if (errJson.find("\"ok\": false") == std::string::npos ||
            errJson.find("\"code\": \"invalid_category\"") == std::string::npos ||
            errJson.find("\"invalidTokens\": [\"bad\"]") == std::string::npos) {
            return Fail("BuildCliOrApiErrorJson produced malformed JSON");
        }

        const char* kInvalidApiInputs[] = {
            "not_a_category",
            "sys_temp,not_a_category",
            ",",
            "sys_temp,",
            ",win_deep",
            " "
        };
        for (const char* badCsv : kInvalidApiInputs) {
            char* scanJson = sysclean_scan_json(badCsv);
            if (!scanJson) {
                return Fail("sysclean_scan_json returned null on invalid CSV");
            }
            std::string sj(scanJson);
            sysclean_free_string(scanJson);
            if (sj.find("\"error\"") == std::string::npos ||
                sj.find("\"invalid_category\"") == std::string::npos ||
                sj.find("\"rules\"") != std::string::npos) {
                return Fail(std::string("sysclean_scan_json did not return structured error JSON for: ") + badCsv);
            }

            char* cleanJson = sysclean_clean_json(badCsv, 4);
            if (!cleanJson) {
                return Fail("sysclean_clean_json returned null on invalid CSV");
            }
            std::string cj(cleanJson);
            sysclean_free_string(cleanJson);
            if (cj.find("\"error\"") == std::string::npos ||
                cj.find("\"invalid_category\"") == std::string::npos ||
                cj.find("\"bytesFreed\"") != std::string::npos) {
                return Fail(std::string("sysclean_clean_json did not return structured error JSON for: ") + badCsv);
            }
        }

        for (int badFlags : {8, 16, -1}) {
            char* flagJson = sysclean_clean_json("sys_temp", badFlags | 4);  // Always dry-run if validation regresses.
            if (!flagJson) {
                return Fail("sysclean_clean_json returned null on invalid flags");
            }
            std::string fj(flagJson);
            sysclean_free_string(flagJson);
            if (fj.find("\"error\"") == std::string::npos ||
                fj.find("\"invalid_flags\"") == std::string::npos ||
                fj.find("\"bytesFreed\"") != std::string::npos) {
                return Fail("sysclean_clean_json did not reject unsupported flags");
            }
        }

        // ---- 1b. Strict CLI Argument & Scope Validation ----
        auto parseVec = [](std::initializer_list<const wchar_t*> args) -> CliArgOptions {
            std::vector<const wchar_t*> argv;
            argv.push_back(L"SysClean.exe");
            for (const wchar_t* a : args) argv.push_back(a);
            return ParseAndValidateCliArgs(static_cast<int>(argv.size()), argv.data());
        };

        {
            auto okClean = parseVec({L"--clean", L"--dry-run", L"--recycle", L"--include-moderate", L"--category=sys_temp,win_deep", L"--json"});
            if (!okClean.errCode.empty() || !okClean.doClean || !okClean.dryRun || !okClean.useRecycle ||
                !okClean.includeModerate || !okClean.doJson || okClean.filterCats.size() != 2) {
                return Fail("ParseAndValidateCliArgs failed valid --clean invocation");
            }
            auto okAppsEmptyFilter = parseVec({L"--apps", L"--filter=", L"--json"});
            if (!okAppsEmptyFilter.errCode.empty() || !okAppsEmptyFilter.doApps) {
                return Fail("ParseAndValidateCliArgs should allow --apps --filter=");
            }
        }

        const std::vector<std::vector<const wchar_t*>> badCliCases = {
            {L"--scan", L"--category=", L"--json"},
            {L"--scan", L"--category=invalid", L"--json"},
            {L"--scan", L"--category=sys_temp,invalid", L"--json"},
            {L"--scan", L"--category=sys_temp,", L"--json"},
            {L"--scan", L"--category"},
            {L"--clean", L"--target=C:\\Temp", L"--json"},
            {L"--clean", L"--target=", L"--json"},
            {L"--clean", L"--filter=foo", L"--json"},
            {L"--clean", L"--filter=", L"--json"},
            {L"--clean", L"--scan", L"--json"},
            {L"--scan", L"--clean", L"--json"},
            {L"--clean", L"--apps", L"--json"},
            {L"--clean", L"--snapshot", L"--json"},
            {L"--clean", L"--help"},
            {L"--clean", L"--bogus-flag", L"--json"},
            {L"--clean", L"--dry-run=1", L"--json"},
            {L"--scan", L"--dry-run", L"--json"},
            {L"--scan", L"--recycle", L"--json"},
            {L"--scan", L"--include-moderate", L"--json"},
            {L"--scan", L"--target=C:\\Temp", L"--json"},
            {L"--scan", L"--filter=foo", L"--json"},
            {L"--category=sys_temp", L"--json"},
            {L"--unknown-only"}
        };
        for (const auto& c : badCliCases) {
            std::vector<const wchar_t*> argv;
            argv.push_back(L"SysClean.exe");
            for (const wchar_t* a : c) argv.push_back(a);
            auto res = ParseAndValidateCliArgs(static_cast<int>(argv.size()), argv.data());
            if (res.errCode.empty()) {
                return Fail("ParseAndValidateCliArgs failed to reject invalid CLI flag combination");
            }
            if (res.doJson) {
                std::string j = BuildCliOrApiErrorJson(res.errCode, res.errMsg, res.invalidTokens);
                if (j.find("\"ok\": false") == std::string::npos || j.find("\"error\"") == std::string::npos) {
                    return Fail("CLI JSON error output malformed");
                }
            }
        }
    }

    // ---- Isolated temp directory & HKCU sandbox ----
    std::wstring tempRoot = util::GetEnvVar(L"TEMP");
    if (tempRoot.empty()) tempRoot = L"C:\\Windows\\Temp";
    std::wstring sandboxDir = util::JoinPath(tempRoot, L"SysClean_RegressionB_" + runId);
    std::wstring regSandbox = L"Software\\SysClean_RegressionB_" + runId;

    struct CleanupGuard {
        std::wstring dir;
        std::wstring regKey;
        ~CleanupGuard() {
            std::atomic<bool> cancel{false};
            util::DeleteStats st;
            if (!dir.empty() && util::IsDirectoryRaw(dir)) {
                util::DeleteDirectoryContentsFast(dir, cancel, st, true);
            }
            if (!regKey.empty()) {
                RegDeleteTreeW(HKEY_CURRENT_USER, regKey.c_str());
            }
        }
    } guard{};

    if (!CreateDirectoryW(util::ToLongPath(sandboxDir).c_str(), nullptr)) {
        return Fail("Failed to create RegressionB temp sandbox directory");
    }

    guard.dir = sandboxDir;
    guard.regKey = regSandbox;
    std::wstring bkpValidDir = util::JoinPath(sandboxDir, L"backups_valid");
    std::wstring bkpFailDir = util::JoinPath(sandboxDir, L"backups_fail");
    std::wstring bkpIncompleteDir = util::JoinPath(sandboxDir, L"backups_incomplete");
    std::wstring fileAsDir = util::JoinPath(sandboxDir, L"not_a_dir.txt");
    CreateDirectoryW(util::ToLongPath(bkpValidDir).c_str(), nullptr);
    CreateDirectoryW(util::ToLongPath(bkpFailDir).c_str(), nullptr);
    CreateDirectoryW(util::ToLongPath(bkpIncompleteDir).c_str(), nullptr);
    if (!regression_b_detail::WriteBytesToFile(fileAsDir, "blocking file")) {
        return Fail("Failed to create fileAsDir fixture");
    }

    // ---- 2. Registry Backup: Invalid Inputs & Fail-Closed Paths ----
    {
        std::wstring outPath;
        std::wstring outErr;

        if (!scanners::ExportRegistryBackup({}, bkpFailDir, outPath, outErr) || !outPath.empty()) {
            return Fail("ExportRegistryBackup with empty items should succeed with empty outPath");
        }

        CleanItem validShape;
        validShape.path = L"HKCU\\" + regSandbox + L"\\MissingKey";
        validShape.actionKind = ItemActionKind::DeleteRegistryKey;

        if (scanners::ExportRegistryBackup({validShape}, L"", outPath, outErr) || outErr.empty() || !outPath.empty()) {
            return Fail("ExportRegistryBackup must fail closed on empty backupDirectory");
        }
        if (scanners::ExportRegistryBackup({validShape}, fileAsDir, outPath, outErr) || outErr.empty() || !outPath.empty()) {
            return Fail("ExportRegistryBackup must fail closed when backupDirectory is an existing file");
        }
        if (scanners::ExportRegistryBackup({validShape}, bkpFailDir, outPath, outErr) || outErr.empty() || !outPath.empty()) {
            return Fail("ExportRegistryBackup must fail closed on missing registry key");
        }

        const std::wstring badPaths[] = {L"BADHIVE\\Software\\Foo", L"HKCU\\", L"HKCU", L""};
        for (const auto& bp : badPaths) {
            CleanItem badItem;
            badItem.path = bp;
            badItem.actionKind = ItemActionKind::DeleteRegistryKey;
            if (scanners::ExportRegistryBackup({badItem}, bkpFailDir, outPath, outErr) || outErr.empty() || !outPath.empty()) {
                return Fail("ExportRegistryBackup must fail closed on invalid registry path");
            }
        }

        CleanItem badKind;
        badKind.path = L"HKCU\\" + regSandbox + L"\\SomeKey";
        badKind.actionKind = ItemActionKind::RemoveFile;
        if (scanners::ExportRegistryBackup({badKind}, bkpFailDir, outPath, outErr) || outErr.empty() || !outPath.empty()) {
            return Fail("ExportRegistryBackup must fail closed on non-registry actionKind");
        }

        // Isolated HKCU missing value failure
        std::wstring emptyKeySub = regSandbox + L"\\EmptyForValFail";
        {
            util::HKeyGuard hk;
            if (RegCreateKeyExW(HKEY_CURRENT_USER, emptyKeySub.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE, KEY_WRITE, nullptr, &hk, nullptr) != ERROR_SUCCESS) {
                return Fail("Failed to create isolated HKCU EmptyForValFail key");
            }
        }
        CleanItem missingVal;
        missingVal.path = L"HKCU\\" + emptyKeySub;
        missingVal.valueName = L"NoSuchValue";
        missingVal.actionKind = ItemActionKind::DeleteRegistryValue;
        if (scanners::ExportRegistryBackup({missingVal}, bkpFailDir, outPath, outErr) || outErr.empty() || !outPath.empty()) {
            return Fail("ExportRegistryBackup must fail closed on missing registry value");
        }

        // Isolated HKCU depth > 16 failure
        std::wstring deepRoot = regSandbox + L"\\DeepRoot";
        std::wstring deepWalk = deepRoot;
        for (int d = 1; d <= 18; ++d) {
            deepWalk += L"\\L" + std::to_wstring(d);
        }
        {
            util::HKeyGuard hk;
            if (RegCreateKeyExW(HKEY_CURRENT_USER, deepWalk.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE, KEY_WRITE, nullptr, &hk, nullptr) != ERROR_SUCCESS) {
                return Fail("Failed to create isolated HKCU deep key");
            }
        }
        CleanItem deepItem;
        deepItem.path = L"HKCU\\" + deepRoot;
        deepItem.actionKind = ItemActionKind::DeleteRegistryKey;
        if (scanners::ExportRegistryBackup({deepItem}, bkpFailDir, outPath, outErr) || outErr.empty() || !outPath.empty()) {
            return Fail("ExportRegistryBackup must fail closed when depth exceeds 16");
        }

        // Isolated HKCU malformed REG_DWORD (2 bytes) & unsupported registry type (999)
        std::wstring badTypeSub = regSandbox + L"\\BadTypes";
        {
            util::HKeyGuard hk;
            if (RegCreateKeyExW(HKEY_CURRENT_USER, badTypeSub.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE, KEY_WRITE, nullptr, &hk, nullptr) != ERROR_SUCCESS) {
                return Fail("Failed to create isolated HKCU BadTypes key");
            }
            const BYTE twoBytes[2] = {0x01, 0x02};
            if (!regression_b_detail::SetRegValueRaw(hk, L"ShortDword", REG_DWORD, twoBytes, sizeof(twoBytes))) {
                return Fail("Failed to set malformed REG_DWORD fixture");
            }
        }
        CleanItem badDwordItem;
        badDwordItem.path = L"HKCU\\" + badTypeSub;
        badDwordItem.actionKind = ItemActionKind::DeleteRegistryKey;
        if (scanners::ExportRegistryBackup({badDwordItem}, bkpFailDir, outPath, outErr) || outErr.empty() || !outPath.empty()) {
            return Fail("ExportRegistryBackup must fail closed on malformed REG_DWORD size");
        }

        std::wstring unknownTypeSub = regSandbox + L"\\UnknownType";
        {
            util::HKeyGuard hk;
            if (RegCreateKeyExW(HKEY_CURRENT_USER, unknownTypeSub.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE, KEY_WRITE, nullptr, &hk, nullptr) != ERROR_SUCCESS) {
                return Fail("Failed to create isolated HKCU UnknownType key");
            }
            const BYTE payload[4] = {0xAA, 0xBB, 0xCC, 0xDD};
            if (!regression_b_detail::SetRegValueRaw(hk, L"Custom999", 999, payload, sizeof(payload))) {
                return Fail("Failed to set unsupported registry type fixture");
            }
        }
        CleanItem unknownTypeItem;
        unknownTypeItem.path = L"HKCU\\" + unknownTypeSub;
        unknownTypeItem.actionKind = ItemActionKind::DeleteRegistryKey;
        if (scanners::ExportRegistryBackup({unknownTypeItem}, bkpFailDir, outPath, outErr) || outErr.empty() || !outPath.empty()) {
            return Fail("ExportRegistryBackup must fail closed on unsupported registry value type");
        }

        if (regression_b_detail::CountFilesInDir(bkpFailDir) != 0) {
            return Fail("Failed registry backup attempts must not leave files in backup directory");
        }
    }

    // ---- 3. Incomplete Write Failure & Partial File Removal ----
    {
        std::wstring outPath;
        std::wstring outErr;
        int callCount = 0;
        scanners::BackupWriteFn failMidWrite = [&](void* hFile, const void* data, uint32_t toWrite, uint32_t& written, uint32_t& winErr) -> bool {
            ++callCount;
            DWORD dw = 0;
            if (callCount == 1) {
                BOOL ok = WriteFile(static_cast<HANDLE>(hFile), data, toWrite, &dw, nullptr);
                written = static_cast<uint32_t>(dw);
                winErr = ok ? 0 : static_cast<uint32_t>(GetLastError());
                return ok != FALSE;
            }
            // Write partial payload then fail on next chunk or return error
            uint32_t partial = toWrite > 8 ? 8 : toWrite;
            WriteFile(static_cast<HANDLE>(hFile), data, partial, &dw, nullptr);
            written = static_cast<uint32_t>(dw);
            winErr = ERROR_DISK_FULL;
            return false;
        };

        if (scanners::WriteRegistryBackupFile(bkpIncompleteDir, L"Windows Registry Editor Version 5.00\r\n\r\n", outPath, outErr, failMidWrite)) {
            return Fail("WriteRegistryBackupFile should fail when write fails mid-stream");
        }
        if (outErr.empty() || !outPath.empty()) {
            return Fail("WriteRegistryBackupFile failed to propagate error or clear outPath");
        }
        if (regression_b_detail::CountFilesInDir(bkpIncompleteDir) != 0) {
            return Fail("Incomplete .reg backup file was not removed after write failure");
        }

        // Also verify zero-byte write (written == 0 with TRUE return) fails closed and removes file
        scanners::BackupWriteFn zeroWrite = [&](void*, const void*, uint32_t, uint32_t& written, uint32_t& winErr) -> bool {
            written = 0;
            winErr = 0;
            return true;
        };
        if (scanners::WriteRegistryBackupFile(bkpIncompleteDir, L"Windows Registry Editor Version 5.00\r\n\r\n", outPath, outErr, zeroWrite) ||
            outErr.empty() || !outPath.empty() || regression_b_detail::CountFilesInDir(bkpIncompleteDir) != 0) {
            return Fail("Zero-byte write did not fail closed or left incomplete file behind");
        }
    }

    // ---- 4. Type Preservation, Subtree Recursion, View Path & Back-to-Back Unique GUID Backups ----
    {
        std::wstring typeKeySub = regSandbox + L"\\TypeTest";
        std::wstring childKeySub = typeKeySub + L"\\Sub\\Child";
        std::wstring wow32Sub = regSandbox + L"\\WOW6432Node\\Test32";

        {
            util::HKeyGuard hk;
            if (RegCreateKeyExW(HKEY_CURRENT_USER, typeKeySub.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE, KEY_WRITE, nullptr, &hk, nullptr) != ERROR_SUCCESS) {
                return Fail("Failed to create isolated HKCU TypeTest key");
            }
            const wchar_t* defStr = L"Default\\Path \"Quoted\"";
            const wchar_t* regStr = L"中文测试 C:\\Program Files\\App \"v1\"";
            const wchar_t* multiLineStr = L"Line1\r\nLine2";
            const wchar_t* expandStr = L"%SystemRoot%\\System32";
            const wchar_t multiSz[] = L"Alpha\0Beta\0";
            const BYTE binData[] = {0xDE, 0xAD, 0xBE, 0xEF};
            const DWORD dwordVal = 0x12345678u;
            const uint64_t qwordVal = 0x0102030405060708ULL;
            const BYTE noneData[] = {0xAA, 0xBB};

            bool setOk =
                regression_b_detail::SetRegValueRaw(hk, nullptr, REG_SZ, defStr, static_cast<DWORD>((wcslen(defStr) + 1) * sizeof(wchar_t))) &&
                regression_b_detail::SetRegValueRaw(hk, L"StrVal", REG_SZ, regStr, static_cast<DWORD>((wcslen(regStr) + 1) * sizeof(wchar_t))) &&
                regression_b_detail::SetRegValueRaw(hk, L"MultilineStr", REG_SZ, multiLineStr, static_cast<DWORD>((wcslen(multiLineStr) + 1) * sizeof(wchar_t))) &&
                regression_b_detail::SetRegValueRaw(hk, L"ExpandVal", REG_EXPAND_SZ, expandStr, static_cast<DWORD>((wcslen(expandStr) + 1) * sizeof(wchar_t))) &&
                regression_b_detail::SetRegValueRaw(hk, L"MultiVal", REG_MULTI_SZ, multiSz, sizeof(multiSz)) &&
                regression_b_detail::SetRegValueRaw(hk, L"BinVal", REG_BINARY, binData, sizeof(binData)) &&
                regression_b_detail::SetRegValueRaw(hk, L"DwordVal", REG_DWORD, &dwordVal, sizeof(dwordVal)) &&
                regression_b_detail::SetRegValueRaw(hk, L"QwordVal", REG_QWORD, &qwordVal, sizeof(qwordVal)) &&
                regression_b_detail::SetRegValueRaw(hk, L"NoneVal", REG_NONE, noneData, sizeof(noneData));
            if (!setOk) {
                return Fail("Failed to populate isolated HKCU TypeTest values");
            }
        }
        {
            util::HKeyGuard hkChild;
            if (RegCreateKeyExW(HKEY_CURRENT_USER, childKeySub.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE, KEY_WRITE, nullptr, &hkChild, nullptr) != ERROR_SUCCESS) {
                return Fail("Failed to create isolated HKCU child key");
            }
            const DWORD childDw = 0xCAFEBABEu;
            if (!regression_b_detail::SetRegValueRaw(hkChild, L"ChildDword", REG_DWORD, &childDw, sizeof(childDw))) {
                return Fail("Failed to set ChildDword");
            }
        }
        {
            util::HKeyGuard hkWow;
            if (RegCreateKeyExW(HKEY_CURRENT_USER, wow32Sub.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE, KEY_WRITE, nullptr, &hkWow, nullptr) != ERROR_SUCCESS) {
                return Fail("Failed to create isolated HKCU WOW6432Node key");
            }
            const wchar_t* v32 = L"view32";
            if (!regression_b_detail::SetRegValueRaw(hkWow, L"ViewTag", REG_SZ, v32, static_cast<DWORD>((wcslen(v32) + 1) * sizeof(wchar_t)))) {
                return Fail("Failed to set ViewTag in WOW6432Node fixture");
            }
        }

        CleanItem keyItem;
        keyItem.path = L"HKCU\\" + typeKeySub;
        keyItem.actionKind = ItemActionKind::DeleteRegistryKey;

        CleanItem wowItem;
        wowItem.path = L"HKCU\\" + wow32Sub;
        wowItem.actionKind = ItemActionKind::DeleteRegistryKey;

        std::wstring bkpPath1, bkpErr1;
        std::wstring bkpPath2, bkpErr2;
        if (!scanners::ExportRegistryBackup({keyItem, wowItem}, bkpValidDir, bkpPath1, bkpErr1)) {
            return Fail("Back-to-back ExportRegistryBackup #1 failed: " + util::WideToUtf8(bkpErr1));
        }
        if (!scanners::ExportRegistryBackup({keyItem, wowItem}, bkpValidDir, bkpPath2, bkpErr2)) {
            return Fail("Back-to-back ExportRegistryBackup #2 failed: " + util::WideToUtf8(bkpErr2));
        }
        if (bkpPath1.empty() || bkpPath2.empty() || bkpPath1 == bkpPath2) {
            return Fail("Back-to-back backups did not produce unique GUID filenames");
        }
        if (!util::PathExistsRaw(bkpPath1) || !util::PathExistsRaw(bkpPath2)) {
            return Fail("Back-to-back backup files missing on disk");
        }

        std::wstring regContent;
        if (!regression_b_detail::ReadUtf16LeRegFile(bkpPath1, regContent)) {
            return Fail("Failed to read UTF-16LE .reg backup file");
        }
        const std::wstring expectedSubstrings[] = {
            L"Windows Registry Editor Version 5.00",
            L"[HKEY_CURRENT_USER\\" + typeKeySub + L"]",
            L"[HKEY_CURRENT_USER\\" + childKeySub + L"]",
            L"[HKEY_CURRENT_USER\\" + wow32Sub + L"]",
            L"@=\"Default\\\\Path \\\"Quoted\\\"\"",
            L"\"StrVal\"=\"中文测试 C:\\\\Program Files\\\\App \\\"v1\\\"\"",
            L"\"MultilineStr\"=hex(1):",
            L"\"ExpandVal\"=hex(2):",
            L"\"MultiVal\"=hex(7):",
            L"\"BinVal\"=hex:de,ad,be,ef",
            L"\"DwordVal\"=dword:12345678",
            L"\"QwordVal\"=hex(b):08,07,06,05,04,03,02,01",
            L"\"NoneVal\"=hex(0):aa,bb",
            L"\"ChildDword\"=dword:cafebabe",
            L"\"ViewTag\"=\"view32\""
        };
        for (const auto& expected : expectedSubstrings) {
            if (regContent.find(expected) == std::wstring::npos) {
                return Fail("Type/view preservation mismatch in .reg export; missing: " + util::WideToUtf8(expected));
            }
        }

        // Single-value backup preservation check
        CleanItem singleVal;
        singleVal.path = L"HKCU\\" + typeKeySub;
        singleVal.valueName = L"DwordVal";
        singleVal.actionKind = ItemActionKind::DeleteRegistryValue;
        std::wstring bkpValPath, bkpValErr;
        if (!scanners::ExportRegistryBackup({singleVal}, bkpValidDir, bkpValPath, bkpValErr)) {
            return Fail("Single value ExportRegistryBackup failed: " + util::WideToUtf8(bkpValErr));
        }
        std::wstring singleContent;
        if (!regression_b_detail::ReadUtf16LeRegFile(bkpValPath, singleContent) ||
            singleContent.find(L"\"DwordVal\"=dword:12345678") == std::wstring::npos) {
            return Fail("Single value .reg backup missing expected dword value");
        }
    }

    return true;
}

} // namespace sysclean
