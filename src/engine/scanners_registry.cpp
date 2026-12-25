#include "engine/scanners.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>

#include <algorithm>
#include <cstdio>
#include <unordered_set>

namespace sysclean::scanners {

using namespace util;

namespace {

void FinalizeRule(ScanContext& ctx, RuleResult&& rule, bool defaultSelected, std::vector<RuleResult>& out) {
    rule.lockedByPrivilege = (rule.requiresAdmin && !ctx.isAdmin);
    if (defaultSelected && !rule.lockedByPrivilege) {
        for (auto& item : rule.items) {
            item.selected = true;
        }
    }
    if (!rule.items.empty()) {
        out.push_back(std::move(rule));
    }
}

void ScanUninstallHive(
    HKEY root,
    const wchar_t* hiveLabel,
    REGSAM wowFlags,
    std::unordered_set<std::wstring>& seenPaths,
    std::vector<CleanItem>& outItems) {
    const std::wstring baseKey = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
    HKeyGuard hBase;
    if (RegOpenKeyExW(root, baseKey.c_str(), 0, KEY_READ | wowFlags, &hBase) != ERROR_SUCCESS) {
        return;
    }
    wchar_t subName[256] = {};
    for (DWORD i = 0;; ++i) {
        DWORD len = 256;
        if (RegEnumKeyExW(hBase, i, subName, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
            break;
        }
        std::wstring keyName(subName, len);
        std::wstring fullSub = baseKey + L"\\" + keyName;

        DWORD sysComp = 0;
        DWORD winInst = 0;
        std::wstring parentKey, releaseType;
        if (ReadRegDword(root, fullSub, L"SystemComponent", wowFlags, sysComp) && sysComp == 1) continue;
        if (ReadRegDword(root, fullSub, L"WindowsInstaller", wowFlags, winInst) && winInst == 1) continue;
        if (ReadRegString(root, fullSub, L"ParentKeyName", wowFlags, parentKey) && !parentKey.empty()) continue;
        if (ReadRegString(root, fullSub, L"ReleaseType", wowFlags, releaseType) && !releaseType.empty()) continue;

        std::wstring uninstallStr, installLoc, displayName;
        ReadRegString(root, fullSub, L"DisplayName", wowFlags, displayName);
        if (!ReadRegString(root, fullSub, L"UninstallString", wowFlags, uninstallStr) || uninstallStr.empty()) continue;
        ReadRegString(root, fullSub, L"InstallLocation", wowFlags, installLoc);

        std::wstring uninstExe = ExtractExecutableFromCommand(uninstallStr);
        if (uninstExe.empty()) continue;
        if (!IsFixedLocalPath(uninstExe)) continue;
        if (PathExistsWithWow64Check(uninstExe)) continue;

        std::wstring locClean = TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(installLoc))));
        if (!locClean.empty()) {
            if (!IsFixedLocalPath(locClean) || PathExistsWithWow64Check(locClean)) {
                continue;
            }
        }

        std::wstring regFull = std::wstring(hiveLabel) + L"\\" + fullSub;
        if (!seenPaths.insert(ToLower(regFull)).second) continue;

        CleanItem item;
        item.path = regFull;
        item.actionKind = ItemActionKind::DeleteRegistryKey;
        item.detail = (displayName.empty() ? keyName : displayName) + L" · 卸载程序已不存在: " + uninstExe;
        outItems.push_back(std::move(item));
    }
}

void ScanAppPathsHive(
    HKEY root,
    const wchar_t* hiveLabel,
    REGSAM wowFlags,
    std::unordered_set<std::wstring>& seenPaths,
    std::vector<CleanItem>& outItems) {
    const std::wstring baseKey = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths";
    HKeyGuard hBase;
    if (RegOpenKeyExW(root, baseKey.c_str(), 0, KEY_READ | wowFlags, &hBase) != ERROR_SUCCESS) {
        return;
    }
    wchar_t subName[256] = {};
    for (DWORD i = 0;; ++i) {
        DWORD len = 256;
        if (RegEnumKeyExW(hBase, i, subName, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
            break;
        }
        std::wstring keyName(subName, len);
        std::wstring fullSub = baseKey + L"\\" + keyName;
        std::wstring target;
        if (!ReadRegString(root, fullSub, nullptr, wowFlags, target) || target.empty()) continue;
        std::wstring cleanTarget = NormalizeSlashes(StripQuotes(ExpandEnv(target)));
        if (!IsFixedLocalPath(cleanTarget) || IsSystemHostBinary(cleanTarget)) continue;
        if (PathExistsWithWow64Check(cleanTarget)) continue;

        std::wstring regFull = std::wstring(hiveLabel) + L"\\" + fullSub;
        if (!seenPaths.insert(ToLower(regFull)).second) continue;

        CleanItem item;
        item.path = regFull;
        item.actionKind = ItemActionKind::DeleteRegistryKey;
        item.detail = L"指向已不存在的目标程序: " + cleanTarget;
        outItems.push_back(std::move(item));
    }
}

void ScanAutorunHive(
    HKEY root,
    const wchar_t* hiveLabel,
    REGSAM wowFlags,
    std::unordered_set<std::wstring>& seen,
    std::vector<CleanItem>& outItems) {
    const std::wstring subKey = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run";
    HKeyGuard hKey;
    if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_READ | wowFlags, &hKey) != ERROR_SUCCESS) {
        return;
    }
    wchar_t valName[512] = {};
    BYTE dataBuf[2048] = {};
    for (DWORD i = 0; i < 100000; ++i) {
        DWORD valLen = 512;
        DWORD dataLen = sizeof(dataBuf);
        DWORD type = 0;
        LSTATUS st = RegEnumValueW(hKey, i, valName, &valLen, nullptr, &type, dataBuf, &dataLen);
        if (st != ERROR_SUCCESS && st != ERROR_MORE_DATA) break;
        if (st != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) continue;

        std::wstring name(valName, valLen);
        std::wstring cmd(reinterpret_cast<const wchar_t*>(dataBuf));
        std::wstring exe = ExtractExecutableFromCommand(cmd);
        if (exe.empty() || !IsFixedLocalPath(exe) || IsSystemHostBinary(exe)) continue;
        if (PathExistsWithWow64Check(exe)) continue;

        std::wstring regKeyPath = std::wstring(hiveLabel) + L"\\" + subKey;
        if (!seen.insert(ToLower(regKeyPath + L"|" + name)).second) continue;

        CleanItem item;
        item.path = regKeyPath;
        item.valueName = name;
        item.actionKind = ItemActionKind::DeleteRegistryValue;
        item.detail = name + L" · 启动项目标不存在: " + exe;
        outItems.push_back(std::move(item));
    }
}

void ScanPathValueKey(
    const std::wstring& fullKeyLabel,
    const std::wstring& subKey,
    bool stripMuiSuffix,
    std::vector<CleanItem>& outItems) {
    HKeyGuard hKey;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, subKey.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return;
    }
    wchar_t valName[1024] = {};
    for (DWORD i = 0; i < 100000; ++i) {
        DWORD valLen = 1024;
        LSTATUS st = RegEnumValueW(hKey, i, valName, &valLen, nullptr, nullptr, nullptr, nullptr);
        if (st != ERROR_SUCCESS && st != ERROR_MORE_DATA) break;
        if (st != ERROR_SUCCESS) continue;

        std::wstring rawName(valName, valLen);
        std::wstring exePath = rawName;
        if (stripMuiSuffix) {
            if (EndsWithI(exePath, L".FriendlyAppName")) {
                exePath.resize(exePath.size() - 16);
            } else if (EndsWithI(exePath, L".ApplicationCompany")) {
                exePath.resize(exePath.size() - 19);
            } else {
                continue;
            }
        }
        if (!EndsWithI(exePath, L".exe")) continue;
        if (!IsFixedLocalPath(exePath)) continue;
        if (PathExistsWithWow64Check(exePath)) continue;

        CleanItem item;
        item.path = fullKeyLabel;
        item.valueName = rawName;
        item.actionKind = ItemActionKind::DeleteRegistryValue;
        item.detail = L"已不存在的程序历史缓存: " + exePath;
        outItems.push_back(std::move(item));
    }
}

// ---------- UTF-16LE .reg backup serialization ----------

std::wstring EscapeRegString(std::wstring_view s) {
    std::wstring out;
    out.reserve(s.size() + 8);
    for (wchar_t c : s) {
        if (c == L'\\' || c == L'"') {
            out.push_back(L'\\');
        }
        out.push_back(c);
    }
    return out;
}

std::wstring FormatHexBytes(const BYTE* data, DWORD len, const wchar_t* prefix) {
    std::wstring out = prefix;
    wchar_t buf[8] = {};
    for (DWORD i = 0; i < len; ++i) {
        if (i > 0) out.push_back(L',');
        swprintf(buf, 8, L"%02x", data[i]);
        out += buf;
    }
    return out;
}

void DumpRegistryKeyRecursive(HKEY root, const std::wstring& subKey, std::wstring& outText, int depth) {
    if (depth > 16) return;
    HKeyGuard hKey;
    if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return;
    }

    outText += L"[" + HkeyToName(root) + L"\\" + subKey + L"]\r\n";

    DWORD maxValNameLen = 256;
    DWORD maxValLen = 1024;
    DWORD valCount = 0;
    DWORD subKeyCount = 0;
    RegQueryInfoKeyW(hKey, nullptr, nullptr, nullptr, &subKeyCount, nullptr, nullptr,
                     &valCount, &maxValNameLen, &maxValLen, nullptr, nullptr);

    std::vector<wchar_t> nameBuf(maxValNameLen + 4, L'\0');
    std::vector<BYTE> dataBuf(maxValLen + 16, 0);

    for (DWORD i = 0; i < valCount; ++i) {
        DWORD nameLen = static_cast<DWORD>(nameBuf.size());
        DWORD dataLen = static_cast<DWORD>(dataBuf.size());
        DWORD type = 0;
        LSTATUS st = RegEnumValueW(hKey, i, nameBuf.data(), &nameLen, nullptr, &type, dataBuf.data(), &dataLen);
        if (st != ERROR_SUCCESS) continue;

        if (nameLen == 0) {
            outText += L"@=";
        } else {
            outText += L"\"" + EscapeRegString(std::wstring_view(nameBuf.data(), nameLen)) + L"\"=";
        }

        if (type == REG_SZ) {
            std::wstring valStr(reinterpret_cast<const wchar_t*>(dataBuf.data()));
            outText += L"\"" + EscapeRegString(valStr) + L"\"\r\n";
        } else if (type == REG_DWORD && dataLen >= 4) {
            DWORD dw = 0;
            memcpy(&dw, dataBuf.data(), 4);
            wchar_t hexBuf[16] = {};
            swprintf(hexBuf, 16, L"dword:%08x", dw);
            outText += hexBuf;
            outText += L"\r\n";
        } else if (type == REG_EXPAND_SZ) {
            outText += FormatHexBytes(dataBuf.data(), dataLen, L"hex(2):") + L"\r\n";
        } else if (type == REG_MULTI_SZ) {
            outText += FormatHexBytes(dataBuf.data(), dataLen, L"hex(7):") + L"\r\n";
        } else if (type == REG_QWORD) {
            outText += FormatHexBytes(dataBuf.data(), dataLen, L"hex(b):") + L"\r\n";
        } else {
            outText += FormatHexBytes(dataBuf.data(), dataLen, L"hex:") + L"\r\n";
        }
    }
    outText += L"\r\n";

    wchar_t childBuf[256] = {};
    for (DWORD i = 0; i < subKeyCount; ++i) {
        DWORD childLen = 256;
        if (RegEnumKeyExW(hKey, i, childBuf, &childLen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
            DumpRegistryKeyRecursive(root, subKey + L"\\" + std::wstring(childBuf, childLen), outText, depth + 1);
        }
    }
}

void DumpSingleRegistryValue(HKEY root, const std::wstring& subKey, const std::wstring& valName, std::wstring& outText) {
    HKeyGuard hKey;
    if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) return;
    DWORD type = 0;
    DWORD dataLen = 0;
    if (RegQueryValueExW(hKey, valName.c_str(), nullptr, &type, nullptr, &dataLen) != ERROR_SUCCESS) return;
    std::vector<BYTE> dataBuf(dataLen + 8, 0);
    if (RegQueryValueExW(hKey, valName.c_str(), nullptr, &type, dataBuf.data(), &dataLen) != ERROR_SUCCESS) return;

    outText += L"[" + HkeyToName(root) + L"\\" + subKey + L"]\r\n";
    outText += valName.empty() ? L"@=" : (L"\"" + EscapeRegString(valName) + L"\"=");
    if (type == REG_SZ) {
        std::wstring valStr(reinterpret_cast<const wchar_t*>(dataBuf.data()));
        outText += L"\"" + EscapeRegString(valStr) + L"\"\r\n\r\n";
    } else if (type == REG_DWORD && dataLen >= 4) {
        DWORD dw = 0;
        memcpy(&dw, dataBuf.data(), 4);
        wchar_t hexBuf[16] = {};
        swprintf(hexBuf, 16, L"dword:%08x\r\n\r\n", dw);
        outText += hexBuf;
    } else if (type == REG_EXPAND_SZ) {
        outText += FormatHexBytes(dataBuf.data(), dataLen, L"hex(2):") + L"\r\n\r\n";
    } else if (type == REG_MULTI_SZ) {
        outText += FormatHexBytes(dataBuf.data(), dataLen, L"hex(7):") + L"\r\n\r\n";
    } else if (type == REG_QWORD) {
        outText += FormatHexBytes(dataBuf.data(), dataLen, L"hex(b):") + L"\r\n\r\n";
    } else {
        outText += FormatHexBytes(dataBuf.data(), dataLen, L"hex:") + L"\r\n\r\n";
    }
}

bool EnsureDirectoryRecursive(const std::wstring& dir) {
    if (dir.empty()) return false;
    if (IsDirectoryRaw(dir)) return true;
    std::wstring parent = GetParentDir(dir);
    if (!parent.empty() && parent != dir && !IsDirectoryRaw(parent)) {
        EnsureDirectoryRecursive(parent);
    }
    return CreateDirectoryW(ToLongPath(dir).c_str(), nullptr) != FALSE || GetLastError() == ERROR_ALREADY_EXISTS;
}

} // namespace

void ScanRegistryLeftovers(ScanContext& ctx, std::vector<RuleResult>& out) {
    // 1. Ghost Uninstall entries
    ctx.Report(L"正在扫描残留注册表与配置项", L"失效卸载注册表项", 0.59);
    {
        RuleResult rule;
        rule.id = "reg_ghost_uninstall";
        rule.category = CategoryId::RegistryLeftovers;
        rule.name = L"失效卸载注册表项 (Uninstall)";
        rule.description = L"卸载程序与安装目录均已不存在的非系统组件卸载条目（清理前自动生成 .reg 备份）";
        rule.risk = RiskLevel::Moderate;

        std::unordered_set<std::wstring> seen;
        ScanUninstallHive(HKEY_CURRENT_USER, L"HKCU", KEY_WOW64_64KEY, seen, rule.items);
        if (ctx.isAdmin) {
            ScanUninstallHive(HKEY_LOCAL_MACHINE, L"HKLM", KEY_WOW64_64KEY, seen, rule.items);
            ScanUninstallHive(HKEY_LOCAL_MACHINE, L"HKLM", KEY_WOW64_32KEY, seen, rule.items);
        }
        FinalizeRule(ctx, std::move(rule), false, out);
    }

    if (ctx.cancelFlag.load()) return;

    // 2. Dead App Paths
    ctx.Report(L"正在扫描残留注册表与配置项", L"失效 App Paths 映射", 0.62);
    {
        RuleResult rule;
        rule.id = "reg_dead_app_paths";
        rule.category = CategoryId::RegistryLeftovers;
        rule.name = L"失效 App Paths 程序路径映射";
        rule.description = L"清理指向已删除可执行文件的 App Paths 注册表键";
        rule.risk = RiskLevel::Moderate;

        std::unordered_set<std::wstring> seen;
        ScanAppPathsHive(HKEY_CURRENT_USER, L"HKCU", KEY_WOW64_64KEY, seen, rule.items);
        if (ctx.isAdmin) {
            ScanAppPathsHive(HKEY_LOCAL_MACHINE, L"HKLM", KEY_WOW64_64KEY, seen, rule.items);
            ScanAppPathsHive(HKEY_LOCAL_MACHINE, L"HKLM", KEY_WOW64_32KEY, seen, rule.items);
        }
        FinalizeRule(ctx, std::move(rule), true, out);
    }

    if (ctx.cancelFlag.load()) return;

    // 3. Dead Run autorun entries
    ctx.Report(L"正在扫描残留注册表与配置项", L"失效开机自启动项", 0.65);
    {
        RuleResult rule;
        rule.id = "reg_dead_autorun";
        rule.category = CategoryId::RegistryLeftovers;
        rule.name = L"失效开机自启动项 (Run)";
        rule.description = L"目标 .exe 文件已不存在的开机启动项（默认不勾选，清理前自动备份）";
        rule.risk = RiskLevel::Moderate;

        std::unordered_set<std::wstring> seen;
        ScanAutorunHive(HKEY_CURRENT_USER, L"HKCU", KEY_WOW64_64KEY, seen, rule.items);
        if (ctx.isAdmin) {
            ScanAutorunHive(HKEY_LOCAL_MACHINE, L"HKLM", KEY_WOW64_64KEY, seen, rule.items);
            ScanAutorunHive(HKEY_LOCAL_MACHINE, L"HKLM", KEY_WOW64_32KEY, seen, rule.items);
        }
        FinalizeRule(ctx, std::move(rule), false, out);
    }

    if (ctx.cancelFlag.load()) return;

    // 4. Stale MuiCache & AppCompatFlags Store
    ctx.Report(L"正在扫描残留注册表与配置项", L"陈旧 MuiCache 与兼容性缓存", 0.68);
    {
        RuleResult rule;
        rule.id = "reg_stale_muicache_compat";
        rule.category = CategoryId::RegistryLeftovers;
        rule.name = L"陈旧 MuiCache 与程序兼容性历史记录";
        rule.description = L"清理指向已删除本地 .exe 的 Shell MuiCache 和 AppCompatFlags 记录";
        rule.risk = RiskLevel::Safe;

        ScanPathValueKey(
            L"HKCU\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache",
            L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache",
            true,
            rule.items);
        ScanPathValueKey(
            L"HKCU\\Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store",
            L"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store",
            false,
            rule.items);
        FinalizeRule(ctx, std::move(rule), true, out);
    }

    if (ctx.cancelFlag.load()) return;

    // 5. Empty HKCU\Software keys
    ctx.Report(L"正在扫描残留注册表与配置项", L"空置 HKCU\\Software 键", 0.71);
    {
        RuleResult rule;
        rule.id = "reg_empty_software_keys";
        rule.category = CategoryId::RegistryLeftovers;
        rule.name = L"空置软件配置注册表键 (HKCU\\Software)";
        rule.description = L"整个子树内无任何键值的孤立空注册表键（清理前自动备份）";
        rule.risk = RiskLevel::Safe;

        HKeyGuard hSoft;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &hSoft) == ERROR_SUCCESS) {
            wchar_t subName[256] = {};
            for (DWORD i = 0;; ++i) {
                DWORD len = 256;
                if (RegEnumKeyExW(hSoft, i, subName, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                std::wstring keyName(subName, len);
                if (IsProtectedDirectoryName(keyName)) continue;
                std::wstring fullSub = L"Software\\" + keyName;
                if (!RegKeyHasAnyValuesRecursive(HKEY_CURRENT_USER, fullSub, 0, 6)) {
                    CleanItem item;
                    item.path = L"HKCU\\" + fullSub;
                    item.actionKind = ItemActionKind::DeleteRegistryKey;
                    item.detail = L"该注册表分支内不包含任何键值";
                    rule.items.push_back(std::move(item));
                }
            }
        }
        FinalizeRule(ctx, std::move(rule), true, out);
    }
}

bool ExportRegistryBackup(
    const std::vector<CleanItem>& regItems,
    const std::wstring& backupDirectory,
    std::wstring& outBackupPath,
    std::wstring& outError) {
    outBackupPath.clear();
    outError.clear();
    if (regItems.empty()) return true;

    if (!EnsureDirectoryRecursive(backupDirectory)) {
        outError = L"无法创建注册表备份目录: " + backupDirectory;
        return false;
    }

    std::wstring text = L"Windows Registry Editor Version 5.00\r\n\r\n";
    std::unordered_set<std::wstring> dumpedKeys;

    for (const auto& item : regItems) {
        HKEY root = nullptr;
        std::wstring subKey;
        if (!ParseRegistryPath(item.path, root, subKey)) continue;

        if (item.actionKind == ItemActionKind::DeleteRegistryKey) {
            std::wstring k = ToLower(HkeyToName(root) + L"\\" + subKey);
            if (dumpedKeys.insert(k).second) {
                DumpRegistryKeyRecursive(root, subKey, text, 0);
            }
        } else if (item.actionKind == ItemActionKind::DeleteRegistryValue) {
            DumpSingleRegistryValue(root, subKey, item.valueName, text);
        }
    }

    std::wstring fileName = L"reg_backup_" + FormatTimestampCompact() + L".reg";
    std::wstring fullPath = JoinPath(backupDirectory, fileName);

    HANDLE hFile = CreateFileW(
        ToLongPath(fullPath).c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        outError = L"无法写入注册表备份文件: " + fullPath;
        return false;
    }

    // Write UTF-16LE BOM
    const BYTE bom[2] = {0xFF, 0xFE};
    DWORD written = 0;
    BOOL ok1 = WriteFile(hFile, bom, 2, &written, nullptr);
    DWORD totalBytes = static_cast<DWORD>(text.size() * sizeof(wchar_t));
    BOOL ok2 = WriteFile(hFile, text.data(), totalBytes, &written, nullptr);
    CloseHandle(hFile);

    if (!ok1 || !ok2) {
        outError = L"写入注册表备份文件失败: " + fullPath;
        return false;
    }

    outBackupPath = fullPath;
    return true;
}

} // namespace sysclean::scanners
