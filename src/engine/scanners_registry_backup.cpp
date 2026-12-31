#include "ui/i18n.hpp"
#include "engine/scanners.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>
#include <objbase.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string_view>
#include <unordered_set>

namespace sysclean::scanners {

using namespace util;

namespace {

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

constexpr int kMaxRegDumpDepth = 16;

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

bool FormatRegistryValueLine(
    std::wstring_view valName,
    DWORD type,
    const BYTE* data,
    DWORD dataLen,
    std::wstring& outLine,
    std::wstring& outError) {
    outLine.clear();
    if (dataLen > 0 && !data) {
        outError = sysclean::i18n::Text(L"注册表值数据缓冲区为空");
        return false;
    }

    std::wstring prefix = valName.empty()
        ? L"@="
        : (L"\"" + EscapeRegString(valName) + L"\"=");

    switch (type) {
        case REG_NONE:
            outLine = prefix + FormatHexBytes(data, dataLen, L"hex(0):") + L"\r\n";
            return true;

        case REG_SZ: {
            if (dataLen % sizeof(wchar_t) != 0) {
                outError = sysclean::i18n::Text(L"REG_SZ 字节长度不是 UTF-16 偶数 (") + std::to_wstring(dataLen) + L")";
                return false;
            }
            size_t wcCount = dataLen / sizeof(wchar_t);
            std::wstring_view sv(reinterpret_cast<const wchar_t*>(data), wcCount);
            if (!sv.empty() && sv.back() == L'\0') {
                sv.remove_suffix(1);
            }
            bool needsHex = false;
            for (wchar_t c : sv) {
                if (c == L'\0' || c == L'\r' || c == L'\n') {
                    needsHex = true;
                    break;
                }
            }
            if (needsHex) {
                outLine = prefix + FormatHexBytes(data, dataLen, L"hex(1):") + L"\r\n";
            } else {
                outLine = prefix + L"\"" + EscapeRegString(sv) + L"\"\r\n";
            }
            return true;
        }

        case REG_EXPAND_SZ:
            if (dataLen % sizeof(wchar_t) != 0) {
                outError = sysclean::i18n::Text(L"REG_EXPAND_SZ 字节长度不是 UTF-16 偶数 (") + std::to_wstring(dataLen) + L")";
                return false;
            }
            outLine = prefix + FormatHexBytes(data, dataLen, L"hex(2):") + L"\r\n";
            return true;

        case REG_BINARY:
            outLine = prefix + FormatHexBytes(data, dataLen, L"hex:") + L"\r\n";
            return true;

        case REG_DWORD: {
            if (dataLen != sizeof(DWORD)) {
                outError = sysclean::i18n::Text(L"REG_DWORD 字节长度非法 (") + std::to_wstring(dataLen) + L")";
                return false;
            }
            DWORD dw = 0;
            std::memcpy(&dw, data, sizeof(DWORD));
            wchar_t hexBuf[24] = {};
            swprintf(hexBuf, 24, L"dword:%08x", dw);
            outLine = prefix + hexBuf + L"\r\n";
            return true;
        }

        case REG_DWORD_BIG_ENDIAN:
            if (dataLen != sizeof(DWORD)) {
                outError = sysclean::i18n::Text(L"REG_DWORD_BIG_ENDIAN 字节长度非法 (") + std::to_wstring(dataLen) + L")";
                return false;
            }
            outLine = prefix + FormatHexBytes(data, dataLen, L"hex(5):") + L"\r\n";
            return true;

        case REG_LINK:
            if (dataLen % sizeof(wchar_t) != 0) {
                outError = sysclean::i18n::Text(L"REG_LINK 字节长度不是 UTF-16 偶数 (") + std::to_wstring(dataLen) + L")";
                return false;
            }
            outLine = prefix + FormatHexBytes(data, dataLen, L"hex(6):") + L"\r\n";
            return true;

        case REG_MULTI_SZ:
            if (dataLen % sizeof(wchar_t) != 0) {
                outError = sysclean::i18n::Text(L"REG_MULTI_SZ 字节长度不是 UTF-16 偶数 (") + std::to_wstring(dataLen) + L")";
                return false;
            }
            outLine = prefix + FormatHexBytes(data, dataLen, L"hex(7):") + L"\r\n";
            return true;

        case REG_RESOURCE_LIST:
            outLine = prefix + FormatHexBytes(data, dataLen, L"hex(8):") + L"\r\n";
            return true;

        case REG_FULL_RESOURCE_DESCRIPTOR:
            outLine = prefix + FormatHexBytes(data, dataLen, L"hex(9):") + L"\r\n";
            return true;

        case REG_RESOURCE_REQUIREMENTS_LIST:
            outLine = prefix + FormatHexBytes(data, dataLen, L"hex(a):") + L"\r\n";
            return true;

        case REG_QWORD:
            if (dataLen != sizeof(uint64_t)) {
                outError = sysclean::i18n::Text(L"REG_QWORD 字节长度非法 (") + std::to_wstring(dataLen) + L")";
                return false;
            }
            outLine = prefix + FormatHexBytes(data, dataLen, L"hex(b):") + L"\r\n";
            return true;

        default:
            outError = sysclean::i18n::Text(L"不支持的注册表值类型 (") + std::to_wstring(type) + L")";
            return false;
    }
}

bool DumpRegistryKeyRecursive(
    HKEY root,
    const std::wstring& subKey,
    std::wstring& outText,
    int depth,
    std::wstring& outError) {
    if (depth > kMaxRegDumpDepth) {
        outError = sysclean::i18n::Text(L"注册表键递归深度超过安全上限 (") + std::to_wstring(kMaxRegDumpDepth) + L"): " +
                   HkeyToName(root) + L"\\" + subKey;
        return false;
    }

    HKeyGuard hKey;
    LSTATUS st = RegOpenKeyExW(root, subKey.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hKey);
    if (st != ERROR_SUCCESS) {
        outError = sysclean::i18n::Text(L"无法打开注册表键 (") + std::to_wstring(st) + L"): " + HkeyToName(root) + L"\\" + subKey;
        return false;
    }

    DWORD subKeyCount = 0;
    DWORD maxSubKeyLen = 0;
    DWORD valCount = 0;
    DWORD maxValNameLen = 0;
    DWORD maxValLen = 0;
    st = RegQueryInfoKeyW(
        hKey, nullptr, nullptr, nullptr,
        &subKeyCount, &maxSubKeyLen, nullptr,
        &valCount, &maxValNameLen, &maxValLen, nullptr, nullptr);
    if (st != ERROR_SUCCESS) {
        outError = sysclean::i18n::Text(L"查询注册表键信息失败 (") + std::to_wstring(st) + L"): " + HkeyToName(root) + L"\\" + subKey;
        return false;
    }

    outText += L"[" + HkeyToName(root) + L"\\" + subKey + L"]\r\n";

    std::vector<wchar_t> nameBuf(static_cast<size_t>(maxValNameLen) + 16, L'\0');
    std::vector<BYTE> dataBuf(static_cast<size_t>(maxValLen) + 16, 0);

    for (DWORD i = 0; i < valCount; ++i) {
        DWORD nameLen = static_cast<DWORD>(nameBuf.size());
        DWORD dataLen = static_cast<DWORD>(dataBuf.size());
        DWORD type = 0;
        st = RegEnumValueW(hKey, i, nameBuf.data(), &nameLen, nullptr, &type, dataBuf.data(), &dataLen);
        if (st == ERROR_MORE_DATA) {
            if (dataLen > dataBuf.size()) {
                dataBuf.assign(static_cast<size_t>(dataLen) + 16, 0);
            }
            if (nameLen >= nameBuf.size()) {
                nameBuf.assign(static_cast<size_t>(nameLen) + 16, L'\0');
            } else if (nameBuf.size() < 32768) {
                nameBuf.assign(32768, L'\0');
            }
            nameLen = static_cast<DWORD>(nameBuf.size());
            dataLen = static_cast<DWORD>(dataBuf.size());
            st = RegEnumValueW(hKey, i, nameBuf.data(), &nameLen, nullptr, &type, dataBuf.data(), &dataLen);
        }
        if (st != ERROR_SUCCESS) {
            outError = sysclean::i18n::Text(L"枚举或读取注册表值失败 (") + std::to_wstring(st) + L"): " + HkeyToName(root) + L"\\" + subKey;
            return false;
        }

        std::wstring line;
        if (!FormatRegistryValueLine(
                std::wstring_view(nameBuf.data(), nameLen),
                type,
                dataBuf.data(),
                dataLen,
                line,
                outError)) {
            outError += L" (" + HkeyToName(root) + L"\\" + subKey + L")";
            return false;
        }
        outText += line;
    }
    outText += L"\r\n";

    std::vector<wchar_t> childBuf(static_cast<size_t>(std::max<DWORD>(maxSubKeyLen, 255)) + 16, L'\0');
    for (DWORD i = 0; i < subKeyCount; ++i) {
        DWORD childLen = static_cast<DWORD>(childBuf.size());
        st = RegEnumKeyExW(hKey, i, childBuf.data(), &childLen, nullptr, nullptr, nullptr, nullptr);
        if (st == ERROR_MORE_DATA && childBuf.size() < 1024) {
            childBuf.assign(1024, L'\0');
            childLen = static_cast<DWORD>(childBuf.size());
            st = RegEnumKeyExW(hKey, i, childBuf.data(), &childLen, nullptr, nullptr, nullptr, nullptr);
        }
        if (st != ERROR_SUCCESS) {
            outError = sysclean::i18n::Text(L"枚举注册表子键失败 (") + std::to_wstring(st) + L"): " + HkeyToName(root) + L"\\" + subKey;
            return false;
        }
        if (!DumpRegistryKeyRecursive(root, subKey + L"\\" + std::wstring(childBuf.data(), childLen), outText, depth + 1, outError)) {
            return false;
        }
    }
    return true;
}

bool DumpSingleRegistryValue(
    HKEY root,
    const std::wstring& subKey,
    const std::wstring& valName,
    std::wstring& outText,
    std::wstring& outError) {
    HKeyGuard hKey;
    LSTATUS st = RegOpenKeyExW(root, subKey.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hKey);
    if (st != ERROR_SUCCESS) {
        outError = sysclean::i18n::Text(L"无法打开注册表键 (") + std::to_wstring(st) + L"): " + HkeyToName(root) + L"\\" + subKey;
        return false;
    }

    const wchar_t* queryName = valName.empty() ? nullptr : valName.c_str();
    DWORD type = 0;
    DWORD dataLen = 0;
    st = RegQueryValueExW(hKey, queryName, nullptr, &type, nullptr, &dataLen);
    if (st != ERROR_SUCCESS) {
        outError = sysclean::i18n::Text(L"读取注册表值长度失败 (") + std::to_wstring(st) + L"): " + HkeyToName(root) + L"\\" + subKey + L"\\" + valName;
        return false;
    }

    std::vector<BYTE> dataBuf(static_cast<size_t>(dataLen) + 16, 0);
    DWORD readLen = static_cast<DWORD>(dataBuf.size());
    st = RegQueryValueExW(hKey, queryName, nullptr, &type, dataBuf.data(), &readLen);
    if (st == ERROR_MORE_DATA) {
        dataBuf.assign(static_cast<size_t>(readLen) + 16, 0);
        readLen = static_cast<DWORD>(dataBuf.size());
        st = RegQueryValueExW(hKey, queryName, nullptr, &type, dataBuf.data(), &readLen);
    }
    if (st != ERROR_SUCCESS) {
        outError = sysclean::i18n::Text(L"读取注册表值数据失败 (") + std::to_wstring(st) + L"): " + HkeyToName(root) + L"\\" + subKey + L"\\" + valName;
        return false;
    }

    std::wstring line;
    if (!FormatRegistryValueLine(valName, type, dataBuf.data(), readLen, line, outError)) {
        outError += L" (" + HkeyToName(root) + L"\\" + subKey + L")";
        return false;
    }

    outText += L"[" + HkeyToName(root) + L"\\" + subKey + L"]\r\n";
    outText += line + L"\r\n";
    return true;
}

bool EnsureDirectoryRecursive(const std::wstring& dir) {
    if (dir.empty()) return false;
    if (IsDirectoryRaw(dir)) return true;
    if (PathExistsRaw(dir)) return false;
    std::wstring parent = GetParentDir(dir);
    if (!parent.empty() && parent != dir && !IsDirectoryRaw(parent)) {
        if (!EnsureDirectoryRecursive(parent)) return false;
    }
    if (CreateDirectoryW(ToLongPath(dir).c_str(), nullptr) != FALSE) {
        return true;
    }
    return GetLastError() == ERROR_ALREADY_EXISTS && IsDirectoryRaw(dir);
}

bool GenerateGuidHex(std::wstring& outGuidHex) {
    GUID guid = {};
    if (FAILED(CoCreateGuid(&guid))) {
        return false;
    }
    wchar_t buf[40] = {};
    swprintf(buf, 40, L"%08x%04x%04x%02x%02x%02x%02x%02x%02x%02x%02x",
             guid.Data1, guid.Data2, guid.Data3,
             guid.Data4[0], guid.Data4[1], guid.Data4[2], guid.Data4[3],
             guid.Data4[4], guid.Data4[5], guid.Data4[6], guid.Data4[7]);
    outGuidHex = buf;
    return true;
}

} // namespace


bool WriteRegistryBackupFile(
    const std::wstring& backupDirectory,
    const std::wstring& utf16Text,
    std::wstring& outBackupPath,
    std::wstring& outError,
    const BackupWriteFn& customWriteFn) {
    outBackupPath.clear();
    outError.clear();

    if (backupDirectory.empty()) {
        outError = sysclean::i18n::Text(L"注册表备份目录不能为空");
        return false;
    }
    if (!EnsureDirectoryRecursive(backupDirectory)) {
        outError = sysclean::i18n::Text(L"无法创建注册表备份目录: ") + backupDirectory;
        return false;
    }
    if (utf16Text.size() > (std::numeric_limits<DWORD>::max() / sizeof(wchar_t))) {
        outError = sysclean::i18n::Text(L"注册表备份内容过大，无法写入");
        return false;
    }

    HANDLE hFile = INVALID_HANDLE_VALUE;
    std::wstring fullPath;
    for (int attempt = 0; attempt < 4; ++attempt) {
        std::wstring guidHex;
        if (!GenerateGuidHex(guidHex)) {
            outError = sysclean::i18n::Text(L"生成唯一注册表备份文件 GUID 失败");
            return false;
        }
        std::wstring fileName = L"reg_backup_" + FormatTimestampCompact() + L"_" + guidHex + L".reg";
        fullPath = JoinPath(backupDirectory, fileName);

        hFile = CreateFileW(
            ToLongPath(fullPath).c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            nullptr);
        if (hFile != INVALID_HANDLE_VALUE) {
            break;
        }
        DWORD createErr = GetLastError();
        if (createErr != ERROR_FILE_EXISTS) {
            outError = sysclean::i18n::Text(L"无法创建注册表备份文件 (") + std::to_wstring(createErr) + L"): " + fullPath;
            return false;
        }
    }
    if (hFile == INVALID_HANDLE_VALUE) {
        outError = sysclean::i18n::Text(L"创建唯一注册表备份文件失败 (文件名冲突)");
        return false;
    }

    auto cleanupIncomplete = [&]() {
        if (hFile != INVALID_HANDLE_VALUE) {
            CloseHandle(hFile);
            hFile = INVALID_HANDLE_VALUE;
        }
        DeleteFileW(ToLongPath(fullPath).c_str());
        outBackupPath.clear();
    };

    auto writeExact = [&](const void* data, size_t totalBytes) -> bool {
        size_t offset = 0;
        const auto* bytes = static_cast<const BYTE*>(data);
        while (offset < totalBytes) {
            uint32_t chunk = static_cast<uint32_t>(std::min<size_t>(totalBytes - offset, 64 * 1024));
            uint32_t written = 0;
            uint32_t winErr = 0;
            bool ok = false;
            if (customWriteFn) {
                ok = customWriteFn(hFile, bytes + offset, chunk, written, winErr);
            } else {
                DWORD dwWritten = 0;
                ok = (WriteFile(hFile, bytes + offset, chunk, &dwWritten, nullptr) != FALSE);
                written = static_cast<uint32_t>(dwWritten);
                winErr = ok ? 0 : static_cast<uint32_t>(GetLastError());
            }
            if (!ok || written == 0 || written > chunk) {
                outError = sysclean::i18n::Text(L"写入注册表备份文件失败 (错误码 ") + std::to_wstring(winErr) +
                           sysclean::i18n::Text(L", 已写入 ") + std::to_wstring(offset + written) + L"/" +
                           std::to_wstring(totalBytes) + L"): " + fullPath;
                return false;
            }
            offset += written;
        }
        return true;
    };

    const BYTE bom[2] = {0xFF, 0xFE};
    if (!writeExact(bom, sizeof(bom)) ||
        !writeExact(utf16Text.data(), utf16Text.size() * sizeof(wchar_t))) {
        cleanupIncomplete();
        return false;
    }

    if (!FlushFileBuffers(hFile)) {
        DWORD flushErr = GetLastError();
        cleanupIncomplete();
        outError = sysclean::i18n::Text(L"刷新注册表备份文件缓冲区失败 (") + std::to_wstring(flushErr) + L"): " + fullPath;
        return false;
    }

    CloseHandle(hFile);
    hFile = INVALID_HANDLE_VALUE;
    outBackupPath = fullPath;
    return true;
}

bool ExportRegistryBackup(
    const std::vector<CleanItem>& regItems,
    const std::wstring& backupDirectory,
    std::wstring& outBackupPath,
    std::wstring& outError) {
    outBackupPath.clear();
    outError.clear();
    if (regItems.empty()) return true;

    if (backupDirectory.empty()) {
        outError = sysclean::i18n::Text(L"注册表备份目录不能为空");
        return false;
    }

    std::wstring text = L"Windows Registry Editor Version 5.00\r\n\r\n";
    std::unordered_set<std::wstring> dumpedKeys;
    std::unordered_set<std::wstring> dumpedValues;

    for (const auto& item : regItems) {
        if (item.actionKind != ItemActionKind::DeleteRegistryKey &&
            item.actionKind != ItemActionKind::DeleteRegistryValue) {
            outError = sysclean::i18n::Text(L"不支持的注册表备份操作类型: ") + item.path;
            return false;
        }

        HKEY root = nullptr;
        std::wstring subKey;
        if (!ParseRegistryPath(item.path, root, subKey)) {
            outError = sysclean::i18n::Text(L"无效的注册表路径: ") + item.path;
            return false;
        }
        while (!subKey.empty() && subKey.back() == L'\\') {
            subKey.pop_back();
        }
        if (subKey.empty()) {
            outError = sysclean::i18n::Text(L"注册表子键路径不能为空: ") + item.path;
            return false;
        }

        if (item.actionKind == ItemActionKind::DeleteRegistryKey) {
            std::wstring k = ToLower(HkeyToName(root) + L"\\" + subKey);
            if (dumpedKeys.insert(k).second) {
                if (!DumpRegistryKeyRecursive(root, subKey, text, 0, outError)) {
                    return false;
                }
            }
        } else {
            std::wstring vk = ToLower(HkeyToName(root) + L"\\" + subKey + L"|" + item.valueName);
            if (dumpedValues.insert(vk).second) {
                if (!DumpSingleRegistryValue(root, subKey, item.valueName, text, outError)) {
                    return false;
                }
            }
        }
    }

    return WriteRegistryBackupFile(backupDirectory, text, outBackupPath, outError, nullptr);
}

} // namespace sysclean::scanners
