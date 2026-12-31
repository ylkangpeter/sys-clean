// ---------- UTF-16LE .reg parser & serializer ----------

struct ParsedRegValue {
    std::wstring name; // empty means default value (@)
    DWORD type = REG_SZ;
    std::vector<BYTE> data;
};

struct ParsedRegSection {
    HKEY root = nullptr;
    std::wstring hiveName;
    std::wstring subKey;
    std::vector<ParsedRegValue> values;
};

struct ParsedRegDocument {
    std::vector<ParsedRegSection> sections;
    std::wstring utf16Text;
};

bool ParseCanonicalHiveName(std::wstring_view hive, HKEY& outRoot, std::wstring& outCanonical) {
    if (EqualsI(hive, L"HKEY_CURRENT_USER")) {
        outRoot = HKEY_CURRENT_USER;
        outCanonical = L"HKEY_CURRENT_USER";
        return true;
    }
    if (EqualsI(hive, L"HKEY_LOCAL_MACHINE")) {
        outRoot = HKEY_LOCAL_MACHINE;
        outCanonical = L"HKEY_LOCAL_MACHINE";
        return true;
    }
    if (EqualsI(hive, L"HKEY_CLASSES_ROOT")) {
        outRoot = HKEY_CLASSES_ROOT;
        outCanonical = L"HKEY_CLASSES_ROOT";
        return true;
    }
    if (EqualsI(hive, L"HKEY_USERS")) {
        outRoot = HKEY_USERS;
        outCanonical = L"HKEY_USERS";
        return true;
    }
    return false;
}

bool ValidateRegSubKey(std::wstring_view subKey, std::wstring& outError) {
    if (subKey.empty()) {
        outError = sysclean::i18n::Text(L"不允许直接操作注册表根键（子键路径不能为空）");
        return false;
    }
    if (subKey.front() == L'\\' || subKey.back() == L'\\') {
        outError = sysclean::i18n::Text(L"注册表子键路径不能以反斜杠开头或结尾");
        return false;
    }
    bool prevSlash = false;
    for (wchar_t c : subKey) {
        if (c < 0x20) {
            outError = sysclean::i18n::Text(L"注册表子键路径包含非法控制字符");
            return false;
        }
        if (c == L'\\') {
            if (prevSlash) {
                outError = sysclean::i18n::Text(L"注册表子键路径包含空分段(\\\\)");
                return false;
            }
            prevSlash = true;
        } else {
            prevSlash = false;
        }
    }
    return true;
}

int HexNibble(wchar_t c) {
    if (c >= L'0' && c <= L'9') return c - L'0';
    if (c >= L'a' && c <= L'f') return c - L'a' + 10;
    if (c >= L'A' && c <= L'F') return c - L'A' + 10;
    return -1;
}

bool ParseQuotedRegString(std::wstring_view s, size_t& ioPos, std::wstring& outStr, std::wstring& outError) {
    outStr.clear();
    if (ioPos >= s.size() || s[ioPos] != L'"') {
        outError = sysclean::i18n::Text(L"预期双引号开头的字符串");
        return false;
    }
    ++ioPos;
    while (ioPos < s.size()) {
        wchar_t c = s[ioPos++];
        if (c == L'"') {
            return true;
        }
        if (c == L'\\') {
            if (ioPos >= s.size()) {
                outError = sysclean::i18n::Text(L"注册表字符串末尾存在未完成转义符");
                return false;
            }
            wchar_t next = s[ioPos++];
            if (next == L'\\' || next == L'"') {
                outStr.push_back(next);
            } else {
                outError = sysclean::i18n::Text(L"注册表字符串包含不支持的转义序列");
                return false;
            }
        } else if (c < 0x20 && c != L'\t') {
            outError = sysclean::i18n::Text(L"注册表字符串包含非法控制字符");
            return false;
        } else {
            outStr.push_back(c);
        }
    }
    outError = sysclean::i18n::Text(L"注册表字符串缺少结束双引号");
    return false;
}

bool ParseHexByteList(std::wstring_view rhs, std::vector<BYTE>& outBytes, std::wstring& outError) {
    outBytes.clear();
    std::wstring trimmed = Trim(rhs);
    if (trimmed.empty()) return true;

    size_t i = 0;
    while (i < trimmed.size()) {
        while (i < trimmed.size() && iswspace(trimmed[i])) ++i;
        if (i >= trimmed.size()) break;
        if (i + 1 >= trimmed.size()) {
            outError = sysclean::i18n::Text(L"十六进制数据字节不完整");
            return false;
        }
        int hi = HexNibble(trimmed[i]);
        int lo = HexNibble(trimmed[i + 1]);
        if (hi < 0 || lo < 0) {
            outError = sysclean::i18n::Text(L"十六进制数据包含非法字符");
            return false;
        }
        outBytes.push_back(static_cast<BYTE>((hi << 4) | lo));
        i += 2;
        while (i < trimmed.size() && iswspace(trimmed[i])) ++i;
        if (i < trimmed.size()) {
            if (trimmed[i] != L',') {
                outError = sysclean::i18n::Text(L"十六进制字节列表缺少逗号分隔符");
                return false;
            }
            ++i;
            while (i < trimmed.size() && iswspace(trimmed[i])) ++i;
            if (i >= trimmed.size()) {
                outError = sysclean::i18n::Text(L"十六进制字节列表存在多余尾部逗号");
                return false;
            }
        }
    }
    return true;
}

bool ValidateHexTypeAndSize(DWORD type, const std::vector<BYTE>& bytes, std::wstring& outError) {
    const size_t byteCount = bytes.size();
    switch (type) {
        case REG_NONE:
        case REG_BINARY:
        case REG_RESOURCE_LIST:
        case REG_FULL_RESOURCE_DESCRIPTOR:
        case REG_RESOURCE_REQUIREMENTS_LIST:
            return true;
        case REG_DWORD:
        case REG_DWORD_BIG_ENDIAN:
            if (byteCount != sizeof(DWORD)) {
                outError = sysclean::i18n::Text(L"DWORD 值字节长度必须为 4");
                return false;
            }
            return true;
        case REG_QWORD:
            if (byteCount != sizeof(uint64_t)) {
                outError = sysclean::i18n::Text(L"QWORD 值字节长度必须为 8");
                return false;
            }
            return true;
        case REG_LINK:
            outError = sysclean::i18n::Text(L"拒绝导入 REG_LINK 注册表链接值");
            return false;
        case REG_SZ:
        case REG_EXPAND_SZ:
            if (byteCount < sizeof(wchar_t) || (byteCount % sizeof(wchar_t)) != 0) {
                outError = sysclean::i18n::Text(L"字符串类注册表值必须为非空且偶数长度的 UTF-16LE 数据");
                return false;
            }
            if (bytes[byteCount - 2] != 0 || bytes[byteCount - 1] != 0) {
                outError = sysclean::i18n::Text(L"字符串类注册表值缺少 UTF-16LE 结尾空字符");
                return false;
            }
            return true;
        case REG_MULTI_SZ:
            if (byteCount < sizeof(wchar_t) || (byteCount % sizeof(wchar_t)) != 0) {
                outError = sysclean::i18n::Text(L"REG_MULTI_SZ 值必须为非空且偶数长度的 UTF-16LE 数据");
                return false;
            }
            if (byteCount == sizeof(wchar_t)) {
                if (bytes[0] != 0 || bytes[1] != 0) {
                    outError = sysclean::i18n::Text(L"空 REG_MULTI_SZ 值必须为单个 UTF-16LE 空字符");
                    return false;
                }
            } else {
                if (bytes[byteCount - 4] != 0 || bytes[byteCount - 3] != 0 ||
                    bytes[byteCount - 2] != 0 || bytes[byteCount - 1] != 0) {
                    outError = sysclean::i18n::Text(L"REG_MULTI_SZ 值缺少双 UTF-16LE 结尾空字符");
                    return false;
                }
            }
            return true;
        default:
            outError = sysclean::i18n::Text(L"不支持的注册表值类型 (") + std::to_wstring(type) + L")";
            return false;
    }
}

std::wstring EscapeRegStringW(std::wstring_view s) {
    std::wstring out;
    out.reserve(s.size() + 8);
    for (wchar_t c : s) {
        if (c == L'\\' || c == L'"') out.push_back(L'\\');
        out.push_back(c);
    }
    return out;
}

std::wstring FormatHexBytesW(const BYTE* data, DWORD len, const wchar_t* prefix) {
    std::wstring out = prefix;
    wchar_t buf[8] = {};
    for (DWORD i = 0; i < len; ++i) {
        if (i > 0) out.push_back(L',');
        swprintf(buf, 8, L"%02x", data[i]);
        out += buf;
    }
    return out;
}

bool FormatRegValueLine(
    std::wstring_view valName,
    DWORD type,
    const BYTE* data,
    DWORD dataLen,
    std::wstring& outLine,
    std::wstring& outError) {
    outLine.clear();
    if (dataLen > 0 && !data) {
        outError = sysclean::i18n::Text(L"注册表值数据为空指针");
        return false;
    }
    std::wstring prefix = valName.empty()
        ? L"@="
        : (L"\"" + EscapeRegStringW(valName) + L"\"=");

    switch (type) {
        case REG_NONE:
            outLine = prefix + FormatHexBytesW(data, dataLen, L"hex(0):") + L"\r\n";
            return true;
        case REG_SZ: {
            if (dataLen % sizeof(wchar_t) != 0) {
                outError = sysclean::i18n::Text(L"REG_SZ 字节长度非法");
                return false;
            }
            std::wstring_view sv(reinterpret_cast<const wchar_t*>(data), dataLen / sizeof(wchar_t));
            if (!sv.empty() && sv.back() == L'\0') sv.remove_suffix(1);
            bool needsHex = false;
            for (wchar_t c : sv) {
                if (c < 0x20 && c != L'\t') {
                    needsHex = true;
                    break;
                }
            }
            if (needsHex) {
                outLine = prefix + FormatHexBytesW(data, dataLen, L"hex(1):") + L"\r\n";
            } else {
                outLine = prefix + L"\"" + EscapeRegStringW(sv) + L"\"\r\n";
            }
            return true;
        }
        case REG_EXPAND_SZ:
            outLine = prefix + FormatHexBytesW(data, dataLen, L"hex(2):") + L"\r\n";
            return true;
        case REG_BINARY:
            outLine = prefix + FormatHexBytesW(data, dataLen, L"hex:") + L"\r\n";
            return true;
        case REG_DWORD: {
            if (dataLen != sizeof(DWORD)) {
                outError = sysclean::i18n::Text(L"REG_DWORD 字节长度非法");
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
            outLine = prefix + FormatHexBytesW(data, dataLen, L"hex(5):") + L"\r\n";
            return true;
        case REG_LINK:
            outLine = prefix + FormatHexBytesW(data, dataLen, L"hex(6):") + L"\r\n";
            return true;
        case REG_MULTI_SZ:
            outLine = prefix + FormatHexBytesW(data, dataLen, L"hex(7):") + L"\r\n";
            return true;
        case REG_RESOURCE_LIST:
            outLine = prefix + FormatHexBytesW(data, dataLen, L"hex(8):") + L"\r\n";
            return true;
        case REG_FULL_RESOURCE_DESCRIPTOR:
            outLine = prefix + FormatHexBytesW(data, dataLen, L"hex(9):") + L"\r\n";
            return true;
        case REG_RESOURCE_REQUIREMENTS_LIST:
            outLine = prefix + FormatHexBytesW(data, dataLen, L"hex(a):") + L"\r\n";
            return true;
        case REG_QWORD:
            outLine = prefix + FormatHexBytesW(data, dataLen, L"hex(b):") + L"\r\n";
            return true;
        default:
            outError = sysclean::i18n::Text(L"不支持的注册表值类型 (") + std::to_wstring(type) + L")";
            return false;
    }
}

bool ParseRegBytes(
    const std::vector<BYTE>& rawBytes,
    BackupFileInfo& outInfo,
    ParsedRegDocument& outDoc) {
    outDoc.sections.clear();
    outDoc.utf16Text.clear();
    outInfo.isUtf16Le = false;
    outInfo.hasValidHeader = false;
    outInfo.hasUnsafeDirectives = false;
    outInfo.keyCount = 0;
    outInfo.valueCount = 0;
    outInfo.affectedKeys.clear();
    outInfo.warnings.clear();
    outInfo.parseError.clear();
    outInfo.previewText.clear();

    if (rawBytes.size() < 4) {
        outInfo.parseError = L"备份文件过小或为空";
        return false;
    }
    if (rawBytes[0] != 0xFF || rawBytes[1] != 0xFE) {
        outInfo.parseError = L"备份文件不是有效的 UTF-16LE 编码（缺少 BOM）";
        return false;
    }
    size_t payloadBytes = rawBytes.size() - 2;
    if (payloadBytes % sizeof(wchar_t) != 0) {
        outInfo.parseError = L"UTF-16LE 备份文件字节长度不是偶数，文件可能已损坏";
        return false;
    }
    outInfo.isUtf16Le = true;

    size_t wcharCount = payloadBytes / sizeof(wchar_t);
    outDoc.utf16Text.resize(wcharCount);
    std::memcpy(outDoc.utf16Text.data(), rawBytes.data() + 2, payloadBytes);

    if (outDoc.utf16Text.find(L'\0') != std::wstring::npos) {
        outInfo.parseError = L"备份文件内容包含非法空字符(NUL)";
        return false;
    }

    if (outDoc.utf16Text.size() > kMaxPreviewChars) {
        outInfo.previewText = outDoc.utf16Text.substr(0, kMaxPreviewChars) + L"\r\n...（预览已截断）";
    } else {
        outInfo.previewText = outDoc.utf16Text;
    }

    // Split into lines
    std::vector<std::wstring> lines;
    size_t lineStart = 0;
    for (size_t i = 0; i <= outDoc.utf16Text.size(); ++i) {
        if (i == outDoc.utf16Text.size() || outDoc.utf16Text[i] == L'\n') {
            size_t len = i - lineStart;
            if (len > 0 && outDoc.utf16Text[lineStart + len - 1] == L'\r') {
                --len;
            }
            lines.push_back(outDoc.utf16Text.substr(lineStart, len));
            lineStart = i + 1;
        }
    }

    size_t idx = 0;
    while (idx < lines.size() && Trim(lines[idx]).empty()) {
        ++idx;
    }
    if (idx >= lines.size() || Trim(lines[idx]) != L"Windows Registry Editor Version 5.00") {
        outInfo.parseError = L"缺少有效的 Windows Registry Editor Version 5.00 文件头";
        return false;
    }
    outInfo.hasValidHeader = true;
    ++idx;

    std::unordered_set<std::wstring> uniqueKeys;
    ParsedRegSection* currentSection = nullptr;
    size_t totalValues = 0;

    for (; idx < lines.size(); ++idx) {
        std::wstring line = Trim(lines[idx]);
        if (line.empty()) continue;
        if (line.front() == L';') continue;

        if (line.front() == L'[') {
            if (line.back() != L']' || line.size() < 3) {
                outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行注册表键语法无效";
                return false;
            }
            std::wstring inside = Trim(std::wstring_view(line).substr(1, line.size() - 2));
            if (!inside.empty() && inside.front() == L'-') {
                outInfo.hasUnsafeDirectives = true;
                std::wstring warn = L"检测到危险的键删除指令 ([-...]): " + inside;
                outInfo.warnings.push_back(warn);
                outInfo.parseError = L"拒绝导入包含删除指令的备份文件: " + inside;
                return false;
            }

            size_t slash = inside.find(L'\\');
            if (slash == std::wstring::npos) {
                outInfo.hasUnsafeDirectives = true;
                outInfo.parseError = L"拒绝导入根键或缺少子键路径的节: [" + inside + L"]";
                return false;
            }
            std::wstring hiveRaw = inside.substr(0, slash);
            std::wstring subKey = inside.substr(slash + 1);

            HKEY root = nullptr;
            std::wstring hiveCanon;
            if (!ParseCanonicalHiveName(hiveRaw, root, hiveCanon)) {
                outInfo.hasUnsafeDirectives = true;
                outInfo.parseError = L"不支持或不安全的注册表根键: " + hiveRaw;
                return false;
            }
            std::wstring subErr;
            if (!ValidateRegSubKey(subKey, subErr)) {
                outInfo.hasUnsafeDirectives = true;
                outInfo.parseError = subErr;
                return false;
            }

            if (outDoc.sections.size() >= kMaxBackupSections) {
                outInfo.parseError = L"备份文件包含的注册表键数量超过安全上限";
                return false;
            }

            ParsedRegSection sec;
            sec.root = root;
            sec.hiveName = std::move(hiveCanon);
            sec.subKey = std::move(subKey);
            std::wstring fullDisplay = sec.hiveName + L"\\" + sec.subKey;
            if (uniqueKeys.insert(ToLower(fullDisplay)).second) {
                outInfo.affectedKeys.push_back(fullDisplay);
            }
            outDoc.sections.push_back(std::move(sec));
            currentSection = &outDoc.sections.back();
            ++outInfo.keyCount;
            continue;
        }

        if (!currentSection) {
            outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行在注册表键节之前出现了值定义";
            return false;
        }

        // Parse value name and '='
        std::wstring valName;
        size_t pos = 0;
        if (line.front() == L'@') {
            valName.clear();
            pos = 1;
        } else if (line.front() == L'"') {
            std::wstring strErr;
            if (!ParseQuotedRegString(line, pos, valName, strErr)) {
                outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行值名称无效: " + strErr;
                return false;
            }
            if (valName.empty()) {
                outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行使用了非法空值名称（默认值请使用 @）";
                return false;
            }
        } else {
            outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行存在无法识别的指令";
            return false;
        }

        while (pos < line.size() && iswspace(line[pos])) ++pos;
        if (pos >= line.size() || line[pos] != L'=') {
            outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行缺少 '=' 分隔符";
            return false;
        }
        ++pos;
        std::wstring rhs = Trim(std::wstring_view(line).substr(pos));
        if (rhs.empty()) {
            outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行值数据为空";
            return false;
        }

        // Reject value deletion directives ("name"=- or @=-)
        if (rhs.front() == L'-') {
            outInfo.hasUnsafeDirectives = true;
            std::wstring disp = valName.empty() ? L"@" : valName;
            outInfo.warnings.push_back(L"检测到危险的值删除指令 (=-): " + disp);
            outInfo.parseError = L"拒绝导入包含值删除指令的备份文件: " + disp;
            return false;
        }

        if (totalValues >= kMaxBackupValues) {
            outInfo.parseError = L"备份文件包含的注册表值数量超过安全上限";
            return false;
        }

        ParsedRegValue parsedVal;
        parsedVal.name = std::move(valName);

        if (rhs.front() == L'"') {
            size_t rpos = 0;
            std::wstring strVal;
            std::wstring strErr;
            if (!ParseQuotedRegString(rhs, rpos, strVal, strErr)) {
                outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行字符串值无效: " + strErr;
                return false;
            }
            std::wstring trailing = Trim(std::wstring_view(rhs).substr(rpos));
            if (!trailing.empty()) {
                outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行字符串值后有多余内容";
                return false;
            }
            parsedVal.type = REG_SZ;
            strVal.push_back(L'\0');
            parsedVal.data.resize(strVal.size() * sizeof(wchar_t));
            std::memcpy(parsedVal.data.data(), strVal.data(), parsedVal.data.size());
        } else if (StartsWithI(rhs, L"dword:")) {
            std::wstring hexPart = Trim(std::wstring_view(rhs).substr(6));
            if (hexPart.size() != 8) {
                outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行 dword 值必须为 8 位十六进制";
                return false;
            }
            DWORD dw = 0;
            for (wchar_t c : hexPart) {
                int nib = HexNibble(c);
                if (nib < 0) {
                    outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行 dword 值包含非法十六进制字符";
                    return false;
                }
                dw = (dw << 4) | static_cast<DWORD>(nib);
            }
            parsedVal.type = REG_DWORD;
            parsedVal.data.resize(sizeof(DWORD));
            std::memcpy(parsedVal.data.data(), &dw, sizeof(DWORD));
        } else if (StartsWithI(rhs, L"hex:") || StartsWithI(rhs, L"hex(")) {
            DWORD regType = REG_BINARY;
            std::wstring hexData;
            if (StartsWithI(rhs, L"hex:")) {
                hexData = rhs.substr(4);
            } else {
                size_t closeParen = rhs.find(L"):");
                if (closeParen == std::wstring::npos || closeParen <= 4 || closeParen > 12) {
                    outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行 hex(类型): 语法无效";
                    return false;
                }
                std::wstring typeStr = rhs.substr(4, closeParen - 4);
                DWORD parsedType = 0;
                for (wchar_t c : typeStr) {
                    int nib = HexNibble(c);
                    if (nib < 0) {
                        outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行 hex 类型编号非法";
                        return false;
                    }
                    parsedType = (parsedType << 4) | static_cast<DWORD>(nib);
                }
                regType = parsedType;
                hexData = rhs.substr(closeParen + 2);
            }

            // Handle standard .reg line continuations ending with '\'
            std::wstring combined = Trim(hexData);
            while (!combined.empty() && combined.back() == L'\\') {
                combined.pop_back();
                combined = Trim(combined);
                if (idx + 1 >= lines.size()) {
                    outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行十六进制续行未结束";
                    return false;
                }
                ++idx;
                combined += Trim(lines[idx]);
            }

            std::wstring hexErr;
            if (!ParseHexByteList(combined, parsedVal.data, hexErr) ||
                !ValidateHexTypeAndSize(regType, parsedVal.data, hexErr)) {
                outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行十六进制值无效: " + hexErr;
                return false;
            }
            parsedVal.type = regType;
        } else {
            outInfo.parseError = L"第 " + std::to_wstring(idx + 1) + L" 行包含不支持的注册表值类型";
            return false;
        }

        currentSection->values.push_back(std::move(parsedVal));
        ++totalValues;
        ++outInfo.valueCount;
    }

    if (outInfo.keyCount == 0) {
        outInfo.parseError = L"备份文件不包含任何注册表键";
        return false;
    }

    return true;
}

bool WriteUniqueUtf16RegFile(
    const std::wstring& dir,
    const std::wstring& prefix,
    const std::wstring& utf16Text,
    std::wstring& outPath,
    std::wstring& outError) {
    outPath.clear();
    if (!EnsureDirRecursiveSafe(dir, outError)) {
        return false;
    }

    for (int attempt = 0; attempt < 4; ++attempt) {
        std::wstring guid;
        if (!GenerateGuidHex(guid)) {
            outError = sysclean::i18n::Text(L"生成回滚备份文件名 GUID 失败");
            return false;
        }
        std::wstring full = JoinPath(dir, prefix + L"_" + FormatTimestampCompact() + L"_" + guid + L".reg");
        HandleGuard hFile(CreateFileW(
            ToLongPath(full).c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            nullptr));
        if (!hFile.valid()) {
            DWORD err = GetLastError();
            if (err == ERROR_FILE_EXISTS) continue;
            outError = sysclean::i18n::Text(L"创建回滚备份文件失败 (") + std::to_wstring(err) + L"): " + full;
            return false;
        }

        const BYTE bom[2] = {0xFF, 0xFE};
        bool ok = WriteAllBytes(hFile, bom, sizeof(bom), outError) &&
                  WriteAllBytes(hFile,
                                reinterpret_cast<const BYTE*>(utf16Text.data()),
                                utf16Text.size() * sizeof(wchar_t),
                                outError) &&
                  (FlushFileBuffers(hFile) != FALSE);
        if (!ok) {
            if (outError.empty()) {
                outError = sysclean::i18n::Text(L"刷新回滚备份文件缓冲区失败");
            }
            hFile.close();
            DeleteFileW(ToLongPath(full).c_str());
            return false;
        }
        outPath = full;
        return true;
    }
    outError = sysclean::i18n::Text(L"创建唯一回滚备份文件失败（文件名冲突）");
    return false;
}

bool CaptureRollbackSnapshot(
    const BackupFileInfo& info,
    const ParsedRegDocument& doc,
    const std::wstring& backupDir,
    std::wstring& outRollbackPath,
    std::vector<std::wstring>& outNotes,
    std::wstring& outError) {
    outRollbackPath.clear();
    outNotes.clear();

    std::wstring text = L"Windows Registry Editor Version 5.00\r\n";
    text += L"; SysClean 回滚备份（导入前自动捕获当前状态）\r\n";
    text += L"; 源备份文件: " + info.fileName + L"\r\n";
    text += L"; 源SHA256: " + info.sha256Hex + L"\r\n\r\n";

    std::unordered_set<std::wstring> seenAbsentKeys;
    std::unordered_set<std::wstring> seenValues;
    size_t existingSections = 0;

    for (const auto& sec : doc.sections) {
        std::wstring fullKey = sec.hiveName + L"\\" + sec.subKey;
        std::wstring keyLower = ToLower(fullKey);

        HKeyGuard hKey;
        LSTATUS st = RegOpenKeyExW(sec.root, sec.subKey.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hKey);
        if (st == ERROR_FILE_NOT_FOUND) {
            if (seenAbsentKeys.insert(keyLower).second) {
                text += L"; [缺失键] 导入前不存在: " + fullKey + L"\r\n\r\n";
                outNotes.push_back(L"导入前不存在注册表键: " + fullKey);
            }
            continue;
        }
        if (st != ERROR_SUCCESS) {
            outError = sysclean::i18n::Text(L"创建回滚快照失败：无法读取注册表键 (") + std::to_wstring(st) + L"): " + fullKey;
            return false;
        }

        ++existingSections;
        text += L"[" + fullKey + L"]\r\n";
        for (const auto& val : sec.values) {
            std::wstring valKey = keyLower + L"|" + ToLower(val.name);
            if (!seenValues.insert(valKey).second) {
                continue;
            }
            std::wstring displayName = val.name.empty() ? L"@" : val.name;
            const wchar_t* queryName = val.name.empty() ? nullptr : val.name.c_str();
            DWORD curType = 0;
            DWORD curLen = 0;
            LSTATUS qst = RegQueryValueExW(hKey, queryName, nullptr, &curType, nullptr, &curLen);
            if (qst == ERROR_FILE_NOT_FOUND) {
                text += L"; [缺失值] 导入前不存在: " + displayName + L"\r\n";
                outNotes.push_back(L"导入前不存在注册表值: " + fullKey + L"\\" + displayName);
                continue;
            }
            if (qst != ERROR_SUCCESS) {
                outError = sysclean::i18n::Text(L"创建回滚快照失败：无法查询注册表值 (") + std::to_wstring(qst) + L"): " + fullKey + L"\\" + displayName;
                return false;
            }

            std::vector<BYTE> curData(static_cast<size_t>(curLen) + 16, 0);
            DWORD readLen = static_cast<DWORD>(curData.size());
            qst = RegQueryValueExW(hKey, queryName, nullptr, &curType, curData.data(), &readLen);
            if (qst == ERROR_MORE_DATA) {
                curData.assign(static_cast<size_t>(readLen) + 16, 0);
                readLen = static_cast<DWORD>(curData.size());
                qst = RegQueryValueExW(hKey, queryName, nullptr, &curType, curData.data(), &readLen);
            }
            if (qst != ERROR_SUCCESS) {
                outError = sysclean::i18n::Text(L"创建回滚快照失败：无法读取注册表值数据 (") + std::to_wstring(qst) + L"): " + fullKey + L"\\" + displayName;
                return false;
            }

            std::wstring line;
            if (!FormatRegValueLine(val.name, curType, curData.data(), readLen, line, outError)) {
                return false;
            }
            text += line;
        }
        text += L"\r\n";
    }

    if (existingSections == 0) {
        outNotes.push_back(sysclean::i18n::Text(L"导入前所有目标键均不存在，未生成 .reg 回滚文件"));
        return true;
    }

    return WriteUniqueUtf16RegFile(backupDir, L"reg_rollback", text, outRollbackPath, outError);
}

bool WriteRawFileForTest(const std::wstring& path, const void* data, size_t len) {
    HandleGuard h(CreateFileW(ToLongPath(path).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!h.valid()) return false;
    std::wstring err;
    return WriteAllBytes(h, static_cast<const BYTE*>(data), len, err) && (FlushFileBuffers(h) != FALSE);
}

bool WriteUtf16RegForTest(const std::wstring& path, const std::wstring& text) {
    HandleGuard h(CreateFileW(ToLongPath(path).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!h.valid()) return false;
    const BYTE bom[2] = {0xFF, 0xFE};
    std::wstring err;
    return WriteAllBytes(h, bom, sizeof(bom), err) &&
           WriteAllBytes(h, reinterpret_cast<const BYTE*>(text.data()), text.size() * sizeof(wchar_t), err) &&
           (FlushFileBuffers(h) != FALSE);
}

