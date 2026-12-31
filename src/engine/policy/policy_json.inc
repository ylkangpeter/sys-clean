// -----------------------------------------------------------------------------
// Strict UTF-8 validation & minimal RFC 8259 JSON parser/serializer
// -----------------------------------------------------------------------------

bool Utf8ToWideStrict(std::string_view utf8, std::wstring& out) {
    out.clear();
    if (utf8.empty()) return true;
    if (utf8.size() > static_cast<size_t>(std::numeric_limits<int>::max())) return false;
    int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) return false;
    out.resize(static_cast<size_t>(needed));
    int written = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), out.data(), needed);
    if (written <= 0) {
        out.clear();
        return false;
    }
    out.resize(static_cast<size_t>(written));
    return true;
}

bool WideToUtf8Strict(std::wstring_view wide, std::string& out) {
    out.clear();
    if (wide.empty()) return true;
    if (wide.size() > static_cast<size_t>(std::numeric_limits<int>::max())) return false;
    int needed = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return false;
    out.resize(static_cast<size_t>(needed));
    int written = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), static_cast<int>(wide.size()), out.data(), needed, nullptr, nullptr);
    if (written <= 0) {
        out.clear();
        return false;
    }
    out.resize(static_cast<size_t>(written));
    return true;
}

bool JsonQuoteWide(std::wstring_view w, std::string& out, std::wstring& err) {
    std::string u8;
    if (!WideToUtf8Strict(w, u8)) {
        err = sysclean::i18n::Text(L"策略序列化 UTF-8 编码校验失败");
        return false;
    }
    out = "\"" + JsonEscape(u8) + "\"";
    return true;
}

const char* KindToJson(ProtectKind kind) {
    switch (kind) {
        case ProtectKind::File: return "file";
        case ProtectKind::Directory: return "directory";
        case ProtectKind::Extension: return "extension";
    }
    return "file";
}

bool JsonToKind(std::wstring_view s, ProtectKind& out) {
    if (s == L"file") {
        out = ProtectKind::File;
        return true;
    }
    if (s == L"directory") {
        out = ProtectKind::Directory;
        return true;
    }
    if (s == L"extension") {
        out = ProtectKind::Extension;
        return true;
    }
    return false;
}

class JsonReader {
public:
    explicit JsonReader(std::string_view input) : s_(input) {}

    void SkipWs() {
        while (pos_ < s_.size()) {
            char c = s_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool AtEnd() {
        SkipWs();
        return pos_ >= s_.size();
    }

    bool Consume(char expected) {
        SkipWs();
        if (pos_ < s_.size() && s_[pos_] == expected) {
            ++pos_;
            return true;
        }
        return false;
    }

    bool Peek(char expected) {
        SkipWs();
        return pos_ < s_.size() && s_[pos_] == expected;
    }

    bool ReadBool(bool& out) {
        SkipWs();
        if (s_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            out = true;
            return true;
        }
        if (s_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            out = false;
            return true;
        }
        return false;
    }

    bool ReadUint64(uint64_t& out) {
        SkipWs();
        if (pos_ >= s_.size()) return false;
        if (s_[pos_] < '0' || s_[pos_] > '9') return false;
        size_t start = pos_;
        if (s_[pos_] == '0') {
            ++pos_;
            if (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
                return false; // Disallow leading zeros
            }
        } else {
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        }
        // Reject float/exponent tokens
        if (pos_ < s_.size() && (s_[pos_] == '.' || s_[pos_] == 'e' || s_[pos_] == 'E')) {
            return false;
        }
        uint64_t val = 0;
        for (size_t i = start; i < pos_; ++i) {
            uint64_t d = static_cast<uint64_t>(s_[i] - '0');
            if (val > (std::numeric_limits<uint64_t>::max() - d) / 10ULL) {
                return false;
            }
            val = val * 10ULL + d;
        }
        out = val;
        return true;
    }

    bool ReadInt(int& out) {
        uint64_t u = 0;
        if (!ReadUint64(u)) return false;
        if (u > static_cast<uint64_t>(std::numeric_limits<int>::max())) return false;
        out = static_cast<int>(u);
        return true;
    }

    bool ReadString(std::wstring& out) {
        out.clear();
        if (!Consume('"')) return false;
        std::string utf8Buf;
        while (pos_ < s_.size()) {
            unsigned char c = static_cast<unsigned char>(s_[pos_++]);
            if (c == '"') {
                return Utf8ToWideStrict(utf8Buf, out);
            }
            if (c < 0x20u) {
                return false; // Unescaped control char
            }
            if (c == '\\') {
                if (pos_ >= s_.size()) return false;
                char esc = s_[pos_++];
                switch (esc) {
                    case '"': utf8Buf.push_back('"'); break;
                    case '\\': utf8Buf.push_back('\\'); break;
                    case '/': utf8Buf.push_back('/'); break;
                    case 'b': utf8Buf.push_back('\b'); break;
                    case 'f': utf8Buf.push_back('\f'); break;
                    case 'n': utf8Buf.push_back('\n'); break;
                    case 'r': utf8Buf.push_back('\r'); break;
                    case 't': utf8Buf.push_back('\t'); break;
                    case 'u': {
                        uint16_t u1 = 0;
                        if (!ReadHex4(u1)) return false;
                        uint32_t cp = u1;
                        if (u1 >= 0xD800u && u1 <= 0xDBFFu) {
                            if (pos_ + 2 > s_.size() || s_[pos_] != '\\' || s_[pos_ + 1] != 'u') return false;
                            pos_ += 2;
                            uint16_t u2 = 0;
                            if (!ReadHex4(u2) || u2 < 0xDC00u || u2 > 0xDFFFu) return false;
                            cp = 0x10000u + ((static_cast<uint32_t>(u1 - 0xD800u) << 10) | static_cast<uint32_t>(u2 - 0xDC00u));
                        } else if (u1 >= 0xDC00u && u1 <= 0xDFFFu) {
                            return false; // Lone low surrogate
                        }
                        if (cp == 0) return false; // Reject embedded NUL
                        AppendUtf8CodePoint(cp, utf8Buf);
                        break;
                    }
                    default:
                        return false;
                }
            } else {
                utf8Buf.push_back(static_cast<char>(c));
            }
        }
        return false; // Unterminated string
    }

private:
    bool ReadHex4(uint16_t& out) {
        if (pos_ + 4 > s_.size()) return false;
        uint16_t v = 0;
        for (int i = 0; i < 4; ++i) {
            char c = s_[pos_++];
            v = static_cast<uint16_t>(v << 4);
            if (c >= '0' && c <= '9') v = static_cast<uint16_t>(v | (c - '0'));
            else if (c >= 'a' && c <= 'f') v = static_cast<uint16_t>(v | (10 + c - 'a'));
            else if (c >= 'A' && c <= 'F') v = static_cast<uint16_t>(v | (10 + c - 'A'));
            else return false;
        }
        out = v;
        return true;
    }

    static void AppendUtf8CodePoint(uint32_t cp, std::string& out) {
        if (cp <= 0x7Fu) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FFu) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp <= 0xFFFFu) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }

    std::string_view s_;
    size_t pos_ = 0;
};

bool ParseEntryObject(JsonReader& r, ProtectionEntry& out, std::wstring& err) {
    if (!r.Consume('{')) {
        err = sysclean::i18n::Text(L"保护条目必须是 JSON 对象");
        return false;
    }
    bool hasKind = false, hasPath = false, hasDistro = false, hasEnabled = false;
    bool first = true;
    while (!r.Peek('}')) {
        if (!first && !r.Consume(',')) {
            err = sysclean::i18n::Text(L"保护条目 JSON 语法错误");
            return false;
        }
        first = false;
        std::wstring key;
        if (!r.ReadString(key) || !r.Consume(':')) {
            err = sysclean::i18n::Text(L"保护条目字段名无效");
            return false;
        }
        if (key == L"kind") {
            if (hasKind) { err = sysclean::i18n::Text(L"保护条目包含重复字段 kind"); return false; }
            std::wstring val;
            if (!r.ReadString(val) || !JsonToKind(val, out.kind)) {
                err = sysclean::i18n::Text(L"保护条目 kind 字段无效");
                return false;
            }
            hasKind = true;
        } else if (key == L"path") {
            if (hasPath) { err = sysclean::i18n::Text(L"保护条目包含重复字段 path"); return false; }
            if (!r.ReadString(out.path)) {
                err = sysclean::i18n::Text(L"保护条目 path 字段无效");
                return false;
            }
            hasPath = true;
        } else if (key == L"distro") {
            if (hasDistro) { err = sysclean::i18n::Text(L"保护条目包含重复字段 distro"); return false; }
            if (!r.ReadString(out.distro)) {
                err = sysclean::i18n::Text(L"保护条目 distro 字段无效");
                return false;
            }
            hasDistro = true;
        } else if (key == L"enabled") {
            if (hasEnabled) { err = sysclean::i18n::Text(L"保护条目包含重复字段 enabled"); return false; }
            if (!r.ReadBool(out.enabled)) {
                err = sysclean::i18n::Text(L"保护条目 enabled 字段无效");
                return false;
            }
            hasEnabled = true;
        } else {
            err = sysclean::i18n::Text(L"保护条目包含未知字段");
            return false;
        }
    }
    if (!r.Consume('}')) {
        err = sysclean::i18n::Text(L"保护条目缺少右花括号");
        return false;
    }
    if (!hasKind || !hasPath || !hasDistro || !hasEnabled) {
        err = sysclean::i18n::Text(L"保护条目缺少必要字段");
        return false;
    }
    return ValidateEntry(out, err);
}

bool ParseRuleObject(JsonReader& r, const ProtectionPolicy& policy, CustomRule& out, std::wstring& err) {
    if (!r.Consume('{')) {
        err = sysclean::i18n::Text(L"自定义规则必须是 JSON 对象");
        return false;
    }
    bool hasName = false, hasRoot = false, hasInclude = false, hasExclude = false;
    bool hasDays = false, hasMinBytes = false, hasRecursive = false, hasEnabled = false;
    bool first = true;
    while (!r.Peek('}')) {
        if (!first && !r.Consume(',')) {
            err = sysclean::i18n::Text(L"自定义规则 JSON 语法错误");
            return false;
        }
        first = false;
        std::wstring key;
        if (!r.ReadString(key) || !r.Consume(':')) {
            err = sysclean::i18n::Text(L"自定义规则字段名无效");
            return false;
        }
        if (key == L"name") {
            if (hasName || !r.ReadString(out.name)) { err = sysclean::i18n::Text(L"自定义规则 name 字段无效"); return false; }
            hasName = true;
        } else if (key == L"root") {
            if (hasRoot || !r.ReadString(out.root)) { err = sysclean::i18n::Text(L"自定义规则 root 字段无效"); return false; }
            hasRoot = true;
        } else if (key == L"include") {
            if (hasInclude || !r.ReadString(out.include)) { err = sysclean::i18n::Text(L"自定义规则 include 字段无效"); return false; }
            hasInclude = true;
        } else if (key == L"exclude") {
            if (hasExclude || !r.ReadString(out.exclude)) { err = sysclean::i18n::Text(L"自定义规则 exclude 字段无效"); return false; }
            hasExclude = true;
        } else if (key == L"days") {
            if (hasDays || !r.ReadInt(out.days)) { err = sysclean::i18n::Text(L"自定义规则 days 字段无效"); return false; }
            hasDays = true;
        } else if (key == L"minBytes") {
            if (hasMinBytes || !r.ReadUint64(out.minBytes)) { err = sysclean::i18n::Text(L"自定义规则 minBytes 字段无效"); return false; }
            hasMinBytes = true;
        } else if (key == L"recursive") {
            if (hasRecursive || !r.ReadBool(out.recursive)) { err = sysclean::i18n::Text(L"自定义规则 recursive 字段无效"); return false; }
            hasRecursive = true;
        } else if (key == L"enabled") {
            if (hasEnabled || !r.ReadBool(out.enabled)) { err = sysclean::i18n::Text(L"自定义规则 enabled 字段无效"); return false; }
            hasEnabled = true;
        } else {
            err = sysclean::i18n::Text(L"自定义规则包含未知字段");
            return false;
        }
    }
    if (!r.Consume('}')) {
        err = sysclean::i18n::Text(L"自定义规则缺少右花括号");
        return false;
    }
    if (!hasName || !hasRoot || !hasInclude || !hasExclude ||
        !hasDays || !hasMinBytes || !hasRecursive || !hasEnabled) {
        err = sysclean::i18n::Text(L"自定义规则缺少必要字段");
        return false;
    }
    return policy.ValidateRule(out, err);
}

bool ParsePolicyJson(std::string_view utf8, ProtectionPolicy& outPolicy, std::wstring& err) {
    if (utf8.empty()) {
        err = sysclean::i18n::Text(L"策略文件为空或已损坏");
        return false;
    }
    std::wstring wideCheck;
    if (!Utf8ToWideStrict(utf8, wideCheck)) {
        err = sysclean::i18n::Text(L"策略文件不是有效的 UTF-8 编码");
        return false;
    }

    static_assert(kMaxJsonDepth >= 3, "kMaxJsonDepth must allow root/array/item");
    JsonReader r(utf8);
    if (!r.Consume('{')) {
        err = sysclean::i18n::Text(L"策略文件根节点必须是 JSON 对象");
        return false;
    }

    bool hasVersion = false, hasEntries = false, hasRules = false;
    int version = 0;
    ProtectionPolicy parsed;
    bool first = true;
    while (!r.Peek('}')) {
        if (!first && !r.Consume(',')) {
            err = sysclean::i18n::Text(L"策略文件 JSON 语法错误");
            return false;
        }
        first = false;
        std::wstring key;
        if (!r.ReadString(key) || !r.Consume(':')) {
            err = sysclean::i18n::Text(L"策略文件顶层字段名无效");
            return false;
        }
        if (key == L"version") {
            if (hasVersion || !r.ReadInt(version)) {
                err = sysclean::i18n::Text(L"策略文件 version 字段无效");
                return false;
            }
            if (version != kPolicySchemaVersion) {
                err = sysclean::i18n::Text(L"不支持的策略文件版本");
                return false;
            }
            hasVersion = true;
        } else if (key == L"entries") {
            if (hasEntries || !r.Consume('[')) {
                err = sysclean::i18n::Text(L"策略文件 entries 字段无效");
                return false;
            }
            bool firstItem = true;
            while (!r.Peek(']')) {
                if (!firstItem && !r.Consume(',')) {
                    err = sysclean::i18n::Text(L"entries 数组 JSON 语法错误");
                    return false;
                }
                firstItem = false;
                if (parsed.entries.size() >= kMaxEntries) {
                    err = sysclean::i18n::Text(L"保护条目数量超过上限");
                    return false;
                }
                ProtectionEntry e;
                if (!ParseEntryObject(r, e, err)) return false;
                parsed.entries.push_back(std::move(e));
            }
            if (!r.Consume(']')) {
                err = sysclean::i18n::Text(L"entries 数组缺少右方括号");
                return false;
            }
            hasEntries = true;
        } else if (key == L"rules") {
            if (hasRules || !r.Consume('[')) {
                err = sysclean::i18n::Text(L"策略文件 rules 字段无效");
                return false;
            }
            bool firstItem = true;
            while (!r.Peek(']')) {
                if (!firstItem && !r.Consume(',')) {
                    err = sysclean::i18n::Text(L"rules 数组 JSON 语法错误");
                    return false;
                }
                firstItem = false;
                if (parsed.rules.size() >= kMaxRules) {
                    err = sysclean::i18n::Text(L"自定义规则数量超过上限");
                    return false;
                }
                CustomRule rule;
                if (!ParseRuleObject(r, parsed, rule, err)) return false;
                parsed.rules.push_back(std::move(rule));
            }
            if (!r.Consume(']')) {
                err = sysclean::i18n::Text(L"rules 数组缺少右方括号");
                return false;
            }
            hasRules = true;
        } else {
            err = sysclean::i18n::Text(L"策略文件包含未知顶层字段");
            return false;
        }
    }

    if (!r.Consume('}') || !r.AtEnd()) {
        err = sysclean::i18n::Text(L"策略文件包含多余或未闭合的内容");
        return false;
    }
    if (!hasVersion || !hasEntries || !hasRules) {
        err = sysclean::i18n::Text(L"策略文件缺少必要顶层字段");
        return false;
    }

    outPolicy = std::move(parsed);
    return true;
}

bool SerializePolicyJson(const ProtectionPolicy& policy, std::string& outUtf8, std::wstring& err) {
    outUtf8.clear();
    if (policy.entries.size() > kMaxEntries) {
        err = sysclean::i18n::Text(L"保护条目数量超过上限");
        return false;
    }
    if (policy.rules.size() > kMaxRules) {
        err = sysclean::i18n::Text(L"自定义规则数量超过上限");
        return false;
    }
    for (const auto& e : policy.entries) {
        if (!ValidateEntry(e, err)) return false;
    }
    for (const auto& rule : policy.rules) {
        if (!policy.ValidateRule(rule, err)) return false;
    }

    std::string out;
    std::string quoted;
    out += "{\n";
    out += "  \"version\": " + std::to_string(kPolicySchemaVersion) + ",\n";
    out += "  \"entries\": [";
    for (size_t i = 0; i < policy.entries.size(); ++i) {
        const auto& e = policy.entries[i];
        out += (i == 0) ? "\n" : ",\n";
        out += "    {\n";
        out += "      \"kind\": \"" + std::string(KindToJson(e.kind)) + "\",\n";
        if (!JsonQuoteWide(e.path, quoted, err)) return false;
        out += "      \"path\": " + quoted + ",\n";
        if (!JsonQuoteWide(e.distro, quoted, err)) return false;
        out += "      \"distro\": " + quoted + ",\n";
        out += "      \"enabled\": " + std::string(e.enabled ? "true" : "false") + "\n";
        out += "    }";
    }
    out += policy.entries.empty() ? "],\n" : "\n  ],\n";

    out += "  \"rules\": [";
    for (size_t i = 0; i < policy.rules.size(); ++i) {
        const auto& rule = policy.rules[i];
        out += (i == 0) ? "\n" : ",\n";
        out += "    {\n";
        if (!JsonQuoteWide(rule.name, quoted, err)) return false;
        out += "      \"name\": " + quoted + ",\n";
        if (!JsonQuoteWide(rule.root, quoted, err)) return false;
        out += "      \"root\": " + quoted + ",\n";
        if (!JsonQuoteWide(rule.include, quoted, err)) return false;
        out += "      \"include\": " + quoted + ",\n";
        if (!JsonQuoteWide(rule.exclude, quoted, err)) return false;
        out += "      \"exclude\": " + quoted + ",\n";
        out += "      \"days\": " + std::to_string(rule.days) + ",\n";
        out += "      \"minBytes\": " + std::to_string(rule.minBytes) + ",\n";
        out += "      \"recursive\": " + std::string(rule.recursive ? "true" : "false") + ",\n";
        out += "      \"enabled\": " + std::string(rule.enabled ? "true" : "false") + "\n";
        out += "    }";
    }
    out += policy.rules.empty() ? "]\n" : "\n  ]\n";
    out += "}\n";

    std::wstring verify;
    if (!Utf8ToWideStrict(out, verify)) {
        err = sysclean::i18n::Text(L"策略序列化 UTF-8 编码校验失败");
        return false;
    }
    outUtf8 = std::move(out);
    return true;
}

bool EnsureDirectoryRecursiveSafe(const std::wstring& dir, std::wstring& err) {
    bool foundReparse = false;
    if (!HasReparsePointInExistingPath(dir, foundReparse, err)) return false;
    if (foundReparse) {
        err = sysclean::i18n::Text(L"策略存储目录或其父目录包含重解析点");
        return false;
    }
    DWORD attrs = GetFileAttributesW(ToLongPath(dir).c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        if (!(attrs & FILE_ATTRIBUTE_DIRECTORY) || IsReparsePoint(attrs)) {
            err = sysclean::i18n::Text(L"策略存储路径不是安全的普通目录");
            return false;
        }
        return true;
    }
    std::wstring parent = GetParentDir(dir);
    if (!parent.empty() && parent != dir) {
        if (!EnsureDirectoryRecursiveSafe(parent, err)) return false;
    }
    if (!CreateDirectoryW(ToLongPath(dir).c_str(), nullptr)) {
        DWORD e = GetLastError();
        if (e != ERROR_ALREADY_EXISTS) {
            err = sysclean::i18n::Text(L"无法创建策略存储目录");
            return false;
        }
    }
    attrs = GetFileAttributesW(ToLongPath(dir).c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_DIRECTORY) || IsReparsePoint(attrs)) {
        err = sysclean::i18n::Text(L"创建的策略存储目录校验失败");
        return false;
    }
    return true;
}

bool MakeTempPolicyPath(const std::wstring& targetFile, std::wstring& outTmpPath, std::wstring& err) {
    GUID guid = {};
    wchar_t guidStr[40] = {};
    if (FAILED(CoCreateGuid(&guid)) || !StringFromGUID2(guid, guidStr, 40)) {
        err = sysclean::i18n::Text(L"无法生成临时文件标识");
        return false;
    }
    outTmpPath = targetFile + L"." + std::to_wstring(GetCurrentProcessId()) + L"." + guidStr + L".tmp";
    return true;
}

