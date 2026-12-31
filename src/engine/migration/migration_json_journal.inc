// ============================================================================
// Minimal Strict JSON Parser & Journal Integrity
// ============================================================================

struct JsonValue {
    enum class Type { Null, Bool, UInt, String, Array, Object };
    Type type = Type::Null;
    bool boolVal = false;
    uint64_t uintVal = 0;
    std::string strVal;
    std::vector<JsonValue> arrVal;
    std::map<std::string, JsonValue> objVal;

    const JsonValue* Get(const std::string& key) const {
        if (type != Type::Object) return nullptr;
        auto it = objVal.find(key);
        return (it == objVal.end()) ? nullptr : &it->second;
    }
};

class JsonParser {
public:
    explicit JsonParser(const std::string& s) : s_(s) {}

    bool Parse(JsonValue& out, std::wstring& err) {
        SkipWs();
        if (!ParseValue(out, 0, err)) return false;
        SkipWs();
        if (pos_ != s_.size()) {
            err = sysclean::i18n::Text(L"日志 JSON 包含多余尾随内容");
            return false;
        }
        return true;
    }

private:
    void SkipWs() {
        while (pos_ < s_.size()) {
            char c = s_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') ++pos_;
            else break;
        }
    }

    static void AppendUtf8(std::string& out, uint32_t cp) {
        if (cp <= 0x7F) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            out.push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | ((cp >> 18) & 0x07)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    bool ParseHex4(uint32_t& out) {
        if (pos_ + 4 > s_.size()) return false;
        out = 0;
        for (int i = 0; i < 4; ++i) {
            char c = s_[pos_++];
            out <<= 4;
            if (c >= '0' && c <= '9') out |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') out |= static_cast<uint32_t>(10 + c - 'a');
            else if (c >= 'A' && c <= 'F') out |= static_cast<uint32_t>(10 + c - 'A');
            else return false;
        }
        return true;
    }

    bool ParseString(std::string& out, std::wstring& err) {
        if (pos_ >= s_.size() || s_[pos_] != '"') {
            err = sysclean::i18n::Text(L"日志 JSON 字符串格式错误");
            return false;
        }
        ++pos_;
        out.clear();
        while (pos_ < s_.size()) {
            char c = s_[pos_++];
            if (c == '"') return true;
            if (static_cast<unsigned char>(c) < 0x20) {
                err = sysclean::i18n::Text(L"日志 JSON 字符串包含非法控制字符");
                return false;
            }
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (pos_ >= s_.size()) {
                err = sysclean::i18n::Text(L"日志 JSON 转义不完整");
                return false;
            }
            char e = s_[pos_++];
            switch (e) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    uint32_t cp = 0;
                    if (!ParseHex4(cp) || cp == 0) {
                        err = sysclean::i18n::Text(L"日志 JSON \\u 转义无效");
                        return false;
                    }
                    if (cp >= 0xD800 && cp <= 0xDBFF) {
                        if (pos_ + 2 > s_.size() || s_[pos_] != '\\' || s_[pos_ + 1] != 'u') {
                            err = sysclean::i18n::Text(L"日志 JSON 代理对不完整");
                            return false;
                        }
                        pos_ += 2;
                        uint32_t low = 0;
                        if (!ParseHex4(low) || low < 0xDC00 || low > 0xDFFF) {
                            err = sysclean::i18n::Text(L"日志 JSON 代理对无效");
                            return false;
                        }
                        cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                    } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                        err = sysclean::i18n::Text(L"日志 JSON 代理对无效");
                        return false;
                    }
                    AppendUtf8(out, cp);
                    break;
                }
                default:
                    err = sysclean::i18n::Text(L"日志 JSON 未知转义字符");
                    return false;
            }
        }
        err = sysclean::i18n::Text(L"日志 JSON 字符串未闭合");
        return false;
    }

    bool ParseUInt(uint64_t& out, std::wstring& err) {
        size_t start = pos_;
        uint64_t val = 0;
        while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
            uint64_t digit = static_cast<uint64_t>(s_[pos_] - '0');
            if (val > (std::numeric_limits<uint64_t>::max() - digit) / 10) {
                err = sysclean::i18n::Text(L"日志 JSON 整数溢出");
                return false;
            }
            val = val * 10 + digit;
            ++pos_;
        }
        if (pos_ == start) {
            err = sysclean::i18n::Text(L"日志 JSON 数字无效");
            return false;
        }
        out = val;
        return true;
    }

    bool ParseValue(JsonValue& out, int depth, std::wstring& err) {
        if (depth > 16) {
            err = sysclean::i18n::Text(L"日志 JSON 嵌套过深");
            return false;
        }
        SkipWs();
        if (pos_ >= s_.size()) {
            err = sysclean::i18n::Text(L"日志 JSON 意外结束");
            return false;
        }
        char c = s_[pos_];
        if (c == '"') {
            out.type = JsonValue::Type::String;
            return ParseString(out.strVal, err);
        }
        if (c >= '0' && c <= '9') {
            out.type = JsonValue::Type::UInt;
            return ParseUInt(out.uintVal, err);
        }
        if (s_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            out.type = JsonValue::Type::Bool;
            out.boolVal = true;
            return true;
        }
        if (s_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            out.type = JsonValue::Type::Bool;
            out.boolVal = false;
            return true;
        }
        if (s_.compare(pos_, 4, "null") == 0) {
            pos_ += 4;
            out.type = JsonValue::Type::Null;
            return true;
        }
        if (c == '[') {
            ++pos_;
            out.type = JsonValue::Type::Array;
            SkipWs();
            if (pos_ < s_.size() && s_[pos_] == ']') {
                ++pos_;
                return true;
            }
            while (pos_ < s_.size()) {
                JsonValue elem;
                if (!ParseValue(elem, depth + 1, err)) return false;
                out.arrVal.push_back(std::move(elem));
                SkipWs();
                if (pos_ < s_.size() && s_[pos_] == ',') {
                    ++pos_;
                    continue;
                }
                if (pos_ < s_.size() && s_[pos_] == ']') {
                    ++pos_;
                    return true;
                }
                err = sysclean::i18n::Text(L"日志 JSON 数组格式错误");
                return false;
            }
            err = sysclean::i18n::Text(L"日志 JSON 数组未闭合");
            return false;
        }
        if (c == '{') {
            ++pos_;
            out.type = JsonValue::Type::Object;
            SkipWs();
            if (pos_ < s_.size() && s_[pos_] == '}') {
                ++pos_;
                return true;
            }
            while (pos_ < s_.size()) {
                SkipWs();
                std::string key;
                if (!ParseString(key, err)) return false;
                SkipWs();
                if (pos_ >= s_.size() || s_[pos_] != ':') {
                    err = sysclean::i18n::Text(L"日志 JSON 缺少冒号");
                    return false;
                }
                ++pos_;
                JsonValue val;
                if (!ParseValue(val, depth + 1, err)) return false;
                if (out.objVal.count(key) > 0) {
                    err = sysclean::i18n::Text(L"日志 JSON 包含重复键");
                    return false;
                }
                out.objVal.emplace(std::move(key), std::move(val));
                SkipWs();
                if (pos_ < s_.size() && s_[pos_] == ',') {
                    ++pos_;
                    continue;
                }
                if (pos_ < s_.size() && s_[pos_] == '}') {
                    ++pos_;
                    return true;
                }
                err = sysclean::i18n::Text(L"日志 JSON 对象格式错误");
                return false;
            }
            err = sysclean::i18n::Text(L"日志 JSON 对象未闭合");
            return false;
        }
        err = sysclean::i18n::Text(L"日志 JSON 非法字符");
        return false;
    }

    const std::string& s_;
    size_t pos_ = 0;
};

std::string CanonicalJournalPayload(const MigrationJournal& j) {
    std::ostringstream oss;
    oss << "SYSCLEAN_MIGRATION_V" << j.version << "\n";
    oss << "id=" << JsonEscape(WideToUtf8(j.journalId)) << "\n";
    oss << "sid=" << JsonEscape(WideToUtf8(j.userSid)) << "\n";
    oss << "kind=" << static_cast<int>(j.kind) << "\n";
    oss << "phase=" << static_cast<int>(j.phase) << "\n";
    oss << "src=" << JsonEscape(WideToUtf8(j.sourcePath)) << "\n";
    oss << "dst=" << JsonEscape(WideToUtf8(j.targetPath)) << "\n";
    oss << "srcVolGuid=" << JsonEscape(WideToUtf8(j.sourceVolumeGuid)) << "\n";
    oss << "srcVolSerial=" << j.sourceVolumeSerial << "\n";
    oss << "dstVolGuid=" << JsonEscape(WideToUtf8(j.targetVolumeGuid)) << "\n";
    oss << "dstVolSerial=" << j.targetVolumeSerial << "\n";
    oss << "srcRootId=" << j.sourceRootFileId << "\n";
    oss << "dstRootId=" << j.targetRootFileId << "\n";
    oss << "envVar=" << JsonEscape(WideToUtf8(j.envVarName)) << "\n";
    oss << "prevExists=" << (j.previousSettingExisted ? 1 : 0) << "\n";
    oss << "prevVal=" << JsonEscape(WideToUtf8(j.previousSettingValue)) << "\n";
    oss << "prevExp=" << (j.previousSettingWasExpandSz ? 1 : 0) << "\n";
    oss << "switched=" << (j.settingsSwitched ? 1 : 0) << "\n";
    oss << "restart=" << (j.restartRequired ? 1 : 0) << "\n";
    oss << "totalBytes=" << j.totalBytes << "\n";
    oss << "totalFiles=" << j.totalFiles << "\n";
    oss << "created=" << j.createdUnix << "\n";
    oss << "updated=" << j.updatedUnix << "\n";
    for (const auto& f : j.files) {
        oss << "F|" << JsonEscape(WideToUtf8(f.relPath))
            << "|" << f.sizeBytes
            << "|" << f.lastWriteUnix
            << "|" << f.srcFileId
            << "|" << f.srcVolumeSerial
            << "|" << f.dstFileId
            << "|" << f.dstVolumeSerial
            << "|" << f.sha256Hex
            << "|" << (f.copied ? 1 : 0)
            << "|" << (f.verified ? 1 : 0)
            << "|" << (f.cleaned ? 1 : 0) << "\n";
    }
    return oss.str();
}

bool SerializeJournalJson(MigrationJournal& j, std::string& outJson, std::wstring& outErr) {
    outJson.clear();
    outErr.clear();
    j.updatedUnix = NowUnixSeconds();
    std::string payload = CanonicalJournalPayload(j);
    if (!ComputeBufferSha256(payload.data(), payload.size(), j.integritySha256)) {
        outErr = sysclean::i18n::Text(L"计算迁移日志 SHA-256 完整性摘要失败");
        return false;
    }

    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"version\": " << j.version << ",\n";
    oss << "  \"journalId\": \"" << JsonEscape(WideToUtf8(j.journalId)) << "\",\n";
    oss << "  \"userSid\": \"" << JsonEscape(WideToUtf8(j.userSid)) << "\",\n";
    oss << "  \"kind\": " << static_cast<int>(j.kind) << ",\n";
    oss << "  \"phase\": " << static_cast<int>(j.phase) << ",\n";
    oss << "  \"sourcePath\": \"" << JsonEscape(WideToUtf8(j.sourcePath)) << "\",\n";
    oss << "  \"targetPath\": \"" << JsonEscape(WideToUtf8(j.targetPath)) << "\",\n";
    oss << "  \"sourceVolumeGuid\": \"" << JsonEscape(WideToUtf8(j.sourceVolumeGuid)) << "\",\n";
    oss << "  \"sourceVolumeSerial\": " << j.sourceVolumeSerial << ",\n";
    oss << "  \"targetVolumeGuid\": \"" << JsonEscape(WideToUtf8(j.targetVolumeGuid)) << "\",\n";
    oss << "  \"targetVolumeSerial\": " << j.targetVolumeSerial << ",\n";
    oss << "  \"sourceRootFileId\": " << j.sourceRootFileId << ",\n";
    oss << "  \"targetRootFileId\": " << j.targetRootFileId << ",\n";
    oss << "  \"envVarName\": \"" << JsonEscape(WideToUtf8(j.envVarName)) << "\",\n";
    oss << "  \"previousSettingExisted\": " << (j.previousSettingExisted ? "true" : "false") << ",\n";
    oss << "  \"previousSettingValue\": \"" << JsonEscape(WideToUtf8(j.previousSettingValue)) << "\",\n";
    oss << "  \"previousSettingWasExpandSz\": " << (j.previousSettingWasExpandSz ? "true" : "false") << ",\n";
    oss << "  \"settingsSwitched\": " << (j.settingsSwitched ? "true" : "false") << ",\n";
    oss << "  \"restartRequired\": " << (j.restartRequired ? "true" : "false") << ",\n";
    oss << "  \"restartNote\": \"" << JsonEscape(WideToUtf8(j.restartNote)) << "\",\n";
    oss << "  \"totalBytes\": " << j.totalBytes << ",\n";
    oss << "  \"totalFiles\": " << j.totalFiles << ",\n";
    oss << "  \"createdUnix\": " << j.createdUnix << ",\n";
    oss << "  \"updatedUnix\": " << j.updatedUnix << ",\n";
    oss << "  \"lastError\": \"" << JsonEscape(WideToUtf8(j.lastError)) << "\",\n";
    oss << "  \"integritySha256\": \"" << j.integritySha256 << "\",\n";
    oss << "  \"files\": [\n";
    for (size_t i = 0; i < j.files.size(); ++i) {
        const auto& f = j.files[i];
        oss << "    {"
            << "\"relPath\":\"" << JsonEscape(WideToUtf8(f.relPath)) << "\","
            << "\"sizeBytes\":" << f.sizeBytes << ","
            << "\"lastWriteUnix\":" << f.lastWriteUnix << ","
            << "\"srcFileId\":" << f.srcFileId << ","
            << "\"srcVolumeSerial\":" << f.srcVolumeSerial << ","
            << "\"dstFileId\":" << f.dstFileId << ","
            << "\"dstVolumeSerial\":" << f.dstVolumeSerial << ","
            << "\"sha256Hex\":\"" << f.sha256Hex << "\","
            << "\"copied\":" << (f.copied ? "true" : "false") << ","
            << "\"verified\":" << (f.verified ? "true" : "false") << ","
            << "\"cleaned\":" << (f.cleaned ? "true" : "false")
            << "}" << (i + 1 < j.files.size() ? "," : "") << "\n";
    }
    oss << "  ]\n";
    oss << "}\n";
    outJson = oss.str();
    return true;
}

bool RequireStr(const JsonValue& obj, const char* key, std::wstring& out) {
    const JsonValue* v = obj.Get(key);
    if (!v || v->type != JsonValue::Type::String) return false;
    out = Utf8ToWide(v->strVal);
    return true;
}

bool RequireStrUtf8(const JsonValue& obj, const char* key, std::string& out) {
    const JsonValue* v = obj.Get(key);
    if (!v || v->type != JsonValue::Type::String) return false;
    out = v->strVal;
    return true;
}

bool RequireUInt(const JsonValue& obj, const char* key, uint64_t& out) {
    const JsonValue* v = obj.Get(key);
    if (!v || v->type != JsonValue::Type::UInt) return false;
    out = v->uintVal;
    return true;
}

bool RequireBool(const JsonValue& obj, const char* key, bool& out) {
    const JsonValue* v = obj.Get(key);
    if (!v || v->type != JsonValue::Type::Bool) return false;
    out = v->boolVal;
    return true;
}

bool ValidateJournalStrict(const MigrationJournal& j, std::wstring& outErr) {
    outErr.clear();
    if (j.version != kJournalVersion) {
        outErr = sysclean::i18n::Text(L"不支持的迁移日志版本");
        return false;
    }
    if (!IsSafeJournalId(j.journalId)) {
        outErr = sysclean::i18n::Text(L"迁移日志 ID 非法");
        return false;
    }
    std::wstring currentSid = GetCurrentUserSidString();
    if (currentSid.empty() || !EqualsI(j.userSid, currentSid)) {
        outErr = sysclean::i18n::Text(L"迁移日志用户 SID 与当前登录用户不匹配，已拒绝");
        return false;
    }
    int kindInt = static_cast<int>(j.kind);
    if (kindInt < 0 || kindInt > 2) {
        outErr = sysclean::i18n::Text(L"迁移日志类型无效");
        return false;
    }
    int phaseInt = static_cast<int>(j.phase);
    if (phaseInt < 0 || phaseInt > 10) {
        outErr = sysclean::i18n::Text(L"迁移日志阶段无效");
        return false;
    }
    if (!IsFixedLocalPath(j.sourcePath) || !IsFixedLocalPath(j.targetPath) ||
        IsDriveRoot(j.sourcePath) || IsDriveRoot(j.targetPath) ||
        HasInvalidPathCharsOrSegments(j.sourcePath, true) ||
        HasInvalidPathCharsOrSegments(j.targetPath, true)) {
        outErr = sysclean::i18n::Text(L"迁移日志源/目标路径非法或不是固定本地子目录");
        return false;
    }
    if (PathsEqualOrOverlap(j.sourcePath, j.targetPath)) {
        outErr = sysclean::i18n::Text(L"迁移日志源路径与目标路径重叠");
        return false;
    }
    if (IsDangerousRootTarget(j.targetPath)) {
        outErr = sysclean::i18n::Text(L"迁移日志目标路径指向受保护或系统目录");
        return false;
    }
    if (j.sourceVolumeSerial == 0 || j.sourceRootFileId == 0) {
        outErr = sysclean::i18n::Text(L"迁移日志缺少源目录卷/文件身份信息");
        return false;
    }
    if (j.targetVolumeSerial == 0 || j.targetRootFileId == 0) {
        outErr = sysclean::i18n::Text(L"迁移日志缺少目标目录卷/文件身份信息");
        return false;
    }
    if (j.files.size() > kMaxFilesPerMigration || j.totalFiles != j.files.size()) {
        outErr = sysclean::i18n::Text(L"迁移日志清单数量不一致");
        return false;
    }
    std::unordered_set<std::wstring> seen;
    uint64_t sumBytes = 0;
    for (const auto& f : j.files) {
        if (!IsValidRelativePath(f.relPath)) {
            outErr = sysclean::i18n::Text(L"迁移日志包含非法相对路径：") + f.relPath;
            return false;
        }
        std::wstring key = CanonicalKey(f.relPath);
        if (!seen.insert(key).second) {
            outErr = sysclean::i18n::Text(L"迁移日志包含重复相对路径：") + f.relPath;
            return false;
        }
        if (AddOverflowU64(sumBytes, f.sizeBytes, sumBytes)) {
            outErr = sysclean::i18n::Text(L"迁移日志总字节数溢出");
            return false;
        }
        if ((f.copied || f.verified) && !IsValidSha256Hex(f.sha256Hex)) {
            outErr = sysclean::i18n::Text(L"迁移日志缺少有效的 SHA-256 摘要：") + f.relPath;
            return false;
        }
        if (!f.sha256Hex.empty() && !IsValidSha256Hex(f.sha256Hex)) {
            outErr = sysclean::i18n::Text(L"迁移日志 SHA-256 摘要格式非法：") + f.relPath;
            return false;
        }
    }
    if (sumBytes != j.totalBytes) {
        outErr = sysclean::i18n::Text(L"迁移日志总大小校验不一致");
        return false;
    }
    if (!IsValidSha256Hex(j.integritySha256)) {
        outErr = sysclean::i18n::Text(L"迁移日志缺少完整性校验摘要");
        return false;
    }
    std::string expectedPayload = CanonicalJournalPayload(j);
    std::string computedHex;
    if (!ComputeBufferSha256(expectedPayload.data(), expectedPayload.size(), computedHex) ||
        computedHex != j.integritySha256) {
        outErr = sysclean::i18n::Text(L"迁移日志完整性校验失败（文件可能已被修改或损坏），已拒绝执行");
        return false;
    }
    return true;
}

bool LoadJournalFromFile(const std::wstring& filePath, MigrationJournal& outJournal, std::wstring& outErr) {
    outJournal = MigrationJournal{};
    outErr.clear();

    std::string text;
    if (!ReadFileBytesLimited(filePath, kMaxJournalBytes, text, outErr)) return false;
    JsonValue root;
    JsonParser parser(text);
    if (!parser.Parse(root, outErr) || root.type != JsonValue::Type::Object) {
        if (outErr.empty()) outErr = sysclean::i18n::Text(L"迁移日志根节点不是 JSON 对象");
        return false;
    }

    uint64_t ver = 0, kind = 0, phase = 0, srcVol = 0, dstVol = 0, totalFiles = 0;
    if (!RequireUInt(root, "version", ver) ||
        !RequireStr(root, "journalId", outJournal.journalId) ||
        !RequireStr(root, "userSid", outJournal.userSid) ||
        !RequireUInt(root, "kind", kind) ||
        !RequireUInt(root, "phase", phase) ||
        !RequireStr(root, "sourcePath", outJournal.sourcePath) ||
        !RequireStr(root, "targetPath", outJournal.targetPath) ||
        !RequireStr(root, "sourceVolumeGuid", outJournal.sourceVolumeGuid) ||
        !RequireUInt(root, "sourceVolumeSerial", srcVol) ||
        !RequireStr(root, "targetVolumeGuid", outJournal.targetVolumeGuid) ||
        !RequireUInt(root, "targetVolumeSerial", dstVol) ||
        !RequireUInt(root, "sourceRootFileId", outJournal.sourceRootFileId) ||
        !RequireUInt(root, "targetRootFileId", outJournal.targetRootFileId) ||
        !RequireStr(root, "envVarName", outJournal.envVarName) ||
        !RequireBool(root, "previousSettingExisted", outJournal.previousSettingExisted) ||
        !RequireStr(root, "previousSettingValue", outJournal.previousSettingValue) ||
        !RequireBool(root, "previousSettingWasExpandSz", outJournal.previousSettingWasExpandSz) ||
        !RequireBool(root, "settingsSwitched", outJournal.settingsSwitched) ||
        !RequireBool(root, "restartRequired", outJournal.restartRequired) ||
        !RequireStr(root, "restartNote", outJournal.restartNote) ||
        !RequireUInt(root, "totalBytes", outJournal.totalBytes) ||
        !RequireUInt(root, "totalFiles", totalFiles) ||
        !RequireUInt(root, "createdUnix", outJournal.createdUnix) ||
        !RequireUInt(root, "updatedUnix", outJournal.updatedUnix) ||
        !RequireStr(root, "lastError", outJournal.lastError) ||
        !RequireStrUtf8(root, "integritySha256", outJournal.integritySha256)) {
        outErr = sysclean::i18n::Text(L"迁移日志字段缺失或类型错误");
        return false;
    }
    if (ver > UINT32_MAX || srcVol > UINT32_MAX || dstVol > UINT32_MAX || kind > 2 || phase > 10) {
        outErr = sysclean::i18n::Text(L"迁移日志数值字段超出范围");
        return false;
    }
    outJournal.version = static_cast<uint32_t>(ver);
    outJournal.kind = static_cast<MigrationTargetKind>(kind);
    outJournal.phase = static_cast<MigrationPhase>(phase);
    outJournal.sourceVolumeSerial = static_cast<uint32_t>(srcVol);
    outJournal.targetVolumeSerial = static_cast<uint32_t>(dstVol);
    outJournal.totalFiles = static_cast<size_t>(totalFiles);

    const JsonValue* filesArr = root.Get("files");
    if (!filesArr || filesArr->type != JsonValue::Type::Array) {
        outErr = sysclean::i18n::Text(L"迁移日志缺少 files 数组");
        return false;
    }
    outJournal.files.reserve(filesArr->arrVal.size());
    for (const auto& fv : filesArr->arrVal) {
        if (fv.type != JsonValue::Type::Object) {
            outErr = sysclean::i18n::Text(L"迁移日志 files 元素无效");
            return false;
        }
        MigrationFileRecord rec;
        uint64_t sVol = 0, dVol = 0;
        if (!RequireStr(fv, "relPath", rec.relPath) ||
            !RequireUInt(fv, "sizeBytes", rec.sizeBytes) ||
            !RequireUInt(fv, "lastWriteUnix", rec.lastWriteUnix) ||
            !RequireUInt(fv, "srcFileId", rec.srcFileId) ||
            !RequireUInt(fv, "srcVolumeSerial", sVol) ||
            !RequireUInt(fv, "dstFileId", rec.dstFileId) ||
            !RequireUInt(fv, "dstVolumeSerial", dVol) ||
            !RequireStrUtf8(fv, "sha256Hex", rec.sha256Hex) ||
            !RequireBool(fv, "copied", rec.copied) ||
            !RequireBool(fv, "verified", rec.verified) ||
            !RequireBool(fv, "cleaned", rec.cleaned)) {
            outErr = sysclean::i18n::Text(L"迁移日志 file 记录字段缺失或类型错误");
            return false;
        }
        if (sVol > UINT32_MAX || dVol > UINT32_MAX) {
            outErr = sysclean::i18n::Text(L"迁移日志 file 卷序列号超出范围");
            return false;
        }
        rec.srcVolumeSerial = static_cast<uint32_t>(sVol);
        rec.dstVolumeSerial = static_cast<uint32_t>(dVol);
        outJournal.files.push_back(std::move(rec));
    }

    return ValidateJournalStrict(outJournal, outErr);
}

std::wstring JournalDirForOptions(const MigrationOptions& opts) {
    if (!opts.journalDirOverride.empty()) {
        return CleanLocalPath(opts.journalDirOverride);
    }
    return MigrationEngine::DefaultJournalDirectory();
}

std::wstring JournalFilePath(const MigrationOptions& opts, const std::wstring& journalId) {
    return JoinPath(JournalDirForOptions(opts), journalId + L".json");
}

bool SaveJournalAtomic(const MigrationOptions& opts, MigrationJournal& j, std::wstring& outPath, std::wstring& outErr) {
    outPath = JournalFilePath(opts, j.journalId);
    std::string json;
    if (!SerializeJournalJson(j, json, outErr)) return false;
    return WriteFileAtomicUtf8(outPath, json, outErr);
}

