// ---------- Strict minimal JSON parser / serializer ----------

std::string SerializeHistoryRecordJson(const HistoryRecord& r) {
    std::string out;
    out.reserve(512);
    out += "{\"v\":";
    out += std::to_string(r.version);
    out += ",\"ts\":";
    out += std::to_string(r.timestampUnix);
    out += ",\"local\":\"";
    out += JsonEscape(WideToUtf8(r.timestampLocal));
    out += "\",\"id\":\"";
    out += JsonEscape(WideToUtf8(r.id));
    out += "\",\"action\":\"";
    out += JsonEscape(WideToUtf8(r.action));
    out += "\",\"target\":\"";
    out += JsonEscape(WideToUtf8(r.target));
    out += "\",\"status\":\"";
    out += JsonEscape(WideToUtf8(r.status));
    out += "\",\"count\":";
    out += std::to_string(r.itemCount);
    out += ",\"freed\":";
    out += std::to_string(r.bytesFreed);
    out += ",\"recycled\":";
    out += std::to_string(r.bytesRecycled);
    out += ",\"detail\":\"";
    out += JsonEscape(WideToUtf8(r.detail));
    out += "\",\"backup\":\"";
    out += JsonEscape(WideToUtf8(r.backupFile));
    out += "\",\"backup_sha256\":\"";
    out += JsonEscape(WideToUtf8(r.backupSha256));
    out += "\"}\n";
    return out;
}

class JsonCursor {
public:
    explicit JsonCursor(std::string_view input) : s_(input) {}

    void SkipWs() {
        while (pos_ < s_.size() &&
               (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\r' || s_[pos_] == '\n')) {
            ++pos_;
        }
    }

    bool Consume(char c) {
        SkipWs();
        if (pos_ < s_.size() && s_[pos_] == c) {
            ++pos_;
            return true;
        }
        return false;
    }

    bool AtEnd() {
        SkipWs();
        return pos_ == s_.size();
    }

    bool ParseHex4(uint32_t& outVal) {
        if (pos_ + 4 > s_.size()) return false;
        uint32_t val = 0;
        for (int i = 0; i < 4; ++i) {
            char c = s_[pos_++];
            val <<= 4;
            if (c >= '0' && c <= '9') val |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') val |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') val |= static_cast<uint32_t>(c - 'A' + 10);
            else return false;
        }
        outVal = val;
        return true;
    }

    static void AppendUtf8CodePoint(std::string& out, uint32_t cp) {
        if (cp <= 0x7F) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    bool ParseString(std::string& out) {
        out.clear();
        SkipWs();
        if (pos_ >= s_.size() || s_[pos_] != '"') return false;
        ++pos_;
        while (pos_ < s_.size()) {
            unsigned char ch = static_cast<unsigned char>(s_[pos_++]);
            if (ch == '"') return true;
            if (ch < 0x20) return false;
            if (ch != '\\') {
                out.push_back(static_cast<char>(ch));
                continue;
            }
            if (pos_ >= s_.size()) return false;
            char esc = s_[pos_++];
            switch (esc) {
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
                    if (!ParseHex4(cp) || cp == 0) return false;
                    if (cp >= 0xD800 && cp <= 0xDBFF) {
                        if (pos_ + 2 > s_.size() || s_[pos_] != '\\' || s_[pos_ + 1] != 'u') return false;
                        pos_ += 2;
                        uint32_t low = 0;
                        if (!ParseHex4(low) || low < 0xDC00 || low > 0xDFFF) return false;
                        cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                    } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                        return false;
                    }
                    AppendUtf8CodePoint(out, cp);
                    break;
                }
                default:
                    return false;
            }
        }
        return false;
    }

    bool ParseUint64(uint64_t& out) {
        out = 0;
        SkipWs();
        if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') return false;
        size_t start = pos_;
        uint64_t val = 0;
        if (s_[pos_] == '0') {
            ++pos_;
            if (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') return false;
        } else {
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') {
                uint64_t digit = static_cast<uint64_t>(s_[pos_++] - '0');
                if (val > (std::numeric_limits<uint64_t>::max() - digit) / 10ULL) return false;
                val = val * 10ULL + digit;
            }
        }
        if (pos_ == start) return false;
        if (pos_ < s_.size() && (s_[pos_] == '.' || s_[pos_] == 'e' || s_[pos_] == 'E')) return false;
        out = val;
        return true;
    }

private:
    std::string_view s_;
    size_t pos_ = 0;
};

bool ParseHistoryRecordJsonLine(std::string_view line, HistoryRecord& out) {
    out = {};
    JsonCursor cur(line);
    if (!cur.Consume('{')) return false;

    bool hasV = false;
    bool hasTs = false;
    bool hasAction = false;
    bool hasStatus = false;
    std::unordered_set<std::string> seenKeys;

    if (cur.Consume('}')) return false; // empty object is invalid

    while (true) {
        std::string key;
        if (!cur.ParseString(key)) return false;
        if (!seenKeys.insert(key).second) return false;
        if (!cur.Consume(':')) return false;

        if (key == "v") {
            uint64_t v = 0;
            if (!cur.ParseUint64(v) || v != kHistoryFormatVersion) return false;
            out.version = static_cast<uint32_t>(v);
            hasV = true;
        } else if (key == "ts") {
            if (!cur.ParseUint64(out.timestampUnix)) return false;
            hasTs = true;
        } else if (key == "count") {
            if (!cur.ParseUint64(out.itemCount)) return false;
        } else if (key == "freed") {
            if (!cur.ParseUint64(out.bytesFreed)) return false;
        } else if (key == "recycled") {
            if (!cur.ParseUint64(out.bytesRecycled)) return false;
        } else if (key == "local" || key == "id" || key == "action" || key == "target" ||
                   key == "status" || key == "detail" || key == "backup" || key == "backup_sha256") {
            std::string valUtf8;
            if (!cur.ParseString(valUtf8)) return false;
            std::wstring valWide = Utf8ToWide(valUtf8);
            if (!valUtf8.empty() && valWide.empty()) return false;
            if (key == "local") out.timestampLocal = std::move(valWide);
            else if (key == "id") out.id = std::move(valWide);
            else if (key == "action") {
                out.action = std::move(valWide);
                hasAction = true;
            } else if (key == "target") out.target = std::move(valWide);
            else if (key == "status") {
                out.status = std::move(valWide);
                hasStatus = true;
            } else if (key == "detail") out.detail = std::move(valWide);
            else if (key == "backup") out.backupFile = std::move(valWide);
            else if (key == "backup_sha256") out.backupSha256 = ToLowerTrim(valWide);
        } else {
            return false;
        }

        if (cur.Consume('}')) break;
        if (!cur.Consume(',')) return false;
    }

    if (!cur.AtEnd()) return false;
    if (!hasV || !hasTs || !hasAction || !hasStatus) return false;
    if (out.action.empty() || out.status.empty()) return false;
    return true;
}

// ---------- Safe CSV helper ----------

bool ValidateExistingDirNoReparse(const std::wstring& dir, std::wstring& outError) {
    if (dir.empty()) {
        outError = sysclean::i18n::Text(L"目录路径不能为空");
        return false;
    }
    DWORD dirAttrs = GetFileAttributesW(ToLongPath(dir).c_str());
    if (dirAttrs == INVALID_FILE_ATTRIBUTES) {
        outError = sysclean::i18n::Text(L"目录不存在或无法访问: ") + dir;
        return false;
    }
    if (IsReparsePoint(dirAttrs) || (dirAttrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        outError = sysclean::i18n::Text(L"拒绝使用重解析点或非目录路径: ") + dir;
        return false;
    }
    return true;
}

std::string EscapeCsvCell(std::wstring_view wideVal) {
    std::string utf8 = WideToUtf8(wideVal);
    for (char& c : utf8) {
        if (c == '\r' || c == '\n') c = ' ';
    }
    bool danger = false;
    if (!utf8.empty()) {
        if (utf8[0] == '\t') {
            danger = true;
        } else {
            for (char c : utf8) {
                if (c == ' ' || c == '\t') continue;
                if (c == '=' || c == '+' || c == '-' || c == '@') {
                    danger = true;
                }
                break;
            }
        }
    }

    std::string safe = danger ? ("'" + utf8) : utf8;
    std::string out;
    out.reserve(safe.size() + 4);
    out.push_back('"');
    for (char c : safe) {
        if (c == '"') {
            out.push_back('"');
            out.push_back('"');
        } else {
            out.push_back(c);
        }
    }
    out.push_back('"');
    return out;
}

