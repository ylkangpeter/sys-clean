const GUID kVendorMicrosoft = {
    0xEC984AEC, 0xA0F9, 0x47e9, {0x90, 0x1F, 0x71, 0x41, 0x5A, 0x66, 0x34, 0x5B}
};

bool IsSafeLinuxUserName(const std::wstring& user) {
    if (user.empty() || user.front() == L'-' || user.size() > 64) return false;
    for (wchar_t c : user) {
        if (!((c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
              (c >= L'0' && c <= L'9') || c == L'.' || c == L'_' || c == L'-')) {
            return false;
        }
    }
    return true;
}

bool IsSafeUnitName(const std::wstring& unit) {
    if (unit.empty() || unit.front() == L'-' || unit.size() > 128) return false;
    for (wchar_t c : unit) {
        if (!((c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
              (c >= L'0' && c <= L'9') || c == L'.' || c == L'-' ||
              c == L'_' || c == L'@' || c == L':')) {
            return false;
        }
    }
    return true;
}

bool IsRecommendedDisableService(const std::wstring& unit) {
    static const std::unordered_set<std::wstring> kBloat = {
        L"motd-news.service", L"modemmanager.service", L"multipathd.service",
        L"snapd.service", L"snapd.seeded.service", L"landscape-client.service",
        L"apport.service", L"cups.service", L"cups-browsed.service",
        L"avahi-daemon.service", L"bluetooth.service", L"packagekit.service",
        L"whoopsie.service", L"unattended-upgrades.service",
        L"cloud-init.service", L"cloud-init-local.service", L"cloud-config.service", L"cloud-final.service"
    };
    return kBloat.count(ToLower(unit)) > 0;
}

bool ParseBoolStr(const std::wstring& v, bool fallback) {
    std::wstring low = ToLowerTrim(v);
    if (low == L"true" || low == L"1" || low == L"yes") return true;
    if (low == L"false" || low == L"0" || low == L"no") return false;
    return fallback;
}

std::wstring FormatBoolStr(bool v) {
    return v ? L"true" : L"false";
}

double ParseSystemdDurationMs(const std::string& raw) {
    double totalMs = 0.0;
    size_t i = 0;
    while (i < raw.size()) {
        while (i < raw.size() && std::isspace(static_cast<unsigned char>(raw[i]))) ++i;
        if (i >= raw.size() || (!std::isdigit(static_cast<unsigned char>(raw[i])) && raw[i] != '.')) break;
        size_t numStart = i;
        while (i < raw.size() && (std::isdigit(static_cast<unsigned char>(raw[i])) || raw[i] == '.')) ++i;
        double val = std::atof(raw.substr(numStart, i - numStart).c_str());
        size_t uStart = i;
        while (i < raw.size() && std::isalpha(static_cast<unsigned char>(raw[i]))) ++i;
        std::string unit = raw.substr(uStart, i - uStart);
        if (unit == "h") totalMs += val * 3600000.0;
        else if (unit == "min") totalMs += val * 60000.0;
        else if (unit == "s") totalMs += val * 1000.0;
        else if (unit == "ms") totalMs += val;
        else if (unit == "us") totalMs += val * 0.001;
    }
    return totalMs;
}

std::string EscapeShSingleQuotes(const std::string& s) {
    std::string out = "'";
    for (char c : s) {
        if (c == '\'') out += "'\\''";
        else out.push_back(c);
    }
    out.push_back('\'');
    return out;
}

bool RunProcessCaptureUtf8(
    const std::wstring& exePath,
    const std::wstring& cmdLine,
    std::string& outStdout,
    std::string& outStderr,
    const std::atomic<bool>& cancelFlag,
    uint32_t timeoutMs,
    const std::string& stdinData = {},
    bool forceWslUtf8Env = false) {
    outStdout.clear();
    outStderr.clear();
    if (exePath.empty()) return false;

    SECURITY_ATTRIBUTES sa = {sizeof(sa), nullptr, TRUE};
    HANDLE hOutR = nullptr, hOutW = nullptr;
    HANDLE hErrR = nullptr, hErrW = nullptr;
    HANDLE hInR = nullptr, hInW = nullptr;
    if (!CreatePipe(&hOutR, &hOutW, &sa, 0) || !CreatePipe(&hErrR, &hErrW, &sa, 0)) {
        if (hOutR) CloseHandle(hOutR);
        if (hOutW) CloseHandle(hOutW);
        return false;
    }
    SetHandleInformation(hOutR, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(hErrR, HANDLE_FLAG_INHERIT, 0);

    HANDLE hChildIn = nullptr;
    if (!stdinData.empty()) {
        // Nonblocking server writes let one deadline govern stdin, stdout and stderr.
        // The inherited client end remains a normal blocking stdin for the child.
        GUID id{};
        wchar_t guid[40]{};
        if (SUCCEEDED(CoCreateGuid(&id)) && StringFromGUID2(id, guid, 40)) {
            const std::wstring name = std::wstring(L"\\\\.\\pipe\\SysClean-") + guid;
            hInW = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_OUTBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
                                    PIPE_TYPE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                                    1, 65536, 0, 0, nullptr);
            if (hInW != INVALID_HANDLE_VALUE) {
                hInR = CreateFileW(name.c_str(), GENERIC_READ, 0, &sa, OPEN_EXISTING, 0, nullptr);
            }
        }
        if (!hInR || hInR == INVALID_HANDLE_VALUE) {
            if (hInW && hInW != INVALID_HANDLE_VALUE) CloseHandle(hInW);
            CloseHandle(hOutR);
            CloseHandle(hOutW);
            CloseHandle(hErrR);
            CloseHandle(hErrW);
            return false;
        }
        hChildIn = hInR;
    } else {
        hChildIn = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
    }

    // Optional child environment block with WSL_UTF8=1
    std::vector<wchar_t> envBlock;
    void* envPtr = nullptr;
    DWORD creationFlags = CREATE_NO_WINDOW;
    if (forceWslUtf8Env) {
        if (LPWCH rawEnv = GetEnvironmentStringsW()) {
            const wchar_t* p = rawEnv;
            bool hasWslUtf8 = false;
            while (*p) {
                std::wstring entry(p);
                p += entry.size() + 1;
                if (StartsWithI(entry, L"WSL_UTF8=")) {
                    entry = L"WSL_UTF8=1";
                    hasWslUtf8 = true;
                }
                envBlock.insert(envBlock.end(), entry.begin(), entry.end());
                envBlock.push_back(L'\0');
            }
            FreeEnvironmentStringsW(rawEnv);
            if (!hasWslUtf8) {
                const std::wstring add = L"WSL_UTF8=1";
                envBlock.insert(envBlock.end(), add.begin(), add.end());
                envBlock.push_back(L'\0');
            }
            envBlock.push_back(L'\0');
            envPtr = envBlock.data();
            creationFlags |= CREATE_UNICODE_ENVIRONMENT;
        }
    }

    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdInput = (hChildIn != INVALID_HANDLE_VALUE) ? hChildIn : nullptr;
    si.hStdOutput = hOutW;
    si.hStdError = hErrW;

    PROCESS_INFORMATION pi = {};
    std::wstring mutCmd = cmdLine;
    BOOL started = CreateProcessW(exePath.c_str(), mutCmd.data(), nullptr, nullptr, TRUE,
                                  creationFlags, envPtr, nullptr, &si, &pi);
    CloseHandle(hOutW);
    CloseHandle(hErrW);
    if (hChildIn && hChildIn != INVALID_HANDLE_VALUE) CloseHandle(hChildIn);

    if (!started) {
        if (hInW) CloseHandle(hInW);
        CloseHandle(hOutR);
        CloseHandle(hErrR);
        return false;
    }

    std::string payload = stdinData;
    if (!payload.empty() && payload.back() != '\n') payload.push_back('\n');
    size_t sent = 0;
    ULONGLONG deadline = GetTickCount64() + timeoutMs;
    char buf[8192];
    bool outOpen = true;
    bool errOpen = true;
    bool aborted = false;
    bool procExited = false;

    while (outOpen || errOpen || !procExited) {
        if (cancelFlag.load(std::memory_order_relaxed) || GetTickCount64() >= deadline) {
            aborted = true;
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 1500);
            break;
        }
        bool wroteInput = false;
        if (hInW) {
            DWORD written = 0;
            const DWORD chunk = static_cast<DWORD>(std::min<size_t>(16384, payload.size() - sent));
            if (!WriteFile(hInW, payload.data() + sent, chunk, &written, nullptr)) {
                aborted = true;
                TerminateProcess(pi.hProcess, 1);
                break;
            }
            sent += written;
            wroteInput = written != 0;
            if (sent == payload.size()) {
                CloseHandle(hInW);
                hInW = nullptr;
            }
        }
        bool didRead = false;
        DWORD avail = 0;
        if (outOpen) {
            if (PeekNamedPipe(hOutR, nullptr, 0, nullptr, &avail, nullptr)) {
                if (avail > 0) {
                    DWORD n = 0;
                    if (ReadFile(hOutR, buf, std::min<DWORD>(avail, sizeof(buf)), &n, nullptr) && n > 0) {
                        outStdout.append(buf, n);
                        didRead = true;
                    } else {
                        outOpen = false;
                    }
                }
            } else {
                outOpen = false;
            }
        }
        if (errOpen) {
            if (PeekNamedPipe(hErrR, nullptr, 0, nullptr, &avail, nullptr)) {
                if (avail > 0) {
                    DWORD n = 0;
                    if (ReadFile(hErrR, buf, std::min<DWORD>(avail, sizeof(buf)), &n, nullptr) && n > 0) {
                        outStderr.append(buf, n);
                        didRead = true;
                    } else {
                        errOpen = false;
                    }
                }
            } else {
                errOpen = false;
            }
        }
        if (!didRead && !wroteInput) {
            if (!procExited) {
                DWORD wait = WaitForSingleObject(pi.hProcess, 25);
                if (wait == WAIT_OBJECT_0) {
                    procExited = true;
                    // Non-blocking bounded drain so inherited grandchild handles cannot hang us
                    ULONGLONG drainEnd = GetTickCount64() + 250;
                    while ((outOpen || errOpen) && GetTickCount64() < drainEnd) {
                        bool gotAny = false;
                        if (outOpen && PeekNamedPipe(hOutR, nullptr, 0, nullptr, &avail, nullptr)) {
                            if (avail > 0) {
                                DWORD n = 0;
                                if (ReadFile(hOutR, buf, std::min<DWORD>(avail, sizeof(buf)), &n, nullptr) && n > 0) {
                                    outStdout.append(buf, n);
                                    gotAny = true;
                                } else outOpen = false;
                            }
                        } else {
                            outOpen = false;
                        }
                        if (errOpen && PeekNamedPipe(hErrR, nullptr, 0, nullptr, &avail, nullptr)) {
                            if (avail > 0) {
                                DWORD n = 0;
                                if (ReadFile(hErrR, buf, std::min<DWORD>(avail, sizeof(buf)), &n, nullptr) && n > 0) {
                                    outStderr.append(buf, n);
                                    gotAny = true;
                                } else errOpen = false;
                            }
                        } else {
                            errOpen = false;
                        }
                        if (!gotAny) break;
                    }
                    break;
                }
            } else {
                break;
            }
        }
    }

    if (hInW) {
        CloseHandle(hInW);
        aborted = true; // The child exited before accepting the complete script.
    }

    DWORD exitCode = 1;
    if (!aborted && !GetExitCodeProcess(pi.hProcess, &exitCode)) {
        exitCode = 1;
    }
    CloseHandle(hOutR);
    CloseHandle(hErrR);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return !aborted && exitCode == 0;
}

std::wstring DecodeWslListOutput(const std::string& raw) {
    if (raw.empty()) return {};
    // Detect UTF-16LE BOM or null-interleaved UTF-16LE
    bool isUtf16Le = (raw.size() >= 2 &&
                      static_cast<unsigned char>(raw[0]) == 0xFF &&
                      static_cast<unsigned char>(raw[1]) == 0xFE);
    if (!isUtf16Le && raw.size() >= 2 && (raw.size() % 2 == 0)) {
        size_t nulOdd = 0;
        size_t sample = std::min<size_t>(raw.size(), 64);
        for (size_t i = 1; i < sample; i += 2) {
            if (raw[i] == '\0') ++nulOdd;
        }
        if (nulOdd >= sample / 4) isUtf16Le = true;
    }
    if (isUtf16Le) {
        size_t start = (raw.size() >= 2 &&
                        static_cast<unsigned char>(raw[0]) == 0xFF &&
                        static_cast<unsigned char>(raw[1]) == 0xFE) ? 2 : 0;
        size_t wlen = (raw.size() - start) / 2;
        std::wstring out;
        out.resize(wlen);
        for (size_t i = 0; i < wlen; ++i) {
            unsigned char lo = static_cast<unsigned char>(raw[start + i * 2]);
            unsigned char hi = static_cast<unsigned char>(raw[start + i * 2 + 1]);
            out[i] = static_cast<wchar_t>(lo | (static_cast<uint16_t>(hi) << 8));
        }
        return out;
    }
    // UTF-8 (strip UTF-8 BOM if present)
    std::string_view sv(raw);
    if (sv.size() >= 3 &&
        static_cast<unsigned char>(sv[0]) == 0xEF &&
        static_cast<unsigned char>(sv[1]) == 0xBB &&
        static_cast<unsigned char>(sv[2]) == 0xBF) {
        sv.remove_prefix(3);
    }
    return Utf8ToWide(sv);
}

std::wstring SanitizeIniField(std::wstring s) {
    s.erase(std::remove_if(s.begin(), s.end(), [](wchar_t c) {
        return c == L'\r' || c == L'\n' || c == L'\0';
    }), s.end());
    return s;
}

bool IsAllowedWslCleanPath(const std::string& p) {
    if (p.empty() || p[0] != '/') return false;
    if (p.find('\r') != std::string::npos || p.find('\n') != std::string::npos || p.find('\0') != std::string::npos) {
        return false;
    }
    // Reject trailing slash, empty segments, "." or ".."
    if (p.size() > 1 && p.back() == '/') return false;
    size_t i = 1;
    std::vector<std::string> segs;
    while (i <= p.size()) {
        size_t slash = p.find('/', i);
        std::string seg = (slash == std::string::npos) ? p.substr(i) : p.substr(i, slash - i);
        if (seg.empty() || seg == "." || seg == "..") return false;
        segs.push_back(std::move(seg));
        if (slash == std::string::npos) break;
        i = slash + 1;
    }
    if (p == "/tmp" || p == "/var/crash") return true;

    // Must be under /root/... or /home/<user>/...
    size_t relIdx = 0;
    if (segs.size() >= 3 && segs[0] == "root") {
        relIdx = 1;
    } else if (segs.size() >= 4 && segs[0] == "home") {
        relIdx = 2;
    } else {
        return false;
    }
    std::string rel;
    for (size_t k = relIdx; k < segs.size(); ++k) {
        if (!rel.empty()) rel.push_back('/');
        rel += segs[k];
    }
    // Exact dev caches
    if (rel == ".cache/pip" || rel == ".npm/_cacache" || rel == ".cargo/registry/cache" ||
        rel == ".cache/go-build" || rel == ".cache/uv") {
        return true;
    }
    // Direct child directory under an IDE server base
    static const char* const kIdeBases[] = {
        ".vscode-server/bin/",
        ".vscode-server/cli/servers/",
        ".cursor-server/bin/",
        ".antigravity-server/bin/",
        ".cache/JetBrains/RemoteDev/dist/"
    };
    for (const char* base : kIdeBases) {
        std::string prefix(base);
        if (rel.size() > prefix.size() && rel.compare(0, prefix.size(), prefix) == 0) {
            // Exactly one directory level under the IDE base (no deeper slash)
            if (rel.find('/', prefix.size()) == std::string::npos) return true;
        }
    }
    return false;
}

std::vector<std::string> SplitLines(const std::string& text) {
    std::vector<std::string> lines;
    size_t start = 0;
    while (start <= text.size()) {
        size_t nl = text.find('\n', start);
        std::string line = (nl == std::string::npos) ? text.substr(start) : text.substr(start, nl - start);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(std::move(line));
        if (nl == std::string::npos) break;
        start = nl + 1;
    }
    return lines;
}

uint64_t ParseUint64(const std::string& s) {
    return static_cast<uint64_t>(std::strtoull(s.c_str(), nullptr, 10));
}

