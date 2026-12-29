#include "ui/i18n.hpp"
#include "engine/protected_cleanup.hpp"
#include "engine/history.hpp"
#include "sysclean/wsl_manager.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>
#include <knownfolders.h>
#include <virtdisk.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace sysclean {

using namespace util;

namespace {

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

} // namespace

// ---------- Comment-Preserving IniDocument ----------

IniDocument IniDocument::Parse(const std::string& utf8Text) {
    IniDocument doc;
    if (utf8Text.empty()) return doc;
    IniSection current;
    current.name.clear();
    bool hasCurrent = false;

    for (const auto& lineUtf8 : SplitLines(utf8Text)) {
        std::wstring line = Utf8ToWide(lineUtf8);
        std::wstring trimmed = Trim(line);
        if (trimmed.size() >= 2 && trimmed.front() == L'[' && trimmed.back() == L']') {
            if (hasCurrent || !current.rawLines.empty()) {
                doc.sections.push_back(std::move(current));
            }
            current = {};
            current.name = Trim(trimmed.substr(1, trimmed.size() - 2));
            hasCurrent = true;
        } else {
            current.rawLines.push_back(line);
            hasCurrent = true;
        }
    }
    if (hasCurrent || !current.rawLines.empty()) {
        doc.sections.push_back(std::move(current));
    }
    return doc;
}

std::string IniDocument::Serialize(bool useCrLf) const {
    const char* nl = useCrLf ? "\r\n" : "\n";
    std::string out;
    for (size_t si = 0; si < sections.size(); ++si) {
        const auto& sec = sections[si];
        if (!sec.name.empty()) {
            out += "[" + WideToUtf8(sec.name) + "]" + nl;
        }
        for (const auto& line : sec.rawLines) {
            out += WideToUtf8(line) + nl;
        }
        if (si + 1 < sections.size() && (sec.rawLines.empty() || !Trim(sec.rawLines.back()).empty())) {
            out += nl;
        }
    }
    return out;
}

std::wstring IniDocument::GetValue(const std::wstring& section, const std::wstring& key, const std::wstring& fallback) const {
    for (const auto& sec : sections) {
        if (!EqualsI(sec.name, section)) continue;
        for (const auto& line : sec.rawLines) {
            std::wstring t = Trim(line);
            if (t.empty() || t.front() == L'#' || t.front() == L';') continue;
            size_t eq = t.find(L'=');
            if (eq == std::wstring::npos) continue;
            std::wstring k = Trim(t.substr(0, eq));
            if (EqualsI(k, key)) {
                return Trim(t.substr(eq + 1));
            }
        }
    }
    return fallback;
}

void IniDocument::SetValue(const std::wstring& section, const std::wstring& key, const std::wstring& value) {
    std::wstring safeSec = SanitizeIniField(section);
    std::wstring safeKey = SanitizeIniField(key);
    std::wstring safeVal = SanitizeIniField(value);
    if (safeKey.empty()) return;
    for (auto& sec : sections) {
        if (!EqualsI(sec.name, safeSec)) continue;
        for (auto& line : sec.rawLines) {
            std::wstring t = Trim(line);
            if (t.empty() || t.front() == L'#' || t.front() == L';') continue;
            size_t eq = t.find(L'=');
            if (eq == std::wstring::npos) continue;
            std::wstring k = Trim(t.substr(0, eq));
            if (EqualsI(k, safeKey)) {
                line = safeKey + L"=" + safeVal;
                return;
            }
        }
        sec.rawLines.push_back(safeKey + L"=" + safeVal);
        return;
    }
    IniSection newSec;
    newSec.name = safeSec;
    newSec.rawLines.push_back(safeKey + L"=" + safeVal);
    sections.push_back(std::move(newSec));
}

void IniDocument::RemoveKey(const std::wstring& section, const std::wstring& key) {
    for (auto& sec : sections) {
        if (!EqualsI(sec.name, section)) continue;
        sec.rawLines.erase(
            std::remove_if(sec.rawLines.begin(), sec.rawLines.end(), [&](const std::wstring& line) {
                std::wstring t = Trim(line);
                if (t.empty() || t.front() == L'#' || t.front() == L';') return false;
                size_t eq = t.find(L'=');
                if (eq == std::wstring::npos) return false;
                return EqualsI(Trim(t.substr(0, eq)), key);
            }),
            sec.rawLines.end());
    }
}

// ---------- WSL Subprocess & Discovery ----------

bool RunWslTransportSelfTest() {
    std::atomic<bool> cancel{false};
    std::string output, error;
    const auto find = ResolveSystemBinaryPath(L"findstr.exe");
    const auto ping = ResolveSystemBinaryPath(L"ping.exe");
    if (find.empty() || ping.empty()) return false;
    std::string lines;
    for (int i = 0; i < 8192; ++i) lines += "sysclean-test-line\r\n";
    lines += "sysclean-test-end\r\n";
    if (!RunProcessCaptureUtf8(find, L"\"" + find + L"\" sysclean", output, error, cancel, 10000, lines) ||
        output.find("sysclean-test-end") == std::string::npos) return false;
    // This child ignores stdin, so an oversized write must not outlive the deadline.
    const auto start = GetTickCount64();
    const bool completed = RunProcessCaptureUtf8(ping, L"\"" + ping + L"\" -n 6 127.0.0.1",
                                                  output, error, cancel, 250, std::string(1024 * 1024, 'x'));
    return !completed && GetTickCount64() - start < 3500;
}

bool RunWslCommandUtf8(
    const std::wstring& distroName,
    const std::string& shellCmd,
    std::string& outStdout,
    std::string& outStderr,
    const std::atomic<bool>& cancelFlag,
    uint32_t timeoutMs) {
    // Strip any accidental CR from shell script before sending to Linux `sh -s`
    std::string lfScript;
    lfScript.reserve(shellCmd.size());
    for (char c : shellCmd) {
        if (c != '\r') lfScript.push_back(c);
    }
    // Strict allowlist prevents flag injection (e.g. leading '-') and quoting bugs in wsl.exe.
    if (!IsSafeWslDistroName(distroName)) {
        outStderr = "unsupported distro name";
        return false;
    }
    std::wstring wslExe = ResolveSystemBinaryPath(L"wsl.exe");
    if (wslExe.empty()) {
        outStderr = "wsl.exe not found in System32";
        return false;
    }
    std::wstring cmd = L"\"" + wslExe + L"\" -d " + distroName + L" -u root -- sh -s";
    return RunProcessCaptureUtf8(wslExe, cmd, outStdout, outStderr, cancelFlag, timeoutMs, lfScript);
}

std::vector<WslDistroInfo> ListWslDistros(bool probeLinuxDf) {
    std::vector<WslDistroInfo> list;
    const std::wstring baseKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Lxss";
    std::wstring defaultGuid;
    ReadRegString(HKEY_CURRENT_USER, baseKey, L"DefaultDistribution", 0, defaultGuid);

    std::unordered_set<std::wstring> runningSet;
    {
        std::wstring wslExe = ResolveSystemBinaryPath(L"wsl.exe");
        std::atomic<bool> never{false};
        std::string out, err;
        if (!wslExe.empty() &&
            RunProcessCaptureUtf8(wslExe, L"\"" + wslExe + L"\" --list --running --quiet", out, err, never, 5000, {}, true)) {
            std::wstring decoded = DecodeWslListOutput(out);
            size_t start = 0;
            while (start <= decoded.size()) {
                size_t nl = decoded.find(L'\n', start);
                std::wstring line = (nl == std::wstring::npos) ? decoded.substr(start) : decoded.substr(start, nl - start);
                std::wstring w = ToLowerTrim(line);
                if (!w.empty()) runningSet.insert(w);
                if (nl == std::wstring::npos) break;
                start = nl + 1;
            }
        }
    }

    HKeyGuard hBase;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, baseKey.c_str(), 0, KEY_READ, &hBase) != ERROR_SUCCESS) {
        return list;
    }

    wchar_t subName[128] = {};
    for (DWORD i = 0; i < 64; ++i) {
        DWORD len = 128;
        if (RegEnumKeyExW(hBase, i, subName, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        std::wstring guid(subName, len);
        if (guid.empty() || guid.front() != L'{') continue;
        std::wstring full = baseKey + L"\\" + guid;

        WslDistroInfo d;
        d.guid = guid;
        if (!ReadRegString(HKEY_CURRENT_USER, full, L"DistributionName", 0, d.name) || d.name.empty()) continue;
        ReadRegString(HKEY_CURRENT_USER, full, L"BasePath", 0, d.basePath);
        if (StartsWithI(d.basePath, L"\\\\?\\")) d.basePath = d.basePath.substr(4);
        std::wstring vhdName = L"ext4.vhdx";
        ReadRegString(HKEY_CURRENT_USER, full, L"VhdFileName", 0, vhdName);
        DWORD ver = 2, uid = 0;
        ReadRegDword(HKEY_CURRENT_USER, full, L"Version", 0, ver);
        ReadRegDword(HKEY_CURRENT_USER, full, L"DefaultUid", 0, uid);
        d.version = ver;
        d.defaultUid = uid;
        d.isDefault = EqualsI(guid, defaultGuid);
        d.isRunning = runningSet.count(ToLower(d.name)) > 0;
        if (!d.basePath.empty()) {
            d.vhdxPath = JoinPath(d.basePath, vhdName);
            WIN32_FILE_ATTRIBUTE_DATA fad = {};
            if (GetFileAttributesExW(ToLongPath(d.vhdxPath).c_str(), GetFileExInfoStandard, &fad)) {
                d.vhdxBytes = CombineFileSize(fad.nFileSizeHigh, fad.nFileSizeLow);
            }
        }

        if (probeLinuxDf && d.isRunning) {
            std::atomic<bool> never{false};
            std::string out, err;
            if (RunWslCommandUtf8(d.name, "df -P -B1 / | tail -n 1", out, err, never, 8000)) {
                std::istringstream iss(out);
                std::string fs;
                uint64_t totalB = 0, usedB = 0;
                if (iss >> fs >> totalB >> usedB) {
                    d.linuxTotalBytes = totalB;
                    d.linuxUsedBytes = usedB;
                    if (d.vhdxBytes > d.linuxUsedBytes + 256ULL * 1024 * 1024) {
                        d.reclaimableVhdxBytes = d.vhdxBytes - d.linuxUsedBytes;
                    }
                }
            }
        }
        list.push_back(std::move(d));
    }

    std::sort(list.begin(), list.end(), [](const WslDistroInfo& a, const WslDistroInfo& b) {
        if (a.isDefault != b.isDefault) return a.isDefault;
        return a.name < b.name;
    });
    return list;
}

// ---------- .wslconfig & /etc/wsl.conf ----------

WslGlobalConfig LoadGlobalWslConfig() {
    WslGlobalConfig cfg;
    std::wstring profile = GetKnownFolder(FOLDERID_Profile);
    cfg.filePath = JoinPath(profile, L".wslconfig");

    HANDLE hFile = CreateFileW(cfg.filePath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER sz = {};
        GetFileSizeEx(hFile, &sz);
        if (sz.QuadPart > 0 && sz.QuadPart < 256 * 1024) {
            std::string text(static_cast<size_t>(sz.QuadPart), '\0');
            DWORD read = 0;
            if (ReadFile(hFile, text.data(), static_cast<DWORD>(text.size()), &read, nullptr)) {
                text.resize(read);
                cfg.raw = IniDocument::Parse(text);
            }
        }
        CloseHandle(hFile);
    }

    cfg.memory = cfg.raw.GetValue(L"wsl2", L"memory");
    cfg.processors = cfg.raw.GetValue(L"wsl2", L"processors");
    cfg.swap = cfg.raw.GetValue(L"wsl2", L"swap");
    cfg.autoMemoryReclaim = cfg.raw.GetValue(L"experimental", L"autoMemoryReclaim");
    cfg.sparseVhd = ParseBoolStr(cfg.raw.GetValue(L"experimental", L"sparseVhd"), false);
    cfg.networkingMode = cfg.raw.GetValue(L"wsl2", L"networkingMode");
    cfg.dnsTunneling = ParseBoolStr(cfg.raw.GetValue(L"wsl2", L"dnsTunneling"), false);
    cfg.autoProxy = ParseBoolStr(cfg.raw.GetValue(L"wsl2", L"autoProxy"), false);
    cfg.guiApplications = ParseBoolStr(cfg.raw.GetValue(L"wsl2", L"guiApplications"), true);
    return cfg;
}

bool SaveGlobalWslConfig(const WslGlobalConfig& cfg, std::wstring& outError) {
    outError.clear();
    IniDocument doc = cfg.raw;
    if (!cfg.memory.empty()) doc.SetValue(L"wsl2", L"memory", cfg.memory); else doc.RemoveKey(L"wsl2", L"memory");
    if (!cfg.processors.empty()) doc.SetValue(L"wsl2", L"processors", cfg.processors); else doc.RemoveKey(L"wsl2", L"processors");
    if (!cfg.swap.empty()) doc.SetValue(L"wsl2", L"swap", cfg.swap); else doc.RemoveKey(L"wsl2", L"swap");
    if (!cfg.networkingMode.empty()) doc.SetValue(L"wsl2", L"networkingMode", cfg.networkingMode); else doc.RemoveKey(L"wsl2", L"networkingMode");
    doc.SetValue(L"wsl2", L"dnsTunneling", FormatBoolStr(cfg.dnsTunneling));
    doc.SetValue(L"wsl2", L"autoProxy", FormatBoolStr(cfg.autoProxy));
    doc.SetValue(L"wsl2", L"guiApplications", FormatBoolStr(cfg.guiApplications));
    if (!cfg.autoMemoryReclaim.empty()) doc.SetValue(L"experimental", L"autoMemoryReclaim", cfg.autoMemoryReclaim);
    else doc.RemoveKey(L"experimental", L"autoMemoryReclaim");
    doc.SetValue(L"experimental", L"sparseVhd", FormatBoolStr(cfg.sparseVhd));

    if (cfg.filePath.empty()) {
        outError = sysclean::i18n::Text(L"无法确定 .wslconfig 路径");
        return false;
    }
    if (PathExistsRaw(cfg.filePath)) {
        CopyFileW(cfg.filePath.c_str(), (cfg.filePath + L".bak").c_str(), FALSE);
    }

    std::string serialized = doc.Serialize(true);
    HANDLE hFile = CreateFileW(cfg.filePath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        outError = sysclean::i18n::Text(L"无法写入 ") + cfg.filePath;
        return false;
    }
    DWORD written = 0;
    BOOL ok = WriteFile(hFile, serialized.data(), static_cast<DWORD>(serialized.size()), &written, nullptr);
    CloseHandle(hFile);
    if (!ok) outError = sysclean::i18n::Text(L"写入 .wslconfig 失败");
    return ok != FALSE;
}

WslDistroConf LoadDistroWslConf(const std::wstring& distroName, const std::atomic<bool>& cancelFlag) {
    WslDistroConf conf;
    std::string out, err;
    if (RunWslCommandUtf8(distroName, "cat /etc/wsl.conf 2>/dev/null || true", out, err, cancelFlag, 10000)) {
        conf.raw = IniDocument::Parse(out);
    }
    conf.bootSystemd = ParseBoolStr(conf.raw.GetValue(L"boot", L"systemd"), true);
    conf.bootCommand = conf.raw.GetValue(L"boot", L"command");
    conf.interopEnabled = ParseBoolStr(conf.raw.GetValue(L"interop", L"enabled"), true);
    conf.appendWindowsPath = ParseBoolStr(conf.raw.GetValue(L"interop", L"appendWindowsPath"), true);
    conf.automountEnabled = ParseBoolStr(conf.raw.GetValue(L"automount", L"enabled"), true);
    conf.generateResolvConf = ParseBoolStr(conf.raw.GetValue(L"network", L"generateResolvConf"), true);
    return conf;
}

bool SaveDistroWslConf(const std::wstring& distroName, const WslDistroConf& conf, std::wstring& outError) {
    outError.clear();
    IniDocument doc = conf.raw;
    doc.SetValue(L"boot", L"systemd", FormatBoolStr(conf.bootSystemd));
    if (!conf.bootCommand.empty()) doc.SetValue(L"boot", L"command", conf.bootCommand);
    else doc.RemoveKey(L"boot", L"command");
    doc.SetValue(L"interop", L"enabled", FormatBoolStr(conf.interopEnabled));
    doc.SetValue(L"interop", L"appendWindowsPath", FormatBoolStr(conf.appendWindowsPath));
    doc.SetValue(L"automount", L"enabled", FormatBoolStr(conf.automountEnabled));
    doc.SetValue(L"network", L"generateResolvConf", FormatBoolStr(conf.generateResolvConf));

    // MUST use LF (\n) line endings for Linux /etc/wsl.conf!
    std::string lfText = doc.Serialize(false);
    std::string cmd = "cp -f /etc/wsl.conf /etc/wsl.conf.bak 2>/dev/null || true; printf '%s' " +
                      EscapeShSingleQuotes(lfText) + " > /etc/wsl.conf";
    std::atomic<bool> never{false};
    std::string out, err;
    if (!RunWslCommandUtf8(distroName, cmd, out, err, never, 12000)) {
        outError = sysclean::i18n::Text(L"保存 /etc/wsl.conf 失败: ") + Utf8ToWide(err);
        return false;
    }
    return true;
}

// ---------- WSL Startup Services (systemd) ----------

std::wstring ExtractSystemdExecStartArgv(const std::wstring& rawExecStart) {
    std::wstring trimmed = Trim(rawExecStart);
    if (trimmed.empty()) return L"";
    const std::wstring marker = L"argv[]=";
    size_t pos = trimmed.find(marker);
    if (pos != std::wstring::npos) {
        size_t start = pos + marker.size();
        size_t end = trimmed.find(L" ; ignore_errors=", start);
        if (end == std::wstring::npos) end = trimmed.find(L" ; ", start);
        std::wstring argv = (end == std::wstring::npos) ? trimmed.substr(start) : trimmed.substr(start, end - start);
        return Trim(argv);
    }
    return trimmed;
}

std::vector<WslServiceInfo> ListWslStartupServices(
    const std::wstring& distroName,
    std::vector<std::wstring>& outExtraBoot,
    const std::atomic<bool>& cancelFlag) {
    std::vector<WslServiceInfo> list;
    outExtraBoot.clear();

    const std::string script =
        "echo '===SYS_CUSTOM_FILES==='; "
        "for d in /etc/systemd/system /usr/local/lib/systemd/system; do "
        "  [ -d \"$d\" ] || continue; "
        "  for f in \"$d\"/*.service \"$d\"/*.timer; do "
        "    [ -f \"$f\" ] && [ ! -L \"$f\" ] && printf '%s\\n' \"$(basename \"$f\")\"; "
        "  done; "
        "done; "
        "echo '===SYS_UNIT_FILES==='; "
        "systemctl list-unit-files --type=service,timer --no-pager --no-legend </dev/null 2>/dev/null || true; "
        "echo '===SYS_UNITS_STATE==='; "
        "systemctl list-units --type=service,timer --all --no-pager --no-legend </dev/null 2>/dev/null || true; "
        "echo '===SYS_PROPS==='; "
        "tmp_sys=$(mktemp 2>/dev/null || true); "
        "if [ -n \"$tmp_sys\" ]; then "
        "  : > \"$tmp_sys\"; "
        "  for d in /etc/systemd/system /usr/local/lib/systemd/system; do "
        "    [ -d \"$d\" ] || continue; "
        "    for f in \"$d\"/*.service \"$d\"/*.timer; do "
        "      [ -f \"$f\" ] && [ ! -L \"$f\" ] && basename \"$f\" >> \"$tmp_sys\"; "
        "    done; "
        "  done; "
        "  systemctl list-unit-files --type=service,timer --no-pager --no-legend </dev/null 2>/dev/null | "
        "    awk '$2==\"enabled\" || $2==\"disabled\" || $2==\"enabled-runtime\" {if ($1 !~ /@/) print $1}' >> \"$tmp_sys\"; "
        "  grep -E '^[A-Za-z0-9._:@-]+$' \"$tmp_sys\" | grep -v '^-' | sort -u | tr '\\n' '\\0' | "
        "    xargs -0 -r -n 30 systemctl show -p Id,FragmentPath,Description,ExecStart,ActiveState,SubState --no-pager -- 2>/dev/null || true; "
        "  rm -f \"$tmp_sys\"; "
        "fi; "
        "echo '===USER_UNITS==='; "
        "awk -F: '$3>=1000 && $3<65534 {print $1\"\\t\"$3\"\\t\"$6}' /etc/passwd | while IFS=\"$(printf '\\t')\" read -r u uid home; do "
        "  [ -n \"$u\" ] && [ -d \"$home\" ] || continue; "
        "  printf '%s' \"$u\" | grep -Eq '^[A-Za-z0-9._-]+$' || continue; "
        "  printf 'USER_CTX\\t%s\\t%s\\t%s\\n' \"$u\" \"$uid\" \"$home\"; "
        "  udir=\"$home/.config/systemd/user\"; "
        "  tmp_u=$(mktemp 2>/dev/null || true); "
        "  [ -n \"$tmp_u\" ] || continue; "
        "  : > \"$tmp_u\"; "
        "  if [ -d \"$udir\" ] && [ ! -L \"$udir\" ]; then "
        "    for f in \"$udir\"/*.service \"$udir\"/*.timer; do "
        "      [ -f \"$f\" ] && [ ! -L \"$f\" ] || continue; "
        "      bn=$(basename \"$f\"); "
        "      printf '%s' \"$bn\" | grep -Eq '^[A-Za-z0-9._:@-]+$' || continue; "
        "      case \"$bn\" in -*) continue ;; esac; "
        "      printf 'USER_CUSTOM\\t%s\\n' \"$bn\"; "
        "      printf '%s\\n' \"$bn\" >> \"$tmp_u\"; "
        "    done; "
        "  fi; "
        "  if [ -S \"/run/user/$uid/bus\" ]; then "
        "    tmp_uf=$(mktemp 2>/dev/null || true); "
        "    if [ -n \"$tmp_uf\" ]; then "
        "      su -s /bin/sh \"$u\" -c \"XDG_RUNTIME_DIR=/run/user/$uid DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$uid/bus systemctl --user list-unit-files --type=service,timer --no-pager --no-legend\" </dev/null 2>/dev/null > \"$tmp_uf\" || true; "
        "      sed 's/^/USER_FILE\\t/' \"$tmp_uf\"; "
        "      awk '$2==\"enabled\" || $2==\"disabled\" || $2==\"enabled-runtime\" {if ($1 !~ /@/ && $1 !~ /^app-/) print $1}' \"$tmp_uf\" >> \"$tmp_u\"; "
        "      rm -f \"$tmp_uf\"; "
        "    fi; "
        "    if grep -Eq '^[A-Za-z0-9._:@-]+$' \"$tmp_u\"; then "
        "      echo '===USER_PROPS_BEGIN==='; "
        "      grep -E '^[A-Za-z0-9._:@-]+$' \"$tmp_u\" | grep -v '^-' | sort -u | tr '\\n' '\\0' | "
        "        su -s /bin/sh \"$u\" -c \"XDG_RUNTIME_DIR=/run/user/$uid DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$uid/bus xargs -0 -r -n 30 systemctl --user show -p Id,UnitFileState,ActiveState,SubState,FragmentPath,Description,ExecStart --no-pager --\" 2>/dev/null || true; "
        "      echo '===USER_PROPS_END==='; "
        "    fi; "
        "  elif [ -d \"$udir\" ]; then "
        "    echo '===USER_PROPS_BEGIN==='; "
        "    for f in \"$udir\"/*.service \"$udir\"/*.timer; do "
        "      [ -f \"$f\" ] && [ ! -L \"$f\" ] || continue; "
        "      bn=$(basename \"$f\"); "
        "      st='disabled'; "
        "      ls \"$udir\"/*.wants/\"$bn\" >/dev/null 2>&1 && st='enabled'; "
        "      desc=$(grep -m1 '^Description=' \"$f\" 2>/dev/null | cut -d= -f2-); "
        "      execs=$(grep -m1 '^ExecStart=' \"$f\" 2>/dev/null | cut -d= -f2-); "
        "      printf 'Id=%s\\nUnitFileState=%s\\nActiveState=inactive\\nSubState=dead\\nFragmentPath=%s\\nDescription=%s\\nExecStart=%s\\n\\n' \"$bn\" \"$st\" \"$f\" \"$desc\" \"$execs\"; "
        "    done; "
        "    echo '===USER_PROPS_END==='; "
        "  fi; "
        "  rm -f \"$tmp_u\"; "
        "done; "
        "echo '===BLAME==='; "
        "systemd-analyze blame --no-pager </dev/null 2>/dev/null || true; "
        "echo '===BOOT==='; "
        "grep -v '^#' /etc/rc.local 2>/dev/null | sed '/^$/d' || true; "
        "crontab -l 2>/dev/null | grep -v '^#' | sed '/^$/d' | sed 's/^/[cron:root] /' || true; "
        "awk -F: '$3>=1000 && $3<65534 {print $1}' /etc/passwd | while read -r u; do "
        "  crontab -u \"$u\" -l 2>/dev/null | grep -v '^#' | sed '/^$/d' | sed \"s/^/[cron:$u] /\" || true; "
        "done";

    std::string out, err;
    if (!RunWslCommandUtf8(distroName, script, out, err, cancelFlag, 22000)) {
        return list;
    }

    auto trimCr = [](std::string s) {
        while (!s.empty() && (s.back() == '\r' || s.back() == '\n')) s.pop_back();
        return s;
    };

    auto applyPropBlock = [](WslServiceInfo& info, const std::unordered_map<std::string, std::string>& props) {
        auto get = [&](const char* k) -> std::string {
            auto it = props.find(k);
            return it != props.end() ? it->second : "";
        };
        std::string ufs = get("UnitFileState");
        if (!ufs.empty() && info.enableState.empty()) {
            info.enableState = Utf8ToWide(ufs);
            info.isEnabled = (ufs == "enabled" || ufs == "enabled-runtime");
        }
        std::string fp = get("FragmentPath");
        if (!fp.empty()) info.unitFilePath = Utf8ToWide(fp);
        std::string desc = get("Description");
        if (!desc.empty()) info.description = Utf8ToWide(desc);
        std::string ex = get("ExecStart");
        if (!ex.empty()) info.execStart = ExtractSystemdExecStartArgv(Utf8ToWide(ex));
        std::string act = get("ActiveState");
        std::string sub = get("SubState");
        if (!act.empty()) {
            info.activeSubState = Utf8ToWide(sub.empty() ? act : (act + " (" + sub + ")"));
            info.isRunning = (act == "active" && (sub == "running" || sub == "waiting"));
        }
    };

    enum class Sec { None, SysCustom, SysFiles, SysState, SysProps, UserUnits, UserProps, Blame, Boot };
    Sec sec = Sec::None;

    std::unordered_set<std::wstring> sysCustomFiles;
    std::unordered_map<std::wstring, WslServiceInfo> sysMap;
    std::unordered_map<std::wstring, std::unordered_map<std::wstring, WslServiceInfo>> userMaps; // user -> unit -> info
    std::unordered_map<std::wstring, std::unordered_set<std::wstring>> userCustomFiles;

    std::wstring curUser;
    uint32_t curUid = 0;
    std::unordered_map<std::string, std::string> curProps;

    auto flushSysProps = [&]() {
        auto itId = curProps.find("Id");
        if (itId != curProps.end() && !itId->second.empty()) {
            std::wstring wUnit = Utf8ToWide(itId->second);
            auto it = sysMap.find(wUnit);
            if (it == sysMap.end() && sysCustomFiles.count(wUnit) > 0) {
                WslServiceInfo info;
                info.unitName = wUnit;
                info.scope = WslUnitScope::System;
                info.isUserCustom = true;
                info.enableState = L"static";
                sysMap[wUnit] = std::move(info);
                it = sysMap.find(wUnit);
            }
            if (it != sysMap.end()) {
                applyPropBlock(it->second, curProps);
            }
        }
        curProps.clear();
    };

    auto flushUserProps = [&]() {
        auto itId = curProps.find("Id");
        if (!curUser.empty() && itId != curProps.end() && !itId->second.empty()) {
            std::wstring wUnit = Utf8ToWide(itId->second);
            auto& uMap = userMaps[curUser];
            auto it = uMap.find(wUnit);
            if (it == uMap.end()) {
                WslServiceInfo info;
                info.unitName = wUnit;
                info.scope = WslUnitScope::User;
                info.linuxUser = curUser;
                info.linuxUid = curUid;
                uMap[wUnit] = std::move(info);
                it = uMap.find(wUnit);
            }
            it->second.linuxUser = curUser;
            it->second.linuxUid = curUid;
            it->second.scope = WslUnitScope::User;
            applyPropBlock(it->second, curProps);
        }
        curProps.clear();
    };

    for (const auto& rLine : SplitLines(out)) {
        std::string rawLine = trimCr(rLine);
        if (rawLine == "===SYS_CUSTOM_FILES===") { sec = Sec::SysCustom; continue; }
        if (rawLine == "===SYS_UNIT_FILES===") { sec = Sec::SysFiles; continue; }
        if (rawLine == "===SYS_UNITS_STATE===") { sec = Sec::SysState; continue; }
        if (rawLine == "===SYS_PROPS===") { curProps.clear(); sec = Sec::SysProps; continue; }
        if (rawLine == "===USER_UNITS===") {
            if (sec == Sec::SysProps) flushSysProps();
            sec = Sec::UserUnits;
            continue;
        }
        if (rawLine == "===USER_PROPS_BEGIN===") { curProps.clear(); sec = Sec::UserProps; continue; }
        if (rawLine == "===USER_PROPS_END===") {
            if (sec == Sec::UserProps) flushUserProps();
            sec = Sec::UserUnits;
            continue;
        }
        if (rawLine == "===BLAME===") {
            if (sec == Sec::UserProps) flushUserProps();
            sec = Sec::Blame;
            continue;
        }
        if (rawLine == "===BOOT===") { sec = Sec::Boot; continue; }

        if (sec == Sec::SysProps) {
            if (rawLine.empty()) { flushSysProps(); continue; }
            size_t eq = rawLine.find('=');
            if (eq != std::string::npos) curProps[rawLine.substr(0, eq)] = rawLine.substr(eq + 1);
            continue;
        }
        if (sec == Sec::UserProps) {
            if (rawLine.empty()) { flushUserProps(); continue; }
            size_t eq = rawLine.find('=');
            if (eq != std::string::npos) curProps[rawLine.substr(0, eq)] = rawLine.substr(eq + 1);
            continue;
        }
        if (rawLine.empty()) continue;

        if (sec == Sec::SysCustom) {
            sysCustomFiles.insert(Utf8ToWide(rawLine));
        } else if (sec == Sec::SysFiles) {
            std::istringstream iss(rawLine);
            std::string unit, state;
            if (!(iss >> unit >> state)) continue;
            std::wstring wUnit = Utf8ToWide(unit);
            bool isCustomFile = (sysCustomFiles.count(wUnit) > 0);
            if (!isCustomFile && unit.find('@') != std::string::npos) continue;
            bool keepState = (state == "enabled" || state == "disabled" || state == "enabled-runtime") ||
                             (state == "static" && isCustomFile);
            if (!keepState) continue;
            WslServiceInfo info;
            info.unitName = wUnit;
            info.enableState = Utf8ToWide(state);
            info.isEnabled = (state == "enabled" || state == "enabled-runtime");
            info.scope = WslUnitScope::System;
            info.isUserCustom = isCustomFile;
            info.recommendedDisable = !isCustomFile && IsRecommendedDisableService(wUnit);
            sysMap[wUnit] = std::move(info);
        } else if (sec == Sec::SysState) {
            std::istringstream iss(rawLine);
            std::string unit, load, active, sub;
            if (!(iss >> unit >> load >> active >> sub)) continue;
            if (unit == "●" || unit == "*") {
                unit = load; load = active; active = sub;
                if (!(iss >> sub)) sub.clear();
            }
            std::wstring wUnit = Utf8ToWide(unit);
            auto it = sysMap.find(wUnit);
            if (it != sysMap.end()) {
                it->second.activeSubState = Utf8ToWide(sub.empty() ? active : (active + " (" + sub + ")"));
                it->second.isRunning = (active == "active" && (sub == "running" || sub == "waiting"));
            }
        } else if (sec == Sec::UserUnits) {
            if (rawLine.rfind("USER_CTX\t", 0) == 0) {
                std::istringstream iss(rawLine.substr(9));
                std::string u, uidStr, home;
                std::getline(iss, u, '\t');
                std::getline(iss, uidStr, '\t');
                std::getline(iss, home, '\t');
                curUser = Utf8ToWide(u);
                curUid = static_cast<uint32_t>(std::strtoul(uidStr.c_str(), nullptr, 10));
            } else if (rawLine.rfind("USER_CUSTOM\t", 0) == 0 && !curUser.empty()) {
                userCustomFiles[curUser].insert(Utf8ToWide(rawLine.substr(12)));
            } else if (rawLine.rfind("USER_FILE\t", 0) == 0 && !curUser.empty()) {
                std::istringstream iss(rawLine.substr(10));
                std::string unit, state;
                if (!(iss >> unit >> state)) continue;
                if (unit.rfind("app-", 0) == 0 && unit.find("@autostart") != std::string::npos) continue;
                std::wstring wUnit = Utf8ToWide(unit);
                bool isCustomFile = (userCustomFiles[curUser].count(wUnit) > 0);
                if (!isCustomFile && unit.find('@') != std::string::npos) continue;
                bool keepState = (state == "enabled" || state == "disabled" || state == "enabled-runtime") ||
                                 (state == "static" && isCustomFile);
                if (!keepState) continue;
                WslServiceInfo info;
                info.unitName = wUnit;
                info.enableState = Utf8ToWide(state);
                info.isEnabled = (state == "enabled" || state == "enabled-runtime");
                info.scope = WslUnitScope::User;
                info.isUserCustom = isCustomFile;
                info.linuxUser = curUser;
                info.linuxUid = curUid;
                userMaps[curUser][wUnit] = std::move(info);
            }
        } else if (sec == Sec::Blame) {
            size_t sp = rawLine.rfind(' ');
            if (sp == std::string::npos || sp + 1 >= rawLine.size()) continue;
            std::string unit = rawLine.substr(sp + 1);
            std::string durStr = rawLine.substr(0, sp);
            auto it = sysMap.find(Utf8ToWide(unit));
            if (it != sysMap.end()) {
                it->second.bootMillis = ParseSystemdDurationMs(durStr);
            }
        } else if (sec == Sec::Boot) {
            outExtraBoot.push_back(Utf8ToWide(rawLine));
        }
    }

    // Finalize origin classification & default descriptions
    for (auto& kv : sysMap) {
        auto& info = kv.second;
        if (!info.isUserCustom && !info.unitFilePath.empty()) {
            if (StartsWithI(info.unitFilePath, L"/etc/systemd/system/") ||
                StartsWithI(info.unitFilePath, L"/usr/local/lib/systemd/system/")) {
                info.isUserCustom = true;
            }
        }
        if (info.isUserCustom) info.recommendedDisable = false;
        if (info.description.empty()) {
            info.description = info.isUserCustom ? sysclean::i18n::Text(L"用户自定义系统级 systemd 单元")
                                                 : (info.recommendedDisable ? sysclean::i18n::Text(L"WSL 中通常无需启用，可安全禁用以加快启动")
                                                                            : sysclean::i18n::Text(L"系统默认或开发后台服务"));
        }
        if (info.enableState == L"static" && !info.isUserCustom) continue;
        list.push_back(std::move(info));
    }

    for (auto& ukv : userMaps) {
        const auto& cset = userCustomFiles[ukv.first];
        for (auto& kv : ukv.second) {
            auto& info = kv.second;
            if (cset.count(info.unitName) > 0 ||
                info.unitFilePath.find(L"/.config/systemd/user/") != std::wstring::npos) {
                info.isUserCustom = true;
            }
            if (info.enableState == L"static" && !info.isUserCustom) continue;
            if (info.description.empty()) {
                info.description = info.isUserCustom ? sysclean::i18n::Text(L"用户自定义 systemd --user 单元")
                                                     : sysclean::i18n::Text(L"用户会话默认 systemd 服务");
            }
            list.push_back(std::move(info));
        }
    }

    std::sort(list.begin(), list.end(), [](const WslServiceInfo& a, const WslServiceInfo& b) {
        if (a.isUserCustom != b.isUserCustom) return a.isUserCustom > b.isUserCustom;
        if (a.isUserCustom && a.scope != b.scope) return a.scope == WslUnitScope::User;
        if (a.recommendedDisable != b.recommendedDisable) return a.recommendedDisable > b.recommendedDisable;
        if (a.isEnabled != b.isEnabled) return a.isEnabled > b.isEnabled;
        if (a.bootMillis != b.bootMillis) return a.bootMillis > b.bootMillis;
        return ToLower(a.unitName) < ToLower(b.unitName);
    });
    return list;
}

bool SetWslServiceEnabled(
    const std::wstring& distroName,
    const WslServiceInfo& svc,
    bool enable,
    std::wstring& outError,
    const std::atomic<bool>* cancelFlag) {
    outError.clear();
    if (!IsSafeUnitName(svc.unitName)) {
        outError = sysclean::i18n::Text(L"无效的 systemd 单元名");
        return false;
    }
    if (svc.enableState == L"static") {
        outError = sysclean::i18n::Text(L"该单元为 static 类型（由关联的 .timer 或其他服务触发），请直接开关对应的 .timer 单元");
        return false;
    }
    std::string action = enable ? "enable" : "disable";
    std::string qUnit = EscapeShSingleQuotes(WideToUtf8(svc.unitName));
    std::string cmd;
    if (svc.scope == WslUnitScope::User) {
        if (!IsSafeLinuxUserName(svc.linuxUser) || svc.linuxUid < 1000) {
            outError = sysclean::i18n::Text(L"无效的 Linux 用户名或 UID，无法操作 user systemd");
            return false;
        }
        std::string inner = "XDG_RUNTIME_DIR=/run/user/" + std::to_string(svc.linuxUid) +
                            " DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/" + std::to_string(svc.linuxUid) +
                            "/bus systemctl --user " + action + " --now " + qUnit;
        cmd = "su -s /bin/sh " + EscapeShSingleQuotes(WideToUtf8(svc.linuxUser)) +
              " -c " + EscapeShSingleQuotes(inner) + " </dev/null";
    } else {
        cmd = "systemctl " + action + " --now " + qUnit;
    }
    std::atomic<bool> never{false};
    std::string out, err;
    if (!RunWslCommandUtf8(distroName, cmd, out, err, cancelFlag ? *cancelFlag : never, 15000)) {
        outError = Utf8ToWide(err.empty() ? "systemctl 操作失败" : err);
        return false;
    }
    return true;
}

// ---------- WSL Internal Linux Garbage Cleaner ----------

std::vector<WslCleanItem> ScanWslGarbage(
    const std::wstring& distroName,
    uint64_t& outDockerReclaimable,
    const std::atomic<bool>& cancelFlag) {
    outDockerReclaimable = 0;
    uint64_t dockerReclaimable = 0;
    std::vector<WslCleanItem> items;

    const std::string script =
        "for home in /root /home/*; do "
        "  [ -d \"$home\" ] && [ ! -L \"$home\" ] || continue; "
        "  for base in \"$home/.vscode-server/bin\" \"$home/.vscode-server/cli/servers\" \"$home/.cursor-server/bin\" \"$home/.antigravity-server/bin\" \"$home/.cache/JetBrains/RemoteDev/dist\"; do "
        "    if [ -d \"$base\" ] && [ ! -L \"$base\" ]; then "
        "      ls -1dt \"$base\"/* 2>/dev/null | while IFS= read -r d; do "
        "        d=${d%/}; "
        "        [ -d \"$d\" ] && [ ! -L \"$d\" ] && printf '%s\\n' \"$d\"; "
        "      done | tail -n +2 | while IFS= read -r d; do "
        "        sz=$(du -sb \"$d\" 2>/dev/null | cut -f1); "
        "        [ \"${sz:-0}\" -gt 0 ] && printf 'IDE\\t%s\\t%s\\n' \"$sz\" \"$d\"; "
        "      done; "
        "    fi; "
        "  done; "
        "  for cache in \"$home/.cache/pip\" \"$home/.npm/_cacache\" \"$home/.cargo/registry/cache\" \"$home/.cache/go-build\" \"$home/.cache/uv\"; do "
        "    if [ -d \"$cache\" ] && [ ! -L \"$cache\" ]; then "
        "      sz=$(du -sb \"$cache\" 2>/dev/null | cut -f1); "
        "      [ \"${sz:-0}\" -gt 1048576 ] && printf 'DEV\\t%s\\t%s\\n' \"$sz\" \"$cache\"; "
        "    fi; "
        "  done; "
        "done; "
        "if [ -d /var/cache/apt/archives ]; then "
        "  sz=$(find /var/cache/apt/archives -maxdepth 1 -name '*.deb' -printf '%s\\n' 2>/dev/null | awk '{s+=$1} END{print s+0}'); "
        "  [ \"${sz:-0}\" -gt 0 ] && printf 'APT\\t%s\\t/var/cache/apt/archives\\n' \"$sz\"; "
        "fi; "
        "if [ -d /var/log/journal ]; then "
        "  sz=$(du -sb /var/log/journal 2>/dev/null | cut -f1); "
        "  [ \"${sz:-0}\" -gt 52428800 ] && printf 'JOURNAL\\t%s\\t/var/log/journal\\n' \"$((sz - 52428800))\"; "
        "fi; "
        "if [ -d /var/crash ]; then "
        "  sz=$(du -sb /var/crash 2>/dev/null | cut -f1); "
        "  [ \"${sz:-0}\" -gt 0 ] && printf 'LOG\\t%s\\t/var/crash\\n' \"$sz\"; "
        "fi; "
        "sz=$(find /tmp /var/tmp -maxdepth 3 -type f -mtime +1 -printf '%s\\n' 2>/dev/null | awk '{s+=$1} END{print s+0}'); "
        "[ \"${sz:-0}\" -gt 1048576 ] && printf 'TMP\\t%s\\t/tmp\\n' \"$sz\"; "
        "if command -v docker >/dev/null 2>&1; then "
        "  docker system df --format 'DOCKER\\t{{.Type}}\\t{{.Reclaimable}}' 2>/dev/null || true; "
        "fi";

    std::string out, err;
    if (!RunWslCommandUtf8(distroName, script, out, err, cancelFlag, 20000)) {
        return items;
    }

    for (const auto& line : SplitLines(out)) {
        size_t t1 = line.find('\t');
        if (t1 == std::string::npos) continue;
        size_t t2 = line.find('\t', t1 + 1);
        if (t2 == std::string::npos) continue;

        std::string kind = line.substr(0, t1);
        std::string col2 = line.substr(t1 + 1, t2 - t1 - 1);
        std::string col3 = line.substr(t2 + 1);

        if (kind == "IDE") {
            WslCleanItem it;
            it.ruleId = "wsl_old_ide";
            it.category = sysclean::i18n::Text(L"远程 IDE 旧版本残留");
            it.pathOrTarget = Utf8ToWide(col3);
            it.sizeBytes = ParseUint64(col2);
            it.kind = WslCleanKind::RemovePath;
            it.detail = sysclean::i18n::Text(L"非最新活跃版本服务端（保留最新构建）");
            it.selected = true;
            items.push_back(std::move(it));
        } else if (kind == "DEV") {
            WslCleanItem it;
            it.ruleId = "wsl_dev_cache";
            it.category = sysclean::i18n::Text(L"Linux 开发包缓存");
            it.pathOrTarget = Utf8ToWide(col3);
            it.sizeBytes = ParseUint64(col2);
            it.kind = WslCleanKind::RemovePath;
            it.detail = sysclean::i18n::Text(L"pip / npm / cargo / go / uv 下载与编译缓存");
            it.selected = false;
            items.push_back(std::move(it));
        } else if (kind == "APT") {
            WslCleanItem it;
            it.ruleId = "wsl_apt_cache";
            it.category = sysclean::i18n::Text(L"APT 包缓存");
            it.pathOrTarget = L"/var/cache/apt/archives";
            it.sizeBytes = ParseUint64(col2);
            it.kind = WslCleanKind::AptClean;
            it.detail = sysclean::i18n::Text(L"执行 apt-get clean 清理已下载 .deb 安装包");
            it.selected = true;
            items.push_back(std::move(it));
        } else if (kind == "JOURNAL") {
            WslCleanItem it;
            it.ruleId = "wsl_journal";
            it.category = sysclean::i18n::Text(L"Systemd 日志瘦身");
            it.pathOrTarget = L"/var/log/journal";
            it.sizeBytes = ParseUint64(col2);
            it.kind = WslCleanKind::JournalVacuum;
            it.detail = sysclean::i18n::Text(L"保留最近 50MB，清理历史 journald 日志");
            it.selected = true;
            items.push_back(std::move(it));
        } else if (kind == "LOG" || kind == "TMP") {
            WslCleanItem it;
            it.ruleId = (kind == "LOG") ? "wsl_crash" : "wsl_tmp";
            it.category = (kind == "LOG") ? sysclean::i18n::Text(L"Linux 崩溃转储") : sysclean::i18n::Text(L"Linux 临时文件 (/tmp)");
            it.pathOrTarget = Utf8ToWide(col3);
            it.sizeBytes = ParseUint64(col2);
            it.kind = WslCleanKind::RemovePath;
            it.detail = (kind == "LOG") ? sysclean::i18n::Text(L"/var/crash 崩溃报告") : sysclean::i18n::Text(L"超过 1 天的临时文件");
            it.selected = (kind == "LOG");
            items.push_back(std::move(it));
        } else if (kind == "DOCKER") {
            // Parse e.g. "2.34GB (45%)", "1.2TB (10%)", "512B (0%)"
            double val = std::atof(col3.c_str());
            if (col3.find("TB") != std::string::npos) dockerReclaimable += static_cast<uint64_t>(val * 1024.0 * 1024.0 * 1024.0 * 1024.0);
            else if (col3.find("GB") != std::string::npos) dockerReclaimable += static_cast<uint64_t>(val * 1024.0 * 1024.0 * 1024.0);
            else if (col3.find("MB") != std::string::npos) dockerReclaimable += static_cast<uint64_t>(val * 1024.0 * 1024.0);
            else if (col3.find("kB") != std::string::npos || col3.find("KB") != std::string::npos) dockerReclaimable += static_cast<uint64_t>(val * 1024.0);
            else if (col3.find('B') != std::string::npos) dockerReclaimable += static_cast<uint64_t>(val);
        }
    }

    if (dockerReclaimable > 1024 * 1024) {
        WslCleanItem it;
        it.ruleId = "wsl_docker";
        it.category = sysclean::i18n::Text(L"WSL Docker 可回收");
        it.pathOrTarget = L"docker system prune -f";
        it.sizeBytes = dockerReclaimable;
        it.kind = WslCleanKind::DockerPrune;
        it.detail = sysclean::i18n::Text(L"清理悬空镜像、停止容器与构建缓存");
        it.selected = false;
        items.push_back(std::move(it));
    }

    ProtectionPolicy policy;
    std::wstring policyErr;
    if(!policy.Load(policyErr))return {};
    outDockerReclaimable = dockerReclaimable;
    std::erase_if(items,[&](const WslCleanItem& it){
        return it.kind==WslCleanKind::RemovePath && (policy.Blocks(it.pathOrTarget,true,distroName)||
            (it.pathOrTarget==L"/tmp"&&policy.Blocks(L"/var/tmp",true,distroName)));
    });
    std::sort(items.begin(), items.end(), [](const WslCleanItem& a, const WslCleanItem& b) {
        return a.sizeBytes > b.sizeBytes;
    });
    return items;
}

uint64_t CleanWslGarbage(
    const std::wstring& distroName,
    std::vector<WslCleanItem>& items,
    const std::atomic<bool>& cancelFlag,
    std::wstring& outNotes) {
    outNotes.clear();
    ProtectionPolicy policy;
    if(!policy.Load(outNotes))return 0;
    size_t completed=0;
    uint64_t freed = 0;

    for (auto& it : items) {
        if (cancelFlag.load()) break;
        if (!it.selected || it.cleaned) continue;

        std::string cmd;
        if (it.kind == WslCleanKind::AptClean) {
            cmd = "apt-get clean";
        } else if (it.kind == WslCleanKind::JournalVacuum) {
            cmd = "journalctl --vacuum-size=50M";
        } else if (it.kind == WslCleanKind::DockerPrune) {
            cmd = "docker system prune -f";
        } else {
            if(policy.Blocks(it.pathOrTarget,true,distroName)||
               (it.pathOrTarget==L"/tmp"&&policy.Blocks(L"/var/tmp",true,distroName))){
                outNotes+=sysclean::i18n::Text(L"白名单已保护 ")+it.pathOrTarget+L" ";
                continue;
            }
            std::string p = WideToUtf8(it.pathOrTarget);
            while (p.size() > 1 && p.back() == '/') p.pop_back();
            if (!IsAllowedWslCleanPath(p)) {
                continue; // Safety guard!
            }
            if (p == "/tmp") {
                cmd = "[ ! -L /var ] || exit 1; "
                      "find /tmp /var/tmp -maxdepth 3 -type f -mtime +1 -delete";
            } else {
                // Pin the verified parent as cwd. Never resolve the ancestor chain again during removal.
                cmd = "target=" + EscapeShSingleQuotes(p) + "; "
                      "cur=''; IFS='/'; set -f; "
                      "for seg in ${target#/}; do "
                      "  case \"$seg\" in ''|.|..) exit 1 ;; esac; "
                      "  cur=\"$cur/$seg\"; "
                      "  [ ! -L \"$cur\" ] || exit 1; "
                      "done; unset IFS; "
                      "[ -d \"$target\" ] || exit 1; ";
                if (p == "/var/crash") {
                    cmd += "cd -P \"$target\" || exit 1; "
                           "[ \"$PWD\" = \"$target\" ] || exit 1; "
                           "find . -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +";
                } else {
                    cmd += "parent=${target%/*}; leaf=${target##*/}; "
                           "cd -P \"$parent\" || exit 1; "
                           "[ \"$PWD\" = \"$parent\" ] || exit 1; "
                           "[ ! -L \"./$leaf\" ] || exit 1; "
                           "[ -d \"./$leaf\" ] || exit 1; "
                           "rm -rf -- \"./$leaf\"";
                }
            }
        }

        std::string out, err;
        if (RunWslCommandUtf8(distroName, cmd, out, err, cancelFlag, 60000)) {
            ++completed;freed += it.sizeBytes;
            it.cleaned = true;
            it.selected = false;
        }
    }
    for(const auto& it:items)if(it.selected&&!it.cleaned)outNotes+=sysclean::i18n::Text(L"未处理 ")+it.pathOrTarget+L" ";
    RecordOperation(L"WSL 清理",distroName,cancelFlag?L"取消":(outNotes.empty()?L"完成":L"部分完成"),completed,freed,0,outNotes);
    return freed;
}

// ---------- Native VirtDisk.dll .vhdx Compaction (GUI-only) ----------

WslCompactResult CompactWslVhdx(
    const WslDistroInfo& distro,
    const std::atomic<bool>& cancelFlag,
    std::function<void(const std::wstring& status)> onStatus) {
    WslCompactResult res;
    if (distro.version != 2) {
        res.message = sysclean::i18n::Text(L"仅 WSL2 虚拟磁盘支持 VHDX 压缩");
        return res;
    }
    if (distro.vhdxPath.empty() || !PathExistsRaw(distro.vhdxPath)) {
        res.message = sysclean::i18n::Text(L"未找到虚拟磁盘文件: ") + distro.vhdxPath;
        return res;
    }
    DWORD vhdxAttrs = GetFileAttributesW(ToLongPath(distro.vhdxPath).c_str());
    if (vhdxAttrs == INVALID_FILE_ATTRIBUTES || (vhdxAttrs & FILE_ATTRIBUTE_DIRECTORY) || IsReparsePoint(vhdxAttrs)) {
        res.message = sysclean::i18n::Text(L"虚拟磁盘路径不可压缩或包含重解析点: ") + distro.vhdxPath;
        return res;
    }

    WIN32_FILE_ATTRIBUTE_DATA fadBefore = {};
    if (GetFileAttributesExW(ToLongPath(distro.vhdxPath).c_str(), GetFileExInfoStandard, &fadBefore)) {
        res.beforeBytes = CombineFileSize(fadBefore.nFileSizeHigh, fadBefore.nFileSizeLow);
    }

    if (onStatus) onStatus(sysclean::i18n::Text(L"正在执行 Linux fstrim 回收空闲块..."));
    std::string out, err;
    RunWslCommandUtf8(distro.name, "sync; fstrim / 2>/dev/null || true", out, err, cancelFlag, 30000);
    if (cancelFlag.load()) { res.message = sysclean::i18n::Text(L"操作已取消"); return res; }

    if (onStatus) onStatus(sysclean::i18n::Text(L"正在安全关闭 WSL 虚拟机以释放 ext4.vhdx..."));
    std::wstring wslExe = ResolveSystemBinaryPath(L"wsl.exe");
    if (wslExe.empty() || !RunProcessCaptureUtf8(wslExe, L"\"" + wslExe + L"\" --shutdown", out, err, cancelFlag, 20000)) {
        if (cancelFlag.load()) { res.message = sysclean::i18n::Text(L"操作已取消"); return res; }
        res.message = sysclean::i18n::Text(L"关闭 WSL 虚拟机失败，已中止压缩以防虚拟磁盘损坏");
        return res;
    }
    for (int i = 0; i < 18; ++i) {
        if (cancelFlag.load()) { res.message = sysclean::i18n::Text(L"操作已取消"); return res; }
        Sleep(100);
    }

    if (onStatus) onStatus(sysclean::i18n::Text(L"正在调用原生 VirtDisk.dll CompactVirtualDisk 物理压缩..."));
    VIRTUAL_STORAGE_TYPE vst = {VIRTUAL_STORAGE_TYPE_DEVICE_VHDX, kVendorMicrosoft};
    OPEN_VIRTUAL_DISK_PARAMETERS openParams = {};
    openParams.Version = OPEN_VIRTUAL_DISK_VERSION_1;
    openParams.Version1.RWDepth = 1; // OPEN_VIRTUAL_DISK_RW_DEPTH_DEFAULT

    HANDLE hVhd = INVALID_HANDLE_VALUE;
    std::wstring vhdxOpenPath = ToLongPath(distro.vhdxPath);
    DWORD rc = OpenVirtualDisk(&vst, vhdxOpenPath.c_str(), VIRTUAL_DISK_ACCESS_METAOPS,
                               OPEN_VIRTUAL_DISK_FLAG_NONE, &openParams, &hVhd);
    if (rc != ERROR_SUCCESS || hVhd == INVALID_HANDLE_VALUE) {
        res.message = sysclean::i18n::Text(L"打开 ext4.vhdx 失败（请确认已关闭所有 WSL 终端），错误码 ") + std::to_wstring(rc);
        return res;
    }

    rc = CompactVirtualDisk(hVhd, COMPACT_VIRTUAL_DISK_FLAG_NONE, nullptr, nullptr);
    CloseHandle(hVhd);

    if (rc != ERROR_SUCCESS) {
        res.message = sysclean::i18n::Text(L"CompactVirtualDisk 压缩失败，错误码 ") + std::to_wstring(rc);
        return res;
    }

    WIN32_FILE_ATTRIBUTE_DATA fadAfter = {};
    if (GetFileAttributesExW(ToLongPath(distro.vhdxPath).c_str(), GetFileExInfoStandard, &fadAfter)) {
        res.afterBytes = CombineFileSize(fadAfter.nFileSizeHigh, fadAfter.nFileSizeLow);
    }
    res.reclaimedBytes = res.beforeBytes > res.afterBytes ? (res.beforeBytes - res.afterBytes) : 0;
    res.success = true;
    res.message = sysclean::i18n::Text(L"压缩完成：") + FormatBytes(res.beforeBytes) + L" → " + FormatBytes(res.afterBytes) +
                  sysclean::i18n::Text(L"（实省 ") + FormatBytes(res.reclaimedBytes) + L"）";
    return res;
}

// ---------- WSL Space Snapshot (du -B1 -x --max-depth=6 / + large files) ----------

SpaceSnapshot CaptureWslSpaceSnapshot(
    const std::wstring& distroName,
    const SnapshotOptions& opts,
    std::atomic<bool>& cancelFlag,
    SpaceProgressCallback onProgress) {
    SpaceSnapshot snap;
    snap.rootPath = L"WSL://" + distroName + L"/";
    snap.timestampUnix = NowUnixSeconds();
    snap.largeFileThresholdBytes = opts.largeFileThresholdBytes;

    if (onProgress) {
        onProgress({0, 0, 0, sysclean::i18n::Text(L"正在扫描 WSL (") + distroName + sysclean::i18n::Text(L") 根分区...")});
    }

    const uint64_t mb = std::max<uint64_t>(1, opts.largeFileThresholdBytes / (1024 * 1024));
    const std::string script =
        "du -B1 -x --max-depth=6 / 2>/dev/null; "
        "echo '===LARGE==='; "
        "find / -xdev -maxdepth 7 -type f -size +" + std::to_string(mb) + "M -printf '%s\\t%p\\n' 2>/dev/null";

    std::string out, err;
    if (!RunWslCommandUtf8(distroName, script, out, err, cancelFlag, 45000) && out.empty()) {
        SnapNode root;
        std::string rn = WideToUtf8(snap.rootPath);
        root.nameOffset = 0;
        root.nameLen = static_cast<uint32_t>(rn.size());
        snap.stringPool = rn;
        snap.nodes.push_back(root);
        return snap;
    }

    auto appendStr = [&](const std::string& s) -> uint32_t {
        uint32_t off = static_cast<uint32_t>(snap.stringPool.size());
        snap.stringPool.append(s);
        return off;
    };

    // Root node 0
    std::string rootName = WideToUtf8(snap.rootPath);
    SnapNode rootNode;
    rootNode.nameOffset = appendStr(rootName);
    rootNode.nameLen = static_cast<uint32_t>(rootName.size());
    snap.nodes.push_back(rootNode);

    std::unordered_map<std::string, uint32_t> pathToIdx;
    pathToIdx["/"] = 0;

    std::function<uint32_t(const std::string&)> ensureDir = [&](const std::string& linuxPath) -> uint32_t {
        auto it = pathToIdx.find(linuxPath);
        if (it != pathToIdx.end()) return it->second;
        if (linuxPath.empty() || linuxPath == "/") return 0;

        std::string p = linuxPath;
        while (p.size() > 1 && p.back() == '/') p.pop_back();
        auto it2 = pathToIdx.find(p);
        if (it2 != pathToIdx.end()) return it2->second;

        size_t slash = p.rfind('/');
        std::string parentPath = (slash == 0 || slash == std::string::npos) ? "/" : p.substr(0, slash);
        std::string leaf = (slash == std::string::npos) ? p : p.substr(slash + 1);

        uint32_t parentIdx = ensureDir(parentPath);
        SnapNode n;
        n.nameOffset = appendStr(leaf);
        n.nameLen = static_cast<uint32_t>(leaf.size());
        n.parentIdx = parentIdx;
        uint32_t idx = static_cast<uint32_t>(snap.nodes.size());
        snap.nodes.push_back(n);

        // Link as child of parent
        uint32_t head = snap.nodes[parentIdx].firstChildIdx;
        snap.nodes[idx].nextSiblingIdx = head;
        snap.nodes[parentIdx].firstChildIdx = idx;

        pathToIdx[p] = idx;
        return idx;
    };

    // Collect raw du bytes and large files
    std::unordered_map<uint32_t, uint64_t> duReported;
    bool inLarge = false;
    uint64_t dirCount = 0;
    uint64_t largeCount = 0;

    for (const auto& line : SplitLines(out)) {
        if (line == "===LARGE===") { inLarge = true; continue; }
        size_t tab = line.find('\t');
        if (tab == std::string::npos) continue;
        uint64_t sz = ParseUint64(line.substr(0, tab));
        std::string lpath = line.substr(tab + 1);
        if (lpath.empty() || lpath[0] != '/') continue;

        if (!inLarge) {
            uint32_t idx = ensureDir(lpath);
            duReported[idx] = sz;
            ++dirCount;
        } else {
            size_t slash = lpath.rfind('/');
            std::string parentPath = (slash == 0 || slash == std::string::npos) ? "/" : lpath.substr(0, slash);
            std::string leaf = (slash == std::string::npos) ? lpath : lpath.substr(slash + 1);
            uint32_t parentIdx = ensureDir(parentPath);
            SnapNode fn;
            fn.nameOffset = appendStr(leaf);
            fn.nameLen = static_cast<uint32_t>(leaf.size());
            fn.parentIdx = parentIdx;
            fn.flags = 1u;
            fn.totalBytes = sz;
            fn.totalFiles = 1u;
            uint32_t fidx = static_cast<uint32_t>(snap.nodes.size());
            snap.nodes.push_back(fn);
            snap.nodes[fidx].nextSiblingIdx = snap.nodes[parentIdx].firstChildIdx;
            snap.nodes[parentIdx].firstChildIdx = fidx;
            ++largeCount;
        }
    }

    // Bottom-up reconciliation so smallFilesBytes = max(0, duReported - sumChildren)
    for (size_t idx = snap.nodes.size(); idx-- > 0;) {
        if (snap.nodes[idx].IsFile()) continue;
        uint64_t childSum = 0;
        uint32_t childFiles = 0;
        for (uint32_t c = snap.nodes[idx].firstChildIdx; c != kInvalidNode; c = snap.nodes[c].nextSiblingIdx) {
            childSum += snap.nodes[c].totalBytes;
            childFiles += snap.nodes[c].totalFiles;
        }
        uint64_t duVal = 0;
        auto it = duReported.find(static_cast<uint32_t>(idx));
        if (it != duReported.end()) duVal = it->second;
        if (duVal > childSum) {
            snap.nodes[idx].smallFilesBytes = duVal - childSum;
            snap.nodes[idx].totalBytes = duVal;
        } else {
            snap.nodes[idx].smallFilesBytes = 0;
            snap.nodes[idx].totalBytes = childSum;
        }
        snap.nodes[idx].totalFiles = childFiles + (snap.nodes[idx].smallFilesBytes > 0 ? 1u : 0u);
    }

    if (onProgress) {
        onProgress({dirCount, largeCount, snap.nodes[0].totalBytes, sysclean::i18n::Text(L"WSL 快照扫描完成")});
    }
    return snap;
}

WslInfoReport GatherWslInfoReport(const std::wstring& preferredDistro, std::atomic<bool>& cancelFlag) {
    WslInfoReport rep;
    rep.distros = ListWslDistros(true);
    rep.globalConfig = LoadGlobalWslConfig();

    std::wstring target = preferredDistro;
    if (target.empty() && !rep.distros.empty()) {
        target = rep.distros[0].name;
    }
    auto match = std::find_if(rep.distros.begin(), rep.distros.end(), [&](const auto& distro) {
        return EqualsI(distro.name, target);
    });
    if (match != rep.distros.end() && IsSafeWslDistroName(match->name)) {
        target = match->name;
        rep.scannedDistro = target;
        rep.distroConf = LoadDistroWslConf(target, cancelFlag);
        rep.services = ListWslStartupServices(target, rep.extraBootEntries, cancelFlag);
        rep.cleanItems = ScanWslGarbage(target, rep.dockerReclaimableBytes, cancelFlag);
    }
    return rep;
}

std::string WslInfoReportToJson(const WslInfoReport& report) {
    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"scannedDistro\": \"" << JsonEscape(WideToUtf8(report.scannedDistro)) << "\",\n";
    oss << "  \"distros\": [\n";
    for (size_t i = 0; i < report.distros.size(); ++i) {
        const auto& d = report.distros[i];
        oss << "    { \"name\": \"" << JsonEscape(WideToUtf8(d.name))
            << "\", \"version\": " << d.version
            << ", \"isRunning\": " << (d.isRunning ? "true" : "false")
            << ", \"vhdxPath\": \"" << JsonEscape(WideToUtf8(d.vhdxPath))
            << "\", \"vhdxBytes\": " << d.vhdxBytes
            << ", \"linuxUsedBytes\": " << d.linuxUsedBytes
            << ", \"reclaimableVhdxBytes\": " << d.reclaimableVhdxBytes << " }"
            << (i + 1 < report.distros.size() ? "," : "") << "\n";
    }
    oss << "  ],\n";
    oss << "  \"wslConfigPath\": \"" << JsonEscape(WideToUtf8(report.globalConfig.filePath)) << "\",\n";
    oss << "  \"systemdEnabled\": " << (report.distroConf.bootSystemd ? "true" : "false") << ",\n";
    oss << "  \"appendWindowsPath\": " << (report.distroConf.appendWindowsPath ? "true" : "false") << ",\n";
    oss << "  \"serviceCount\": " << report.services.size() << ",\n";
    size_t customCnt = 0;
    for (const auto& s : report.services) if (s.isUserCustom) ++customCnt;
    oss << "  \"customServiceCount\": " << customCnt << ",\n";
    oss << "  \"systemDefaultServiceCount\": " << (report.services.size() - customCnt) << ",\n";
    oss << "  \"extraBootCount\": " << report.extraBootEntries.size() << ",\n";
    oss << "  \"customServices\": [\n";
    bool firstCustom = true;
    for (const auto& s : report.services) {
        if (!s.isUserCustom) continue;
        if (!firstCustom) oss << ",\n";
        firstCustom = false;
        oss << "    { \"unitName\": \"" << JsonEscape(WideToUtf8(s.unitName))
            << "\", \"scope\": \"" << (s.scope == WslUnitScope::User ? "user" : "system")
            << "\", \"isUserCustom\": true"
            << ", \"linuxUser\": \"" << JsonEscape(WideToUtf8(s.linuxUser))
            << "\", \"enableState\": \"" << JsonEscape(WideToUtf8(s.enableState))
            << "\", \"isEnabled\": " << (s.isEnabled ? "true" : "false")
            << ", \"isRunning\": " << (s.isRunning ? "true" : "false")
            << ", \"unitFilePath\": \"" << JsonEscape(WideToUtf8(s.unitFilePath))
            << "\", \"description\": \"" << JsonEscape(WideToUtf8(s.description))
            << "\", \"execStart\": \"" << JsonEscape(WideToUtf8(s.execStart)) << "\" }";
    }
    oss << "\n  ],\n";
    oss << "  \"cleanItemCount\": " << report.cleanItems.size() << ",\n";
    uint64_t cleanSum = 0;
    for (const auto& c : report.cleanItems) cleanSum += c.sizeBytes;
    oss << "  \"cleanableBytes\": " << cleanSum << "\n";
    oss << "}\n";
    return oss.str();
}

} // namespace sysclean
