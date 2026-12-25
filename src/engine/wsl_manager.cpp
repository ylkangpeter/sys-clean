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

bool IsSafeUnitName(const std::wstring& unit) {
    if (unit.empty() || unit.size() > 128) return false;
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
    const std::wstring& cmdLine,
    std::string& outStdout,
    std::string& outStderr,
    const std::atomic<bool>& cancelFlag,
    uint32_t timeoutMs,
    const std::string& stdinData = {}) {
    outStdout.clear();
    outStderr.clear();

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
        if (CreatePipe(&hInR, &hInW, &sa, 0)) {
            SetHandleInformation(hInW, HANDLE_FLAG_INHERIT, 0);
            hChildIn = hInR;
        }
    } else {
        hChildIn = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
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
    BOOL started = CreateProcessW(nullptr, mutCmd.data(), nullptr, nullptr, TRUE,
                                  CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(hOutW);
    CloseHandle(hErrW);
    if (hChildIn && hChildIn != INVALID_HANDLE_VALUE) CloseHandle(hChildIn);

    if (!started) {
        if (hInW) CloseHandle(hInW);
        CloseHandle(hOutR);
        CloseHandle(hErrR);
        return false;
    }

    // Feed script via stdin pipe (avoiding Win32/POSIX quoting bugs completely)
    if (hInW) {
        std::string payload = stdinData;
        if (payload.empty() || payload.back() != '\n') payload.push_back('\n');
        const char* p = payload.data();
        size_t rem = payload.size();
        while (rem > 0) {
            DWORD chunk = static_cast<DWORD>(std::min<size_t>(rem, 16384));
            DWORD written = 0;
            if (!WriteFile(hInW, p, chunk, &written, nullptr) || written == 0) break;
            p += written;
            rem -= written;
        }
        CloseHandle(hInW);
    }

    ULONGLONG deadline = GetTickCount64() + timeoutMs;
    char buf[8192];
    bool outOpen = true;
    bool errOpen = true;

    while (outOpen || errOpen) {
        if (cancelFlag.load(std::memory_order_relaxed) || GetTickCount64() >= deadline) {
            TerminateProcess(pi.hProcess, 1);
            break;
        }
        bool didRead = false;
        DWORD avail = 0;
        if (outOpen && PeekNamedPipe(hOutR, nullptr, 0, nullptr, &avail, nullptr)) {
            if (avail > 0) {
                DWORD n = 0;
                if (ReadFile(hOutR, buf, std::min<DWORD>(avail, sizeof(buf)), &n, nullptr) && n > 0) {
                    outStdout.append(buf, n);
                    didRead = true;
                }
            }
        } else {
            outOpen = false;
        }
        if (errOpen && PeekNamedPipe(hErrR, nullptr, 0, nullptr, &avail, nullptr)) {
            if (avail > 0) {
                DWORD n = 0;
                if (ReadFile(hErrR, buf, std::min<DWORD>(avail, sizeof(buf)), &n, nullptr) && n > 0) {
                    outStderr.append(buf, n);
                    didRead = true;
                }
            }
        } else {
            errOpen = false;
        }
        if (!didRead) {
            DWORD wait = WaitForSingleObject(pi.hProcess, 25);
            if (wait == WAIT_OBJECT_0) {
                // Drain remaining bytes
                DWORD n = 0;
                while (outOpen && ReadFile(hOutR, buf, sizeof(buf), &n, nullptr) && n > 0) outStdout.append(buf, n);
                while (errOpen && ReadFile(hErrR, buf, sizeof(buf), &n, nullptr) && n > 0) outStderr.append(buf, n);
                break;
            }
        }
    }

    DWORD exitCode = 1;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(hOutR);
    CloseHandle(hErrR);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return exitCode == 0;
}

std::string StripUtf16Nulls(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    for (char c : raw) {
        if (c != '\0') out.push_back(c);
    }
    return out;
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
    for (auto& sec : sections) {
        if (!EqualsI(sec.name, section)) continue;
        for (auto& line : sec.rawLines) {
            std::wstring t = Trim(line);
            if (t.empty() || t.front() == L'#' || t.front() == L';') continue;
            size_t eq = t.find(L'=');
            if (eq == std::wstring::npos) continue;
            std::wstring k = Trim(t.substr(0, eq));
            if (EqualsI(k, key)) {
                line = key + L"=" + value;
                return;
            }
        }
        sec.rawLines.push_back(key + L"=" + value);
        return;
    }
    IniSection newSec;
    newSec.name = section;
    newSec.rawLines.push_back(key + L"=" + value);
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
    // wsl.exe does not strip double quotes around the distro name (WSL_E_DISTRO_NOT_FOUND),
    // so pass it bare and reject names that would need quoting.
    if (distroName.empty() || distroName.find_first_of(L" \t\"") != std::wstring::npos) {
        outStderr = "unsupported distro name";
        return false;
    }
    std::wstring cmd = L"wsl.exe -d " + distroName + L" -u root -- sh -s";
    return RunProcessCaptureUtf8(cmd, outStdout, outStderr, cancelFlag, timeoutMs, lfScript);
}

std::vector<WslDistroInfo> ListWslDistros(bool probeLinuxDf) {
    std::vector<WslDistroInfo> list;
    const std::wstring baseKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Lxss";
    std::wstring defaultGuid;
    ReadRegString(HKEY_CURRENT_USER, baseKey, L"DefaultDistribution", 0, defaultGuid);

    std::unordered_set<std::wstring> runningSet;
    {
        std::atomic<bool> never{false};
        std::string out, err;
        if (RunProcessCaptureUtf8(L"wsl.exe --list --running --quiet", out, err, never, 5000)) {
            for (const auto& line : SplitLines(StripUtf16Nulls(out))) {
                std::wstring w = ToLowerTrim(Utf8ToWide(line));
                if (!w.empty()) runningSet.insert(w);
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
            if (RunWslCommandUtf8(d.name, "df -B1 / | tail -n 1", out, err, never, 8000)) {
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

    if (PathExistsRaw(cfg.filePath)) {
        CopyFileW(cfg.filePath.c_str(), (cfg.filePath + L".bak").c_str(), FALSE);
    }

    std::string serialized = doc.Serialize(true);
    HANDLE hFile = CreateFileW(cfg.filePath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        outError = L"无法写入 " + cfg.filePath;
        return false;
    }
    DWORD written = 0;
    BOOL ok = WriteFile(hFile, serialized.data(), static_cast<DWORD>(serialized.size()), &written, nullptr);
    CloseHandle(hFile);
    if (!ok) outError = L"写入 .wslconfig 失败";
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
        outError = L"保存 /etc/wsl.conf 失败: " + Utf8ToWide(err);
        return false;
    }
    return true;
}

// ---------- WSL Startup Services (systemd) ----------

std::vector<WslServiceInfo> ListWslStartupServices(
    const std::wstring& distroName,
    std::vector<std::wstring>& outExtraBoot,
    const std::atomic<bool>& cancelFlag) {
    std::vector<WslServiceInfo> list;
    outExtraBoot.clear();

    const std::string script =
        "systemctl list-unit-files --type=service --no-pager --no-legend 2>/dev/null; "
        "echo '===RUNNING==='; "
        "systemctl list-units --type=service --state=running --no-pager --no-legend 2>/dev/null; "
        "echo '===BLAME==='; "
        "systemd-analyze blame --no-pager 2>/dev/null; "
        "echo '===BOOT==='; "
        "grep -v '^#' /etc/rc.local 2>/dev/null | sed '/^$/d' || true; "
        "crontab -l 2>/dev/null | grep '@reboot' || true";

    std::string out, err;
    if (!RunWslCommandUtf8(distroName, script, out, err, cancelFlag, 15000)) {
        return list;
    }

    int section = 0; // 0=unit-files, 1=running, 2=blame, 3=boot
    std::unordered_map<std::wstring, WslServiceInfo> map;
    for (const auto& rawLine : SplitLines(out)) {
        if (rawLine == "===RUNNING===") { section = 1; continue; }
        if (rawLine == "===BLAME===") { section = 2; continue; }
        if (rawLine == "===BOOT===") { section = 3; continue; }
        if (rawLine.empty()) continue;

        if (section == 0) {
            std::istringstream iss(rawLine);
            std::string unit, state;
            if (!(iss >> unit >> state)) continue;
            if (unit.find('@') != std::string::npos) continue; // skip template units
            if (state != "enabled" && state != "disabled" && state != "enabled-runtime") continue;
            std::wstring wUnit = Utf8ToWide(unit);
            WslServiceInfo info;
            info.unitName = wUnit;
            info.enableState = Utf8ToWide(state);
            info.isEnabled = (state == "enabled" || state == "enabled-runtime");
            info.recommendedDisable = IsRecommendedDisableService(wUnit);
            info.description = info.recommendedDisable ? L"WSL 中通常无需启用，可安全禁用以加快启动" : L"系统或开发后台服务";
            map[wUnit] = std::move(info);
        } else if (section == 1) {
            std::istringstream iss(rawLine);
            std::string unit;
            if (iss >> unit) {
                if (unit == "●" || unit == "*") iss >> unit;
                std::wstring wUnit = Utf8ToWide(unit);
                auto it = map.find(wUnit);
                if (it != map.end()) it->second.isRunning = true;
            }
        } else if (section == 2) {
            // Find last space token as unit name, preceding part is duration
            size_t sp = rawLine.rfind(' ');
            if (sp == std::string::npos || sp + 1 >= rawLine.size()) continue;
            std::string unit = rawLine.substr(sp + 1);
            std::string durStr = rawLine.substr(0, sp);
            std::wstring wUnit = Utf8ToWide(unit);
            auto it = map.find(wUnit);
            if (it != map.end()) {
                it->second.bootMillis = ParseSystemdDurationMs(durStr);
            }
        } else if (section == 3) {
            outExtraBoot.push_back(Utf8ToWide(rawLine));
        }
    }

    for (auto& kv : map) list.push_back(std::move(kv.second));
    std::sort(list.begin(), list.end(), [](const WslServiceInfo& a, const WslServiceInfo& b) {
        if (a.recommendedDisable != b.recommendedDisable) return a.recommendedDisable;
        if (a.isEnabled != b.isEnabled) return a.isEnabled;
        return a.bootMillis > b.bootMillis;
    });
    return list;
}

bool SetWslServiceEnabled(const std::wstring& distroName, const std::wstring& unitName, bool enable, std::wstring& outError) {
    outError.clear();
    if (!IsSafeUnitName(unitName)) {
        outError = L"无效的 systemd 服务名";
        return false;
    }
    std::string cmd = std::string("systemctl ") + (enable ? "enable" : "disable") +
                      " --now " + EscapeShSingleQuotes(WideToUtf8(unitName));
    std::atomic<bool> never{false};
    std::string out, err;
    if (!RunWslCommandUtf8(distroName, cmd, out, err, never, 15000)) {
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
    std::vector<WslCleanItem> items;

    const std::string script =
        "for home in /root /home/*; do "
        "  [ -d \"$home\" ] || continue; "
        "  for base in \"$home/.vscode-server/bin\" \"$home/.vscode-server/cli/servers\" \"$home/.cursor-server/bin\" \"$home/.antigravity-server/bin\" \"$home/.cache/JetBrains/RemoteDev/dist\"; do "
        "    if [ -d \"$base\" ]; then "
        "      ls -1dt \"$base\"/*/ 2>/dev/null | tail -n +2 | while read -r d; do "
        "        sz=$(du -sb \"$d\" 2>/dev/null | cut -f1); "
        "        [ \"${sz:-0}\" -gt 0 ] && printf 'IDE\\t%s\\t%s\\n' \"$sz\" \"$d\"; "
        "      done; "
        "    fi; "
        "  done; "
        "  for cache in \"$home/.cache/pip\" \"$home/.npm/_cacache\" \"$home/.cargo/registry/cache\" \"$home/.cache/go-build\" \"$home/.cache/uv\"; do "
        "    if [ -d \"$cache\" ]; then "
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
            it.category = L"远程 IDE 旧版本残留";
            it.pathOrTarget = Utf8ToWide(col3);
            it.sizeBytes = ParseUint64(col2);
            it.kind = WslCleanKind::RemovePath;
            it.detail = L"非最新活跃版本服务端（保留最新构建）";
            it.selected = true;
            items.push_back(std::move(it));
        } else if (kind == "DEV") {
            WslCleanItem it;
            it.ruleId = "wsl_dev_cache";
            it.category = L"Linux 开发包缓存";
            it.pathOrTarget = Utf8ToWide(col3);
            it.sizeBytes = ParseUint64(col2);
            it.kind = WslCleanKind::RemovePath;
            it.detail = L"pip / npm / cargo / go / uv 下载与编译缓存";
            it.selected = false;
            items.push_back(std::move(it));
        } else if (kind == "APT") {
            WslCleanItem it;
            it.ruleId = "wsl_apt_cache";
            it.category = L"APT 包缓存";
            it.pathOrTarget = L"/var/cache/apt/archives";
            it.sizeBytes = ParseUint64(col2);
            it.kind = WslCleanKind::AptClean;
            it.detail = L"执行 apt-get clean 清理已下载 .deb 安装包";
            it.selected = true;
            items.push_back(std::move(it));
        } else if (kind == "JOURNAL") {
            WslCleanItem it;
            it.ruleId = "wsl_journal";
            it.category = L"Systemd 日志瘦身";
            it.pathOrTarget = L"/var/log/journal";
            it.sizeBytes = ParseUint64(col2);
            it.kind = WslCleanKind::JournalVacuum;
            it.detail = L"保留最近 50MB，清理历史 journald 日志";
            it.selected = true;
            items.push_back(std::move(it));
        } else if (kind == "LOG" || kind == "TMP") {
            WslCleanItem it;
            it.ruleId = (kind == "LOG") ? "wsl_crash" : "wsl_tmp";
            it.category = (kind == "LOG") ? L"Linux 崩溃转储" : L"Linux 临时文件 (/tmp)";
            it.pathOrTarget = Utf8ToWide(col3);
            it.sizeBytes = ParseUint64(col2);
            it.kind = WslCleanKind::RemovePath;
            it.detail = (kind == "LOG") ? L"/var/crash 崩溃报告" : L"超过 1 天的临时文件";
            it.selected = (kind == "LOG");
            items.push_back(std::move(it));
        } else if (kind == "DOCKER") {
            // Rough parse e.g. "2.34GB (45%)"
            double val = std::atof(col3.c_str());
            if (col3.find("GB") != std::string::npos) outDockerReclaimable += static_cast<uint64_t>(val * 1024 * 1024 * 1024);
            else if (col3.find("MB") != std::string::npos) outDockerReclaimable += static_cast<uint64_t>(val * 1024 * 1024);
            else if (col3.find("kB") != std::string::npos || col3.find("KB") != std::string::npos) outDockerReclaimable += static_cast<uint64_t>(val * 1024);
        }
    }

    if (outDockerReclaimable > 1024 * 1024) {
        WslCleanItem it;
        it.ruleId = "wsl_docker";
        it.category = L"WSL Docker 可回收";
        it.pathOrTarget = L"docker system prune -f";
        it.sizeBytes = outDockerReclaimable;
        it.kind = WslCleanKind::DockerPrune;
        it.detail = L"清理悬空镜像、停止容器与构建缓存";
        it.selected = false;
        items.push_back(std::move(it));
    }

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
            std::string p = WideToUtf8(it.pathOrTarget);
            if (p.empty() || p[0] != '/' || p == "/" || p == "/home" || p == "/root") {
                continue; // Safety guard!
            }
            if (p == "/tmp") {
                cmd = "find /tmp /var/tmp -maxdepth 3 -type f -mtime +1 -delete 2>/dev/null || true";
            } else {
                cmd = "rm -rf -- " + EscapeShSingleQuotes(p);
            }
        }

        std::string out, err;
        if (RunWslCommandUtf8(distroName, cmd, out, err, cancelFlag, 60000)) {
            freed += it.sizeBytes;
            it.cleaned = true;
            it.selected = false;
        }
    }
    return freed;
}

// ---------- Native VirtDisk.dll .vhdx Compaction (GUI-only) ----------

WslCompactResult CompactWslVhdx(
    const WslDistroInfo& distro,
    const std::atomic<bool>& cancelFlag,
    std::function<void(const std::wstring& status)> onStatus) {
    WslCompactResult res;
    if (distro.vhdxPath.empty() || !PathExistsRaw(distro.vhdxPath)) {
        res.message = L"未找到虚拟磁盘文件: " + distro.vhdxPath;
        return res;
    }

    WIN32_FILE_ATTRIBUTE_DATA fadBefore = {};
    if (GetFileAttributesExW(ToLongPath(distro.vhdxPath).c_str(), GetFileExInfoStandard, &fadBefore)) {
        res.beforeBytes = CombineFileSize(fadBefore.nFileSizeHigh, fadBefore.nFileSizeLow);
    }

    if (onStatus) onStatus(L"正在执行 Linux fstrim 回收空闲块...");
    std::string out, err;
    RunWslCommandUtf8(distro.name, "sync; fstrim / 2>/dev/null || true", out, err, cancelFlag, 30000);
    if (cancelFlag.load()) { res.message = L"操作已取消"; return res; }

    if (onStatus) onStatus(L"正在安全关闭 WSL 虚拟机以释放 ext4.vhdx...");
    RunProcessCaptureUtf8(L"wsl.exe --shutdown", out, err, cancelFlag, 20000);
    Sleep(1800);

    if (onStatus) onStatus(L"正在调用原生 VirtDisk.dll CompactVirtualDisk 物理压缩...");
    VIRTUAL_STORAGE_TYPE vst = {VIRTUAL_STORAGE_TYPE_DEVICE_VHDX, kVendorMicrosoft};
    OPEN_VIRTUAL_DISK_PARAMETERS openParams = {};
    openParams.Version = OPEN_VIRTUAL_DISK_VERSION_1;
    openParams.Version1.RWDepth = 1; // OPEN_VIRTUAL_DISK_RW_DEPTH_DEFAULT

    HANDLE hVhd = INVALID_HANDLE_VALUE;
    DWORD rc = OpenVirtualDisk(&vst, distro.vhdxPath.c_str(), VIRTUAL_DISK_ACCESS_METAOPS,
                               OPEN_VIRTUAL_DISK_FLAG_NONE, &openParams, &hVhd);
    if (rc != ERROR_SUCCESS || hVhd == INVALID_HANDLE_VALUE) {
        res.message = L"打开 ext4.vhdx 失败（请确认已关闭所有 WSL 终端），错误码 " + std::to_wstring(rc);
        return res;
    }

    rc = CompactVirtualDisk(hVhd, COMPACT_VIRTUAL_DISK_FLAG_NONE, nullptr, nullptr);
    CloseHandle(hVhd);

    if (rc != ERROR_SUCCESS) {
        res.message = L"CompactVirtualDisk 压缩失败，错误码 " + std::to_wstring(rc);
        return res;
    }

    WIN32_FILE_ATTRIBUTE_DATA fadAfter = {};
    if (GetFileAttributesExW(ToLongPath(distro.vhdxPath).c_str(), GetFileExInfoStandard, &fadAfter)) {
        res.afterBytes = CombineFileSize(fadAfter.nFileSizeHigh, fadAfter.nFileSizeLow);
    }
    res.reclaimedBytes = res.beforeBytes > res.afterBytes ? (res.beforeBytes - res.afterBytes) : 0;
    res.success = true;
    res.message = L"压缩完成：" + FormatBytes(res.beforeBytes) + L" → " + FormatBytes(res.afterBytes) +
                  L"（实省 " + FormatBytes(res.reclaimedBytes) + L"）";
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
        onProgress({0, 0, 0, L"正在扫描 WSL (" + distroName + L") 根分区..."});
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
        onProgress({dirCount, largeCount, snap.nodes[0].totalBytes, L"WSL 快照扫描完成"});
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
    if (!target.empty()) {
        rep.distroConf = LoadDistroWslConf(target, cancelFlag);
        rep.services = ListWslStartupServices(target, rep.extraBootEntries, cancelFlag);
        rep.cleanItems = ScanWslGarbage(target, rep.dockerReclaimableBytes, cancelFlag);
    }
    return rep;
}

std::string WslInfoReportToJson(const WslInfoReport& report) {
    std::ostringstream oss;
    oss << "{\n";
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
    oss << "  \"cleanItemCount\": " << report.cleanItems.size() << ",\n";
    uint64_t cleanSum = 0;
    for (const auto& c : report.cleanItems) cleanSum += c.sizeBytes;
    oss << "  \"cleanableBytes\": " << cleanSum << "\n";
    oss << "}\n";
    return oss.str();
}

} // namespace sysclean
