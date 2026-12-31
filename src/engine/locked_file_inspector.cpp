#include "ui/i18n.hpp"
#include "sysclean/dup_finder.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>
#include <restartmanager.h>

#include <cstdint>
#include <string>
#include <unordered_set>
#include <vector>

namespace sysclean {

using namespace util;

namespace {

uint64_t RawTime(const FILETIME& t) {
    return (static_cast<uint64_t>(t.dwHighDateTime) << 32) | t.dwLowDateTime;
}

bool IsCriticalSystemProcess(uint32_t pid, const std::wstring& imagePath) {
    if (pid <= 4 || pid == GetCurrentProcessId()) return true;
    std::wstring exe = ToLower(GetFileName(imagePath));
    static const std::unordered_set<std::wstring> kCritical = {
        L"csrss.exe", L"smss.exe", L"lsass.exe", L"services.exe",
        L"wininit.exe", L"winlogon.exe", L"svchost.exe", L"dwm.exe",
        L"explorer.exe", L"system", L"fontdrvhost.exe", L"sihost.exe"
    };
    return kCritical.count(exe) > 0;
}


bool QueryProcessImagePathDynamic(HANDLE hProc, std::wstring& outPath) {
    outPath.clear();
    DWORD cap = 4096;
    while (cap <= 32768) {
        std::wstring buf(cap, L'\0');
        DWORD len = cap;
        if (QueryFullProcessImageNameW(hProc, 0, buf.data(), &len)) {
            buf.resize(len);
            outPath = std::move(buf);
            return true;
        }
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
            return false;
        }
        cap *= 2;
    }
    return false;
}


} // namespace

std::vector<LockingProcessInfo> InspectLockingProcesses(const std::wstring& targetPath, std::wstring& outError) {
    outError.clear();
    std::vector<LockingProcessInfo> results;
    if (targetPath.empty() || !PathExistsRaw(targetPath)) {
        outError = sysclean::i18n::Text(L"目标路径不存在: ") + targetPath;
        return results;
    }

    std::vector<std::wstring> filesToCheck;
    if (IsDirectoryRaw(targetPath)) {
        std::wstring search = JoinPath(ToLongPath(targetPath), L"*");
        WIN32_FIND_DATAW wfd = {};
        FindGuard fg(FindFirstFileW(search.c_str(), &wfd));
        if (fg.valid()) {
            do {
                if (filesToCheck.size() >= 64) break;
                if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                filesToCheck.push_back(JoinPath(targetPath, wfd.cFileName));
            } while (FindNextFileW(fg, &wfd));
        }
        if (filesToCheck.empty()) {
            outError = sysclean::i18n::Text(L"目录内暂无可直接检测的文件句柄");
            return results;
        }
    } else {
        filesToCheck.push_back(targetPath);
    }

    DWORD session = 0;
    WCHAR sessionKey[CCH_RM_SESSION_KEY + 1] = {};
    DWORD rc = RmStartSession(&session, 0, sessionKey);
    if (rc != ERROR_SUCCESS) {
        outError = sysclean::i18n::Text(L"启动 Restart Manager 会话失败，错误码 ") + std::to_wstring(rc);
        return results;
    }

    std::vector<LPCWSTR> ptrs;
    ptrs.reserve(filesToCheck.size());
    for (const auto& f : filesToCheck) ptrs.push_back(f.c_str());

    rc = RmRegisterResources(session, static_cast<UINT>(ptrs.size()), ptrs.data(), 0, nullptr, 0, nullptr);
    if (rc != ERROR_SUCCESS) {
        RmEndSession(session);
        outError = sysclean::i18n::Text(L"注册待检测文件失败，错误码 ") + std::to_wstring(rc);
        return results;
    }

    UINT needed = 0;
    UINT count = 0;
    DWORD reasons = 0;
    rc = RmGetList(session, &needed, &count, nullptr, &reasons);
    if (rc == ERROR_MORE_DATA && needed > 0) {
        std::vector<RM_PROCESS_INFO> infos(needed);
        count = needed;
        rc = RmGetList(session, &needed, &count, infos.data(), &reasons);
        if (rc == ERROR_SUCCESS) {
            for (UINT i = 0; i < count; ++i) {
                LockingProcessInfo lpi;
                lpi.pid = infos[i].Process.dwProcessId;
                lpi.appName = infos[i].strAppName;
                lpi.serviceShortName = infos[i].strServiceShortName;

                HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, lpi.pid);
                bool verifiedInfo = false;
                if (hProc) {
                    FILETIME ftCreate = {}, ftExit = {}, ftKernel = {}, ftUser = {};
                    bool pidMatches = true;
                    if (GetProcessTimes(hProc, &ftCreate, &ftExit, &ftKernel, &ftUser)) {
                        if (CompareFileTime(&ftCreate, &infos[i].Process.ProcessStartTime) != 0) {
                            pidMatches = false;
                        } else {
                            lpi.processStartTime = RawTime(ftCreate);
                        }
                    }
                    if (pidMatches) {
                        verifiedInfo = QueryProcessImagePathDynamic(hProc, lpi.imagePath);
                    }
                    CloseHandle(hProc);
                    if (!pidMatches) continue;
                }

                if (!verifiedInfo) {
                    lpi.isCriticalSystem = true;
                    lpi.canTerminate = false;
                } else {
                    lpi.isCriticalSystem = IsCriticalSystemProcess(lpi.pid, lpi.imagePath);
                    lpi.canTerminate = !lpi.isCriticalSystem;
                }
                results.push_back(std::move(lpi));
            }
        }
    }

    RmEndSession(session);
    return results;
}

bool TerminateLockingProcess(uint32_t pid, std::wstring& outError, uint64_t expectedStartTime) {
    outError.clear();
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, FALSE, pid);
    if (!hProc) {
        outError = sysclean::i18n::Text(L"无法打开进程 (PID ") + std::to_wstring(pid) + sysclean::i18n::Text(L")，可能已退出或权限不足");
        return false;
    }
    if (expectedStartTime != 0) {
        FILETIME ftCreate = {}, ftExit = {}, ftKernel = {}, ftUser = {};
        if (!GetProcessTimes(hProc, &ftCreate, &ftExit, &ftKernel, &ftUser) ||
            RawTime(ftCreate) != expectedStartTime) {
            CloseHandle(hProc);
            outError = sysclean::i18n::Text(L"进程身份已变化（PID 可能已被复用），已取消结束操作");
            return false;
        }
    }
    std::wstring img;
    if (!QueryProcessImagePathDynamic(hProc, img)) {
        CloseHandle(hProc);
        outError = sysclean::i18n::Text(L"无法验证进程可执行文件路径，已安全拒绝结束操作");
        return false;
    }
    if (IsCriticalSystemProcess(pid, img)) {
        CloseHandle(hProc);
        outError = sysclean::i18n::Text(L"出于系统稳定性保护，禁止结束关键系统进程: ") + GetFileName(img);
        return false;
    }
    BOOL ok = TerminateProcess(hProc, 1);
    if (!ok) {
        DWORD err = GetLastError();
        CloseHandle(hProc);
        outError = sysclean::i18n::Text(L"结束进程失败，错误码 ") + std::to_wstring(err);
        return false;
    }
    WaitForSingleObject(hProc, 1500);
    CloseHandle(hProc);
    return true;
}

} // namespace sysclean
