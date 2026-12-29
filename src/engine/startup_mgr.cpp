#include "ui/i18n.hpp"
#include "sysclean/startup_mgr.hpp"
#include "sysclean/security_audit.hpp"
#include "engine/scanners.hpp"
#include "engine/history.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>
#include <knownfolders.h>
#include <objbase.h>
#include <oleauto.h>
#include <sddl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <taskschd.h>
#include <winsvc.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <sstream>
#include <unordered_set>

namespace sysclean {

using namespace util;

namespace {

const CLSID kClsidTaskScheduler = {
    0x0f87369f, 0xa4e5, 0x4cfc, {0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd}
};
const IID kIidTaskService = {
    0x2faba4c7, 0x4da9, 0x4013, {0x96, 0x97, 0x20, 0xcc, 0x3f, 0xd4, 0x0f, 0x85}
};

std::wstring ApprovedSubKey(StartupChannel ch, bool isWow32) {
    if (ch == StartupChannel::StartupFolder) {
        return L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\StartupFolder";
    }
    if (isWow32) {
        return L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run32";
    }
    return L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run";
}

bool ReadStartupApprovedEnabled(HKEY root, const std::wstring& approvedKey, const std::wstring& valueName) {
    HKeyGuard hKey;
    if (RegOpenKeyExW(root, approvedKey.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        return true; // Default enabled if no StartupApproved entry
    }
    BYTE buf[32] = {};
    DWORD sz = sizeof(buf);
    DWORD type = 0;
    if (RegQueryValueExW(hKey, valueName.c_str(), nullptr, &type, buf, &sz) == ERROR_SUCCESS &&
        type == REG_BINARY && sz >= 4) {
        return (buf[0] & 1) == 0;
    }
    return true;
}

bool WriteStartupApprovedEnabled(HKEY root, const std::wstring& approvedKey, const std::wstring& valueName, bool enable, std::wstring& outError) {
    HKeyGuard hKey;
    LSTATUS st = RegCreateKeyExW(root, approvedKey.c_str(), 0, nullptr, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &hKey, nullptr);
    if (st != ERROR_SUCCESS) {
        outError = sysclean::i18n::Text(L"无法写入 StartupApproved 注册表键，错误码 ") + std::to_wstring(st);
        return false;
    }
    BYTE data[12] = {};
    if (enable) {
        data[0] = 0x02;
    } else {
        data[0] = 0x03;
        FILETIME ft = {};
        GetSystemTimeAsFileTime(&ft);
        memcpy(data + 4, &ft.dwLowDateTime, 4);
        memcpy(data + 8, &ft.dwHighDateTime, 4);
    }
    st = RegSetValueExW(hKey, valueName.c_str(), 0, REG_BINARY, data, sizeof(data));
    if (st != ERROR_SUCCESS) {
        outError = sysclean::i18n::Text(L"更新启动项状态失败，错误码 ") + std::to_wstring(st);
        return false;
    }
    return true;
}

void ScanRunKey(HKEY root, bool isMachine, bool isWow32, std::vector<StartupItem>& out) {
    const std::wstring subKey = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run";
    REGSAM wow = isWow32 ? KEY_WOW64_32KEY : KEY_WOW64_64KEY;
    HKeyGuard hKey;
    if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_READ | wow, &hKey) != ERROR_SUCCESS) return;

    std::wstring approved = ApprovedSubKey(StartupChannel::RegistryRun, isWow32);
    wchar_t valName[512] = {};
    BYTE dataBuf[2048] = {};
    for (DWORD i = 0; i < 4096; ++i) {
        DWORD vLen = 512;
        DWORD dLen = sizeof(dataBuf);
        DWORD type = 0;
        LSTATUS st = RegEnumValueW(hKey, i, valName, &vLen, nullptr, &type, dataBuf, &dLen);
        if (st != ERROR_SUCCESS && st != ERROR_MORE_DATA) break;
        if (st != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) continue;

        StartupItem it;
        it.channel = StartupChannel::RegistryRun;
        it.name.assign(valName, vLen);
        it.valueName = it.name;
        size_t wcharCount = dLen / sizeof(wchar_t);
        const wchar_t* wData = reinterpret_cast<const wchar_t*>(dataBuf);
        while (wcharCount > 0 && wData[wcharCount - 1] == L'\0') --wcharCount;
        it.command.assign(wData, wcharCount);
        it.location = (isMachine ? L"HKLM\\" : L"HKCU\\") + subKey + (isWow32 ? L" (32-bit)" : L"");
        it.isMachineScope = isMachine;
        it.isWow32 = isWow32;
        it.enabled = ReadStartupApprovedEnabled(root, approved, it.valueName);
        std::wstring exe = ExtractExecutableFromCommand(it.command);
        if (!exe.empty() && IsFixedLocalPath(exe)) {
            it.fileMissing = !PathExistsWithWow64Check(exe);
        }
        out.push_back(std::move(it));
    }
}

void ScanStartupFolder(REFKNOWNFOLDERID rfid, bool isMachine, std::vector<StartupItem>& out) {
    std::wstring dir = GetKnownFolder(rfid);
    if (dir.empty() || !IsDirectoryRaw(dir)) return;
    HKEY root = isMachine ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;
    std::wstring approved = ApprovedSubKey(StartupChannel::StartupFolder, false);

    std::wstring search = JoinPath(dir, L"*");
    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileW(search.c_str(), &wfd));
    if (!fg.valid()) return;

    do {
        if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        std::wstring name = wfd.cFileName;
        if (EqualsI(name, L"desktop.ini")) continue;

        StartupItem it;
        it.channel = StartupChannel::StartupFolder;
        it.name = name;
        it.valueName = name;
        it.location = dir;
        it.command = JoinPath(dir, name);
        it.isMachineScope = isMachine;
        it.enabled = ReadStartupApprovedEnabled(root, approved, name);
        out.push_back(std::move(it));
    } while (FindNextFileW(fg, &wfd));
}

void WalkTaskFolder(ITaskFolder* folder, const std::wstring& folderPath, const std::atomic<bool>& cancelFlag, int depth, std::vector<StartupItem>& out) {
    if (!folder || depth > 5 || cancelFlag.load(std::memory_order_relaxed)) return;
    if (StartsWithI(folderPath, L"\\Microsoft\\Windows")) return;

    IRegisteredTaskCollection* tasks = nullptr;
    if (SUCCEEDED(folder->GetTasks(TASK_ENUM_HIDDEN, &tasks)) && tasks) {
        LONG count = 0;
        tasks->get_Count(&count);
        for (LONG i = 1; i <= count && !cancelFlag.load(std::memory_order_relaxed); ++i) {
            IRegisteredTask* task = nullptr;
            VARIANT idx;
            VariantInit(&idx);
            idx.vt = VT_I4;
            idx.lVal = i;
            if (SUCCEEDED(tasks->get_Item(idx, &task)) && task) {
                BSTR bName = nullptr, bPath = nullptr;
                VARIANT_BOOL enabled = VARIANT_TRUE;
                task->get_Name(&bName);
                task->get_Path(&bPath);
                task->get_Enabled(&enabled);

                std::wstring tName = bName ? bName : L"";
                std::wstring tPath = bPath ? bPath : L"";
                if (bName) SysFreeString(bName);
                if (bPath) SysFreeString(bPath);

                std::wstring cmd;
                std::wstring author;
                ITaskDefinition* def = nullptr;
                if (SUCCEEDED(task->get_Definition(&def)) && def) {
                    IRegistrationInfo* regInfo = nullptr;
                    if (SUCCEEDED(def->get_RegistrationInfo(&regInfo)) && regInfo) {
                        BSTR bAuthor = nullptr;
                        if (SUCCEEDED(regInfo->get_Author(&bAuthor)) && bAuthor) {
                            author = bAuthor;
                            SysFreeString(bAuthor);
                        }
                        regInfo->Release();
                    }
                    IActionCollection* actions = nullptr;
                    if (SUCCEEDED(def->get_Actions(&actions)) && actions) {
                        LONG aCount = 0;
                        actions->get_Count(&aCount);
                        if (aCount >= 1) {
                            IAction* act = nullptr;
                            if (SUCCEEDED(actions->get_Item(1, &act)) && act) {
                                IExecAction* execAct = nullptr;
                                if (SUCCEEDED(act->QueryInterface(IID_IExecAction, reinterpret_cast<void**>(&execAct))) && execAct) {
                                    BSTR bp = nullptr, ba = nullptr;
                                    if (SUCCEEDED(execAct->get_Path(&bp)) && bp) { cmd = bp; SysFreeString(bp); }
                                    if (SUCCEEDED(execAct->get_Arguments(&ba)) && ba) {
                                        std::wstring args(ba);
                                        if (!args.empty()) cmd += L" " + args;
                                        SysFreeString(ba);
                                    }
                                    execAct->Release();
                                }
                                act->Release();
                            }
                        }
                        actions->Release();
                    }
                    def->Release();
                }

                // Skip pure Microsoft tasks under \Microsoft root
                bool isMsAuthor = StartsWithI(author, L"Microsoft");
                if (!isMsAuthor && !StartsWithI(tPath, L"\\Microsoft\\")) {
                    StartupItem it;
                    it.channel = StartupChannel::ScheduledTask;
                    it.name = tName;
                    it.valueName = tName;
                    it.location = tPath;
                    it.command = cmd;
                    it.publisher = author;
                    it.enabled = (enabled == VARIANT_TRUE);
                    std::wstring exe = ExtractExecutableFromCommand(cmd);
                    if (!exe.empty() && IsFixedLocalPath(exe)) it.fileMissing = !PathExistsWithWow64Check(exe);
                    out.push_back(std::move(it));
                }
                task->Release();
            }
        }
        tasks->Release();
    }

    ITaskFolderCollection* subFolders = nullptr;
    if (SUCCEEDED(folder->GetFolders(0, &subFolders)) && subFolders) {
        LONG count = 0;
        subFolders->get_Count(&count);
        for (LONG i = 1; i <= count && !cancelFlag.load(std::memory_order_relaxed); ++i) {
            ITaskFolder* sub = nullptr;
            VARIANT idx;
            VariantInit(&idx);
            idx.vt = VT_I4;
            idx.lVal = i;
            if (SUCCEEDED(subFolders->get_Item(idx, &sub)) && sub) {
                BSTR bPath = nullptr;
                std::wstring sp;
                if (SUCCEEDED(sub->get_Path(&bPath)) && bPath) { sp = bPath; SysFreeString(bPath); }
                if (!StartsWithI(sp, L"\\Microsoft\\Windows")) {
                    WalkTaskFolder(sub, sp, cancelFlag, depth + 1, out);
                }
                sub->Release();
            }
        }
        subFolders->Release();
    }
}

void ScanScheduledTasks(const std::atomic<bool>& cancelFlag, std::vector<StartupItem>& out) {
    ComGuard com(COINIT_APARTMENTTHREADED);
    ITaskService* svc = nullptr;
    if (FAILED(CoCreateInstance(kClsidTaskScheduler, nullptr, CLSCTX_INPROC_SERVER, kIidTaskService, reinterpret_cast<void**>(&svc))) || !svc) {
        return;
    }
    VARIANT empty;
    VariantInit(&empty);
    if (SUCCEEDED(svc->Connect(empty, empty, empty, empty))) {
        ITaskFolder* root = nullptr;
        BSTR bRoot = SysAllocString(L"\\");
        if (SUCCEEDED(svc->GetFolder(bRoot, &root)) && root) {
            WalkTaskFolder(root, L"\\", cancelFlag, 0, out);
            root->Release();
        }
        SysFreeString(bRoot);
    }
    svc->Release();
}

#ifndef SERVICE_CONFIG_LAUNCH_PROTECTED
#define SERVICE_CONFIG_LAUNCH_PROTECTED 12
#endif
#ifndef SERVICE_LAUNCH_PROTECTED_NONE
#define SERVICE_LAUNCH_PROTECTED_NONE 0
#endif

void InspectServiceProtection(SC_HANDLE scm, const std::wstring& svcName, bool& outPpl, bool& outDenyDacl) {
    outPpl = true; // Fail closed until verified not PPL
    outDenyDacl = false;
    SC_HANDLE hSvc = OpenServiceW(scm, svcName.c_str(), SERVICE_QUERY_CONFIG | READ_CONTROL);
    bool canReadSd = (hSvc != nullptr);
    if (!hSvc) {
        hSvc = OpenServiceW(scm, svcName.c_str(), SERVICE_QUERY_CONFIG);
    }
    if (!hSvc) return;

    struct LaunchProtectedInfoCompat {
        DWORD dwLaunchProtected;
    } lpInfo = {};
    DWORD need = 0;
    if (QueryServiceConfig2W(hSvc, SERVICE_CONFIG_LAUNCH_PROTECTED,
                             reinterpret_cast<LPBYTE>(&lpInfo), sizeof(lpInfo), &need)) {
        outPpl = (lpInfo.dwLaunchProtected != SERVICE_LAUNCH_PROTECTED_NONE);
    } else {
        DWORD lpErr = GetLastError();
        if (lpErr == ERROR_INVALID_LEVEL || lpErr == ERROR_INVALID_PARAMETER) {
            outPpl = false; // OS does not support PPL query
        } else {
            outPpl = true; // Access denied or unexpected error -> fail closed
        }
    }

    if (canReadSd) {
        DWORD sdNeed = 0;
        QueryServiceObjectSecurity(hSvc, DACL_SECURITY_INFORMATION, nullptr, 0, &sdNeed);
        if (sdNeed > 0 && sdNeed < 65536) {
            std::vector<BYTE> sdBuf(sdNeed);
            if (QueryServiceObjectSecurity(hSvc, DACL_SECURITY_INFORMATION, sdBuf.data(), sdNeed, &sdNeed)) {
                outDenyDacl = DaclHasServiceConfigDenyAce(sdBuf.data());
            }
        }
    }
    CloseServiceHandle(hSvc);
}

void ScanThirdPartyServices(std::vector<StartupItem>& out) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) return;

    DWORD bytesNeeded = 0, serviceCount = 0, resumeHandle = 0;
    EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                          nullptr, 0, &bytesNeeded, &serviceCount, &resumeHandle, nullptr);
    if (bytesNeeded == 0) {
        CloseServiceHandle(scm);
        return;
    }

    std::vector<BYTE> buf(bytesNeeded + 4096);
    if (!EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                               buf.data(), static_cast<DWORD>(buf.size()), &bytesNeeded, &serviceCount, &resumeHandle, nullptr)) {
        CloseServiceHandle(scm);
        return;
    }

    std::wstring winDir = ToLower(GetWindowsDir()) + L"\\";
    auto* arr = reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW*>(buf.data());
    for (DWORD i = 0; i < serviceCount; ++i) {
        SC_HANDLE hSvc = OpenServiceW(scm, arr[i].lpServiceName, SERVICE_QUERY_CONFIG);
        if (!hSvc) continue;
        DWORD cfgNeed = 0;
        QueryServiceConfigW(hSvc, nullptr, 0, &cfgNeed);
        if (cfgNeed > 0 && cfgNeed < 16384) {
            std::vector<BYTE> cfgBuf(cfgNeed);
            auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(cfgBuf.data());
            if (QueryServiceConfigW(hSvc, cfg, cfgNeed, &cfgNeed) && cfg->lpBinaryPathName) {
                if (cfg->dwStartType == SERVICE_AUTO_START) {
                    std::wstring exe = ExtractExecutableFromCommand(cfg->lpBinaryPathName);
                    if (!exe.empty()) {
                        std::wstring lowExe = ToLower(exe);
                        if (!StartsWithI(lowExe, winDir) &&
                            lowExe.find(L"windows defender") == std::wstring::npos &&
                            lowExe.find(L"msmpeng.exe") == std::wstring::npos) {
                            StartupItem it;
                            it.channel = StartupChannel::ThirdPartyService;
                            it.name = arr[i].lpDisplayName ? arr[i].lpDisplayName : arr[i].lpServiceName;
                            it.valueName = arr[i].lpServiceName;
                            it.location = L"SCM Service: " + std::wstring(arr[i].lpServiceName);
                            it.command = cfg->lpBinaryPathName;
                            it.isMachineScope = true;
                            it.enabled = true;
                            it.isRunning = (arr[i].ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING);
                            it.fileMissing = IsFixedLocalPath(exe) && !PathExistsWithWow64Check(exe);
                            InspectServiceProtection(scm, arr[i].lpServiceName, it.isPplProtected, it.hasDenyConfigDacl);
                            out.push_back(std::move(it));
                        }
                    }
                }
            }
        }
        CloseServiceHandle(hSvc);
    }
    CloseServiceHandle(scm);
}

void ScanContextMenuRoot(const std::wstring& rootSubKey, const std::wstring& label, std::vector<RegistryDoctorItem>& out) {
    HKeyGuard hBase;
    if (RegOpenKeyExW(HKEY_CLASSES_ROOT, rootSubKey.c_str(), 0, KEY_READ, &hBase) != ERROR_SUCCESS) return;

    std::wstring winDir = ToLower(GetWindowsDir());
    wchar_t subName[256] = {};
    for (DWORD i = 0; i < 1024; ++i) {
        DWORD len = 256;
        if (RegEnumKeyExW(hBase, i, subName, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        std::wstring keyName(subName, len);
        std::wstring handlerSub = rootSubKey + L"\\" + keyName;

        std::wstring defVal;
        ReadRegString(HKEY_CLASSES_ROOT, handlerSub, nullptr, 0, defVal);
        bool disabled = (!defVal.empty() && defVal.front() == L'-');
        std::wstring clsid = disabled ? defVal.substr(1) : defVal;
        if (clsid.empty() && keyName.size() >= 38 && keyName.front() == L'{') clsid = keyName;
        if (clsid.empty() || clsid.front() != L'{') continue;

        std::wstring dllPath;
        ReadRegString(HKEY_CLASSES_ROOT, L"CLSID\\" + clsid + L"\\InprocServer32", nullptr, KEY_WOW64_64KEY, dllPath);
        if (dllPath.empty()) {
            ReadRegString(HKEY_CLASSES_ROOT, L"CLSID\\" + clsid + L"\\InprocServer32", nullptr, KEY_WOW64_32KEY, dllPath);
        }
        std::wstring expandedDll = ExpandEnv(StripQuotes(dllPath));
        bool isDead = !expandedDll.empty() && IsFixedLocalPath(expandedDll) && !PathExistsWithWow64Check(expandedDll);
        bool isMsSystem = !expandedDll.empty() && StartsWithI(expandedDll, winDir + L"\\System32\\");
        if (isMsSystem && !isDead) continue;

        RegistryDoctorItem item;
        item.kind = DoctorItemKind::ContextMenuHandler;
        item.title = label + L" · " + keyName;
        item.regPath = L"HKCR\\" + handlerSub;
        item.valueName = clsid;
        item.isDead = isDead;
        item.isDisabled = disabled;
        item.selected = isDead;
        item.targetDetail = isDead
                                ? (sysclean::i18n::Text(L"死链 DLL（右键菜单卡顿元凶）: ") + expandedDll)
                                : (expandedDll.empty() ? clsid : expandedDll);
        out.push_back(std::move(item));
    }
}

void ScanPathEnvHive(HKEY root, const wchar_t* hiveLabel, const std::wstring& subKey, std::vector<RegistryDoctorItem>& out) {
    std::wstring rawPath;
    if (!ReadRegString(root, subKey, L"Path", 0, rawPath) || rawPath.empty()) return;
    auto res = AnalyzePathString(rawPath);
    for (const auto& d : res.removedDeadEntries) {
        RegistryDoctorItem it;
        it.kind = DoctorItemKind::PathDeadOrDuplicate;
        it.title = std::wstring(hiveLabel) + sysclean::i18n::Text(L" PATH 死路径");
        it.regPath = std::wstring(hiveLabel) + L"\\" + subKey;
        it.valueName = L"Path";
        it.targetDetail = sysclean::i18n::Text(L"目录已不存在: ") + d;
        it.isDead = true;
        it.selected = true;
        out.push_back(std::move(it));
    }
    for (const auto& dup : res.removedDuplicateEntries) {
        RegistryDoctorItem it;
        it.kind = DoctorItemKind::PathDeadOrDuplicate;
        it.title = std::wstring(hiveLabel) + sysclean::i18n::Text(L" PATH 重复路径");
        it.regPath = std::wstring(hiveLabel) + L"\\" + subKey;
        it.valueName = L"Path";
        it.targetDetail = sysclean::i18n::Text(L"重复条目: ") + dup;
        it.isDuplicate = true;
        it.selected = true;
        out.push_back(std::move(it));
    }
}

void ScanFirewallDeadRules(const std::atomic<bool>& cancelFlag, std::vector<RegistryDoctorItem>& out) {
    const std::wstring fwSub = L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules";
    HKeyGuard hKey;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, fwSub.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS) return;

    std::wstring winDir = GetWindowsDir() + L"\\";
    wchar_t valName[512] = {};
    wchar_t dataBuf[2048] = {};
    size_t added = 0;
    for (DWORD i = 0; i < 4000 && added < 200; ++i) {
        if (cancelFlag.load(std::memory_order_relaxed)) break;
        DWORD vLen = 512;
        DWORD dLen = sizeof(dataBuf);
        DWORD type = 0;
        LSTATUS st = RegEnumValueW(hKey, i, valName, &vLen, nullptr, &type, reinterpret_cast<LPBYTE>(dataBuf), &dLen);
        if (st != ERROR_SUCCESS && st != ERROR_MORE_DATA) break;
        if (st != ERROR_SUCCESS || type != REG_SZ) continue;

        size_t wcharCount = dLen / sizeof(wchar_t);
        while (wcharCount > 0 && dataBuf[wcharCount - 1] == L'\0') --wcharCount;
        std::wstring ruleStr(dataBuf, wcharCount);
        size_t pos = ruleStr.find(L"|App=");
        if (pos == std::wstring::npos) continue;
        size_t start = pos + 5;
        size_t end = ruleStr.find(L'|', start);
        std::wstring app = ExpandEnv(ruleStr.substr(start, end == std::wstring::npos ? std::wstring::npos : end - start));
        if (!IsFixedLocalPath(app) || StartsWithI(app, winDir)) continue;
        if (PathExistsWithWow64Check(app)) continue;

        RegistryDoctorItem it;
        it.kind = DoctorItemKind::FirewallDeadRule;
        it.title = sysclean::i18n::Text(L"防火墙死链规则");
        it.regPath = L"HKLM\\" + fwSub;
        it.valueName.assign(valName, vLen);
        it.targetDetail = sysclean::i18n::Text(L"目标程序已删除: ") + app;
        it.isDead = true;
        it.selected = false;
        out.push_back(std::move(it));
        ++added;
    }
}

void ScanBrokenFileAssocs(std::vector<RegistryDoctorItem>& out) {
    HKeyGuard hClasses;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Classes", 0, KEY_READ, &hClasses) != ERROR_SUCCESS) return;

    wchar_t subName[256] = {};
    for (DWORD i = 0; i < 2048; ++i) {
        DWORD len = 256;
        if (RegEnumKeyExW(hClasses, i, subName, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        std::wstring progId(subName, len);
        if (progId.empty() || progId.front() == L'.' || EqualsI(progId, L"CLSID") || EqualsI(progId, L"Local Settings")) continue;

        std::wstring cmdSub = L"Software\\Classes\\" + progId + L"\\shell\\open\\command";
        std::wstring cmd;
        if (!ReadRegString(HKEY_CURRENT_USER, cmdSub, nullptr, 0, cmd) || cmd.empty()) continue;
        std::wstring exe = ExtractExecutableFromCommand(cmd);
        if (exe.empty() || !IsFixedLocalPath(exe) || IsSystemHostBinary(exe)) continue;
        if (PathExistsWithWow64Check(exe)) continue;

        RegistryDoctorItem it;
        it.kind = DoctorItemKind::BrokenFileAssoc;
        it.title = sysclean::i18n::Text(L"损坏文件关联: ") + progId;
        it.regPath = L"HKCU\\Software\\Classes\\" + progId;
        it.targetDetail = sysclean::i18n::Text(L"关联程序已不存在: ") + exe;
        it.isDead = true;
        it.selected = false;
        out.push_back(std::move(it));
    }
}

} // namespace

// ---------- Public API ----------

PathSanitizeResult AnalyzePathString(
    const std::wstring& rawPathValue,
    const std::function<bool(const std::wstring&)>& dirExistsFn) {
    PathSanitizeResult res;
    std::unordered_set<std::wstring> seen;
    std::vector<std::wstring> kept;

    auto existsCheck = [&](const std::wstring& p) -> bool {
        if (dirExistsFn) return dirExistsFn(p);
        std::wstring exp = TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(p))));
        if (!IsFixedLocalPath(exp)) return true; // Keep non-fixed / network paths conservatively
        return IsDirectoryRaw(exp);
    };

    size_t start = 0;
    while (start <= rawPathValue.size()) {
        size_t semi = rawPathValue.find(L';', start);
        std::wstring entry = Trim(semi == std::wstring::npos ? rawPathValue.substr(start) : rawPathValue.substr(start, semi - start));
        if (!entry.empty()) {
            std::wstring key = CanonicalKey(ExpandEnv(StripQuotes(entry)));
            if (!existsCheck(entry)) {
                res.removedDeadEntries.push_back(entry);
            } else if (!seen.insert(key).second) {
                res.removedDuplicateEntries.push_back(entry);
            } else {
                kept.push_back(entry);
            }
        }
        if (semi == std::wstring::npos) break;
        start = semi + 1;
    }

    for (size_t i = 0; i < kept.size(); ++i) {
        if (i > 0) res.cleanedPathValue.push_back(L';');
        res.cleanedPathValue += kept[i];
    }
    return res;
}

std::vector<StartupItem> ScanStartupItems(std::atomic<bool>& cancelFlag) {
    std::vector<StartupItem> out;
    ScanRunKey(HKEY_CURRENT_USER, false, false, out);
    ScanRunKey(HKEY_LOCAL_MACHINE, true, false, out);
    ScanRunKey(HKEY_LOCAL_MACHINE, true, true, out);
    ScanStartupFolder(FOLDERID_Startup, false, out);
    ScanStartupFolder(FOLDERID_CommonStartup, true, out);
    if (!cancelFlag.load()) ScanScheduledTasks(cancelFlag, out);
    if (!cancelFlag.load()) ScanThirdPartyServices(out);
    return out;
}

static bool IsServiceConfigDenyTarget(PSID sid) {
    return IsWellKnownSid(sid, WinWorldSid) ||
           IsWellKnownSid(sid, WinBuiltinAdministratorsSid) ||
           IsWellKnownSid(sid, WinLocalSystemSid);
}

bool DaclHasServiceConfigDenyAce(PSECURITY_DESCRIPTOR pSd) {
    if (!pSd) return false;
    BOOL present = FALSE;
    BOOL defaulted = FALSE;
    PACL pDacl = nullptr;
    if (!GetSecurityDescriptorDacl(pSd, &present, &pDacl, &defaulted) || !present || !pDacl) {
        return false;
    }
    ACL_SIZE_INFORMATION asi = {};
    if (!GetAclInformation(pDacl, &asi, sizeof(asi), AclSizeInformation)) {
        return false;
    }
    for (DWORD i = 0; i < asi.AceCount; ++i) {
        LPVOID pAce = nullptr;
        if (!GetAce(pDacl, i, &pAce) || !pAce) continue;
        auto* hdr = reinterpret_cast<PACE_HEADER>(pAce);
        if (hdr->AceType == ACCESS_DENIED_ACE_TYPE) {
            auto* deny = reinterpret_cast<ACCESS_DENIED_ACE*>(pAce);
            if (hdr->AceSize >= sizeof(ACCESS_DENIED_ACE) &&
                (deny->Mask & SERVICE_CHANGE_CONFIG) != 0 &&
                IsServiceConfigDenyTarget(reinterpret_cast<PSID>(&deny->SidStart))) {
                return true;
            }
        }
    }
    return false;
}

bool BuildSdWithoutServiceConfigDenyAce(PSECURITY_DESCRIPTOR pInputSd, std::vector<BYTE>& outSelfRelativeSd, bool& outModified) {
    outSelfRelativeSd.clear();
    outModified = false;
    if (!pInputSd) return false;

    BOOL present = FALSE;
    BOOL defaulted = FALSE;
    PACL pDacl = nullptr;
    if (!GetSecurityDescriptorDacl(pInputSd, &present, &pDacl, &defaulted) || !present || !pDacl) {
        return false;
    }
    if (pDacl->AclSize == 0) return false;

    std::vector<BYTE> aclCopy(pDacl->AclSize);
    memcpy(aclCopy.data(), pDacl, pDacl->AclSize);
    PACL pNewAcl = reinterpret_cast<PACL>(aclCopy.data());

    ACL_SIZE_INFORMATION asi = {};
    if (!GetAclInformation(pNewAcl, &asi, sizeof(asi), AclSizeInformation)) {
        return false;
    }

    constexpr ACCESS_MASK kDenyMaskToClear = SERVICE_CHANGE_CONFIG;
    for (int i = static_cast<int>(asi.AceCount) - 1; i >= 0; --i) {
        LPVOID pAce = nullptr;
        if (!GetAce(pNewAcl, static_cast<DWORD>(i), &pAce) || !pAce) continue;
        auto* hdr = reinterpret_cast<PACE_HEADER>(pAce);
        if (hdr->AceType == ACCESS_DENIED_ACE_TYPE && hdr->AceSize >= sizeof(ACCESS_DENIED_ACE)) {
            auto* deny = reinterpret_cast<ACCESS_DENIED_ACE*>(pAce);
            PSID pSid = reinterpret_cast<PSID>(&deny->SidStart);
            if ((deny->Mask & kDenyMaskToClear) != 0 && IsServiceConfigDenyTarget(pSid)) {
                deny->Mask &= ~kDenyMaskToClear;
                outModified = true;
                if (deny->Mask == 0) {
                    DeleteAce(pNewAcl, static_cast<DWORD>(i));
                }
            }
        }
    }

    SECURITY_DESCRIPTOR absSd = {};
    if (!InitializeSecurityDescriptor(&absSd, SECURITY_DESCRIPTOR_REVISION)) {
        return false;
    }
    if (!SetSecurityDescriptorDacl(&absSd, TRUE, pNewAcl, defaulted)) {
        return false;
    }
    SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
    DWORD revision = 0;
    if (GetSecurityDescriptorControl(pInputSd, &ctrl, &revision)) {
        constexpr SECURITY_DESCRIPTOR_CONTROL kPreservedFlags =
            SE_DACL_AUTO_INHERIT_REQ | SE_DACL_AUTO_INHERITED | SE_DACL_PROTECTED;
        SetSecurityDescriptorControl(&absSd, kPreservedFlags, ctrl & kPreservedFlags);
    }

    DWORD needed = 0;
    MakeSelfRelativeSD(&absSd, nullptr, &needed);
    if (needed == 0) return false;
    outSelfRelativeSd.resize(needed);
    if (!MakeSelfRelativeSD(&absSd, outSelfRelativeSd.data(), &needed)) {
        outSelfRelativeSd.clear();
        return false;
    }
    return true;
}

bool SetStartupItemEnabled(StartupItem& item, bool enable, std::wstring& outError, bool allowClearSelfDefenseDacl) {
    item.daclRestoreFailed = false;
    outError.clear();
    if (item.channel == StartupChannel::RegistryRun || item.channel == StartupChannel::StartupFolder) {
        HKEY root = item.isMachineScope ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;
        if (WriteStartupApprovedEnabled(root, ApprovedSubKey(item.channel, item.isWow32), item.valueName, enable, outError)) {
            item.enabled = enable;
            return true;
        }
        return false;
    }
    if (item.channel == StartupChannel::ScheduledTask) {
        ComGuard com(COINIT_APARTMENTTHREADED);
        ITaskService* svc = nullptr;
        if (FAILED(CoCreateInstance(kClsidTaskScheduler, nullptr, CLSCTX_INPROC_SERVER, kIidTaskService, reinterpret_cast<void**>(&svc))) || !svc) {
            outError = sysclean::i18n::Text(L"无法连接到 Windows 计划任务服务");
            return false;
        }
        VARIANT empty;
        VariantInit(&empty);
        bool ok = false;
        if (SUCCEEDED(svc->Connect(empty, empty, empty, empty))) {
            size_t slash = item.location.rfind(L'\\');
            std::wstring folderPath = (slash == 0 || slash == std::wstring::npos) ? L"\\" : item.location.substr(0, slash);
            std::wstring taskName = (slash == std::wstring::npos) ? item.location : item.location.substr(slash + 1);
            BSTR bf = SysAllocString(folderPath.c_str());
            BSTR bt = SysAllocString(taskName.c_str());
            ITaskFolder* folder = nullptr;
            if (SUCCEEDED(svc->GetFolder(bf, &folder)) && folder) {
                IRegisteredTask* task = nullptr;
                if (SUCCEEDED(folder->GetTask(bt, &task)) && task) {
                    if (SUCCEEDED(task->put_Enabled(enable ? VARIANT_TRUE : VARIANT_FALSE))) {
                        item.enabled = enable;
                        ok = true;
                    } else {
                        outError = sysclean::i18n::Text(L"修改计划任务状态失败（需要管理员权限）");
                    }
                    task->Release();
                }
                folder->Release();
            }
            SysFreeString(bf);
            SysFreeString(bt);
        }
        svc->Release();
        return ok;
    }
    if (item.channel == StartupChannel::ThirdPartyService) {
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!scm) {
            outError = sysclean::i18n::Text(L"无法打开服务管理器，错误码 ") + std::to_wstring(GetLastError());
            return false;
        }
        auto applyStartType = [&](SC_HANDLE hSvc) -> bool {
            BOOL ok = ChangeServiceConfigW(hSvc, SERVICE_NO_CHANGE, enable ? SERVICE_AUTO_START : SERVICE_DEMAND_START,
                                           SERVICE_NO_CHANGE, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
            if (!ok) {
                DWORD err = GetLastError();
                outError = sysclean::i18n::Text(L"更改服务启动类型失败，错误码 ") + std::to_wstring(err) +
                           (err == ERROR_ACCESS_DENIED ? sysclean::i18n::Text(L"（可能被内核安全驱动如火绒/Sysdiag 拦截）") : L"");
                return false;
            }
            item.enabled = enable;
            return true;
        };

        auto isSystemProtectedService = [&](SC_HANDLE scmHandle, const std::wstring& svcName, std::wstring& outReason) -> bool {
            SC_HANDLE hCfg = OpenServiceW(scmHandle, svcName.c_str(), SERVICE_QUERY_CONFIG);
            if (!hCfg) {
                outReason = sysclean::i18n::Text(L"无法查询服务二进制路径，已安全拒绝修改: ") + svcName;
                return true; // fail closed
            }
            DWORD cfgNeed = 0;
            QueryServiceConfigW(hCfg, nullptr, 0, &cfgNeed);
            std::wstring binPath;
            if (cfgNeed > 0 && cfgNeed < 65536) {
                std::vector<BYTE> cfgBuf(cfgNeed);
                auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(cfgBuf.data());
                if (QueryServiceConfigW(hCfg, cfg, cfgNeed, &cfgNeed) && cfg->lpBinaryPathName) {
                    binPath = cfg->lpBinaryPathName;
                }
            }
            CloseServiceHandle(hCfg);

            std::wstring trimmed = Trim(binPath);
            if (trimmed.empty()) {
                outReason = sysclean::i18n::Text(L"服务二进制路径为空，已安全拒绝修改: ") + svcName;
                return true;
            }
            std::wstring lowTrimmed = ToLower(trimmed);
            if (lowTrimmed.find(L"svchost.exe") != std::wstring::npos) {
                outReason = sysclean::i18n::Text(L"拒绝修改 svchost.exe 托管的系统服务: ") + svcName;
                return true;
            }
            std::wstring exe = ExpandEnv(ExtractExecutableFromCommand(trimmed));
            if (exe.empty()) {
                outReason = sysclean::i18n::Text(L"无法解析服务可执行文件路径，已安全拒绝修改: ") + svcName;
                return true;
            }
            std::wstring normExe = NormalizeSlashes(exe);
            if (StartsWithI(normExe, L"\\SystemRoot\\") ||
                StartsWithI(normExe, L"System32\\") ||
                StartsWithI(normExe, L"SysWOW64\\")) {
                outReason = sysclean::i18n::Text(L"拒绝修改 Windows 系统目录服务的安全描述符: ") + svcName;
                return true;
            }
            std::wstring sysRoot = GetWindowsDir();
            if (!sysRoot.empty()) {
                std::wstring normSysRoot = TrimTrailingSlash(NormalizeSlashes(sysRoot)) + L"\\";
                if (StartsWithI(normExe, normSysRoot)) {
                    outReason = sysclean::i18n::Text(L"拒绝修改 Windows 系统目录服务的安全描述符: ") + svcName;
                    return true;
                }
            }
            return false;
        };

        std::wstring guardReason;
        if (isSystemProtectedService(scm, item.valueName, guardReason)) {
            CloseServiceHandle(scm);
            outError = guardReason;
            return false;
        }

        SC_HANDLE hSvc = OpenServiceW(scm, item.valueName.c_str(), SERVICE_CHANGE_CONFIG);
        if (hSvc) {
            bool ok = applyStartType(hSvc);
            CloseServiceHandle(hSvc);
            CloseServiceHandle(scm);
            return ok;
        }

        DWORD openErr = GetLastError();
        if (openErr != ERROR_ACCESS_DENIED) {
            CloseServiceHandle(scm);
            outError = sysclean::i18n::Text(L"打开服务配置失败，错误码 ") + std::to_wstring(openErr);
            return false;
        }

        bool isPpl = true;
        bool hasDenyDacl = false;
        InspectServiceProtection(scm, item.valueName, isPpl, hasDenyDacl);
        item.isPplProtected = isPpl;
        item.hasDenyConfigDacl = hasDenyDacl;

        if (isPpl) {
            CloseServiceHandle(scm);
            outError = sysclean::i18n::Text(L"该服务受 Windows PPL 内核保护或无法验证保护状态，禁止修改启动类型");
            return false;
        }

        if (DetectGovernanceStatus().PolicyMutationBlocked()) {
            CloseServiceHandle(scm);
            outError = sysclean::i18n::Text(L"当前设备处于企业/域/MDM 托管状态，已禁止自动修改服务 DACL 权限");
            return false;
        }

        if (!hasDenyDacl) {
            CloseServiceHandle(scm);
            outError = sysclean::i18n::Text(L"打开服务配置被拒绝 (ERROR_ACCESS_DENIED / 5)，可能被安全软件自保护驱动（如火绒/Sysdiag）拦截");
            return false;
        }

        if (!allowClearSelfDefenseDacl) {
            CloseServiceHandle(scm);
            outError = sysclean::i18n::Text(L"服务 DACL 含厂商防修改拒绝项 (Deny SERVICE_CHANGE_CONFIG)，需确认后移除拒绝项");
            return false;
        }

        SC_HANDLE hDac = OpenServiceW(scm, item.valueName.c_str(), READ_CONTROL | WRITE_DAC);
        if (!hDac) {
            DWORD dacErr = GetLastError();
            CloseServiceHandle(scm);
            outError = sysclean::i18n::Text(L"无法获取服务 WRITE_DAC 权限，错误码 ") + std::to_wstring(dacErr) +
                       sysclean::i18n::Text(L"（可能被安全软件内核驱动拦截）");
            return false;
        }

        DWORD sdNeed = 0;
        QueryServiceObjectSecurity(hDac, DACL_SECURITY_INFORMATION, nullptr, 0, &sdNeed);
        std::vector<BYTE> originalSdBuf(sdNeed);
        if (sdNeed == 0 || !QueryServiceObjectSecurity(hDac, DACL_SECURITY_INFORMATION, originalSdBuf.data(), sdNeed, &sdNeed)) {
            DWORD qErr = GetLastError();
            CloseServiceHandle(hDac);
            CloseServiceHandle(scm);
            outError = sysclean::i18n::Text(L"读取服务 DACL 失败，错误码 ") + std::to_wstring(qErr);
            return false;
        }

        std::vector<BYTE> newSd;
        bool modified = false;
        if (!BuildSdWithoutServiceConfigDenyAce(originalSdBuf.data(), newSd, modified) || !modified) {
            CloseServiceHandle(hDac);
            CloseServiceHandle(scm);
            outError = sysclean::i18n::Text(L"未能解析或移除服务 DACL 中的拒绝配置项");
            return false;
        }

        // Persist recovery information before changing access. History flushes on append
        // and caps each detail at 1024 characters. Never save a truncated descriptor.
        HistoryRecord recovery;
        recovery.action = L"Service DACL";
        recovery.target = item.valueName;
        recovery.status = L"SDDL";
        LPWSTR originalSddl = nullptr;
        if (ConvertSecurityDescriptorToStringSecurityDescriptorW(originalSdBuf.data(), SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION, &originalSddl, nullptr)) {
            recovery.detail = originalSddl;
            LocalFree(originalSddl);
        }
        std::wstring historyError;
        if (recovery.detail.empty() || recovery.detail.size() > 1024 ||
            !OperationHistory().Append(recovery, historyError)) {
            CloseServiceHandle(hDac);
            CloseServiceHandle(scm);
            outError = sysclean::i18n::Text(L"无法完整保存原始服务 DACL，已取消修改。") + historyError;
            return false;
        }

        if (!SetServiceObjectSecurity(hDac, DACL_SECURITY_INFORMATION, reinterpret_cast<PSECURITY_DESCRIPTOR>(newSd.data()))) {
            DWORD sErr = GetLastError();
            CloseServiceHandle(hDac);
            CloseServiceHandle(scm);
            outError = sysclean::i18n::Text(L"写入服务 DACL 失败，错误码 ") + std::to_wstring(sErr) +
                       sysclean::i18n::Text(L"（可能被厂商或安全软件驱动拦截）");
            return false;
        }

        SC_HANDLE hSvcRetry = OpenServiceW(scm, item.valueName.c_str(), SERVICE_CHANGE_CONFIG);
        DWORD retryErr = hSvcRetry ? ERROR_SUCCESS : GetLastError();

        // An open service handle retains its granted access after the DACL is restored.
        // Restore before changing the start type to minimize the permission change window.
        bool restored = SetServiceObjectSecurity(hDac, DACL_SECURITY_INFORMATION,
            reinterpret_cast<PSECURITY_DESCRIPTOR>(originalSdBuf.data())) != FALSE;
        DWORD restoreErr = restored ? ERROR_SUCCESS : GetLastError();
        if (!restored) {
            item.daclRestoreFailed = true;
            item.hasDenyConfigDacl = false;
            outError = sysclean::i18n::Text(L"警告：恢复原始服务 DACL 失败，错误码 ") + std::to_wstring(restoreErr);
            outError += sysclean::i18n::Text(L"；原始 DACL (SDDL): ") + recovery.detail;
        } else {
            item.hasDenyConfigDacl = true;
            if (!hSvcRetry) {
                outError = sysclean::i18n::Text(L"已临时移除 DACL 拒绝项，但重新打开服务配置仍失败，错误码 ") + std::to_wstring(retryErr);
            }
        }
        bool ok = restored && hSvcRetry && applyStartType(hSvcRetry);
        if (hSvcRetry) CloseServiceHandle(hSvcRetry);
        CloseServiceHandle(hDac);
        CloseServiceHandle(scm);
        return ok;
    }
    return false;
}

std::vector<RegistryDoctorItem> ScanRegistryDoctor(std::atomic<bool>& cancelFlag) {
    std::vector<RegistryDoctorItem> out;
    ScanContextMenuRoot(L"*\\shellex\\ContextMenuHandlers", sysclean::i18n::Text(L"文件右键"), out);
    ScanContextMenuRoot(L"Directory\\shellex\\ContextMenuHandlers", sysclean::i18n::Text(L"目录右键"), out);
    ScanContextMenuRoot(L"Directory\\Background\\shellex\\ContextMenuHandlers", sysclean::i18n::Text(L"空白处右键"), out);
    ScanContextMenuRoot(L"Folder\\shellex\\ContextMenuHandlers", sysclean::i18n::Text(L"文件夹右键"), out);
    ScanPathEnvHive(HKEY_CURRENT_USER, L"HKCU", L"Environment", out);
    ScanPathEnvHive(HKEY_LOCAL_MACHINE, L"HKLM", L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment", out);
    if (!cancelFlag.load()) ScanFirewallDeadRules(cancelFlag, out);
    if (!cancelFlag.load()) ScanBrokenFileAssocs(out);
    return out;
}

bool ToggleContextMenuHandler(RegistryDoctorItem& item, bool enable, std::wstring& outError) {
    outError.clear();
    HKEY root = nullptr;
    std::wstring sub;
    if (!ParseRegistryPath(item.regPath, root, sub)) {
        outError = sysclean::i18n::Text(L"无效的注册表路径");
        return false;
    }
    HKeyGuard hKey;
    LSTATUS st = RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ | KEY_SET_VALUE, &hKey);
    if (st != ERROR_SUCCESS) {
        outError = sysclean::i18n::Text(L"无法打开右键菜单注册表键，错误码 ") + std::to_wstring(st);
        return false;
    }
    std::wstring newVal = enable ? item.valueName : (L"-" + item.valueName);
    st = RegSetValueExW(hKey, nullptr, 0, REG_SZ, reinterpret_cast<const BYTE*>(newVal.c_str()),
                        static_cast<DWORD>((newVal.size() + 1) * sizeof(wchar_t)));
    if (st != ERROR_SUCCESS) {
        outError = sysclean::i18n::Text(L"修改右键菜单状态失败，错误码 ") + std::to_wstring(st);
        return false;
    }
    item.isDisabled = !enable;
    return true;
}

bool FixRegistryDoctorItems(
    std::vector<RegistryDoctorItem>& items,
    const std::wstring& backupDir,
    std::wstring& outBackupFile,
    size_t& outFixedCount,
    std::wstring& outError) {
    outBackupFile.clear();
    outFixedCount = 0;
    outError.clear();

    auto extractPathEntry = [](const RegistryDoctorItem& it) -> std::wstring {
        const std::wstring deadPrefix = sysclean::i18n::Text(L"目录已不存在: ");
        const std::wstring dupPrefix = sysclean::i18n::Text(L"重复条目: ");
        if (it.isDead && StartsWithI(it.targetDetail, deadPrefix)) {
            return Trim(it.targetDetail.substr(deadPrefix.size()));
        }
        if (it.isDuplicate && StartsWithI(it.targetDetail, dupPrefix)) {
            return Trim(it.targetDetail.substr(dupPrefix.size()));
        }
        size_t colon = it.targetDetail.find(L": ");
        if (colon != std::wstring::npos) {
            return Trim(it.targetDetail.substr(colon + 2));
        }
        return Trim(it.targetDetail);
    };

    std::vector<CleanItem> backupTargets;
    size_t selectedCount = 0;
    std::unordered_set<std::wstring> userDeadKeys, userDupKeys;
    std::unordered_set<std::wstring> sysDeadKeys, sysDupKeys;
    for (const auto& it : items) {
        if (!it.selected) continue;
        ++selectedCount;
        CleanItem ci;
        ci.path = it.regPath;
        ci.valueName = it.valueName;
        if (it.kind == DoctorItemKind::FirewallDeadRule || it.kind == DoctorItemKind::PathDeadOrDuplicate) {
            ci.actionKind = ItemActionKind::DeleteRegistryValue;
            if (it.kind == DoctorItemKind::PathDeadOrDuplicate) {
                std::wstring entry = extractPathEntry(it);
                std::wstring key = CanonicalKey(ExpandEnv(StripQuotes(entry)));
                if (!key.empty()) {
                    bool isUser = StartsWithI(it.regPath, L"HKCU\\");
                    if (it.isDuplicate && !it.isDead) {
                        (isUser ? userDupKeys : sysDupKeys).insert(key);
                    } else {
                        (isUser ? userDeadKeys : sysDeadKeys).insert(key);
                    }
                }
            }
        } else {
            ci.actionKind = ItemActionKind::DeleteRegistryKey;
        }
        backupTargets.push_back(std::move(ci));
    }
    if (backupTargets.empty()) return true;

    if (!scanners::ExportRegistryBackup(backupTargets, backupDir, outBackupFile, outError)) {
        return false;
    }

    // Apply selective PATH sanitizations atomically (preserving unchecked entries)
    auto cleanSelectedEnvPath = [&](HKEY root, const std::wstring& subKey,
                                    const std::unordered_set<std::wstring>& deadToRemove,
                                    const std::unordered_set<std::wstring>& dupToRemove,
                                    std::unordered_set<std::wstring>& removedDead,
                                    std::unordered_set<std::wstring>& removedDup) -> bool {
        if (deadToRemove.empty() && dupToRemove.empty()) return false;
        std::wstring raw;
        if (!ReadRegString(root, subKey, L"Path", 0, raw)) return false;

        std::unordered_set<std::wstring> seen;
        std::vector<std::wstring> kept;
        bool changed = false;

        size_t start = 0;
        while (start <= raw.size()) {
            size_t semi = raw.find(L';', start);
            std::wstring entry = Trim(semi == std::wstring::npos ? raw.substr(start) : raw.substr(start, semi - start));
            if (!entry.empty()) {
                std::wstring key = CanonicalKey(ExpandEnv(StripQuotes(entry)));
                if (deadToRemove.count(key) > 0) {
                    removedDead.insert(key);
                    changed = true;
                } else if (!seen.insert(key).second) {
                    if (dupToRemove.count(key) > 0) {
                        removedDup.insert(key);
                        changed = true;
                    } else {
                        kept.push_back(entry);
                    }
                } else {
                    kept.push_back(entry);
                }
            }
            if (semi == std::wstring::npos) break;
            start = semi + 1;
        }

        if (!changed) return false;

        std::wstring cleaned;
        for (size_t i = 0; i < kept.size(); ++i) {
            if (i > 0) cleaned.push_back(L';');
            cleaned += kept[i];
        }
        HKeyGuard hKey;
        if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_SET_VALUE, &hKey) != ERROR_SUCCESS) {
            removedDead.clear();
            removedDup.clear();
            return false;
        }
        LSTATUS st = RegSetValueExW(hKey, L"Path", 0, REG_EXPAND_SZ,
                                    reinterpret_cast<const BYTE*>(cleaned.c_str()),
                                    static_cast<DWORD>((cleaned.size() + 1) * sizeof(wchar_t)));
        if (st != ERROR_SUCCESS) {
            removedDead.clear();
            removedDup.clear();
            return false;
        }
        return true;
    };

    std::unordered_set<std::wstring> userRemovedDead, userRemovedDup;
    std::unordered_set<std::wstring> sysRemovedDead, sysRemovedDup;
    bool userPathOk = cleanSelectedEnvPath(HKEY_CURRENT_USER, L"Environment",
                                           userDeadKeys, userDupKeys, userRemovedDead, userRemovedDup);
    bool sysPathOk = cleanSelectedEnvPath(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
                                          sysDeadKeys, sysDupKeys, sysRemovedDead, sysRemovedDup);
    if (userPathOk || sysPathOk) {
        DWORD_PTR resMsg = 0;
        SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, reinterpret_cast<LPARAM>(L"Environment"),
                            SMTO_ABORTIFHUNG, 1000, &resMsg);
    }

    for (auto& it : items) {
        if (!it.selected) continue;
        if (it.kind == DoctorItemKind::PathDeadOrDuplicate) {
            std::wstring entry = extractPathEntry(it);
            std::wstring key = CanonicalKey(ExpandEnv(StripQuotes(entry)));
            bool isUser = StartsWithI(it.regPath, L"HKCU\\");
            bool fixed = false;
            if (it.isDuplicate && !it.isDead) {
                fixed = isUser ? (userPathOk && userRemovedDup.count(key) > 0)
                               : (sysPathOk && sysRemovedDup.count(key) > 0);
            } else {
                fixed = isUser ? (userPathOk && userRemovedDead.count(key) > 0)
                               : (sysPathOk && sysRemovedDead.count(key) > 0);
            }
            if (fixed) {
                ++outFixedCount;
                it.selected = false;
            }
            continue;
        }
        HKEY root = nullptr;
        std::wstring sub;
        if (!ParseRegistryPath(it.regPath, root, sub) || sub.empty()) continue;
        if (it.kind == DoctorItemKind::FirewallDeadRule) {
            HKeyGuard hKey;
            if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_SET_VALUE, &hKey) == ERROR_SUCCESS) {
                if (RegDeleteValueW(hKey, it.valueName.c_str()) == ERROR_SUCCESS) {
                    ++outFixedCount;
                    it.selected = false;
                }
            }
        } else {
            if (RegDeleteTreeW(root, sub.c_str()) == ERROR_SUCCESS) {
                ++outFixedCount;
                it.selected = false;
            }
        }
    }
    if (selectedCount > 0 && outFixedCount == 0) {
        outError = sysclean::i18n::Text(L"所选注册表异常项均未能修复");
        return false;
    }
    return true;
}

StartupMgrReport ScanStartupAndComponents(std::atomic<bool>& cancelFlag) {
    auto t0 = std::chrono::steady_clock::now();
    StartupMgrReport rep;
    rep.startupItems = ScanStartupItems(cancelFlag);
    if (!cancelFlag.load()) rep.doctorItems = ScanRegistryDoctor(cancelFlag);
    rep.durationSeconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return rep;
}

std::string StartupMgrReportToJson(const StartupMgrReport& report) {
    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"durationSeconds\": " << report.durationSeconds << ",\n";
    oss << "  \"startupCount\": " << report.startupItems.size() << ",\n";
    oss << "  \"doctorItemCount\": " << report.doctorItems.size() << ",\n";
    oss << "  \"sampleStartup\": [\n";
    size_t maxS = std::min<size_t>(report.startupItems.size(), 15);
    for (size_t i = 0; i < maxS; ++i) {
        const auto& s = report.startupItems[i];
        oss << "    { \"name\": \"" << JsonEscape(WideToUtf8(s.name))
            << "\", \"channel\": " << static_cast<int>(s.channel)
            << ", \"enabled\": " << (s.enabled ? "true" : "false")
            << ", \"missing\": " << (s.fileMissing ? "true" : "false") << " }"
            << (i + 1 < maxS ? "," : "") << "\n";
    }
    oss << "  ]\n}\n";
    return oss.str();
}

} // namespace sysclean
