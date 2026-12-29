#include <winsock2.h>
#include "ui/i18n.hpp"
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <knownfolders.h>
#include <lm.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <softpub.h>
#include <tlhelp32.h>
#include <wbemidl.h>
#include <wincrypt.h>
#include <winsvc.h>
#include <wintrust.h>

#include "sysclean/security_audit.hpp"
#include "engine/scanners.hpp"
#include "engine/win_utils.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace sysclean {

using namespace util;

namespace {

bool VerifyFileSignature(const std::wstring& path) {
    GUID policyGuid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_FILE_INFO fileInfo = {};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = path.c_str();

    WINTRUST_DATA wtd = {};
    wtd.cbStruct = sizeof(wtd);
    wtd.dwUIChoice = WTD_UI_NONE;
    wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtd.dwUnionChoice = WTD_CHOICE_FILE;
    wtd.pFile = &fileInfo;
    wtd.dwStateAction = WTD_STATEACTION_VERIFY;
    wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

    LONG status = WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policyGuid, &wtd);
    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policyGuid, &wtd);
    return status == ERROR_SUCCESS;
}

std::wstring GetPidImagePath(DWORD pid) {
    if (pid <= 4) return L"System";
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProc) return {};
    wchar_t buf[MAX_PATH] = {};
    DWORD len = MAX_PATH;
    std::wstring out;
    if (QueryFullProcessImageNameW(hProc, 0, buf, &len)) {
        out.assign(buf, len);
    }
    CloseHandle(hProc);
    return out;
}

std::wstring FormatHotkeyCode(WORD hk) {
    BYTE vk = LOBYTE(hk);
    BYTE mods = HIBYTE(hk);
    std::wstring s;
    if (mods & HOTKEYF_CONTROL) s += L"Ctrl+";
    if (mods & HOTKEYF_SHIFT) s += L"Shift+";
    if (mods & HOTKEYF_ALT) s += L"Alt+";
    if (vk >= 'A' && vk <= 'Z') s.push_back(static_cast<wchar_t>(vk));
    else if (vk >= '0' && vk <= '9') s.push_back(static_cast<wchar_t>(vk));
    else if (vk >= VK_F1 && vk <= VK_F12) s += L"F" + std::to_wstring(vk - VK_F1 + 1);
    else s += L"VK(" + std::to_wstring(vk) + L")";
    return s;
}

void AuditInjectedDlls(SecurityAuditReport& rep) {
    wchar_t selfPath[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, selfPath, MAX_PATH);
    std::wstring winDir = ToLower(GetWindowsDir()) + L"\\";

    HANDLE snap = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 5; ++attempt) {
        snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
        if (snap != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_BAD_LENGTH) break;
        Sleep(5);
    }
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W me = {};
        me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me)) {
            do {
                std::wstring mPath = me.szExePath;
                if (EqualsI(mPath, selfPath)) continue;
                if (StartsWithI(ToLower(mPath), winDir + L"system32\\") ||
                    StartsWithI(ToLower(mPath), winDir + L"syswow64\\") ||
                    StartsWithI(ToLower(mPath), winDir + L"winsxs\\")) {
                    continue;
                }
                bool signedOk = VerifyFileSignature(mPath);
                SecurityFinding f;
                f.dimension = AuditDimension::InputAndHooks;
                f.risk = signedOk ? AuditRisk::Notice : AuditRisk::High;
                f.categoryLabel = sysclean::i18n::Text(L"注入 DLL");
                f.title = std::wstring(me.szModule) + (signedOk ? sysclean::i18n::Text(L"（第三方签名 DLL）") : sysclean::i18n::Text(L"（未签名注入 DLL）"));
                f.detail = sysclean::i18n::Text(L"已加载到本 GUI 进程，可能来自全局 Hook（取词/覆盖层/截图或监控组件）");
                f.targetPath = mPath;
                f.canRemediate = false;
                rep.findings.push_back(std::move(f));
                ++rep.loaded3rdPartyDllCount;
            } while (Module32NextW(snap, &me));
        }
        CloseHandle(snap);
    }

    // AppInit_DLLs check (64-bit & WOW6432Node)
    std::unordered_set<std::wstring> seenAppInit;
    for (const REGSAM wowFlag : {REGSAM(KEY_WOW64_64KEY), REGSAM(KEY_WOW64_32KEY)}) {
        const std::wstring subKey = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows";
        std::wstring appInit;
        if (ReadRegString(HKEY_LOCAL_MACHINE, subKey, L"AppInit_DLLs", wowFlag, appInit) &&
            !Trim(appInit).empty()) {
            std::wstring trimmedAppInit = Trim(appInit);
            if (!seenAppInit.insert(ToLower(trimmedAppInit)).second) continue;
            SecurityFinding f;
            f.dimension = AuditDimension::InputAndHooks;
            f.risk = AuditRisk::High;
            f.categoryLabel = L"AppInit_DLLs";
            f.title = std::wstring(sysclean::i18n::Text(L"检测到全局注入配置 AppInit_DLLs")) +
                      (wowFlag == KEY_WOW64_32KEY ? L" (WOW6432Node)" : L"");
            f.detail = sysclean::i18n::Text(L"所有加载 user32.dll 的桌面程序都会被动注入: ") + appInit;
            f.targetPath = (wowFlag == KEY_WOW64_32KEY)
                               ? L"HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Windows"
                               : L"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows";
            f.valueName = L"AppInit_DLLs";
            f.canRemediate = !rep.governance.PolicyMutationBlocked();
            f.remediationKind = AuditRemediationKind::DeleteRegValue;
            rep.findings.push_back(std::move(f));
        }
    }
}

void AuditGlobalHotkeysAndInput(SecurityAuditReport& rep) {
    struct HotkeySpec {
        UINT mods;
        UINT vk;
        const wchar_t* label;
    };
    const HotkeySpec kProbes[] = {
        {0, VK_SNAPSHOT, sysclean::i18n::Text(L"PrtSc (截图)")},
        {MOD_ALT, VK_SNAPSHOT, L"Alt+PrtSc"},
        {MOD_CONTROL | MOD_ALT, 'A', sysclean::i18n::Text(L"Ctrl+Alt+A (QQ/微信截图)")},
        {MOD_CONTROL | MOD_SHIFT, 'S', L"Ctrl+Shift+S"},
        {MOD_CONTROL | MOD_ALT, 'S', L"Ctrl+Alt+S"},
        {MOD_ALT, 'S', L"Alt+S"},
        {MOD_CONTROL | MOD_ALT, 'Z', L"Ctrl+Alt+Z"},
        {MOD_CONTROL | MOD_ALT, 'W', L"Ctrl+Alt+W"},
        {MOD_CONTROL | MOD_SHIFT, 'C', L"Ctrl+Shift+C"},
        {MOD_CONTROL | MOD_SHIFT, 'X', L"Ctrl+Shift+X"},
        {MOD_CONTROL | MOD_ALT, 'X', L"Ctrl+Alt+X"},
        {MOD_CONTROL | MOD_ALT, 'Q', L"Ctrl+Alt+Q"},
        {MOD_ALT, 'Q', L"Alt+Q"},
        {MOD_CONTROL | MOD_ALT, 'D', L"Ctrl+Alt+D"},
        {MOD_CONTROL | MOD_ALT, 'F', L"Ctrl+Alt+F"},
        {MOD_CONTROL | MOD_SHIFT, 'A', L"Ctrl+Shift+A"},
        {MOD_CONTROL | MOD_ALT, 'C', L"Ctrl+Alt+C"},
        {MOD_ALT, 'A', L"Alt+A"}
    };

    for (const auto& p : kProbes) {
        if (!RegisterHotKey(nullptr, 0xBFFF, p.mods | MOD_NOREPEAT, p.vk)) {
            if (GetLastError() == ERROR_HOTKEY_ALREADY_REGISTERED) {
                SecurityFinding f;
                f.dimension = AuditDimension::InputAndHooks;
                f.risk = AuditRisk::Info;
                f.categoryLabel = sysclean::i18n::Text(L"全局热键占用");
                f.title = std::wstring(p.label) + sysclean::i18n::Text(L" 已被后台程序抢占");
                f.detail = sysclean::i18n::Text(L"其他正在运行的软件注册了该全局快捷键（常见于截图/聊天/翻译工具）");
                f.canRemediate = false;
                rep.findings.push_back(std::move(f));
                ++rep.occupiedHotkeyCount;
            }
        } else {
            UnregisterHotKey(nullptr, 0xBFFF);
        }
    }

    // Check .lnk hidden Hotkeys on Desktop & Start Menu
    ComGuard com(COINIT_APARTMENTTHREADED);
    for (const auto& dir : {GetKnownFolder(FOLDERID_Desktop), GetKnownFolder(FOLDERID_Programs)}) {
        if (dir.empty() || !IsDirectoryRaw(dir)) continue;
        WIN32_FIND_DATAW wfd = {};
        FindGuard fg(FindFirstFileW(JoinPath(dir, L"*.lnk").c_str(), &wfd));
        if (!fg.valid()) continue;
        do {
            std::wstring lnkPath = JoinPath(dir, wfd.cFileName);
            IShellLinkW* psl = nullptr;
            if (SUCCEEDED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW, reinterpret_cast<void**>(&psl))) && psl) {
                IPersistFile* ppf = nullptr;
                if (SUCCEEDED(psl->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(&ppf))) && ppf) {
                    if (SUCCEEDED(ppf->Load(lnkPath.c_str(), STGM_READ))) {
                        WORD hk = 0;
                        if (SUCCEEDED(psl->GetHotkey(&hk)) && hk != 0) {
                            SecurityFinding f;
                            f.dimension = AuditDimension::InputAndHooks;
                            f.risk = AuditRisk::Notice;
                            f.categoryLabel = sysclean::i18n::Text(L"快捷方式热键");
                            f.title = std::wstring(wfd.cFileName) + sysclean::i18n::Text(L" 绑定了热键 ") + FormatHotkeyCode(hk);
                            f.detail = sysclean::i18n::Text(L"Explorer 会全局拦截此快捷方式热键，可能导致对应按键延迟或失灵");
                            f.targetPath = lnkPath;
                            f.canRemediate = !rep.governance.PolicyMutationBlocked();
                            f.remediationKind = AuditRemediationKind::ClearShortcutHotkey;
                            rep.findings.push_back(std::move(f));
                        }
                    }
                    ppf->Release();
                }
                psl->Release();
            }
        } while (FindNextFileW(fg, &wfd));
    }

    // Scancode Map & NoWinKeys
    HKeyGuard hKb;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Keyboard Layout", 0, KEY_READ, &hKb) == ERROR_SUCCESS) {
        DWORD sz = 0;
        if (RegQueryValueExW(hKb, L"Scancode Map", nullptr, nullptr, nullptr, &sz) == ERROR_SUCCESS && sz > 0) {
            SecurityFinding f;
            f.dimension = AuditDimension::InputAndHooks;
            f.risk = AuditRisk::Notice;
            f.categoryLabel = sysclean::i18n::Text(L"硬件键位重映射");
            f.title = sysclean::i18n::Text(L"检测到注册表 Scancode Map 按键映射");
            f.detail = sysclean::i18n::Text(L"系统存在硬件级按键屏蔽或重映射（常见于旧游戏工具禁用 Win 键未还原）");
            f.targetPath = L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Keyboard Layout";
            f.valueName = L"Scancode Map";
            f.canRemediate = !rep.governance.PolicyMutationBlocked();
            f.remediationKind = AuditRemediationKind::DeleteRegValue;
            rep.findings.push_back(std::move(f));
        }
    }

    DWORD noWin = 0;
    if (ReadRegDword(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoWinKeys", 0, noWin) && noWin == 1) {
        SecurityFinding f;
        f.dimension = AuditDimension::InputAndHooks;
        f.risk = AuditRisk::High;
        f.categoryLabel = sysclean::i18n::Text(L"按键限制策略");
        f.title = sysclean::i18n::Text(L"Win 徽标键组合快捷键已被策略禁用 (NoWinKeys)");
        f.targetPath = L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer";
        f.valueName = L"NoWinKeys";
        f.canRemediate = !rep.governance.PolicyMutationBlocked();
        f.remediationKind = AuditRemediationKind::DeleteRegValue;
        rep.findings.push_back(std::move(f));
    }

    // Clipboard locker / owner
    HWND clipOwner = GetOpenClipboardWindow();
    HWND clipWnd = clipOwner ? clipOwner : GetClipboardOwner();
    if (clipWnd) {
        DWORD pid = 0;
        GetWindowThreadProcessId(clipWnd, &pid);
        std::wstring img = GetPidImagePath(pid);
        if (!img.empty() && pid != GetCurrentProcessId()) {
            SecurityFinding f;
            f.dimension = AuditDimension::InputAndHooks;
            f.risk = clipOwner ? AuditRisk::Notice : AuditRisk::Info;
            f.categoryLabel = sysclean::i18n::Text(L"剪贴板占用");
            f.title = (clipOwner ? sysclean::i18n::Text(L"剪贴板正被独占锁定: ") : sysclean::i18n::Text(L"当前剪贴板数据持有者: ")) + GetFileName(img);
            f.detail = L"PID " + std::to_wstring(pid) + sysclean::i18n::Text(L" · 若截图粘贴失败可排查此进程");
            f.targetPath = img;
            f.canRemediate = false;
            rep.findings.push_back(std::move(f));
        }
    }
}

std::wstring ExplainBrowserPolicy(const std::wstring& valName) {
    std::wstring low = ToLower(valName);
    if (low.find(L"extensioninstallforcelist") != std::wstring::npos) return L"强制静默安装且禁止用户卸载的扩展";
    if (low.find(L"homepage") != std::wstring::npos) return L"强行锁定浏览器主页";
    if (low.find(L"restoreonstartup") != std::wstring::npos) return L"强行锁定启动时打开的网页";
    if (low.find(L"defaultsearchprovider") != std::wstring::npos) return L"强行锁定默认搜索引擎";
    if (low.find(L"proxy") != std::wstring::npos) return L"强制浏览器走指定代理";
    if (low.find(L"updatedefault") != std::wstring::npos) return L"阻止浏览器自动安全更新";
    return sysclean::i18n::Text(L"存在组策略项，会触发浏览器显示“由贵组织管理”");
}

void ScanPolicyTree(HKEY root, const wchar_t* hiveLabel, const std::wstring& subKey, const wchar_t* browserLabel,
                    bool isEntManaged, REGSAM wowFlag, std::unordered_set<std::wstring>& seen,
                    SecurityAuditReport& rep, int depth = 0) {
    if (depth > 3) return;
    HKeyGuard hKey;
    if (RegOpenKeyExW(root, subKey.c_str(), 0, KEY_READ | wowFlag, &hKey) != ERROR_SUCCESS) return;

    std::vector<wchar_t> valNameBuf(512, L'\0');
    std::vector<BYTE> dataBuf(2048, 0);
    for (DWORD i = 0; i < 200; ++i) {
        DWORD vLen = static_cast<DWORD>(valNameBuf.size());
        DWORD dLen = static_cast<DWORD>(dataBuf.size());
        DWORD type = 0;
        LSTATUS st = RegEnumValueW(hKey, i, valNameBuf.data(), &vLen, nullptr, &type, dataBuf.data(), &dLen);
        int retries = 0;
        while (st == ERROR_MORE_DATA && retries < 4) {
            ++retries;
            if (dLen > dataBuf.size()) {
                if (dLen > 1024 * 1024) break;
                dataBuf.assign(dLen + sizeof(wchar_t), 0);
            } else if (valNameBuf.size() < 16384) {
                valNameBuf.assign(valNameBuf.size() * 2, L'\0');
            } else {
                break;
            }
            vLen = static_cast<DWORD>(valNameBuf.size());
            dLen = static_cast<DWORD>(dataBuf.size());
            st = RegEnumValueW(hKey, i, valNameBuf.data(), &vLen, nullptr, &type, dataBuf.data(), &dLen);
        }
        if (st == ERROR_NO_MORE_ITEMS) break;
        if (st != ERROR_SUCCESS) continue;

        std::wstring vn(valNameBuf.data(), vLen);
        std::wstring valStr;
        if ((type == REG_SZ || type == REG_EXPAND_SZ) && dLen >= sizeof(wchar_t)) {
            size_t wcharCount = dLen / sizeof(wchar_t);
            const wchar_t* wData = reinterpret_cast<const wchar_t*>(dataBuf.data());
            while (wcharCount > 0 && wData[wcharCount - 1] == L'\0') --wcharCount;
            valStr.assign(wData, wcharCount);
        }

        std::wstring fullReg = std::wstring(hiveLabel) + L"\\" + subKey;
        std::wstring dedupKey = ToLower(fullReg) + L"|" + ToLower(vn) + L"|" + ToLower(valStr);
        if (!seen.insert(dedupKey).second) continue;

        SecurityFinding f;
        f.dimension = AuditDimension::BrowserAndOsPolicies;
        f.risk = isEntManaged ? AuditRisk::Info : AuditRisk::High;
        f.categoryLabel = browserLabel;
        f.title = std::wstring(browserLabel) + sysclean::i18n::Text(L" 策略: ") + (vn.empty() ? sysclean::i18n::Text(L"(默认)") : vn);
        f.detail = isEntManaged ? sysclean::i18n::Text(L"发现浏览器策略值；来源未核验，受管或状态未知时仅只读展示") : ExplainBrowserPolicy(subKey + L"\\" + vn);
        if (!valStr.empty()) f.detail += L" = " + valStr;
        f.targetPath = fullReg;
        f.valueName = vn;
        f.canRemediate = !isEntManaged;
        f.remediationKind = AuditRemediationKind::DeleteRegValue;
        rep.findings.push_back(std::move(f));
        ++rep.browserPolicyCount;
    }

    wchar_t childName[256] = {};
    for (DWORD i = 0; i < 64; ++i) {
        DWORD len = 256;
        if (RegEnumKeyExW(hKey, i, childName, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        ScanPolicyTree(root, hiveLabel, subKey + L"\\" + std::wstring(childName, len), browserLabel, isEntManaged, wowFlag, seen, rep, depth + 1);
    }
}

void AuditBrowserAndOsPolicies(SecurityAuditReport& rep) {
    bool isEnt = rep.governance.PolicyMutationBlocked();
    struct PolicyTarget {
        const wchar_t* sub;
        const wchar_t* label;
    };
    const PolicyTarget kTargets[] = {
        {L"SOFTWARE\\Policies\\Google\\Chrome", L"Chrome"},
        {L"SOFTWARE\\Policies\\Microsoft\\Edge", L"Edge"},
        {L"SOFTWARE\\Policies\\BraveSoftware\\Brave", L"Brave"},
        {L"SOFTWARE\\Policies\\Mozilla\\Firefox", L"Firefox"}
    };
    std::unordered_set<std::wstring> seenPolicies;
    for (const auto& t : kTargets) {
        for (const REGSAM wowFlag : {REGSAM(KEY_WOW64_64KEY), REGSAM(KEY_WOW64_32KEY)}) {
            ScanPolicyTree(HKEY_LOCAL_MACHINE, L"HKLM", t.sub, t.label, isEnt, wowFlag, seenPolicies, rep);
            ScanPolicyTree(HKEY_CURRENT_USER, L"HKCU", t.sub, t.label, isEnt, wowFlag, seenPolicies, rep);
        }
    }

    // OS Restrictions
    struct DwordCheck {
        HKEY root;
        const wchar_t* hive;
        const wchar_t* sub;
        const wchar_t* val;
        const wchar_t* title;
    };
    const DwordCheck kOsChecks[] = {
        {HKEY_CURRENT_USER, L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", L"DisableTaskMgr", sysclean::i18n::Text(L"任务管理器已被策略禁用")},
        {HKEY_CURRENT_USER, L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", L"DisableRegistryTools", sysclean::i18n::Text(L"注册表编辑器已被策略禁用")},
        {HKEY_CURRENT_USER, L"HKCU", L"Software\\Policies\\Microsoft\\Windows\\System", L"DisableCMD", sysclean::i18n::Text(L"命令行提示符 (CMD) 已被策略禁用")},
        {HKEY_LOCAL_MACHINE, L"HKLM", L"SOFTWARE\\Policies\\Microsoft\\Windows Defender", L"DisableAntiSpyware", sysclean::i18n::Text(L"Windows Defender 已被组策略关闭")}
    };
    for (const auto& c : kOsChecks) {
        DWORD v = 0;
        if (ReadRegDword(c.root, c.sub, c.val, 0, v) && v != 0) {
            SecurityFinding f;
            f.dimension = AuditDimension::BrowserAndOsPolicies;
            f.risk = isEnt ? AuditRisk::Info : AuditRisk::High;
            f.categoryLabel = sysclean::i18n::Text(L"系统功能限制");
            f.title = c.title;
            f.detail = isEnt ? sysclean::i18n::Text(L"企业策略管控（只读）") : sysclean::i18n::Text(L"观察到限制策略值；无法证明其来源或是否恶意");
            f.targetPath = std::wstring(c.hive) + L"\\" + c.sub;
            f.valueName = c.val;
            f.canRemediate = !isEnt;
            f.remediationKind = AuditRemediationKind::DeleteRegValue;
            rep.findings.push_back(std::move(f));
        }
    }

    std::wstring wuServer;
    if (ReadRegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate", L"WUServer", 0, wuServer) && !wuServer.empty()) {
        SecurityFinding f;
        f.dimension = AuditDimension::BrowserAndOsPolicies;
        f.risk = isEnt ? AuditRisk::Info : AuditRisk::High;
        f.categoryLabel = sysclean::i18n::Text(L"Windows 更新劫持");
        f.title = sysclean::i18n::Text(L"检测到自定义 WUServer 更新服务器");
        f.detail = wuServer;
        f.targetPath = L"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate";
        f.valueName = L"WUServer";
        f.canRemediate = !isEnt;
        f.remediationKind = AuditRemediationKind::DeleteRegValue;
        rep.findings.push_back(std::move(f));
    }

    // Defender Exclusions audit
    for (const auto& sub : {L"Paths", L"Processes", L"Extensions"}) {
        std::wstring exKey = std::wstring(L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\") + sub;
        HKeyGuard hEx;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, exKey.c_str(), 0, KEY_READ, &hEx) == ERROR_SUCCESS) {
            wchar_t vn[512] = {};
            for (DWORD i = 0; i < 128; ++i) {
                DWORD len = 512;
                LSTATUS st = RegEnumValueW(hEx, i, vn, &len, nullptr, nullptr, nullptr, nullptr);
                if (st != ERROR_SUCCESS && st != ERROR_MORE_DATA) break;
                if (st != ERROR_SUCCESS) continue;
                SecurityFinding f;
                f.dimension = AuditDimension::BrowserAndOsPolicies;
                f.risk = AuditRisk::Notice;
                f.categoryLabel = sysclean::i18n::Text(L"Defender 白名单");
                f.title = std::wstring(sysclean::i18n::Text(L"Defender 排除项 (")) + sub + L"): " + std::wstring(vn, len);
                f.detail = sysclean::i18n::Text(L"杀毒软件不会扫描此项（请确认是否为您主动添加）");
                f.targetPath = L"HKLM\\" + exKey;
                f.valueName.assign(vn, len);
                f.canRemediate = false; // Read-only safety: never touch Defender policy silently
                rep.findings.push_back(std::move(f));
            }
        }
    }
}

void AuditRemoteTcpAndPersistence(SecurityAuditReport& rep) {
    // 1. RDP check
    DWORD fDeny = 1;
    if (ReadRegDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Terminal Server", L"fDenyTSConnections", 0, fDeny) && fDeny == 0) {
        SecurityFinding f;
        f.dimension = AuditDimension::RemoteCertsAndPersistence;
        f.risk = AuditRisk::Notice;
        f.categoryLabel = sysclean::i18n::Text(L"系统远程桌面");
        f.title = sysclean::i18n::Text(L"RDP 远程桌面服务已开启");
        f.detail = sysclean::i18n::Text(L"允许远程通过 3389 端口接入本机");
        f.canRemediate = false;
        rep.findings.push_back(std::move(f));
    }

    // 2. Remote control & RMM services
    const wchar_t* kRemoteSvcs[] = {
        L"WinRM", L"sshd", L"RemoteRegistry",
        L"SunloginService", L"ToDesk_Service", L"TeamViewer", L"AnyDesk",
        L"RustDesk", L"tvnserver", L"uvnc_service", L"Mesh Agent"
    };
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm) {
        for (const wchar_t* name : kRemoteSvcs) {
            SC_HANDLE hSvc = OpenServiceW(scm, name, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
            if (!hSvc) continue;
            SERVICE_STATUS ss = {};
            if (QueryServiceStatus(hSvc, &ss) && ss.dwCurrentState == SERVICE_RUNNING) {
                SecurityFinding f;
                f.dimension = AuditDimension::RemoteCertsAndPersistence;
                f.risk = AuditRisk::Notice;
                f.categoryLabel = sysclean::i18n::Text(L"远控/远程服务");
                f.title = std::wstring(sysclean::i18n::Text(L"远控服务正在运行: ")) + name;
                f.detail = sysclean::i18n::Text(L"请确认该远程管理服务是您本人安装与授权");
                f.canRemediate = false;
                rep.findings.push_back(std::move(f));
            }
            CloseServiceHandle(hSvc);
        }
        CloseServiceHandle(scm);
    }

    // 3. Active External Established TCP Connections
    DWORD sz = 0;
    GetExtendedTcpTable(nullptr, &sz, TRUE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (sz > 0) {
        std::vector<BYTE> buf(sz + 4096);
        sz = static_cast<DWORD>(buf.size());
        if (GetExtendedTcpTable(buf.data(), &sz, TRUE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
            auto* tbl = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
            size_t shown = 0;
            for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                const auto& row = tbl->table[i];
                if (row.dwState != MIB_TCP_STATE_ESTAB) continue;
                BYTE b0 = static_cast<BYTE>(row.dwRemoteAddr & 0xFF);
                if (b0 == 127 || row.dwRemoteAddr == 0) continue; // Skip loopback

                ++rep.externalTcpCount;
                if (shown < 25) {
                    wchar_t ipBuf[64] = {};
                    IN_ADDR remAddr;
                    remAddr.S_un.S_addr = row.dwRemoteAddr;
                    InetNtopW(AF_INET, &remAddr, ipBuf, 64);
                    USHORT rPort = ntohs(static_cast<u_short>(row.dwRemotePort));
                    std::wstring proc = GetPidImagePath(row.dwOwningPid);

                    SecurityFinding f;
                    f.dimension = AuditDimension::RemoteCertsAndPersistence;
                    f.risk = AuditRisk::Info;
                    f.categoryLabel = sysclean::i18n::Text(L"外部 TCP 连接");
                    f.title = (proc.empty() ? (L"PID " + std::to_wstring(row.dwOwningPid)) : GetFileName(proc)) +
                              L" → " + ipBuf + L":" + std::to_wstring(rPort);
                    f.detail = proc.empty() ? sysclean::i18n::Text(L"外部活跃长连接") : proc;
                    f.targetPath = proc;
                    f.canRemediate = false;
                    rep.findings.push_back(std::move(f));
                    ++shown;
                }
            }
        }
    }

    // 4. Local Root CA certificate audit (read-only)
    HCERTSTORE hStore = CertOpenSystemStoreW(0, L"ROOT");
    if (hStore) {
        PCCERT_CONTEXT pCert = nullptr;
        while ((pCert = CertEnumCertificatesInStore(hStore, pCert)) != nullptr) {
            wchar_t subj[256] = {};
            CertGetNameStringW(pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, subj, 256);
            std::wstring s = subj;
            std::wstring low = ToLower(s);
            bool flagged = (low.find(L"fiddler") != std::wstring::npos ||
                            low.find(L"do_not_trust") != std::wstring::npos ||
                            low.find(L"mitmproxy") != std::wstring::npos ||
                            low.find(L"charles") != std::wstring::npos ||
                            low.find(L"adguard") != std::wstring::npos ||
                            low.find(L"clash") != std::wstring::npos ||
                            low.find(L"burp") != std::wstring::npos ||
                            low.find(L"proxy") != std::wstring::npos);
            if (flagged) {
                BYTE hash[20] = {};
                DWORD hLen = 20;
                CertGetCertificateContextProperty(pCert, CERT_SHA1_HASH_PROP_ID, hash, &hLen);
                wchar_t hex[48] = {};
                for (DWORD k = 0; k < hLen; ++k) swprintf(hex + k * 2, 4, L"%02X", hash[k]);

                SecurityFinding f;
                f.dimension = AuditDimension::RemoteCertsAndPersistence;
                f.risk = AuditRisk::Notice;
                f.categoryLabel = sysclean::i18n::Text(L"自定义根证书");
                f.title = sysclean::i18n::Text(L"受信任代理/抓包根证书: ") + s;
                f.detail = std::wstring(L"SHA1: ") + hex + sysclean::i18n::Text(L" · 具备 HTTPS 流量解密能力（只读审计）");
                f.canRemediate = false;
                rep.findings.push_back(std::move(f));
                ++rep.suspiciousRootCaCount;
            }
        }
        CertCloseStore(hStore, 0);
    }

    // 5. WinINet Proxy & hidden AutoConfigURL (PAC)
    const std::wstring inetSub = L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    std::wstring pacUrl, proxySrv;
    DWORD proxyEnable = 0;
    ReadRegDword(HKEY_CURRENT_USER, inetSub, L"ProxyEnable", 0, proxyEnable);
    ReadRegString(HKEY_CURRENT_USER, inetSub, L"AutoConfigURL", 0, pacUrl);
    ReadRegString(HKEY_CURRENT_USER, inetSub, L"ProxyServer", 0, proxySrv);
    if (!Trim(pacUrl).empty()) {
        SecurityFinding f;
        f.dimension = AuditDimension::RemoteCertsAndPersistence;
        f.risk = AuditRisk::Notice;
        f.categoryLabel = sysclean::i18n::Text(L"PAC 代理脚本");
        f.title = sysclean::i18n::Text(L"检测到自动代理配置脚本 (AutoConfigURL)");
        f.detail = pacUrl;
        f.targetPath = L"HKCU\\" + inetSub;
        f.valueName = L"AutoConfigURL";
        f.canRemediate = !rep.governance.PolicyMutationBlocked();
        f.remediationKind = AuditRemediationKind::DeleteRegValue;
        rep.findings.push_back(std::move(f));
    }
    if (proxyEnable == 1 && !proxySrv.empty()) {
        SecurityFinding f;
        f.dimension = AuditDimension::RemoteCertsAndPersistence;
        f.risk = AuditRisk::Info;
        f.categoryLabel = sysclean::i18n::Text(L"系统代理");
        f.title = sysclean::i18n::Text(L"系统代理已开启: ") + proxySrv;
        f.detail = sysclean::i18n::Text(L"当前 WinINet HTTP 代理配置");
        f.canRemediate = false;
        rep.findings.push_back(std::move(f));
    }

    // 5b. hosts file mappings (read-only)
    {
        std::wstring hostsPath = JoinPath(GetWindowsDir(), L"System32\\drivers\\etc\\hosts");
        HANDLE hHosts = CreateFileW(hostsPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hHosts != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER sz = {};
            GetFileSizeEx(hHosts, &sz);
            if (sz.QuadPart > 0 && sz.QuadPart < 1024 * 1024) {
                std::string text(static_cast<size_t>(sz.QuadPart), '\0');
                DWORD rd = 0;
                if (ReadFile(hHosts, text.data(), static_cast<DWORD>(text.size()), &rd, nullptr)) {
                    text.resize(rd);
                    std::istringstream iss(text);
                    std::string line;
                    size_t reported = 0;
                    while (std::getline(iss, line) && reported < 30) {
                        size_t hash = line.find('#');
                        if (hash != std::string::npos) line.resize(hash);
                        std::wstring w = Trim(Utf8ToWide(line));
                        if (w.empty()) continue;
                        std::wstring lw = ToLower(w);
                        if (lw.find(L"localhost") != std::wstring::npos) continue;
                        SecurityFinding f;
                        f.dimension = AuditDimension::RemoteCertsAndPersistence;
                        f.risk = AuditRisk::Notice;
                        f.categoryLabel = sysclean::i18n::Text(L"hosts 劫持审计");
                        f.title = sysclean::i18n::Text(L"hosts 自定义域名映射: ") + w;
                        f.detail = sysclean::i18n::Text(L"该映射会让域名直接解析到指定 IP（常见于代理/广告拦截/劫持，只读展示）");
                        f.targetPath = hostsPath;
                        f.canRemediate = false;
                        rep.findings.push_back(std::move(f));
                        ++reported;
                    }
                }
            }
            CloseHandle(hHosts);
        }
    }

    // 6. IFEO Debugger hijack check (64-bit & WOW6432Node)
    const std::wstring ifeoBase = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options";
    std::unordered_set<std::wstring> seenIfeo;
    for (const REGSAM wowFlag : {REGSAM(KEY_WOW64_64KEY), REGSAM(KEY_WOW64_32KEY)}) {
        HKeyGuard hIfeo;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, ifeoBase.c_str(), 0, KEY_READ | wowFlag, &hIfeo) == ERROR_SUCCESS) {
            wchar_t subName[256] = {};
            for (DWORD i = 0; i < 1024; ++i) {
                DWORD len = 256;
                if (RegEnumKeyExW(hIfeo, i, subName, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                std::wstring dbg;
                std::wstring name(subName, len);
                std::wstring childSub = ifeoBase + L"\\" + name;
                if (ReadRegString(HKEY_LOCAL_MACHINE, childSub, L"Debugger", wowFlag, dbg) && !dbg.empty()) {
                    if (!seenIfeo.insert(ToLower(name) + L"|" + ToLower(dbg)).second) continue;
                    SecurityFinding f;
                    f.dimension = AuditDimension::RemoteCertsAndPersistence;
                    f.risk = AuditRisk::High;
                    f.categoryLabel = sysclean::i18n::Text(L"IFEO 映像劫持");
                    f.title = name + sysclean::i18n::Text(L" 存在 Debugger 劫持") +
                              (wowFlag == KEY_WOW64_32KEY ? L" (WOW6432Node)" : L"");
                    f.detail = sysclean::i18n::Text(L"启动该程序时将被重定向到: ") + dbg;
                    f.targetPath = (wowFlag == KEY_WOW64_32KEY)
                                       ? (L"HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\" + name)
                                       : (L"HKLM\\" + childSub);
                    f.valueName = L"Debugger";
                    f.canRemediate = !rep.governance.PolicyMutationBlocked();
                    f.remediationKind = AuditRemediationKind::DeleteRegValue;
                    rep.findings.push_back(std::move(f));
                }
            }
        }
    }

    // 7. WMI permanent event subscriptions (root\subscription)
    {
        ComGuard com(COINIT_MULTITHREADED);
        HRESULT hrSec = CoInitializeSecurity(nullptr, -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_DEFAULT,
                                             RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE, nullptr);
        if (SUCCEEDED(hrSec) || hrSec == RPC_E_TOO_LATE) {
            IWbemLocator* pLoc = nullptr;
            if (SUCCEEDED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator, reinterpret_cast<void**>(&pLoc))) && pLoc) {
                IWbemServices* pSvc = nullptr;
                BSTR ns = SysAllocString(L"ROOT\\SUBSCRIPTION");
                if (SUCCEEDED(pLoc->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &pSvc)) && pSvc) {
                    CoSetProxyBlanket(pSvc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                                      RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
                    IEnumWbemClassObject* pEnum = nullptr;
                    BSTR ql = SysAllocString(L"WQL");
                    BSTR q = SysAllocString(L"SELECT Name, CommandLineTemplate FROM CommandLineEventConsumer");
                    if (SUCCEEDED(pSvc->ExecQuery(ql, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &pEnum)) && pEnum) {
                        IWbemClassObject* obj = nullptr;
                        ULONG ret = 0;
                        while (SUCCEEDED(pEnum->Next(2000, 1, &obj, &ret)) && ret > 0 && obj) {
                            VARIANT vName, vCmd;
                            VariantInit(&vName);
                            VariantInit(&vCmd);
                            obj->Get(L"Name", 0, &vName, nullptr, nullptr);
                            obj->Get(L"CommandLineTemplate", 0, &vCmd, nullptr, nullptr);
                            std::wstring nm = (vName.vt == VT_BSTR && vName.bstrVal) ? vName.bstrVal : L"";
                            std::wstring cmd = (vCmd.vt == VT_BSTR && vCmd.bstrVal) ? vCmd.bstrVal : L"";
                            if (!nm.empty() && !EqualsI(nm, L"SCM Event Log Consumer")) {
                                SecurityFinding f;
                                f.dimension = AuditDimension::RemoteCertsAndPersistence;
                                f.risk = AuditRisk::High;
                                f.categoryLabel = sysclean::i18n::Text(L"WMI 永久驻留");
                                f.title = sysclean::i18n::Text(L"自定义 WMI 事件消费者: ") + nm;
                                f.detail = sysclean::i18n::Text(L"隐蔽无文件驻留命令: ") + cmd;
                                f.canRemediate = false;
                                rep.findings.push_back(std::move(f));
                            }
                            VariantClear(&vName);
                            VariantClear(&vCmd);
                            obj->Release();
                        }
                        pEnum->Release();
                    }
                    SysFreeString(ql);
                    SysFreeString(q);
                    pSvc->Release();
                }
                SysFreeString(ns);
                pLoc->Release();
            }
        }
    }

    // 8. Local Administrators group members (read-only, resolved by SID for localized Windows)
    std::wstring adminGroupName = L"Administrators";
    BYTE adminSidBuf[SECURITY_MAX_SID_SIZE] = {};
    DWORD adminSidSize = sizeof(adminSidBuf);
    if (CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adminSidBuf, &adminSidSize)) {
        wchar_t nameBuf[256] = {};
        DWORD nameLen = static_cast<DWORD>(std::size(nameBuf));
        wchar_t domainBuf[256] = {};
        DWORD domainLen = static_cast<DWORD>(std::size(domainBuf));
        SID_NAME_USE use = SidTypeUnknown;
        if (LookupAccountSidW(nullptr, adminSidBuf, nameBuf, &nameLen, domainBuf, &domainLen, &use) && nameLen > 0) {
            adminGroupName.assign(nameBuf, nameLen);
        }
    }
    LPBYTE pBuf = nullptr;
    DWORD read = 0, total = 0;
    if (NetLocalGroupGetMembers(nullptr, adminGroupName.c_str(), 1, &pBuf, MAX_PREFERRED_LENGTH, &read, &total, nullptr) == NERR_Success && pBuf) {
        auto* members = reinterpret_cast<LOCALGROUP_MEMBERS_INFO_1*>(pBuf);
        std::wstring names;
        for (DWORD i = 0; i < read; ++i) {
            if (i > 0) names += L", ";
            names += members[i].lgrmi1_name ? members[i].lgrmi1_name : L"";
        }
        NetApiBufferFree(pBuf);
        if (!names.empty()) {
            SecurityFinding f;
            f.dimension = AuditDimension::RemoteCertsAndPersistence;
            f.risk = AuditRisk::Info;
            f.categoryLabel = sysclean::i18n::Text(L"管理员账户");
            f.title = sysclean::i18n::Text(L"本地 Administrators 组成员 (") + std::to_wstring(read) + sysclean::i18n::Text(L" 个)");
            f.detail = names;
            f.canRemediate = false;
            rep.findings.push_back(std::move(f));
        }
    }
}

} // namespace

// ---------- Public API ----------

GovernanceStatus DetectGovernanceStatus() {
    GovernanceStatus st;
    LPWSTR nameBuf = nullptr;
    NETSETUP_JOIN_STATUS joinStatus = NetSetupUnknownStatus;
    if (NetGetJoinInformation(nullptr, &nameBuf, &joinStatus) == NERR_Success) {
        st.domainQueryKnown = joinStatus == NetSetupDomainName ||
                              joinStatus == NetSetupWorkgroupName || joinStatus == NetSetupUnjoined;
        st.isDomainJoined = (joinStatus == NetSetupDomainName);
        if (nameBuf) {
            if(st.isDomainJoined) st.domainOrOrgName = nameBuf;
            NetApiBufferFree(nameBuf);
        }
    }

    // NetGetAadJoinInformation is Windows 10+ and may not be declared by
    // every MinGW SDK. Resolve only the known local Netapi32 exports; the
    // documented DSREG_JOIN_INFO begins with DSREG_JOIN_TYPE (32-bit enum).
    // Read only that field, never account email, tenant ID or enrollment URLs.
    HMODULE netapi=GetModuleHandleW(L"netapi32.dll");
    using GetJoin=HRESULT (WINAPI*)(LPCWSTR,void**);
    using FreeJoin=void (WINAPI*)(void*);
    auto getJoin=netapi?reinterpret_cast<GetJoin>(GetProcAddress(netapi,"NetGetAadJoinInformation")):nullptr;
    auto freeJoin=netapi?reinterpret_cast<FreeJoin>(GetProcAddress(netapi,"NetFreeAadJoinInformation")):nullptr;
    if(getJoin&&freeJoin){
        void* info=nullptr;
        const HRESULT hr=getJoin(nullptr,&info);
        if(SUCCEEDED(hr)){
            if(!info)st.cloudJoinQueryKnown=true;
            else {
                // DSREG_UNKNOWN_JOIN=0, DSREG_DEVICE_JOIN=1, DSREG_WORKPLACE_JOIN=2.
                uint32_t kind=0;std::memcpy(&kind,info,sizeof(kind));
                st.cloudJoinQueryKnown=kind==1||kind==2;
                st.isCloudDeviceJoined=kind==1;
                st.hasWorkAccount=kind==2;
            }
        }
        if(info)freeJoin(info);
    }

    const std::wstring enrollBase = L"SOFTWARE\\Microsoft\\Enrollments";
    HKeyGuard hEn;
    LONG opened=RegOpenKeyExW(HKEY_LOCAL_MACHINE,enrollBase.c_str(),0,KEY_READ|KEY_WOW64_64KEY,&hEn);
    if(opened==ERROR_FILE_NOT_FOUND||opened==ERROR_PATH_NOT_FOUND)st.mdmQueryKnown=true;
    if(opened==ERROR_SUCCESS){
        constexpr DWORD limit=512;
        bool complete=true,ended=false;
        for(DWORD i=0;i<limit;++i){
            wchar_t sub[256] = {};
            DWORD len=static_cast<DWORD>(std::size(sub));
            LONG result=RegEnumKeyExW(hEn,i,sub,&len,nullptr,nullptr,nullptr,nullptr);
            if(result==ERROR_NO_MORE_ITEMS){ended=true;break;}
            if(result!=ERROR_SUCCESS){complete=false;break;}
            HKeyGuard child;
            if(RegOpenKeyExW(hEn,sub,0,KEY_QUERY_VALUE,&child)!=ERROR_SUCCESS){complete=false;continue;}
            // UPN presence is evidence only. Do not retrieve or expose the
            // actual username. Provider ID and enrollment state can be stale.
            DWORD upnBytes=0,upnType=0;
            LONG upnResult=RegQueryValueExW(child,L"UPN",nullptr,&upnType,nullptr,&upnBytes);
            bool upnObserved=upnResult==ERROR_SUCCESS&&(upnType==REG_SZ||upnType==REG_EXPAND_SZ)&&upnBytes>sizeof(wchar_t);
            if(upnResult!=ERROR_SUCCESS&&upnResult!=ERROR_FILE_NOT_FOUND)complete=false;
            wchar_t providerBuf[256]={};
            DWORD providerBytes=sizeof(providerBuf),providerType=0;
            LONG providerResult=RegQueryValueExW(child,L"ProviderID",nullptr,&providerType,
                reinterpret_cast<LPBYTE>(providerBuf),&providerBytes);
            std::wstring provider;
            if(providerResult==ERROR_SUCCESS && providerType==REG_SZ &&
                providerBytes>=sizeof(wchar_t)&&providerBytes<=sizeof(providerBuf)&&providerBytes%sizeof(wchar_t)==0){
                providerBuf[std::size(providerBuf)-1]=0;provider=providerBuf;
            }else if(providerResult!=ERROR_FILE_NOT_FOUND){complete=false;}
            DWORD enrollState=0,stateBytes=sizeof(enrollState),stateType=0;
            LONG stateResult=RegQueryValueExW(child,L"EnrollmentState",nullptr,&stateType,
                reinterpret_cast<LPBYTE>(&enrollState),&stateBytes);
            if(stateResult!=ERROR_SUCCESS&&stateResult!=ERROR_FILE_NOT_FOUND)complete=false;
            std::wstring lowProv=ToLowerTrim(provider);
            bool isBuiltinAuthority=(lowProv==L"local authority"||lowProv==L"cloud authority"||
                lowProv==L"deploy authority"||lowProv==L"local_enrollment");
            bool activeIndicator=stateResult==ERROR_SUCCESS&&stateType==REG_DWORD&&stateBytes==sizeof(enrollState)&&enrollState==1;
            if(upnObserved||(!provider.empty()&&!isBuiltinAuthority&&activeIndicator))st.isMdmEnrolled=true;
        }
        st.mdmQueryKnown=complete&&ended;
    }
    return st;
}

SecurityAuditReport RunSecurityAudit(std::atomic<bool>& cancelFlag) {
    auto t0 = std::chrono::steady_clock::now();
    SecurityAuditReport rep;
    rep.governance = DetectGovernanceStatus();

    AuditInjectedDlls(rep);
    if (!cancelFlag.load()) AuditGlobalHotkeysAndInput(rep);
    if (!cancelFlag.load()) AuditBrowserAndOsPolicies(rep);
    if (!cancelFlag.load()) AuditRemoteTcpAndPersistence(rep);

    rep.durationSeconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return rep;
}

bool RemediateSecurityFinding(
    SecurityFinding& finding,
    const std::wstring& backupDir,
    std::wstring& outBackupFile,
    std::wstring& outError) {
    outBackupFile.clear();
    outError.clear();
    if(DetectGovernanceStatus().PolicyMutationBlocked()){
        outError=sysclean::i18n::Text(L"仍有组织管理信号或管理状态未确认，禁止自动修改策略。");
        return false;
    }
    if (!finding.canRemediate) {
        outError = sysclean::i18n::Text(L"该项为只读审计项或受企业策略管控，不支持直接修改");
        return false;
    }

    if (finding.remediationKind == AuditRemediationKind::ClearShortcutHotkey) {
        ComGuard com(COINIT_APARTMENTTHREADED);
        IShellLinkW* psl = nullptr;
        if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW, reinterpret_cast<void**>(&psl))) || !psl) {
            outError = sysclean::i18n::Text(L"COM ShellLink 初始化失败");
            return false;
        }
        bool ok = false;
        IPersistFile* ppf = nullptr;
        if (SUCCEEDED(psl->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(&ppf))) && ppf) {
            if (SUCCEEDED(ppf->Load(finding.targetPath.c_str(), STGM_READWRITE))) {
                psl->SetHotkey(0);
                ok = SUCCEEDED(ppf->Save(finding.targetPath.c_str(), TRUE));
            }
            ppf->Release();
        }
        psl->Release();
        if (ok) finding.remediated = true;
        else outError = sysclean::i18n::Text(L"清除快捷方式热键失败");
        return ok;
    }

    CleanItem ci;
    ci.path = finding.targetPath;
    ci.valueName = finding.valueName;
    ci.actionKind = (finding.remediationKind == AuditRemediationKind::DeleteRegKey)
                        ? ItemActionKind::DeleteRegistryKey
                        : ItemActionKind::DeleteRegistryValue;
    if (!scanners::ExportRegistryBackup({ci}, backupDir, outBackupFile, outError)) {
        return false;
    }

    HKEY root = nullptr;
    std::wstring sub;
    if (!ParseRegistryPath(finding.targetPath, root, sub)) {
        outError = sysclean::i18n::Text(L"无效的注册表路径");
        return false;
    }
    if (finding.remediationKind == AuditRemediationKind::DeleteRegKey) {
        LSTATUS st = RegDeleteTreeW(root, sub.c_str());
        if (st == ERROR_SUCCESS || st == ERROR_FILE_NOT_FOUND) {
            finding.remediated = true;
            return true;
        }
        outError = sysclean::i18n::Text(L"删除注册表键失败，错误码 ") + std::to_wstring(st);
        return false;
    }
    HKeyGuard hKey;
    LSTATUS st = RegOpenKeyExW(root, sub.c_str(), 0, KEY_SET_VALUE, &hKey);
    if (st == ERROR_SUCCESS) {
        st = RegDeleteValueW(hKey, finding.valueName.c_str());
        if (st == ERROR_SUCCESS || st == ERROR_FILE_NOT_FOUND) {
            finding.remediated = true;
            return true;
        }
    }
    outError = sysclean::i18n::Text(L"删除注册表值失败，错误码 ") + std::to_wstring(st);
    return false;
}

std::string SecurityAuditToJson(const SecurityAuditReport& report) {
    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"isDomainJoined\": " << (report.governance.isDomainJoined ? "true" : "false") << ",\n";
    oss << "  \"isMdmEnrolled\": " << (report.governance.isMdmEnrolled ? "true" : "false") << ",\n";
    oss << "  \"isEnterpriseManaged\": " << (report.governance.IsEnterpriseManaged() ? "true" : "false") << ",\n";
    oss << "  \"domainQueryKnown\": " << (report.governance.domainQueryKnown ? "true" : "false") << ",\n";
    oss << "  \"mdmQueryKnown\": " << (report.governance.mdmQueryKnown ? "true" : "false") << ",\n";
    oss << "  \"cloudJoinQueryKnown\": " << (report.governance.cloudJoinQueryKnown ? "true" : "false") << ",\n";
    oss << "  \"isCloudDeviceJoined\": " << (report.governance.isCloudDeviceJoined ? "true" : "false") << ",\n";
    oss << "  \"hasWorkAccount\": " << (report.governance.hasWorkAccount ? "true" : "false") << ",\n";
    oss << "  \"policyMutationBlocked\": " << (report.governance.PolicyMutationBlocked() ? "true" : "false") << ",\n";
    oss << "  \"durationSeconds\": " << report.durationSeconds << ",\n";
    oss << "  \"loaded3rdPartyDllCount\": " << report.loaded3rdPartyDllCount << ",\n";
    oss << "  \"occupiedHotkeyCount\": " << report.occupiedHotkeyCount << ",\n";
    oss << "  \"browserPolicyCount\": " << report.browserPolicyCount << ",\n";
    oss << "  \"externalTcpCount\": " << report.externalTcpCount << ",\n";
    oss << "  \"suspiciousRootCaCount\": " << report.suspiciousRootCaCount << ",\n";
    oss << "  \"findingCount\": " << report.findings.size() << ",\n";
    oss << "  \"highRiskCount\": " << report.HighRiskCount() << "\n";
    oss << "}\n";
    return oss.str();
}

} // namespace sysclean
