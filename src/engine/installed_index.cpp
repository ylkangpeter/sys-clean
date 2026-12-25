#include "engine/installed_index.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>
#include <knownfolders.h>

#include <atomic>

namespace sysclean {

using namespace util;

void InstalledSoftwareIndex::AddToken(std::wstring_view raw) {
    if (raw.empty()) return;
    std::wstring low = ToLowerTrim(raw);
    if (low.size() >= 3) {
        if (tokens_.insert(low).second && low.size() >= 5) {
            longTokens_.push_back(low);
        }
    }
    std::wstring norm = NormalizeAppToken(raw);
    if (norm.size() >= 3) {
        if (tokens_.insert(norm).second && norm.size() >= 5) {
            longTokens_.push_back(norm);
        }
    }
}

void InstalledSoftwareIndex::AddPathLeafTokens(const std::wstring& path) {
    std::wstring expanded = TrimTrailingSlash(NormalizeSlashes(StripQuotes(ExpandEnv(path))));
    if (expanded.empty() || !IsFixedLocalPath(expanded)) return;

    std::wstring leaf = GetFileName(expanded);
    if (!leaf.empty()) {
        std::wstring ext = GetExtensionLower(leaf);
        if (ext == L".exe" || ext == L".dll" || ext == L".ico") {
            size_t dot = leaf.find_last_of(L'.');
            if (dot != std::wstring::npos && dot >= 3) {
                AddToken(leaf.substr(0, dot));
            }
            std::wstring parent = GetParentDir(expanded);
            if (!parent.empty()) {
                std::wstring parentLeaf = GetFileName(parent);
                if (!EqualsI(parentLeaf, L"bin") && !EqualsI(parentLeaf, L"app") &&
                    !EqualsI(parentLeaf, L"x64") && !EqualsI(parentLeaf, L"x86") &&
                    !EqualsI(parentLeaf, L"program files") && !EqualsI(parentLeaf, L"program files (x86)") &&
                    !EqualsI(parentLeaf, L"system32") && !EqualsI(parentLeaf, L"syswow64")) {
                    AddToken(parentLeaf);
                } else {
                    std::wstring grand = GetFileName(GetParentDir(parent));
                    if (!EqualsI(grand, L"program files") && !EqualsI(grand, L"program files (x86)")) {
                        AddToken(grand);
                    }
                }
            }
        } else {
            AddToken(leaf);
        }
    }
}

void InstalledSoftwareIndex::ScanUninstallKey(void* rootVoid, unsigned long wowFlags) {
    HKEY root = static_cast<HKEY>(rootVoid);
    const std::wstring basePath = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
    HKeyGuard hBase;
    if (RegOpenKeyExW(root, basePath.c_str(), 0, KEY_READ | wowFlags, &hBase) != ERROR_SUCCESS) {
        return;
    }

    wchar_t subName[256] = {};
    for (DWORD i = 0;; ++i) {
        DWORD len = 256;
        if (RegEnumKeyExW(hBase, i, subName, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
            break;
        }
        std::wstring keyName(subName, len);
        std::wstring lowKey = ToLower(keyName);
        if (lowKey.size() >= 38 && lowKey.front() == L'{' && lowKey.back() == L'}') {
            guids_.insert(lowKey);
        } else {
            AddToken(keyName);
        }

        std::wstring full = basePath + L"\\" + keyName;
        std::wstring val;
        if (ReadRegString(root, full, L"DisplayName", wowFlags, val)) {
            AddToken(val);
            // Also index first word if distinctive (>= 4 chars)
            size_t sp = val.find(L' ');
            if (sp != std::wstring::npos && sp >= 4) {
                AddToken(val.substr(0, sp));
            }
        }
        if (ReadRegString(root, full, L"Publisher", wowFlags, val)) {
            AddToken(val);
            size_t sp = val.find_first_of(L" ,.");
            if (sp != std::wstring::npos && sp >= 4) {
                AddToken(val.substr(0, sp));
            }
        }
        if (ReadRegString(root, full, L"InstallLocation", wowFlags, val)) {
            AddPathLeafTokens(val);
        }
        if (ReadRegString(root, full, L"InstallSource", wowFlags, val)) {
            AddPathLeafTokens(val);
        }
        if (ReadRegString(root, full, L"DisplayIcon", wowFlags, val)) {
            size_t comma = val.find(L',');
            AddPathLeafTokens(comma == std::wstring::npos ? val : val.substr(0, comma));
        }
        if (ReadRegString(root, full, L"UninstallString", wowFlags, val)) {
            std::wstring exe = ExtractExecutableFromCommand(val);
            if (!exe.empty()) AddPathLeafTokens(exe);
        }
    }
}

void InstalledSoftwareIndex::ScanAppPathsKey(void* rootVoid, unsigned long wowFlags) {
    HKEY root = static_cast<HKEY>(rootVoid);
    const std::wstring basePath = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths";
    HKeyGuard hBase;
    if (RegOpenKeyExW(root, basePath.c_str(), 0, KEY_READ | wowFlags, &hBase) != ERROR_SUCCESS) {
        return;
    }

    wchar_t subName[256] = {};
    for (DWORD i = 0;; ++i) {
        DWORD len = 256;
        if (RegEnumKeyExW(hBase, i, subName, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
            break;
        }
        std::wstring keyName(subName, len);
        AddPathLeafTokens(keyName);
        std::wstring target;
        if (ReadRegString(root, basePath + L"\\" + keyName, nullptr, wowFlags, target)) {
            AddPathLeafTokens(target);
        }
    }
}

void InstalledSoftwareIndex::ScanServices() {
    const std::wstring basePath = L"SYSTEM\\CurrentControlSet\\Services";
    HKeyGuard hBase;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, basePath.c_str(), 0, KEY_READ, &hBase) != ERROR_SUCCESS) {
        return;
    }

    wchar_t subName[256] = {};
    for (DWORD i = 0;; ++i) {
        DWORD len = 256;
        if (RegEnumKeyExW(hBase, i, subName, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
            break;
        }
        std::wstring img;
        if (ReadRegString(HKEY_LOCAL_MACHINE, basePath + L"\\" + subName, L"ImagePath", 0, img)) {
            std::wstring exe = ExtractExecutableFromCommand(img);
            if (!exe.empty()) {
                std::wstring parent = GetParentDir(exe);
                std::wstring leaf = ToLower(GetFileName(parent));
                if (!leaf.empty() && leaf != L"system32" && leaf != L"syswow64" && leaf != L"drivers" &&
                    leaf != L"program files" && leaf != L"program files (x86)") {
                    serviceFolders_.insert(leaf);
                    AddToken(leaf);
                }
                std::wstring grand = ToLower(GetFileName(GetParentDir(parent)));
                if (!grand.empty() && grand != L"program files" && grand != L"program files (x86)") {
                    serviceFolders_.insert(grand);
                    AddToken(grand);
                }
            }
        }
    }
}

void InstalledSoftwareIndex::ScanUwpPackages() {
    const std::wstring pkgKey = L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Packages";
    HKeyGuard hBase;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, pkgKey.c_str(), 0, KEY_READ, &hBase) == ERROR_SUCCESS) {
        wchar_t subName[256] = {};
        for (DWORD i = 0;; ++i) {
            DWORD len = 256;
            if (RegEnumKeyExW(hBase, i, subName, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
                break;
            }
            std::wstring name(subName, len);
            size_t u = name.find(L'_');
            if (u != std::wstring::npos && u >= 3) {
                AddToken(name.substr(0, u));
                size_t dot = name.find(L'.');
                if (dot != std::wstring::npos && dot + 1 < u) {
                    AddToken(name.substr(dot + 1, u - dot - 1));
                }
            }
        }
    }
}

void InstalledSoftwareIndex::ScanStartMenuAndProgramDirs() {
    std::vector<std::wstring> roots = {
        GetKnownFolder(FOLDERID_Programs),
        GetKnownFolder(FOLDERID_CommonPrograms),
        GetKnownFolder(FOLDERID_ProgramFilesX64),
        GetKnownFolder(FOLDERID_ProgramFilesX86),
        JoinPath(GetKnownFolder(FOLDERID_LocalAppData), L"Programs")
    };
    std::atomic<bool> neverCancel{false};

    for (size_t idx = 0; idx < roots.size(); ++idx) {
        const auto& root = roots[idx];
        if (root.empty() || !IsDirectoryRaw(root)) continue;
        std::wstring search = JoinPath(root, L"*");
        WIN32_FIND_DATAW wfd = {};
        FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH));
        if (!fg.valid()) continue;

        bool isProgramRoot = (idx >= 2);
        do {
            const wchar_t* name = wfd.cFileName;
            if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) {
                continue;
            }
            std::wstring item(name);
            if (isProgramRoot) {
                if ((wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !IsReparsePoint(wfd.dwFileAttributes)) {
                    // Only treat top-level program directory as installed if it actually holds binaries
                    TreeStats st = MeasureDirectoryTree(JoinPath(root, item), neverCancel, 4, 250);
                    if (st.hasExecutable) {
                        AddToken(item);
                    }
                }
            } else {
                if (EndsWithI(item, L".lnk")) {
                    AddToken(item.substr(0, item.size() - 4));
                } else if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    AddToken(item);
                }
            }
        } while (FindNextFileW(fg, &wfd));
    }
}

void InstalledSoftwareIndex::Build() {
    tokens_.clear();
    longTokens_.clear();
    guids_.clear();
    serviceFolders_.clear();

    ScanUninstallKey(HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY);
    ScanUninstallKey(HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY);
    ScanUninstallKey(HKEY_CURRENT_USER, KEY_WOW64_64KEY);
    ScanUninstallKey(HKEY_CURRENT_USER, KEY_WOW64_32KEY);

    ScanAppPathsKey(HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY);
    ScanAppPathsKey(HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY);
    ScanAppPathsKey(HKEY_CURRENT_USER, KEY_WOW64_64KEY);

    ScanServices();
    ScanUwpPackages();
    ScanStartMenuAndProgramDirs();
}

bool InstalledSoftwareIndex::MatchesInstalledAppOrVendor(std::wstring_view folderName) const {
    if (IsProtectedDirectoryName(folderName)) return true;

    std::wstring low = ToLowerTrim(folderName);
    std::wstring norm = NormalizeAppToken(folderName);
    if (low.empty() && norm.empty()) return true;

    if (tokens_.count(low) > 0 || (!norm.empty() && tokens_.count(norm) > 0)) {
        return true;
    }

    // Check normalized substring match against reasonably specific tokens (>= 5 chars)
    if (norm.size() >= 5) {
        for (const auto& t : longTokens_) {
            if (t.size() < 5) continue;
            if (norm.find(t) != std::wstring::npos || t.find(norm) != std::wstring::npos) {
                return true;
            }
        }
    }
    return false;
}

bool InstalledSoftwareIndex::IsRegisteredProductGuid(std::wstring_view guid) const {
    return guids_.count(ToLowerTrim(guid)) > 0;
}

bool InstalledSoftwareIndex::IsActiveServiceFolder(std::wstring_view folderName) const {
    return serviceFolders_.count(ToLowerTrim(folderName)) > 0;
}

} // namespace sysclean
