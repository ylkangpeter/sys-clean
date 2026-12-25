#pragma once

#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace sysclean {

class InstalledSoftwareIndex {
public:
    void Build();

    bool MatchesInstalledAppOrVendor(std::wstring_view folderName) const;
    bool IsRegisteredProductGuid(std::wstring_view guid) const;
    bool IsActiveServiceFolder(std::wstring_view folderName) const;

    size_t RegisteredAppCount() const { return tokens_.size(); }
    size_t RegisteredGuidCount() const { return guids_.size(); }

private:
    void AddToken(std::wstring_view raw);
    void AddPathLeafTokens(const std::wstring& path);
    void ScanUninstallKey(void* rootVoid, unsigned long wowFlags);
    void ScanAppPathsKey(void* rootVoid, unsigned long wowFlags);
    void ScanServices();
    void ScanUwpPackages();
    void ScanStartMenuAndProgramDirs();

    std::unordered_set<std::wstring> tokens_;
    std::vector<std::wstring> longTokens_;
    std::unordered_set<std::wstring> guids_;
    std::unordered_set<std::wstring> serviceFolders_;
};

} // namespace sysclean
