#pragma once

#include "sysclean/types.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace sysclean {

enum class ProtectKind {
    File,
    Directory,
    Extension
};

struct ProtectionEntry {
    ProtectKind kind = ProtectKind::File;
    std::wstring path;
    std::wstring distro;
    bool enabled = true;
};

struct CustomRule {
    std::wstring name;
    std::wstring root;
    std::wstring include;
    std::wstring exclude;
    int days = 30;
    uint64_t minBytes = 0;
    bool recursive = true;
    bool enabled = true;
};

class ProtectionPolicy {
public:
    std::vector<ProtectionEntry> entries;
    std::vector<CustomRule> rules;

    bool Load(std::wstring& err);
    bool Save(std::wstring& err) const;
    bool Blocks(const std::wstring& path, bool tree = false, const std::wstring& distro = L"") const;
    bool ValidateRule(const CustomRule& rule, std::wstring& err) const;
    std::vector<CleanItem> Preview(const CustomRule& rule, const std::atomic<bool>& cancel, std::wstring& err) const;
};

bool TestPolicy(std::string& error);
// Internal regression fixture seam, never accepts CLI/UI or user paths.
bool WithSyntheticPolicyForTest(const std::wstring& privateFixtureFile, const std::function<bool()>& test);

} // namespace sysclean
