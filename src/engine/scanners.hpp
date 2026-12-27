#pragma once

#include "engine/installed_index.hpp"
#include "sysclean/types.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <vector>

namespace sysclean::scanners {

struct ScanContext {
    bool isAdmin = false;
    const InstalledSoftwareIndex& installed;
    const std::atomic<bool>& cancelFlag;
    ProgressCallback onProgress;
    uint64_t runningBytes = 0;

    void Report(const std::wstring& phase, const std::wstring& target, double progress01) const {
        if (onProgress) onProgress(phase, target, progress01, runningBytes);
    }
};

void ScanSystemTemp(ScanContext& ctx, std::vector<RuleResult>& out);
void ScanWindowsDeep(ScanContext& ctx, std::vector<RuleResult>& out);
void ScanInstallLeftovers(ScanContext& ctx, std::vector<RuleResult>& out);
void ScanRegistryLeftovers(ScanContext& ctx, std::vector<RuleResult>& out);
void ScanBrokenShortcuts(ScanContext& ctx, std::vector<RuleResult>& out);
void ScanAppCaches(ScanContext& ctx, std::vector<RuleResult>& out);
void ScanDevCaches(ScanContext& ctx, std::vector<RuleResult>& out);

// Exports the full subtree of every targeted registry key to a UTF-16LE .reg file.
bool ExportRegistryBackup(
    const std::vector<CleanItem>& regItems,
    const std::wstring& backupDirectory,
    std::wstring& outBackupPath,
    std::wstring& outError);

// Helper used by regression tests to verify unique GUID + CREATE_NEW creation and incomplete-write cleanup.
using BackupWriteFn = std::function<bool(
    void* fileHandle,
    const void* data,
    uint32_t bytesToWrite,
    uint32_t& bytesWritten,
    uint32_t& win32Error)>;

bool WriteRegistryBackupFile(
    const std::wstring& backupDirectory,
    const std::wstring& utf16Text,
    std::wstring& outBackupPath,
    std::wstring& outError,
    const BackupWriteFn& customWriteFn = nullptr);

// Helper used by self-test for isolated directory scanning
void CollectStaleTempFiles(
    const std::wstring& rootDir,
    int64_t minAgeSeconds,
    const std::atomic<bool>& cancelFlag,
    std::vector<CleanItem>& outItems,
    size_t maxItems = 4000);

void ScanBrokenShortcutsInDir(
    const std::wstring& rootDir,
    bool recursive,
    bool isRecentDir,
    const std::atomic<bool>& cancelFlag,
    std::vector<CleanItem>& outItems,
    int maxDepth = 4);

void DetectDeadProgramDir(
    const std::wstring& dirPath,
    int64_t minAgeSeconds,
    const InstalledSoftwareIndex& installed,
    const std::atomic<bool>& cancelFlag,
    std::vector<CleanItem>& outItems);

size_t ProbeActiveMsiPackageCount(bool isAdmin, const std::atomic<bool>& cancelFlag);

} // namespace sysclean::scanners
