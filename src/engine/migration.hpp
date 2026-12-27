#pragma once

#include "engine/policy.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace sysclean {

enum class MigrationTargetKind : int {
    Downloads = 0,
    NpmCache = 1,
    PipCache = 2
};

enum class MigrationPhase : int {
    Idle = 0,
    Planned = 1,
    Copying = 2,
    Verifying = 3,
    Switching = 4,
    Switched = 5,
    Completed = 6,
    RolledBack = 7,
    Conflict = 8,
    Failed = 9,
    Cancelled = 10
};

enum class MigrationDetectState : int {
    Ready = 0,
    AlreadyMigrated = 1,
    ManagedOrPolicy = 2,
    CloudRedirected = 3,
    Conflict = 4,
    UnsupportedOrUnknown = 5,
    Missing = 6
};

struct MigrationVolumeInfo {
    std::wstring rootPath;      // e.g. L"D:\\"
    std::wstring label;
    std::wstring fileSystem;    // e.g. L"NTFS"
    std::wstring volumeGuid;    // e.g. L"\\\\?\\Volume{...}\\"
    uint32_t volumeSerial = 0;
    uint64_t totalBytes = 0;
    uint64_t freeBytes = 0;
    bool isSystemDrive = false;
    bool isFixedNtfs = false;
    bool eligibleTarget = false;
};

struct MigrationCandidate {
    MigrationTargetKind kind = MigrationTargetKind::Downloads;
    std::wstring name;
    std::wstring currentPath;
    std::wstring configSource;
    std::wstring envVarName;    // empty for Downloads; NPM_CONFIG_CACHE / PIP_CACHE_DIR for caches
    MigrationDetectState state = MigrationDetectState::UnsupportedOrUnknown;
    std::wstring statusText;
    std::wstring restartNote;
    uint64_t estimatedBytes = 0;
    size_t estimatedFiles = 0;
    bool canMigrate = false;
    bool onSystemDrive = false;
    bool hasPendingJournal = false;
    std::vector<std::wstring> warnings;
};

struct MigrationGuidanceItem {
    std::string id;             // "docker", "wsl", "ai_models"
    std::wstring name;
    std::wstring detectedPath;
    uint64_t estimatedBytes = 0;
    size_t estimatedFiles = 0;
    bool detected = false;
    std::wstring guidance;      // Read-only estimate and manual guidance
};

struct MigrationFileRecord {
    std::wstring relPath;       // canonical relative path using '\\'
    uint64_t sizeBytes = 0;
    uint64_t lastWriteUnix = 0;
    uint64_t srcFileId = 0;
    uint32_t srcVolumeSerial = 0;
    uint64_t dstFileId = 0;
    uint32_t dstVolumeSerial = 0;
    std::string sha256Hex;      // lowercase 64 hex chars
    bool copied = false;
    bool verified = false;
    bool cleaned = false;
};

struct MigrationSettingState {
    bool exists = false;
    bool isExpandSz = false;
    std::wstring value;
};

struct MigrationSettingsBackend {
    std::function<bool(MigrationTargetKind kind, std::wstring& outPath, MigrationSettingState& outState, std::wstring& outErr)> getCurrent;
    std::function<bool(MigrationTargetKind kind, const std::wstring& newPath, const MigrationSettingState& prevState, std::wstring& outErr)> setPath;
    std::function<bool(MigrationTargetKind kind, const std::wstring& expectedPath, std::wstring& outErr)> validate;
    std::function<bool(MigrationTargetKind kind, const MigrationSettingState& prevState, const std::wstring& fallbackSource, std::wstring& outErr)> restore;
};

struct MigrationOptions {
    std::wstring journalDirOverride;
    const ProtectionPolicy* policy = nullptr; // nullptr -> load default ProtectionPolicy (fail closed on error)
    MigrationSettingsBackend settings;        // empty -> real Win32 Known Folder / HKCU\Environment backend
    uint64_t minFreeBufferBytes = 256ULL * 1024 * 1024;
    bool allowSameVolumeForTest = false;
    bool allowSystemDriveTargetForTest = false;
    bool hasTargetFreeBytesOverride = false;
    uint64_t targetFreeBytesOverride = 0;
};

struct MigrationJournal {
    uint32_t version = 1;
    std::wstring journalId;
    std::wstring userSid;
    MigrationTargetKind kind = MigrationTargetKind::Downloads;
    MigrationPhase phase = MigrationPhase::Idle;
    std::wstring sourcePath;
    std::wstring targetPath;
    std::wstring sourceVolumeGuid;
    uint32_t sourceVolumeSerial = 0;
    std::wstring targetVolumeGuid;
    uint32_t targetVolumeSerial = 0;
    uint64_t sourceRootFileId = 0;
    uint64_t targetRootFileId = 0;
    std::wstring envVarName;
    bool previousSettingExisted = false;
    std::wstring previousSettingValue;
    bool previousSettingWasExpandSz = false;
    bool settingsSwitched = false;
    bool restartRequired = false;
    std::wstring restartNote;
    uint64_t totalBytes = 0;
    size_t totalFiles = 0;
    uint64_t createdUnix = 0;
    uint64_t updatedUnix = 0;
    std::wstring lastError;
    std::vector<MigrationFileRecord> files;
    std::string integritySha256;
};

struct MigrationPlan {
    MigrationTargetKind kind = MigrationTargetKind::Downloads;
    std::wstring sourcePath;
    std::wstring targetPath;
    std::wstring sourceVolumeGuid;
    uint32_t sourceVolumeSerial = 0;
    std::wstring targetVolumeGuid;
    uint32_t targetVolumeSerial = 0;
    uint64_t sourceRootFileId = 0;
    uint64_t targetRootFileId = 0;
    std::wstring envVarName;
    bool previousSettingExisted = false;
    std::wstring previousSettingValue;
    bool previousSettingWasExpandSz = false;
    bool restartRequired = false;
    std::wstring restartNote;
    uint64_t totalBytes = 0;
    uint64_t requiredFreeBytes = 0;
    uint64_t targetFreeBytes = 0;
    size_t totalFiles = 0;
    size_t skippedUnsupported = 0;
    size_t skippedLocked = 0;
    size_t skippedReparse = 0;
    size_t skippedHardlink = 0;
    size_t skippedStreams = 0;
    size_t skippedCloud = 0;
    bool ok = false;
    std::wstring error;
    std::vector<std::wstring> warnings;
    std::vector<std::wstring> blockers;
    std::vector<MigrationFileRecord> files;
};

struct MigrationProgress {
    MigrationPhase phase = MigrationPhase::Idle;
    std::wstring stageText;
    std::wstring currentPath;
    uint64_t bytesDone = 0;
    uint64_t bytesTotal = 0;
    size_t filesDone = 0;
    size_t filesTotal = 0;
    double progress01 = 0.0;
};

using MigrationProgressCallback = std::function<void(const MigrationProgress&)>;

struct MigrationResult {
    bool ok = false;
    bool cancelled = false;
    bool hasConflict = false;
    bool restartRequired = false;
    MigrationPhase phase = MigrationPhase::Idle;
    std::wstring message;
    std::wstring restartNote;
    std::wstring journalPath;
    uint64_t bytesProcessed = 0;
    size_t filesProcessed = 0;
    size_t filesSkipped = 0;
    size_t conflicts = 0;
    std::vector<std::wstring> details;
};

class MigrationEngine {
public:
    explicit MigrationEngine(MigrationOptions options = {});

    std::vector<MigrationVolumeInfo> ListVolumes() const;
    std::vector<MigrationCandidate> DiscoverCandidates() const;
    std::vector<MigrationGuidanceItem> EstimateReadOnlyGuidance(const std::atomic<bool>& cancelFlag) const;

    MigrationPlan BuildPlan(
        MigrationTargetKind kind,
        const std::wstring& targetPath,
        const std::atomic<bool>& cancelFlag,
        const std::wstring& sourcePathOverride = L"") const;

    MigrationResult ExecuteMigration(
        const MigrationPlan& plan,
        std::atomic<bool>& cancelFlag,
        MigrationProgressCallback onProgress = nullptr);

    std::vector<MigrationJournal> LoadPendingJournals(std::vector<std::wstring>* outErrors = nullptr) const;
    bool LoadJournalById(const std::wstring& journalId, MigrationJournal& outJournal, std::wstring& outError) const;

    MigrationResult ResumeVerification(
        const std::wstring& journalId,
        std::atomic<bool>& cancelFlag,
        MigrationProgressCallback onProgress = nullptr);

    MigrationResult CleanupOriginals(
        const std::wstring& journalId,
        bool userConfirmed,
        std::atomic<bool>& cancelFlag,
        MigrationProgressCallback onProgress = nullptr);

    MigrationResult Rollback(
        const std::wstring& journalId,
        std::atomic<bool>& cancelFlag,
        MigrationProgressCallback onProgress = nullptr);

    static std::wstring KindDisplayName(MigrationTargetKind kind);
    static std::wstring PhaseDisplayName(MigrationPhase phase);
    static std::wstring DefaultJournalDirectory();

private:
    MigrationOptions options_;
};

// Isolated temp-directory regression test suite (no real system changes).
bool TestMigration(std::string& error);

} // namespace sysclean
