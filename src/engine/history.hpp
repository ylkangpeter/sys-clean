#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace sysclean {

constexpr uint32_t kHistoryFormatVersion = 1;
constexpr int kDefaultHistoryRetentionDays = 90;

struct HistoryRecord {
    uint32_t version = kHistoryFormatVersion;
    uint64_t timestampUnix = 0;
    std::wstring timestampLocal; // "YYYY-MM-DD HH:MM:SS"
    std::wstring id;
    std::wstring action;
    std::wstring target;
    std::wstring status;
    uint64_t itemCount = 0;
    uint64_t bytesFreed = 0;
    uint64_t bytesRecycled = 0;
    std::wstring detail;
    std::wstring backupFile;
    std::wstring backupSha256; // lowercase 64-char hex SHA-256 when recorded
};

struct HistoryFilter {
    std::wstring searchText;   // case-insensitive substring across action/target/status/detail/backupFile
    std::wstring actionFilter; // case-insensitive substring match if non-empty
    std::wstring statusFilter; // case-insensitive exact match if non-empty
    uint64_t fromUnix = 0;     // inclusive, 0 = unbounded
    uint64_t toUnix = 0;       // inclusive, 0 = unbounded
    size_t maxResults = 2000;  // 0 = unlimited
};

class OperationHistory {
public:
    // Default directory under %LocalAppData%\SysClean\History.
    static std::wstring DefaultHistoryDirectory();

    explicit OperationHistory(
        std::wstring historyDir = DefaultHistoryDirectory(),
        int retentionDays = kDefaultHistoryRetentionDays);

    const std::wstring& Directory() const { return historyDir_; }
    int RetentionDays() const { return retentionDays_; }

    // Appends a versioned UTF-8 JSONL record into the monthly log with cross-process locking.
    bool Append(const HistoryRecord& record, std::wstring& outError) const;

    // Loads all valid records across monthly history logs (newest first).
    // Corrupt lines are skipped without failing the load and counted in outSkippedCorruptLines.
    bool LoadAll(
        std::vector<HistoryRecord>& outRecords,
        size_t& outSkippedCorruptLines,
        std::wstring& outError) const;

    // Filters and searches an already-loaded record list.
    std::vector<HistoryRecord> Filter(
        const std::vector<HistoryRecord>& records,
        const HistoryFilter& filter) const;

    // Convenience LoadAll + Filter.
    bool Query(
        const HistoryFilter& filter,
        std::vector<HistoryRecord>& outRecords,
        size_t& outSkippedCorruptLines,
        std::wstring& outError) const;

    // Formats a human-readable multi-line Chinese details summary for UI display.
    static std::wstring FormatDetails(const HistoryRecord& record);

    // Exports records as formula-injection-safe UTF-8 (with BOM) RFC 4180 CSV.
    static bool ExportCsv(
        const std::vector<HistoryRecord>& records,
        const std::wstring& outputPath,
        std::wstring& outError);

    // Deletes monthly log files strictly older than retentionDays_.
    bool PruneExpired(
        size_t& outRemovedFiles,
        std::wstring& outError,
        uint64_t nowUnixOverride = 0) const;

    // Deletes ONLY SysClean monthly history files (history_YYYYMM.jsonl) inside historyDir_.
    // Never removes backups or unrelated files.
    bool ClearHistory(size_t& outRemovedFiles, std::wstring& outError) const;

    // Strips control characters, masks secret-like values, and redacts raw command tails.
    static std::wstring SanitizeText(const std::wstring& text, size_t maxLen = 1024);

    // Collects recorded backup SHA-256 digests (lowercase hex) from history logs.
    // If backupPath is non-empty, only digests matching that canonical path are returned.
    std::vector<std::wstring> CollectTrustedBackupDigests(const std::wstring& backupPath = L"") const;

private:
    std::wstring historyDir_;
    int retentionDays_ = kDefaultHistoryRetentionDays;
};

struct BackupFileInfo {
    std::wstring filePath;
    std::wstring fileName;
    uint64_t fileSizeBytes = 0;
    uint64_t lastWriteUnix = 0;
    std::wstring sha256Hex; // lowercase 64-char hex
    bool isUtf16Le = false;
    bool hasValidHeader = false;
    bool hasUnsafeDirectives = false;
    bool trustedOrigin = false; // true iff sha256Hex matches a digest recorded in OperationHistory
    size_t keyCount = 0;
    size_t valueCount = 0;
    std::vector<std::wstring> affectedKeys;
    std::vector<std::wstring> warnings;
    std::wstring parseError;
    std::wstring previewText; // truncated UTF-16 preview for inspection
};

struct BackupImportConfirmRequest {
    const BackupFileInfo* info = nullptr;
    bool requiresUnknownOriginConfirm = false;
    std::wstring summary;
    std::wstring warning;
};

using BackupConfirmCallback = std::function<bool(const BackupImportConfirmRequest& req)>;

struct BackupImportResult {
    bool succeeded = false;
    bool cancelled = false;
    std::wstring rollbackBackupFile;
    size_t keysProcessed = 0;
    size_t valuesApplied = 0;
    size_t valuesSkipped = 0;
    std::vector<std::wstring> notes;
    std::wstring error;
};

class BackupManager {
public:
    // Uses Engine::DefaultBackupDirectory() and OperationHistory::DefaultHistoryDirectory().
    BackupManager();

    explicit BackupManager(
        std::wstring backupDir,
        std::wstring historyDir = OperationHistory::DefaultHistoryDirectory());

    const std::wstring& BackupDirectory() const { return backupDir_; }
    const std::wstring& HistoryDirectory() const { return historyDir_; }

    // Discovers valid-path .reg files strictly inside backupDir_ (newest first).
    bool Discover(std::vector<BackupFileInfo>& outBackups, std::wstring& outError) const;

    // Inspects a single .reg file inside backupDir_: validates path, UTF-16LE encoding,
    // header, deletion/unsafe directives, affected keys, and SHA-256 origin trust.
    bool InspectFile(const std::wstring& filePath, BackupFileInfo& outInfo, std::wstring& outError) const;

    // Computes lowercase hex SHA-256 of a file using Windows CNG (BCrypt).
    static bool ComputeFileSha256(const std::wstring& filePath, std::wstring& outHex, std::wstring& outError);

    // Checks whether the given lowercase SHA-256 digest is recorded as trusted for filePath in history.
    bool IsDigestTrusted(const std::wstring& filePath, const std::wstring& sha256Hex) const;

    // Safely imports a validated .reg file using direct Win32 Registry APIs (no shell/reg.exe).
    // - Rejects deletion directives ([-key], "val"=-, @=-), invalid encoding, unsafe paths, and malformed entries.
    // - Always invokes confirmFn and aborts if it returns false.
    // - If origin is unknown (!trustedOrigin), requires extra confirmation via unknownOriginConfirmFn
    //   (or a second confirmFn call with requiresUnknownOriginConfirm = true if unknownOriginConfirmFn is empty).
    // - Always writes a mandatory new rollback .reg snapshot of current affected values (with notes for absent targets)
    //   before modifying the registry.
    BackupImportResult ImportBackup(
        const std::wstring& filePath,
        const BackupConfirmCallback& confirmFn,
        const BackupConfirmCallback& unknownOriginConfirmFn = nullptr) const;

    // Deletes a single validated .reg backup file strictly inside backupDir_.
    bool DeleteBackup(const std::wstring& filePath, std::wstring& outError) const;

private:
    std::wstring backupDir_;
    std::wstring historyDir_;
};

// Simple hook for recording an operation into default OperationHistory.
// Strips secrets and raw command tails; never throws.
inline thread_local bool suppressHistoryForTests=false;
void RecordOperation(
    const std::wstring& action,
    const std::wstring& target,
    const std::wstring& status,
    uint64_t count = 0,
    uint64_t freed = 0,
    uint64_t recycled = 0,
    const std::wstring& detail = L"",
    const std::wstring& backup = L"");

// Isolated regression test covering history logs, corruption handling, safe CSV, retention,
// and BackupManager validation/import into a temporary HKCU sandbox (no real user settings).
bool TestHistory(std::string& error);

} // namespace sysclean
