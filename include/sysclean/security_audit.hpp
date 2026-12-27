#pragma once

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

namespace sysclean {

enum class AuditDimension : int {
    InputAndHooks = 0,
    BrowserAndOsPolicies = 1,
    RemoteCertsAndPersistence = 2
};

enum class AuditRisk : int {
    Info = 0,
    Notice = 1,
    High = 2
};

enum class AuditRemediationKind : int {
    None = 0,
    DeleteRegKey = 1,
    DeleteRegValue = 2,
    ClearShortcutHotkey = 3
};

struct GovernanceStatus {
    bool isDomainJoined = false;
    bool isMdmEnrolled = false;
    std::wstring domainOrOrgName;
    bool domainQueryKnown = false;
    bool mdmQueryKnown = false;       // bounded registry evidence scan completed
    bool cloudJoinQueryKnown = false;
    bool isCloudDeviceJoined = false;
    bool hasWorkAccount = false;    // workplace registration alone does not prove MDM

    // Observed management signals, not proof of the full active policy set.
    bool IsEnterpriseManaged() const { return isDomainJoined || isMdmEnrolled || isCloudDeviceJoined; }
    bool IsManagementUncertain() const {
        return !domainQueryKnown || !mdmQueryKnown || !cloudJoinQueryKnown || hasWorkAccount;
    }
    bool PolicyMutationBlocked() const { return IsEnterpriseManaged() || IsManagementUncertain(); }
};

struct SecurityFinding {
    AuditDimension dimension = AuditDimension::InputAndHooks;
    AuditRisk risk = AuditRisk::Info;
    std::wstring categoryLabel;
    std::wstring title;
    std::wstring detail;
    std::wstring targetPath;
    std::wstring valueName;
    bool canRemediate = false;
    bool remediated = false;
    AuditRemediationKind remediationKind = AuditRemediationKind::None;
};

struct SecurityAuditReport {
    GovernanceStatus governance;
    double durationSeconds = 0.0;
    size_t loaded3rdPartyDllCount = 0;
    size_t occupiedHotkeyCount = 0;
    size_t browserPolicyCount = 0;
    size_t externalTcpCount = 0;
    size_t suspiciousRootCaCount = 0;
    std::vector<SecurityFinding> findings;

    size_t CountByDimension(AuditDimension dim) const {
        size_t c = 0;
        for (const auto& f : findings) {
            if (f.dimension == dim && !f.remediated) ++c;
        }
        return c;
    }

    size_t HighRiskCount() const {
        size_t c = 0;
        for (const auto& f : findings) {
            if (f.risk == AuditRisk::High && !f.remediated) ++c;
        }
        return c;
    }
};

GovernanceStatus DetectGovernanceStatus();
SecurityAuditReport RunSecurityAudit(std::atomic<bool>& cancelFlag);
bool RemediateSecurityFinding(
    SecurityFinding& finding,
    const std::wstring& backupDir,
    std::wstring& outBackupFile,
    std::wstring& outError);

std::string SecurityAuditToJson(const SecurityAuditReport& report);

} // namespace sysclean
