#include "ui/i18n.hpp"
#include "sysclean/space_diff.hpp"
#include "sysclean/wsl_manager.hpp"
#include "engine/win_utils.hpp"

#include <windows.h>
#include <knownfolders.h>

#include <algorithm>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <deque>
#include <limits>
#include <mutex>
#include <sstream>
#include <thread>
#include <unordered_map>

namespace sysclean {

using namespace util;

namespace {

constexpr uint32_t kSnapMagic = 0x504E5343u; // "CSNP"
constexpr uint32_t kSnapVersion = 1u;
constexpr uint32_t kMaxTreeTraversalDepth = 512u;

int64_t SafeDelta(uint64_t oldVal, uint64_t newVal) {
    constexpr uint64_t kMaxI64 = static_cast<uint64_t>((std::numeric_limits<int64_t>::max)());
    if (newVal >= oldVal) {
        uint64_t diff = newVal - oldVal;
        return diff > kMaxI64 ? (std::numeric_limits<int64_t>::max)() : static_cast<int64_t>(diff);
    }
    uint64_t diff = oldVal - newVal;
    return diff > kMaxI64 ? (std::numeric_limits<int64_t>::min)() : -static_cast<int64_t>(diff);
}

#pragma pack(push, 1)
struct SnapshotFileHeader {
    uint32_t magic = kSnapMagic;
    uint32_t version = kSnapVersion;
    uint64_t timestampUnix = 0;
    uint64_t largeFileThresholdBytes = 0;
    uint64_t rootTotalBytes = 0;
    uint64_t rootTotalFiles = 0;
    uint32_t rootPathUtf8Len = 0;
    uint32_t nodeCount = 0;
    uint64_t stringPoolBytes = 0;
};
#pragma pack(pop)

bool EnsureDirRecursive(const std::wstring& dir) {
    if (dir.empty()) return false;
    if (IsDirectoryRaw(dir)) return true;
    std::wstring parent = GetParentDir(dir);
    if (!parent.empty() && parent != dir && !IsDirectoryRaw(parent)) {
        EnsureDirRecursive(parent);
    }
    return CreateDirectoryW(ToLongPath(dir).c_str(), nullptr) != FALSE || GetLastError() == ERROR_ALREADY_EXISTS;
}

std::wstring MakeRootSlug(const std::wstring& rootPath) {
    std::wstring norm = NormalizeSnapshotRootPath(rootPath);
    std::wstring out;
    out.reserve(norm.size());
    for (wchar_t c : norm) {
        if (iswalnum(c)) out.push_back(static_cast<wchar_t>(towupper(c)));
        else if (c == L':' || c == L'\\' || c == L'/' || c == L' ' || c == L'.') {
            if (out.empty() || out.back() != L'_') out.push_back(L'_');
        }
    }
    while (!out.empty() && out.back() == L'_') out.pop_back();
    if (out.size() > 28) out.resize(28);
    if (out.empty()) out = L"ROOT";
    return out;
}

uint32_t AppendString(std::string& pool, const std::string& utf8) {
    uint32_t offset = static_cast<uint32_t>(pool.size());
    pool.append(utf8);
    return offset;
}

bool WriteAll(HANDLE hFile, const void* data, size_t totalBytes) {
    const BYTE* ptr = static_cast<const BYTE*>(data);
    size_t remaining = totalBytes;
    while (remaining > 0) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(remaining, 32ULL * 1024 * 1024));
        DWORD written = 0;
        if (!WriteFile(hFile, ptr, chunk, &written, nullptr) || written != chunk) {
            return false;
        }
        ptr += chunk;
        remaining -= chunk;
    }
    return true;
}

bool ReadAll(HANDLE hFile, void* data, size_t totalBytes) {
    BYTE* ptr = static_cast<BYTE*>(data);
    size_t remaining = totalBytes;
    while (remaining > 0) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(remaining, 32ULL * 1024 * 1024));
        DWORD readBytes = 0;
        if (!ReadFile(hFile, ptr, chunk, &readBytes, nullptr) || readBytes != chunk) {
            return false;
        }
        ptr += chunk;
        remaining -= chunk;
    }
    return true;
}

DiffStatus ComputeStatus(uint64_t oldB, uint64_t newB) {
    if (oldB == 0 && newB > 0) return DiffStatus::Added;
    if (oldB > 0 && newB == 0) return DiffStatus::Removed;
    if (newB > oldB) return DiffStatus::Grew;
    if (newB < oldB) return DiffStatus::Shrank;
    return DiffStatus::Same;
}

void AddSingleSubtree(const SpaceSnapshot& snap, uint32_t srcIdx, uint32_t dstParent, DiffTree& dst,
                      bool asAdded, bool asRemoved, std::vector<uint8_t>& visited, uint32_t depth = 0) {
    if (srcIdx >= snap.nodes.size() || visited[srcIdx] || depth > kMaxTreeTraversalDepth) return;
    visited[srcIdx] = 1;

    const SnapNode& sn = snap.nodes[srcIdx];
    DiffNode dn;
    dn.name = snap.NodeNameWide(srcIdx);
    dn.parentIdx = dstParent;
    dn.isFile = sn.IsFile();
    if (asAdded) {
        dn.status = DiffStatus::Added;
        dn.oldBytes = 0;
        dn.newBytes = sn.totalBytes;
        dn.deltaBytes = SafeDelta(0, sn.totalBytes);
        dn.oldFiles = 0;
        dn.newFiles = sn.totalFiles;
        dn.deltaFiles = SafeDelta(0, sn.totalFiles);
    } else if (asRemoved) {
        dn.status = DiffStatus::Removed;
        dn.oldBytes = sn.totalBytes;
        dn.newBytes = 0;
        dn.deltaBytes = SafeDelta(sn.totalBytes, 0);
        dn.oldFiles = sn.totalFiles;
        dn.newFiles = 0;
        dn.deltaFiles = SafeDelta(sn.totalFiles, 0);
    } else {
        dn.status = DiffStatus::Same;
        dn.oldBytes = sn.totalBytes;
        dn.newBytes = sn.totalBytes;
        dn.deltaBytes = 0;
        dn.oldFiles = sn.totalFiles;
        dn.newFiles = sn.totalFiles;
        dn.deltaFiles = 0;
    }

    uint32_t dstIdx = static_cast<uint32_t>(dst.nodes.size());
    dst.nodes.push_back(std::move(dn));
    if (dstParent != kInvalidNode) {
        dst.nodes[dstParent].children.push_back(dstIdx);
    }

    if (!sn.IsFile()) {
        bool hasChildNodes = (sn.firstChildIdx != kInvalidNode);
        if (hasChildNodes && sn.smallFilesBytes > 0) {
            DiffNode agg;
            agg.name = L"[当前目录零散小文件汇总]";
            agg.parentIdx = dstIdx;
            agg.isSmallFilesAggregate = true;
            if (asAdded) {
                agg.status = DiffStatus::Added;
                agg.newBytes = sn.smallFilesBytes;
                agg.deltaBytes = SafeDelta(0, sn.smallFilesBytes);
                agg.newFiles = sn.smallFilesCount;
                agg.deltaFiles = SafeDelta(0, sn.smallFilesCount);
            } else if (asRemoved) {
                agg.status = DiffStatus::Removed;
                agg.oldBytes = sn.smallFilesBytes;
                agg.deltaBytes = SafeDelta(sn.smallFilesBytes, 0);
                agg.oldFiles = sn.smallFilesCount;
                agg.deltaFiles = SafeDelta(sn.smallFilesCount, 0);
            } else {
                agg.oldBytes = sn.smallFilesBytes;
                agg.newBytes = sn.smallFilesBytes;
                agg.oldFiles = sn.smallFilesCount;
                agg.newFiles = sn.smallFilesCount;
            }
            uint32_t aggIdx = static_cast<uint32_t>(dst.nodes.size());
            dst.nodes.push_back(std::move(agg));
            dst.nodes[dstIdx].children.push_back(aggIdx);
        }

        size_t guard = 0;
        for (uint32_t c = sn.firstChildIdx;
             c != kInvalidNode && c < snap.nodes.size() && guard++ < snap.nodes.size();
             c = snap.nodes[c].nextSiblingIdx) {
            if (visited[c]) break;
            AddSingleSubtree(snap, c, dstIdx, dst, asAdded, asRemoved, visited, depth + 1);
        }
    }
}

void DiffSubtree(const SpaceSnapshot& oldSnap, uint32_t oldIdx,
                 const SpaceSnapshot& newSnap, uint32_t newIdx,
                 uint32_t dstParent, DiffTree& dst,
                 std::vector<uint8_t>& oldVisited, std::vector<uint8_t>& newVisited,
                 uint32_t depth = 0) {
    if (oldIdx >= oldSnap.nodes.size() || newIdx >= newSnap.nodes.size() ||
        oldVisited[oldIdx] || newVisited[newIdx] || depth > kMaxTreeTraversalDepth) {
        return;
    }
    oldVisited[oldIdx] = 1;
    newVisited[newIdx] = 1;

    const SnapNode& o = oldSnap.nodes[oldIdx];
    const SnapNode& n = newSnap.nodes[newIdx];

    DiffNode dn;
    dn.name = (dstParent == kInvalidNode) ? newSnap.rootPath : newSnap.NodeNameWide(newIdx);
    dn.parentIdx = dstParent;
    dn.isFile = n.IsFile();
    dn.oldBytes = o.totalBytes;
    dn.newBytes = n.totalBytes;
    dn.deltaBytes = SafeDelta(o.totalBytes, n.totalBytes);
    dn.oldFiles = o.totalFiles;
    dn.newFiles = n.totalFiles;
    dn.deltaFiles = SafeDelta(o.totalFiles, n.totalFiles);
    dn.status = ComputeStatus(dn.oldBytes, dn.newBytes);

    uint32_t dstIdx = static_cast<uint32_t>(dst.nodes.size());
    dst.nodes.push_back(std::move(dn));
    if (dstParent != kInvalidNode) {
        dst.nodes[dstParent].children.push_back(dstIdx);
    }

    if (o.IsFile() || n.IsFile()) return;

    // Separate maps for directories and large files to prevent type collisions
    std::unordered_map<std::wstring, uint32_t> oldDirs;
    std::unordered_map<std::wstring, uint32_t> oldFiles;
    size_t oldGuard = 0;
    for (uint32_t c = o.firstChildIdx;
         c != kInvalidNode && c < oldSnap.nodes.size() && oldGuard++ < oldSnap.nodes.size();
         c = oldSnap.nodes[c].nextSiblingIdx) {
        if (oldVisited[c]) break;
        std::wstring key = ToLower(oldSnap.NodeNameWide(c));
        if (oldSnap.nodes[c].IsFile()) oldFiles[key] = c;
        else oldDirs[key] = c;
    }

    bool hasAnyDirectChild = false;
    size_t newGuard = 0;
    for (uint32_t c = n.firstChildIdx;
         c != kInvalidNode && c < newSnap.nodes.size() && newGuard++ < newSnap.nodes.size();
         c = newSnap.nodes[c].nextSiblingIdx) {
        if (newVisited[c]) break;
        hasAnyDirectChild = true;
        std::wstring key = ToLower(newSnap.NodeNameWide(c));
        if (newSnap.nodes[c].IsFile()) {
            auto it = oldFiles.find(key);
            if (it != oldFiles.end()) {
                DiffSubtree(oldSnap, it->second, newSnap, c, dstIdx, dst, oldVisited, newVisited, depth + 1);
                oldFiles.erase(it);
            } else {
                AddSingleSubtree(newSnap, c, dstIdx, dst, true, false, newVisited, depth + 1);
            }
        } else {
            auto it = oldDirs.find(key);
            if (it != oldDirs.end()) {
                DiffSubtree(oldSnap, it->second, newSnap, c, dstIdx, dst, oldVisited, newVisited, depth + 1);
                oldDirs.erase(it);
            } else {
                AddSingleSubtree(newSnap, c, dstIdx, dst, true, false, newVisited, depth + 1);
            }
        }
    }

    for (const auto& kv : oldDirs) {
        hasAnyDirectChild = true;
        AddSingleSubtree(oldSnap, kv.second, dstIdx, dst, false, true, oldVisited, depth + 1);
    }
    for (const auto& kv : oldFiles) {
        hasAnyDirectChild = true;
        AddSingleSubtree(oldSnap, kv.second, dstIdx, dst, false, true, oldVisited, depth + 1);
    }

    if (hasAnyDirectChild && (o.smallFilesBytes > 0 || n.smallFilesBytes > 0)) {
        DiffNode agg;
        agg.name = L"[当前目录零散小文件汇总]";
        agg.parentIdx = dstIdx;
        agg.isSmallFilesAggregate = true;
        agg.oldBytes = o.smallFilesBytes;
        agg.newBytes = n.smallFilesBytes;
        agg.deltaBytes = SafeDelta(o.smallFilesBytes, n.smallFilesBytes);
        agg.oldFiles = o.smallFilesCount;
        agg.newFiles = n.smallFilesCount;
        agg.deltaFiles = SafeDelta(o.smallFilesCount, n.smallFilesCount);
        agg.status = ComputeStatus(agg.oldBytes, agg.newBytes);
        uint32_t aggIdx = static_cast<uint32_t>(dst.nodes.size());
        dst.nodes.push_back(std::move(agg));
        dst.nodes[dstIdx].children.push_back(aggIdx);
    }
}

bool IsAncestorOf(const DiffTree& tree, uint32_t possibleAncestor, uint32_t nodeIdx) {
    uint32_t cur = nodeIdx;
    while (cur != kInvalidNode) {
        if (cur == possibleAncestor) return true;
        cur = tree.nodes[cur].parentIdx;
    }
    return false;
}

void ComputeHotspots(DiffTree& tree, int64_t minAbsBytes) {
    tree.topGrowthHotspots.clear();
    tree.topShrinkHotspots.clear();

    std::vector<uint32_t> growthCandidates;
    std::vector<uint32_t> shrinkCandidates;

    for (uint32_t i = 1; i < tree.nodes.size(); ++i) {
        const auto& dn = tree.nodes[i];
        if (dn.isFile || dn.isSmallFilesAggregate) continue;

        if (dn.deltaBytes >= minAbsBytes) {
            bool isPassThrough = false;
            int64_t thresh = static_cast<int64_t>(static_cast<double>(dn.deltaBytes) * 0.80);
            for (uint32_t c : dn.children) {
                const auto& ch = tree.nodes[c];
                if (!ch.isFile && !ch.isSmallFilesAggregate && ch.deltaBytes >= thresh) {
                    isPassThrough = true;
                    break;
                }
            }
            if (!isPassThrough) growthCandidates.push_back(i);
        } else if (dn.deltaBytes <= -minAbsBytes) {
            bool isPassThrough = false;
            int64_t thresh = static_cast<int64_t>(static_cast<double>(dn.deltaBytes) * 0.80);
            for (uint32_t c : dn.children) {
                const auto& ch = tree.nodes[c];
                if (!ch.isFile && !ch.isSmallFilesAggregate && ch.deltaBytes <= thresh) {
                    isPassThrough = true;
                    break;
                }
            }
            if (!isPassThrough) shrinkCandidates.push_back(i);
        }
    }

    std::sort(growthCandidates.begin(), growthCandidates.end(), [&](uint32_t a, uint32_t b) {
        return tree.nodes[a].deltaBytes > tree.nodes[b].deltaBytes;
    });
    std::sort(shrinkCandidates.begin(), shrinkCandidates.end(), [&](uint32_t a, uint32_t b) {
        return tree.nodes[a].deltaBytes < tree.nodes[b].deltaBytes;
    });

    auto pickDistinct = [&](const std::vector<uint32_t>& cands, std::vector<DiffHotspot>& out) {
        for (uint32_t idx : cands) {
            if (out.size() >= 6) break;
            bool overlaps = false;
            for (const auto& existing : out) {
                if (IsAncestorOf(tree, idx, existing.diffNodeIdx) || IsAncestorOf(tree, existing.diffNodeIdx, idx)) {
                    overlaps = true;
                    break;
                }
            }
            if (overlaps) continue;
            DiffHotspot h;
            h.diffNodeIdx = idx;
            h.relativePath = tree.BuildRelativePath(idx);
            h.deltaBytes = tree.nodes[idx].deltaBytes;
            h.newBytes = tree.nodes[idx].newBytes;
            out.push_back(std::move(h));
        }
    };

    pickDistinct(growthCandidates, tree.topGrowthHotspots);
    pickDistinct(shrinkCandidates, tree.topShrinkHotspots);
}

} // namespace

// ---------- SpaceSnapshot Helpers ----------

std::string_view SpaceSnapshot::NodeNameUtf8(uint32_t idx) const {
    if (idx >= nodes.size()) return {};
    const auto& n = nodes[idx];
    if (static_cast<size_t>(n.nameOffset) + n.nameLen > stringPool.size()) return {};
    return std::string_view(stringPool.data() + n.nameOffset, n.nameLen);
}

std::wstring SpaceSnapshot::NodeNameWide(uint32_t idx) const {
    return Utf8ToWide(NodeNameUtf8(idx));
}

std::wstring SpaceSnapshot::BuildNodeFullPath(uint32_t idx) const {
    if (idx >= nodes.size()) return rootPath;
    if (idx == 0) return rootPath;
    std::vector<std::wstring> parts;
    std::vector<uint8_t> visited;
    uint32_t cur = idx;
    size_t steps = 0;
    while (cur != kInvalidNode && cur != 0 && cur < nodes.size() && steps < nodes.size()) {
        if (!visited.empty() && visited[cur]) break;
        if (steps >= 64) {
            if (visited.empty()) {
                visited.assign(nodes.size(), 0);
                uint32_t r = idx;
                for (size_t k = 0; k < steps && r < nodes.size(); ++k) {
                    visited[r] = 1;
                    r = nodes[r].parentIdx;
                }
            }
            if (visited[cur]) break;
            visited[cur] = 1;
        }
        parts.push_back(NodeNameWide(cur));
        cur = nodes[cur].parentIdx;
        ++steps;
    }
    std::wstring path = rootPath;
    for (auto it = parts.rbegin(); it != parts.rend(); ++it) {
        path = JoinPath(path, *it);
    }
    return path;
}

// ---------- DiffTree Helpers ----------

std::wstring DiffTree::BuildFullPath(uint32_t diffIdx) const {
    if (diffIdx >= nodes.size()) return rootPath;
    if (diffIdx == 0) return rootPath;
    std::vector<std::wstring> parts;
    uint32_t cur = diffIdx;
    while (cur != kInvalidNode && cur != 0) {
        if (!nodes[cur].isSmallFilesAggregate) {
            parts.push_back(nodes[cur].name);
        }
        cur = nodes[cur].parentIdx;
    }
    std::wstring path = rootPath;
    for (auto it = parts.rbegin(); it != parts.rend(); ++it) {
        path = JoinPath(path, *it);
    }
    return path;
}

std::wstring DiffTree::BuildRelativePath(uint32_t diffIdx) const {
    if (diffIdx >= nodes.size() || diffIdx == 0) return rootPath;
    std::vector<std::wstring> parts;
    uint32_t cur = diffIdx;
    while (cur != kInvalidNode && cur != 0) {
        parts.push_back(nodes[cur].name);
        cur = nodes[cur].parentIdx;
    }
    std::wstring rel;
    for (auto it = parts.rbegin(); it != parts.rend(); ++it) {
        if (!rel.empty()) rel.push_back(L'\\');
        rel += *it;
    }
    return rel;
}

std::vector<uint32_t> DiffTree::BuildBreadcrumbChain(uint32_t diffIdx) const {
    std::vector<uint32_t> chain;
    uint32_t cur = (diffIdx < nodes.size()) ? diffIdx : 0;
    while (cur != kInvalidNode) {
        chain.push_back(cur);
        cur = nodes[cur].parentIdx;
    }
    std::reverse(chain.begin(), chain.end());
    return chain;
}

// ---------- Formatting & Paths ----------

std::wstring DefaultSnapshotDirectory() {
    std::wstring localApp = GetKnownFolder(FOLDERID_LocalAppData);
    if (localApp.empty()) localApp = GetEnvVar(L"TEMP");
    return JoinPath(localApp, L"SysClean\\Snapshots");
}

std::wstring NormalizeSnapshotRootPath(const std::wstring& path) {
    if (StartsWithI(Trim(path), L"WSL://")) {
        std::wstring p = Trim(path);
        for (wchar_t& c : p) { if (c == L'\\') c = L'/'; }
        if (p.back() != L'/') p.push_back(L'/');
        return p;
    }
    std::wstring norm = NormalizeSlashes(Trim(path));
    if (norm.empty()) return GetSystemDriveRoot();
    if (norm.size() == 2 && iswalpha(norm[0]) && norm[1] == L':') {
        norm.push_back(L'\\');
        return norm;
    }
    return TrimTrailingSlash(norm);
}

std::wstring FormatUnixTimestampShort(uint64_t unixSec) {
    if (unixSec == 0) return L"--";
    constexpr uint64_t kEpochDiff100ns = 116444736000000000ULL;
    ULARGE_INTEGER uli = {};
    uli.QuadPart = unixSec * 10000000ULL + kEpochDiff100ns;
    FILETIME ftUtc = {uli.LowPart, uli.HighPart};
    FILETIME ftLocal = {};
    FileTimeToLocalFileTime(&ftUtc, &ftLocal);
    SYSTEMTIME st = {};
    FileTimeToSystemTime(&ftLocal, &st);
    wchar_t buf[32] = {};
    swprintf(buf, 32, L"%02d-%02d %02d:%02d", st.wMonth, st.wDay, st.wHour, st.wMinute);
    return buf;
}

std::wstring FormatSignedBytes(int64_t deltaBytes) {
    if (deltaBytes == 0) return L"0 B";
    uint64_t mag = 0;
    if (deltaBytes > 0) {
        mag = static_cast<uint64_t>(deltaBytes);
    } else if (deltaBytes == (std::numeric_limits<int64_t>::min)()) {
        mag = static_cast<uint64_t>((std::numeric_limits<int64_t>::max)()) + 1ULL;
    } else {
        mag = static_cast<uint64_t>(-deltaBytes);
    }
    return (deltaBytes > 0 ? L"+" : L"-") + FormatBytes(mag);
}

// ---------- Multi-Threaded Space Snapshot Scanner ----------

SpaceSnapshot CaptureSpaceSnapshot(
    const std::wstring& rootPath,
    const SnapshotOptions& opts,
    std::atomic<bool>& cancelFlag,
    SpaceProgressCallback onProgress) {
    if (StartsWithI(Trim(rootPath), L"WSL://")) {
        std::wstring rest = Trim(rootPath).substr(6);
        size_t slash = rest.find_first_of(L"/\\");
        std::wstring distro = (slash == std::wstring::npos) ? rest : rest.substr(0, slash);
        if (!util::IsSafeWslDistroName(distro)) {
            SpaceSnapshot invalid;
            invalid.rootPath = NormalizeSnapshotRootPath(rootPath);
            invalid.timestampUnix = NowUnixSeconds();
            invalid.largeFileThresholdBytes = opts.largeFileThresholdBytes;
            return invalid;
        }
        return CaptureWslSpaceSnapshot(distro, opts, cancelFlag, onProgress);
    }
    SpaceSnapshot snap;
    snap.rootPath = NormalizeSnapshotRootPath(rootPath);
    snap.timestampUnix = NowUnixSeconds();
    snap.largeFileThresholdBytes = opts.largeFileThresholdBytes;

    // Reserve root node at index 0
    snap.nodes.reserve(65536);
    snap.stringPool.reserve(1024 * 1024);
    {
        std::string rootUtf8 = WideToUtf8(snap.rootPath);
        SnapNode root;
        root.nameOffset = AppendString(snap.stringPool, rootUtf8);
        root.nameLen = static_cast<uint32_t>(rootUtf8.size());
        root.parentIdx = kInvalidNode;
        snap.nodes.push_back(root);
    }

    struct WorkItem {
        uint32_t nodeIdx = 0;
        std::wstring fullPath;
    };

    std::mutex queueMutex;
    std::condition_variable queueCv;
    std::deque<WorkItem> queue;
    queue.push_back({0, snap.rootPath});
    int activeWorkers = 0;

    std::mutex arenaMutex;
    std::atomic<uint64_t> dirsScanned{0};
    std::atomic<uint64_t> filesScanned{0};
    std::atomic<uint64_t> bytesScanned{0};
    std::mutex progressMutex;
    std::atomic<ULONGLONG> lastEmitMs{0};

    unsigned int hw = std::thread::hardware_concurrency();
    uint32_t workerCount = opts.threadCount > 0 ? opts.threadCount : std::clamp(hw == 0 ? 4u : hw, 4u, 12u);

    auto workerFn = [&]() {
        while (true) {
            WorkItem item;
            {
                std::unique_lock<std::mutex> lk(queueMutex);
                queueCv.wait(lk, [&]() {
                    return !queue.empty() || activeWorkers == 0 || cancelFlag.load(std::memory_order_relaxed);
                });
                if (cancelFlag.load(std::memory_order_relaxed) || (queue.empty() && activeWorkers == 0)) {
                    return;
                }
                item = std::move(queue.front());
                queue.pop_front();
                ++activeWorkers;
            }

            std::vector<std::wstring> localDirs;
            struct LargeFile {
                std::wstring name;
                uint64_t size = 0;
            };
            std::vector<LargeFile> localLarge;
            uint64_t smallBytes = 0;
            uint32_t smallCount = 0;
            uint64_t dirTotalBytesSeen = 0;
            uint64_t dirTotalFilesSeen = 0;

            std::wstring search = JoinPath(ToLongPath(item.fullPath), L"*");
            WIN32_FIND_DATAW wfd = {};
            FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd,
                                          FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH));
            if (fg.valid()) {
                do {
                    if (cancelFlag.load(std::memory_order_relaxed)) break;
                    const wchar_t* name = wfd.cFileName;
                    if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) {
                        continue;
                    }
                    if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes)) {
                        continue;
                    }
                    if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                        localDirs.emplace_back(name);
                    } else {
                        uint64_t sz = CombineFileSize(wfd.nFileSizeHigh, wfd.nFileSizeLow);
                        dirTotalBytesSeen += sz;
                        ++dirTotalFilesSeen;
                        if (sz >= opts.largeFileThresholdBytes) {
                            localLarge.push_back({name, sz});
                        } else {
                            smallBytes += sz;
                            ++smallCount;
                        }
                    }
                } while (FindNextFileW(fg, &wfd));
            }

            // Cap large file nodes per directory while conserving 100% of bytes
            if (localLarge.size() > opts.maxLargeFilesPerDir) {
                std::sort(localLarge.begin(), localLarge.end(), [](const LargeFile& a, const LargeFile& b) {
                    return a.size > b.size;
                });
                for (size_t i = opts.maxLargeFilesPerDir; i < localLarge.size(); ++i) {
                    smallBytes += localLarge[i].size;
                    ++smallCount;
                }
                localLarge.resize(opts.maxLargeFilesPerDir);
            }

            std::vector<WorkItem> nextWork;
            nextWork.reserve(localDirs.size());
            {
                std::lock_guard<std::mutex> lk(arenaMutex);
                // Always index snap.nodes by integer index (never retain pointers across push_back!)
                snap.nodes[item.nodeIdx].smallFilesBytes = smallBytes;
                snap.nodes[item.nodeIdx].smallFilesCount = smallCount;

                uint32_t prevSibling = kInvalidNode;
                auto linkChild = [&](uint32_t childIdx) {
                    if (prevSibling == kInvalidNode) {
                        snap.nodes[item.nodeIdx].firstChildIdx = childIdx;
                    } else {
                        snap.nodes[prevSibling].nextSiblingIdx = childIdx;
                    }
                    prevSibling = childIdx;
                };

                for (const auto& dname : localDirs) {
                    if (snap.nodes.size() >= opts.maxNodes) break;
                    std::string utf8 = WideToUtf8(dname);
                    SnapNode child;
                    child.nameOffset = AppendString(snap.stringPool, utf8);
                    child.nameLen = static_cast<uint32_t>(utf8.size());
                    child.parentIdx = item.nodeIdx;
                    uint32_t childIdx = static_cast<uint32_t>(snap.nodes.size());
                    snap.nodes.push_back(child);
                    linkChild(childIdx);
                    nextWork.push_back({childIdx, JoinPath(item.fullPath, dname)});
                }

                for (const auto& lf : localLarge) {
                    if (snap.nodes.size() >= opts.maxNodes) {
                        snap.nodes[item.nodeIdx].smallFilesBytes += lf.size;
                        ++snap.nodes[item.nodeIdx].smallFilesCount;
                        continue;
                    }
                    std::string utf8 = WideToUtf8(lf.name);
                    SnapNode child;
                    child.nameOffset = AppendString(snap.stringPool, utf8);
                    child.nameLen = static_cast<uint32_t>(utf8.size());
                    child.parentIdx = item.nodeIdx;
                    child.flags = 1u;
                    child.totalBytes = lf.size;
                    child.totalFiles = 1u;
                    uint32_t childIdx = static_cast<uint32_t>(snap.nodes.size());
                    snap.nodes.push_back(child);
                    linkChild(childIdx);
                }
            }

            dirsScanned.fetch_add(1, std::memory_order_relaxed);
            filesScanned.fetch_add(dirTotalFilesSeen, std::memory_order_relaxed);
            bytesScanned.fetch_add(dirTotalBytesSeen, std::memory_order_relaxed);

            if (onProgress) {
                ULONGLONG nowMs = GetTickCount64();
                if (nowMs - lastEmitMs.load(std::memory_order_relaxed) >= 50) {
                    std::lock_guard<std::mutex> plk(progressMutex);
                    if (nowMs - lastEmitMs.load(std::memory_order_relaxed) >= 50) {
                        lastEmitMs.store(nowMs, std::memory_order_relaxed);
                        SpaceScanProgress sp;
                        sp.dirsScanned = dirsScanned.load(std::memory_order_relaxed);
                        sp.filesScanned = filesScanned.load(std::memory_order_relaxed);
                        sp.bytesScanned = bytesScanned.load(std::memory_order_relaxed);
                        sp.currentDir = item.fullPath;
                        onProgress(sp);
                    }
                }
            }

            {
                std::lock_guard<std::mutex> lk(queueMutex);
                for (auto& nw : nextWork) {
                    queue.push_back(std::move(nw));
                }
                --activeWorkers;
                if (activeWorkers == 0 || !queue.empty() || cancelFlag.load(std::memory_order_relaxed)) {
                    queueCv.notify_all();
                }
            }
        }
    };

    std::vector<std::thread> workers;
    workers.reserve(workerCount);
    for (uint32_t i = 0; i < workerCount; ++i) {
        workers.emplace_back(workerFn);
    }
    for (auto& t : workers) {
        if (t.joinable()) t.join();
    }

    // Bottom-up size & file count aggregation (parentIdx is strictly < childIdx)
    for (size_t idx = snap.nodes.size(); idx-- > 0;) {
        if (snap.nodes[idx].IsFile()) continue;
        uint64_t tb = snap.nodes[idx].smallFilesBytes;
        uint32_t tf = snap.nodes[idx].smallFilesCount;
        for (uint32_t c = snap.nodes[idx].firstChildIdx; c != kInvalidNode; c = snap.nodes[c].nextSiblingIdx) {
            tb += snap.nodes[c].totalBytes;
            tf += snap.nodes[c].totalFiles;
        }
        snap.nodes[idx].totalBytes = tb;
        snap.nodes[idx].totalFiles = tf;
    }

    if (onProgress) {
        SpaceScanProgress sp;
        sp.dirsScanned = dirsScanned.load(std::memory_order_relaxed);
        sp.filesScanned = filesScanned.load(std::memory_order_relaxed);
        sp.bytesScanned = snap.nodes[0].totalBytes;
        sp.currentDir = cancelFlag.load() ? sysclean::i18n::Text(L"快照扫描已取消") : sysclean::i18n::Text(L"快照扫描完成");
        onProgress(sp);
    }
    return snap;
}

// ---------- Binary Snapshot Persistence (.scsnap) ----------

bool SaveSpaceSnapshot(SpaceSnapshot& snap, const std::wstring& snapshotDir, std::wstring& outError) {
    outError.clear();
    if (snap.nodes.empty()) {
        outError = sysclean::i18n::Text(L"空快照无法保存");
        return false;
    }
    if (!EnsureDirRecursive(snapshotDir)) {
        outError = sysclean::i18n::Text(L"无法创建快照目录: ") + snapshotDir;
        return false;
    }

    std::wstring baseName = MakeRootSlug(snap.rootPath) + L"_" + FormatTimestampCompact();
    std::wstring fullPath;
    HANDLE hFile = INVALID_HANDLE_VALUE;
    for (int seq = 0; seq < 1000; ++seq) {
        std::wstring fileName = (seq == 0)
            ? (baseName + L".scsnap")
            : (baseName + L"_" + std::to_wstring(seq) + L".scsnap");
        fullPath = JoinPath(snapshotDir, fileName);
        hFile = CreateFileW(
            ToLongPath(fullPath).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_FILE_EXISTS) break;
    }
    if (hFile == INVALID_HANDLE_VALUE) {
        outError = sysclean::i18n::Text(L"无法写入快照文件: ") + fullPath;
        return false;
    }

    std::string rootUtf8 = WideToUtf8(snap.rootPath);
    SnapshotFileHeader hdr;
    hdr.magic = kSnapMagic;
    hdr.version = kSnapVersion;
    hdr.timestampUnix = snap.timestampUnix;
    hdr.largeFileThresholdBytes = snap.largeFileThresholdBytes;
    hdr.rootTotalBytes = snap.nodes[0].totalBytes;
    hdr.rootTotalFiles = snap.nodes[0].totalFiles;
    hdr.rootPathUtf8Len = static_cast<uint32_t>(rootUtf8.size());
    hdr.nodeCount = static_cast<uint32_t>(snap.nodes.size());
    hdr.stringPoolBytes = static_cast<uint64_t>(snap.stringPool.size());

    bool ok = WriteAll(hFile, &hdr, sizeof(hdr)) &&
              WriteAll(hFile, rootUtf8.data(), rootUtf8.size()) &&
              WriteAll(hFile, snap.nodes.data(), snap.nodes.size() * sizeof(SnapNode)) &&
              WriteAll(hFile, snap.stringPool.data(), snap.stringPool.size());
    CloseHandle(hFile);

    if (!ok) {
        DeleteFileW(ToLongPath(fullPath).c_str());
        outError = sysclean::i18n::Text(L"写入快照数据失败");
        return false;
    }
    snap.filePath = fullPath;
    return true;
}

bool LoadSpaceSnapshot(const std::wstring& filePath, SpaceSnapshot& outSnap, std::wstring& outError) {
    outError.clear();
    outSnap = {};

    HANDLE hFile = CreateFileW(
        ToLongPath(filePath).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        outError = sysclean::i18n::Text(L"无法打开快照文件: ") + filePath;
        return false;
    }

    LARGE_INTEGER fileSizeLi = {};
    if (!GetFileSizeEx(hFile, &fileSizeLi) || fileSizeLi.QuadPart < static_cast<LONGLONG>(sizeof(SnapshotFileHeader))) {
        CloseHandle(hFile);
        outError = sysclean::i18n::Text(L"快照文件格式无效或版本不兼容");
        return false;
    }
    const uint64_t fileBytes = static_cast<uint64_t>(fileSizeLi.QuadPart);

    SnapshotFileHeader hdr;
    if (!ReadAll(hFile, &hdr, sizeof(hdr)) || hdr.magic != kSnapMagic || hdr.version != kSnapVersion ||
        hdr.nodeCount == 0 || hdr.nodeCount > 5000000 || hdr.stringPoolBytes > 256ULL * 1024 * 1024 ||
        hdr.rootPathUtf8Len == 0 || hdr.rootPathUtf8Len > 32768) {
        CloseHandle(hFile);
        outError = sysclean::i18n::Text(L"快照文件格式无效或版本不兼容");
        return false;
    }

    auto checkedAdd = [](uint64_t a, uint64_t b, uint64_t& out) {
        if (b > (std::numeric_limits<uint64_t>::max)() - a) return false;
        out = a + b;
        return true;
    };
    uint64_t expectedBytes = sizeof(SnapshotFileHeader);
    if (static_cast<uint64_t>(hdr.nodeCount) > (std::numeric_limits<uint64_t>::max)() / sizeof(SnapNode)) {
        CloseHandle(hFile);
        outError = sysclean::i18n::Text(L"快照文件格式无效或版本不兼容");
        return false;
    }
    uint64_t nodesBytes = static_cast<uint64_t>(hdr.nodeCount) * sizeof(SnapNode);
    if (!checkedAdd(expectedBytes, hdr.rootPathUtf8Len, expectedBytes) ||
        !checkedAdd(expectedBytes, nodesBytes, expectedBytes) ||
        !checkedAdd(expectedBytes, hdr.stringPoolBytes, expectedBytes) ||
        expectedBytes > fileBytes) {
        CloseHandle(hFile);
        outError = sysclean::i18n::Text(L"读取快照数据损坏");
        return false;
    }

    std::string rootUtf8(hdr.rootPathUtf8Len, '\0');
    bool ok = ReadAll(hFile, rootUtf8.data(), rootUtf8.size());
    outSnap.nodes.resize(hdr.nodeCount);
    ok = ok && ReadAll(hFile, outSnap.nodes.data(), static_cast<size_t>(nodesBytes));
    outSnap.stringPool.resize(static_cast<size_t>(hdr.stringPoolBytes));
    ok = ok && ((hdr.stringPoolBytes == 0) || ReadAll(hFile, outSnap.stringPool.data(), static_cast<size_t>(hdr.stringPoolBytes)));
    CloseHandle(hFile);

    if (!ok) {
        outSnap = {};
        outError = sysclean::i18n::Text(L"读取快照数据损坏");
        return false;
    }

    // Validate all node indices, string pool bounds, and tree acyclicity / parent-child consistency.
    const uint32_t nodeCount = static_cast<uint32_t>(outSnap.nodes.size());
    const size_t poolSize = outSnap.stringPool.size();
    bool validGraph = true;
    for (uint32_t i = 0; i < nodeCount; ++i) {
        const SnapNode& n = outSnap.nodes[i];
        if (i == 0) {
            if (n.parentIdx != kInvalidNode) { validGraph = false; break; }
        } else {
            if (n.parentIdx >= nodeCount) { validGraph = false; break; }
        }
        if (n.firstChildIdx != kInvalidNode && n.firstChildIdx >= nodeCount) { validGraph = false; break; }
        if (n.nextSiblingIdx != kInvalidNode && n.nextSiblingIdx >= nodeCount) { validGraph = false; break; }
        if (n.IsFile() && n.firstChildIdx != kInvalidNode) { validGraph = false; break; }
        if (n.nameOffset > poolSize || n.nameLen > poolSize - n.nameOffset) { validGraph = false; break; }
    }
    if (validGraph) {
        std::vector<uint8_t> visited(nodeCount, 0);
        std::vector<uint32_t> stack;
        stack.push_back(0);
        visited[0] = 1;
        while (!stack.empty() && validGraph) {
            uint32_t cur = stack.back();
            stack.pop_back();
            uint32_t child = outSnap.nodes[cur].firstChildIdx;
            while (child != kInvalidNode) {
                if (child >= nodeCount || visited[child] || outSnap.nodes[child].parentIdx != cur) {
                    validGraph = false;
                    break;
                }
                visited[child] = 1;
                stack.push_back(child);
                child = outSnap.nodes[child].nextSiblingIdx;
            }
        }
        if (validGraph) {
            for (uint8_t v : visited) {
                if (!v) {
                    validGraph = false;
                    break;
                }
            }
        }
    }
    if (!validGraph) {
        outSnap = {};
        outError = sysclean::i18n::Text(L"快照树结构损坏或存在无效索引");
        return false;
    }

    outSnap.filePath = filePath;
    outSnap.rootPath = NormalizeSnapshotRootPath(Utf8ToWide(rootUtf8));
    outSnap.timestampUnix = hdr.timestampUnix;
    outSnap.largeFileThresholdBytes = hdr.largeFileThresholdBytes;
    return true;
}

std::vector<SnapshotMeta> ListSpaceSnapshots(const std::wstring& snapshotDir, const std::wstring& filterRootPath) {
    std::vector<SnapshotMeta> list;
    if (snapshotDir.empty() || !IsDirectoryRaw(snapshotDir)) return list;

    std::wstring filterKey = filterRootPath.empty() ? L"" : CanonicalKey(NormalizeSnapshotRootPath(filterRootPath));
    std::wstring search = JoinPath(ToLongPath(snapshotDir), L"*.scsnap");
    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileW(search.c_str(), &wfd));
    if (!fg.valid()) return list;

    do {
        if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        std::wstring full = JoinPath(snapshotDir, wfd.cFileName);
        HANDLE hFile = CreateFileW(
            ToLongPath(full).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile == INVALID_HANDLE_VALUE) continue;

        SnapshotFileHeader hdr;
        bool ok = ReadAll(hFile, &hdr, sizeof(hdr)) && hdr.magic == kSnapMagic && hdr.version == kSnapVersion;
        std::string rootUtf8;
        if (ok) {
            if (hdr.rootPathUtf8Len > 0 && hdr.rootPathUtf8Len < 4096) {
                rootUtf8.resize(hdr.rootPathUtf8Len);
                ok = ReadAll(hFile, rootUtf8.data(), rootUtf8.size());
            } else {
                ok = false;
            }
        }
        CloseHandle(hFile);
        if (!ok) continue;

        std::wstring root = NormalizeSnapshotRootPath(Utf8ToWide(rootUtf8));
        if (!filterKey.empty() && CanonicalKey(root) != filterKey) continue;

        SnapshotMeta meta;
        meta.filePath = full;
        meta.rootPath = root;
        meta.timestampUnix = hdr.timestampUnix;
        meta.rootTotalBytes = hdr.rootTotalBytes;
        meta.rootTotalFiles = hdr.rootTotalFiles;
        meta.snapshotFileBytes = CombineFileSize(wfd.nFileSizeHigh, wfd.nFileSizeLow);
        list.push_back(std::move(meta));
    } while (FindNextFileW(fg, &wfd));

    std::sort(list.begin(), list.end(), [](const SnapshotMeta& a, const SnapshotMeta& b) {
        return a.timestampUnix > b.timestampUnix;
    });
    return list;
}

// ---------- Tree Diff & Hotspot Attribution ----------

DiffTree BuildSingleSnapshotView(const SpaceSnapshot& currentSnap) {
    DiffTree tree;
    tree.rootPath = currentSnap.rootPath;
    tree.newTimestampUnix = currentSnap.timestampUnix;
    tree.hasBaseline = false;
    if (currentSnap.nodes.empty()) return tree;
    tree.nodes.reserve(currentSnap.nodes.size());
    std::vector<uint8_t> visited(currentSnap.nodes.size(), 0);
    AddSingleSubtree(currentSnap, 0, kInvalidNode, tree, false, false, visited);
    if (!tree.nodes.empty()) tree.nodes[0].name = currentSnap.rootPath;
    return tree;
}

DiffTree DiffSpaceSnapshots(const SpaceSnapshot& oldSnap, const SpaceSnapshot& newSnap) {
    DiffTree tree;
    tree.rootPath = newSnap.rootPath;
    tree.oldTimestampUnix = oldSnap.timestampUnix;
    tree.newTimestampUnix = newSnap.timestampUnix;
    tree.hasBaseline = true;
    if (oldSnap.nodes.empty() || newSnap.nodes.empty()) return tree;

    tree.nodes.reserve(std::max(oldSnap.nodes.size(), newSnap.nodes.size()));
    std::vector<uint8_t> oldVisited(oldSnap.nodes.size(), 0);
    std::vector<uint8_t> newVisited(newSnap.nodes.size(), 0);
    DiffSubtree(oldSnap, 0, newSnap, 0, kInvalidNode, tree, oldVisited, newVisited);

    // Use adaptive hotspot threshold: 1 MB normally, or 32 KB for tiny sandbox directories
    int64_t minHotspot = (tree.nodes[0].newBytes < 20ULL * 1024 * 1024 && tree.nodes[0].oldBytes < 20ULL * 1024 * 1024)
                             ? 32LL * 1024
                             : 1024LL * 1024;
    ComputeHotspots(tree, minHotspot);
    return tree;
}

std::string DiffTreeToJson(const DiffTree& diff) {
    std::ostringstream oss;
    uint64_t oldTotal = diff.nodes.empty() ? 0 : diff.nodes[0].oldBytes;
    uint64_t newTotal = diff.nodes.empty() ? 0 : diff.nodes[0].newBytes;
    int64_t deltaTotal = diff.nodes.empty() ? 0 : diff.nodes[0].deltaBytes;

    oss << "{\n";
    oss << "  \"rootPath\": \"" << JsonEscape(WideToUtf8(diff.rootPath)) << "\",\n";
    oss << "  \"hasBaseline\": " << (diff.hasBaseline ? "true" : "false") << ",\n";
    oss << "  \"oldBytes\": " << oldTotal << ",\n";
    oss << "  \"newBytes\": " << newTotal << ",\n";
    oss << "  \"deltaBytes\": " << deltaTotal << ",\n";
    oss << "  \"topGrowthHotspots\": [\n";
    for (size_t i = 0; i < diff.topGrowthHotspots.size(); ++i) {
        const auto& h = diff.topGrowthHotspots[i];
        oss << "    { \"path\": \"" << JsonEscape(WideToUtf8(h.relativePath))
            << "\", \"deltaBytes\": " << h.deltaBytes
            << ", \"newBytes\": " << h.newBytes << " }"
            << (i + 1 < diff.topGrowthHotspots.size() ? "," : "") << "\n";
    }
    oss << "  ],\n";
    oss << "  \"topShrinkHotspots\": [\n";
    for (size_t i = 0; i < diff.topShrinkHotspots.size(); ++i) {
        const auto& h = diff.topShrinkHotspots[i];
        oss << "    { \"path\": \"" << JsonEscape(WideToUtf8(h.relativePath))
            << "\", \"deltaBytes\": " << h.deltaBytes
            << ", \"newBytes\": " << h.newBytes << " }"
            << (i + 1 < diff.topShrinkHotspots.size() ? "," : "") << "\n";
    }
    oss << "  ]\n";
    oss << "}\n";
    return oss.str();
}

} // namespace sysclean
