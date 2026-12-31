#include "ui/i18n.hpp"
#include "engine/protected_cleanup.hpp"
#include "engine/win_utils.hpp"

#include <shellapi.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <shobjidl.h>

#include <algorithm>
#include <unordered_set>

#ifndef FOFX_RECYCLEONDELETE
#define FOFX_RECYCLEONDELETE 0x00080000
#endif

namespace sysclean::util {

namespace {

thread_local RecycleExecutorFn* g_threadRecycleOverride = nullptr;

bool IsCancelHresult(HRESULT hr) {
    return hr == E_ABORT ||
           hr == HRESULT_FROM_WIN32(ERROR_CANCELLED) ||
           hr == static_cast<HRESULT>(0x80270000L); // COPYENGINE_E_USER_CANCELLED
}

RecycleItemStatus ClassifyRecycleFailure(HRESULT hr) {
    if (IsCancelHresult(hr)) {
        return RecycleItemStatus::Cancelled;
    }
    if (hr == HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED) ||
        hr == HRESULT_FROM_WIN32(ERROR_FILENAME_EXCED_RANGE) ||
        hr == CO_E_PATHTOOLONG ||
        (static_cast<uint32_t>(hr) >= 0x80270030U && static_cast<uint32_t>(hr) <= 0x8027003FU)) {
        return RecycleItemStatus::SkippedUnsupported;
    }
    if (hr == HRESULT_FROM_WIN32(ERROR_SHARING_VIOLATION) ||
        hr == HRESULT_FROM_WIN32(ERROR_LOCK_VIOLATION) ||
        hr == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED) ||
        hr == E_ACCESSDENIED ||
        hr == static_cast<HRESULT>(0x80270004L) || // COPYENGINE_E_SHARING_VIOLATION_SRC
        hr == static_cast<HRESULT>(0x8027000AL)) { // COPYENGINE_E_ACCESS_DENIED_SRC
        return RecycleItemStatus::SkippedLocked;
    }
    return RecycleItemStatus::Failed;
}

} // namespace

RecycleProgressSink::RecycleProgressSink(size_t itemIndex, const std::atomic<bool>& cancelFlag, VerifyFn verifyFn)
    : itemIndex_(itemIndex), cancelFlag_(cancelFlag), verifyFn_(std::move(verifyFn)) {}

HRESULT STDMETHODCALLTYPE RecycleProgressSink::QueryInterface(REFIID riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (riid == IID_IUnknown || riid == IID_IFileOperationProgressSink) {
        *ppv = static_cast<IFileOperationProgressSink*>(this);
        AddRef();
        return S_OK;
    }
    *ppv = nullptr;
    return E_NOINTERFACE;
}

ULONG STDMETHODCALLTYPE RecycleProgressSink::AddRef() {
    return static_cast<ULONG>(InterlockedIncrement(&refCount_));
}

ULONG STDMETHODCALLTYPE RecycleProgressSink::Release() {
    ULONG rc = static_cast<ULONG>(InterlockedDecrement(&refCount_));
    if (rc == 0) delete this;
    return rc;
}

HRESULT STDMETHODCALLTYPE RecycleProgressSink::StartOperations() { return S_OK; }
HRESULT STDMETHODCALLTYPE RecycleProgressSink::FinishOperations(HRESULT) { return S_OK; }
HRESULT STDMETHODCALLTYPE RecycleProgressSink::PreRenameItem(DWORD, IShellItem*, LPCWSTR) { return S_OK; }
HRESULT STDMETHODCALLTYPE RecycleProgressSink::PostRenameItem(DWORD, IShellItem*, LPCWSTR, HRESULT, IShellItem*) { return S_OK; }
HRESULT STDMETHODCALLTYPE RecycleProgressSink::PreMoveItem(DWORD, IShellItem*, IShellItem*, LPCWSTR) { return S_OK; }
HRESULT STDMETHODCALLTYPE RecycleProgressSink::PostMoveItem(DWORD, IShellItem*, IShellItem*, LPCWSTR, HRESULT, IShellItem*) { return S_OK; }
HRESULT STDMETHODCALLTYPE RecycleProgressSink::PreCopyItem(DWORD, IShellItem*, IShellItem*, LPCWSTR) { return S_OK; }
HRESULT STDMETHODCALLTYPE RecycleProgressSink::PostCopyItem(DWORD, IShellItem*, IShellItem*, LPCWSTR, HRESULT, IShellItem*) { return S_OK; }

HRESULT STDMETHODCALLTYPE RecycleProgressSink::PreDeleteItem(DWORD dwFlags, IShellItem*) {
    if (cancelFlag_.load(std::memory_order_relaxed)) {
        return HRESULT_FROM_WIN32(ERROR_CANCELLED);
    }
    if ((dwFlags & TSF_DELETE_RECYCLE_IF_POSSIBLE) == 0) {
        if (itemIndex_ != SIZE_MAX && verifyFn_) {
            verifyFn_(itemIndex_, HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED), false);
        }
        return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
    }
    return S_OK;
}

HRESULT STDMETHODCALLTYPE RecycleProgressSink::PostDeleteItem(DWORD, IShellItem*, HRESULT hrDelete, IShellItem* psiNewlyCreated) {
    if (itemIndex_ != SIZE_MAX && verifyFn_) {
        bool verified = SUCCEEDED(hrDelete) && (psiNewlyCreated != nullptr);
        HRESULT effectiveHr = verified ? hrDelete : (FAILED(hrDelete) ? hrDelete : E_FAIL);
        verifyFn_(itemIndex_, effectiveHr, verified);
    }
    return S_OK;
}

HRESULT STDMETHODCALLTYPE RecycleProgressSink::PreNewItem(DWORD, IShellItem*, LPCWSTR) { return S_OK; }
HRESULT STDMETHODCALLTYPE RecycleProgressSink::PostNewItem(DWORD, IShellItem*, LPCWSTR, LPCWSTR, DWORD, HRESULT, IShellItem*) { return S_OK; }

HRESULT STDMETHODCALLTYPE RecycleProgressSink::UpdateProgress(UINT, UINT) {
    if (cancelFlag_.load(std::memory_order_relaxed)) {
        return HRESULT_FROM_WIN32(ERROR_CANCELLED);
    }
    return S_OK;
}

HRESULT STDMETHODCALLTYPE RecycleProgressSink::ResetTimer() { return S_OK; }
HRESULT STDMETHODCALLTYPE RecycleProgressSink::PauseTimer() { return S_OK; }
HRESULT STDMETHODCALLTYPE RecycleProgressSink::ResumeTimer() { return S_OK; }

namespace {

HRESULT ExecuteIFileOperationRecycle(
    const std::vector<std::wstring>& paths,
    const std::atomic<bool>& cancelFlag,
    const std::function<void(size_t index, HRESULT hr, bool verifiedRecycled)>& onItemVerified) {
    if (paths.empty()) return S_OK;
    if (cancelFlag.load(std::memory_order_relaxed)) {
        return HRESULT_FROM_WIN32(ERROR_CANCELLED);
    }

    ComGuard com(COINIT_APARTMENTTHREADED);
    IFileOperation* pfo = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_FileOperation, nullptr, CLSCTX_ALL, IID_IFileOperation, reinterpret_cast<void**>(&pfo));
    if (FAILED(hr) || !pfo) {
        return FAILED(hr) ? hr : E_FAIL;
    }

    DWORD opFlags = FOF_ALLOWUNDO | FOFX_RECYCLEONDELETE | FOF_WANTNUKEWARNING | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT;
    hr = pfo->SetOperationFlags(opFlags);
    if (FAILED(hr)) {
        pfo->Release();
        return hr;
    }

    auto* globalSink = new RecycleProgressSink(SIZE_MAX, cancelFlag, nullptr);
    DWORD cookie = 0;
    bool advised = SUCCEEDED(pfo->Advise(globalSink, &cookie));

    std::vector<bool> itemSettled(paths.size(), false);
    size_t queued = 0;
    for (size_t i = 0; i < paths.size(); ++i) {
        if (cancelFlag.load(std::memory_order_relaxed)) {
            onItemVerified(i, HRESULT_FROM_WIN32(ERROR_CANCELLED), false);
            itemSettled[i] = true;
            continue;
        }
        IShellItem* psi = nullptr;
        HRESULT hrItem = SHCreateItemFromParsingName(paths[i].c_str(), nullptr, IID_IShellItem, reinterpret_cast<void**>(&psi));
        if (FAILED(hrItem) || !psi) {
            onItemVerified(i, FAILED(hrItem) ? hrItem : E_FAIL, false);
            itemSettled[i] = true;
            continue;
        }
        auto* itemSink = new RecycleProgressSink(i, cancelFlag, [&](size_t idx, HRESULT itemHr, bool verified) {
            if (!itemSettled[idx]) {
                itemSettled[idx] = true;
                onItemVerified(idx, itemHr, verified);
            }
        });
        HRESULT hrDel = pfo->DeleteItem(psi, itemSink);
        itemSink->Release();
        psi->Release();
        if (FAILED(hrDel)) {
            if (!itemSettled[i]) {
                itemSettled[i] = true;
                onItemVerified(i, hrDel, false);
            }
        } else {
            ++queued;
        }
    }

    HRESULT hrPerform = S_OK;
    if (queued > 0) {
        hrPerform = pfo->PerformOperations();
        BOOL aborted = FALSE;
        pfo->GetAnyOperationsAborted(&aborted);
        bool wasCancelled = cancelFlag.load(std::memory_order_relaxed) || IsCancelHresult(hrPerform);
        for (size_t i = 0; i < paths.size(); ++i) {
            if (!itemSettled[i]) {
                itemSettled[i] = true;
                HRESULT fallbackHr = wasCancelled
                                         ? HRESULT_FROM_WIN32(ERROR_CANCELLED)
                                         : (FAILED(hrPerform) ? hrPerform : E_FAIL);
                onItemVerified(i, fallbackHr, false);
            }
        }
    }

    if (advised) pfo->Unadvise(cookie);
    globalSink->Release();
    pfo->Release();
    return hrPerform;
}

} // namespace

ScopedRecycleExecutorOverride::ScopedRecycleExecutorOverride(RecycleExecutorFn fn)
    : fn_(std::move(fn)), prev_(g_threadRecycleOverride) {
    g_threadRecycleOverride = fn_ ? &fn_ : nullptr;
}

ScopedRecycleExecutorOverride::~ScopedRecycleExecutorOverride() {
    g_threadRecycleOverride = static_cast<RecycleExecutorFn*>(prev_);
}

bool IsPathSupportedForRecycleBin(
    const std::wstring& path,
    std::wstring& outShellPath,
    RecycleItemStatus& outReason,
    bool checkExistence) {
    outShellPath.clear();
    std::wstring norm = TrimTrailingSlash(NormalizeSlashes(path));
    if (norm.empty()) {
        outReason = RecycleItemStatus::SkippedUnsupported;
        return false;
    }

    std::wstring stripped = StartsWithI(norm, L"\\\\?\\") ? norm.substr(4) : norm;
    if (stripped.empty() || !IsFixedLocalPath(stripped) || stripped.size() >= MAX_PATH - 4) {
        outReason = RecycleItemStatus::SkippedUnsupported;
        return false;
    }

    DWORD attrs = GetFileAttributesW(ToLongPath(stripped).c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        if (IsReparsePoint(attrs) || IsCloudPlaceholder(attrs)) {
            outReason = RecycleItemStatus::SkippedUnsupported;
            return false;
        }
    } else if (checkExistence) {
        outReason = RecycleItemStatus::Failed;
        return false;
    }

    outShellPath = std::move(stripped);
    return true;
}

RecycleBatchResult RecycleItems(
    const std::vector<RecycleRequest>& requests,
    const std::atomic<bool>& cancelFlag,
    const RecycleExecutorFn& executor,
    const std::function<void(const std::wstring& path, uint64_t deltaRecycledBytes)>& onProgress) {
    RecycleBatchResult result;
    result.items.resize(requests.size());
    if (cancelFlag.load(std::memory_order_relaxed)) {
        result.cancelled = true;
    }

    const RecycleExecutorFn* activeExec = executor ? &executor : g_threadRecycleOverride;
    bool hasMockExecutor = (activeExec != nullptr && static_cast<bool>(*activeExec));

    std::vector<size_t> supportedIndices;
    std::vector<std::wstring> supportedPaths;
    supportedIndices.reserve(requests.size());
    supportedPaths.reserve(requests.size());

    for (size_t i = 0; i < requests.size(); ++i) {
        result.items[i].path = requests[i].path;
        if (cancelFlag.load(std::memory_order_relaxed)) {
            result.items[i].status = RecycleItemStatus::Cancelled;
            result.items[i].hr = HRESULT_FROM_WIN32(ERROR_CANCELLED);
            result.cancelled = true;
            continue;
        }

        std::wstring shellPath;
        RecycleItemStatus reason = RecycleItemStatus::Failed;
        if (!IsPathSupportedForRecycleBin(requests[i].path, shellPath, reason, !hasMockExecutor)) {
            result.items[i].status = reason;
            result.items[i].hr = (reason == RecycleItemStatus::SkippedUnsupported)
                                     ? HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED)
                                     : HRESULT_FROM_WIN32(GetLastError());
            if (reason == RecycleItemStatus::SkippedUnsupported) {
                ++result.itemsSkippedUnsupported;
            } else {
                ++result.errorsCount;
            }
            continue;
        }

        supportedIndices.push_back(i);
        supportedPaths.push_back(std::move(shellPath));
    }

    constexpr size_t kChunkSize = 64;
    for (size_t offset = 0; offset < supportedPaths.size(); offset += kChunkSize) {
        size_t count = std::min(kChunkSize, supportedPaths.size() - offset);
        if (cancelFlag.load(std::memory_order_relaxed) || result.cancelled) {
            result.cancelled = true;
            for (size_t k = offset; k < supportedPaths.size(); ++k) {
                size_t origIdx = supportedIndices[k];
                result.items[origIdx].status = RecycleItemStatus::Cancelled;
                result.items[origIdx].hr = HRESULT_FROM_WIN32(ERROR_CANCELLED);
            }
            break;
        }

        // Revalidate after queueing, immediately before each Shell submission.
        std::vector<std::wstring> chunkPaths;
        std::vector<size_t> chunkIndices;
        for (size_t k = offset; k < offset + count; ++k) {
            size_t index = supportedIndices[k];
            const auto* scanned = requests[index].scanned;
            if (scanned && (scanned->path != requests[index].path ||
                            !VerifyCleanItemIdentity(*scanned, &cancelFlag))) {
                auto& skipped = result.items[index];
                if (cancelFlag.load()) {
                    skipped.status = RecycleItemStatus::Cancelled;
                    result.cancelled = true;
                } else {
                    skipped.status = RecycleItemStatus::SkippedChanged;
                    ++result.itemsSkippedChanged;
                }
                continue;
            }
            chunkIndices.push_back(index);
            chunkPaths.push_back(supportedPaths[k]);
        }
        count = chunkPaths.size();
        if (!count) continue;
        std::vector<bool> chunkReported(count, false);

        auto onVerified = [&](size_t localIdx, HRESULT hr, bool verifiedRecycled) {
            if (localIdx >= count || chunkReported[localIdx]) return;
            chunkReported[localIdx] = true;
            size_t origIdx = chunkIndices[localIdx];
            auto& itemRes = result.items[origIdx];
            itemRes.hr = hr;

            if (verifiedRecycled && SUCCEEDED(hr)) {
                itemRes.status = RecycleItemStatus::Recycled;
                itemRes.bytesRecycled = requests[origIdx].estimatedBytes;
                result.bytesRecycled += itemRes.bytesRecycled;
                ++result.itemsRecycled;
                if (onProgress) {
                    onProgress(itemRes.path, itemRes.bytesRecycled);
                }
            } else {
                itemRes.status = ClassifyRecycleFailure(hr);
                if (itemRes.status == RecycleItemStatus::Cancelled) {
                    result.cancelled = true;
                } else if (itemRes.status == RecycleItemStatus::SkippedUnsupported) {
                    ++result.itemsSkippedUnsupported;
                } else if (itemRes.status == RecycleItemStatus::SkippedLocked) {
                    ++result.itemsSkippedLocked;
                } else {
                    ++result.errorsCount;
                }
            }
        };

        HRESULT hrBatch = hasMockExecutor
                              ? (*activeExec)(chunkPaths, cancelFlag, onVerified)
                              : ExecuteIFileOperationRecycle(chunkPaths, cancelFlag, onVerified);

        bool chunkCancelled = cancelFlag.load(std::memory_order_relaxed) || IsCancelHresult(hrBatch) || result.cancelled;
        if (chunkCancelled) result.cancelled = true;

        for (size_t k = 0; k < count; ++k) {
            if (!chunkReported[k]) {
                onVerified(k, chunkCancelled ? HRESULT_FROM_WIN32(ERROR_CANCELLED) : (FAILED(hrBatch) ? hrBatch : E_FAIL), false);
            }
        }

        if (result.cancelled) {
            for (size_t k = offset + count; k < supportedPaths.size(); ++k) {
                size_t origIdx = supportedIndices[k];
                result.items[origIdx].status = RecycleItemStatus::Cancelled;
                result.items[origIdx].hr = HRESULT_FROM_WIN32(ERROR_CANCELLED);
            }
            break;
        }
    }

    return result;
}

RecycleBatchResult RecycleDirectoryImmediateChildren(
    const std::wstring& rootDir,
    const std::atomic<bool>& cancelFlag,
    const RecycleExecutorFn& executor,
    const std::function<void(const std::wstring& path, uint64_t deltaRecycledBytes)>& onProgress) {
    RecycleBatchResult out;
    if (cancelFlag.load(std::memory_order_relaxed)) {
        out.cancelled = true;
        return out;
    }

    std::wstring normRoot = TrimTrailingSlash(NormalizeSlashes(rootDir));
    std::wstring strippedRoot = StartsWithI(normRoot, L"\\\\?\\") ? normRoot.substr(4) : normRoot;

    DWORD rootAttrs = GetFileAttributesW(ToLongPath(normRoot).c_str());
    if (rootAttrs == INVALID_FILE_ATTRIBUTES) {
        DWORD err = GetLastError();
        RecycleItemResult r;
        r.path = rootDir;
        r.hr = HRESULT_FROM_WIN32(err);
        if (err == ERROR_ACCESS_DENIED || err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION) {
            r.status = RecycleItemStatus::SkippedLocked;
            ++out.itemsSkippedLocked;
        } else {
            r.status = RecycleItemStatus::Failed;
            ++out.errorsCount;
        }
        out.items.push_back(std::move(r));
        return out;
    }

    if (IsReparsePoint(rootAttrs) || IsCloudPlaceholder(rootAttrs) ||
        !(rootAttrs & FILE_ATTRIBUTE_DIRECTORY) || !IsFixedLocalPath(strippedRoot)) {
        RecycleItemResult r;
        r.path = rootDir;
        r.status = RecycleItemStatus::SkippedUnsupported;
        r.hr = HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
        out.items.push_back(std::move(r));
        ++out.itemsSkippedUnsupported;
        return out;
    }

    std::vector<RecycleRequest> children;
    std::vector<RecycleItemResult> preSkipped;
    std::vector<RecycleItemResult> enumErrors;
    bool enumCancelled = false;

    std::wstring search = JoinPath(ToLongPath(normRoot), L"*");
    WIN32_FIND_DATAW wfd = {};
    FindGuard fg(FindFirstFileExW(search.c_str(), FindExInfoBasic, &wfd, FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH));
    if (!fg.valid()) {
        DWORD err = GetLastError();
        RecycleItemResult r;
        r.path = rootDir;
        r.hr = HRESULT_FROM_WIN32(err);
        if (err == ERROR_ACCESS_DENIED || err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION) {
            r.status = RecycleItemStatus::SkippedLocked;
            ++out.itemsSkippedLocked;
        } else {
            r.status = RecycleItemStatus::Failed;
            ++out.errorsCount;
        }
        out.items.push_back(std::move(r));
        return out;
    }

    do {
        if (cancelFlag.load(std::memory_order_relaxed)) {
            enumCancelled = true;
            break;
        }
        const wchar_t* name = wfd.cFileName;
        if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'))) {
            continue;
        }
        std::wstring child = JoinPath(strippedRoot, name);
        if (IsReparsePoint(wfd.dwFileAttributes) || IsCloudPlaceholder(wfd.dwFileAttributes)) {
            RecycleItemResult r;
            r.path = child;
            r.status = RecycleItemStatus::SkippedUnsupported;
            r.hr = HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
            preSkipped.push_back(std::move(r));
            continue;
        }

        uint64_t estBytes = 0;
        if (wfd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            estBytes = MeasureDirectoryTree(child, cancelFlag, 10, 20000).totalBytes;
            if (cancelFlag.load(std::memory_order_relaxed)) {
                enumCancelled = true;
                break;
            }
        } else {
            estBytes = CombineFileSize(wfd.nFileSizeHigh, wfd.nFileSizeLow);
        }
        children.push_back({std::move(child), estBytes});
    } while (FindNextFileW(fg, &wfd));

    if (!enumCancelled) {
        DWORD enumErr = GetLastError();
        if (enumErr != ERROR_NO_MORE_FILES && enumErr != ERROR_SUCCESS) {
            RecycleItemResult r;
            r.path = rootDir;
            r.hr = HRESULT_FROM_WIN32(enumErr);
            r.status = (enumErr == ERROR_ACCESS_DENIED || enumErr == ERROR_SHARING_VIOLATION || enumErr == ERROR_LOCK_VIOLATION)
                           ? RecycleItemStatus::SkippedLocked
                           : RecycleItemStatus::Failed;
            enumErrors.push_back(std::move(r));
        }
    }

    if (enumCancelled || cancelFlag.load(std::memory_order_relaxed)) {
        out.cancelled = true;
        for (const auto& ch : children) {
            RecycleItemResult r;
            r.path = ch.path;
            r.status = RecycleItemStatus::Cancelled;
            r.hr = HRESULT_FROM_WIN32(ERROR_CANCELLED);
            out.items.push_back(std::move(r));
        }
    } else {
        out = RecycleItems(children, cancelFlag, executor, onProgress);
    }

    for (auto& er : enumErrors) {
        if (er.status == RecycleItemStatus::SkippedLocked) {
            ++out.itemsSkippedLocked;
        } else {
            ++out.errorsCount;
        }
        out.items.push_back(std::move(er));
    }
    for (auto& sk : preSkipped) {
        ++out.itemsSkippedUnsupported;
        out.items.push_back(std::move(sk));
    }
    return out;
}

DuplicateRecycleResult RecycleDuplicateSelections(
    DupScanReport& report,
    const std::atomic<bool>& cancelFlag,
    const RecycleExecutorFn& executor) {
    DuplicateRecycleResult out;
    auto countSelected=[&]() {
        size_t n=0;
        for (const auto& g : report.duplicateGroups) for (const auto& f : g.files)
            if (f.selected) ++n;
        return n;
    };
    // Engine-level fail-closed boundary. A size-only group or incomplete
    // historical scan never authorizes a Shell operation, even if a caller
    // manually sets selected flags.
    if (report.metadataOnly || !report.complete || !report.policyAvailable) {
        out.itemsSkippedUnsupported=countSelected();
        return out;
    }

    ProtectionPolicy policy;
    std::wstring policyError;
    if (!policy.Load(policyError)) {
        out.errorsCount += countSelected();
        return out;
    }

    std::vector<std::vector<bool>> verifiedRemoved(report.duplicateGroups.size());
    std::unordered_set<std::wstring> processedPaths;
    for (size_t gi=0;gi<report.duplicateGroups.size();++gi) {
        auto& group=report.duplicateGroups[gi];
        verifiedRemoved[gi].assign(group.files.size(),false);
        if (cancelFlag.load()) { out.cancelled=true; break; }
        for (size_t fi=0;fi<group.files.size();++fi) {
            const auto& target=group.files[fi];
            if (!target.selected) continue;
            if (cancelFlag.load()) { out.cancelled=true; break; }
            if (!group.contentVerified || target.isOriginal || target.isProgramAsset ||
                target.cleanupProtected || !processedPaths.insert(CanonicalKey(target.path)).second) {
                ++out.itemsSkippedUnsupported; continue;
            }
            // Recheck a real, distinct, unselected survivor immediately
            // before each attempted recycle. Never accept only a historical
            // oldest-path marker or a hard link to the selected object.
            bool survivor=false;
            for (size_t si=0;si<group.files.size();++si) {
                const auto& keep=group.files[si];
                if (si==fi || verifiedRemoved[gi][si] || keep.selected ||
                    keep.fileIndex==target.fileIndex || !keep.fileIndex) continue;
                if (ValidateDuplicateMemberForCleanup(report,group,keep)) { survivor=true; break; }
            }
            if (!survivor) { ++out.itemsSkippedUnsupported; continue; }

            if (policy.Blocks(target.path) || !ValidateDuplicateMemberForCleanup(report,group,target)) {
                ++out.itemsSkippedUnsupported; continue;
            }
            // Evaluate one target at a time; don't leave later targets in a
            // stale queued batch. IFileOperation still uses a name, so this
            // is preflight and not an atomic guarantee against same-user races.
            RecycleBatchResult batch=RecycleItems({{target.path,group.fileSizeBytes}},cancelFlag,executor);
            out.bytesRecycled+=batch.bytesRecycled;
            out.itemsRecycled+=batch.itemsRecycled;
            out.itemsSkippedLocked+=batch.itemsSkippedLocked;
            out.itemsSkippedUnsupported+=batch.itemsSkippedUnsupported;
            out.errorsCount+=batch.errorsCount;
            out.cancelled=out.cancelled||batch.cancelled;
            if (!batch.items.empty() && batch.items.front().status==RecycleItemStatus::Recycled)
                verifiedRemoved[gi][fi]=true;
            if (out.cancelled) break;
        }
        if (out.cancelled) break;
    }

    for (size_t gi=0;gi<report.duplicateGroups.size();++gi) {
        if (verifiedRemoved[gi].empty()) continue;
        auto& files=report.duplicateGroups[gi].files;
        std::vector<DuplicateFileItem> kept;
        kept.reserve(files.size());
        for (size_t fi=0;fi<files.size();++fi) if (!verifiedRemoved[gi][fi])
            kept.push_back(std::move(files[fi]));
        files=std::move(kept);
    }
    report.duplicateGroups.erase(
        std::remove_if(report.duplicateGroups.begin(),report.duplicateGroups.end(),
            [](const DuplicateGroup& g){ return g.files.size()<2; }),report.duplicateGroups.end());
    return out;
}

bool QueryRecycleBinStats(uint64_t& outBytes, uint64_t& outItems) {
    outBytes = 0;
    outItems = 0;
    DWORD drives = GetLogicalDrives();
    bool anyQueried = false;
    for (int i = 0; i < 26; ++i) {
        if (!(drives & (1U << i))) continue;
        wchar_t root[4] = {static_cast<wchar_t>(L'A' + i), L':', L'\\', L'\0'};
        if (GetDriveTypeW(root) != DRIVE_FIXED) continue;
        SHQUERYRBINFO info = {};
        info.cbSize = sizeof(info);
        if (SUCCEEDED(SHQueryRecycleBinW(root, &info))) {
            outBytes += static_cast<uint64_t>(info.i64Size);
            outItems += static_cast<uint64_t>(info.i64NumItems);
            anyQueried = true;
        }
    }
    return anyQueried;
}

bool EmptyRecycleBinSafe(
    bool useRecycleBinMode,
    uint64_t& outBytesFreed,
    std::wstring& outError,
    const EmptyRecycleBinFn& emptyFn) {
    outBytesFreed = 0;
    outError.clear();
    if (useRecycleBinMode) {
        outError = sysclean::i18n::Text(L"回收站模式下已拒绝清空回收站操作");
        return false;
    }

    if(emptyFn){
        if(SUCCEEDED(emptyFn()))return true;
        outError=sysclean::i18n::Text(L"回收站操作失败");
        return false;
    }
    DWORD drives=GetLogicalDrives();
    if(!drives){outError=sysclean::i18n::Text(L"无法枚举磁盘");return false;}
    bool anyEmptied=false;
    bool anyEmptyFailed=false;
    std::wstring skippedNote;
    for(int i=0;i<26;++i){
        wchar_t root[]={static_cast<wchar_t>(L'A'+i),L':',L'\\',0};
        if(!(drives&(1u<<i))||GetDriveTypeW(root)!=DRIVE_FIXED)continue;
        SHQUERYRBINFO info{};info.cbSize=sizeof(info);
        if(FAILED(SHQueryRecycleBinW(root,&info))){
            skippedNote+=std::wstring(root)+sysclean::i18n::Text(L" 无法查询，已跳过。");
            continue;
        }
        if(!info.i64NumItems&&!info.i64Size)continue;
        auto hr=SHEmptyRecycleBinW(nullptr,root,SHERB_NOCONFIRMATION|SHERB_NOPROGRESSUI|SHERB_NOSOUND);
        if(hr==S_OK){
            outBytesFreed+=info.i64Size;
            anyEmptied=true;
        }else{
            anyEmptyFailed=true;
            outError+=std::wstring(root)+sysclean::i18n::Text(L" 未能清空。");
        }
    }
    if(anyEmptied&&!anyEmptyFailed){
        if(!skippedNote.empty())outError=skippedNote;
        return true;
    }
    if(!skippedNote.empty())outError=skippedNote+outError;
    return !anyEmptyFailed&&outError.empty();
}

} // namespace sysclean::util
