#include "ui/i18n.hpp"
#include "engine/history.hpp"
#include "engine/migration.hpp"
#include "engine/win_utils.hpp"
#include "ui/tool_window.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace sysclean::ui {
namespace {

enum MigCtlId : int {
    kLblTitle = 2001, kLblBanner, kBtnStep1, kBtnStep2, kBtnStep3, kBtnStep4,
    kLblCandTitle, kListCand, kLblGuidTitle, kListGuid, kBtnRefresh,
    kLblTargetInfo, kListVol, kLblDst, kEditDst, kBtnBrowseDst, kBtnPreflight, kEditPlan,
    kLblExecHint, kBtnStartMig, kProgress, kLblProgText, kEditExecLog,
    kLblPendTitle, kListPend, kBtnResumeVerify, kBtnRollback, kBtnCleanupSrc, kEditPendDetail,
    kBtnPrev, kBtnNext, kBtnCancelMig, kLblFooter
};
constexpr UINT_PTR kMigTimerId = 2;

std::wstring DetectStateText(MigrationDetectState st) {
    switch (st) {
        case MigrationDetectState::Ready:                return sysclean::i18n::Text(L"可迁移");
        case MigrationDetectState::AlreadyMigrated:      return sysclean::i18n::Text(L"已迁移");
        case MigrationDetectState::ManagedOrPolicy:      return sysclean::i18n::Text(L"策略托管");
        case MigrationDetectState::CloudRedirected:      return sysclean::i18n::Text(L"云盘重定向");
        case MigrationDetectState::Conflict:             return sysclean::i18n::Text(L"存在冲突");
        case MigrationDetectState::UnsupportedOrUnknown: return sysclean::i18n::Text(L"不支持/未知");
        case MigrationDetectState::Missing:              return sysclean::i18n::Text(L"目录不存在");
        default:                                         return sysclean::i18n::Text(L"未知");
    }
}

std::wstring SuggestedSubfolder(MigrationTargetKind k) {
    return k == MigrationTargetKind::Downloads ? L"Downloads"
         : k == MigrationTargetKind::NpmCache  ? L"npm-cache"
         : k == MigrationTargetKind::PipCache  ? L"pip-cache" : L"Migrated";
}

bool CanCleanupJournal(const MigrationJournal& j) {
    return j.phase == MigrationPhase::Switched || j.phase == MigrationPhase::Completed;
}

bool CanResumeJournal(const MigrationJournal& j) {
    return j.phase == MigrationPhase::Planned || j.phase == MigrationPhase::Copying ||
           j.phase == MigrationPhase::Verifying || j.phase == MigrationPhase::Switching ||
           j.phase == MigrationPhase::Switched || j.phase == MigrationPhase::Cancelled ||
           j.phase == MigrationPhase::Failed;
}

bool CanRollbackJournal(const MigrationJournal& j) {
    return j.phase != MigrationPhase::RolledBack && j.phase != MigrationPhase::Idle;
}

class MigrationPageWindow final : public ToolWindow {
public:
    explicit MigrationPageWindow(bool smokeMode) : smoke_(smokeMode) {}

    void init() override {
        label(kLblTitle, sysclean::i18n::Text(L"数据迁移向导（复制 + 校验 + 保留源目录）"), 16, 10, 560, 24);
        label(kLblBanner, sysclean::i18n::Text(L"支持下载目录 / npm / pip 安全迁移至非系统 NTFS 分区；Docker/WSL/AI 仅估算与指引。"), 16, 34, 900, 18);
        button(kBtnStep1, sysclean::i18n::Text(L"① 候选项与说明"), 16, 60, 150, 30); button(kBtnStep2, sysclean::i18n::Text(L"② 目标目录与预检"), 174, 60, 160, 30);
        button(kBtnStep3, sysclean::i18n::Text(L"③ 复制与校验"), 342, 60, 140, 30); button(kBtnStep4, sysclean::i18n::Text(L"④ 恢复与回滚"), 490, 60, 146, 30);
        // Step 1
        label(kLblCandTitle, sysclean::i18n::Text(L"可迁移候选项（自动检测大小与状态）"), 16, 100, 420, 20); button(kBtnRefresh, sysclean::i18n::Text(L"刷新检测"), 814, 96, 110, 26);
        list(kListCand, 16, 124, 908, 184, {{sysclean::i18n::Text(L"名称"), 130}, {sysclean::i18n::Text(L"当前路径"), 280}, {sysclean::i18n::Text(L"大小"), 92}, {sysclean::i18n::Text(L"文件数"), 70}, {sysclean::i18n::Text(L"状态"), 112}, {sysclean::i18n::Text(L"配置来源 / 提示"), 218}});
        label(kLblGuidTitle, sysclean::i18n::Text(L"大型开发数据只读评估与手动迁移指引（不自动迁移）"), 16, 318, 460, 20);
        list(kListGuid, 16, 342, 908, 168, {{sysclean::i18n::Text(L"组件"), 120}, {sysclean::i18n::Text(L"检测路径"), 250}, {sysclean::i18n::Text(L"估算大小"), 96}, {sysclean::i18n::Text(L"手动迁移指引"), 436}});
        // Step 2
        label(kLblTargetInfo, sysclean::i18n::Text(L"请先在步骤 ① 选择一个可迁移的候选项。"), 16, 100, 908, 22);
        list(kListVol, 16, 126, 908, 128, {{sysclean::i18n::Text(L"盘符"), 76}, {sysclean::i18n::Text(L"卷标"), 130}, {sysclean::i18n::Text(L"文件系统"), 80}, {sysclean::i18n::Text(L"可用空间"), 104}, {sysclean::i18n::Text(L"总空间"), 104}, {sysclean::i18n::Text(L"可用性"), 200}, {sysclean::i18n::Text(L"卷 GUID"), 208}});
        label(kLblDst, sysclean::i18n::Text(L"目标目录:"), 16, 266, 76, 20); edit(kEditDst, L"", 96, 262, 622, 26);
        button(kBtnBrowseDst, sysclean::i18n::Text(L"浏览..."), 726, 261, 84, 28); button(kBtnPreflight, sysclean::i18n::Text(L"运行预检"), 818, 261, 106, 28);
        add(kEditPlan, L"EDIT", L"", 16, 298, 908, 212, WS_TABSTOP | WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL);
        // Step 3
        label(kLblExecHint, sysclean::i18n::Text(L"安全承诺：先复制并校验 SHA-256，切换配置后源目录完整保留；清理原文件请前往步骤 ④ 单独确认。"), 16, 102, 908, 24);
        button(kBtnStartMig, sysclean::i18n::Text(L"开始迁移（复制 + 校验）"), 16, 134, 210, 34);
        add(kProgress, PROGRESS_CLASSW, L"", 16, 180, 908, 22, PBS_SMOOTH); SendMessageW(ctl(kProgress), PBM_SETRANGE32, 0, 1000);
        label(kLblProgText, sysclean::i18n::Text(L"等待开始..."), 16, 210, 908, 22);
        add(kEditExecLog, L"EDIT", L"", 16, 240, 908, 270, WS_TABSTOP | WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL);
        // Step 4
        label(kLblPendTitle, sysclean::i18n::Text(L"中断或待处理任务（打开时自动检测；回滚与清理源目录为独立确认操作）"), 16, 100, 740, 20);
        list(kListPend, 16, 124, 908, 198, {{sysclean::i18n::Text(L"任务 ID"), 136}, {sysclean::i18n::Text(L"类型"), 98}, {sysclean::i18n::Text(L"阶段"), 96}, {sysclean::i18n::Text(L"源路径"), 224}, {sysclean::i18n::Text(L"目标路径"), 224}, {sysclean::i18n::Text(L"大小 / 文件"), 124}});
        button(kBtnResumeVerify, sysclean::i18n::Text(L"恢复校验"), 16, 332, 120, 32); button(kBtnRollback, sysclean::i18n::Text(L"回滚迁移"), 148, 332, 120, 32); button(kBtnCleanupSrc, sysclean::i18n::Text(L"清理源目录"), 280, 332, 124, 32);
        add(kEditPendDetail, L"EDIT", L"", 16, 374, 908, 136, WS_TABSTOP | WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL);
        // Footer
        button(kBtnPrev, sysclean::i18n::Text(L"上一步"), 16, 528, 86, 32); button(kBtnNext, sysclean::i18n::Text(L"下一步"), 110, 528, 86, 32);
        button(kBtnCancelMig, sysclean::i18n::Text(L"取消任务"), 206, 528, 92, 32); label(kLblFooter, sysclean::i18n::Text(L"就绪"), 310, 534, 614, 22);

        switchStep(0);
        if (smoke_) {
            set(kLblFooter, sysclean::i18n::Text(L"冒烟模式：未执行真实检测、迁移、回滚或日志写入。"));
            set(kEditPlan, sysclean::i18n::Text(L"冒烟测试已完成四步向导控件初始化。"));
            set(kEditExecLog, sysclean::i18n::Text(L"冒烟测试模式未触发任何后台任务。"));
            set(kEditPendDetail, sysclean::i18n::Text(L"冒烟测试模式未读取迁移日志。"));
            updateButtons();
        } else {
            startDiscovery(true);
        }
    }

    void command(int id, int) override {
        if (id == kBtnCancelMig) {
            if (busy()) { cancel.store(true); set(kLblFooter, sysclean::i18n::Text(L"正在请求取消当前迁移任务...")); }
            return;
        }
        if (id >= kBtnStep1 && id <= kBtnStep4) { switchStep(id - kBtnStep1); return; }
        if (id == kBtnPrev) { switchStep((std::max)(0, step_ - 1)); return; }
        if (id == kBtnNext) { switchStep((std::min)(3, step_ + 1)); return; }
        if (busy()) return;
        switch (id) {
            case kBtnRefresh:      startDiscovery(false); break;
            case kBtnBrowseDst:    if (auto d = folder(); !d.empty()) { set(kEditDst, d); planValid_ = false; updateButtons(); } break;
            case kBtnPreflight:    startPreflight(); break;
            case kBtnStartMig:     startMigration(); break;
            case kBtnResumeVerify: startResumeVerify(); break;
            case kBtnRollback:     startRollback(); break;
            case kBtnCleanupSrc:   startCleanupSource(); break;
            default: break;
        }
    }

    void notify(NMHDR* nm) override {
        if (!nm || populating_) return;
        int id = static_cast<int>(nm->idFrom);
        if (nm->code != LVN_ITEMCHANGED) return;
        if (id == kListCand) {
            int s = selected(kListCand);
            if (s >= 0 && static_cast<size_t>(s) < candidates_.size() && s != selectedCand_) {
                selectedCand_ = s; planValid_ = false; updateTargetHeader(); suggestDefaultDst(); updateButtons();
            }
        } else if (id == kListVol) {
            int s = selected(kListVol);
            if (s >= 0 && static_cast<size_t>(s) < volumes_.size() && hasValidCandIndex()) {
                const auto& v = volumes_[static_cast<size_t>(s)];
                if (v.eligibleTarget) {
                    auto base = util::JoinPath(v.rootPath, L"SysCleanMigrated");
                    set(kEditDst, util::JoinPath(base, SuggestedSubfolder(candidates_[static_cast<size_t>(selectedCand_)].kind)));
                    planValid_ = false; updateButtons();
                }
            }
        } else if (id == kListPend) {
            int s = selected(kListPend);
            if (s >= 0 && static_cast<size_t>(s) < pending_.size()) {
                selectedPend_ = s; showPendingDetail(pending_[static_cast<size_t>(s)]); updateButtons();
            }
        }
    }

    void onAsyncFailed() override {
        KillTimer(hwnd, kMigTimerId);
        SendMessageW(ctl(kProgress), PBM_SETPOS, 0, 0);
        set(kLblFooter, sysclean::i18n::Text(L"后台操作失败，请重试。"));
        updateButtons();
    }

    bool message(UINT msg, WPARAM wp, LPARAM lp, LRESULT& out) override {
        if (msg == WM_TIMER && wp == kMigTimerId) { flushProgress(); out = 0; return true; }
        if (msg == WM_DESTROY) { KillTimer(hwnd, kMigTimerId); return false; }
        if (msg == WM_NOTIFY) {
            auto* nm = reinterpret_cast<NMHDR*>(lp);
            int id = nm ? static_cast<int>(nm->idFrom) : 0;
            if (nm && nm->code == NM_CUSTOMDRAW && (id == kListCand || id == kListVol || id == kListPend)) {
                out = handleCustomDraw(id, reinterpret_cast<NMLVCUSTOMDRAW*>(lp));
                return true;
            }
        }
        return false;
    }

private:
    struct ProgSnap { std::wstring text; int pos = 0; bool dirty = false; };
    bool smoke_ = false, populating_ = false, planValid_ = false;
    int step_ = 0, selectedCand_ = -1, selectedPend_ = -1;
    std::vector<MigrationCandidate> candidates_;
    std::vector<MigrationGuidanceItem> guidance_;
    std::vector<MigrationVolumeInfo> volumes_;
    std::vector<MigrationJournal> pending_;
    std::vector<std::wstring> pendingErrors_;
    MigrationPlan plan_;
    std::mutex progMu_;
    ProgSnap prog_;

    void showIds(const std::vector<int>& ids, bool vis) {
        for (int id : ids) ShowWindow(ctl(id), vis ? SW_SHOW : SW_HIDE);
    }

    void switchStep(int s) {
        step_ = std::clamp(s, 0, 3);
        showIds({kLblCandTitle, kListCand, kLblGuidTitle, kListGuid, kBtnRefresh}, step_ == 0);
        showIds({kLblTargetInfo, kListVol, kLblDst, kEditDst, kBtnBrowseDst, kBtnPreflight, kEditPlan}, step_ == 1);
        showIds({kLblExecHint, kBtnStartMig, kProgress, kLblProgText, kEditExecLog}, step_ == 2);
        showIds({kLblPendTitle, kListPend, kBtnResumeVerify, kBtnRollback, kBtnCleanupSrc, kEditPendDetail}, step_ == 3);
        set(kBtnStep1, step_ == 0 ? sysclean::i18n::Text(L"[① 候选项与说明]") : sysclean::i18n::Text(L"① 候选项与说明"));
        set(kBtnStep2, step_ == 1 ? sysclean::i18n::Text(L"[② 目标目录与预检]") : sysclean::i18n::Text(L"② 目标目录与预检"));
        set(kBtnStep3, step_ == 2 ? sysclean::i18n::Text(L"[③ 复制与校验]") : sysclean::i18n::Text(L"③ 复制与校验"));
        set(kBtnStep4, step_ == 3 ? sysclean::i18n::Text(L"[④ 恢复与回滚]") : sysclean::i18n::Text(L"④ 恢复与回滚"));
        updateButtons();
    }

    bool hasValidCandIndex() const { return selectedCand_ >= 0 && static_cast<size_t>(selectedCand_) < candidates_.size(); }
    bool hasMigratable() const { return hasValidCandIndex() && candidates_[static_cast<size_t>(selectedCand_)].canMigrate; }

    void updateButtons() {
        bool b = busy(), hp = selectedPend_ >= 0 && static_cast<size_t>(selectedPend_) < pending_.size();
        EnableWindow(ctl(kBtnRefresh), !b && !smoke_);
        EnableWindow(ctl(kBtnBrowseDst), !b);
        EnableWindow(ctl(kBtnPreflight), !b && !smoke_ && hasMigratable());
        EnableWindow(ctl(kBtnStartMig), !b && !smoke_ && planValid_ && plan_.ok);
        EnableWindow(ctl(kBtnCancelMig), b);
        EnableWindow(ctl(kBtnPrev), step_ > 0);
        EnableWindow(ctl(kBtnNext), step_ < 3);
        EnableWindow(ctl(kBtnResumeVerify), !b && !smoke_ && hp && CanResumeJournal(pending_[static_cast<size_t>(selectedPend_)]));
        EnableWindow(ctl(kBtnRollback), !b && !smoke_ && hp && CanRollbackJournal(pending_[static_cast<size_t>(selectedPend_)]));
        EnableWindow(ctl(kBtnCleanupSrc), !b && !smoke_ && hp && CanCleanupJournal(pending_[static_cast<size_t>(selectedPend_)]));
    }

    void updateTargetHeader() {
        if (!hasValidCandIndex()) { set(kLblTargetInfo, sysclean::i18n::Text(L"请先在步骤 ① 选择一个可迁移的候选项。")); return; }
        const auto& c = candidates_[static_cast<size_t>(selectedCand_)];
        std::wstring s = sysclean::i18n::Text(L"当前选中：") + c.name + L"（" + c.currentPath + L" · " +
                         util::FormatBytes(c.estimatedBytes) + L" · " + DetectStateText(c.state) + L"）";
        if (!c.canMigrate && !c.statusText.empty()) s += L" — " + c.statusText;
        set(kLblTargetInfo, s);
    }

    void suggestDefaultDst() {
        if (!hasValidCandIndex()) return;
        for (const auto& v : volumes_) {
            if (!v.eligibleTarget) continue;
            set(kEditDst, util::JoinPath(util::JoinPath(v.rootPath, L"SysCleanMigrated"),
                                         SuggestedSubfolder(candidates_[static_cast<size_t>(selectedCand_)].kind)));
            return;
        }
    }

    void pushProgress(const MigrationProgress& p) {
        std::wstring t = MigrationEngine::PhaseDisplayName(p.phase);
        if (!p.stageText.empty()) t += L" · " + p.stageText;
        if (p.bytesTotal) t += L" (" + util::FormatBytes(p.bytesDone) + L"/" + util::FormatBytes(p.bytesTotal) +
                               L"，" + std::to_wstring(p.filesDone) + L"/" + std::to_wstring(p.filesTotal) + L")";
        if (!p.currentPath.empty()) t += L" — " + p.currentPath;
        std::lock_guard<std::mutex> lk(progMu_);
        prog_.text = std::move(t); prog_.pos = static_cast<int>(std::clamp(p.progress01, 0.0, 1.0) * 1000.0); prog_.dirty = true;
    }

    void flushProgress() {
        ProgSnap s;
        { std::lock_guard<std::mutex> lk(progMu_); if (!prog_.dirty) return; s = prog_; prog_.dirty = false; }
        set(kLblProgText, s.text); set(kLblFooter, s.text);
        SendMessageW(ctl(kProgress), PBM_SETPOS, static_cast<WPARAM>(s.pos), 0);
    }

    void startDiscovery(bool isOpen, bool preservePendDetail = false) {
        if (smoke_ || busy()) return;
        struct Pack {
            std::vector<MigrationCandidate> cands;
            std::vector<MigrationGuidanceItem> guid;
            std::vector<MigrationVolumeInfo> vols;
            std::vector<MigrationJournal> pend;
            std::vector<std::wstring> pendErr;
        };
        auto pk = std::make_shared<Pack>();
        set(kLblFooter, sysclean::i18n::Text(L"正在检测可迁移目录、磁盘卷、大型组件与未完成任务..."));
        SetTimer(hwnd, kMigTimerId, 150, nullptr);
        async([this, pk]() {
                  MigrationEngine eng;
                  pk->vols = eng.ListVolumes(); pk->cands = eng.DiscoverCandidates();
                  pk->guid = eng.EstimateReadOnlyGuidance(cancel);
                  pk->pend = eng.LoadPendingJournals(&pk->pendErr);
              },
              [this, pk, isOpen, preservePendDetail]() {
                  KillTimer(hwnd, kMigTimerId);
                  volumes_ = std::move(pk->vols); candidates_ = std::move(pk->cands);
                  guidance_ = std::move(pk->guid); pending_ = std::move(pk->pend); pendingErrors_ = std::move(pk->pendErr);
                  populateAllLists(preservePendDetail);
                  if (isOpen && (!pending_.empty() || !pendingErrors_.empty())) {
                      switchStep(3);
                      std::wstring msg = sysclean::i18n::Text(L"检测到 ") + std::to_wstring(pending_.size()) +
                                         sysclean::i18n::Text(L" 条中断或待处理的迁移记录，已切换至「恢复与回滚」。");
                      for (const auto& e : pendingErrors_) msg += sysclean::i18n::Text(L"\r\n• 日志异常: ") + e;
                      set(kEditPendDetail, msg);
                      set(kLblFooter, sysclean::i18n::Text(L"发现待处理迁移任务，请先恢复校验、回滚或单独清理源目录。"));
                      if (!pendingErrors_.empty()) info(msg);
                  } else if (!preservePendDetail) {
                      set(kLblFooter, pending_.empty() ? sysclean::i18n::Text(L"检测完成，可选择目标项进入步骤 ②。")
                                                       : sysclean::i18n::Text(L"检测完成（含 ") + std::to_wstring(pending_.size()) + sysclean::i18n::Text(L" 条待处理记录）。"));
                  }
                  updateButtons();
              });
        updateButtons();
    }

    void populateAllLists(bool preservePendDetail) {
        populating_ = true;
        clear(kListCand); int firstReady = -1;
        for (size_t i = 0; i < candidates_.size(); ++i) {
            const auto& c = candidates_[i];
            std::wstring note = (c.hasPendingJournal ? sysclean::i18n::Text(L"[待处理] ") : L"") + c.configSource +
                                (c.statusText.empty() ? L"" : L" · " + c.statusText);
            row(kListCand, {c.name, c.currentPath, util::FormatBytes(c.estimatedBytes),
                            util::FormatCount(c.estimatedFiles), DetectStateText(c.state), note});
            if (firstReady < 0 && c.canMigrate) firstReady = static_cast<int>(i);
        }
        if (!hasValidCandIndex()) selectedCand_ = firstReady >= 0 ? firstReady : (candidates_.empty() ? -1 : 0);
        if (selectedCand_ >= 0)
            ListView_SetItemState(ctl(kListCand), selectedCand_, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        updateTargetHeader();

        clear(kListGuid);
        for (const auto& g : guidance_)
            row(kListGuid, {g.name, g.detected ? g.detectedPath : sysclean::i18n::Text(L"未检测到"),
                            g.detected ? util::FormatBytes(g.estimatedBytes) : L"—", g.guidance});

        clear(kListVol);
        for (const auto& v : volumes_) {
            std::wstring el = v.eligibleTarget ? sysclean::i18n::Text(L"可选 (NTFS 数据盘)")
                            : v.isSystemDrive ? sysclean::i18n::Text(L"系统盘（默认禁止）") : sysclean::i18n::Text(L"非固定 NTFS 分区");
            row(kListVol, {v.rootPath, v.label, v.fileSystem, util::FormatBytes(v.freeBytes),
                           util::FormatBytes(v.totalBytes), el, v.volumeGuid});
        }
        if (util::Trim(text(kEditDst)).empty()) suggestDefaultDst();

        clear(kListPend);
        for (const auto& j : pending_)
            row(kListPend, {j.journalId, MigrationEngine::KindDisplayName(j.kind),
                            MigrationEngine::PhaseDisplayName(j.phase), j.sourcePath, j.targetPath,
                            util::FormatBytes(j.totalBytes) + L" / " + std::to_wstring(j.totalFiles)});
        selectedPend_ = pending_.empty() ? -1 : 0;
        if (selectedPend_ >= 0) {
            ListView_SetItemState(ctl(kListPend), 0, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
            if (!preservePendDetail) showPendingDetail(pending_[0]);
        } else if (!preservePendDetail && pendingErrors_.empty()) {
            set(kEditPendDetail, sysclean::i18n::Text(L"当前没有中断或待处理的迁移任务。"));
        }
        populating_ = false;
    }

    void startPreflight() {
        if (smoke_ || busy() || !hasMigratable()) return;
        std::wstring dst = util::Trim(text(kEditDst));
        if (dst.empty()) { info(sysclean::i18n::Text(L"请选择或输入目标迁移目录。")); return; }
        auto kind = candidates_[static_cast<size_t>(selectedCand_)].kind;
        auto planOut = std::make_shared<MigrationPlan>();
        set(kLblFooter, sysclean::i18n::Text(L"正在执行预检..."));
        SetTimer(hwnd, kMigTimerId, 150, nullptr);
        async([this, kind, dst, planOut]() { MigrationEngine e; *planOut = e.BuildPlan(kind, dst, cancel); },
              [this, planOut]() {
                  KillTimer(hwnd, kMigTimerId);
                  plan_ = std::move(*planOut); planValid_ = plan_.ok;
                  std::wstring t = (plan_.ok ? sysclean::i18n::Text(L"【预检通过】可前往步骤 ③ 开始迁移。\r\n")
                                             : sysclean::i18n::Text(L"【预检未通过】") + plan_.error + L"\r\n") +
                                   sysclean::i18n::Text(L"源: ") + plan_.sourcePath + sysclean::i18n::Text(L"\r\n目标: ") + plan_.targetPath +
                                   sysclean::i18n::Text(L"\r\n大小: ") + util::FormatBytes(plan_.totalBytes) + sysclean::i18n::Text(L" | 文件: ") + util::FormatCount(plan_.totalFiles) +
                                   sysclean::i18n::Text(L"\r\n所需空间: ") + util::FormatBytes(plan_.requiredFreeBytes) +
                                   sysclean::i18n::Text(L" | 目标可用: ") + util::FormatBytes(plan_.targetFreeBytes) + L"\r\n";
                  if (plan_.skippedUnsupported + plan_.skippedLocked + plan_.skippedReparse +
                      plan_.skippedHardlink + plan_.skippedStreams + plan_.skippedCloud)
                      t += sysclean::i18n::Text(L"跳过特殊项: 不支持=") + std::to_wstring(plan_.skippedUnsupported) +
                           sysclean::i18n::Text(L" 锁定=") + std::to_wstring(plan_.skippedLocked) +
                           sysclean::i18n::Text(L" 重解析=") + std::to_wstring(plan_.skippedReparse) +
                           sysclean::i18n::Text(L" 硬链接=") + std::to_wstring(plan_.skippedHardlink) +
                           sysclean::i18n::Text(L" 备用流=") + std::to_wstring(plan_.skippedStreams) +
                           sysclean::i18n::Text(L" 云占位=") + std::to_wstring(plan_.skippedCloud) + L"\r\n";
                  if (plan_.restartRequired && !plan_.restartNote.empty()) t += sysclean::i18n::Text(L"重启说明: ") + plan_.restartNote + L"\r\n";
                  for (const auto& b : plan_.blockers) t += sysclean::i18n::Text(L"• [阻止] ") + b + L"\r\n";
                  for (const auto& w : plan_.warnings) t += sysclean::i18n::Text(L"• [提示] ") + w + L"\r\n";
                  set(kEditPlan, t);
                  set(kLblFooter, plan_.ok ? sysclean::i18n::Text(L"预检通过，可点击“下一步”执行迁移。") : sysclean::i18n::Text(L"预检未通过，请查看阻止项。"));
                  updateButtons();
              });
        updateButtons();
    }

    void startMigration() {
        if (smoke_ || busy() || !planValid_ || !plan_.ok) return;
        std::wstring msg = sysclean::i18n::Text(L"确认迁移「") + MigrationEngine::KindDisplayName(plan_.kind) + sysclean::i18n::Text(L"」？\n\n• 源目录（完整保留）：") +
                           plan_.sourcePath + sysclean::i18n::Text(L"\n• 目标目录：") + plan_.targetPath + sysclean::i18n::Text(L"\n• 数据总量：") +
                           util::FormatBytes(plan_.totalBytes) + L"（" + util::FormatCount(plan_.totalFiles) +
                           sysclean::i18n::Text(L" 文件）\n\n流程：复制 → SHA-256 校验 → 切换配置，不会删除源目录。\n是否继续？");
        if (!confirm(msg)) return;
        MigrationPlan pCopy = plan_;
        auto resOut = std::make_shared<MigrationResult>();
        SendMessageW(ctl(kProgress), PBM_SETPOS, 0, 0);
        set(kLblProgText, sysclean::i18n::Text(L"正在准备迁移..."));
        set(kEditExecLog, sysclean::i18n::Text(L"迁移进行中；可点击“取消任务”安全中止（源目录不受影响）。"));
        SetTimer(hwnd, kMigTimerId, 150, nullptr);
        async([this, pCopy, resOut]() {
                  MigrationEngine e;
                  *resOut = e.ExecuteMigration(pCopy, cancel, [this](const MigrationProgress& p) { pushProgress(p); });
              },
              [this, pCopy, resOut]() {
                  KillTimer(hwnd, kMigTimerId);
                  std::wstring st = resOut->cancelled ? L"已取消" : (resOut->ok ? L"成功" : (resOut->hasConflict ? L"冲突" : L"失败"));
                  RecordOperation(L"数据迁移", pCopy.sourcePath + L" -> " + pCopy.targetPath, st,
                                  resOut->filesProcessed, 0, 0, resOut->message, resOut->journalPath);
                  std::wstring log = sysclean::i18n::Text(L"【迁移结果】") + sysclean::i18n::Display(st) + L"（" + MigrationEngine::PhaseDisplayName(resOut->phase) + L"）\r\n" +
                                     resOut->message + sysclean::i18n::Text(L"\r\n已处理: ") + util::FormatBytes(resOut->bytesProcessed) + L" / " +
                                     std::to_wstring(resOut->filesProcessed) + sysclean::i18n::Text(L" 文件 | 跳过: ") + std::to_wstring(resOut->filesSkipped) +
                                     sysclean::i18n::Text(L" | 冲突: ") + std::to_wstring(resOut->conflicts) + L"\r\n";
                  if (!resOut->journalPath.empty()) log += sysclean::i18n::Text(L"日志: ") + resOut->journalPath + L"\r\n";
                  if (resOut->restartRequired && !resOut->restartNote.empty()) log += sysclean::i18n::Text(L"重启提示: ") + resOut->restartNote + L"\r\n";
                  for (const auto& d : resOut->details) log += L"• " + d + L"\r\n";
                  set(kEditExecLog, log); SendMessageW(ctl(kProgress), PBM_SETPOS, resOut->ok ? 1000 : 0, 0);
                  set(kLblProgText, resOut->message); set(kLblFooter, sysclean::i18n::Text(L"迁移流程结束：") + sysclean::i18n::Display(st));
                  planValid_ = false; updateButtons();
                  std::wstring doneMsg = resOut->ok
                      ? std::wstring(sysclean::i18n::Text(L"迁移已完成，源目录仍保留。\n\n如需清理源目录或回滚，请前往步骤 ④。")) +
                            (resOut->restartNote.empty() ? std::wstring() : sysclean::i18n::Text(L"\n\n提示：") + resOut->restartNote)
                      : sysclean::i18n::Text(L"迁移未完全成功：") + resOut->message;
                  info(doneMsg);
                  startDiscovery(false);
              });
        updateButtons();
    }

    void runPendingAction(const std::wstring& title, const std::wstring& histAction, bool isCleanup, bool isRollback) {
        if (smoke_ || busy() || selectedPend_ < 0 || static_cast<size_t>(selectedPend_) >= pending_.size()) return;
        const auto j = pending_[static_cast<size_t>(selectedPend_)];
        if (isCleanup && !CanCleanupJournal(j)) { info(sysclean::i18n::Text(L"仅在迁移已切换或已校验完成后才允许清理源目录。")); return; }
        if (isRollback && !confirm(sysclean::i18n::Text(L"【独立回滚确认】\n确定回滚「") + MigrationEngine::KindDisplayName(j.kind) +
                                   sysclean::i18n::Text(L"」？\n• 恢复配置至：") + j.sourcePath + sysclean::i18n::Text(L"\n• 目标目录不会自动删除：") + j.targetPath +
                                   sysclean::i18n::Text(L"\n\n回滚不会清理原文件。是否继续？"))) return;
        if (isCleanup && !confirm(sysclean::i18n::Text(L"【独立清理源目录确认】\n确定清理已验证任务的原源目录？\n• 源目录：") + j.sourcePath +
                                  sysclean::i18n::Text(L"\n• 目标目录：") + j.targetPath + sysclean::i18n::Text(L"\n• 大小：约 ") + util::FormatBytes(j.totalBytes) +
                                  sysclean::i18n::Text(L"\n\n⚠ 高风险操作：请确认目标目录已正常运行！"))) return;
        auto resOut = std::make_shared<MigrationResult>();
        set(kLblFooter, sysclean::i18n::Text(L"正在执行") + title + L" " + j.journalId + L"...");
        SetTimer(hwnd, kMigTimerId, 150, nullptr);
        async([this, j, isCleanup, isRollback, resOut]() {
                  MigrationEngine e;
                  auto cb = [this](const MigrationProgress& p) { pushProgress(p); };
                  *resOut = isRollback ? e.Rollback(j.journalId, cancel, cb)
                          : isCleanup  ? e.CleanupOriginals(j.journalId, true, cancel, cb)
                                       : e.ResumeVerification(j.journalId, cancel, cb);
              },
              [this, j, title, histAction, isCleanup, isRollback, resOut]() {
                  KillTimer(hwnd, kMigTimerId);
                  std::wstring st = resOut->cancelled ? L"已取消"
                                  : resOut->ok ? (isRollback ? L"已回滚" : isCleanup ? L"已清理源目录" : L"成功")
                                               : L"失败";
                  uint64_t freed = (isCleanup && resOut->ok) ? resOut->bytesProcessed : 0;
                  RecordOperation(histAction, isRollback || isCleanup ? j.sourcePath : j.targetPath,
                                  st, resOut->filesProcessed, freed, 0, resOut->message, resOut->journalPath);
                  std::wstring msg = title + L"：" + resOut->message + sysclean::i18n::Text(L"\r\n阶段: ") +
                                     MigrationEngine::PhaseDisplayName(resOut->phase) + sysclean::i18n::Text(L" | 已处理: ") +
                                     util::FormatBytes(resOut->bytesProcessed) + L" (" + std::to_wstring(resOut->filesProcessed) + sysclean::i18n::Text(L" 文件)");
                  if (resOut->restartRequired && !resOut->restartNote.empty()) msg += sysclean::i18n::Text(L"\r\n重启提示: ") + resOut->restartNote;
                  for (const auto& d : resOut->details) msg += L"\r\n• " + d;
                  set(kEditPendDetail, msg); set(kLblFooter, title + sysclean::i18n::Text(L"结束：") + resOut->message);
                  info(msg);
                  startDiscovery(false, true);
              });
        updateButtons();
    }

    void startResumeVerify() { runPendingAction(sysclean::i18n::Text(L"恢复校验"), L"迁移恢复校验", false, false); }
    void startRollback()     { runPendingAction(sysclean::i18n::Text(L"回滚迁移"), L"迁移回滚", false, true); }
    void startCleanupSource(){ runPendingAction(sysclean::i18n::Text(L"清理源目录"), L"迁移清理源目录", true, false); }

    void showPendingDetail(const MigrationJournal& j) {
        std::wstring d = sysclean::i18n::Text(L"任务 ID: ") + j.journalId + sysclean::i18n::Text(L" | 类型: ") + MigrationEngine::KindDisplayName(j.kind) +
                         sysclean::i18n::Text(L" | 阶段: ") + MigrationEngine::PhaseDisplayName(j.phase) + sysclean::i18n::Text(L"\r\n源: ") + j.sourcePath +
                         sysclean::i18n::Text(L"\r\n目标: ") + j.targetPath + sysclean::i18n::Text(L"\r\n配置已切换: ") + (j.settingsSwitched ? sysclean::i18n::Text(L"是") : sysclean::i18n::Text(L"否")) +
                         sysclean::i18n::Text(L" | 大小: ") + util::FormatBytes(j.totalBytes) + sysclean::i18n::Text(L" | 文件: ") + std::to_wstring(j.totalFiles) + L"\r\n";
        if (!j.restartNote.empty()) d += sysclean::i18n::Text(L"重启说明: ") + j.restartNote + L"\r\n";
        if (!j.lastError.empty()) d += sysclean::i18n::Text(L"上次错误: ") + j.lastError + L"\r\n";
        set(kEditPendDetail, d);
    }

    LRESULT handleCustomDraw(int idFrom, NMLVCUSTOMDRAW* cd) {
        if (!cd) return CDRF_DODEFAULT;
        if (cd->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
        if (cd->nmcd.dwDrawStage != CDDS_ITEMPREPAINT) return CDRF_DODEFAULT;
        size_t i = static_cast<size_t>(cd->nmcd.dwItemSpec);
        cd->clrTextBk = dark ? RGB(29, 35, 45) : RGB(255, 255, 255);
        cd->clrText = dark ? RGB(232, 237, 245) : RGB(24, 34, 52);
        if (idFrom == kListCand && i < candidates_.size()) {
            if (!candidates_[i].canMigrate) cd->clrText = dark ? RGB(154, 166, 188) : RGB(105, 118, 138);
            else if (candidates_[i].hasPendingJournal) cd->clrText = dark ? RGB(251, 198, 92) : RGB(170, 90, 0);
        } else if (idFrom == kListVol && i < volumes_.size() && !volumes_[i].eligibleTarget) {
            cd->clrText = dark ? RGB(154, 166, 188) : RGB(110, 122, 140);
        } else if (idFrom == kListPend && i < pending_.size()) {
            auto ph = pending_[i].phase;
            if (ph == MigrationPhase::Conflict || ph == MigrationPhase::Failed)
                cd->clrText = dark ? RGB(248, 130, 130) : RGB(180, 40, 40);
            else if (ph == MigrationPhase::Switched || ph == MigrationPhase::Completed)
                cd->clrText = dark ? RGB(90, 214, 164) : RGB(13, 130, 90);
        }
        return CDRF_NEWFONT;
    }
};

} // namespace

void ShowMigration(HWND parent, bool dark, bool smoke) {
    MigrationPageWindow win(smoke);
    win.show(parent, dark, sysclean::i18n::Text(L"SysClean — 数据迁移向导"), 960, 610, smoke);
}

} // namespace sysclean::ui
