// ---------- Clean ----------

DevCleanResult DevEnvironmentScanner::Clean(
    DevScanResult& scanResult,
    const DevCleanOptions& options,
    std::atomic<bool>& cancelFlag,
    DevProgressCallback onProgress) const {
    auto t0 = std::chrono::steady_clock::now();
    DevCleanResult out;

    if (cancelFlag.load(std::memory_order_relaxed)) {
        out.cancelled = true;
        out.notes.push_back(sysclean::i18n::Text(L"操作已取消，未执行任何清理"));
        return out;
    }

    ProtectionPolicy defaultPolicy;
    const ProtectionPolicy* policy = options.policy;
    if (!policy) {
        std::wstring pErr;
        if (!defaultPolicy.Load(pErr)) {
            ++out.errorsCount;
            out.notes.push_back(sysclean::i18n::Text(L"加载保护策略失败，已中止清理：") + pErr);
            auto t1 = std::chrono::steady_clock::now();
            out.durationSeconds = std::chrono::duration<double>(t1 - t0).count();
            if (onProgress) {
                onProgress({sysclean::i18n::Text(L"开发清理已中止"), out.FormatSummary(), 1.0, 0});
            }
            return out;
        }
        policy = &defaultPolicy;
    }

    const int minAgeDays = std::max(kDevOldLogDays, options.oldLogDays);
    DevHistoryRecordFn historyFn = options.historyRecordFn;
    if (!historyFn) historyFn = RecordOperation;

    // Collect & revalidate selected targets
    std::vector<DevTarget*> winTargets;
    std::vector<DevTarget*> wslTargets;

    for (auto& grp : scanResult.groups) {
        for (auto& t : grp.items) {
            if (!t.selected || t.cleaned) continue;

            DevCleanItemResult res;
            res.id = t.id;
            res.toolName = t.toolName;
            res.scope = t.scope;
            res.distro = t.distro;
            res.path = t.path;

            if (t.reportOnly || !t.canClean) {
                res.status = DevCleanStatus::SkippedReportOnly;
                res.message = sysclean::i18n::Text(L"仅报告项目或不可清理项，已跳过");
                ++out.itemsSkippedReportOnly;
                t.selected = false;
                out.items.push_back(std::move(res));
                continue;
            }

            if (IsPolicyBlocked(*policy, t.path, t.isDirectory, t.distro)) {
                t.blockedByPolicy = true;
                t.blockedReason = sysclean::i18n::Text(L"已被保护策略阻止");
                t.canClean = false;
                t.selected = false;
                res.status = DevCleanStatus::SkippedPolicyBlocked;
                res.message = sysclean::i18n::Text(L"执行前复检被保护策略阻止");
                ++out.itemsSkippedPolicy;
                out.items.push_back(std::move(res));
                continue;
            }

            if (t.scope == DevScope::Project) {
                res.status = DevCleanStatus::SkippedReportOnly;
                res.message = sysclean::i18n::Text(L"项目目录内容仅报告，不执行删除");
                ++out.itemsSkippedReportOnly;
                t.selected = false;
                out.items.push_back(std::move(res));
                continue;
            }

            if (t.scope == DevScope::Windows) {
                if (!IsSafeWindowsDevCachePath(
                        t.path, t.tool, t.isOldLog,
                        options.overrideUserProfile, options.overrideLocalAppData, options.overrideRoamingAppData)) {
                    res.status = DevCleanStatus::SkippedUnsafePath;
                    res.message = sysclean::i18n::Text(L"未通过 Windows 安全路径复检");
                    ++out.itemsSkippedUnsafe;
                    t.selected = false;
                    out.items.push_back(std::move(res));
                    continue;
                }
                DWORD attrs = GetFileAttributesW(ToLongPath(t.path).c_str());
                if (attrs == INVALID_FILE_ATTRIBUTES) {
                    res.status = DevCleanStatus::SkippedNotFound;
                    res.message = sysclean::i18n::Text(L"目标路径已不存在");
                    ++out.itemsSkippedNotFound;
                    t.selected = false;
                    out.items.push_back(std::move(res));
                    continue;
                }
                if (IsReparsePoint(attrs) || IsCloudPlaceholder(attrs) ||
                    HasReparsePointOnSelfOrAncestor(t.path) ||
                    bool(attrs & FILE_ATTRIBUTE_DIRECTORY) != t.isDirectory || t.isDirectory == t.isOldLog) {
                    res.status = DevCleanStatus::SkippedUnsafePath;
                    res.message = sysclean::i18n::Text(L"拒绝清理符号链接/联接点/云占位目标");
                    ++out.itemsSkippedUnsafe;
                    t.selected = false;
                    out.items.push_back(std::move(res));
                    continue;
                }
                if (t.isOldLog) {
                    WIN32_FILE_ATTRIBUTE_DATA fad = {};
                    if (!GetFileAttributesExW(ToLongPath(t.path).c_str(), GetFileExInfoStandard, &fad) ||
                        AgeSeconds(fad.ftLastWriteTime) < static_cast<int64_t>(minAgeDays) * static_cast<int64_t>(kSecondsPerDay)) {
                        res.status = DevCleanStatus::SkippedUnsafePath;
                        res.message = sysclean::i18n::Text(L"日志文件未满 30 天，已跳过");
                        ++out.itemsSkippedUnsafe;
                        t.selected = false;
                        out.items.push_back(std::move(res));
                        continue;
                    }
                } else if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
                    res.status = DevCleanStatus::SkippedUnsafePath;
                    res.message = sysclean::i18n::Text(L"预期缓存目录但实际不是目录");
                    ++out.itemsSkippedUnsafe;
                    t.selected = false;
                    out.items.push_back(std::move(res));
                    continue;
                }
                if (t.path != t.scannedItem.path || !VerifyCleanItemIdentity(t.scannedItem,&cancelFlag)) {
                    res.status = DevCleanStatus::SkippedUnsafePath;
                    res.message = sysclean::i18n::Text(L"部分项目在扫描后发生变化或被替换，已安全跳过");
                    ++out.itemsSkippedUnsafe;
                    t.selected = false;
                    out.items.push_back(std::move(res));
                    continue;
                }
                winTargets.push_back(&t);
            } else if (t.scope == DevScope::Wsl) {
                if (t.isDirectory == t.isOldLog || t.validationToken != MakeValidationToken(t.distro, t.path, t.kind) ||
                    !IsSafeWslDevPath(t.distro, t.path, t.tool, t.isOldLog)) {
                    res.status = DevCleanStatus::SkippedUnsafePath;
                    res.message = sysclean::i18n::Text(L"未通过 WSL 发行版精确安全路径复检");
                    ++out.itemsSkippedUnsafe;
                    t.selected = false;
                    out.items.push_back(std::move(res));
                    continue;
                }
                wslTargets.push_back(&t);
            }
        }
    }

    // 1. Clean Windows targets via Engine::Clean (RECYCLE BIN ONLY)
    if (!winTargets.empty() && !cancelFlag.load(std::memory_order_relaxed)) {
        if (onProgress) {
            onProgress({sysclean::i18n::Text(L"正在通过回收站清理 Windows 开发缓存"), FormatCount(winTargets.size()) + sysclean::i18n::Text(L" 项"), 0.25, 0});
        }
        ScanReport winReport;
        winReport.isAdmin = Engine::IsRunningAsAdmin();
        RuleResult rule;
        rule.id = "dev_env_windows_clean";
        rule.category = CategoryId::DevCaches;
        rule.name = sysclean::i18n::Text(L"开发环境缓存与旧日志");
        rule.risk = RiskLevel::Safe;
        for (DevTarget* t : winTargets) {
            CleanItem ci = t->scannedItem;
            ci.detail = t->detail;
            ci.sizeBytes = t->sizeBytes;
            ci.lastModifiedUnix = t->lastModifiedUnix;
            ci.actionKind = t->isDirectory ? ItemActionKind::ClearDirectoryContents : ItemActionKind::RemoveFile;
            ci.selected = true;
            rule.items.push_back(std::move(ci));
        }
        winReport.rules.push_back(std::move(rule));

        CleanOptions engOpts;
        engOpts.useRecycleBin = true; // Strictly recycle bin ONLY on Windows!
        engOpts.dryRun = options.dryRun;
        engOpts.backupRegistry = false;

        Engine engine;
        CleanReport engRep = engine.Clean(winReport, engOpts, cancelFlag);
        out.bytesRecycled += engRep.bytesRecycled;
        out.itemsRecycled += engRep.itemsRecycled;
        out.itemsSkippedLocked += engRep.itemsSkippedLocked;
        out.itemsSkippedUnsupported += engRep.itemsSkippedUnsupported;
        out.errorsCount += engRep.errorsCount;
        out.itemsSkippedUnsafe += engRep.itemsSkippedChanged + engRep.itemsSkippedProtectedAtClean;
        if (engRep.cancelled) out.cancelled = true;
        for (const auto& n : engRep.notes) out.notes.push_back(n);

        const auto& cleanedItems = winReport.rules[0].items;
        for (size_t i = 0; i < winTargets.size() && i < cleanedItems.size(); ++i) {
            DevTarget* t = winTargets[i];
            const auto& ci = cleanedItems[i];
            DevCleanItemResult res;
            res.id = t->id;
            res.toolName = t->toolName;
            res.scope = t->scope;
            res.path = t->path;
            if (options.dryRun) {
                res.status = DevCleanStatus::Recycled;
                res.bytesHandled = t->sizeBytes;
                res.message = sysclean::i18n::Text(L"演练模式：将移入回收站");
            } else if (ci.cleaned) {
                t->cleaned = true;
                t->selected = false;
                res.status = DevCleanStatus::Recycled;
                res.bytesHandled = t->sizeBytes;
                res.message = sysclean::i18n::Text(L"已移入回收站");
            } else if (engRep.cancelled) {
                res.status = DevCleanStatus::Cancelled;
                res.message = sysclean::i18n::Text(L"已取消，未处理");
            } else {
                t->selected = false;
                std::wstring shellPath;
                RecycleItemStatus rReason = RecycleItemStatus::Failed;
                if (!IsPathSupportedForRecycleBin(t->path, shellPath, rReason, true)) {
                    if (rReason == RecycleItemStatus::SkippedUnsupported) {
                        res.status = DevCleanStatus::SkippedUnsupported;
                        res.message = sysclean::i18n::Text(L"不支持回收站");
                    } else if (rReason == RecycleItemStatus::SkippedLocked) {
                        res.status = DevCleanStatus::SkippedLocked;
                        res.message = sysclean::i18n::Text(L"文件被占用");
                    } else {
                        res.status = DevCleanStatus::Failed;
                        res.message = sysclean::i18n::Text(L"失败");
                    }
                } else if (engRep.itemsSkippedUnsupported > 0 && engRep.itemsSkippedLocked == 0 && engRep.errorsCount == 0) {
                    res.status = DevCleanStatus::SkippedUnsupported;
                    res.message = sysclean::i18n::Text(L"不支持回收站");
                } else if (engRep.errorsCount > 0 && engRep.itemsSkippedLocked == 0 && engRep.itemsSkippedUnsupported == 0) {
                    res.status = DevCleanStatus::Failed;
                    res.message = sysclean::i18n::Text(L"失败");
                } else if (engRep.itemsSkippedLocked > 0 && engRep.itemsSkippedUnsupported == 0 && engRep.errorsCount == 0) {
                    res.status = DevCleanStatus::SkippedLocked;
                    res.message = sysclean::i18n::Text(L"文件被占用");
                } else if (engRep.errorsCount > 0) {
                    res.status = DevCleanStatus::Failed;
                    res.message = sysclean::i18n::Text(L"未能全部移入回收站（存在错误、占用或不支持的项目）");
                } else if (engRep.itemsSkippedUnsupported > 0) {
                    res.status = DevCleanStatus::SkippedUnsupported;
                    res.message = sysclean::i18n::Text(L"未能全部移入回收站（部分项目不支持回收站）");
                } else {
                    res.status = DevCleanStatus::SkippedLocked;
                    res.message = sysclean::i18n::Text(L"未能全部移入回收站（可能被占用、含符号链接或不支持回收站）");
                }
            }
            out.items.push_back(std::move(res));
        }
    }

    // 2. Clean WSL targets (ONLY with explicit confirmation)
    if (!wslTargets.empty() && !cancelFlag.load(std::memory_order_relaxed)) {
        bool confirmed = options.confirmWslClean;
        if (confirmed && options.wslConfirmCallback) {
            std::vector<DevTarget> copy;
            copy.reserve(wslTargets.size());
            for (DevTarget* t : wslTargets) copy.push_back(*t);
            confirmed = options.wslConfirmCallback(copy);
        }

        if (!confirmed) {
            out.notes.push_back(sysclean::i18n::Text(L"WSL 清理需要调用方显式确认，已安全跳过 ") + FormatCount(wslTargets.size()) + sysclean::i18n::Text(L" 项"));
            for (DevTarget* t : wslTargets) {
                DevCleanItemResult res;
                res.id = t->id;
                res.toolName = t->toolName;
                res.scope = t->scope;
                res.distro = t->distro;
                res.path = t->path;
                res.status = DevCleanStatus::SkippedUnconfirmedWsl;
                res.message = sysclean::i18n::Text(L"缺少显式确认，未执行 WSL 清理");
                ++out.itemsSkippedUnconfirmed;
                out.items.push_back(std::move(res));
            }
        } else {
            DevWslCommandFn execFn = options.wslExecFn;
            if (!execFn) execFn = RunWslCommandUtf8;
            const uint32_t timeoutMs = std::clamp<uint32_t>(options.wslTimeoutMs, 2000, 60000);
            std::map<std::wstring, std::pair<uint64_t, uint64_t>> distroStats; // distro -> (count, freed)
            std::map<std::wstring, size_t> distroErrors;

            for (size_t i = 0; i < wslTargets.size(); ++i) {
                if (cancelFlag.load(std::memory_order_relaxed)) {
                    out.cancelled = true;
                    DevCleanItemResult res;
                    res.id = wslTargets[i]->id;
                    res.toolName = wslTargets[i]->toolName;
                    res.scope = wslTargets[i]->scope;
                    res.distro = wslTargets[i]->distro;
                    res.path = wslTargets[i]->path;
                    res.status = DevCleanStatus::Cancelled;
                    res.message = sysclean::i18n::Text(L"已取消");
                    out.items.push_back(std::move(res));
                    continue;
                }

                DevTarget* t = wslTargets[i];
                if (onProgress) {
                    double p = 0.55 + (0.40 * static_cast<double>(i) / std::max<size_t>(1, wslTargets.size()));
                    onProgress({sysclean::i18n::Text(L"正在清理 WSL 开发缓存 (") + t->distro + L")", t->path, p, out.bytesRecycled + out.bytesWslFreed});
                }

                DevCleanItemResult res;
                res.id = t->id;
                res.toolName = t->toolName;
                res.scope = t->scope;
                res.distro = t->distro;
                res.path = t->path;

                if (options.dryRun) {
                    res.status = DevCleanStatus::Cleaned;
                    res.bytesHandled = t->sizeBytes;
                    res.message = sysclean::i18n::Text(L"演练模式：将清理 WSL 缓存/旧日志");
                    out.items.push_back(std::move(res));
                    continue;
                }

                std::string cmd = BuildWslCleanScript(*t, minAgeDays);
                std::string stdOut, stdErr;
                if (execFn(t->distro, cmd, stdOut, stdErr, cancelFlag, timeoutMs)) {
                    t->cleaned = true;
                    t->selected = false;
                    out.bytesWslFreed += t->sizeBytes;
                    ++out.itemsWslCleaned;
                    auto& st = distroStats[t->distro];
                    st.first += 1;
                    st.second += t->sizeBytes;
                    res.status = DevCleanStatus::Cleaned;
                    res.bytesHandled = t->sizeBytes;
                    res.message = sysclean::i18n::Text(L"WSL 清理成功");
                } else if (cancelFlag.load(std::memory_order_relaxed)) {
                    out.cancelled = true;
                    res.status = DevCleanStatus::Cancelled;
                    res.message = sysclean::i18n::Text(L"已取消");
                } else {
                    ++out.errorsCount;
                    distroErrors[t->distro] += 1;
                    res.status = DevCleanStatus::Failed;
                    res.message = sysclean::i18n::Text(L"WSL 清理失败：") + Utf8ToWide(stdErr);
                }
                out.items.push_back(std::move(res));
            }

            // Record WSL operation history (Windows Engine::Clean already logs)
            if (!options.dryRun && historyFn) {
                std::unordered_set<std::wstring> touchedDistros;
                for (const auto& kv : distroStats) touchedDistros.insert(kv.first);
                for (const auto& kv : distroErrors) touchedDistros.insert(kv.first);
                for (const auto& d : touchedDistros) {
                    auto st = distroStats[d];
                    size_t errs = distroErrors[d];
                    std::wstring status = out.cancelled ? L"已取消"
                                                        : (errs == 0 ? L"成功" : (st.first > 0 ? L"部分成功" : L"失败"));
                    std::wstring detail = sysclean::i18n::Text(L"开发环境清理：成功 ") + FormatCount(st.first) + sysclean::i18n::Text(L" 项，释放 ") +
                                          FormatBytes(st.second) + sysclean::i18n::Text(L"，失败 ") + FormatCount(errs) + sysclean::i18n::Text(L" 项");
                    historyFn(L"开发缓存清理(WSL)", d, status, st.first, st.second, 0, detail, L"");
                }
            }
        }
    }

    scanResult.RecalculateTotals();
    auto t1 = std::chrono::steady_clock::now();
    out.durationSeconds = std::chrono::duration<double>(t1 - t0).count();
    if (onProgress) {
        onProgress({out.cancelled ? sysclean::i18n::Text(L"开发清理已取消") : sysclean::i18n::Text(L"开发清理完成"), out.FormatSummary(), 1.0, out.bytesRecycled + out.bytesWslFreed});
    }
    return out;
}

// ---------- Isolated Regression Tests ----------

bool TestDevelopment(std::string& error) {
    error.clear();
    auto Fail = [&](const std::string& msg) -> bool {
        error = msg;
        return false;
    };

    // 1. Static validator & escaping tests
    if (!DevEnvironmentScanner::IsSafeWslDistroName(L"Ubuntu-24.04") ||
        DevEnvironmentScanner::IsSafeWslDistroName(L"Ubuntu 24.04") ||
        DevEnvironmentScanner::IsSafeWslDistroName(L"\"Ubuntu\"") ||
        DevEnvironmentScanner::IsSafeWslDistroName(L"Ubuntu;rm")) {
        return Fail("IsSafeWslDistroName validation mismatch");
    }
    if (!DevEnvironmentScanner::IsSafePosixPathSyntax("/home/dev/.cache/pip") ||
        DevEnvironmentScanner::IsSafePosixPathSyntax("/mnt/c/Windows/Temp") ||
        DevEnvironmentScanner::IsSafePosixPathSyntax("/home/dev/../etc/passwd") ||
        DevEnvironmentScanner::IsSafePosixPathSyntax("/home/dev/bad\npath") ||
        DevEnvironmentScanner::IsSafePosixPathSyntax("relative/path")) {
        return Fail("IsSafePosixPathSyntax validation mismatch");
    }
    if (DevEnvironmentScanner::EscapePosixSingleQuote("a'b") != "'a'\\''b'") {
        return Fail("EscapePosixSingleQuote failed");
    }
    if (!DevEnvironmentScanner::IsForbiddenDevPath(L"C:\\Users\\a\\.codex\\history.jsonl", DevScope::Windows) ||
        !DevEnvironmentScanner::IsForbiddenDevPath(L"/home/dev/.ssh/id_rsa", DevScope::Wsl) ||
        !DevEnvironmentScanner::IsForbiddenDevPath(L"/home/dev/.claude/conversations/c.json", DevScope::Wsl) ||
        !DevEnvironmentScanner::IsForbiddenDevPath(L"C:\\Users\\a\\.m2\\repository\\a.jar", DevScope::Windows) ||
        !DevEnvironmentScanner::IsForbiddenDevPath(L"C:\\Users\\a\\.cargo\\credentials.toml", DevScope::Windows) ||
        DevEnvironmentScanner::IsForbiddenDevPath(L"C:\\Users\\a\\.cache\\pip", DevScope::Windows)) {
        return Fail("IsForbiddenDevPath mismatch");
    }
    if (!DevEnvironmentScanner::IsSafeWslDevPath(L"Ubuntu", L"/home/dev/.cache/pip", DevToolId::Pip, false) ||
        !DevEnvironmentScanner::IsSafeWslDevPath(L"Ubuntu", L"/home/dev/.cache/JetBrains/CLion2024/caches", DevToolId::JetBrains, false) ||
        !DevEnvironmentScanner::IsSafeWslDevPath(L"Ubuntu", L"/home/dev/.gemini/antigravity-cli/cache", DevToolId::Agy, false) ||
        DevEnvironmentScanner::IsSafeWslDevPath(L"Ubuntu", L"/home/dev/.codex/log/notes.txt", DevToolId::Codex, true) ||
        !DevEnvironmentScanner::IsSafeWslDevPath(L"Ubuntu", L"/home/dev/.codex/log/old.log", DevToolId::Codex, true) ||
        !DevEnvironmentScanner::IsSafeWslDevPath(L"Ubuntu", L"/home/dev/.codex/logs/old.log", DevToolId::Codex, true) ||
        DevEnvironmentScanner::IsSafeWslDevPath(L"Ubuntu", L"/home/dev/.codex/history.jsonl", DevToolId::Codex, true) ||
        DevEnvironmentScanner::IsSafeWslDevPath(L"Ubuntu", L"/home/dev/.m2/repository", DevToolId::Maven, false) ||
        DevEnvironmentScanner::IsSafeWslDevPath(L"Ubuntu", L"/mnt/c/Users/dev/.cache/pip", DevToolId::Pip, false)) {
        return Fail("IsSafeWslDevPath mismatch");
    }

    // 2. Create isolated temp sandbox
    GUID guid{};
    wchar_t guidBuf[40]{};
    if (FAILED(CoCreateGuid(&guid)) || !StringFromGUID2(guid, guidBuf, 40)) {
        return Fail("Cannot allocate sandbox GUID");
    }
    std::wstring tempRoot = GetEnvVar(L"TEMP");
    std::wstring sandbox = JoinPath(tempRoot, L"SysClean_DevTest_" + std::wstring(guidBuf));
    if (tempRoot.empty() || !CreateDirectoryW(sandbox.c_str(), nullptr)) {
        return Fail("Cannot create sandbox directory");
    }
    struct SandboxGuard {
        std::wstring dir;
        ~SandboxGuard() {
            std::atomic<bool> never{false};
            DeleteStats st;
            if (!dir.empty() && IsDirectoryRaw(dir)) {
                DeleteDirectoryContentsFast(dir, never, st, true);
            }
        }
    } guard{sandbox};

    std::wstring profile = JoinPath(sandbox, L"profile");
    std::wstring localApp = JoinPath(sandbox, L"local");
    std::wstring roamingApp = JoinPath(sandbox, L"roaming");
    std::wstring project = JoinPath(sandbox, L"project");

    bool fixturesOk =
        WriteSandboxFileWithAge(JoinPath(localApp, L"pip\\Cache\\w.whl"), 4096, 1) &&
        WriteSandboxFileWithAge(JoinPath(localApp, L"uv\\cache\\p.bin"), 4096, 1) &&
        WriteSandboxFileWithAge(JoinPath(localApp, L"npm-cache\\_cacache\\x"), 4096, 1) &&
        WriteSandboxFileWithAge(JoinPath(localApp, L"JetBrains\\CLion2024\\caches\\idx"), 4096, 1) &&
        WriteSandboxFileWithAge(JoinPath(roamingApp, L"Code\\Cache\\c.dat"), 4096, 1) &&
        WriteSandboxFileWithAge(JoinPath(roamingApp, L"Code\\logs\\old.log"), 4096, 45) &&
        WriteSandboxFileWithAge(JoinPath(roamingApp, L"Code\\logs\\fresh.log"), 4096, 5) &&
        WriteSandboxFileWithAge(JoinPath(profile, L".codex\\logs\\old_codex.log"), 4096, 35) &&
        WriteSandboxFileWithAge(JoinPath(profile, L".codex\\history.jsonl"), 1024, 90) &&
        WriteSandboxFileWithAge(JoinPath(profile, L".claude\\conversations\\chat.json"), 1024, 90) &&
        WriteSandboxFileWithAge(JoinPath(profile, L".cargo\\credentials.toml"), 1024, 90) &&
        WriteSandboxFileWithAge(JoinPath(profile, L".m2\\repository\\dep.jar"), 4096, 90) &&
        WriteSandboxFileWithAge(JoinPath(project, L"node_modules\\pkg\\index.js"), 4096, 1) &&
        WriteSandboxFileWithAge(JoinPath(project, L"dist\\bundle.js"), 4096, 1) &&
        WriteSandboxFileWithAge(JoinPath(project, L".venv\\pyvenv.cfg"), 128, 1) &&
        WriteSandboxFileWithAge(JoinPath(project, L".venv\\lib.py"), 4096, 1) &&
        WriteSandboxFileWithAge(JoinPath(project, L"models\\llm.gguf"), 4096, 1) &&
        WriteSandboxFileWithAge(JoinPath(project, L"src\\main.cpp"), 1024, 1);
    if (!fixturesOk) {
        return Fail("Failed to create dev test fixture files");
    }

    // 3. Policy blocking pip cache at scan time
    ProtectionPolicy policy;
    ProtectionEntry pipBlock;
    pipBlock.kind = ProtectKind::Directory;
    pipBlock.path = JoinPath(localApp, L"pip\\Cache");
    pipBlock.enabled = true;
    policy.entries.push_back(pipBlock);

    // 4. Mock WSL runner (returns valid + malicious + docker + repo)
    size_t wslExecCleanCalls = 0;
    std::vector<std::string> wslCleanCmds;
    std::wstring recordedWslDistro;
    uint64_t recordedWslCount = 0;
    uint64_t recordedWslFreed = 0;

    DevWslCommandFn mockWslExec = [&](const std::wstring& distro,
                                      const std::string& cmd,
                                      std::string& outStdout,
                                      std::string& outStderr,
                                      const std::atomic<bool>&,
                                      uint32_t) -> bool {
        if (cmd.find("check_cache") != std::string::npos) {
            outStdout =
                "CACHE\t8192\t/home/dev/.cache/pip\n"
                "CACHE\t9999\t/home/dev/.ssh\n"
                "CACHE\t9999\t/mnt/c/Windows/Temp\n"
                "OLDLOG\t4096\t1700000000\t/home/dev/.codex/logs/old.log\n"
                "OLDLOG\t9999\t1700000000\t/home/dev/.codex/history.jsonl\n"
                "REPORT_REPO\t16384\t/home/dev/.m2/repository\n"
                "DOCKER\tImages\t2.5MB (50%)\n";
            return true;
        }
        ++wslExecCleanCalls;
        wslCleanCmds.push_back(cmd);
        outStdout.clear();
        outStderr.clear();
        return distro == L"Ubuntu-Test";
    };

    DevEnvironmentScanner scanner;
    DevScanOptions scanOpts;
    scanOpts.scanWindows = true;
    scanOpts.scanWsl = true;
    scanOpts.projectRoot = project;
    scanOpts.overrideUserProfile = profile;
    scanOpts.overrideLocalAppData = localApp;
    scanOpts.overrideRoamingAppData = roamingApp;
    scanOpts.policy = &policy;
    scanOpts.wslListDistrosFn = []() { return std::vector<std::wstring>{L"Ubuntu-Test"}; };
    scanOpts.wslExecFn = mockWslExec;

    std::atomic<bool> cancel{false};
    DevScanResult scanRes = scanner.Scan(scanOpts, cancel);

    bool foundPipBlocked = false, foundUv = false, foundOldLog = false, foundFreshLog = false;
    bool foundForbidden = false, foundMavenReport = false;
    bool foundProjDeps = false, foundProjBuild = false, foundProjVenv = false, foundProjModel = false;
    bool foundWslPip = false, foundWslUnsafe = false, foundDockerReport = false;

    for (const auto& g : scanRes.groups) {
        for (const auto& it : g.items) {
            if (it.scope == DevScope::Windows) {
                if (it.tool == DevToolId::Pip && it.blockedByPolicy && !it.canClean) foundPipBlocked = true;
                if (it.tool == DevToolId::Uv && it.canClean) foundUv = true;
                if (EndsWithI(it.path, L"old.log") && it.canClean) foundOldLog = true;
                if (EndsWithI(it.path, L"fresh.log")) foundFreshLog = true;
                if (EndsWithI(it.path, L"history.jsonl") || EndsWithI(it.path, L"chat.json") || EndsWithI(it.path, L"credentials.toml")) {
                    foundForbidden = true;
                }
                if (it.tool == DevToolId::Maven && it.reportOnly && !it.canClean) foundMavenReport = true;
            } else if (it.scope == DevScope::Project) {
                if (it.kind == DevItemKind::ProjectDependencies && it.reportOnly && !it.canClean) foundProjDeps = true;
                if (it.kind == DevItemKind::BuildArtifacts && it.reportOnly && !it.canClean) foundProjBuild = true;
                if (it.kind == DevItemKind::VirtualEnv && it.reportOnly && !it.canClean) foundProjVenv = true;
                if (it.kind == DevItemKind::ModelData && it.reportOnly && !it.canClean) foundProjModel = true;
            } else if (it.scope == DevScope::Wsl) {
                if (it.tool == DevToolId::Pip && it.path == L"/home/dev/.cache/pip" && it.canClean) foundWslPip = true;
                if (it.path == L"/home/dev/.ssh" || it.path == L"/mnt/c/Windows/Temp" || it.path == L"/home/dev/.codex/history.jsonl") {
                    foundWslUnsafe = true;
                }
                if (it.tool == DevToolId::Docker && it.reportOnly && !it.canClean) foundDockerReport = true;
            }
        }
    }

    if (!foundPipBlocked || !foundUv || !foundOldLog || foundFreshLog || foundForbidden || !foundMavenReport) {
        return Fail("Windows scan classification/safety mismatch");
    }
    if (!foundProjDeps || !foundProjBuild || !foundProjVenv || !foundProjModel) {
        return Fail("Project report-only classification mismatch");
    }
    if (!foundWslPip || foundWslUnsafe || !foundDockerReport) {
        return Fail("WSL scan safety/report mismatch");
    }

    // 5. Bounded project scan test
    DevScanOptions limitOpts = scanOpts;
    limitOpts.scanWindows = false;
    limitOpts.scanWsl = false;
    limitOpts.projectMaxDirs = 1;
    DevScanResult limitRes = scanner.Scan(limitOpts, cancel);
    if (!limitRes.projectLimitHit) {
        return Fail("Project scan bound limit did not trigger");
    }

    // 6. Block uv cache AFTER scan to verify execution-time policy revalidation
    ProtectionEntry uvBlock;
    uvBlock.kind = ProtectKind::Directory;
    uvBlock.path = JoinPath(localApp, L"uv\\cache");
    uvBlock.enabled = true;
    policy.entries.push_back(uvBlock);

    // Select WSL pip item, verify unconfirmed clean skips it
    for (auto& g : scanRes.groups) {
        for (auto& it : g.items) {
            if (it.scope == DevScope::Wsl && it.path == L"/home/dev/.cache/pip") {
                it.selected = true;
            }
        }
    }

    std::vector<std::wstring> mockRecycled;
    ScopedRecycleExecutorOverride recycleOverride(
        [&](const std::vector<std::wstring>& paths,
            const std::atomic<bool>&,
            const std::function<void(size_t, HRESULT, bool)>& onVerified) -> HRESULT {
            for (size_t i = 0; i < paths.size(); ++i) {
                mockRecycled.push_back(paths[i]);
                onVerified(i, S_OK, true);
            }
            return S_OK;
        });

    DevCleanOptions unconfOpts;
    unconfOpts.confirmWslClean = false;
    unconfOpts.policy = &policy;
    unconfOpts.overrideUserProfile = profile;
    unconfOpts.overrideLocalAppData = localApp;
    unconfOpts.overrideRoamingAppData = roamingApp;
    unconfOpts.wslExecFn = mockWslExec;
    unconfOpts.historyRecordFn = [&](const std::wstring&, const std::wstring& target, const std::wstring&,
                                     uint64_t count, uint64_t freed, uint64_t, const std::wstring&, const std::wstring&) {
        recordedWslDistro = target;
        recordedWslCount = count;
        recordedWslFreed = freed;
    };

    DevCleanResult cleanUnconf = scanner.Clean(scanRes, unconfOpts, cancel);
    if (cleanUnconf.itemsSkippedPolicy == 0 || cleanUnconf.itemsSkippedUnconfirmed == 0 || wslExecCleanCalls != 0) {
        return Fail("Policy revalidation or WSL unconfirmed guard failed");
    }
    if (mockRecycled.empty()) {
        return Fail("Windows recycle executor was not invoked");
    }
    for (const auto& rp : mockRecycled) {
        if (rp.find(L"uv\\cache") != std::wstring::npos ||
            rp.find(L"pip\\Cache") != std::wstring::npos ||
            rp.find(L"fresh.log") != std::wstring::npos ||
            rp.find(L"history.jsonl") != std::wstring::npos ||
            rp.find(L"node_modules") != std::wstring::npos) {
            return Fail("Forbidden or blocked path reached Windows recycle executor");
        }
    }

    // 7. Tamper a WSL target path and verify exact-path rejection; run confirmed clean for valid WSL target
    for (auto& g : scanRes.groups) {
        for (auto& it : g.items) {
            if (it.scope == DevScope::Wsl && it.path == L"/home/dev/.cache/pip") {
                it.selected = true;
            }
            if (it.scope == DevScope::Wsl && it.path == L"/home/dev/.codex/logs/old.log") {
                it.path = L"/home/dev/.codex/history.jsonl"; // tampered!
                it.selected = true;
            }
        }
    }
    DevCleanOptions confOpts = unconfOpts;
    confOpts.confirmWslClean = true;
    DevCleanResult cleanConf = scanner.Clean(scanRes, confOpts, cancel);
    if (cleanConf.itemsWslCleaned != 1 || cleanConf.itemsSkippedUnsafe == 0 || wslExecCleanCalls != 1) {
        return Fail("WSL confirmed clean or tamper check failed");
    }
    if (wslCleanCmds.empty() ||
        wslCleanCmds[0].find("'/home/dev/.cache/pip'") == std::string::npos ||
        wslCleanCmds[0].find("readlink -f") == std::string::npos) {
        return Fail("WSL clean command missing safe quoting or symlink recheck");
    }
    if (recordedWslDistro != L"Ubuntu-Test" || recordedWslCount != 1 || recordedWslFreed != 8192) {
        return Fail("WSL history RecordOperation hook mismatch");
    }

    // 8. Cancellation check
    std::atomic<bool> preCancel{true};
    DevScanResult cancelScan = scanner.Scan(scanOpts, preCancel);
    if (!cancelScan.cancelled) {
        return Fail("Pre-cancelled Scan did not report cancelled");
    }
    DevCleanResult cancelClean = scanner.Clean(scanRes, confOpts, preCancel);
    if (!cancelClean.cancelled) {
        return Fail("Pre-cancelled Clean did not report cancelled");
    }

    return true;
}

