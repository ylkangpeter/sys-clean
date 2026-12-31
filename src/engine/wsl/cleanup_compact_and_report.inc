// ---------- WSL Internal Linux Garbage Cleaner ----------

std::vector<WslCleanItem> ScanWslGarbage(
    const std::wstring& distroName,
    uint64_t& outDockerReclaimable,
    const std::atomic<bool>& cancelFlag) {
    outDockerReclaimable = 0;
    uint64_t dockerReclaimable = 0;
    std::vector<WslCleanItem> items;

    const std::string script =
        "for home in /root /home/*; do "
        "  [ -d \"$home\" ] && [ ! -L \"$home\" ] || continue; "
        "  for base in \"$home/.vscode-server/bin\" \"$home/.vscode-server/cli/servers\" \"$home/.cursor-server/bin\" \"$home/.antigravity-server/bin\" \"$home/.cache/JetBrains/RemoteDev/dist\"; do "
        "    if [ -d \"$base\" ] && [ ! -L \"$base\" ]; then "
        "      ls -1dt \"$base\"/* 2>/dev/null | while IFS= read -r d; do "
        "        d=${d%/}; "
        "        [ -d \"$d\" ] && [ ! -L \"$d\" ] && printf '%s\\n' \"$d\"; "
        "      done | tail -n +2 | while IFS= read -r d; do "
        "        sz=$(du -sb \"$d\" 2>/dev/null | cut -f1); "
        "        [ \"${sz:-0}\" -gt 0 ] && printf 'IDE\\t%s\\t%s\\n' \"$sz\" \"$d\"; "
        "      done; "
        "    fi; "
        "  done; "
        "  for cache in \"$home/.cache/pip\" \"$home/.npm/_cacache\" \"$home/.cargo/registry/cache\" \"$home/.cache/go-build\" \"$home/.cache/uv\"; do "
        "    if [ -d \"$cache\" ] && [ ! -L \"$cache\" ]; then "
        "      sz=$(du -sb \"$cache\" 2>/dev/null | cut -f1); "
        "      [ \"${sz:-0}\" -gt 1048576 ] && printf 'DEV\\t%s\\t%s\\n' \"$sz\" \"$cache\"; "
        "    fi; "
        "  done; "
        "done; "
        "if [ -d /var/cache/apt/archives ]; then "
        "  sz=$(find /var/cache/apt/archives -maxdepth 1 -name '*.deb' -printf '%s\\n' 2>/dev/null | awk '{s+=$1} END{print s+0}'); "
        "  [ \"${sz:-0}\" -gt 0 ] && printf 'APT\\t%s\\t/var/cache/apt/archives\\n' \"$sz\"; "
        "fi; "
        "if [ -d /var/log/journal ]; then "
        "  sz=$(du -sb /var/log/journal 2>/dev/null | cut -f1); "
        "  [ \"${sz:-0}\" -gt 52428800 ] && printf 'JOURNAL\\t%s\\t/var/log/journal\\n' \"$((sz - 52428800))\"; "
        "fi; "
        "if [ -d /var/crash ]; then "
        "  sz=$(du -sb /var/crash 2>/dev/null | cut -f1); "
        "  [ \"${sz:-0}\" -gt 0 ] && printf 'LOG\\t%s\\t/var/crash\\n' \"$sz\"; "
        "fi; "
        "sz=$(find /tmp /var/tmp -maxdepth 3 -type f -mtime +1 -printf '%s\\n' 2>/dev/null | awk '{s+=$1} END{print s+0}'); "
        "[ \"${sz:-0}\" -gt 1048576 ] && printf 'TMP\\t%s\\t/tmp\\n' \"$sz\"; "
        "if command -v docker >/dev/null 2>&1; then "
        "  docker system df --format 'DOCKER\\t{{.Type}}\\t{{.Reclaimable}}' 2>/dev/null || true; "
        "fi";

    std::string out, err;
    if (!RunWslCommandUtf8(distroName, script, out, err, cancelFlag, 20000)) {
        return items;
    }

    for (const auto& line : SplitLines(out)) {
        size_t t1 = line.find('\t');
        if (t1 == std::string::npos) continue;
        size_t t2 = line.find('\t', t1 + 1);
        if (t2 == std::string::npos) continue;

        std::string kind = line.substr(0, t1);
        std::string col2 = line.substr(t1 + 1, t2 - t1 - 1);
        std::string col3 = line.substr(t2 + 1);

        if (kind == "IDE") {
            WslCleanItem it;
            it.ruleId = "wsl_old_ide";
            it.category = sysclean::i18n::Text(L"远程 IDE 旧版本残留");
            it.pathOrTarget = Utf8ToWide(col3);
            it.sizeBytes = ParseUint64(col2);
            it.kind = WslCleanKind::RemovePath;
            it.detail = sysclean::i18n::Text(L"非最新活跃版本服务端（保留最新构建）");
            it.selected = true;
            items.push_back(std::move(it));
        } else if (kind == "DEV") {
            WslCleanItem it;
            it.ruleId = "wsl_dev_cache";
            it.category = sysclean::i18n::Text(L"Linux 开发包缓存");
            it.pathOrTarget = Utf8ToWide(col3);
            it.sizeBytes = ParseUint64(col2);
            it.kind = WslCleanKind::RemovePath;
            it.detail = sysclean::i18n::Text(L"pip / npm / cargo / go / uv 下载与编译缓存");
            it.selected = false;
            items.push_back(std::move(it));
        } else if (kind == "APT") {
            WslCleanItem it;
            it.ruleId = "wsl_apt_cache";
            it.category = sysclean::i18n::Text(L"APT 包缓存");
            it.pathOrTarget = L"/var/cache/apt/archives";
            it.sizeBytes = ParseUint64(col2);
            it.kind = WslCleanKind::AptClean;
            it.detail = sysclean::i18n::Text(L"执行 apt-get clean 清理已下载 .deb 安装包");
            it.selected = true;
            items.push_back(std::move(it));
        } else if (kind == "JOURNAL") {
            WslCleanItem it;
            it.ruleId = "wsl_journal";
            it.category = sysclean::i18n::Text(L"Systemd 日志瘦身");
            it.pathOrTarget = L"/var/log/journal";
            it.sizeBytes = ParseUint64(col2);
            it.kind = WslCleanKind::JournalVacuum;
            it.detail = sysclean::i18n::Text(L"保留最近 50MB，清理历史 journald 日志");
            it.selected = true;
            items.push_back(std::move(it));
        } else if (kind == "LOG" || kind == "TMP") {
            WslCleanItem it;
            it.ruleId = (kind == "LOG") ? "wsl_crash" : "wsl_tmp";
            it.category = (kind == "LOG") ? sysclean::i18n::Text(L"Linux 崩溃转储") : sysclean::i18n::Text(L"Linux 临时文件 (/tmp)");
            it.pathOrTarget = Utf8ToWide(col3);
            it.sizeBytes = ParseUint64(col2);
            it.kind = WslCleanKind::RemovePath;
            it.detail = (kind == "LOG") ? sysclean::i18n::Text(L"/var/crash 崩溃报告") : sysclean::i18n::Text(L"超过 1 天的临时文件");
            it.selected = (kind == "LOG");
            items.push_back(std::move(it));
        } else if (kind == "DOCKER") {
            // Parse e.g. "2.34GB (45%)", "1.2TB (10%)", "512B (0%)"
            double val = std::atof(col3.c_str());
            if (col3.find("TB") != std::string::npos) dockerReclaimable += static_cast<uint64_t>(val * 1024.0 * 1024.0 * 1024.0 * 1024.0);
            else if (col3.find("GB") != std::string::npos) dockerReclaimable += static_cast<uint64_t>(val * 1024.0 * 1024.0 * 1024.0);
            else if (col3.find("MB") != std::string::npos) dockerReclaimable += static_cast<uint64_t>(val * 1024.0 * 1024.0);
            else if (col3.find("kB") != std::string::npos || col3.find("KB") != std::string::npos) dockerReclaimable += static_cast<uint64_t>(val * 1024.0);
            else if (col3.find('B') != std::string::npos) dockerReclaimable += static_cast<uint64_t>(val);
        }
    }

    if (dockerReclaimable > 1024 * 1024) {
        WslCleanItem it;
        it.ruleId = "wsl_docker";
        it.category = sysclean::i18n::Text(L"WSL Docker 可回收");
        it.pathOrTarget = L"docker system prune -f";
        it.sizeBytes = dockerReclaimable;
        it.kind = WslCleanKind::DockerPrune;
        it.detail = sysclean::i18n::Text(L"清理悬空镜像、停止容器与构建缓存");
        it.selected = false;
        items.push_back(std::move(it));
    }

    ProtectionPolicy policy;
    std::wstring policyErr;
    if(!policy.Load(policyErr))return {};
    outDockerReclaimable = dockerReclaimable;
    std::erase_if(items,[&](const WslCleanItem& it){
        return it.kind==WslCleanKind::RemovePath && (policy.Blocks(it.pathOrTarget,true,distroName)||
            (it.pathOrTarget==L"/tmp"&&policy.Blocks(L"/var/tmp",true,distroName)));
    });
    std::sort(items.begin(), items.end(), [](const WslCleanItem& a, const WslCleanItem& b) {
        return a.sizeBytes > b.sizeBytes;
    });
    return items;
}

uint64_t CleanWslGarbage(
    const std::wstring& distroName,
    std::vector<WslCleanItem>& items,
    const std::atomic<bool>& cancelFlag,
    std::wstring& outNotes) {
    outNotes.clear();
    ProtectionPolicy policy;
    if(!policy.Load(outNotes))return 0;
    size_t completed=0;
    uint64_t freed = 0;

    for (auto& it : items) {
        if (cancelFlag.load()) break;
        if (!it.selected || it.cleaned) continue;

        std::string cmd;
        if (it.kind == WslCleanKind::AptClean) {
            cmd = "apt-get clean";
        } else if (it.kind == WslCleanKind::JournalVacuum) {
            cmd = "journalctl --vacuum-size=50M";
        } else if (it.kind == WslCleanKind::DockerPrune) {
            cmd = "docker system prune -f";
        } else {
            if(policy.Blocks(it.pathOrTarget,true,distroName)||
               (it.pathOrTarget==L"/tmp"&&policy.Blocks(L"/var/tmp",true,distroName))){
                outNotes+=sysclean::i18n::Text(L"白名单已保护 ")+it.pathOrTarget+L" ";
                continue;
            }
            std::string p = WideToUtf8(it.pathOrTarget);
            while (p.size() > 1 && p.back() == '/') p.pop_back();
            if (!IsAllowedWslCleanPath(p)) {
                continue; // Safety guard!
            }
            if (p == "/tmp") {
                cmd = "[ ! -L /var ] || exit 1; "
                      "find /tmp /var/tmp -maxdepth 3 -type f -mtime +1 -delete";
            } else {
                // Pin the verified parent as cwd. Never resolve the ancestor chain again during removal.
                cmd = "target=" + EscapeShSingleQuotes(p) + "; "
                      "cur=''; IFS='/'; set -f; "
                      "for seg in ${target#/}; do "
                      "  case \"$seg\" in ''|.|..) exit 1 ;; esac; "
                      "  cur=\"$cur/$seg\"; "
                      "  [ ! -L \"$cur\" ] || exit 1; "
                      "done; unset IFS; "
                      "[ -d \"$target\" ] || exit 1; ";
                if (p == "/var/crash") {
                    cmd += "cd -P \"$target\" || exit 1; "
                           "[ \"$PWD\" = \"$target\" ] || exit 1; "
                           "find . -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +";
                } else {
                    cmd += "parent=${target%/*}; leaf=${target##*/}; "
                           "cd -P \"$parent\" || exit 1; "
                           "[ \"$PWD\" = \"$parent\" ] || exit 1; "
                           "[ ! -L \"./$leaf\" ] || exit 1; "
                           "[ -d \"./$leaf\" ] || exit 1; "
                           "rm -rf -- \"./$leaf\"";
                }
            }
        }

        std::string out, err;
        if (RunWslCommandUtf8(distroName, cmd, out, err, cancelFlag, 60000)) {
            ++completed;freed += it.sizeBytes;
            it.cleaned = true;
            it.selected = false;
        }
    }
    for(const auto& it:items)if(it.selected&&!it.cleaned)outNotes+=sysclean::i18n::Text(L"未处理 ")+it.pathOrTarget+L" ";
    RecordOperation(L"WSL 清理",distroName,cancelFlag?L"取消":(outNotes.empty()?L"完成":L"部分完成"),completed,freed,0,outNotes);
    return freed;
}

// ---------- Native VirtDisk.dll .vhdx Compaction (GUI-only) ----------

WslCompactResult CompactWslVhdx(
    const WslDistroInfo& distro,
    const std::atomic<bool>& cancelFlag,
    std::function<void(const std::wstring& status)> onStatus) {
    WslCompactResult res;
    if (distro.version != 2) {
        res.message = sysclean::i18n::Text(L"仅 WSL2 虚拟磁盘支持 VHDX 压缩");
        return res;
    }
    if (distro.vhdxPath.empty() || !PathExistsRaw(distro.vhdxPath)) {
        res.message = sysclean::i18n::Text(L"未找到虚拟磁盘文件: ") + distro.vhdxPath;
        return res;
    }
    DWORD vhdxAttrs = GetFileAttributesW(ToLongPath(distro.vhdxPath).c_str());
    if (vhdxAttrs == INVALID_FILE_ATTRIBUTES || (vhdxAttrs & FILE_ATTRIBUTE_DIRECTORY) || IsReparsePoint(vhdxAttrs)) {
        res.message = sysclean::i18n::Text(L"虚拟磁盘路径不可压缩或包含重解析点: ") + distro.vhdxPath;
        return res;
    }

    WIN32_FILE_ATTRIBUTE_DATA fadBefore = {};
    if (GetFileAttributesExW(ToLongPath(distro.vhdxPath).c_str(), GetFileExInfoStandard, &fadBefore)) {
        res.beforeBytes = CombineFileSize(fadBefore.nFileSizeHigh, fadBefore.nFileSizeLow);
    }

    if (onStatus) onStatus(sysclean::i18n::Text(L"正在执行 Linux fstrim 回收空闲块..."));
    std::string out, err;
    RunWslCommandUtf8(distro.name, "sync; fstrim / 2>/dev/null || true", out, err, cancelFlag, 30000);
    if (cancelFlag.load()) { res.message = sysclean::i18n::Text(L"操作已取消"); return res; }

    if (onStatus) onStatus(sysclean::i18n::Text(L"正在安全关闭 WSL 虚拟机以释放 ext4.vhdx..."));
    std::wstring wslExe = ResolveSystemBinaryPath(L"wsl.exe");
    if (wslExe.empty() || !RunProcessCaptureUtf8(wslExe, L"\"" + wslExe + L"\" --shutdown", out, err, cancelFlag, 20000)) {
        if (cancelFlag.load()) { res.message = sysclean::i18n::Text(L"操作已取消"); return res; }
        res.message = sysclean::i18n::Text(L"关闭 WSL 虚拟机失败，已中止压缩以防虚拟磁盘损坏");
        return res;
    }
    for (int i = 0; i < 18; ++i) {
        if (cancelFlag.load()) { res.message = sysclean::i18n::Text(L"操作已取消"); return res; }
        Sleep(100);
    }

    if (onStatus) onStatus(sysclean::i18n::Text(L"正在调用原生 VirtDisk.dll CompactVirtualDisk 物理压缩..."));
    VIRTUAL_STORAGE_TYPE vst = {VIRTUAL_STORAGE_TYPE_DEVICE_VHDX, kVendorMicrosoft};
    OPEN_VIRTUAL_DISK_PARAMETERS openParams = {};
    openParams.Version = OPEN_VIRTUAL_DISK_VERSION_1;
    openParams.Version1.RWDepth = 1; // OPEN_VIRTUAL_DISK_RW_DEPTH_DEFAULT

    HANDLE hVhd = INVALID_HANDLE_VALUE;
    std::wstring vhdxOpenPath = ToLongPath(distro.vhdxPath);
    DWORD rc = OpenVirtualDisk(&vst, vhdxOpenPath.c_str(), VIRTUAL_DISK_ACCESS_METAOPS,
                               OPEN_VIRTUAL_DISK_FLAG_NONE, &openParams, &hVhd);
    if (rc != ERROR_SUCCESS || hVhd == INVALID_HANDLE_VALUE) {
        res.message = sysclean::i18n::Text(L"打开 ext4.vhdx 失败（请确认已关闭所有 WSL 终端），错误码 ") + std::to_wstring(rc);
        return res;
    }

    rc = CompactVirtualDisk(hVhd, COMPACT_VIRTUAL_DISK_FLAG_NONE, nullptr, nullptr);
    CloseHandle(hVhd);

    if (rc != ERROR_SUCCESS) {
        res.message = sysclean::i18n::Text(L"CompactVirtualDisk 压缩失败，错误码 ") + std::to_wstring(rc);
        return res;
    }

    WIN32_FILE_ATTRIBUTE_DATA fadAfter = {};
    if (GetFileAttributesExW(ToLongPath(distro.vhdxPath).c_str(), GetFileExInfoStandard, &fadAfter)) {
        res.afterBytes = CombineFileSize(fadAfter.nFileSizeHigh, fadAfter.nFileSizeLow);
    }
    res.reclaimedBytes = res.beforeBytes > res.afterBytes ? (res.beforeBytes - res.afterBytes) : 0;
    res.success = true;
    res.message = sysclean::i18n::Text(L"压缩完成：") + FormatBytes(res.beforeBytes) + L" → " + FormatBytes(res.afterBytes) +
                  sysclean::i18n::Text(L"（实省 ") + FormatBytes(res.reclaimedBytes) + L"）";
    return res;
}

// ---------- WSL Space Snapshot (du -B1 -x --max-depth=6 / + large files) ----------

SpaceSnapshot CaptureWslSpaceSnapshot(
    const std::wstring& distroName,
    const SnapshotOptions& opts,
    std::atomic<bool>& cancelFlag,
    SpaceProgressCallback onProgress) {
    SpaceSnapshot snap;
    snap.rootPath = L"WSL://" + distroName + L"/";
    snap.timestampUnix = NowUnixSeconds();
    snap.largeFileThresholdBytes = opts.largeFileThresholdBytes;

    if (onProgress) {
        onProgress({0, 0, 0, sysclean::i18n::Text(L"正在扫描 WSL (") + distroName + sysclean::i18n::Text(L") 根分区...")});
    }

    const uint64_t mb = std::max<uint64_t>(1, opts.largeFileThresholdBytes / (1024 * 1024));
    const std::string script =
        "du -B1 -x --max-depth=6 / 2>/dev/null; "
        "echo '===LARGE==='; "
        "find / -xdev -maxdepth 7 -type f -size +" + std::to_string(mb) + "M -printf '%s\\t%p\\n' 2>/dev/null";

    std::string out, err;
    if (!RunWslCommandUtf8(distroName, script, out, err, cancelFlag, 45000) && out.empty()) {
        SnapNode root;
        std::string rn = WideToUtf8(snap.rootPath);
        root.nameOffset = 0;
        root.nameLen = static_cast<uint32_t>(rn.size());
        snap.stringPool = rn;
        snap.nodes.push_back(root);
        return snap;
    }

    auto appendStr = [&](const std::string& s) -> uint32_t {
        uint32_t off = static_cast<uint32_t>(snap.stringPool.size());
        snap.stringPool.append(s);
        return off;
    };

    // Root node 0
    std::string rootName = WideToUtf8(snap.rootPath);
    SnapNode rootNode;
    rootNode.nameOffset = appendStr(rootName);
    rootNode.nameLen = static_cast<uint32_t>(rootName.size());
    snap.nodes.push_back(rootNode);

    std::unordered_map<std::string, uint32_t> pathToIdx;
    pathToIdx["/"] = 0;

    std::function<uint32_t(const std::string&)> ensureDir = [&](const std::string& linuxPath) -> uint32_t {
        auto it = pathToIdx.find(linuxPath);
        if (it != pathToIdx.end()) return it->second;
        if (linuxPath.empty() || linuxPath == "/") return 0;

        std::string p = linuxPath;
        while (p.size() > 1 && p.back() == '/') p.pop_back();
        auto it2 = pathToIdx.find(p);
        if (it2 != pathToIdx.end()) return it2->second;

        size_t slash = p.rfind('/');
        std::string parentPath = (slash == 0 || slash == std::string::npos) ? "/" : p.substr(0, slash);
        std::string leaf = (slash == std::string::npos) ? p : p.substr(slash + 1);

        uint32_t parentIdx = ensureDir(parentPath);
        SnapNode n;
        n.nameOffset = appendStr(leaf);
        n.nameLen = static_cast<uint32_t>(leaf.size());
        n.parentIdx = parentIdx;
        uint32_t idx = static_cast<uint32_t>(snap.nodes.size());
        snap.nodes.push_back(n);

        // Link as child of parent
        uint32_t head = snap.nodes[parentIdx].firstChildIdx;
        snap.nodes[idx].nextSiblingIdx = head;
        snap.nodes[parentIdx].firstChildIdx = idx;

        pathToIdx[p] = idx;
        return idx;
    };

    // Collect raw du bytes and large files
    std::unordered_map<uint32_t, uint64_t> duReported;
    bool inLarge = false;
    uint64_t dirCount = 0;
    uint64_t largeCount = 0;

    for (const auto& line : SplitLines(out)) {
        if (line == "===LARGE===") { inLarge = true; continue; }
        size_t tab = line.find('\t');
        if (tab == std::string::npos) continue;
        uint64_t sz = ParseUint64(line.substr(0, tab));
        std::string lpath = line.substr(tab + 1);
        if (lpath.empty() || lpath[0] != '/') continue;

        if (!inLarge) {
            uint32_t idx = ensureDir(lpath);
            duReported[idx] = sz;
            ++dirCount;
        } else {
            size_t slash = lpath.rfind('/');
            std::string parentPath = (slash == 0 || slash == std::string::npos) ? "/" : lpath.substr(0, slash);
            std::string leaf = (slash == std::string::npos) ? lpath : lpath.substr(slash + 1);
            uint32_t parentIdx = ensureDir(parentPath);
            SnapNode fn;
            fn.nameOffset = appendStr(leaf);
            fn.nameLen = static_cast<uint32_t>(leaf.size());
            fn.parentIdx = parentIdx;
            fn.flags = 1u;
            fn.totalBytes = sz;
            fn.totalFiles = 1u;
            uint32_t fidx = static_cast<uint32_t>(snap.nodes.size());
            snap.nodes.push_back(fn);
            snap.nodes[fidx].nextSiblingIdx = snap.nodes[parentIdx].firstChildIdx;
            snap.nodes[parentIdx].firstChildIdx = fidx;
            ++largeCount;
        }
    }

    // Bottom-up reconciliation so smallFilesBytes = max(0, duReported - sumChildren)
    for (size_t idx = snap.nodes.size(); idx-- > 0;) {
        if (snap.nodes[idx].IsFile()) continue;
        uint64_t childSum = 0;
        uint32_t childFiles = 0;
        for (uint32_t c = snap.nodes[idx].firstChildIdx; c != kInvalidNode; c = snap.nodes[c].nextSiblingIdx) {
            childSum += snap.nodes[c].totalBytes;
            childFiles += snap.nodes[c].totalFiles;
        }
        uint64_t duVal = 0;
        auto it = duReported.find(static_cast<uint32_t>(idx));
        if (it != duReported.end()) duVal = it->second;
        if (duVal > childSum) {
            snap.nodes[idx].smallFilesBytes = duVal - childSum;
            snap.nodes[idx].totalBytes = duVal;
        } else {
            snap.nodes[idx].smallFilesBytes = 0;
            snap.nodes[idx].totalBytes = childSum;
        }
        snap.nodes[idx].totalFiles = childFiles + (snap.nodes[idx].smallFilesBytes > 0 ? 1u : 0u);
    }

    if (onProgress) {
        onProgress({dirCount, largeCount, snap.nodes[0].totalBytes, sysclean::i18n::Text(L"WSL 快照扫描完成")});
    }
    return snap;
}

WslInfoReport GatherWslInfoReport(const std::wstring& preferredDistro, std::atomic<bool>& cancelFlag) {
    WslInfoReport rep;
    rep.distros = ListWslDistros(true);
    rep.globalConfig = LoadGlobalWslConfig();

    std::wstring target = preferredDistro;
    if (target.empty() && !rep.distros.empty()) {
        target = rep.distros[0].name;
    }
    auto match = std::find_if(rep.distros.begin(), rep.distros.end(), [&](const auto& distro) {
        return EqualsI(distro.name, target);
    });
    if (match != rep.distros.end() && IsSafeWslDistroName(match->name)) {
        target = match->name;
        rep.scannedDistro = target;
        rep.distroConf = LoadDistroWslConf(target, cancelFlag);
        rep.services = ListWslStartupServices(target, rep.extraBootEntries, cancelFlag);
        rep.cleanItems = ScanWslGarbage(target, rep.dockerReclaimableBytes, cancelFlag);
    }
    return rep;
}

std::string WslInfoReportToJson(const WslInfoReport& report) {
    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"scannedDistro\": \"" << JsonEscape(WideToUtf8(report.scannedDistro)) << "\",\n";
    oss << "  \"distros\": [\n";
    for (size_t i = 0; i < report.distros.size(); ++i) {
        const auto& d = report.distros[i];
        oss << "    { \"name\": \"" << JsonEscape(WideToUtf8(d.name))
            << "\", \"version\": " << d.version
            << ", \"isRunning\": " << (d.isRunning ? "true" : "false")
            << ", \"vhdxPath\": \"" << JsonEscape(WideToUtf8(d.vhdxPath))
            << "\", \"vhdxBytes\": " << d.vhdxBytes
            << ", \"linuxUsedBytes\": " << d.linuxUsedBytes
            << ", \"reclaimableVhdxBytes\": " << d.reclaimableVhdxBytes << " }"
            << (i + 1 < report.distros.size() ? "," : "") << "\n";
    }
    oss << "  ],\n";
    oss << "  \"wslConfigPath\": \"" << JsonEscape(WideToUtf8(report.globalConfig.filePath)) << "\",\n";
    oss << "  \"systemdEnabled\": " << (report.distroConf.bootSystemd ? "true" : "false") << ",\n";
    oss << "  \"appendWindowsPath\": " << (report.distroConf.appendWindowsPath ? "true" : "false") << ",\n";
    oss << "  \"serviceCount\": " << report.services.size() << ",\n";
    size_t customCnt = 0;
    for (const auto& s : report.services) if (s.isUserCustom) ++customCnt;
    oss << "  \"customServiceCount\": " << customCnt << ",\n";
    oss << "  \"systemDefaultServiceCount\": " << (report.services.size() - customCnt) << ",\n";
    oss << "  \"extraBootCount\": " << report.extraBootEntries.size() << ",\n";
    oss << "  \"customServices\": [\n";
    bool firstCustom = true;
    for (const auto& s : report.services) {
        if (!s.isUserCustom) continue;
        if (!firstCustom) oss << ",\n";
        firstCustom = false;
        oss << "    { \"unitName\": \"" << JsonEscape(WideToUtf8(s.unitName))
            << "\", \"scope\": \"" << (s.scope == WslUnitScope::User ? "user" : "system")
            << "\", \"isUserCustom\": true"
            << ", \"linuxUser\": \"" << JsonEscape(WideToUtf8(s.linuxUser))
            << "\", \"enableState\": \"" << JsonEscape(WideToUtf8(s.enableState))
            << "\", \"isEnabled\": " << (s.isEnabled ? "true" : "false")
            << ", \"isRunning\": " << (s.isRunning ? "true" : "false")
            << ", \"unitFilePath\": \"" << JsonEscape(WideToUtf8(s.unitFilePath))
            << "\", \"description\": \"" << JsonEscape(WideToUtf8(s.description))
            << "\", \"execStart\": \"" << JsonEscape(WideToUtf8(s.execStart)) << "\" }";
    }
    oss << "\n  ],\n";
    oss << "  \"cleanItemCount\": " << report.cleanItems.size() << ",\n";
    uint64_t cleanSum = 0;
    for (const auto& c : report.cleanItems) cleanSum += c.sizeBytes;
    oss << "  \"cleanableBytes\": " << cleanSum << "\n";
    oss << "}\n";
    return oss.str();
}

