// ---------- WSL Startup Services (systemd) ----------

std::wstring ExtractSystemdExecStartArgv(const std::wstring& rawExecStart) {
    std::wstring trimmed = Trim(rawExecStart);
    if (trimmed.empty()) return L"";
    const std::wstring marker = L"argv[]=";
    size_t pos = trimmed.find(marker);
    if (pos != std::wstring::npos) {
        size_t start = pos + marker.size();
        size_t end = trimmed.find(L" ; ignore_errors=", start);
        if (end == std::wstring::npos) end = trimmed.find(L" ; ", start);
        std::wstring argv = (end == std::wstring::npos) ? trimmed.substr(start) : trimmed.substr(start, end - start);
        return Trim(argv);
    }
    return trimmed;
}

std::vector<WslServiceInfo> ListWslStartupServices(
    const std::wstring& distroName,
    std::vector<std::wstring>& outExtraBoot,
    const std::atomic<bool>& cancelFlag) {
    std::vector<WslServiceInfo> list;
    outExtraBoot.clear();

    const std::string script =
        "echo '===SYS_CUSTOM_FILES==='; "
        "for d in /etc/systemd/system /usr/local/lib/systemd/system; do "
        "  [ -d \"$d\" ] || continue; "
        "  for f in \"$d\"/*.service \"$d\"/*.timer; do "
        "    [ -f \"$f\" ] && [ ! -L \"$f\" ] && printf '%s\\n' \"$(basename \"$f\")\"; "
        "  done; "
        "done; "
        "echo '===SYS_UNIT_FILES==='; "
        "systemctl list-unit-files --type=service,timer --no-pager --no-legend </dev/null 2>/dev/null || true; "
        "echo '===SYS_UNITS_STATE==='; "
        "systemctl list-units --type=service,timer --all --no-pager --no-legend </dev/null 2>/dev/null || true; "
        "echo '===SYS_PROPS==='; "
        "tmp_sys=$(mktemp 2>/dev/null || true); "
        "if [ -n \"$tmp_sys\" ]; then "
        "  : > \"$tmp_sys\"; "
        "  for d in /etc/systemd/system /usr/local/lib/systemd/system; do "
        "    [ -d \"$d\" ] || continue; "
        "    for f in \"$d\"/*.service \"$d\"/*.timer; do "
        "      [ -f \"$f\" ] && [ ! -L \"$f\" ] && basename \"$f\" >> \"$tmp_sys\"; "
        "    done; "
        "  done; "
        "  systemctl list-unit-files --type=service,timer --no-pager --no-legend </dev/null 2>/dev/null | "
        "    awk '$2==\"enabled\" || $2==\"disabled\" || $2==\"enabled-runtime\" {if ($1 !~ /@/) print $1}' >> \"$tmp_sys\"; "
        "  grep -E '^[A-Za-z0-9._:@-]+$' \"$tmp_sys\" | grep -v '^-' | sort -u | tr '\\n' '\\0' | "
        "    xargs -0 -r -n 30 systemctl show -p Id,FragmentPath,Description,ExecStart,ActiveState,SubState --no-pager -- 2>/dev/null || true; "
        "  rm -f \"$tmp_sys\"; "
        "fi; "
        "echo '===USER_UNITS==='; "
        "awk -F: '$3>=1000 && $3<65534 {print $1\"\\t\"$3\"\\t\"$6}' /etc/passwd | while IFS=\"$(printf '\\t')\" read -r u uid home; do "
        "  [ -n \"$u\" ] && [ -d \"$home\" ] || continue; "
        "  printf '%s' \"$u\" | grep -Eq '^[A-Za-z0-9._-]+$' || continue; "
        "  printf 'USER_CTX\\t%s\\t%s\\t%s\\n' \"$u\" \"$uid\" \"$home\"; "
        "  udir=\"$home/.config/systemd/user\"; "
        "  tmp_u=$(mktemp 2>/dev/null || true); "
        "  [ -n \"$tmp_u\" ] || continue; "
        "  : > \"$tmp_u\"; "
        "  if [ -d \"$udir\" ] && [ ! -L \"$udir\" ]; then "
        "    for f in \"$udir\"/*.service \"$udir\"/*.timer; do "
        "      [ -f \"$f\" ] && [ ! -L \"$f\" ] || continue; "
        "      bn=$(basename \"$f\"); "
        "      printf '%s' \"$bn\" | grep -Eq '^[A-Za-z0-9._:@-]+$' || continue; "
        "      case \"$bn\" in -*) continue ;; esac; "
        "      printf 'USER_CUSTOM\\t%s\\n' \"$bn\"; "
        "      printf '%s\\n' \"$bn\" >> \"$tmp_u\"; "
        "    done; "
        "  fi; "
        "  if [ -S \"/run/user/$uid/bus\" ]; then "
        "    tmp_uf=$(mktemp 2>/dev/null || true); "
        "    if [ -n \"$tmp_uf\" ]; then "
        "      su -s /bin/sh \"$u\" -c \"XDG_RUNTIME_DIR=/run/user/$uid DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$uid/bus systemctl --user list-unit-files --type=service,timer --no-pager --no-legend\" </dev/null 2>/dev/null > \"$tmp_uf\" || true; "
        "      sed 's/^/USER_FILE\\t/' \"$tmp_uf\"; "
        "      awk '$2==\"enabled\" || $2==\"disabled\" || $2==\"enabled-runtime\" {if ($1 !~ /@/ && $1 !~ /^app-/) print $1}' \"$tmp_uf\" >> \"$tmp_u\"; "
        "      rm -f \"$tmp_uf\"; "
        "    fi; "
        "    if grep -Eq '^[A-Za-z0-9._:@-]+$' \"$tmp_u\"; then "
        "      echo '===USER_PROPS_BEGIN==='; "
        "      grep -E '^[A-Za-z0-9._:@-]+$' \"$tmp_u\" | grep -v '^-' | sort -u | tr '\\n' '\\0' | "
        "        su -s /bin/sh \"$u\" -c \"XDG_RUNTIME_DIR=/run/user/$uid DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$uid/bus xargs -0 -r -n 30 systemctl --user show -p Id,UnitFileState,ActiveState,SubState,FragmentPath,Description,ExecStart --no-pager --\" 2>/dev/null || true; "
        "      echo '===USER_PROPS_END==='; "
        "    fi; "
        "  elif [ -d \"$udir\" ]; then "
        "    echo '===USER_PROPS_BEGIN==='; "
        "    for f in \"$udir\"/*.service \"$udir\"/*.timer; do "
        "      [ -f \"$f\" ] && [ ! -L \"$f\" ] || continue; "
        "      bn=$(basename \"$f\"); "
        "      st='disabled'; "
        "      ls \"$udir\"/*.wants/\"$bn\" >/dev/null 2>&1 && st='enabled'; "
        "      desc=$(grep -m1 '^Description=' \"$f\" 2>/dev/null | cut -d= -f2-); "
        "      execs=$(grep -m1 '^ExecStart=' \"$f\" 2>/dev/null | cut -d= -f2-); "
        "      printf 'Id=%s\\nUnitFileState=%s\\nActiveState=inactive\\nSubState=dead\\nFragmentPath=%s\\nDescription=%s\\nExecStart=%s\\n\\n' \"$bn\" \"$st\" \"$f\" \"$desc\" \"$execs\"; "
        "    done; "
        "    echo '===USER_PROPS_END==='; "
        "  fi; "
        "  rm -f \"$tmp_u\"; "
        "done; "
        "echo '===BLAME==='; "
        "systemd-analyze blame --no-pager </dev/null 2>/dev/null || true; "
        "echo '===BOOT==='; "
        "grep -v '^#' /etc/rc.local 2>/dev/null | sed '/^$/d' || true; "
        "crontab -l 2>/dev/null | grep -v '^#' | sed '/^$/d' | sed 's/^/[cron:root] /' || true; "
        "awk -F: '$3>=1000 && $3<65534 {print $1}' /etc/passwd | while read -r u; do "
        "  crontab -u \"$u\" -l 2>/dev/null | grep -v '^#' | sed '/^$/d' | sed \"s/^/[cron:$u] /\" || true; "
        "done";

    std::string out, err;
    if (!RunWslCommandUtf8(distroName, script, out, err, cancelFlag, 22000)) {
        return list;
    }

    auto trimCr = [](std::string s) {
        while (!s.empty() && (s.back() == '\r' || s.back() == '\n')) s.pop_back();
        return s;
    };

    auto applyPropBlock = [](WslServiceInfo& info, const std::unordered_map<std::string, std::string>& props) {
        auto get = [&](const char* k) -> std::string {
            auto it = props.find(k);
            return it != props.end() ? it->second : "";
        };
        std::string ufs = get("UnitFileState");
        if (!ufs.empty() && info.enableState.empty()) {
            info.enableState = Utf8ToWide(ufs);
            info.isEnabled = (ufs == "enabled" || ufs == "enabled-runtime");
        }
        std::string fp = get("FragmentPath");
        if (!fp.empty()) info.unitFilePath = Utf8ToWide(fp);
        std::string desc = get("Description");
        if (!desc.empty()) info.description = Utf8ToWide(desc);
        std::string ex = get("ExecStart");
        if (!ex.empty()) info.execStart = ExtractSystemdExecStartArgv(Utf8ToWide(ex));
        std::string act = get("ActiveState");
        std::string sub = get("SubState");
        if (!act.empty()) {
            info.activeSubState = Utf8ToWide(sub.empty() ? act : (act + " (" + sub + ")"));
            info.isRunning = (act == "active" && (sub == "running" || sub == "waiting"));
        }
    };

    enum class Sec { None, SysCustom, SysFiles, SysState, SysProps, UserUnits, UserProps, Blame, Boot };
    Sec sec = Sec::None;

    std::unordered_set<std::wstring> sysCustomFiles;
    std::unordered_map<std::wstring, WslServiceInfo> sysMap;
    std::unordered_map<std::wstring, std::unordered_map<std::wstring, WslServiceInfo>> userMaps; // user -> unit -> info
    std::unordered_map<std::wstring, std::unordered_set<std::wstring>> userCustomFiles;

    std::wstring curUser;
    uint32_t curUid = 0;
    std::unordered_map<std::string, std::string> curProps;

    auto flushSysProps = [&]() {
        auto itId = curProps.find("Id");
        if (itId != curProps.end() && !itId->second.empty()) {
            std::wstring wUnit = Utf8ToWide(itId->second);
            auto it = sysMap.find(wUnit);
            if (it == sysMap.end() && sysCustomFiles.count(wUnit) > 0) {
                WslServiceInfo info;
                info.unitName = wUnit;
                info.scope = WslUnitScope::System;
                info.isUserCustom = true;
                info.enableState = L"static";
                sysMap[wUnit] = std::move(info);
                it = sysMap.find(wUnit);
            }
            if (it != sysMap.end()) {
                applyPropBlock(it->second, curProps);
            }
        }
        curProps.clear();
    };

    auto flushUserProps = [&]() {
        auto itId = curProps.find("Id");
        if (!curUser.empty() && itId != curProps.end() && !itId->second.empty()) {
            std::wstring wUnit = Utf8ToWide(itId->second);
            auto& uMap = userMaps[curUser];
            auto it = uMap.find(wUnit);
            if (it == uMap.end()) {
                WslServiceInfo info;
                info.unitName = wUnit;
                info.scope = WslUnitScope::User;
                info.linuxUser = curUser;
                info.linuxUid = curUid;
                uMap[wUnit] = std::move(info);
                it = uMap.find(wUnit);
            }
            it->second.linuxUser = curUser;
            it->second.linuxUid = curUid;
            it->second.scope = WslUnitScope::User;
            applyPropBlock(it->second, curProps);
        }
        curProps.clear();
    };

    for (const auto& rLine : SplitLines(out)) {
        std::string rawLine = trimCr(rLine);
        if (rawLine == "===SYS_CUSTOM_FILES===") { sec = Sec::SysCustom; continue; }
        if (rawLine == "===SYS_UNIT_FILES===") { sec = Sec::SysFiles; continue; }
        if (rawLine == "===SYS_UNITS_STATE===") { sec = Sec::SysState; continue; }
        if (rawLine == "===SYS_PROPS===") { curProps.clear(); sec = Sec::SysProps; continue; }
        if (rawLine == "===USER_UNITS===") {
            if (sec == Sec::SysProps) flushSysProps();
            sec = Sec::UserUnits;
            continue;
        }
        if (rawLine == "===USER_PROPS_BEGIN===") { curProps.clear(); sec = Sec::UserProps; continue; }
        if (rawLine == "===USER_PROPS_END===") {
            if (sec == Sec::UserProps) flushUserProps();
            sec = Sec::UserUnits;
            continue;
        }
        if (rawLine == "===BLAME===") {
            if (sec == Sec::UserProps) flushUserProps();
            sec = Sec::Blame;
            continue;
        }
        if (rawLine == "===BOOT===") { sec = Sec::Boot; continue; }

        if (sec == Sec::SysProps) {
            if (rawLine.empty()) { flushSysProps(); continue; }
            size_t eq = rawLine.find('=');
            if (eq != std::string::npos) curProps[rawLine.substr(0, eq)] = rawLine.substr(eq + 1);
            continue;
        }
        if (sec == Sec::UserProps) {
            if (rawLine.empty()) { flushUserProps(); continue; }
            size_t eq = rawLine.find('=');
            if (eq != std::string::npos) curProps[rawLine.substr(0, eq)] = rawLine.substr(eq + 1);
            continue;
        }
        if (rawLine.empty()) continue;

        if (sec == Sec::SysCustom) {
            sysCustomFiles.insert(Utf8ToWide(rawLine));
        } else if (sec == Sec::SysFiles) {
            std::istringstream iss(rawLine);
            std::string unit, state;
            if (!(iss >> unit >> state)) continue;
            std::wstring wUnit = Utf8ToWide(unit);
            bool isCustomFile = (sysCustomFiles.count(wUnit) > 0);
            if (!isCustomFile && unit.find('@') != std::string::npos) continue;
            bool keepState = (state == "enabled" || state == "disabled" || state == "enabled-runtime") ||
                             (state == "static" && isCustomFile);
            if (!keepState) continue;
            WslServiceInfo info;
            info.unitName = wUnit;
            info.enableState = Utf8ToWide(state);
            info.isEnabled = (state == "enabled" || state == "enabled-runtime");
            info.scope = WslUnitScope::System;
            info.isUserCustom = isCustomFile;
            info.recommendedDisable = !isCustomFile && IsRecommendedDisableService(wUnit);
            sysMap[wUnit] = std::move(info);
        } else if (sec == Sec::SysState) {
            std::istringstream iss(rawLine);
            std::string unit, load, active, sub;
            if (!(iss >> unit >> load >> active >> sub)) continue;
            if (unit == "●" || unit == "*") {
                unit = load; load = active; active = sub;
                if (!(iss >> sub)) sub.clear();
            }
            std::wstring wUnit = Utf8ToWide(unit);
            auto it = sysMap.find(wUnit);
            if (it != sysMap.end()) {
                it->second.activeSubState = Utf8ToWide(sub.empty() ? active : (active + " (" + sub + ")"));
                it->second.isRunning = (active == "active" && (sub == "running" || sub == "waiting"));
            }
        } else if (sec == Sec::UserUnits) {
            if (rawLine.rfind("USER_CTX\t", 0) == 0) {
                std::istringstream iss(rawLine.substr(9));
                std::string u, uidStr, home;
                std::getline(iss, u, '\t');
                std::getline(iss, uidStr, '\t');
                std::getline(iss, home, '\t');
                curUser = Utf8ToWide(u);
                curUid = static_cast<uint32_t>(std::strtoul(uidStr.c_str(), nullptr, 10));
            } else if (rawLine.rfind("USER_CUSTOM\t", 0) == 0 && !curUser.empty()) {
                userCustomFiles[curUser].insert(Utf8ToWide(rawLine.substr(12)));
            } else if (rawLine.rfind("USER_FILE\t", 0) == 0 && !curUser.empty()) {
                std::istringstream iss(rawLine.substr(10));
                std::string unit, state;
                if (!(iss >> unit >> state)) continue;
                if (unit.rfind("app-", 0) == 0 && unit.find("@autostart") != std::string::npos) continue;
                std::wstring wUnit = Utf8ToWide(unit);
                bool isCustomFile = (userCustomFiles[curUser].count(wUnit) > 0);
                if (!isCustomFile && unit.find('@') != std::string::npos) continue;
                bool keepState = (state == "enabled" || state == "disabled" || state == "enabled-runtime") ||
                                 (state == "static" && isCustomFile);
                if (!keepState) continue;
                WslServiceInfo info;
                info.unitName = wUnit;
                info.enableState = Utf8ToWide(state);
                info.isEnabled = (state == "enabled" || state == "enabled-runtime");
                info.scope = WslUnitScope::User;
                info.isUserCustom = isCustomFile;
                info.linuxUser = curUser;
                info.linuxUid = curUid;
                userMaps[curUser][wUnit] = std::move(info);
            }
        } else if (sec == Sec::Blame) {
            size_t sp = rawLine.rfind(' ');
            if (sp == std::string::npos || sp + 1 >= rawLine.size()) continue;
            std::string unit = rawLine.substr(sp + 1);
            std::string durStr = rawLine.substr(0, sp);
            auto it = sysMap.find(Utf8ToWide(unit));
            if (it != sysMap.end()) {
                it->second.bootMillis = ParseSystemdDurationMs(durStr);
            }
        } else if (sec == Sec::Boot) {
            outExtraBoot.push_back(Utf8ToWide(rawLine));
        }
    }

    // Finalize origin classification & default descriptions
    for (auto& kv : sysMap) {
        auto& info = kv.second;
        if (!info.isUserCustom && !info.unitFilePath.empty()) {
            if (StartsWithI(info.unitFilePath, L"/etc/systemd/system/") ||
                StartsWithI(info.unitFilePath, L"/usr/local/lib/systemd/system/")) {
                info.isUserCustom = true;
            }
        }
        if (info.isUserCustom) info.recommendedDisable = false;
        if (info.description.empty()) {
            info.description = info.isUserCustom ? sysclean::i18n::Text(L"用户自定义系统级 systemd 单元")
                                                 : (info.recommendedDisable ? sysclean::i18n::Text(L"WSL 中通常无需启用，可安全禁用以加快启动")
                                                                            : sysclean::i18n::Text(L"系统默认或开发后台服务"));
        }
        if (info.enableState == L"static" && !info.isUserCustom) continue;
        list.push_back(std::move(info));
    }

    for (auto& ukv : userMaps) {
        const auto& cset = userCustomFiles[ukv.first];
        for (auto& kv : ukv.second) {
            auto& info = kv.second;
            if (cset.count(info.unitName) > 0 ||
                info.unitFilePath.find(L"/.config/systemd/user/") != std::wstring::npos) {
                info.isUserCustom = true;
            }
            if (info.enableState == L"static" && !info.isUserCustom) continue;
            if (info.description.empty()) {
                info.description = info.isUserCustom ? sysclean::i18n::Text(L"用户自定义 systemd --user 单元")
                                                     : sysclean::i18n::Text(L"用户会话默认 systemd 服务");
            }
            list.push_back(std::move(info));
        }
    }

    std::sort(list.begin(), list.end(), [](const WslServiceInfo& a, const WslServiceInfo& b) {
        if (a.isUserCustom != b.isUserCustom) return a.isUserCustom > b.isUserCustom;
        if (a.isUserCustom && a.scope != b.scope) return a.scope == WslUnitScope::User;
        if (a.recommendedDisable != b.recommendedDisable) return a.recommendedDisable > b.recommendedDisable;
        if (a.isEnabled != b.isEnabled) return a.isEnabled > b.isEnabled;
        if (a.bootMillis != b.bootMillis) return a.bootMillis > b.bootMillis;
        return ToLower(a.unitName) < ToLower(b.unitName);
    });
    return list;
}

bool SetWslServiceEnabled(
    const std::wstring& distroName,
    const WslServiceInfo& svc,
    bool enable,
    std::wstring& outError,
    const std::atomic<bool>* cancelFlag) {
    outError.clear();
    if (!IsSafeUnitName(svc.unitName)) {
        outError = sysclean::i18n::Text(L"无效的 systemd 单元名");
        return false;
    }
    if (svc.enableState == L"static") {
        outError = sysclean::i18n::Text(L"该单元为 static 类型（由关联的 .timer 或其他服务触发），请直接开关对应的 .timer 单元");
        return false;
    }
    std::string action = enable ? "enable" : "disable";
    std::string qUnit = EscapeShSingleQuotes(WideToUtf8(svc.unitName));
    std::string cmd;
    if (svc.scope == WslUnitScope::User) {
        if (!IsSafeLinuxUserName(svc.linuxUser) || svc.linuxUid < 1000) {
            outError = sysclean::i18n::Text(L"无效的 Linux 用户名或 UID，无法操作 user systemd");
            return false;
        }
        std::string inner = "XDG_RUNTIME_DIR=/run/user/" + std::to_string(svc.linuxUid) +
                            " DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/" + std::to_string(svc.linuxUid) +
                            "/bus systemctl --user " + action + " --now " + qUnit;
        cmd = "su -s /bin/sh " + EscapeShSingleQuotes(WideToUtf8(svc.linuxUser)) +
              " -c " + EscapeShSingleQuotes(inner) + " </dev/null";
    } else {
        cmd = "systemctl " + action + " --now " + qUnit;
    }
    std::atomic<bool> never{false};
    std::string out, err;
    if (!RunWslCommandUtf8(distroName, cmd, out, err, cancelFlag ? *cancelFlag : never, 15000)) {
        outError = Utf8ToWide(err.empty() ? "systemctl 操作失败" : err);
        return false;
    }
    return true;
}

