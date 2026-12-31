# SysClean v2.3 — Windows + WSL 原生深度系统维护套件

基于 **C++20 + Win32 + COM + MSI + CNG + VirtDisk + WMI + Direct2D + DirectWrite + DWM** 构建的纯原生、零第三方运行时依赖单文件维护工具。

## 界面语言 / Interface language

在左侧导航底部的「语言 / Language」中选择「跟随系统 / Follow system」「简体中文」或「English」。默认根据 Windows 显示语言而非地区、输入法判断，简体中文（中国、新加坡）使用中文，其余语言回退到英文。选择保存在当前用户的 UI 注册表偏好中；切换时保留当前页面和后台任务。已有扫描、历史和 Windows 自身返回的诊断可能保留生成时语言，重新扫描即可更新可翻译的应用提示。操作系统原生对话框的语言也受已安装系统语言资源影响。路径、注册表名称、持久化键及文件格式不随界面语言变化。

Choose **Language Settings → Follow system / English / 简体中文**. The default follows the Windows display language; unsupported languages fall back to English. The choice is persisted per Windows user. Labels update without restarting when idle; existing diagnostic messages and native Windows dialogs may retain their original language. File paths, internal identifiers and data formats are unchanged. The translation catalog lives in `src/ui/i18n/strings.inc` with locale selection and lookup in `src/ui/i18n.cpp`; adding another locale requires a corresponding translation column and locale mapping. `--self-test-i18n` validates the catalog without writing preferences or scanning files.

## 功能导航

左侧导航分为清理、空间、系统和设置四组，共 11 个页面。窗口宽度不足 1200 DIP 时默认收起，点击左上角按钮可切换。按 F6 可返回导航，按方向键移动并用 Enter 打开。「空间 → 空间快照」下可查看空间矩形图和异常增长。「空间 → 大文件与去重」可独立扫描。开发缓存、空间迁移、白名单与规则、历史与备份在主窗口内打开。独立分析窗支持调整大小和最大化。

- **清理前复核**　图形界面默认移入回收站。命令行 `--clean` 需要显式加 `--recycle` 才使用回收站。Windows 文件清理会复核文件身份、大小和修改时间。目录清理会检查扫描时保存的子项清单，扫描不完整或内容变化时跳过，请重新扫描。回收前会再次校验每批目标，Windows 回收站按路径执行，操作期间请避免同时改动目标。
- **清理白名单**　在「设置 → 白名单与规则」中添加文件、目录或扩展名，WSL 路径需指定发行版。也可以右击清理或重复文件明细，选择本次忽略或永久保护。扫描后新加的保护项会在执行前复核。保护范围限于 SysClean 自行处理的文件，外部卸载程序、系统维护命令和清空回收站无法逐文件拦截。
- **自定义清理规则**　指定 Windows 目录、匹配与排除模式、文件年龄、大小和递归范围。先预览，再勾选文件送入回收站。常规清理和命令行不会自动运行自定义规则。
- **空间矩形图**　先在「空间 → 空间快照」中创建快照，再打开矩形图。矩形面积代表逻辑文件大小，不等于实际占用或可释放的物理磁盘空间。可下钻目录、返回上级、查看文件类型和大文件排行。小文件汇总项受快照粒度限制。
- **异常增长**　打开空间分析或创建快照时，自动对比同一位置的最近两份快照。也可选择近 7 天、近 30 天或自定义基线，以界面显示的实际快照日期为准。默认标出增长至少 1 GiB，或增长至少 256 MiB 且增幅至少 50% 的位置。没有常驻监控。
- **清理 → 开发缓存**　按需扫描 Windows 和 WSL 中的 Codex、agy、Claude、编辑器与包管理工具。可选缓存和至少 30 天的旧 .log 文件。项目依赖、构建产物、虚拟环境和模型等只显示占用。选择停止中的发行版可能启动它。Windows 清理使用回收站，WSL 删除需要确认且无法通过 Windows 回收站撤销。
- **设置 → 历史与备份**　可筛选、导出 CSV 和清空操作历史。默认保留 90 天，清空历史不会删除注册表备份。导入 .reg 前校验内容、请求确认并备份受影响的注册表状态，未知来源需额外确认。普通文件仅提供回收站入口，永久删除或清空回收站后无法通过本工具恢复。
- **空间迁移**　下载目录和 npm、pip 缓存可迁移到另一块非系统固定 NTFS 卷的空目录。先关闭占用文件的应用，执行预检，复制并通过 SHA-256 校验后切换设置。新启动的终端才会识别缓存环境变量变更。确认应用可正常使用后，再单独清理原文件。清理前可以尝试回滚，中断后可从待处理记录重新校验。文件冲突需人工核对。Docker、WSL 和 AI 模型提供占用分析及手动迁移指引。

白名单和规则保存在 `%LOCALAPPDATA%\SysClean\policy.json`。同一目录下的 `History` 和 `Migration` 分别存放操作历史和迁移记录。历史和导出的 CSV 可能包含本机路径，分享前请检查内容。

## 六大核心模块（顶部六标签页）

### 1. 深度垃圾清理
- **系统临时与缓存 (`sys_temp`)**：用户/系统临时文件（1 小时年龄保护）、未锁定缩略图/图标缓存、GPU 着色器缓存、旧 Prefetch。清空回收站是独立操作，必须关闭回收模式并完成两次确认。
- **Windows 深层空间 (`win_deep`)**：Windows Update 下载缓存、传递优化缓存、崩溃转储与旧 CBS/DISM 日志、原生 `msi.dll` + 注册表双校验孤立 `Windows\Installer` 安装包、`Windows.old`、WinSxS (`DISM`)、`hiberfil.sys` (`powercfg`)。
- **安装残留与孤立配置 (`install_leftovers`)**：Program Files 空壳残留目录、30 天未活动且未匹配已安装软件的孤立 `AppData`/`ProgramData` 配置、InstallShield 孤立 `{GUID}` 缓存。
- **残留注册表与配置项 (`registry_leftovers`)**：失效卸载项、死链 `App Paths`、失效开机启动项、陈旧 `MuiCache`/`AppCompatFlags`、空置 `HKCU\Software` 分支。**清理前自动导出 UTF-16LE `.reg` 备份至 `%LOCALAPPDATA%\SysClean\Backups\`。**
- **无效快捷方式 (`broken_shortcuts`)**：COM `IShellLinkW` + `IShellLinkDataList` 校验，排除 Office/MSI 广告快捷方式、UWP 虚拟 PIDL、网络与可移动磁盘目标。
- **浏览器与软件缓存 (`app_caches`)**：Edge / Chrome / Brave / Firefox / VS Code / Teams / Electron / 腾讯客户端纯缓存与日志，保留登录态、历史记录与聊天记录。
- **开发与包管理缓存 (`dev_caches`)**：WinGet、pip、npm、NuGet、Yarn、Cargo `.crate`、Go 编译缓存与 JetBrains 日志。
- 支持 `Ctrl+F` 实时关键字搜索过滤、三级联动三态复选框、`Shift+点击` 连续区间多选与流式实时进度。

### 2. 空间分析与去重
- **目录快照与增减比对**：支持 Windows 任意固定磁盘、指定文件夹及 **`WSL: <Distro>`** 内部 Linux 根分区（`du -B1 -x`）快照（`.scsnap` 二进制格式，按已记录项目进行逻辑字节汇总），自动折叠透传父目录定位增长/缩减最快的根因热点，支持逐层下钻与面包屑导航。
- **大文件与同大小候选（默认，仅元数据）**：明确选择本地固定磁盘或目录，可覆盖用户授权的 Windows 系统目录和图片、视频、文档、下载等个人目录。仅枚举文件名、路径和大小等元数据，不读取文件字节、不计算哈希、不清理；同大小不是内容相同的证据，候选组禁止勾选回收。重解析点/云占位符、权限错误、跨卷以及扫描上限可能限制覆盖，界面和 JSON 显示相关计数。WSL 路径不支持此扫描，不会改扫系统盘。
- **精准重复校验（显式选择）**：选择内容校验后，每次确认才读取符合保护范围的文件字节（大小筛选 -> 首尾 64 KB 指纹 -> CNG SHA-256）。受保护程序/系统目录和组件不读取文件内容；NTFS 硬链接排除。只有完整、已验证且保护策略可用的结果才可操作，全部默认不勾选，每组保留原件并执行前复核文件身份、保护策略和至少一个保留项；无法验证则跳过而非自动删除。即使内容校验成功，也不代表逻辑大小等于可释放磁盘空间。
- **覆盖限制**：快照统计的是可访问的逻辑文件大小；权限、链接、节点上限和小文件汇总粒度可能导致覆盖不足，没有物理占用或全盘完整性保证。历史快照没有逐项覆盖证明。

### 3. 自启与组件治理
- **四大自启渠道**：注册表 `Run` + 启动文件夹（通过 `StartupApproved` 与任务管理器 100% 同步）、第三方计划任务（`ITaskService`）、第三方自启服务（`SCM`）。
- **右键菜单与注册表排障**：`ContextMenuHandlers` 死链 DLL 检测与可逆启用/禁用、环境变量 `PATH` 死路径/重复项净化、防火墙死链规则与损坏文件关联修复（全部自动 `.reg` 备份）。
- **文件占用解锁**：内置 **Restart Manager (`Rstrtmgr.dll`)** 占用进程检测与安全结束。
- **厂商服务 DACL 防修改锁**：识别 PPL 保护与 `Deny SERVICE_CHANGE_CONFIG` 自保护 DACL（如 MiService），仅在个人设备且用户确认后通过 `WRITE_DAC` 移除拒绝项；企业托管/PPL/系统服务一律拒绝。

### 应用卸载（独立标签页，v2.1 新增）
- **全渠道多版本盘点**：Win32/MSI（`HKLM`/`HKCU`，不再按名称折叠，镜像键自动去重）、MSIX/商店/运行库、npm 全局 CLI、Codex Sandbox Runner 等版本化二进制及同目录未登记旧版目录。
- **严格同产品分组**：只有同一产品的不同版本才归为一张“多版本分组卡片”，默认展开、按版本从新到旧排列，标注“最新当前版/历史旧版本”。
- **两阶段卸载**：先官方卸载；失效或残留时一键转“强力手动删除”（校验路径和注册表归属、完成 `.reg` 备份后再结束占用进程并删除目标）；孤立旧版可“清理 N 个旧版”批量处理；全程停留当前页，保留滚动位置。
- CLI：`SysClean.exe --apps [--filter=<keyword>] [--json]`

### 4. 限制与安全体检
- **合规红线**：自动检测企业域/MDM 托管状态（`NetGetJoinInformation` + `Enrollments`）；同时区分本机 AD 域、Entra 设备加入、工作账户关联和 MDM 注册信号，逐项显示已观察、未观察和未知。观察到的策略值与可能的企业管理能力分开呈现；单个策略存在不能证明其来源或当前生效。企业受管或管理状态不明确时限制修复保持只读，独立个人电脑仅可在重新检查并经确认后处理本地异常策略；绝不强行摘钩或绕过 DRM/`SetWindowDisplayAffinity`。
- **按键、截图与 Hook 排查**：本进程加载第三方 DLL 审计（`CreateToolhelp32Snapshot` + `WinVerifyTrust`）、`AppInit_DLLs`、18 组全局热键抢占探测、`.lnk` 隐藏热键清理、`Scancode Map`/`NoWinKeys` 及剪贴板独占进程定位。
- **浏览器与系统限制**：Chrome/Edge/Brave/Firefox “由贵组织管理”策略翻译与解除、禁用任务管理器/注册表/CMD/自定义 `WUServer` 检查、Windows Defender 排除项只读审计。
- **远控、根证书与驻留**：RDP/WinRM/第三方远控服务、活跃外部 `ESTABLISHED` TCP 连接（`GetExtendedTcpTable`）、代理/抓包自定义 Root CA 证书审计（`Crypt32.dll`）、PAC 代理脚本 (`AutoConfigURL`)、`IFEO` 映像劫持、WMI 永久事件订阅 (`root\subscription`) 与本地管理员组成员审计。

### 5. WSL 专项管家
- 零唤醒发现所有 WSL 发行版（读取 `Lxss` 注册表），并排对比 **Linux 内部已用空间 vs Windows `ext4.vhdx` 物理大小与虚胖可回收空间**。
- **双层启动参数调优**：可视化读写 `%USERPROFILE%\.wslconfig` 与发行版 `/etc/wsl.conf`（保留注释与未知键，自动 `.bak` 备份，Linux 强制 LF 换行）。
- **内部启动项与耗时（v2.2 升级）**：同时扫描系统级 `systemd` 与普通用户级 **`systemd --user`**（含 `.service`、`.timer` 及自定义伴随 `static` 单元），自动区分 **`用户手动添加`**、**`系统默认`** 与 **`计划任务/启动脚本 (cron / rc.local)`** 三大可折叠分组；任意单元可点击展开详情抽屉查看 `FragmentPath`、`ActiveState/SubState`、作用域、启动耗时与 `ExecStart`；开关自动分流至 `systemctl` / `systemctl --user`。
- **内部垃圾清理与虚拟盘压缩**：一键扫描清理远程 IDE（VS Code/Cursor/Antigravity/JetBrains）旧版本服务端（自动保留最新构建）、APT 缓存、`journald` 日志、`/tmp`、Linux 开发缓存与 Docker 可回收空间；提供 GUI 确认后的 `fstrim` + `wsl --shutdown` + 原生 **`VirtDisk.dll` (`CompactVirtualDisk`)** 物理压缩。

### 清理与卸载保护

- 启用回收站模式后，普通文件与目录通过 Windows 回收站处理。清理目录内容时保留根目录。路径过长、无法回收或操作失败的项目不会改用永久删除。注册表操作与系统命令不受回收站保护。
- 清理结果中的 `bytesRecycled` 和 `itemsRecycled` 统计已回收的容量和项目数，回收容量不计入 `bytesFreed`。`itemsSkippedUnsupported` 统计不支持的项目。`cancelled` 标记操作是否取消。演练模式只给出估算。
- 强力卸载遇到共享目录或注册表目标冲突、备份失败时跳过该应用。批量清理保留并列最新和版本不明的条目。MSIX 使用系统包管理器卸载，无法确认卸载结果时不报告成功。

## 构建与命令行

应用图标源文件为 `icons/icon.png`。构建时由 `res/resource.rc` 嵌入已转换的 `res/app.ico`，其中包含 16 至 256 像素的 10 种尺寸。更换原图后需同步更新 ICO。

```bat
build.bat
```

```bat
SysClean.exe --scan [--json] [--category=<slug>]
SysClean.exe --clean [--dry-run] [--recycle] [--include-moderate] [--json] [--category=<slug>]
SysClean.exe --snapshot [--target=<path>] [--json]
SysClean.exe --diff <old.scsnap> <new.scsnap> [--json]
SysClean.exe --duplicates --target=<path> [--verify-content] [--json]
SysClean.exe --startup [--json]
SysClean.exe --security-audit [--json]
SysClean.exe --wsl-info [--json]
SysClean.exe --self-test
SysClean.exe --self-test-integration
SysClean.exe --self-test-i18n
SysClean.exe --self-test-metadata
SysClean.exe --smoke-ui
SysClean.exe --help
```

`--self-test` 使用临时测试数据。可选的 `--self-test-integration` 会执行只读安全审计，读取本机 MSI、已安装应用和 WSL 发行版信息，并探测运行中发行版的服务和清理候选项。默认 CI 不执行这些本机探测。

> `--duplicates` 需要显式指定本地固定磁盘上的绝对目录。默认仅元数据；增加 `--verify-content` 明确表示同意对符合保护条件的候选文件读取字节并校验，不执行清理。未完整覆盖返回退出码 1，JSON 仍包含结果和覆盖统计；参数错误返回 2。

> 清单使用 `requireAdministrator` 强制以管理员权限启动（双击自动弹出 UAC 确认）。CLI 诊断可附加 `--allow-non-admin`。


`--scan` 和 `--clean` 省略分类时扫描全部分类。可以重复指定 `--category`，也可使用逗号分隔多个分类。显式空分类、拼写错误或混合无效分类会在扫描前返回退出码 2。`--json` 会输出包含 `error.code` 和 `error.message` 的错误对象。C API 保留空指针或空字符串表示全部分类的约定，非空列表中的无效项会使整次调用失败。

建议先运行 `SysClean.exe --clean --dry-run --recycle --category=sys_temp,app_caches --json` 查看预计处理范围。
