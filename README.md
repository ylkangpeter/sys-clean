# SysClean v2.0 — Windows + WSL 原生深度系统维护套件

基于 **C++20 + Win32 + COM + MSI + CNG + VirtDisk + WMI + Direct2D + DirectWrite + DWM** 构建的纯原生、零第三方运行时依赖单文件维护工具（约 3 MB）。

## 五大核心模块（顶部五标签页）

### 1. 深度垃圾清理
- **系统临时与缓存 (`sys_temp`)**：用户/系统临时文件（1 小时年龄保护）、未锁定缩略图/图标缓存、GPU 着色器缓存、旧 Prefetch、回收站。
- **Windows 深层空间 (`win_deep`)**：Windows Update 下载缓存、传递优化缓存、崩溃转储与旧 CBS/DISM 日志、原生 `msi.dll` + 注册表双校验孤立 `Windows\Installer` 安装包、`Windows.old`、WinSxS (`DISM`)、`hiberfil.sys` (`powercfg`)。
- **安装残留与孤立配置 (`install_leftovers`)**：Program Files 空壳残留目录、30 天未活动且未匹配已安装软件的孤立 `AppData`/`ProgramData` 配置、InstallShield 孤立 `{GUID}` 缓存。
- **残留注册表与配置项 (`registry_leftovers`)**：失效卸载项、死链 `App Paths`、失效开机启动项、陈旧 `MuiCache`/`AppCompatFlags`、空置 `HKCU\Software` 分支。**清理前自动导出 UTF-16LE `.reg` 备份至 `%LOCALAPPDATA%\SysClean\Backups\`。**
- **无效快捷方式 (`broken_shortcuts`)**：COM `IShellLinkW` + `IShellLinkDataList` 校验，排除 Office/MSI 广告快捷方式、UWP 虚拟 PIDL、网络与可移动磁盘目标。
- **浏览器与软件缓存 (`app_caches`)**：Edge / Chrome / Brave / Firefox / VS Code / Teams / Electron / 腾讯客户端纯缓存与日志，保留登录态、历史记录与聊天记录。
- **开发与包管理缓存 (`dev_caches`)**：WinGet、pip、npm、NuGet、Yarn、Cargo `.crate`、Go 编译缓存与 JetBrains 日志。
- 支持 `Ctrl+F` 实时关键字搜索过滤、三级联动三态复选框、`Shift+点击` 连续区间多选与流式实时进度。

### 2. 空间分析与去重
- **目录快照与增减比对**：支持 Windows 任意固定磁盘、指定文件夹及 **`WSL: <Distro>`** 内部 Linux 根分区（`du -B1 -x`）快照（`.scsnap` 二进制格式，每层字节 100% 守恒），自动折叠透传父目录定位增长/缩减最快的根因热点，支持逐层下钻与面包屑导航。
- **大文件与精准重复文件去重**：**三级漏斗去重**（大小筛选 -> 首尾 64 KB 指纹 -> Windows CNG `bcrypt.dll` SHA-256），自动排除 NTFS 硬链接（`GetFileInformationByHandle`），每组默认保留最早一份原始文件。

### 3. 自启与组件治理
- **四大自启渠道**：注册表 `Run` + 启动文件夹（通过 `StartupApproved` 与任务管理器 100% 同步）、第三方计划任务（`ITaskService`）、第三方自启服务（`SCM`）。
- **右键菜单与注册表排障**：`ContextMenuHandlers` 死链 DLL 检测与可逆启用/禁用、环境变量 `PATH` 死路径/重复项净化、防火墙死链规则与损坏文件关联修复（全部自动 `.reg` 备份）。
- **强力卸载与占用解锁**：官方卸载后定向追杀残留目录；内置 **Restart Manager (`Rstrtmgr.dll`)** 占用进程检测与安全结束。

### 4. 限制与安全体检
- **合规红线**：自动检测企业域/MDM 托管状态（`NetGetJoinInformation` + `Enrollments`）；企业受管设备只读透明展示，个人独立电脑异常策略支持备份 `.reg` 后解除；绝不强行摘钩或绕过 DRM/`SetWindowDisplayAffinity`。
- **按键、截图与 Hook 排查**：本进程加载第三方 DLL 审计（`CreateToolhelp32Snapshot` + `WinVerifyTrust`）、`AppInit_DLLs`、18 组全局热键抢占探测、`.lnk` 隐藏热键清理、`Scancode Map`/`NoWinKeys` 及剪贴板独占进程定位。
- **浏览器与系统限制**：Chrome/Edge/Brave/Firefox “由贵组织管理”策略翻译与解除、禁用任务管理器/注册表/CMD/自定义 `WUServer` 检查、Windows Defender 排除项只读审计。
- **远控、根证书与驻留**：RDP/WinRM/第三方远控服务、活跃外部 `ESTABLISHED` TCP 连接（`GetExtendedTcpTable`）、代理/抓包自定义 Root CA 证书审计（`Crypt32.dll`）、PAC 代理脚本 (`AutoConfigURL`)、`IFEO` 映像劫持、WMI 永久事件订阅 (`root\subscription`) 与本地管理员组成员审计。

### 5. WSL 专项管家
- 零唤醒发现所有 WSL 发行版（读取 `Lxss` 注册表），并排对比 **Linux 内部已用空间 vs Windows `ext4.vhdx` 物理大小与虚胖可回收空间**。
- **双层启动参数调优**：可视化读写 `%USERPROFILE%\.wslconfig` 与发行版 `/etc/wsl.conf`（保留注释与未知键，自动 `.bak` 备份，Linux 强制 LF 换行）。
- **内部启动项与耗时**：`systemd` 服务列表 + `systemd-analyze blame` 启动耗时排序，标记 WSL 无需启用的冗余服务并支持一键启停。
- **内部垃圾清理与虚拟盘压缩**：一键扫描清理远程 IDE（VS Code/Cursor/Antigravity/JetBrains）旧版本服务端（自动保留最新构建）、APT 缓存、`journald` 日志、`/tmp`、Linux 开发缓存与 Docker 可回收空间；提供 GUI 确认后的 `fstrim` + `wsl --shutdown` + 原生 **`VirtDisk.dll` (`CompactVirtualDisk`)** 物理压缩。

## 构建与命令行

```bat
build.bat
```

```bat
SysClean.exe --scan [--json] [--category=<slug>]
SysClean.exe --clean [--dry-run] [--recycle] [--include-moderate] [--json]
SysClean.exe --snapshot [--target=<path>] [--json]
SysClean.exe --diff <old.scsnap> <new.scsnap> [--json]
SysClean.exe --duplicates [--target=<path>] [--json]
SysClean.exe --startup [--json]
SysClean.exe --security-audit [--json]
SysClean.exe --wsl-info [--json]
SysClean.exe --self-test
SysClean.exe --smoke-ui
SysClean.exe --help
```

> 清单使用 `requireAdministrator` 强制以管理员权限启动（双击自动弹出 UAC 确认）。CLI 诊断可附加 `--allow-non-admin`。
