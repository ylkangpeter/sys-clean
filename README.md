# SysClean — Windows 原生深度系统清理模块

基于 **C++20 + Win32 + COM + MSI + Direct2D + DirectWrite + DWM** 构建的纯原生、零运行时依赖 Windows 深度系统清理工具与可复用清理引擎。

## 核心特性

1. **纯原生单文件 EXE**：静态链接 C++ 运行时，仅依赖 Windows 系统自带 DLL（`KERNEL32`/`USER32`/`d2d1`/`dwrite`/`dwmapi`/`msi`/`ole32`/`SHELL32` 等）。
2. **现代简约 Fluent UI**：硬件加速 Direct2D + DirectWrite 渲染，`PerMonitorV2` DPI 自适应，原生 DWM 圆角与标题栏同步，支持浅色 / 深色主题切换、7 色空间占比条、分类分组列表、`Ctrl+F` 实时关键字搜索过滤、分类/规则/条目三级多选与 `Shift+点击` 连续多选、实时扫描/清理进度面板、清理完成摘要保留未选条目及一键打开所在目录。
3. **七大深度清理维度**：
   - **系统临时与缓存 (`sys_temp`)**：用户/系统临时文件（1 小时年龄保护）、未锁定缩略图/图标缓存、GPU 着色器缓存、旧 Prefetch、回收站。
   - **Windows 深层空间 (`win_deep`)**：Windows Update 下载缓存、传递优化缓存、崩溃转储与旧 CBS/DISM 日志、原生 `msi.dll` + 注册表双校验孤立 `Windows\Installer` 安装包、`Windows.old`、WinSxS (`DISM`)、`hiberfil.sys` (`powercfg`)。
   - **安装残留与孤立配置 (`install_leftovers`)**：Program Files 无可执行组件空壳残留目录、30 天未活动且未匹配已安装软件的孤立 `AppData`/`ProgramData` 配置、InstallShield 孤立 `{GUID}` 缓存与解压临时目录。
   - **残留注册表与配置项 (`registry_leftovers`)**：失效卸载项、死链 `App Paths`、失效开机启动项、陈旧 `MuiCache`/`AppCompatFlags`、空置 `HKCU\Software` 分支。**清理前自动导出 UTF-16LE `.reg` 备份至 `%LOCALAPPDATA%\SysClean\Backups\`。**
   - **无效快捷方式 (`broken_shortcuts`)**：通过 COM `IShellLinkW` + `IShellLinkDataList` 校验，自动跳过 Office/MSI 广告快捷方式、UWP 虚拟 PIDL、网络路径与可移动磁盘目标。
   - **浏览器与软件缓存 (`app_caches`)**：Edge / Chrome / Brave / Firefox / VS Code / Teams / Electron / 腾讯客户端纯缓存与日志，100% 保留登录态、历史记录、书签与聊天记录。
   - **开发与包管理缓存 (`dev_caches`)**：WinGet、pip、npm、NuGet、Yarn、Cargo `.crate`、Go 编译缓存与 JetBrains 日志。
4. **空间快照与增减比对（双标签页）**：
   - 支持对任意固定磁盘（默认 `C:\`）或通过系统原生文件夹选择器指定的目录进行多线程高速快照扫描。
   - 完整记录目录层级与 `>= 8 MB` 大文件节点，并汇总目录内 `< 8 MB` 零散小文件，保证每一层级字节数 **100% 守恒、零重复计算**。
   - 历史 `.scsnap` 二进制快照保存在 `%LOCALAPPDATA%\SysClean\Snapshots\`，支持随时切换基准快照进行差分比对。
   - **根因热点归因**：自动折叠单链透传父目录，直接定位增长最快/减少最多的深层目录，支持面包屑导航、`Backspace` 返回上级、排序切换及一键在资源管理器中定位。
5. **多重安全防线**：永不穿透 NTFS Junction/Symlink 重解析点、跳过 OneDrive 云端占位符、内置核心厂商与系统目录白名单、基于已安装软件指纹库的防误删索引、清单 **`requireAdministrator`** 强制以管理员权限启动（并带运行时 UAC 兜底提权与拒绝提示）。

## 构建

需要 LLVM-MinGW (`clang++` + `windres`)：

```bat
build.bat
```

产物：`build\SysClean.exe`。

## 使用方式

### 桌面图形界面
直接双击 `build\SysClean.exe`。

### 命令行与自动化接口
```bat
SysClean.exe --scan --json
SysClean.exe --scan --category=sys_temp
SysClean.exe --clean --dry-run --json
SysClean.exe --clean --include-moderate --recycle
SysClean.exe --snapshot [--target=<path>] [--json]
SysClean.exe --diff <old.scsnap> <new.scsnap> [--json]
SysClean.exe --self-test
SysClean.exe --smoke-ui
SysClean.exe --allow-non-admin --scan --category=win_deep
SysClean.exe --help
```

## 模块化集成

- **C++20 引擎**：直接引入 `include/sysclean/engine.hpp` 与 `src/engine/*`（无任何 UI 依赖）。
- **C-ABI 接口**：`include/sysclean/capi.h` 暴露 `sysclean_scan_json`、`sysclean_clean_json` 与 `sysclean_free_string`，方便外部宿主程序调用。
