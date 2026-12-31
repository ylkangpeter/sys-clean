@echo off
setlocal
if not exist build mkdir build
tasklist /FI "IMAGENAME eq SysClean.exe" 2>nul | find /I "SysClean.exe" >nul
if not errorlevel 1 (
  if /I "%~1"=="--kill" (
    taskkill /F /IM SysClean.exe >nul 2>nul
  ) else if /I "%~1"=="-k" (
    taskkill /F /IM SysClean.exe >nul 2>nul
  ) else (
    echo [BUILD] ERROR: SysClean.exe is currently running. Close it safely first, or run "build.bat --kill" to force stop.
    exit /b 1
  )
)

windres res\resource.rc -O coff -o build\resource.o
if errorlevel 1 exit /b 1

clang++ -std=c++20 -Os -ffunction-sections -fdata-sections -flto -Wall -Wextra -Wno-unused-parameter ^
  -finput-charset=UTF-8 -fexec-charset=UTF-8 ^
  -DUNICODE -D_UNICODE -DWIN32_LEAN_AND_MEAN -DNOMINMAX -D_WIN32_WINNT=0x0A00 -DWINVER=0x0A00 ^
  -municode -mwindows -static ^
  -Iinclude -Isrc ^
  src\main.cpp ^
  src\engine\policy.cpp ^
  src\engine\visual.cpp ^
  src\engine\history.cpp ^
  src\engine\development.cpp ^
  src\engine\migration.cpp ^
  src\ui\i18n.cpp ^
  src\ui\navigation.cpp ^
  src\ui\settings.cpp ^
  src\ui\visual_page.cpp ^
  src\ui\history_page.cpp ^
  src\ui\dev_page.cpp ^
  src\ui\migration_page.cpp ^
  src\ui\tool_window.cpp ^
  src\ui\tool_window_controls.cpp ^
  src\engine\win_utils.cpp ^
  src\engine\win_utils_fs.cpp ^
  src\engine\win_utils_recycle.cpp ^
  src\engine\installed_index.cpp ^
  src\engine\scanners_system.cpp ^
  src\engine\scanners_orphans.cpp ^
  src\engine\scanners_registry.cpp ^
  src\engine\scanners_registry_backup.cpp ^
  src\engine\scanners_shortcuts.cpp ^
  src\engine\scanners_apps_dev.cpp ^
  src\engine\engine.cpp ^
  src\engine\engine_clean.cpp ^
  src\engine\space_diff.cpp ^
  src\engine\dup_finder.cpp ^
  src\engine\locked_file_inspector.cpp ^
  src\engine\app_uninstaller.cpp ^
  src\engine\startup_mgr.cpp ^
  src\engine\security_audit.cpp ^
  src\engine\wsl_manager.cpp ^
  src\engine\self_test.cpp ^
  src\ui\main_window.cpp ^
  src\ui\main_window_wndproc.cpp ^
  src\ui\main_window_input.cpp ^
  src\ui\main_window_cleaner.cpp ^
  src\ui\main_window_cleaner_draw.cpp ^
  src\ui\main_window_draw.cpp ^
  src\ui\main_window_space.cpp ^
  src\ui\space_views.cpp ^
  src\ui\tab_uninstaller.cpp ^
  src\ui\tab_uninstaller_draw.cpp ^
  src\ui\tab_startup.cpp ^
  src\ui\tab_security.cpp ^
  src\ui\tab_wsl.cpp ^
  build\resource.o ^
  -ld2d1 -ldwrite -ldwmapi -lmsi -lole32 -loleaut32 -luuid ^
  -lshell32 -lshlwapi -ladvapi32 -luxtheme -lcomctl32 -lversion -lgdi32 -luser32 ^
  -lvirtdisk -ltaskschd -liphlpapi -lws2_32 -lcrypt32 -lwintrust -lnetapi32 -lrstrtmgr -lbcrypt -lwbemuuid -lcomdlg32 -lwindowscodecs ^
  -Wl,--gc-sections -s ^
  -o build\SysClean.exe

if errorlevel 1 exit /b 1
del /Q build\resource.o >nul 2>nul
echo [BUILD] Successfully built build\SysClean.exe
