#pragma once
#include <windows.h>
#include <string>
#include <memory>
namespace sysclean::ui {
class ToolWindow;
std::unique_ptr<ToolWindow> MakeSettings(bool smoke);
std::unique_ptr<ToolWindow> MakeDevelopment(bool smoke);
std::unique_ptr<ToolWindow> MakeMigration(bool smoke);
std::unique_ptr<ToolWindow> MakeHistory(bool smoke);
void ShowSettings(HWND,bool,bool);
void ShowHistory(HWND,bool,bool);
void ShowDevelopment(HWND,bool,bool);
void ShowMigration(HWND,bool,bool);
void ShowVisual(HWND,bool,bool,const std::wstring&,bool,const std::wstring& baselinePath = {});
bool TestSettingsUI(std::string&);
bool TestDevUI(std::string&);
bool TestHistoryUI(std::string&);
bool TestVisualUI(std::string&);
}
