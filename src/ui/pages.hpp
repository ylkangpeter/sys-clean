#pragma once
#include <windows.h>
#include <string>
namespace sysclean::ui {
void ShowSettings(HWND,bool,bool);
void ShowHistory(HWND,bool,bool);
void ShowDevelopment(HWND,bool,bool);
void ShowMigration(HWND,bool,bool);
void ShowVisual(HWND,bool,bool,const std::wstring&,bool);
bool TestSettingsUI(std::string&);
bool TestDevUI(std::string&);
bool TestHistoryUI(std::string&);
bool TestVisualUI(std::string&);
}
