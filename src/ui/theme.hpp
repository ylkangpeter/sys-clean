#pragma once

#include "sysclean/types.hpp"

#include <d2d1.h>
#include <windows.h>

namespace sysclean::ui {

struct Color {
    float r = 0.0f;
    float g = 0.0f;
    float b = 0.0f;
    float a = 1.0f;

    D2D1_COLOR_F ToD2D(float alphaOverride = -1.0f) const {
        return D2D1::ColorF(r, g, b, alphaOverride >= 0.0f ? alphaOverride : a);
    }

    COLORREF ToColorRef() const {
        return RGB(
            static_cast<BYTE>(r * 255.0f + 0.5f),
            static_cast<BYTE>(g * 255.0f + 0.5f),
            static_cast<BYTE>(b * 255.0f + 0.5f));
    }
};

inline constexpr Color Hex(uint32_t rgb, float a = 1.0f) {
    return Color{
        ((rgb >> 16) & 0xFF) / 255.0f,
        ((rgb >> 8) & 0xFF) / 255.0f,
        (rgb & 0xFF) / 255.0f,
        a
    };
}

struct Palette {
    bool isDark = true;

    Color windowBg;
    Color headerBg;
    Color sidebarBg;
    Color cardBg;
    Color cardHoverBg;
    Color cardActiveBg;
    Color itemRowBg;
    Color itemRowHoverBg;
    Color statusBarBg;

    Color border;
    Color borderStrong;
    Color divider;

    Color textPrimary;
    Color textSecondary;
    Color textMuted;

    Color accent;
    Color accentHover;
    Color accentSoft;
    Color accentTextOn;

    Color safe;
    Color safeSoft;
    Color moderate;
    Color moderateSoft;
    Color deep;
    Color deepSoft;
    Color locked;
    Color lockedSoft;

    Color danger;
    Color dangerHover;

    Color trackBg;
    Color scrollThumb;
    Color scrollThumbHover;
    Color categoryColors[static_cast<int>(CategoryId::Count)];
};

inline Palette MakeDarkPalette() {
    Palette p;
    p.isDark = true;
    p.windowBg = Hex(0x11151C);
    p.headerBg = Hex(0x161B24);
    p.sidebarBg = Hex(0x141922);
    p.cardBg = Hex(0x1B212C);
    p.cardHoverBg = Hex(0x222937);
    p.cardActiveBg = Hex(0x202D40);
    p.itemRowBg = Hex(0x161B24);
    p.itemRowHoverBg = Hex(0x1F2735);
    p.statusBarBg = Hex(0x10141B);

    p.border = Hex(0x2A3242);
    p.borderStrong = Hex(0x3B465C);
    p.divider = Hex(0x242C3A);

    p.textPrimary = Hex(0xEEF2F7);
    p.textSecondary = Hex(0xA6B1C2);
    p.textMuted = Hex(0x748096);

    p.accent = Hex(0x4C9AFF);
    p.accentHover = Hex(0x66AAFF);
    p.accentSoft = Hex(0x4C9AFF, 0.16f);
    p.accentTextOn = Hex(0xFFFFFF);

    p.safe = Hex(0x36D399);
    p.safeSoft = Hex(0x36D399, 0.15f);
    p.moderate = Hex(0xFBBF24);
    p.moderateSoft = Hex(0xFBBF24, 0.15f);
    p.deep = Hex(0xF87171);
    p.deepSoft = Hex(0xF87171, 0.16f);
    p.locked = Hex(0x94A3B8);
    p.lockedSoft = Hex(0x94A3B8, 0.15f);

    p.danger = Hex(0xE05252);
    p.dangerHover = Hex(0xEC6666);

    p.trackBg = Hex(0x252D3D);
    p.scrollThumb = Hex(0x3F4B63, 0.72f);
    p.scrollThumbHover = Hex(0x556585, 0.9f);

    p.categoryColors[0] = Hex(0x38BDF8); // SysTemp - Sky
    p.categoryColors[1] = Hex(0x818CF8); // WinDeep - Indigo
    p.categoryColors[2] = Hex(0xFBBF24); // InstallLeftovers - Amber
    p.categoryColors[3] = Hex(0xF472B6); // RegistryLeftovers - Pink
    p.categoryColors[4] = Hex(0x2DD4BF); // BrokenShortcuts - Teal
    p.categoryColors[5] = Hex(0x34D399); // AppCaches - Emerald
    p.categoryColors[6] = Hex(0xA78BFA); // DevCaches - Violet
    return p;
}

inline Palette MakeLightPalette() {
    Palette p;
    p.isDark = false;
    p.windowBg = Hex(0xF3F5F9);
    p.headerBg = Hex(0xFFFFFF);
    p.sidebarBg = Hex(0xF8FAFD);
    p.cardBg = Hex(0xFFFFFF);
    p.cardHoverBg = Hex(0xF1F5FB);
    p.cardActiveBg = Hex(0xE7F0FF);
    p.itemRowBg = Hex(0xF8FAFD);
    p.itemRowHoverBg = Hex(0xEDF2FA);
    p.statusBarBg = Hex(0xEBF0F7);

    p.border = Hex(0xE0E6F0);
    p.borderStrong = Hex(0xC5D0E0);
    p.divider = Hex(0xE5EAF2);

    p.textPrimary = Hex(0x162032);
    p.textSecondary = Hex(0x50607A);
    p.textMuted = Hex(0x7D8DA6);

    p.accent = Hex(0x1D6CE0);
    p.accentHover = Hex(0x185CC2);
    p.accentSoft = Hex(0x1D6CE0, 0.11f);
    p.accentTextOn = Hex(0xFFFFFF);

    p.safe = Hex(0x0D9468);
    p.safeSoft = Hex(0x0D9468, 0.12f);
    p.moderate = Hex(0xB45309);
    p.moderateSoft = Hex(0xF59E0B, 0.14f);
    p.deep = Hex(0xC83232);
    p.deepSoft = Hex(0xEF4444, 0.12f);
    p.locked = Hex(0x64748B);
    p.lockedSoft = Hex(0x64748B, 0.12f);

    p.danger = Hex(0xDC2626);
    p.dangerHover = Hex(0xB91C1C);

    p.trackBg = Hex(0xE3E9F3);
    p.scrollThumb = Hex(0xB6C2D6, 0.8f);
    p.scrollThumbHover = Hex(0x8FA0BD, 0.95f);

    p.categoryColors[0] = Hex(0x0284C7);
    p.categoryColors[1] = Hex(0x4F46E5);
    p.categoryColors[2] = Hex(0xD97706);
    p.categoryColors[3] = Hex(0xDB2777);
    p.categoryColors[4] = Hex(0x0D9488);
    p.categoryColors[5] = Hex(0x059669);
    p.categoryColors[6] = Hex(0x7C3AED);
    return p;
}

inline bool DetectSystemDarkMode() {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER,
                      L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                      0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        DWORD val = 1;
        DWORD sz = sizeof(val);
        DWORD type = 0;
        if (RegQueryValueExW(hKey, L"AppsUseLightTheme", nullptr, &type, reinterpret_cast<LPBYTE>(&val), &sz) == ERROR_SUCCESS) {
            RegCloseKey(hKey);
            return val == 0;
        }
        RegCloseKey(hKey);
    }
    return true;
}

inline constexpr float kHeaderHeight = 122.0f;
inline constexpr float kSidebarWidth = 286.0f;
inline constexpr float kToolbarHeight = 52.0f;
inline constexpr float kCategorySectionHeight = 44.0f;
inline constexpr float kStatusBarHeight = 32.0f;
inline constexpr float kRuleCardHeight = 68.0f;
inline constexpr float kRuleItemHeight = 40.0f;
inline constexpr float kRuleGap = 10.0f;
inline constexpr size_t kMaxExpandedItems = 100;

} // namespace sysclean::ui
