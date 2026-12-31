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

inline Palette ApplySystemContrast(Palette p) {
    HIGHCONTRASTW hc{}; hc.cbSize=sizeof(hc);
    if(!SystemParametersInfoW(SPI_GETHIGHCONTRAST,sizeof(hc),&hc,0) || !(hc.dwFlags&HCF_HIGHCONTRASTON))
        return p;
    auto color=[](int index) {
        auto rgb=GetSysColor(index);
        return Color{GetRValue(rgb)/255.f,GetGValue(rgb)/255.f,GetBValue(rgb)/255.f,1};
    };
    p.windowBg=p.headerBg=p.sidebarBg=p.statusBarBg=p.cardBg=p.itemRowBg=color(COLOR_WINDOW);
    p.textPrimary=p.textSecondary=p.textMuted=p.border=p.borderStrong=p.divider=color(COLOR_WINDOWTEXT);
    p.cardHoverBg=p.itemRowHoverBg=p.cardActiveBg=p.accentSoft=p.safeSoft=p.moderateSoft=p.deepSoft=p.lockedSoft=p.windowBg;
    p.safe=p.moderate=p.deep=p.locked=p.textPrimary;
    p.accent=p.accentHover=p.danger=p.dangerHover=color(COLOR_HIGHLIGHT);
    p.accentTextOn=color(COLOR_HIGHLIGHTTEXT);
    p.scrollThumb=p.scrollThumbHover=p.textPrimary;
    return p;
}

inline Palette MakeDarkPalette() {
    Palette p;
    p.isDark = true;
    p.windowBg = Hex(0x101319);
    p.headerBg = Hex(0x171B23);
    p.sidebarBg = Hex(0x171B23);
    p.cardBg = Hex(0x171B23);
    p.cardHoverBg = Hex(0x1D232E);
    p.cardActiveBg = Hex(0x203553);
    p.itemRowBg = Hex(0x171B23);
    p.itemRowHoverBg = Hex(0x1D232E);
    p.statusBarBg = Hex(0x101319);

    p.border = Hex(0x303846);
    p.borderStrong = Hex(0x65738A);
    p.divider = Hex(0x303846);

    p.textPrimary = Hex(0xEDF1F8);
    p.textSecondary = Hex(0xA7B2C3);
    p.textMuted = Hex(0xA7B2C3);

    p.accent = Hex(0x76B1FF);
    p.accentHover = Hex(0x96C4FF);
    p.accentSoft = Hex(0x76B1FF, 0.16f);
    p.accentTextOn = Hex(0x0C1D35);

    p.safe = Hex(0x68D7B4);
    p.safeSoft = Hex(0x68D7B4, 0.15f);
    p.moderate = Hex(0xF1BE72);
    p.moderateSoft = Hex(0xF1BE72, 0.15f);
    p.deep = Hex(0xFF929B);
    p.deepSoft = Hex(0xFF929B, 0.16f);
    p.locked = Hex(0x94A3B8);
    p.lockedSoft = Hex(0x94A3B8, 0.15f);

    p.danger = Hex(0xFF929B);
    p.dangerHover = Hex(0xFFB1B8);

    p.trackBg = Hex(0x252D3D);
    p.scrollThumb = Hex(0x3F4B63, 0.72f);
    p.scrollThumbHover = Hex(0x556585, 0.9f);

    p.categoryColors[0] = Hex(0x38BDF8); // SysTemp - Sky
    p.categoryColors[1] = Hex(0x818CF8); // WinDeep - Indigo
    p.categoryColors[2] = Hex(0xF1BE72); // InstallLeftovers - Amber
    p.categoryColors[3] = Hex(0xF472B6); // RegistryLeftovers - Pink
    p.categoryColors[4] = Hex(0x2DD4BF); // BrokenShortcuts - Teal
    p.categoryColors[5] = Hex(0x34D399); // AppCaches - Emerald
    p.categoryColors[6] = Hex(0xA78BFA); // DevCaches - Violet
    return ApplySystemContrast(p);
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
    return ApplySystemContrast(p);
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

inline constexpr float kHeaderHeight = 84.0f;
inline constexpr float kToolbarHeight = 52.0f;
inline constexpr float kCategorySectionHeight = 44.0f;
inline constexpr float kStatusBarHeight = 28.0f;
inline constexpr float kRuleCardHeight = 60.0f;
inline constexpr float kRuleItemHeight = 36.0f;
inline constexpr float kRuleGap = 8.0f;


} // namespace sysclean::ui
