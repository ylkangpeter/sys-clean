#pragma once

#include "ui/i18n.hpp"
#include <windows.h>
#include "ui/main_window.hpp"
#include "engine/win_utils.hpp"

#include <d2d1.h>
#include <dwrite.h>
#include <string>
#include <string_view>

namespace sysclean::ui {

inline constexpr UINT WM_APP_SCAN_DONE = WM_APP + 101;
inline constexpr UINT WM_APP_CLEAN_DONE = WM_APP + 102;
inline constexpr UINT WM_APP_SPACE_DONE = WM_APP + 103;
inline constexpr UINT WM_APP_DUP_DONE = WM_APP + 104;
inline constexpr UINT WM_APP_STARTUP_DONE = WM_APP + 105;
inline constexpr UINT WM_APP_SECURITY_DONE = WM_APP + 106;
inline constexpr UINT WM_APP_WSL_DONE = WM_APP + 107;
inline constexpr UINT WM_APP_UNINST_SCAN_DONE = WM_APP + 108;
inline constexpr UINT WM_APP_UNINST_ACTION_DONE = WM_APP + 109;
inline constexpr UINT WM_APP_SPACE_INIT_DONE = WM_APP + 110;
inline constexpr UINT WM_APP_DUP_RECYCLE_DONE = WM_APP + 111;
inline constexpr UINT_PTR kTimerAnim = 1;
inline constexpr UINT_PTR kTimerSmoke = 2;
inline constexpr UINT_PTR kTimerCaret = 3;

inline constexpr DWORD kDwmwaUseImmersiveDarkMode = 20;
inline constexpr DWORD kDwmwaWindowCornerPreference = 33;
inline constexpr DWORD kDwmwaBorderColor = 34;
inline constexpr DWORD kDwmwaCaptionColor = 35;
inline constexpr DWORD kDwmwaSystemBackdropType = 38;
inline constexpr int kDwmwcpRound = 2;
inline constexpr int kDwmsbtMainWindow = 2;

template <typename T>
inline void SafeRelease(T*& ptr) {
    if (ptr) {
        ptr->Release();
        ptr = nullptr;
    }
}

inline bool PointInRectF(float x, float y, const D2D1_RECT_F& r) {
    return x >= r.left && x <= r.right && y >= r.top && y <= r.bottom;
}

inline bool ContainsLower(std::wstring_view haystack, std::wstring_view needleLower) {
    if (needleLower.empty()) return true;
    return util::ToLower(haystack).find(needleLower) != std::wstring::npos;
}

inline IDWriteTextFormat* CreateTextFormat(
    IDWriteFactory* factory,
    const wchar_t* fontFamily,
    float size,
    DWRITE_FONT_WEIGHT weight,
    DWRITE_TEXT_ALIGNMENT hAlign = DWRITE_TEXT_ALIGNMENT_LEADING,
    DWRITE_PARAGRAPH_ALIGNMENT vAlign = DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
    bool ellipsis = true) {
    IDWriteTextFormat* fmt = nullptr;
    HRESULT hr = factory->CreateTextFormat(
        fontFamily, nullptr, weight, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
        size, sysclean::i18n::LocaleName(), &fmt);
    if (FAILED(hr) || !fmt) {
        factory->CreateTextFormat(
            L"Microsoft YaHei UI", nullptr, weight, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
            size, sysclean::i18n::LocaleName(), &fmt);
    }
    if (fmt) {
        fmt->SetTextAlignment(hAlign);
        fmt->SetParagraphAlignment(vAlign);
        fmt->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
        if (ellipsis) {
            DWRITE_TRIMMING trim = {};
            trim.granularity = DWRITE_TRIMMING_GRANULARITY_CHARACTER;
            IDWriteInlineObject* sign = nullptr;
            if (SUCCEEDED(factory->CreateEllipsisTrimmingSign(fmt, &sign)) && sign) {
                fmt->SetTrimming(&trim, sign);
                sign->Release();
            }
        }
    }
    return fmt;
}

inline std::wstring ItemCountLabel(size_t count) {
    if (count == 1) return i18n::Text(L"1 项");
    return util::FormatCount(count) + i18n::Text(L" 项");
}

inline std::wstring FormatRuleSummary(const RuleResult& r) {
    size_t sel = r.SelectedCount();
    size_t tot = r.items.size();
    uint64_t totalBytes = r.TotalBytes();
    if (totalBytes > 0) {
        return sysclean::i18n::Text(L"已选 ") + util::FormatBytes(r.SelectedBytes()) + L" · " + util::FormatCount(sel) + L"/" + ItemCountLabel(tot);
    }
    return sysclean::i18n::Text(L"已选 ") + util::FormatCount(sel) + L" / " + ItemCountLabel(tot);
}

} // namespace sysclean::ui
