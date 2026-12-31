#include "ui/i18n.hpp"

#include <algorithm>
#include <atomic>
#include <map>
#include <iterator>
#include <string>
#include <vector>

namespace sysclean::i18n {
namespace {
struct Entry { const wchar_t* source; const wchar_t* english; };
constexpr Entry entries[] = {
#include "ui/i18n/strings_engine.inc"
#include "ui/i18n/strings_cleaner.inc"
#include "ui/i18n/strings_migration.inc"
#include "ui/i18n/strings_history.inc"
#include "ui/i18n/strings_tools.inc"
#if __has_include("ui/i18n/history_migration.inc")
#include "ui/i18n/history_migration.inc"
#endif
#if __has_include("ui/i18n/tools.inc")
#include "ui/i18n/tools.inc"
#endif
#if __has_include("ui/i18n/tabs.inc")
#include "ui/i18n/tabs.inc"
#endif
#if __has_include("ui/i18n/space.inc")
#include "ui/i18n/space.inc"
#endif
#if __has_include("ui/i18n/shell.inc")
#include "ui/i18n/shell.inc"
#endif


};
using Map = std::map<std::wstring_view,const wchar_t*,std::less<>>;
const Map& Catalog() {
    static const Map data=[]{
        Map m;
        for(const auto& e:entries)m.emplace(e.source,e.english);
        return m;
    }();
    return data;
}
std::atomic<Preference> preference{Preference::System};
std::atomic<Language> language{Language::Chinese};
constexpr wchar_t kPreferenceKey[]=L"Software\\SysClean\\UI";
constexpr wchar_t kPreferenceValue[]=L"LanguagePreference";
bool IsEnglish() noexcept { return language.load(std::memory_order_relaxed)==Language::English; }
void Apply(Preference p) noexcept {
    preference.store(p,std::memory_order_relaxed);
    language.store(Resolve(p,GetUserDefaultUILanguage()),std::memory_order_relaxed);
    SetThreadUILanguage(DialogLanguage());
}
const wchar_t* Lookup(std::wstring_view source) {
    const auto& table=Catalog();auto it=table.find(source);
    return it==table.end()?nullptr:it->second;
}
}
Preference CurrentPreference() noexcept { return preference.load(std::memory_order_relaxed); }
Language CurrentLanguage() noexcept { return language.load(std::memory_order_relaxed); }
Preference DecodePreference(unsigned raw) noexcept {
    return raw==static_cast<unsigned>(Preference::Chinese)?Preference::Chinese:
        raw==static_cast<unsigned>(Preference::English)?Preference::English:Preference::System;
}
Language Resolve(Preference wanted,LANGID systemUI) noexcept {
    if(wanted==Preference::Chinese)return Language::Chinese;
    if(wanted==Preference::English)return Language::English;
    // Windows UI language, not formatting/keyboard/region locale.
    if(PRIMARYLANGID(systemUI)==LANG_CHINESE &&
       (SUBLANGID(systemUI)==SUBLANG_CHINESE_SIMPLIFIED||
        SUBLANGID(systemUI)==SUBLANG_CHINESE_SINGAPORE))return Language::Chinese;
    // Unsupported UI languages, including traditional Chinese, fall back to
    // English rather than falsely claiming a supported translation.
    return Language::English;
}
void Initialize() {
    DWORD value=0,size=sizeof(value),type=0;
    const LONG result=RegGetValueW(HKEY_CURRENT_USER,kPreferenceKey,kPreferenceValue,RRF_RT_REG_DWORD,&type,&value,&size);
    Apply(result==ERROR_SUCCESS&&size==sizeof(value)?DecodePreference(value):Preference::System);
}
bool SetPreference(Preference wanted) {
    if(DecodePreference(static_cast<unsigned>(wanted))!=wanted)return false;
    HKEY key=nullptr;
    LONG result=RegCreateKeyExW(HKEY_CURRENT_USER,kPreferenceKey,0,nullptr,0,KEY_SET_VALUE,nullptr,&key,nullptr);
    if(result!=ERROR_SUCCESS)return false;
    DWORD value=static_cast<DWORD>(wanted);
    result=RegSetValueExW(key,kPreferenceValue,0,REG_DWORD,reinterpret_cast<const BYTE*>(&value),sizeof(value));
    RegCloseKey(key);
    if(result!=ERROR_SUCCESS)return false;
    Apply(wanted);
    return true;
}
bool RefreshSystemLanguage() {
    if(CurrentPreference()!=Preference::System)return false;
    const auto before=CurrentLanguage();Apply(Preference::System);
    return before!=CurrentLanguage();
}
void SetForTest(Language value) noexcept {language.store(value,std::memory_order_relaxed);}
const wchar_t* LocaleName() noexcept {return IsEnglish()?L"en-US":L"zh-CN";}
LANGID DialogLanguage() noexcept {return IsEnglish()?MAKELANGID(LANG_ENGLISH,SUBLANG_ENGLISH_US):MAKELANGID(LANG_CHINESE,SUBLANG_CHINESE_SIMPLIFIED);}
const wchar_t* Text(const wchar_t* source) noexcept {
    if(!source)return L"";
    if(!IsEnglish())return source;
    try {if(const auto* value=Lookup(source))return value;}catch(...){}
    return source;
}
std::wstring Retranslate(std::wstring_view existing) {
    if (!existing.empty()) {
        static const Map reverse = [] {
            Map m;
            for (const auto& e : entries) {
                m.emplace(e.source, e.source);
                m.emplace(e.english, e.source);
            }
            return m;
        }();
        auto it = reverse.find(existing);
        if (it != reverse.end()) return Text(it->second);
    }
    return std::wstring(existing);
}
std::wstring Display(std::wstring_view source) {
    if(IsEnglish())if(const auto* value=Lookup(source))return value;
    return std::wstring(source);
}
std::wstring Diagnostic(std::wstring_view source) {
    if(!IsEnglish())return std::wstring(source);
    if(const auto* value=Lookup(source))return value;
    // Only consume an exact leading application phrase that includes an
    // explicit trailing delimiter/space. Never do interior substring search.
    // That preserves dynamically appended paths, IDs, commands and diagnostics
    // even when they contain characters identical to an interface phrase.
    size_t longest=0;const wchar_t* replacement=nullptr;
    for(const auto& e:entries){
        std::wstring_view prefix(e.source);
        if(prefix.size()<2||prefix.size()<=longest||prefix.size()>=source.size())continue;
        wchar_t end=prefix.back();
        if(end!=L' '&&end!=L':'&&end!=L'：'&&end!=L'\n'&&end!=L'('&&end!=L'（')continue;
        if(source.starts_with(prefix)){longest=prefix.size();replacement=e.english;}
    }
    return replacement?std::wstring(replacement)+std::wstring(source.substr(longest)):std::wstring(source);
}
int LocalizedMessageBox(HWND parent,LPCWSTR message,LPCWSTR caption,UINT flags) {
    const auto text=Diagnostic(message?std::wstring_view(message):std::wstring_view());
    return MessageBoxExW(parent,text.c_str(),Text(caption),flags,DialogLanguage());
}
bool SelfTest(std::string& diagnostics) {
    const auto old=CurrentLanguage();struct Reset{Language lang;~Reset(){SetForTest(lang);}} reset{old};
    auto fail=[&](const char* what){diagnostics=std::string("i18n self-test failed: ")+what;return false;};
    if(Resolve(Preference::System,MAKELANGID(LANG_CHINESE,SUBLANG_CHINESE_SIMPLIFIED))!=Language::Chinese||
       Resolve(Preference::System,MAKELANGID(LANG_CHINESE,SUBLANG_CHINESE_SINGAPORE))!=Language::Chinese||
       Resolve(Preference::System,MAKELANGID(LANG_JAPANESE,SUBLANG_DEFAULT))!=Language::English||
       Resolve(Preference::System,MAKELANGID(LANG_CHINESE,SUBLANG_CHINESE_TRADITIONAL))!=Language::English||
       Resolve(Preference::English,MAKELANGID(LANG_CHINESE,SUBLANG_CHINESE_SIMPLIFIED))!=Language::English||
       Resolve(Preference::Chinese,MAKELANGID(LANG_ENGLISH,SUBLANG_ENGLISH_US))!=Language::Chinese||
       DecodePreference(999)!=Preference::System)return fail("locale selection");
    if(Catalog().size()!=std::size(entries))return fail("duplicate source keys");
    for(const auto& e:entries)if(!*e.source||!*e.english)return fail("empty catalog entry");
    SetForTest(Language::Chinese);
    if(std::wstring_view(Text(L"语言"))!=L"语言")return fail("Chinese source");
    SetForTest(Language::English);
    if(std::wstring_view(Text(L"语言"))!=L"Language"||std::wstring_view(Text(L"sys_temp"))!=L"sys_temp"||Display(L"__untranslated_key__")!=L"__untranslated_key__")return fail("English exact and fallback");
    const std::wstring opaque=L"C:\\Sample\\清理\\System 语言.txt";
    if(Display(opaque)!=opaque||Diagnostic(opaque)!=opaque||
        Diagnostic(L"无效的注册表路径: "+opaque)!=std::wstring(L"Invalid registry path: ")+opaque)return fail("opaque dynamic suffix");
    diagnostics="i18n self-test passed (locale, preference decode, immutable catalog, exact fallback, opaque suffix; no preference writes)";
    return true;
}
}
