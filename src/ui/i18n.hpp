#pragma once

#include <windows.h>
#include <string>
#include <string_view>

namespace sysclean::i18n {

enum class Preference : unsigned { System = 0, Chinese = 1, English = 2 };
enum class Language : unsigned { Chinese = 1, English = 2 };

// Initialize only the interactive GUI. Non-interactive CLI/API and existing
// persisted records retain their canonical language and serialization.
void Initialize();
Preference CurrentPreference() noexcept;
Language CurrentLanguage() noexcept;
Preference DecodePreference(unsigned raw) noexcept;
Language Resolve(Preference wanted, LANGID systemUI) noexcept;
bool SetPreference(Preference wanted);
bool RefreshSystemLanguage();
void SetForTest(Language language) noexcept;
const wchar_t* LocaleName() noexcept;
LANGID DialogLanguage() noexcept;

// Text is only for literal UI phrases. The returned pointer remains valid for
// the lifetime of the process. Display is the exact-only equivalent for
// canonical presentation fields. Diagnostic accepts known engine messages;
// translates a recognized leading phrase and preserves its opaque suffix.
// Never pass user-entered names, filesystem paths, commands, registry keys or
// IDs to these functions. Concatenate literals with opaque data afterwards.
const wchar_t* Text(const wchar_t* source) noexcept;
std::wstring Retranslate(std::wstring_view existing);
std::wstring Display(std::wstring_view source);
std::wstring Diagnostic(std::wstring_view source);
int LocalizedMessageBox(HWND parent, LPCWSTR message, LPCWSTR caption, UINT flags);
bool SelfTest(std::string& diagnostics);

}
