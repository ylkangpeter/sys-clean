#pragma once

#ifndef SYSCLEAN_API
#if defined(_WIN32) && defined(SYSCLEAN_BUILD_DLL)
#define SYSCLEAN_API __declspec(dllexport)
#else
#define SYSCLEAN_API
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

// Runs a system scan and returns a newly allocated UTF-8 JSON report.
// Pass categoryFilterCsv = nullptr or "" to scan all categories.
// Non-empty CSV strings with any invalid or empty token are rejected and return
// a newly allocated structured error JSON object (never silently falling back to all).
// Caller must release the returned string via sysclean_free_string().
SYSCLEAN_API char* sysclean_scan_json(const char* categoryFilterCsv);

// Runs a scan + cleanup for the specified categories and returns a UTF-8 JSON report.
// Pass categoryFilterCsv = nullptr or "" to clean all categories.
// Non-empty CSV strings with any invalid or empty token, or flags with unsupported
// bits outside (1 | 2 | 4), return a newly allocated structured error JSON object.
// flags: bit 0 (1) = include Moderate rules, bit 1 (2) = use Recycle Bin, bit 2 (4) = dry run.
// Caller must release the returned string via sysclean_free_string().
SYSCLEAN_API char* sysclean_clean_json(const char* categoryFilterCsv, int flags);

// Releases memory returned by sysclean_scan_json / sysclean_clean_json.
SYSCLEAN_API void sysclean_free_string(char* ptr);

#ifdef __cplusplus
}
#endif
