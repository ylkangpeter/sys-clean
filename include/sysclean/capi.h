#pragma once

#ifdef __cplusplus
extern "C" {
#endif

// Runs a system scan and returns a newly allocated UTF-8 JSON report.
// Pass categoryFilterCsv = nullptr or "" to scan all categories.
// Caller must release the returned string via sysclean_free_string().
char* sysclean_scan_json(const char* categoryFilterCsv);

// Runs a scan + cleanup for the specified categories and returns a UTF-8 JSON report.
// flags: bit 0 (1) = include Moderate rules, bit 1 (2) = use Recycle Bin, bit 2 (4) = dry run.
// Caller must release the returned string via sysclean_free_string().
char* sysclean_clean_json(const char* categoryFilterCsv, int flags);

// Releases memory returned by sysclean_scan_json / sysclean_clean_json.
void sysclean_free_string(char* ptr);

#ifdef __cplusplus
}
#endif
