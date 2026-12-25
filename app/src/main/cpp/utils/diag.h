#ifndef NATIVE_BYPASS_DIAG_H
#define NATIVE_BYPASS_DIAG_H

#include <string>

// Lightweight, deduplicated native diagnostics ring. The native side logs only
// to logcat, which is NOT part of the exported module log file. To make the
// 1.0.33 observation data visible in the user's exported log, hook hot paths
// record short aggregated lines here and Java polls diag_drain() periodically.
void diag_record(const char* category, const char* fmt, ...)
    __attribute__((format(printf, 2, 3)));

// Returns newly-changed entries joined by '\n' ("" when nothing changed).
std::string diag_drain();

#endif // NATIVE_BYPASS_DIAG_H