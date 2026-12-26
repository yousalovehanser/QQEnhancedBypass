#include "diag.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include <deque>
#include <map>
#include <string>

namespace {

// 1.0.35: fixed ring. In 1.0.34 once kMaxEntries unique lines were recorded,
// every later NEW line was silently dropped (startup maps/smaps flooded it).
// Now the oldest entry is evicted so recent hook hits stay visible.
const size_t kMaxEntries = 160;
const size_t kMaxLen = 240;

struct DiagEntry {
    int seen;
    int reported;
};

pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
std::map<std::string, DiagEntry> g_entries;
std::deque<std::string> g_order;

} // namespace

void diag_record(const char* category, const char* fmt, ...) {
    char body[200];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);

    char line[kMaxLen];
    snprintf(line, sizeof(line), "[%s] %s", category ? category : "?", body);

    pthread_mutex_lock(&g_mu);
    auto it = g_entries.find(line);
    if (it != g_entries.end()) {
        it->second.seen++;
    } else {
        while (g_order.size() >= kMaxEntries) {
            const std::string& oldest = g_order.front();
            g_entries.erase(oldest);
            g_order.pop_front();
        }
        g_order.emplace_back(line);
        g_entries[line] = DiagEntry{1, 0};
    }
    pthread_mutex_unlock(&g_mu);
}

std::string diag_drain() {
    std::string out;
    pthread_mutex_lock(&g_mu);
    for (const auto& key : g_order) {
        auto it = g_entries.find(key);
        if (it == g_entries.end()) continue;
        int seen = it->second.seen;
        int reported = it->second.reported;
        if (seen == reported) continue;
        if (!out.empty()) out.push_back('\n');
        if (seen > 1) {
            char prefix[24];
            snprintf(prefix, sizeof(prefix), "x%d ", seen);
            out += prefix;
        }
        out += key;
        it->second.reported = seen;
    }
    pthread_mutex_unlock(&g_mu);
    return out;
}
