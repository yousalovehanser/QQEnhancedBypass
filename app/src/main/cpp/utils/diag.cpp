#include "diag.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include <map>
#include <vector>

namespace {

const size_t kMaxEntries = 160;
const size_t kMaxLen = 200;

pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
std::map<std::string, int> g_seen;
std::map<std::string, int> g_reported;
std::vector<std::string> g_order;

} // namespace

void diag_record(const char* category, const char* fmt, ...) {
    char body[160];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);

    char line[kMaxLen];
    snprintf(line, sizeof(line), "[%s] %s", category ? category : "?", body);

    pthread_mutex_lock(&g_mu);
    auto it = g_seen.find(line);
    if (it != g_seen.end()) {
        it->second++;
    } else if (g_order.size() < kMaxEntries) {
        g_order.emplace_back(line);
        g_seen[line] = 1;
    }
    pthread_mutex_unlock(&g_mu);
}

std::string diag_drain() {
    std::string out;
    pthread_mutex_lock(&g_mu);
    for (const auto& key : g_order) {
        int seen = g_seen[key];
        int reported = g_reported[key];
        if (seen == reported) continue;
        if (!out.empty()) out.push_back('\n');
        if (seen > 1) {
            char prefix[24];
            snprintf(prefix, sizeof(prefix), "x%d ", seen);
            out += prefix;
        }
        out += key;
        g_reported[key] = seen;
    }
    pthread_mutex_unlock(&g_mu);
    return out;
}