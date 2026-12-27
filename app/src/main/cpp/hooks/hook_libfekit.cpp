#include "hook_libfekit.h"
#include "../utils/log.h"
#include "../utils/diag.h"
#include <bytehook.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <pthread.h>
#include <set>
#include <string>

namespace hook_libfekit {

/**
 * libfekit.so 的检测函数符号被剥离，无法直接 hook。
 * 策略：拦截它依赖的 libc 系统调用（命令执行、字符串匹配、符号解析）。
 *
 * 1.0.33: 增加去重诊断（diag）记录，并把字符串比对拦截扩展到
 * strcasecmp/strncasecmp/strcasestr（之前只有 strstr）。
 */

static const char* const kSensitive[] = {
    "lspatch", "lsposed", "lsplant", "xposed", "riru", "zygisk",
    "magisk", "frida", "ksu", "fpa", "pine", "vector", "bytehook",
    "native-bypass", "dexkit", "qfun", "qwish", "epic_vm", "mqwish",
    "tee_bridge", "wxtablet", "hookvip", "xalsace", "autodaily", nullptr
};

static bool is_sensitive_token(const char* s) {
    if (!s || !s[0]) return false;
    size_t sl = strlen(s);
    for (int i = 0; kSensitive[i]; i++) {
        if (strcasecmp(s, kSensitive[i]) == 0) return true;
        // 1.0.34: also match full lib/package names containing a token
        // (e.g. "libqfun_zygisk.so", "top.qwish.xposed"), but keep short
        // 3-letter tokens exact-only to avoid false positives.
        size_t tl = strlen(kSensitive[i]);
        if (tl >= 4 && sl >= tl) {
            for (size_t off = 0; off + tl <= sl; off++) {
                if (strncasecmp(s + off, kSensitive[i], tl) == 0) return true;
            }
        }
    }
    return false;
}

static bool plausible_needle(const char* s) {
    if (!s) return false;
    size_t n = strlen(s);
    if (n < 2 || n > 40) return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '_' || c == '-' || c == '.' || c == '/')) return false;
    }
    return true;
}

// Track unique needles FEKit/Turing ask strstr for, to learn the detector's
// keyword list (bounded to 80 distinct needles per session).
static pthread_mutex_t g_needle_mu = PTHREAD_MUTEX_INITIALIZER;
static std::set<std::string> g_seen_needles;

static void note_needle(const char* needle, bool hit) {
    if (!plausible_needle(needle)) return;
    pthread_mutex_lock(&g_needle_mu);
    if (g_seen_needles.size() < 80 && g_seen_needles.insert(needle).second) {
        pthread_mutex_unlock(&g_needle_mu);
        diag_record("fekit", "strstr-check needle=%s hit=%d", needle, hit ? 1 : 0);
        return;
    }
    pthread_mutex_unlock(&g_needle_mu);
}

// system 代理：阻止 root 检测命令
static int fake_system(const char* command) {
    BYTEHOOK_STACK_SCOPE();

    if (command && (strstr(command, "magisk") || strstr(command, "su") ||
                    strstr(command, "mount") || strstr(command, "/proc/mounts"))) {
        diag_record("fekit", "blocked system cmd: %.120s", command);
        LOGI("Blocked system command: %s", command);
        return 0;
    }
    return BYTEHOOK_CALL_PREV(fake_system, command);
}

// popen 代理：阻止管道命令检测
static FILE* fake_popen(const char* command, const char* type) {
    BYTEHOOK_STACK_SCOPE();

    if (command && (strstr(command, "magisk") || strstr(command, "su") ||
                    strstr(command, "grep") || strstr(command, "/proc/mounts"))) {
        diag_record("fekit", "blocked popen cmd: %.120s", command);
        LOGI("Blocked popen command: %s", command);
        return tmpfile();
    }
    return BYTEHOOK_CALL_PREV(fake_popen, command, type);
}

// strstr 代理：仅拦截 libfekit.so 对敏感关键字的匹配
static char* fake_strstr(const char* haystack, const char* needle) {
    BYTEHOOK_STACK_SCOPE();

    char* result = BYTEHOOK_CALL_PREV(fake_strstr, haystack, needle);
    if (needle) {
        note_needle(needle, result != nullptr);
        if (result && is_sensitive_token(needle)) {
            diag_record("fekit", "strstr BLOCK needle=%s haystack=%.80s",
                        needle, haystack ? haystack : "(null)");
            LOGD("Blocked strstr match: %s", needle);
            return nullptr;
        }
    }
    return result;
}

// strcasestr 代理
static char* fake_strcasestr(const char* haystack, const char* needle) {
    BYTEHOOK_STACK_SCOPE();

    char* result = BYTEHOOK_CALL_PREV(fake_strcasestr, haystack, needle);
    if (needle) {
        note_needle(needle, result != nullptr);
        if (result && is_sensitive_token(needle)) {
            diag_record("fekit", "strcasestr BLOCK needle=%s haystack=%.80s",
                        needle, haystack ? haystack : "(null)");
            return nullptr;
        }
    }
    return result;
}

static int fake_strcmp(const char* a, const char* b) {
    BYTEHOOK_STACK_SCOPE();
    if (a && b && a != b && (is_sensitive_token(a) || is_sensitive_token(b))) {
        diag_record("fekit", "strcmp BLOCK a=%.40s b=%.40s", a, b);
        return 1; // pretend "not equal"
    }
    return BYTEHOOK_CALL_PREV(fake_strcmp, a, b);
}

static int fake_strcasecmp(const char* a, const char* b) {
    BYTEHOOK_STACK_SCOPE();
    if (a && b && a != b && (is_sensitive_token(a) || is_sensitive_token(b))) {
        diag_record("fekit", "strcasecmp BLOCK a=%.40s b=%.40s", a, b);
        return 1;
    }
    return BYTEHOOK_CALL_PREV(fake_strcasecmp, a, b);
}

static int fake_strncasecmp(const char* a, const char* b, size_t n) {
    BYTEHOOK_STACK_SCOPE();
    if (a && b && a != b && (is_sensitive_token(a) || is_sensitive_token(b))) {
        diag_record("fekit", "strncasecmp BLOCK a=%.40s b=%.40s", a, b);
        return 1;
    }
    return BYTEHOOK_CALL_PREV(fake_strncasecmp, a, b, n);
}

void install_hooks() {
    LOGI("Installing libfekit hooks (ByteHook)...");

    // 命令执行类：全局拦截（调用频率低，安全）
    bytehook_hook_all(nullptr, "system", (void*)fake_system, nullptr, nullptr);
    bytehook_hook_all(nullptr, "popen", (void*)fake_popen, nullptr, nullptr);

    // 字符串匹配：仅对检测相关库作为调用方拦截，避免全局性能损耗
    const char* targets[] = {
        "libfekit.so", "libturingxq.so", "libturingmfa.so", "libMSFKernel.so", "libmsfbootV2.so", nullptr
    };
    for (int i = 0; targets[i]; i++) {
        int ok = 0, fail = 0;
        if (bytehook_hook_single(targets[i], nullptr, "strstr", (void*)fake_strstr, nullptr, nullptr)) ok++; else fail++;
        if (bytehook_hook_single(targets[i], nullptr, "strcasestr", (void*)fake_strcasestr, nullptr, nullptr)) ok++; else fail++;
        if (bytehook_hook_single(targets[i], nullptr, "strcmp", (void*)fake_strcmp, nullptr, nullptr)) ok++; else fail++;
        if (bytehook_hook_single(targets[i], nullptr, "strcasecmp", (void*)fake_strcasecmp, nullptr, nullptr)) ok++; else fail++;
        if (bytehook_hook_single(targets[i], nullptr, "strncasecmp", (void*)fake_strncasecmp, nullptr, nullptr)) ok++; else fail++;
        diag_record("hook", "fekit sym %s ok=%d fail=%d", targets[i], ok, fail);
    }

    LOGI("libfekit hooks installed");
}

} // namespace hook_libfekit