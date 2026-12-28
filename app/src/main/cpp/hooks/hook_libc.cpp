#include "hook_libc.h"
#include "../utils/log.h"
#include "../utils/diag.h"
#include <bytehook.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <dlfcn.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <stdlib.h>
#include <ctype.h>
#include <string>
#include <set>
#include <pthread.h>
#include <limits.h>

namespace hook_libc {

// 直接从 libc 取到的真实函数指针（绕过 PLT，避免在辅助函数里再次触发 hook 造成递归）
static FILE* (*real_fopen)(const char*, const char*) = nullptr;
static char* (*real_fgets)(char*, int, FILE*) = nullptr;
static struct dirent* (*real_readdir)(DIR*) = nullptr;
static thread_local bool t_in_filter = false;

// Model identity returned by __system_property_get("ro.product.*") when model
// spoof is enabled. Written from Java before install_hooks() starts.
static bool g_model_spoof_enabled = false;
static char g_model_value[96] = {0};
static char g_brand_value[96] = {0};
static char g_manufacturer_value[96] = {0};
static char g_device_value[96] = {0};

static void copy_device_value(char* dst, size_t dst_size, const char* src) {
    if (!dst || dst_size == 0) return;
    if (!src) {
        dst[0] = 0;
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_size) len = dst_size - 1;
    memcpy(dst, src, len);
    dst[len] = 0;
}

static void ensure_real_funcs() {
    if (!real_fopen) {
        real_fopen = (FILE* (*)(const char*, const char*))dlsym(RTLD_NEXT, "fopen");
    }
    if (!real_fgets) {
        real_fgets = (char* (*)(char*, int, FILE*))dlsym(RTLD_NEXT, "fgets");
    }
    if (!real_readdir) {
        real_readdir = (struct dirent* (*)(DIR*))dlsym(RTLD_NEXT, "readdir");
    }
}

static const char* const kBlacklist[] = {
    // Third-party hook/root frameworks (distinctive tokens only; do NOT use
    // short tokens like "fpa"/"ksu"/"pine" as substrings because randomized
    // /data/app/~~xxxx~~ paths can contain them and hiding the APK causes crash).
    "lspatch", "lsposed", "xposed", "riru", "zygisk", "edxposed", "lsplant",
    "magisk", "kernelsu", "supersu", "superuser", "shamiko",
    "frida", "substrate", "libdalvikloader", "libandroidcydia",
    "vector-manager", "vb2060.vector", "vb2060.pine",
    // OUR OWN injection footprint (never leak it in filtered proc files)
    "libnative-bypass", "libbytehook", "bytehook", "xalsace", "qq_hook",
    nullptr
};

// 1.0.34: module footprint tokens. These are only hidden from QQ's detection
// libraries (single-lib hooks) and from sanitized /proc files. They must NOT
// be applied by the global libc `access` hook: doing so in 1.0.33 made QFun /
// QWish's own file checks fail with ENOENT (see [proc] hidden access logs).
static const char* const kModuleBlacklist[] = {
    "qfun", "qwish", "epic_vm", "mqwish", "tee_bridge", "wxtablet",
    "hookvip", "autodaily", "dexkit",
    nullptr
};

static bool contains_any_token(const std::string& lower, const char* const* tokens) {
    for (int i = 0; tokens[i]; i++) {
        if (lower.find(tokens[i]) != std::string::npos) return true;
    }
    return false;
}

static bool line_has_blacklist(const char* line) {
    if (!line) return false;
    std::string lower(line);
    for (char& c : lower) c = (char)tolower((unsigned char)c);
    return contains_any_token(lower, kBlacklist)
        || contains_any_token(lower, kModuleBlacklist);
}

static bool ends_with(const std::string& s, const char* suffix) {
    size_t n = strlen(suffix);
    return s.size() >= n && s.compare(s.size() - n, n, suffix) == 0;
}

// Paths that must look non-existent to root/hook framework checks.
// with_modules=true also hides LSPatch module footprint (only pass true from
// hooks that are restricted to QQ's detection libraries).
static bool is_hidden_path(const char* path, bool with_modules) {
    if (!path || !path[0]) return false;
    std::string lower(path);
    for (char& c : lower) c = (char)tolower((unsigned char)c);

    if (lower.find("/data/adb") != std::string::npos) return true;
    if (lower.find("/system/xposed") != std::string::npos) return true;
    if (lower.find("/data/local/tmp/frida") != std::string::npos) return true;
    if (lower.find("re.frida.server") != std::string::npos) return true;
    if (lower.find("vector-manager") != std::string::npos) return true;
    if (ends_with(lower, "/su") || lower == "su") return true;
    if (ends_with(lower, "/ksu") || lower == "ksu") return true;
    if (contains_any_token(lower, kBlacklist)) return true;
    if (with_modules && contains_any_token(lower, kModuleBlacklist)) return true;
    return false;
}

static bool is_hidden_path(const char* path) {
    // Backwards-compatible default: base framework tokens only.
    return is_hidden_path(path, false);
}

enum ProcKind { PROC_NONE, PROC_MAPS, PROC_SMAPS, PROC_MOUNTINFO, PROC_MOUNTS, PROC_STATUS, PROC_ENVIRON, PROC_CMDLINE };

static ProcKind proc_kind(const char* path) {
    if (!path) return PROC_NONE;
    if (strncmp(path, "/proc/", 6) != 0) return PROC_NONE;

    std::string p(path);
    if (p == "/proc/self/maps" || p == "/proc/thread-self/maps" || ends_with(p, "/maps")) {
        return PROC_MAPS;
    }
    if (p == "/proc/self/smaps" || ends_with(p, "/smaps")) return PROC_SMAPS;
    if (p == "/proc/self/mountinfo" || ends_with(p, "/mountinfo")) return PROC_MOUNTINFO;
    if (p == "/proc/self/mounts" || ends_with(p, "/mounts")) return PROC_MOUNTS;
    if (p == "/proc/self/status" || ends_with(p, "/status")) return PROC_STATUS;
    if (p == "/proc/self/environ" || ends_with(p, "/environ")) return PROC_ENVIRON;
    // /proc/self/cmdline is read by QQ's own ProcessCheck, allow it; other
    // pids' cmdline is used to enumerate root managers, so filter it.
    if (ends_with(p, "/cmdline") && p != "/proc/self/cmdline"
        && p != "/proc/thread-self/cmdline") {
        return PROC_CMDLINE;
    }
    return PROC_NONE;
}

static const char* proc_kind_name(ProcKind kind) {
    switch (kind) {
        case PROC_MAPS: return "maps";
        case PROC_SMAPS: return "smaps";
        case PROC_MOUNTINFO: return "mountinfo";
        case PROC_MOUNTS: return "mounts";
        case PROC_STATUS: return "status";
        case PROC_ENVIRON: return "environ";
        case PROC_CMDLINE: return "cmdline";
        default: return "proc";
    }
}

// 1.0.35: aggregate hidden /proc lines instead of emitting one diag entry per
// line. In 1.0.34 a single startup maps/smaps read produced >130 NDIAG lines
// and saturated the 160-entry diag ring, hiding every later fekit/turing hit.
struct ProcHideAgg {
    int total = 0;
    int framework = 0;
    int module = 0;
    int storage = 0;
    int other = 0;
};

static std::set<std::string> g_logged_hidden_paths;
static pthread_mutex_t g_hidden_path_mu = PTHREAD_MUTEX_INITIALIZER;

static void note_hidden_proc_line(const char* kind, const char* line, ProcHideAgg& agg) {
    if (!line || !line[0]) return;
    std::string lower(line);
    for (char& c : lower) c = (char)tolower((unsigned char)c);
    agg.total++;
    if (contains_any_token(lower, kBlacklist)) agg.framework++;
    else if (contains_any_token(lower, kModuleBlacklist)) agg.module++;
    else if (lower.find("/storage/emulated") != std::string::npos
             || lower.find("/sdcard") != std::string::npos) agg.storage++;
    else agg.other++;

    std::string trimmed(line);
    while (!trimmed.empty() && (trimmed.back() == '\n' || trimmed.back() == '\r')) {
        trimmed.pop_back();
    }
    std::string path;
    size_t sp = trimmed.find_last_of(" \t");
    if (sp != std::string::npos) {
        std::string tail = trimmed.substr(sp + 1);
        if (!tail.empty() && tail[0] == '/') path = tail;
    }
    if (path.empty()) path = trimmed;
    if (path.size() > 140) path = path.substr(0, 140);

    pthread_mutex_lock(&g_hidden_path_mu);
    bool fresh = false;
    if (g_logged_hidden_paths.size() < 40 && g_logged_hidden_paths.insert(path).second) {
        fresh = true;
    }
    pthread_mutex_unlock(&g_hidden_path_mu);
    if (fresh) {
        diag_record("proc", "hid %s: %s", kind, path.c_str());
    }
}

static void flush_hidden_agg(ProcKind kind, const ProcHideAgg& agg) {
    if (agg.total <= 0) return;
    diag_record("proc", "hid %s total=%d fw=%d mod=%d storage=%d other=%d",
                proc_kind_name(kind), agg.total, agg.framework, agg.module,
                agg.storage, agg.other);
}

// Read a sensitive /proc file through the REAL libc fopen and write a sanitized
// temporary stream (maps/smaps/mountinfo filtered, status TracerPid -> 0).
static FILE* build_filtered_proc(const char* path, ProcKind kind) {
    ensure_real_funcs();
    if (!real_fopen || !real_fgets) return nullptr;

    FILE* real = real_fopen(path, "r");
    if (!real) return nullptr;

    FILE* fake = tmpfile();
    if (!fake) {
        fclose(real);
        return nullptr;
    }

    if (kind == PROC_ENVIRON || kind == PROC_CMDLINE) {
        char buf[8192];
        size_t n = fread(buf, 1, sizeof(buf) - 1, real);
        buf[n] = 0;
        std::string lower(buf, n);
        for (char& c : lower) c = (char)tolower((unsigned char)c);
        bool bad = contains_any_token(lower, kBlacklist)
                || contains_any_token(lower, kModuleBlacklist);
        if (!bad) {
            fwrite(buf, 1, n, fake);
        } else {
            ProcHideAgg agg;
            note_hidden_proc_line(proc_kind_name(kind), proc_kind_name(kind), agg);
        }
        fclose(real);
        rewind(fake);
        return fake;
    }

    char line[1024];
    bool skip_smaps_block = false;
    ProcHideAgg agg;
    while (real_fgets(line, sizeof(line), real)) {
        if (kind == PROC_STATUS) {
            if (strncmp(line, "TracerPid:", 10) == 0) {
                fputs("TracerPid:\t0\n", fake);
            } else {
                fputs(line, fake);
            }
            continue;
        }

        if (kind == PROC_SMAPS) {
            bool header = line[0] != ' ' && line[0] != '\t'
                && ((line[0] >= '0' && line[0] <= '9')
                    || ((line[0] | 0x20) >= 'a' && (line[0] | 0x20) <= 'f'));
            if (header) {
                skip_smaps_block = line_has_blacklist(line);
                if (skip_smaps_block) {
                    note_hidden_proc_line("smaps", line, agg);
                } else {
                    fputs(line, fake);
                }
                continue;
            }
            // Continuation lines belong to the previous mapping header.
            if (skip_smaps_block) continue;
            fputs(line, fake);
            continue;
        }

        // /proc/self/maps (one mapping per line), mountinfo/mounts (one mount per line)
        if (!line_has_blacklist(line)) {
            fputs(line, fake);
        } else if (kind == PROC_MAPS || kind == PROC_MOUNTINFO || kind == PROC_MOUNTS) {
            note_hidden_proc_line(proc_kind_name(kind), line, agg);
        }
    }

    flush_hidden_agg(kind, agg);
    fclose(real);
    rewind(fake);
    return fake;
}

static bool is_suspicious_needle(const void* needle, size_t len) {
    if (!needle || len == 0 || len > 96) return false;
    char buf[100];
    memcpy(buf, needle, len);
    buf[len] = 0;
    for (size_t i = 0; i < len; i++) {
        buf[i] = (char)tolower((unsigned char)buf[i]);
    }
    if (strcmp(buf, "su") == 0 || strcmp(buf, "ksu") == 0 ||
        strcmp(buf, "fpa") == 0 || strcmp(buf, "pine") == 0 ||
        strcmp(buf, "vector") == 0) {
        return true;
    }
    for (int i = 0; kBlacklist[i]; i++) {
        if (strstr(buf, kBlacklist[i])) return true;
    }
    for (int i = 0; kModuleBlacklist[i]; i++) {
        if (strstr(buf, kModuleBlacklist[i])) return true;
    }
    return false;
}

// fopen 代理：重定向 maps/smaps/mountinfo/mounts/status
static FILE* fake_fopen(const char* path, const char* mode) {
    BYTEHOOK_STACK_SCOPE();

    ProcKind kind = proc_kind(path);
    if (kind != PROC_NONE && !t_in_filter) {
        diag_record("proc", "intercepted fopen: %s", path ? path : "?");
        LOGI("Intercepted fopen: %s", path);
        t_in_filter = true;
        FILE* fake = build_filtered_proc(path, kind);
        t_in_filter = false;
        if (fake) return fake;
    }
    return BYTEHOOK_CALL_PREV(fake_fopen, path, mode);
}

// open 代理：敏感 proc 文件返回过滤后的临时 fd（供 libc 之外的直接 open 使用）
static int fake_open(const char* pathname, int flags, ...) {
    BYTEHOOK_STACK_SCOPE();

    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }

    if (is_hidden_path(pathname, true)) {
        diag_record("proc", "hidden open: %.120s", pathname ? pathname : "?");
        errno = ENOENT;
        return -1;
    }

    ProcKind kind = proc_kind(pathname);
    if (kind != PROC_NONE && !t_in_filter) {
        diag_record("proc", "intercepted open: %s", pathname);
        t_in_filter = true;
        FILE* fake = build_filtered_proc(pathname, kind);
        t_in_filter = false;
        if (fake) {
            int fd = dup(fileno(fake));
            fclose(fake);
            if (fd >= 0) {
                lseek(fd, 0, SEEK_SET);
                LOGI("Intercepted open: %s", pathname);
                return fd;
            }
        }
    }
    return BYTEHOOK_CALL_PREV(fake_open, pathname, flags, mode);
}

static int fake_open_2(const char* pathname, int flags) {
    BYTEHOOK_STACK_SCOPE();

    if (is_hidden_path(pathname, true)) {
        diag_record("proc", "hidden __open_2: %.120s", pathname ? pathname : "?");
        errno = ENOENT;
        return -1;
    }

    ProcKind kind = proc_kind(pathname);
    if (kind != PROC_NONE && !t_in_filter) {
        t_in_filter = true;
        FILE* fake = build_filtered_proc(pathname, kind);
        t_in_filter = false;
        if (fake) {
            int fd = dup(fileno(fake));
            fclose(fake);
            if (fd >= 0) {
                lseek(fd, 0, SEEK_SET);
                LOGI("Intercepted __open_2: %s", pathname);
                return fd;
            }
        }
    }
    return BYTEHOOK_CALL_PREV(fake_open_2, pathname, flags);
}

static int fake_openat_2(int dirfd, const char* pathname, int flags) {
    BYTEHOOK_STACK_SCOPE();

    if (is_hidden_path(pathname, true)) {
        errno = ENOENT;
        return -1;
    }

    ProcKind kind = proc_kind(pathname);
    if (kind != PROC_NONE && !t_in_filter) {
        t_in_filter = true;
        FILE* fake = build_filtered_proc(pathname, kind);
        t_in_filter = false;
        if (fake) {
            int fd = dup(fileno(fake));
            fclose(fake);
            if (fd >= 0) {
                lseek(fd, 0, SEEK_SET);
                LOGI("Intercepted __openat_2: %s", pathname);
                return fd;
            }
        }
    }
    return BYTEHOOK_CALL_PREV(fake_openat_2, dirfd, pathname, flags);
}

static int fake_openat(int dirfd, const char* pathname, int flags, ...) {
    BYTEHOOK_STACK_SCOPE();

    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }

    if (is_hidden_path(pathname, true)) {
        errno = ENOENT;
        return -1;
    }

    ProcKind kind = proc_kind(pathname);
    if (kind != PROC_NONE && !t_in_filter) {
        t_in_filter = true;
        FILE* fake = build_filtered_proc(pathname, kind);
        t_in_filter = false;
        if (fake) {
            int fd = dup(fileno(fake));
            fclose(fake);
            if (fd >= 0) {
                lseek(fd, 0, SEEK_SET);
                LOGI("Intercepted openat: %s", pathname);
                return fd;
            }
        }
    }
    return BYTEHOOK_CALL_PREV(fake_openat, dirfd, pathname, flags, mode);
}

// fgets 代理：伪造 TracerPid 为 0（兜底未走 fake_fopen 的 FILE*）
static char* fake_fgets(char* s, int size, FILE* stream) {
    BYTEHOOK_STACK_SCOPE();

    char* result = BYTEHOOK_CALL_PREV(fake_fgets, s, size, stream);
    if (result && s && strncmp(s, "TracerPid:", 10) == 0) {
        snprintf(s, size, "TracerPid:\t0\n");
    }
    return result;
}

// readlink 代理：隐藏进程真实路径
static ssize_t fake_readlink(const char* path, char* buf, size_t bufsiz) {
    BYTEHOOK_STACK_SCOPE();

    if (path && strcmp(path, "/proc/self/exe") == 0) {
        const char* fake_path = "/system/bin/app_process64";
        size_t len = strlen(fake_path);
        if (len > bufsiz) len = bufsiz;
        memcpy(buf, fake_path, len);
        return (ssize_t)len;
    }
    ssize_t ret = BYTEHOOK_CALL_PREV(fake_readlink, path, buf, bufsiz);
    if (ret > 0 && buf && bufsiz > 1) {
        // 1.0.57: /proc/self/fd/* and map_files links may point at
        // .../cache/lspatch/<module>.apk or base.apk!/assets/lspatch/...
        size_t n = (size_t)ret;
        if (n >= bufsiz) n = bufsiz - 1;
        char tmp[PATH_MAX + 1];
        if (n > PATH_MAX) n = PATH_MAX;
        memcpy(tmp, buf, n);
        tmp[n] = 0;
        if (line_has_blacklist(tmp)) {
            diag_record("proc", "hidden readlink: %.120s", tmp);
            errno = ENOENT;
            return -1;
        }
    }
    return ret;
}

// access 代理：隐藏可疑文件
static int fake_access(const char* pathname, int mode) {
    BYTEHOOK_STACK_SCOPE();

    // Global hook: only hide framework paths. Module footprint tokens would
    // break QFun/QWish's own file operations inside the QQ process.
    if (is_hidden_path(pathname, false)) {
        diag_record("proc", "hidden access: %.120s", pathname ? pathname : "?");
        LOGD("Hidden path access: %s", pathname);
        errno = ENOENT;
        return -1;
    }
    return BYTEHOOK_CALL_PREV(fake_access, pathname, mode);
}

static int fake_stat(const char* pathname, struct stat* buf) {
    BYTEHOOK_STACK_SCOPE();
    if (is_hidden_path(pathname, true)) {
        diag_record("proc", "hidden stat: %.120s", pathname ? pathname : "?");
        errno = ENOENT;
        return -1;
    }
    return BYTEHOOK_CALL_PREV(fake_stat, pathname, buf);
}

static int fake_statfs(const char* pathname, struct statfs* buf) {
    BYTEHOOK_STACK_SCOPE();
    if (is_hidden_path(pathname, true)) {
        diag_record("proc", "hidden statfs: %.120s", pathname ? pathname : "?");
        errno = ENOENT;
        return -1;
    }
    return BYTEHOOK_CALL_PREV(fake_statfs, pathname, buf);
}

static const char* const kEnvBlacklist[] = {
    "magisk", "kernelsu", "ksu", "lsposed", "lspatch", "xposed", "zygisk",
    "frida", "riru", "shamiko", "apatch", "substrate", nullptr
};

static char* fake_getenv(const char* name) {
    BYTEHOOK_STACK_SCOPE();
    if (name) {
        char lower[128];
        size_t n = strnlen(name, sizeof(lower) - 1);
        for (size_t i = 0; i < n; i++) lower[i] = (char)tolower((unsigned char)name[i]);
        lower[n] = 0;
        for (int i = 0; kEnvBlacklist[i]; i++) {
            if (strstr(lower, kEnvBlacklist[i])) {
                diag_record("proc", "hidden getenv: %.100s", name);
                return nullptr;
            }
        }
    }
    return BYTEHOOK_CALL_PREV(fake_getenv, name);
}

static int fake_lstat(const char* pathname, struct stat* buf) {
    BYTEHOOK_STACK_SCOPE();
    if (is_hidden_path(pathname, true)) {
        diag_record("proc", "hidden lstat: %.120s", pathname ? pathname : "?");
        errno = ENOENT;
        return -1;
    }
    return BYTEHOOK_CALL_PREV(fake_lstat, pathname, buf);
}

static DIR* fake_opendir(const char* name) {
    BYTEHOOK_STACK_SCOPE();
    if (is_hidden_path(name, true)) {
        errno = ENOENT;
        return nullptr;
    }
    return BYTEHOOK_CALL_PREV(fake_opendir, name);
}

static bool is_suspicious_dir_name(const char* name) {
    if (!name || !name[0]) return false;
    char lower[256];
    size_t n = strnlen(name, sizeof(lower) - 1);
    memcpy(lower, name, n);
    lower[n] = 0;
    for (size_t i = 0; i < n; i++) lower[i] = (char)tolower((unsigned char)lower[i]);
    if (strcmp(lower, "su") == 0 || strcmp(lower, "ksu") == 0 ||
        strcmp(lower, "fpa") == 0 || strcmp(lower, "pine") == 0 ||
        strcmp(lower, "vector") == 0) {
        return true;
    }
    for (int i = 0; kBlacklist[i]; i++) {
        if (strstr(lower, kBlacklist[i])) return true;
    }
    for (int i = 0; kModuleBlacklist[i]; i++) {
        if (strstr(lower, kModuleBlacklist[i])) return true;
    }
    return false;
}

static struct dirent* fake_readdir(DIR* dirp) {
    BYTEHOOK_STACK_SCOPE();
    ensure_real_funcs();
    struct dirent* ent = nullptr;
    do {
        ent = real_readdir ? real_readdir(dirp)
                           : BYTEHOOK_CALL_PREV(fake_readdir, dirp);
    } while (ent && is_suspicious_dir_name(ent->d_name));
    return ent;
}

static void* fake_memmem(const void* haystack, size_t haystacklen,
                         const void* needle, size_t needlelen) {
    BYTEHOOK_STACK_SCOPE();
    if (is_suspicious_needle(needle, needlelen)) {
        LOGD("Blocked memmem needle of %zu bytes", needlelen);
        return nullptr;
    }
    return BYTEHOOK_CALL_PREV(fake_memmem, haystack, haystacklen, needle, needlelen);
}

void set_model_spoof(const char* model, const char* brand,
                     const char* manufacturer, const char* device,
                     bool enabled) {
    copy_device_value(g_model_value, sizeof(g_model_value), model);
    copy_device_value(g_brand_value, sizeof(g_brand_value), brand);
    copy_device_value(g_manufacturer_value, sizeof(g_manufacturer_value), manufacturer);
    copy_device_value(g_device_value, sizeof(g_device_value), device);
    g_model_spoof_enabled = enabled;
    LOGI("Model spoof native config: enabled=%d model=%s brand=%s manufacturer=%s device=%s",
         enabled ? 1 : 0, g_model_value, g_brand_value, g_manufacturer_value, g_device_value);
}

// __system_property_get proxy: keep native readers of ro.product.* consistent
// with the Java Build/SystemProperties override when model spoof is enabled.
static int fake_system_property_get(const char* name, char* value) {
    BYTEHOOK_STACK_SCOPE();
    if (g_model_spoof_enabled && name && value) {
        const char* replacement = nullptr;
        if (strcmp(name, "ro.product.model") == 0) replacement = g_model_value;
        else if (strcmp(name, "ro.product.brand") == 0) replacement = g_brand_value;
        else if (strcmp(name, "ro.product.manufacturer") == 0) replacement = g_manufacturer_value;
        else if (strcmp(name, "ro.product.device") == 0) replacement = g_device_value;
        if (replacement && replacement[0]) {
            size_t len = strlen(replacement);
            if (len > 91) len = 91; // PROP_VALUE_MAX is 92 including NUL
            memcpy(value, replacement, len);
            value[len] = 0;
            return (int)len;
        }
    }
    return BYTEHOOK_CALL_PREV(fake_system_property_get, name, value);
}

bool is_hidden_path_for_detector(const char* path) {
    return is_hidden_path(path, true);
}

int open_filtered_proc_fd(const char* path) {
    ProcKind kind = proc_kind(path);
    if (kind == PROC_NONE) return -1;
    if (t_in_filter) return -1;
    t_in_filter = true;
    FILE* fake = build_filtered_proc(path, kind);
    t_in_filter = false;
    if (!fake) return -1;
    int fd = dup(fileno(fake));
    fclose(fake);
    if (fd >= 0) lseek(fd, 0, SEEK_SET);
    return fd;
}

void install_hooks() {
    LOGI("Installing libc hooks (ByteHook)...");
    ensure_real_funcs();

    // Globals kept from 1.0.13 (proven stable).
    bytehook_hook_all(nullptr, "fopen", (void*)fake_fopen, nullptr, nullptr);
    bytehook_hook_all(nullptr, "fgets", (void*)fake_fgets, nullptr, nullptr);
    bytehook_hook_all(nullptr, "readlink", (void*)fake_readlink, nullptr, nullptr);
    bytehook_hook_all(nullptr, "access", (void*)fake_access, nullptr, nullptr);
    // Model spoof only replaces four exact ro.product.* names; pass-through
    // otherwise. Hooked globally because PROP APIs live in libc.
    if (g_model_spoof_enabled) {
        bytehook_hook_all(nullptr, "__system_property_get",
                          (void*)fake_system_property_get, nullptr, nullptr);
    }

    // New 1.0.15 hooks are restricted to QQ's native detection libraries instead
    // of global libc. Hooking open/stat/opendir/readdir/memmem globally can
    // destabilize ART/QQ startup and hides randomized /data/app paths.
    const char* targets[] = {
        "libfekit.so", "libturingxq.so", "libturingmfa.so",
        "libMSFKernel.so", "libQSec.so", "libmsfbootV2.so", nullptr
    };
    const char* symbols[] = {
        "open", "openat", "__open_2", "__openat_2",
        "stat", "lstat", "statfs", "getenv", "opendir", "readdir", "memmem", nullptr
    };
    for (int t = 0; targets[t]; t++) {
        for (int s = 0; symbols[s]; s++) {
            bytehook_hook_single(targets[t], nullptr, symbols[s],
                (void*)(strcmp(symbols[s], "open") == 0 ? (void*)fake_open :
                        strcmp(symbols[s], "openat") == 0 ? (void*)fake_openat :
                        strcmp(symbols[s], "__open_2") == 0 ? (void*)fake_open_2 :
                        strcmp(symbols[s], "__openat_2") == 0 ? (void*)fake_openat_2 :
                        strcmp(symbols[s], "stat") == 0 ? (void*)fake_stat :
                        strcmp(symbols[s], "lstat") == 0 ? (void*)fake_lstat :
                        strcmp(symbols[s], "statfs") == 0 ? (void*)fake_statfs :
                        strcmp(symbols[s], "getenv") == 0 ? (void*)fake_getenv :
                        strcmp(symbols[s], "opendir") == 0 ? (void*)fake_opendir :
                        strcmp(symbols[s], "readdir") == 0 ? (void*)fake_readdir :
                        (void*)fake_memmem),
                nullptr, nullptr);
        }
    }

    LOGI("libc hooks installed (single-lib open/openat/stat/lstat/opendir/readdir/memmem)");
}


} // namespace hook_libc
