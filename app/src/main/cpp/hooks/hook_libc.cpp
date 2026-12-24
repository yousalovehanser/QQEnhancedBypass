#include "hook_libc.h"
#include "../utils/log.h"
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
#include <ctype.h>
#include <string>

namespace hook_libc {

// 直接从 libc 取到的真实函数指针（绕过 PLT，避免在辅助函数里再次触发 hook 造成递归）
static FILE* (*real_fopen)(const char*, const char*) = nullptr;
static char* (*real_fgets)(char*, int, FILE*) = nullptr;

static void ensure_real_funcs() {
    if (!real_fopen) {
        real_fopen = (FILE* (*)(const char*, const char*))dlsym(RTLD_NEXT, "fopen");
    }
    if (!real_fgets) {
        real_fgets = (char* (*)(char*, int, FILE*))dlsym(RTLD_NEXT, "fgets");
    }
}

static const char* const kBlacklist[] = {
    // Third-party hook/root frameworks
    "lspatch", "lsposed", "xposed", "riru", "zygisk", "edxposed", "lsplant",
    "libdalvikloader", "libandroidcydia", "magisk", "ksu", "kernelsu",
    "supersu", "superuser", "shamiko",
    // OUR OWN injection footprint (never leak it in filtered proc files)
    "libnative-bypass", "libbytehook", "bytehook", "xalsace", "qq_hook",
    nullptr
};

static bool line_has_blacklist(const char* line) {
    if (!line) return false;
    std::string lower(line);
    for (char& c : lower) c = (char)tolower((unsigned char)c);
    for (int i = 0; kBlacklist[i]; i++) {
        if (lower.find(kBlacklist[i]) != std::string::npos) return true;
    }
    return false;
}

static bool ends_with(const std::string& s, const char* suffix) {
    size_t n = strlen(suffix);
    return s.size() >= n && s.compare(s.size() - n, n, suffix) == 0;
}

// Paths that must look non-existent to root/hook framework checks.
static bool is_hidden_path(const char* path) {
    if (!path || !path[0]) return false;
    std::string lower(path);
    for (char& c : lower) c = (char)tolower((unsigned char)c);

    if (lower.find("/data/adb") != std::string::npos) return true;
    if (lower.find("/system/xposed") != std::string::npos) return true;
    if (lower.find("/data/local/tmp/frida") != std::string::npos) return true;
    if (lower.find("re.frida.server") != std::string::npos) return true;
    if (lower.find("vector-manager") != std::string::npos) return true;
    if (ends_with(lower, "/su") || lower == "su") return true;
    for (int i = 0; kBlacklist[i]; i++) {
        if (lower.find(kBlacklist[i]) != std::string::npos) return true;
    }
    return false;
}

enum ProcKind { PROC_NONE, PROC_MAPS, PROC_SMAPS, PROC_MOUNTINFO, PROC_MOUNTS, PROC_STATUS };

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
    return PROC_NONE;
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

    char line[1024];
    bool skip_smaps_block = false;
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
                if (!skip_smaps_block) fputs(line, fake);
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
        }
    }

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
    for (int i = 0; kBlacklist[i]; i++) {
        if (strstr(buf, kBlacklist[i])) return true;
    }
    return false;
}

// fopen 代理：重定向 maps/smaps/mountinfo/mounts/status
static FILE* fake_fopen(const char* path, const char* mode) {
    BYTEHOOK_STACK_SCOPE();

    ProcKind kind = proc_kind(path);
    if (kind != PROC_NONE) {
        LOGI("Intercepted fopen: %s", path);
        FILE* fake = build_filtered_proc(path, kind);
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

    if (is_hidden_path(pathname)) {
        errno = ENOENT;
        return -1;
    }

    ProcKind kind = proc_kind(pathname);
    if (kind != PROC_NONE) {
        FILE* fake = build_filtered_proc(pathname, kind);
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

static int fake_openat(int dirfd, const char* pathname, int flags, ...) {
    BYTEHOOK_STACK_SCOPE();

    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }

    if (is_hidden_path(pathname)) {
        errno = ENOENT;
        return -1;
    }

    ProcKind kind = proc_kind(pathname);
    if (kind != PROC_NONE) {
        FILE* fake = build_filtered_proc(pathname, kind);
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
    return BYTEHOOK_CALL_PREV(fake_readlink, path, buf, bufsiz);
}

// access 代理：隐藏可疑文件
static int fake_access(const char* pathname, int mode) {
    BYTEHOOK_STACK_SCOPE();

    if (is_hidden_path(pathname)) {
        LOGD("Hidden path access: %s", pathname);
        errno = ENOENT;
        return -1;
    }
    return BYTEHOOK_CALL_PREV(fake_access, pathname, mode);
}

static int fake_stat(const char* pathname, struct stat* buf) {
    BYTEHOOK_STACK_SCOPE();
    if (is_hidden_path(pathname)) {
        errno = ENOENT;
        return -1;
    }
    return BYTEHOOK_CALL_PREV(fake_stat, pathname, buf);
}

static int fake_lstat(const char* pathname, struct stat* buf) {
    BYTEHOOK_STACK_SCOPE();
    if (is_hidden_path(pathname)) {
        errno = ENOENT;
        return -1;
    }
    return BYTEHOOK_CALL_PREV(fake_lstat, pathname, buf);
}

static DIR* fake_opendir(const char* name) {
    BYTEHOOK_STACK_SCOPE();
    if (is_hidden_path(name)) {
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
    for (int i = 0; kBlacklist[i]; i++) {
        if (strlen(kBlacklist[i]) >= 4 && strstr(lower, kBlacklist[i])) return true;
    }
    return false;
}

static struct dirent* fake_readdir(DIR* dirp) {
    BYTEHOOK_STACK_SCOPE();
    struct dirent* ent = nullptr;
    do {
        ent = BYTEHOOK_CALL_PREV(fake_readdir, dirp);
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

void install_hooks() {
    LOGI("Installing libc hooks (ByteHook)...");
    ensure_real_funcs();

    bytehook_hook_all(nullptr, "fopen", (void*)fake_fopen, nullptr, nullptr);
    bytehook_hook_all(nullptr, "fgets", (void*)fake_fgets, nullptr, nullptr);
    bytehook_hook_all(nullptr, "readlink", (void*)fake_readlink, nullptr, nullptr);
    bytehook_hook_all(nullptr, "access", (void*)fake_access, nullptr, nullptr);
    bytehook_hook_all(nullptr, "open", (void*)fake_open, nullptr, nullptr);
    bytehook_hook_all(nullptr, "openat", (void*)fake_openat, nullptr, nullptr);
    bytehook_hook_all(nullptr, "stat", (void*)fake_stat, nullptr, nullptr);
    bytehook_hook_all(nullptr, "lstat", (void*)fake_lstat, nullptr, nullptr);
    bytehook_hook_all(nullptr, "opendir", (void*)fake_opendir, nullptr, nullptr);
    bytehook_hook_all(nullptr, "readdir", (void*)fake_readdir, nullptr, nullptr);
    bytehook_hook_all(nullptr, "memmem", (void*)fake_memmem, nullptr, nullptr);

    LOGI("libc hooks installed (fopen/open/openat/stat/lstat/opendir/readdir/memmem)");
}

} // namespace hook_libc