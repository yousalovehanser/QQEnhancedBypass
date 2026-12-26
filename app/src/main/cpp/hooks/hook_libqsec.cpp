#include <jni.h>
#include <dlfcn.h>
#include <string>
#include <ctype.h>
#include "../utils/log.h"
#include "../utils/diag.h"
#include "bytehook.h"

// QSec 反 hook 检测函数的原始指针
static void* (*original_dlopen)(const char*, int) = nullptr;
static void* (*original_dlsym)(void*, const char*) = nullptr;
static int (*original_dladdr)(const void*, Dl_info*) = nullptr;

/**
 * Hook dlopen - 防止 QSec 检测 ByteHook 等 hook 框架
 */
static bool qsec_suspicious_name(const std::string& name) {
    static const char* const kTok[] = {
        "bytehook", "xposed", "lspatch", "lsplant", "vector", "pine", "fpa",
        "substrate", "qfun", "qwish", "epic_vm", "mqwish", "tee_bridge",
        "wxtablet", "hookvip", "xalsace", "autodaily", "dexkit", nullptr
    };
    std::string lower(name);
    for (char& c : lower) c = (char)tolower((unsigned char)c);
    for (int i = 0; kTok[i]; i++) {
        if (lower.find(kTok[i]) != std::string::npos) return true;
    }
    return false;
}

static void* hooked_dlopen(const char* filename, int flag) {
    if (filename) {
        std::string name(filename);
        // 拦截对 hook 框架的检测
        if (qsec_suspicious_name(name)) {
            diag_record("qsec", "dlopen blocked: %.100s", filename);
            LOGI("QSec dlopen blocked: %s", filename);
            return nullptr;
        }
    }
    return original_dlopen(filename, flag);
}

/**
 * Hook dlsym - 防止符号表扫描检测
 */
static void* hooked_dlsym(void* handle, const char* symbol) {
    if (symbol) {
        std::string sym(symbol);
        // 拦截对 hook 相关符号的查询
        if (qsec_suspicious_name(sym) ||
            sym.find("hook") != std::string::npos) {
            diag_record("qsec", "dlsym blocked: %.100s", symbol);
            LOGI("QSec dlsym blocked: %s", symbol);
            return nullptr;
        }
    }
    return original_dlsym(handle, symbol);
}

/**
 * Hook dladdr - 防止地址反查检测 hook 框架
 */
static int hooked_dladdr(const void* addr, Dl_info* info) {
    int ret = original_dladdr(addr, info);

    if (ret != 0 && info && info->dli_fname) {
        std::string fname(info->dli_fname);
        // 如果查到的是 hook 框架或内嵌模块，伪装成系统库
        if (qsec_suspicious_name(fname)) {
            diag_record("qsec", "dladdr spoofed: %.100s", info->dli_fname);
            LOGI("QSec dladdr spoofed: %s -> libc.so", info->dli_fname);
            info->dli_fname = "/system/lib64/libc.so";
            info->dli_fbase = nullptr;
            info->dli_sname = nullptr;
            info->dli_saddr = nullptr;
        }
    }

    return ret;
}

/**
 * 安装 libQSec 的 hook
 */
void install_qsec_hooks() {
    LOGI("Installing libQSec hooks (ByteHook)...");

    // Hook dlopen
    bytehook_stub_t stub = bytehook_hook_single(
        "libQSec.so",
        nullptr,
        "dlopen",
        (void*)hooked_dlopen,
        nullptr,
        (void**)&original_dlopen
    );
    if (stub == nullptr) {
        LOGE("Failed to hook libQSec dlopen");
        diag_record("hook", "qsec dlopen FAIL");
    } else {
        diag_record("hook", "qsec dlopen ok");
    }

    // Hook dlsym
    stub = bytehook_hook_single(
        "libQSec.so",
        nullptr,
        "dlsym",
        (void*)hooked_dlsym,
        nullptr,
        (void**)&original_dlsym
    );
    if (stub == nullptr) {
        LOGE("Failed to hook libQSec dlsym");
        diag_record("hook", "qsec dlsym FAIL");
    } else {
        diag_record("hook", "qsec dlsym ok");
    }

    // Hook dladdr
    stub = bytehook_hook_single(
        "libQSec.so",
        nullptr,
        "dladdr",
        (void*)hooked_dladdr,
        nullptr,
        (void**)&original_dladdr
    );
    if (stub == nullptr) {
        LOGE("Failed to hook libQSec dladdr");
        diag_record("hook", "qsec dladdr FAIL");
    } else {
        diag_record("hook", "qsec dladdr ok");
    }

    LOGI("libQSec hooks installed");
}
