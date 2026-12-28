#include "hook_dl.h"
#include "../utils/log.h"
#include "../utils/diag.h"
#include <bytehook.h>
#include <link.h>
#include <dlfcn.h>
#include <string.h>
#include <ctype.h>
#include <string>

namespace hook_dl {

namespace {

// Tokens that identify our own footprint (LSPatch loader, modules, hook libs).
const char* const kHideTokens[] = {
    "lspatch", "lsplant", "lsposed", "xposed", "bytehook", "native-bypass",
    "dexkit", "qfun", "qwish", "epic_vm", "mqwish", "tee_bridge",
    "wxtablet", "hookvip", "xalsace", "autodaily", nullptr
};

bool is_hidden_lib(const char* name) {
    if (!name || !name[0]) return false;
    std::string lower(name);
    for (char& c : lower) c = (char)tolower((unsigned char)c);
    for (int i = 0; kHideTokens[i]; i++) {
        if (lower.find(kHideTokens[i]) != std::string::npos) return true;
    }
    return false;
}

typedef int (*iterate_cb_t)(struct dl_phdr_info*, size_t, void*);

struct IterCtx {
    iterate_cb_t cb;
    void* data;
};

int proxy_cb(struct dl_phdr_info* info, size_t size, void* data) {
    IterCtx* ctx = (IterCtx*)data;
    if (info && info->dlpi_name && is_hidden_lib(info->dlpi_name)) {
        diag_record("dl", "hid loaded lib: %s", info->dlpi_name);
        return 0; // skip entry, continue iteration
    }
    return ctx->cb(info, size, ctx->data);
}

int fake_dl_iterate_phdr(iterate_cb_t cb, void* data) {
    BYTEHOOK_STACK_SCOPE();
    IterCtx ctx{cb, data};
    return BYTEHOOK_CALL_PREV(fake_dl_iterate_phdr, proxy_cb, &ctx);
}

// 1.0.57: sanitize dladdr() results so stack/backtrace-based probes cannot
// recover liblspatch.so or extracted module APK paths.
int fake_dladdr(const void* addr, Dl_info* info) {
    BYTEHOOK_STACK_SCOPE();
    int r = BYTEHOOK_CALL_PREV(fake_dladdr, addr, info);
    if (r && info && info->dli_fname && is_hidden_lib(info->dli_fname)) {
        diag_record("dl", "dladdr sanitized: %.96s", info->dli_fname);
        static const char* kFakeFname = "/system/lib64/libc.so";
        info->dli_fname = kFakeFname;
        info->dli_sname = nullptr;
        info->dli_saddr = nullptr;
    }
    return r;
}

} // namespace

void install_hooks() {
    LOGI("Installing dl_iterate_phdr hooks (ByteHook)...");

    // 1.0.57: global dl_iterate_phdr hook (all loaded libs, including QQ's own
    // native libs) in addition to the detector libs. Only LSPatch/module entries
    // are filtered, so target detector libs stay visible to QEB itself.
    bytehook_stub_t all_iter = bytehook_hook_all(
        nullptr, "dl_iterate_phdr", (void*)fake_dl_iterate_phdr, nullptr, nullptr);
    if (all_iter == nullptr) {
        LOGW("global dl_iterate_phdr hook not installed");
        diag_record("hook", "dl_iterate_phdr global FAIL");
    } else {
        LOGI("dl_iterate_phdr hooked globally");
        diag_record("hook", "dl_iterate_phdr global ok");
    }

    // 1.0.57: global dladdr hook.
    bytehook_stub_t all_dladdr = bytehook_hook_all(
        nullptr, "dladdr", (void*)fake_dladdr, nullptr, nullptr);
    if (all_dladdr == nullptr) {
        LOGW("global dladdr hook not installed");
        diag_record("hook", "dladdr global FAIL");
    } else {
        LOGI("dladdr hooked globally");
        diag_record("hook", "dladdr global ok");
    }

    if (all_iter == nullptr) {
        // Fallback: per-detector-library hooks if global bytehook is unavailable.
        const char* targets[] = {
            "libfekit.so", "libturingxq.so", "libturingmfa.so",
            "libQSec.so", "libMSFKernel.so", "libmsfbootV2.so", nullptr
        };
        for (int i = 0; targets[i]; i++) {
            bytehook_stub_t stub = bytehook_hook_single(
                targets[i], nullptr, "dl_iterate_phdr",
                (void*)fake_dl_iterate_phdr, nullptr, nullptr);
            if (stub == nullptr) {
                LOGW("dl_iterate_phdr hook not installed for %s", targets[i]);
                diag_record("hook", "dl_iterate_phdr %s FAIL", targets[i]);
            } else {
                LOGI("dl_iterate_phdr hooked in %s", targets[i]);
                diag_record("hook", "dl_iterate_phdr %s ok", targets[i]);
            }
        }
    }
}

} // namespace hook_dl