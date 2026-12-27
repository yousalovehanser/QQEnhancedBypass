#include "hook_deep_native.h"
#include "../utils/log.h"
#include "../utils/diag.h"
#include "hook_libturingxq.h"
#include <link.h>
#include <pthread.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>
#include <sys/mman.h>
#include <atomic>
#include <string>

namespace hook_deep_native {
namespace {

struct LibState {
    const char* name;
    bool patched;
    bool failed;
};

static LibState g_msfboot{"libmsfbootV2.so", false, false};
static LibState g_msfkernel{"libMSFKernel.so", false, false};
static LibState g_turing{"libturingxq.so", false, false};

static bool basename_is(const char* path, const char* name) {
    if (!path || !name) return false;
    const char* slash = strrchr(path, '/');
    const char* base = slash ? slash + 1 : path;
    return strcmp(base, name) == 0;
}

struct FindCtx { const char* name; uintptr_t base; };
static int find_lib_cb(struct dl_phdr_info* info, size_t, void* data) {
    FindCtx* ctx = (FindCtx*)data;
    if (!info || !ctx) return 0;
    if (basename_is(info->dlpi_name, ctx->name)) {
        ctx->base = (uintptr_t)info->dlpi_addr;
        return 1;
    }
    return 0;
}

static uintptr_t find_lib_base(const char* name) {
    FindCtx ctx{name, 0};
    dl_iterate_phdr(find_lib_cb, &ctx);
    return ctx.base;
}

static bool patch_bytes(uintptr_t addr, const uint8_t* expected,
                        const uint8_t* repl, size_t len, const char* tag) {
    if (!addr || !expected || !repl || len == 0) return false;
    if (memcmp((const void*)addr, expected, len) != 0) {
        diag_record("deep", "%s layout mismatch @%p", tag, (void*)addr);
        LOGE("deep patch layout mismatch: %s @%p", tag, (void*)addr);
        return false;
    }
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0) page = 4096;
    uintptr_t ps = addr & ~(uintptr_t)(page - 1);
    uintptr_t pe = (addr + len + page - 1) & ~(uintptr_t)(page - 1);
    if (mprotect((void*)ps, pe - ps, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        diag_record("deep", "%s mprotect fail errno=%d", tag, errno);
        LOGE("deep patch mprotect fail: %s errno=%d", tag, errno);
        return false;
    }
    memcpy((void*)addr, repl, len);
    __builtin___clear_cache((char*)addr, (char*)addr + len);
    mprotect((void*)ps, pe - ps, PROT_READ | PROT_EXEC);
    diag_record("deep", "%s patched @%p", tag, (void*)addr);
    LOGI("deep patch applied: %s @%p", tag, (void*)addr);
    return true;
}

static void try_patch_msfboot(LibState& st) {
    if (st.patched || st.failed) return;
    uintptr_t base = find_lib_base(st.name);
    if (!base) return;
    const uint8_t expected[8] = {0xff,0x83,0x02,0xd1, 0xfd,0x7b,0x04,0xa9};
    const uint8_t repl[8] = {
        0x20,0x00,0x80,0x52, // mov w0, #1
        0xc0,0x03,0x5f,0xd6  // ret
    };
    if (patch_bytes(base + 0x25048, expected, repl, sizeof(repl),
                    "msfbootV2 IsSignatureValid->true")) {
        st.patched = true;
    } else {
        st.failed = true;
    }
}

static void try_patch_msfkernel(LibState& st) {
    if (st.patched || st.failed) return;
    uintptr_t base = find_lib_base(st.name);
    if (!base) return;
    // 0x352d84: ldur w8,[x29,#-0x10]; mov w9,#1; cmp w8,#1; strb w9,[x19,#8]; b.eq 0x352e20
    const uint8_t expected[24] = {
        0x27,0xb2,0x10,0x94, 0xa8,0x03,0x5f,0xb8, 0x29,0x00,0x80,0x52,
        0x1f,0x05,0x00,0x71, 0x69,0x22,0x00,0x39, 0x40,0x04,0x00,0x54
    };
    const uint8_t repl[24] = {
        0x27,0xb2,0x10,0x94, 0xa8,0x03,0x5f,0xb8, 0x29,0x00,0x80,0x52,
        0x1f,0x05,0x00,0x71, 0x69,0x22,0x00,0x39,
        0x22,0x00,0x00,0x14 // b 0x352e20 (unconditional valid branch)
    };
    if (patch_bytes(base + 0x352d84, expected, repl, sizeof(repl),
                    "MSFKernel HandleAppSignature->valid")) {
        st.patched = true;
    } else {
        st.failed = true;
    }
}

static void try_patch_turing(LibState& st) {
    if (st.patched || st.failed) return;
    uintptr_t base = find_lib_base(st.name);
    if (!base) return;
    // 1) ART reflection check return: 0x16a98 cset w0,ne -> mov w0,#1
    const uint8_t exp1[16] = {
        0xff,0x0a,0x00,0x71, 0xa9,0x03,0x5f,0xf8, 0xe0,0x07,0x9f,0x1a, 0x1f,0x01,0x09,0xeb
    };
    const uint8_t rep1[16] = {
        0xff,0x0a,0x00,0x71, 0xa9,0x03,0x5f,0xf8, 0x20,0x00,0x80,0x52, 0x1f,0x01,0x09,0xeb
    };
    if (!patch_bytes(base + 0x16a90, exp1, rep1, sizeof(rep1),
                     "turingxq ArtMethod check->true")) {
        st.failed = true;
        return;
    }
    // 2) sensor collector 0x2d7f8: void fn -> ret
    const uint8_t exp2[4] = {0xff,0x03,0x03,0xd1};
    const uint8_t rep2[4] = {0xc0,0x03,0x5f,0xd6};
    if (!patch_bytes(base + 0x2d7f8, exp2, rep2, sizeof(rep2),
                     "turingxq sensor collect skip")) {
        st.failed = true;
        return;
    }
    // 3) raw syscall wrapper real_syscall @0x46ad0: redirect entry to C hook
    const uint8_t exp3[16] = {
        0xe8,0x03,0x00,0xaa, 0xe0,0x03,0x01,0xaa, 0xe1,0x03,0x02,0xaa, 0xe2,0x03,0x03,0xaa
    };
    uint8_t rep3[16] = {
        0x50,0x00,0x00,0x58, // ldr x16, #8
        0x00,0x02,0x1f,0xd6  // br x16
    };
    uintptr_t hook_addr = (uintptr_t)&hook_deep_real_syscall;
    memcpy(rep3 + 8, &hook_addr, sizeof(hook_addr));
    if (!patch_bytes(base + 0x46ad0, exp3, rep3, sizeof(rep3),
                     "turingxq real_syscall raw-io redirect")) {
        diag_record("deep", "turingxq raw syscall patch skipped");
    }
    st.patched = true;
}

static bool all_done() {
    return (g_msfboot.patched || g_msfboot.failed) &&
           (g_msfkernel.patched || g_msfkernel.failed) &&
           (g_turing.patched || g_turing.failed);
}

static void* poll_thread(void*) {
    LOGI("deep native patch poller started");
    for (int i = 0; i < 3000; i++) { // ~10 min, 200ms interval
        try_patch_msfboot(g_msfboot);
        try_patch_msfkernel(g_msfkernel);
        try_patch_turing(g_turing);
        if (all_done()) {
            LOGI("deep native patch poller finished");
            break;
        }
        usleep(200 * 1000);
    }
    if (!all_done()) {
        diag_record("deep", "poller timeout pending msfboot=%d msfkernel=%d turing=%d",
                    g_msfboot.patched ? 1 : 0,
                    g_msfkernel.patched ? 1 : 0,
                    g_turing.patched ? 1 : 0);
    }
    return nullptr;
}

} // namespace

void install_hooks() {
    LOGI("Installing deep native patch poller...");
    diag_record("deep", "poller armed");
    pthread_t thread;
    if (pthread_create(&thread, nullptr, poll_thread, nullptr) == 0) {
        pthread_detach(thread);
    } else {
        LOGE("Failed to start deep native patch poller");
        diag_record("deep", "poller create failed");
    }
}

} // namespace hook_deep_native
