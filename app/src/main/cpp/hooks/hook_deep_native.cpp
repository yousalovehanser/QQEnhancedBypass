#include "hook_deep_native.h"
#include "../utils/log.h"
#include "../utils/diag.h"
#include "hook_libturingxq.h"
#include <link.h>
#include <dlfcn.h>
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

static bool patch_bytes_raw(uintptr_t addr, const uint8_t* repl,
                            size_t len, const char* tag) {
    if (!addr || !repl || len == 0) return false;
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

static bool patch_bytes(uintptr_t addr, const uint8_t* expected,
                        const uint8_t* repl, size_t len, const char* tag) {
    if (!addr || !expected || !repl || len == 0) return false;
    if (memcmp((const void*)addr, expected, len) != 0) {
        diag_record("deep", "%s layout mismatch @%p", tag, (void*)addr);
        LOGE("deep patch layout mismatch: %s @%p", tag, (void*)addr);
        return false;
    }
    return patch_bytes_raw(addr, repl, len, tag);
}

static void try_patch_msfboot(LibState& st) {
    if (st.patched || st.failed) return;
    uintptr_t base = find_lib_base(st.name);
    if (!base) return;
    const uint8_t repl[8] = {
        0x20,0x00,0x80,0x52, // mov w0, #1
        0xc0,0x03,0x5f,0xd6  // ret
    };
    // 1) Resolve exported symbol directly (stable across QQ versions).
    void* h = dlopen(st.name, RTLD_NOW | RTLD_NOLOAD);
    if (!h) h = dlopen(st.name, RTLD_NOW);
    void* sym = h ? dlsym(h, "_ZN12CMSFJavaUtil16IsSignatureValidEP7_JNIEnvP8_jobject") : nullptr;
    if (sym) {
        uintptr_t a = (uintptr_t)sym;
        uint32_t first = 0;
        memcpy(&first, (const void*)a, sizeof(first));
        if (first == 0xd10283ffu) { // sub sp, sp, #0x20
            if (patch_bytes_raw(a, repl, sizeof(repl),
                    "msfbootV2 IsSignatureValid->true(dlsym)")) {
                st.patched = true;
                return;
            }
        }
    }
    // 2) Version-specific offsets (9350: 0x25048, 9266: 0x135c4).
    const uint8_t prologue[4] = {0xff,0x83,0x02,0xd1};
    struct Cand { uintptr_t off; const char* tag; };
    const Cand cands[] = {
        {0x25048, "msfbootV2 IsSignatureValid->true(9350)"},
        {0x135c4, "msfbootV2 IsSignatureValid->true(9266)"},
    };
    for (const Cand& c : cands) {
        uintptr_t a = base + c.off;
        if (memcmp((const void*)a, prologue, sizeof(prologue)) != 0) continue;
        if (patch_bytes_raw(a, repl, sizeof(repl), c.tag)) {
            st.patched = true;
            return;
        }
    }
    diag_record("deep", "msfbootV2 IsSignatureValid layout mismatch (dlsym+offsets)");
    LOGE("deep patch layout mismatch: msfbootV2 IsSignatureValid (dlsym+offsets)");
    st.failed = true;
}

static void try_patch_msfkernel(LibState& st) {
    if (st.patched || st.failed) return;
    uintptr_t base = find_lib_base(st.name);
    if (!base) return;
    // 9.3.50 0x352d84: ldur w8,[x29,#-0x10]; mov w9,#1; cmp w8,#1; strb w9,[x19,#8]; b.eq 0x352e20
    const uint8_t expected[24] = {
        0x27,0xb2,0x10,0x94, 0xa8,0x03,0x5f,0xb8, 0x29,0x00,0x80,0x52,
        0x1f,0x05,0x00,0x71, 0x69,0x22,0x00,0x39, 0x40,0x04,0x00,0x54
    };
    const uint8_t repl[24] = {
        0x27,0xb2,0x10,0x94, 0xa8,0x03,0x5f,0xb8, 0x29,0x00,0x80,0x52,
        0x1f,0x05,0x00,0x71, 0x69,0x22,0x00,0x39,
        0x22,0x00,0x00,0x14 // b 0x352e20 (unconditional valid branch)
    };
    uintptr_t a9350 = base + 0x352d84;
    if (memcmp((const void*)a9350, expected, sizeof(expected)) == 0) {
        if (patch_bytes_raw(a9350, repl, sizeof(repl),
                "MSFKernel HandleAppSignature->valid(9350)")) {
            st.patched = true;
            return;
        }
    }
    // 9.2.66 0x1dfcd4: ldr w8,[sp,#0x20]; cmp w8,#1; b.eq 0x1dfd64 -> unconditional valid branch
    const uint8_t exp9266ctx[8] = {
        0xe8,0x23,0x40,0xb9, 0x1f,0x05,0x00,0x71
    };
    uintptr_t a9266 = base + 0x1dfcdc;
    if (memcmp((const void*)(a9266 - 8), exp9266ctx, sizeof(exp9266ctx)) == 0) {
        const uint8_t expb[4] = {0x40,0x04,0x00,0x54};
        const uint8_t repb[4] = {0x22,0x00,0x00,0x14};
        if (patch_bytes(a9266, expb, repb, sizeof(repb),
                "MSFKernel HandleAppSignature->valid(9266)")) {
            st.patched = true;
            return;
        }
    }
    diag_record("deep", "MSFKernel HandleAppSignature layout mismatch (9350+9266 patterns)");
    LOGE("deep patch layout mismatch: MSFKernel HandleAppSignature");
    st.failed = true;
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
