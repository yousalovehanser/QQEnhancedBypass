/*
 * qqeb native hook (minimal test module)
 *
 * 目标：QQ 9.3.50 libfekit.so 自校验强制返回 true。
 *   - 0x3a3258 wrapper -> 0x3958b4 (APK Sig Block 42 / 腾讯证书校验)
 *   - 0x3a31e8 wrapper -> 0x395de8 (META-INF/MANIFEST.MF + qself.dat 校验)
 *
 * 做法：运行时定位 libfekit.so 基址，校验两个 wrapper 的原始 20 字节与
 * QQ 9.3.50 完全一致后，把 wrapper 前 16 字节替换成
 *   ldr x16, #8 ; br x16 ; <hook 地址>
 * hook 内部先调用原函数拿到真实返回值（写入诊断日志/计数器），然后固定返回 1。
 *
 * 该文件不依赖 libc/NDK 头文件，使用原始 syscall 做 mprotect，
 * dl_iterate_phdr 由 Android bionic libc 在加载时解析。
 */
#include <jni.h>

#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4

#define WRAPPER_ZIP_OFF 0x3a31e8UL
#define WRAPPER_SIG_OFF 0x3a3258UL
#define TARGET_ZIP_OFF  0x395de8UL
#define TARGET_SIG_OFF  0x3958b4UL

/* 原始 20 字节（5 条指令）用于确认当前 libfekit.so 版本布局匹配 */
static const unsigned char kZipWrapperOrig[20] = {
    0xFE, 0x0F, 0x1F, 0xF8, 0xFF, 0xCA, 0xFF, 0x97,
    0x00, 0x00, 0x00, 0x12, 0xFE, 0x07, 0x41, 0xF8,
    0xC0, 0x03, 0x5F, 0xD6
};
static const unsigned char kSigWrapperOrig[20] = {
    0xFE, 0x0F, 0x1F, 0xF8, 0x96, 0xC9, 0xFF, 0x97,
    0x00, 0x00, 0x00, 0x12, 0xFE, 0x07, 0x41, 0xF8,
    0xC0, 0x03, 0x5F, 0xD6
};

struct dl_phdr_info_min {
    unsigned long dlpi_addr;
    const char* dlpi_name;
    const void* dlpi_phdr;
    unsigned short dlpi_phnum;
};

extern int dl_iterate_phdr(int (*cb)(struct dl_phdr_info_min*, unsigned long, void*), void* data);

/* ---------- 极小工具函数（不依赖 libc） ---------- */

static int c_contains(const char* hay, const char* needle) {
    if (!hay || !needle) return 0;
    for (; *hay; hay++) {
        const char* h = hay;
        const char* n = needle;
        while (*h && *n && *h == *n) { h++; n++; }
        if (!*n) return 1;
    }
    return 0;
}

static unsigned long c_strlen(const char* s) {
    unsigned long n = 0;
    if (!s) return 0;
    while (s[n]) n++;
    return n;
}

static void buf_append(char* dst, int* pos, int cap, const char* s) {
    if (!s) return;
    while (*s && *pos < cap - 1) dst[(*pos)++] = *s++;
    dst[*pos] = 0;
}

static void buf_append_ulong(char* dst, int* pos, int cap, unsigned long v) {
    char tmp[24];
    int n = 0;
    if (v == 0) { tmp[n++] = '0'; }
    else {
        while (v > 0 && n < 22) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
    }
    while (n > 0 && *pos < cap - 1) dst[(*pos)++] = tmp[--n];
    dst[*pos] = 0;
}

static void buf_append_hex(char* dst, int* pos, int cap, unsigned long v) {
    const char* hx = "0123456789abcdef";
    char tmp[18];
    int n = 0;
    if (v == 0) { tmp[n++] = '0'; }
    else {
        while (v > 0 && n < 16) { tmp[n++] = hx[v & 0xF]; v >>= 4; }
    }
    while (n > 0 && *pos < cap - 1) dst[(*pos)++] = tmp[--n];
    dst[*pos] = 0;
}

/* ---------- 原始 syscall ---------- */

static long raw_mprotect(unsigned long addr, unsigned long len, long prot) {
    register long x0 __asm__("x0") = (long)addr;
    register long x1 __asm__("x1") = (long)len;
    register long x2 __asm__("x2") = prot;
    register long x8 __asm__("x8") = 226; /* __NR_mprotect */
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x8)
                     : "memory", "cc");
    return x0;
}

static void flush_icache_range(unsigned long addr, unsigned long len) {
    unsigned long ctr = 0;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    unsigned long dsize = 4UL << (ctr & 0xF);
    unsigned long isize = 4UL << ((ctr >> 16) & 0xF);
    unsigned long p = addr & ~(dsize - 1);
    for (; p < addr + len; p += dsize) {
        __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
    }
    __asm__ volatile("dsb ish" ::: "memory");
    p = addr & ~(isize - 1);
    for (; p < addr + len; p += isize) {
        __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
    }
    __asm__ volatile("dsb ish" ::: "memory");
    __asm__ volatile("isb" ::: "memory");
}

/* ---------- 状态与诊断 ---------- */

/* state: 0=等待 libfekit, 1=已强制 true, 2=布局不匹配, 3=读取失败, 4=mprotect 失败 */
static volatile int g_state = 0;
static volatile unsigned long g_base = 0;
static volatile long g_err = 0;

/* idx: 0=sig calls 1=sig true 2=sig false 3=zip calls 4=zip true 5=zip false */
static volatile unsigned long g_counters[6];

static char g_diag[8192];
static volatile int g_diag_len = 0;
static volatile int g_diag_lock = 0;

static void diag_lock(void) {
    while (__atomic_exchange_n(&g_diag_lock, 1, __ATOMIC_ACQUIRE)) {
        /* spin */
    }
}
static void diag_unlock(void) {
    __atomic_store_n(&g_diag_lock, 0, __ATOMIC_RELEASE);
}

static void diag_line(const char* line, int len) {
    diag_lock();
    int cur = g_diag_len;
    if (cur + len + 1 < (int)sizeof(g_diag)) {
        for (int i = 0; i < len; i++) g_diag[cur + i] = line[i];
        g_diag[cur + len] = '\n';
        g_diag_len = cur + len + 1;
        g_diag[g_diag_len] = 0;
    }
    diag_unlock();
}

static void diag_log_three(const char* tag, const char* num, unsigned long callno,
                           int orig, const char* path) {
    char buf[320];
    int pos = 0;
    buf_append(buf, &pos, sizeof(buf), tag);
    buf_append(buf, &pos, sizeof(buf), " #");
    buf_append(buf, &pos, sizeof(buf), num);
    buf_append(buf, &pos, sizeof(buf), " call=");
    buf_append_ulong(buf, &pos, sizeof(buf), callno);
    buf_append(buf, &pos, sizeof(buf), " orig=");
    buf_append(buf, &pos, sizeof(buf), orig ? "true" : "false");
    buf_append(buf, &pos, sizeof(buf), " ret=true");
    if (path && path[0]) {
        buf_append(buf, &pos, sizeof(buf), " path=");
        int plen = 0;
        while (path[plen] && plen < 160 && pos < (int)sizeof(buf) - 1) {
            char c = path[plen++];
            if (c == '\n' || c == '\r') c = ' ';
            buf[pos++] = c;
        }
        buf[pos] = 0;
    }
    diag_line(buf, pos);
}

static void diag_log_bytes(const char* tag, const unsigned char* data, int len) {
    const char* hx = "0123456789abcdef";
    char buf[128];
    int pos = 0;
    buf_append(buf, &pos, sizeof(buf), tag);
    for (int i = 0; i < len && pos < (int)sizeof(buf) - 3; i++) {
        buf[pos++] = hx[(data[i] >> 4) & 0xF];
        buf[pos++] = hx[data[i] & 0xF];
    }
    buf[pos] = 0;
    diag_line(buf, pos);
}

/* ---------- 查找 libfekit 基址 ---------- */

static int find_libfekit_cb(struct dl_phdr_info_min* info, unsigned long size, void* data) {
    (void)size;
    unsigned long* out = (unsigned long*)data;
    if (!info || !info->dlpi_name) return 0;
    if (c_contains(info->dlpi_name, "libfekit.so")) {
        *out = (unsigned long)info->dlpi_addr;
        return 1;
    }
    return 0;
}

static unsigned long find_libfekit_base(void) {
    unsigned long base = 0;
    dl_iterate_phdr(find_libfekit_cb, &base);
    return base;
}

/* ---------- 原始函数指针与强制 true hook ---------- */

typedef int (*sig_verify_fn)(const char* path);
typedef int (*zip_verify_fn)(void* ctx, const void* path);

static sig_verify_fn g_orig_sig = 0;
static zip_verify_fn g_orig_zip = 0;

static void copy_path_from_libcpp_string(const void* p, char* out, int cap) {
    out[0] = 0;
    if (!p) return;
    const unsigned char* b = (const unsigned char*)p;
    const char* data;
    unsigned long len;
    if (b[0] & 1) {
        len = *(const unsigned long*)((const char*)p + 8);
        data = *(const char* const*)((const char*)p + 0x10);
    } else {
        len = (unsigned long)(b[0] >> 1);
        data = (const char*)p + 1;
    }
    if (!data) return;
    if (len > (unsigned long)(cap - 1)) len = (unsigned long)(cap - 1);
    int i = 0;
    for (; i < (int)len; i++) {
        char c = data[i];
        if (c == 0) break;
        if (c == '\n' || c == '\r') c = ' ';
        out[i] = c;
    }
    out[i] = 0;
}

static int hook_sig_verify(const char* path) {
    int orig = g_orig_sig ? g_orig_sig(path) : 0;
    unsigned long callno = __atomic_add_fetch(&g_counters[0], 1, __ATOMIC_RELAXED);
    if (orig) __atomic_add_fetch(&g_counters[1], 1, __ATOMIC_RELAXED);
    else __atomic_add_fetch(&g_counters[2], 1, __ATOMIC_RELAXED);

    static int last_orig = -1;
    int prev = __atomic_exchange_n(&last_orig, orig, __ATOMIC_RELAXED);
    if (callno <= 5 || prev != orig || (callno % 100) == 0) {
        char num[16];
        int np = 0;
        unsigned long v = callno;
        char tmp[24]; int tn = 0;
        if (!v) tmp[tn++] = '0';
        while (v > 0 && tn < 22) { tmp[tn++] = (char)('0' + (v % 10)); v /= 10; }
        while (tn > 0) num[np++] = tmp[--tn];
        num[np] = 0;
        diag_log_three("[qqeb] sig", num, callno, orig, path);
    }
    return 1; /* 强制返回 true */
}

static int hook_zip_verify(void* ctx, const void* path) {
    int orig = g_orig_zip ? g_orig_zip(ctx, path) : 0;
    unsigned long callno = __atomic_add_fetch(&g_counters[3], 1, __ATOMIC_RELAXED);
    if (orig) __atomic_add_fetch(&g_counters[4], 1, __ATOMIC_RELAXED);
    else __atomic_add_fetch(&g_counters[5], 1, __ATOMIC_RELAXED);

    static int last_orig = -1;
    int prev = __atomic_exchange_n(&last_orig, orig, __ATOMIC_RELAXED);
    if (callno <= 5 || prev != orig || (callno % 100) == 0) {
        char pathbuf[192];
        copy_path_from_libcpp_string(path, pathbuf, sizeof(pathbuf));
        char num[16];
        int np = 0; unsigned long v = callno;
        char tmp[24]; int tn = 0;
        if (!v) tmp[tn++] = '0';
        while (v > 0 && tn < 22) { tmp[tn++] = (char)('0' + (v % 10)); v /= 10; }
        while (tn > 0) num[np++] = tmp[--tn];
        num[np] = 0;
        diag_log_three("[qqeb] zip", num, callno, orig, pathbuf);
    }
    return 1; /* 强制返回 true */
}

/* ---------- 布局检查与打补丁 ---------- */

static int bytes_eq(const unsigned char* a, const unsigned char* b, int n) {
    for (int i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

static void write_stub(unsigned long addr, void* fn) {
    unsigned int insns[2];
    insns[0] = 0x58000050u; /* ldr x16, #8 */
    insns[1] = 0xD61F0200u; /* br x16 */
    unsigned int* p = (unsigned int*)addr;
    p[0] = insns[0];
    p[1] = insns[1];
    unsigned long f = (unsigned long)fn;
    unsigned long* lit = (unsigned long*)(addr + 8);
    *lit = f;
}

static int try_patch(void) {
    if (g_state == 1) return 1;
    unsigned long base = find_libfekit_base();
    if (!base) return 0;

    unsigned long zip_w = base + WRAPPER_ZIP_OFF;
    unsigned long sig_w = base + WRAPPER_SIG_OFF;
    const unsigned char* zip_cur = (const unsigned char*)zip_w;
    const unsigned char* sig_cur = (const unsigned char*)sig_w;

    if (!bytes_eq(zip_cur, kZipWrapperOrig, 20) ||
        !bytes_eq(sig_cur, kSigWrapperOrig, 20)) {
        if (g_state != 2) {
            g_state = 2;
            diag_log_bytes("[qqeb] layout mismatch zip=", zip_cur, 8);
            diag_log_bytes("[qqeb] layout mismatch sig=", sig_cur, 8);
        }
        return 0;
    }

    g_base = base;
    g_orig_zip = (zip_verify_fn)(base + TARGET_ZIP_OFF);
    g_orig_sig = (sig_verify_fn)(base + TARGET_SIG_OFF);

    /* 两个 wrapper 位于同一 64KB 对齐区间内；按 64KB 对齐兼容 4K/16K 页 */
    unsigned long page = zip_w & ~0xFFFFUL;
    unsigned long len = 0x20000UL;
    long ret = raw_mprotect(page, len, PROT_READ | PROT_WRITE | PROT_EXEC);
    if (ret != 0) {
        g_err = ret;
        g_state = 4;
        diag_line("[qqeb] mprotect failed", (int)c_strlen("[qqeb] mprotect failed"));
        char eb[64]; int p = 0;
        buf_append(eb, &p, sizeof(eb), "[qqeb] mprotect ret=");
        buf_append_ulong(eb, &p, sizeof(eb), (unsigned long)(-ret));
        diag_line(eb, p);
        return 0;
    }

    write_stub(zip_w, (void*)&hook_zip_verify);
    write_stub(sig_w, (void*)&hook_sig_verify);
    flush_icache_range(zip_w, 16);
    flush_icache_range(sig_w, 16);

    raw_mprotect(page, len, PROT_READ | PROT_EXEC);

    /* 回读确认 */
    unsigned int* zp = (unsigned int*)zip_w;
    unsigned int* sp = (unsigned int*)sig_w;
    if (zp[0] == 0x58000050u && zp[1] == 0xD61F0200u &&
        sp[0] == 0x58000050u && sp[1] == 0xD61F0200u) {
        g_state = 1;
        char b[128]; int pos = 0;
        buf_append(b, &pos, sizeof(b), "[qqeb] patched base=0x");
        buf_append_hex(b, &pos, sizeof(b), base);
        buf_append(b, &pos, sizeof(b), " zip=0x");
        buf_append_hex(b, &pos, sizeof(b), zip_w);
        buf_append(b, &pos, sizeof(b), " sig=0x");
        buf_append_hex(b, &pos, sizeof(b), sig_w);
        diag_line(b, pos);
        return 1;
    }

    g_state = 3;
    diag_line("[qqeb] patch readback failed", (int)c_strlen("[qqeb] patch readback failed"));
    return 0;
}

/* ---------- JNI ---------- */

JNIEXPORT jint JNICALL Java_io_github_xalsace_qqeb_NativeBypass_nativePoll(JNIEnv* env, jclass cls) {
    (void)env; (void)cls;
    if (g_state == 1) return 1;
    try_patch();
    return g_state;
}

JNIEXPORT jlong JNICALL Java_io_github_xalsace_qqeb_NativeBypass_nativeGetBase(JNIEnv* env, jclass cls) {
    (void)env; (void)cls;
    return (jlong)g_base;
}

JNIEXPORT jlong JNICALL Java_io_github_xalsace_qqeb_NativeBypass_nativeGetCounter(JNIEnv* env, jclass cls, jint idx) {
    (void)env; (void)cls;
    if (idx < 0 || idx >= 6) return 0;
    return (jlong)g_counters[idx];
}

JNIEXPORT jlong JNICALL Java_io_github_xalsace_qqeb_NativeBypass_nativeGetErr(JNIEnv* env, jclass cls) {
    (void)env; (void)cls;
    return (jlong)g_err;
}

JNIEXPORT jstring JNICALL Java_io_github_xalsace_qqeb_NativeBypass_nativeDrainDiag(JNIEnv* env, jclass cls) {
    (void)cls;
    char local[8192];
    diag_lock();
    int n = g_diag_len;
    if (n > (int)sizeof(local) - 1) n = (int)sizeof(local) - 1;
    for (int i = 0; i < n; i++) local[i] = g_diag[i];
    local[n] = 0;
    g_diag_len = 0;
    g_diag[0] = 0;
    diag_unlock();
    return (*env)->NewStringUTF(env, local);
}