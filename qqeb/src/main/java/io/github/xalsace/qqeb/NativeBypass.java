package io.github.xalsace.qqeb;

import android.util.Log;

import java.util.concurrent.atomic.AtomicBoolean;

/**
 * qqeb 唯一 native 功能：定位 libfekit.so 并把两处自校验 wrapper
 * 打补丁为固定返回 true。
 *
 * 状态码与 native 侧一致：
 *   0 等待 libfekit 加载
 *   1 已打补丁
 *   2 wrapper 原始字节不匹配（版本/布局不同）
 *   3 补丁回读失败
 *   4 mprotect 失败
 */
public final class NativeBypass {
    private static final String TAG = "qqeb";

    public static final int STATE_WAITING = 0;
    public static final int STATE_PATCHED = 1;
    public static final int STATE_LAYOUT_MISMATCH = 2;
    public static final int STATE_READBACK_FAILED = 3;
    public static final int STATE_MPROTECT_FAILED = 4;

    private static final AtomicBoolean LOAD_TRIED = new AtomicBoolean(false);
    private static final AtomicBoolean STARTED = new AtomicBoolean(false);

    private static volatile boolean libraryLoaded = false;
    private static volatile int state = STATE_WAITING;
    private static volatile long base = 0;
    private static volatile long lastErr = 0;
    private static volatile String loadError = "";
    private static volatile Thread worker;

    private static native int nativePoll();
    private static native long nativeGetBase();
    private static native long nativeGetCounter(int idx);
    private static native long nativeGetErr();
    private static native String nativeDrainDiag();

    private NativeBypass() {}

    public static boolean ensureLoaded() {
        if (LOAD_TRIED.get()) return libraryLoaded;
        synchronized (NativeBypass.class) {
            if (!LOAD_TRIED.get()) {
                try {
                    System.loadLibrary("qqeb-native");
                    libraryLoaded = true;
                    Log.i(TAG, "[qqeb] loaded libqqeb-native.so");
                } catch (Throwable t) {
                    libraryLoaded = false;
                    String err = t.toString();
                    if (t.getCause() != null) err = err + " <- " + t.getCause();
                    loadError = err;
                    Log.e(TAG, "[qqeb] load libqqeb-native.so failed", t);
                    ModuleStatus.addLog("[qqeb] load libqqeb-native.so failed: " + err);
                }
                LOAD_TRIED.set(true);
            }
        }
        return libraryLoaded;
    }

    public static void start() {
        ensureLoaded();
        if (!libraryLoaded) return;
        if (!STARTED.compareAndSet(false, true)) return;
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                pollLoop();
            }
        }, "qqeb-native-poll");
        t.setDaemon(true);
        worker = t;
        t.start();
        ModuleStatus.addLog("[qqeb] native poll thread started");
    }

    private static void logLine(String line) {
        if (line == null || line.length() == 0) return;
        try {
            ModuleStatus.addLog(line);
            Log.i(TAG, line);
        } catch (Throwable ignored) {}
    }

    private static void drainDiag() {
        try {
            String diag = nativeDrainDiag();
            if (diag == null || diag.length() == 0) return;
            String[] lines = diag.split("\n");
            for (String line : lines) {
                if (line != null && line.length() > 0) logLine(line);
            }
        } catch (Throwable t) {
            Log.e(TAG, "[qqeb] drainDiag failed", t);
        }
    }

    private static void pollLoop() {
        int mismatchCount = 0;
        int pollCount = 0;
        while (true) {
            try {
                if (state != STATE_PATCHED) {
                    pollCount++;
                    int s = nativePoll();
                    if (s != state) {
                        state = s;
                        if (s == STATE_PATCHED) {
                            base = nativeGetBase();
                            logLine("[qqeb] native state=1 已强制 libfekit 自校验返回 true base=0x"
                                    + Long.toHexString(base));
                        } else if (s == STATE_LAYOUT_MISMATCH) {
                            logLine("[qqeb] native state=2 布局不匹配：libfekit.so 与 QQ 9.3.50 校验字节不一致");
                        } else if (s == STATE_READBACK_FAILED) {
                            logLine("[qqeb] native state=3 补丁回读失败");
                        } else if (s == STATE_MPROTECT_FAILED) {
                            lastErr = nativeGetErr();
                            logLine("[qqeb] native state=4 mprotect 失败 err=" + lastErr);
                        }
                    } else if (s == STATE_LAYOUT_MISMATCH && mismatchCount == 0) {
                        logLine("[qqeb] 检测到 libfekit，但 wrapper 字节不匹配，等待热更新/重试");
                    }
                    if (s == STATE_LAYOUT_MISMATCH || s == STATE_READBACK_FAILED
                            || s == STATE_MPROTECT_FAILED) {
                        mismatchCount++;
                        if (mismatchCount == 20) {
                            logLine("[qqeb] native 补丁失败持续，状态=" + s);
                        }
                    }
                    long interval = pollCount < 1800 ? 100 : 500;
                    if (state != STATE_PATCHED) {
                        sleepQuietly(interval);
                    } else {
                        sleepQuietly(1000);
                    }
                } else {
                    sleepQuietly(1000);
                }
                drainDiag();
            } catch (Throwable t) {
                Log.e(TAG, "[qqeb] pollLoop error", t);
                sleepQuietly(1000);
            }
        }
    }

    private static void sleepQuietly(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
    }

    public static boolean isLibraryLoaded() { return libraryLoaded; }
    public static String getLoadError() { return loadError == null ? "" : loadError; }
    public static int getState() {
        return state;
    }

    public static long getBase() {
        if (base == 0 && libraryLoaded) {
            try { base = nativeGetBase(); } catch (Throwable ignored) {}
        }
        return base;
    }

    public static long getCounter(int idx) {
        if (!libraryLoaded) return 0;
        try { return nativeGetCounter(idx); } catch (Throwable t) { return 0; }
    }

    public static long getErr() {
        if (!libraryLoaded) return 0;
        try { return nativeGetErr(); } catch (Throwable t) { return 0; }
    }

    public static String getStateLabel() {
        if (!libraryLoaded) return "未启动（libqqeb-native.so 未加载）";
        int s = getState();
        switch (s) {
            case STATE_PATCHED:
                return "已打补丁（sig/zip 校验均强制返回 true）";
            case STATE_LAYOUT_MISMATCH:
                return "布局不匹配（wrapper 原始字节与 QQ 9.3.50 不一致）";
            case STATE_READBACK_FAILED:
                return "写入后回读失败";
            case STATE_MPROTECT_FAILED:
                return "mprotect 失败（err=" + getErr() + "）";
            case STATE_WAITING:
            default:
                return "等待 libfekit.so 加载（尚未定位/尚未轮询到）";
        }
    }
}