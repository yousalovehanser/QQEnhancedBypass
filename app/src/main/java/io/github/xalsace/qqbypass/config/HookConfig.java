package io.github.xalsace.qqbypass.config;

import android.content.Context;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;

import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * Central configuration for hook modules.
 *
 * Hook strategy mode is persisted inside the host app's private files dir
 * (QQEnhancedBypass runs in-process under LSPatch), so no extra storage
 * permission or provider is needed. A mode change takes effect after QQ is
 * force-stopped and restarted, because hooks are registered at process start.
 */
public class HookConfig {

    public static final String MODE_HYBRID = "hybrid";
    public static final String MODE_DYNAMIC = "dynamic";
    public static final String MODE_QQ950 = "qq950";
    private static final String MODE_FILE = "qeb_hook_mode.txt";
    private static final String FINGERPRINT_FILE = "qeb_fingerprint_spoof.txt";

    public static XC_LoadPackage.LoadPackageParam loadPackageParam;
    public static ClassLoader classLoader;

    // Feature toggles
    public static boolean ENABLE_NATIVE_HOOKS = true;        // Native layer hooks (70% coverage)
    public static boolean ENABLE_ROOT_BYPASS = true;
    public static boolean ENABLE_XPOSED_BYPASS = true;
    public static boolean ENABLE_DEBUG_BYPASS = true;
    public static boolean ENABLE_DEVICE_SPOOF = true;
    public static boolean ENABLE_NETWORK_INTERCEPT = true;
    public static boolean ENABLE_RUNTIME_BYPASS = true;
    public static boolean ENABLE_QQ950_PATCH = true;        // QQ 9.3.50 detection-point completion
    public static boolean ENABLE_QQ950_RISK_BLOCK = true;   // Tier 2: object-return risk blocks (NPE-caveat; disable if NPE appears)
    public static boolean ENABLE_FINGERPRINT_SPOOF = false; // Tablet-style device fingerprint replacement (opt-in)

    // Verbose logging
    public static boolean VERBOSE_LOGGING = true;

    // Fake device info (used when spoofing is enabled)
    public static String FAKE_IMEI = null; // null = use real device info
    public static String FAKE_ANDROID_ID = null;
    public static String FAKE_SERIAL = null;

    // Active mode for this process (resolved in init, immutable after startup).
    private static volatile String activeMode = MODE_HYBRID;

    public static void init(XC_LoadPackage.LoadPackageParam lpparam) {
        loadPackageParam = lpparam;
        classLoader = lpparam.classLoader;

        String saved = readModeFromFile(hostModeFile(lpparam));
        activeMode = normalizeMode(saved);
        applyMode();
        ENABLE_FINGERPRINT_SPOOF = readFingerprintFromFile(hostFingerprintFile(lpparam));
    }

    private static void applyMode() {
        boolean dynamic = !MODE_QQ950.equals(activeMode);
        boolean qq950 = !MODE_DYNAMIC.equals(activeMode);
        ENABLE_QQ950_PATCH = qq950;
        ENABLE_QQ950_RISK_BLOCK = qq950;
        // Keep feature flags coherent with mode.
        ENABLE_ROOT_BYPASS = dynamic;
        ENABLE_XPOSED_BYPASS = dynamic;
        ENABLE_DEBUG_BYPASS = dynamic;
        ENABLE_RUNTIME_BYPASS = dynamic;
        ENABLE_DEVICE_SPOOF = dynamic;
    }

    public static boolean isDynamicEnabled() {
        return !MODE_QQ950.equals(activeMode);
    }

    public static boolean isQQ950Enabled() {
        return !MODE_DYNAMIC.equals(activeMode);
    }

    public static String getActiveMode() {
        return activeMode;
    }

    public static String getActiveModeLabel() {
        return labelFor(activeMode);
    }

    public static String getModeDescription(String mode) {
        String m = normalizeMode(mode);
        if (MODE_DYNAMIC.equals(m)) {
            return "仅使用 DexKit 动态发现，不启用 9.3.50 定点 Hook";
        }
        if (MODE_QQ950.equals(m)) {
            return "仅使用 9.3.50 定点 Hook；DexKit 动态发现关闭（通用 Hook 始终启用）";
        }
        return "DexKit 动态发现 + 9.3.50 定点 Hook（AUTO 默认，按需各自命中）";
    }

    public static String labelFor(String mode) {
        String m = normalizeMode(mode);
        if (MODE_DYNAMIC.equals(m)) return "动态模式";
        if (MODE_QQ950.equals(m)) return "9.3.50 定点模式";
        return "混合模式";
    }

    private static String normalizeMode(String raw) {
        if (raw == null) return MODE_HYBRID;
        String v = raw.trim().toLowerCase();
        if (MODE_DYNAMIC.equals(v)) return MODE_DYNAMIC;
        if (MODE_QQ950.equals(v)) return MODE_QQ950;
        // "auto" and any unknown value fall back to HYBRID.
        return MODE_HYBRID;
    }

    private static File hostModeFile(XC_LoadPackage.LoadPackageParam lpparam) {
        if (lpparam == null || lpparam.appInfo == null || lpparam.appInfo.dataDir == null) {
            return null;
        }
        return new File(new File(lpparam.appInfo.dataDir, "files"), MODE_FILE);
    }

    private static File contextModeFile(Context context) {
        if (context == null) return null;
        try {
            File dir = context.getFilesDir();
            return dir == null ? null : new File(dir, MODE_FILE);
        } catch (Throwable t) {
            return null;
        }
    }

    private static String readModeFromFile(File file) {
        if (file == null) return MODE_HYBRID;
        FileInputStream in = null;
        try {
            if (!file.exists()) return MODE_HYBRID;
            in = new FileInputStream(file);
            byte[] buf = new byte[64];
            int n = in.read(buf);
            if (n <= 0) return MODE_HYBRID;
            return new String(buf, 0, n, "UTF-8").trim();
        } catch (Throwable t) {
            return MODE_HYBRID;
        } finally {
            if (in != null) {
                try { in.close(); } catch (Throwable ignored) {}
            }
        }
    }

    /** Read the persisted mode without changing the active process mode. */
    public static String readSavedMode(Context context) {
        return normalizeMode(readModeFromFile(contextModeFile(context)));
    }

    /** Persist a mode for the next QQ process start. */
    public static boolean saveMode(Context context, String mode) {
        String normalized = normalizeMode(mode);
        File file = contextModeFile(context);
        if (file == null) return false;
        FileOutputStream out = null;
        try {
            File parent = file.getParentFile();
            if (parent != null && !parent.exists()) {
                //noinspection ResultOfMethodCallIgnored
                parent.mkdirs();
            }
            out = new FileOutputStream(file, false);
            out.write(normalized.getBytes("UTF-8"));
            out.flush();
            return true;
        } catch (Throwable t) {
            return false;
        } finally {
            if (out != null) {
                try { out.close(); } catch (Throwable ignored) {}
            }
        }
    }

    private static File hostFingerprintFile(XC_LoadPackage.LoadPackageParam lpparam) {
        if (lpparam == null || lpparam.appInfo == null || lpparam.appInfo.dataDir == null) {
            return null;
        }
        return new File(new File(lpparam.appInfo.dataDir, "files"), FINGERPRINT_FILE);
    }

    private static File contextFingerprintFile(Context context) {
        if (context == null) return null;
        try {
            File dir = context.getFilesDir();
            return dir == null ? null : new File(dir, FINGERPRINT_FILE);
        } catch (Throwable t) {
            return null;
        }
    }

    private static boolean readFingerprintFromFile(File file) {
        if (file == null || !file.exists()) return false;
        FileInputStream in = null;
        try {
            in = new FileInputStream(file);
            byte[] buf = new byte[16];
            int n = in.read(buf);
            if (n <= 0) return false;
            String v = new String(buf, 0, n, "UTF-8").trim().toLowerCase();
            return "1".equals(v) || "true".equals(v) || "on".equals(v) || "enabled".equals(v);
        } catch (Throwable t) {
            return false;
        } finally {
            if (in != null) {
                try { in.close(); } catch (Throwable ignored) {}
            }
        }
    }

    /** Read persisted fingerprint switch without changing this process's active value. */
    public static boolean readSavedFingerprintSpoof(Context context) {
        return readFingerprintFromFile(contextFingerprintFile(context));
    }

    /** Called from the crash guard: disable fingerprint spoof for the next launch. */
    public static void disableFingerprintSpoofForNextStart(XC_LoadPackage.LoadPackageParam lpparam) {
        File file = hostFingerprintFile(lpparam);
        if (file == null) return;
        FileOutputStream out = null;
        try {
            File parent = file.getParentFile();
            if (parent != null && !parent.exists()) {
                //noinspection ResultOfMethodCallIgnored
                parent.mkdirs();
            }
            out = new FileOutputStream(file, false);
            out.write("0".getBytes("UTF-8"));
            out.flush();
        } catch (Throwable ignored) {
        } finally {
            if (out != null) {
                try { out.close(); } catch (Throwable ignored) {}
            }
        }
    }

    /** Persist fingerprint switch for the next QQ process start. */
    public static boolean saveFingerprintSpoof(Context context, boolean enabled) {
        File file = contextFingerprintFile(context);
        if (file == null) return false;
        FileOutputStream out = null;
        try {
            File parent = file.getParentFile();
            if (parent != null && !parent.exists()) {
                //noinspection ResultOfMethodCallIgnored
                parent.mkdirs();
            }
            out = new FileOutputStream(file, false);
            out.write((enabled ? "1" : "0").getBytes("UTF-8"));
            out.flush();
            return true;
        } catch (Throwable t) {
            return false;
        } finally {
            if (out != null) {
                try { out.close(); } catch (Throwable ignored) {}
            }
        }
    }

    public static ClassLoader getClassLoader() {
        return classLoader;
    }
}