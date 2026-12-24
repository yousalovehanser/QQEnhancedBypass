package io.github.xalsace.qqbypass.config;

import android.content.Context;

import java.io.File;
import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.security.SecureRandom;
import java.util.Locale;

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
    private static final String FINGERPRINT_VALUES_FILE = "qeb_fingerprint_values.txt";

    // Defaults copied from WeChatTablet's own-device (user 0) profile.
    public static final String DEFAULT_FINGERPRINT_GUID = "8d4e6f1a2b3c4d5e6f7a8b9c0d1e2f3a";
    public static final String DEFAULT_FINGERPRINT_ANDROID_ID = "b3d5f7a90c1e2f46";
    public static final String DEFAULT_FINGERPRINT_MAC = "12:34:56:78:9a:bc";
    public static final String DEFAULT_FINGERPRINT_QIMEI = "7d2e4f6a8b0c1d3e5f7a9b1c2d4e6f8a0b2c4d6e";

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

    // Active fingerprint values snapshot for this process (loaded in init).
    private static volatile String activeFingerprintGuid = DEFAULT_FINGERPRINT_GUID;
    private static volatile String activeFingerprintAndroidId = DEFAULT_FINGERPRINT_ANDROID_ID;
    private static volatile String activeFingerprintMac = DEFAULT_FINGERPRINT_MAC;
    private static volatile String activeFingerprintQimei = DEFAULT_FINGERPRINT_QIMEI;

    /** Immutable snapshot of one set of device identifiers. */
    public static final class FingerprintValues {
        public final String guid;
        public final String androidId;
        public final String mac;
        public final String qimei;

        public FingerprintValues(String guid, String androidId, String mac, String qimei) {
            this.guid = guid;
            this.androidId = androidId;
            this.mac = mac;
            this.qimei = qimei;
        }

        public static FingerprintValues defaults() {
            return new FingerprintValues(DEFAULT_FINGERPRINT_GUID, DEFAULT_FINGERPRINT_ANDROID_ID,
                    DEFAULT_FINGERPRINT_MAC, DEFAULT_FINGERPRINT_QIMEI);
        }
    }

    public static void init(XC_LoadPackage.LoadPackageParam lpparam) {
        loadPackageParam = lpparam;
        classLoader = lpparam.classLoader;

        String saved = readModeFromFile(hostModeFile(lpparam));
        activeMode = normalizeMode(saved);
        applyMode();
        ENABLE_FINGERPRINT_SPOOF = readFingerprintFromFile(hostFingerprintFile(lpparam));
        loadFingerprintValues(hostFingerprintValuesFile(lpparam));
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

    private static File hostFingerprintValuesFile(XC_LoadPackage.LoadPackageParam lpparam) {
        if (lpparam == null || lpparam.appInfo == null || lpparam.appInfo.dataDir == null) {
            return null;
        }
        return new File(new File(lpparam.appInfo.dataDir, "files"), FINGERPRINT_VALUES_FILE);
    }

    private static File contextFingerprintValuesFile(Context context) {
        if (context == null) return null;
        try {
            File dir = context.getFilesDir();
            return dir == null ? null : new File(dir, FINGERPRINT_VALUES_FILE);
        } catch (Throwable t) {
            return null;
        }
    }

    private static void loadFingerprintValues(File file) {
        FingerprintValues v = readFingerprintValuesFile(file);
        activeFingerprintGuid = v.guid;
        activeFingerprintAndroidId = v.androidId;
        activeFingerprintMac = v.mac;
        activeFingerprintQimei = v.qimei;
    }

    private static FingerprintValues readFingerprintValuesFile(File file) {
        String guid = null, androidId = null, mac = null, qimei = null;
        if (file != null && file.exists()) {
            BufferedReader reader = null;
            try {
                reader = new BufferedReader(new InputStreamReader(
                        new FileInputStream(file), "UTF-8"));
                String line;
                while ((line = reader.readLine()) != null) {
                    int eq = line.indexOf('=');
                    if (eq <= 0) continue;
                    String k = line.substring(0, eq).trim().toLowerCase(Locale.ROOT);
                    String v = line.substring(eq + 1).trim().toLowerCase(Locale.ROOT);
                    if ("guid".equals(k)) guid = v;
                    else if ("android_id".equals(k)) androidId = v;
                    else if ("mac".equals(k)) mac = v;
                    else if ("qimei".equals(k)) qimei = v;
                }
            } catch (Throwable ignored) {
            } finally {
                if (reader != null) {
                    try { reader.close(); } catch (Throwable ignored) {}
                }
            }
        }
        return new FingerprintValues(
                isValidHex(guid, 32) ? guid : DEFAULT_FINGERPRINT_GUID,
                isValidHex(androidId, 16) ? androidId : DEFAULT_FINGERPRINT_ANDROID_ID,
                isValidMac(mac) ? mac : DEFAULT_FINGERPRINT_MAC,
                isValidHex(qimei, 40) ? qimei : DEFAULT_FINGERPRINT_QIMEI);
    }

    /** Read the saved fingerprint values without changing this process's active snapshot. */
    public static FingerprintValues readSavedFingerprintValues(Context context) {
        return readFingerprintValuesFile(contextFingerprintValuesFile(context));
    }

    /** True when the user already has a saved fingerprint set (randomized or restored). */
    public static boolean hasSavedFingerprintValues(Context context) {
        File file = contextFingerprintValuesFile(context);
        return file != null && file.isFile() && file.length() > 0;
    }

    /** Save fingerprint values for the next QQ process start. */
    public static boolean saveFingerprintValues(Context context, String guid,
                                                String androidId, String mac, String qimei) {
        if (guid != null) guid = guid.trim().toLowerCase(Locale.ROOT);
        if (androidId != null) androidId = androidId.trim().toLowerCase(Locale.ROOT);
        if (mac != null) mac = mac.trim().toLowerCase(Locale.ROOT);
        if (qimei != null) qimei = qimei.trim().toLowerCase(Locale.ROOT);
        if (!isValidHex(guid, 32) || !isValidHex(androidId, 16)
                || !isValidMac(mac) || !isValidHex(qimei, 40)) {
            return false;
        }
        File file = contextFingerprintValuesFile(context);
        if (file == null) return false;
        FileOutputStream out = null;
        try {
            File parent = file.getParentFile();
            if (parent != null && !parent.exists()) {
                //noinspection ResultOfMethodCallIgnored
                parent.mkdirs();
            }
            String body = "guid=" + guid + "\n"
                    + "android_id=" + androidId + "\n"
                    + "mac=" + mac + "\n"
                    + "qimei=" + qimei + "\n";
            out = new FileOutputStream(file, false);
            out.write(body.getBytes("UTF-8"));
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

    /** Generate a fresh realistic-looking set: 32-hex guid, 16-hex android_id, unicast MAC, 40-hex Qimei. */
    public static FingerprintValues generateRandomFingerprint() {
        SecureRandom random = new SecureRandom();
        String guid = randomHex(random, 32);
        String androidId = randomHex(random, 16);
        String qimei = randomHex(random, 40);
        byte[] macBytes = new byte[6];
        random.nextBytes(macBytes);
        macBytes[0] = (byte) ((macBytes[0] & 0xfe) | 0x02); // unicast, locally administered
        StringBuilder mac = new StringBuilder();
        for (int i = 0; i < macBytes.length; i++) {
            if (i > 0) mac.append(':');
            mac.append(String.format(Locale.ROOT, "%02x", macBytes[i] & 0xff));
        }
        return new FingerprintValues(guid, androidId, mac.toString(), qimei);
    }

    public static FingerprintValues getActiveFingerprintValues() {
        return new FingerprintValues(activeFingerprintGuid, activeFingerprintAndroidId,
                activeFingerprintMac, activeFingerprintQimei);
    }

    public static String getFingerprintGuid() { return activeFingerprintGuid; }
    public static String getFingerprintAndroidId() { return activeFingerprintAndroidId; }
    public static String getFingerprintMac() { return activeFingerprintMac; }
    public static String getFingerprintQimei() { return activeFingerprintQimei; }

    private static String randomHex(SecureRandom random, int len) {
        char[] chars = "0123456789abcdef".toCharArray();
        char[] out = new char[len];
        for (int i = 0; i < len; i++) out[i] = chars[random.nextInt(16)];
        return new String(out);
    }

    private static boolean isValidHex(String v, int len) {
        if (v == null || v.length() != len) return false;
        for (int i = 0; i < len; i++) {
            char c = v.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }

    private static boolean isValidMac(String v) {
        if (v == null || v.length() != 17) return false;
        for (int i = 0; i < 17; i++) {
            char c = v.charAt(i);
            if (i % 3 == 2) {
                if (c != ':') return false;
            } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                return false;
            }
        }
        return true;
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