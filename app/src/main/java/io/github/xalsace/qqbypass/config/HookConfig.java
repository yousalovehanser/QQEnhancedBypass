package io.github.xalsace.qqbypass.config;

import android.content.Context;
import android.os.Build;

import java.io.File;
import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Locale;

import de.robv.android.xposed.XposedHelpers;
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
    private static final String MODEL_SPOOF_FILE = "qeb_model_spoof.txt";
    private static final String SECURITY_HOOKS_FILE = "qeb_security_hooks.txt";
    private static final String SECURITY_FEKIT_FILE = "qeb_security_fekit.txt";
    private static final String SECURITY_NATIVE_FILE = "qeb_security_native.txt";
    private static final String SECURITY_TURING_FILE = "qeb_security_turing.txt";
    private static final String REPORT_BLOCK_FILE = "qeb_report_block.txt";
    // 1.0.37: hidden module / hidden package switch + custom list
    private static final String HIDE_PACKAGES_FILE = "qeb_hide_packages_enabled.txt";
    private static final String HIDDEN_PACKAGES_FILE = "qeb_hidden_packages.txt";

    // Defaults copied from WeChatTablet's own-device (user 0) profile.
    public static final String DEFAULT_FINGERPRINT_GUID = "8d4e6f1a2b3c4d5e6f7a8b9c0d1e2f3a";
    public static final String DEFAULT_FINGERPRINT_ANDROID_ID = "b3d5f7a90c1e2f46";
    public static final String DEFAULT_FINGERPRINT_MAC = "12:34:56:78:9a:bc";
    public static final String DEFAULT_FINGERPRINT_QIMEI = "7d2e4f6a8b0c1d3e5f7a9b1c2d4e6f8a0b2c4d6e";
    public static final String DEFAULT_FINGERPRINT_OAID = "0123456789abcdef0123456789abcdef";
    public static final String DEFAULT_FINGERPRINT_SERIAL = "V2337A00000001";
    public static final String DEFAULT_FINGERPRINT_IMEI = "861234567890120";

    // Fallbacks used only if Build fields cannot be read.
    private static final String FALLBACK_MODEL = "V2337A";
    private static final String FALLBACK_BRAND = "vivo";
    private static final String FALLBACK_MANUFACTURER = "vivo";
    private static final String FALLBACK_DEVICE = "V2337A";

    public static XC_LoadPackage.LoadPackageParam loadPackageParam;
    public static ClassLoader classLoader;

    // Feature toggles
    public static boolean ENABLE_NATIVE_HOOKS = true;        // Native layer hooks (70% coverage)
    public static boolean ENABLE_ROOT_BYPASS = true;
    public static boolean ENABLE_XPOSED_BYPASS = true;
    public static boolean ENABLE_DEBUG_BYPASS = true;
    public static boolean ENABLE_DEVICE_SPOOF = true;
    public static boolean ENABLE_NETWORK_INTERCEPT = true;
    public static boolean ENABLE_SECURITY_HOOKS = true;      // Diagnostic master: FEKit/QQSecuritySign/QSec/Turing hooks
    public static boolean ENABLE_FEKIT_HOOKS = true;         // Diagnostic: FEKitTraceHook + FEKitGuardHook (Java)
    public static boolean ENABLE_NATIVE_SECURITY_HOOKS = true; // Diagnostic: UnifiedHookCoordinator native hooks
    public static boolean ENABLE_TURING_HOOKS = true;        // Diagnostic: QQ950 TuringWrapper/RiskDetect/DID
    public static boolean ENABLE_REPORT_BLOCK = true;        // Diagnostic switch: intercept telemetry/report commands
    public static boolean ENABLE_RUNTIME_BYPASS = true;
    public static boolean ENABLE_QQ950_PATCH = true;        // QQ 9.3.50 detection-point completion
    public static boolean ENABLE_QQ950_RISK_BLOCK = true;   // Tier 2: object-return risk blocks (NPE-caveat; disable if NPE appears)
    public static boolean ENABLE_FINGERPRINT_SPOOF = false; // Tablet-style device fingerprint replacement (opt-in)
    public static boolean ENABLE_MODEL_SPOOF = false;       // Device model calibration/spoof (opt-in, independent switch)

    // Verbose logging
    public static boolean VERBOSE_LOGGING = true;

    // Fake device info (used when spoofing is enabled)
    public static String FAKE_IMEI = null; // null = use real device info
    public static String FAKE_ANDROID_ID = null;
    public static String FAKE_SERIAL = null;

    // Active mode for this process (resolved in init, immutable after startup).
    private static volatile String activeMode = MODE_HYBRID;
    // Detected QQ host profile: "9.2.66", "9.3.50" or "unknown".
    private static volatile String hostProfile = "unknown";

    // Real device model captured at process start, before any model hook runs.
    private static volatile String realDeviceModel = null;
    private static volatile String realDeviceBrand = null;
    private static volatile String realDeviceManufacturer = null;
    private static volatile String realDeviceDevice = null;

    // Active fingerprint values snapshot for this process (loaded in init).
    private static volatile String activeFingerprintGuid = DEFAULT_FINGERPRINT_GUID;
    private static volatile String activeFingerprintAndroidId = DEFAULT_FINGERPRINT_ANDROID_ID;
    private static volatile String activeFingerprintMac = DEFAULT_FINGERPRINT_MAC;
    private static volatile String activeFingerprintQimei = DEFAULT_FINGERPRINT_QIMEI;
    private static volatile String activeFingerprintOaid = DEFAULT_FINGERPRINT_OAID;
    private static volatile String activeFingerprintSerial = DEFAULT_FINGERPRINT_SERIAL;
    private static volatile String activeFingerprintImei = DEFAULT_FINGERPRINT_IMEI;
    private static volatile String activeModel = null;
    private static volatile String activeBrand = null;
    private static volatile String activeManufacturer = null;
    private static volatile String activeDevice = null;

    /** Immutable snapshot of one set of device identifiers + model info. */
    public static final class FingerprintValues {
        public final String guid;
        public final String androidId;
        public final String mac;
        public final String qimei;
        public final String oaid;
        public final String serial;
        public final String imei;
        public final String model;
        public final String brand;
        public final String manufacturer;
        public final String device;

        public FingerprintValues(String guid, String androidId, String mac, String qimei,
                                 String oaid, String serial, String imei,
                                 String model, String brand, String manufacturer, String device) {
            this.guid = guid;
            this.androidId = androidId;
            this.mac = mac;
            this.qimei = qimei;
            this.oaid = oaid;
            this.serial = serial;
            this.imei = imei;
            this.model = model;
            this.brand = brand;
            this.manufacturer = manufacturer;
            this.device = device;
        }

        public static FingerprintValues defaults() {
            return new FingerprintValues(DEFAULT_FINGERPRINT_GUID, DEFAULT_FINGERPRINT_ANDROID_ID,
                    DEFAULT_FINGERPRINT_MAC, DEFAULT_FINGERPRINT_QIMEI,
                    DEFAULT_FINGERPRINT_OAID, DEFAULT_FINGERPRINT_SERIAL, DEFAULT_FINGERPRINT_IMEI,
                    getRealModel(), getRealBrand(), getRealManufacturer(), getRealDevice());
        }
    }

    public static void init(XC_LoadPackage.LoadPackageParam lpparam) {
        loadPackageParam = lpparam;
        classLoader = lpparam.classLoader;
        hostProfile = detectHostProfile();

        // Must run before any module hook (including QFun if present), so the
        // captured values are the phone's real Build identity.
        captureRealDeviceValues();

        String saved = readModeFromFile(hostModeFile(lpparam));
        activeMode = normalizeMode(saved);
        applyMode();
        ENABLE_FINGERPRINT_SPOOF = readFlagFromFile(hostFile(lpparam, FINGERPRINT_FILE));
        ENABLE_MODEL_SPOOF = readFlagFromFile(hostFile(lpparam, MODEL_SPOOF_FILE));
        ENABLE_SECURITY_HOOKS = readFlagDefaultTrue(hostFile(lpparam, SECURITY_HOOKS_FILE));
        ENABLE_FEKIT_HOOKS = readFlagDefaultTrue(hostFile(lpparam, SECURITY_FEKIT_FILE));
        ENABLE_NATIVE_SECURITY_HOOKS = readFlagDefaultTrue(hostFile(lpparam, SECURITY_NATIVE_FILE));
        ENABLE_TURING_HOOKS = readFlagDefaultTrue(hostFile(lpparam, SECURITY_TURING_FILE));
        ENABLE_REPORT_BLOCK = readFlagDefaultTrue(hostFile(lpparam, REPORT_BLOCK_FILE));
        loadFingerprintValues(hostFingerprintValuesFile(lpparam));
    }

    /**
     * Detect which QQ host generation we are running in by stable class markers:
     *  - 9.3.50: com.tencent.mobileqq.msf.core.security.a (SSO sign helper)
     *  - 9.2.66: com.tencent.mobileqq.msf.core.c0.a     (renamed SSO sign helper)
     */
    private static String detectHostProfile() {
        try {
            boolean has9350 = XposedHelpers.findClassIfExists(
                    "com.tencent.mobileqq.msf.core.security.a", classLoader) != null;
            boolean has9266 = XposedHelpers.findClassIfExists(
                    "com.tencent.mobileqq.msf.core.c0.a", classLoader) != null;
            if (has9266 && !has9350) return "9.2.66";
            if (has9350 && !has9266) return "9.3.50";
        } catch (Throwable ignored) {
        }
        return "unknown";
    }

    public static String getHostProfileLabel() {
        return hostProfile;
    }

    public static boolean isQQ9266Host() {
        return "9.2.66".equals(hostProfile);
    }

    private static void captureRealDeviceValues() {
        realDeviceModel = realPropertyOrDefault("ro.product.model", Build.MODEL, FALLBACK_MODEL);
        realDeviceBrand = realPropertyOrDefault("ro.product.brand", Build.BRAND, FALLBACK_BRAND);
        realDeviceManufacturer = realPropertyOrDefault("ro.product.manufacturer",
                Build.MANUFACTURER, FALLBACK_MANUFACTURER);
        realDeviceDevice = realPropertyOrDefault("ro.product.device", Build.DEVICE, FALLBACK_DEVICE);
    }

    /**
     * Prefer the real system property over Build fields: if another module (e.g.
     * QFun model spoof) already modified Build before our init, the property still
     * holds the phone's true model. Falls back to Build if the call is unavailable.
     */
    private static String realPropertyOrDefault(String key, String buildValue, String fallback) {
        try {
            Class<?> sp = XposedHelpers.findClass("android.os.SystemProperties", null);
            Object v = XposedHelpers.callStaticMethod(sp, "get", key);
            if (v instanceof String && isValidDeviceValue((String) v)) {
                return ((String) v).trim();
            }
        } catch (Throwable ignored) {
        }
        return safeDeviceValue(buildValue, fallback);
    }

    private static String safeDeviceValue(String value, String fallback) {
        if (value == null) return fallback;
        String v = value.trim();
        if (v.isEmpty() || v.length() > 64) return fallback;
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            if (c < 0x20 || c == '\u007f') return fallback;
        }
        return v;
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
            return "仅使用 DexKit 动态发现，不启用定点 Hook";
        }
        if (MODE_QQ950.equals(m)) {
            return "仅使用 9.x 定点 Hook（9.3.50 / 9.2.66 自动识别）；DexKit 动态发现关闭（通用 Hook 始终启用）";
        }
        return "DexKit 动态发现 + 9.x 定点 Hook（9.3.50 / 9.2.66 自动识别，AUTO 默认）";
    }

    public static String labelFor(String mode) {
        String m = normalizeMode(mode);
        if (MODE_DYNAMIC.equals(m)) return "动态模式";
        if (MODE_QQ950.equals(m)) return "9.x 定点模式";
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

    private static File hostDirFile(XC_LoadPackage.LoadPackageParam lpparam, String name) {
        if (lpparam == null || lpparam.appInfo == null || lpparam.appInfo.dataDir == null) {
            return null;
        }
        return new File(new File(lpparam.appInfo.dataDir, "files"), name);
    }

    private static File contextDirFile(Context context, String name) {
        if (context == null) return null;
        try {
            File dir = context.getFilesDir();
            return dir == null ? null : new File(dir, name);
        } catch (Throwable t) {
            return null;
        }
    }

    private static File hostModeFile(XC_LoadPackage.LoadPackageParam lpparam) {
        return hostDirFile(lpparam, MODE_FILE);
    }

    private static File contextModeFile(Context context) {
        return contextDirFile(context, MODE_FILE);
    }

    private static File hostFile(XC_LoadPackage.LoadPackageParam lpparam, String name) {
        return hostDirFile(lpparam, name);
    }

    private static File contextFile(Context context, String name) {
        return contextDirFile(context, name);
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

    private static boolean readFlagFromFile(File file) {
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

    private static boolean writeFlag(File file, boolean enabled) {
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

    /** Read persisted fingerprint switch without changing this process's active value. */
    public static boolean readSavedFingerprintSpoof(Context context) {
        return readFlagFromFile(contextFile(context, FINGERPRINT_FILE));
    }

    /** Read persisted model switch without changing this process's active value. */
    public static boolean readSavedModelSpoof(Context context) {
        return readFlagFromFile(contextFile(context, MODEL_SPOOF_FILE));
    }

    private static File hostFingerprintValuesFile(XC_LoadPackage.LoadPackageParam lpparam) {
        return hostFile(lpparam, FINGERPRINT_VALUES_FILE);
    }

    private static File contextFingerprintValuesFile(Context context) {
        return contextFile(context, FINGERPRINT_VALUES_FILE);
    }

    private static void loadFingerprintValues(File file) {
        FingerprintValues v = readFingerprintValuesFile(file);
        activeFingerprintGuid = v.guid;
        activeFingerprintAndroidId = v.androidId;
        activeFingerprintMac = v.mac;
        activeFingerprintQimei = v.qimei;
        activeFingerprintOaid = v.oaid;
        activeFingerprintSerial = v.serial;
        activeFingerprintImei = v.imei;
        activeModel = v.model;
        activeBrand = v.brand;
        activeManufacturer = v.manufacturer;
        activeDevice = v.device;
    }

    private static FingerprintValues readFingerprintValuesFile(File file) {
        String guid = null, androidId = null, mac = null, qimei = null;
        String oaid = null, serial = null, imei = null;
        String model = null, brand = null, manufacturer = null, device = null;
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
                    String v = line.substring(eq + 1).trim();
                    if ("guid".equals(k)) guid = v.toLowerCase(Locale.ROOT);
                    else if ("android_id".equals(k)) androidId = v.toLowerCase(Locale.ROOT);
                    else if ("mac".equals(k)) mac = v.toLowerCase(Locale.ROOT);
                    else if ("qimei".equals(k)) qimei = v.toLowerCase(Locale.ROOT);
                    else if ("oaid".equals(k)) oaid = v.toLowerCase(Locale.ROOT);
                    else if ("serial".equals(k)) serial = v;
                    else if ("imei".equals(k)) imei = v;
                    else if ("model".equals(k)) model = v;
                    else if ("brand".equals(k)) brand = v;
                    else if ("manufacturer".equals(k)) manufacturer = v;
                    else if ("device".equals(k)) device = v;
                }
            } catch (Throwable ignored) {
            } finally {
                if (reader != null) {
                    try { reader.close(); } catch (Throwable ignored) {}
                }
            }
        }
        String useGuid = isValidHex(guid, 32) ? guid : DEFAULT_FINGERPRINT_GUID;
        return new FingerprintValues(
                useGuid,
                isValidHex(androidId, 16) ? androidId : DEFAULT_FINGERPRINT_ANDROID_ID,
                isValidMac(mac) ? mac : DEFAULT_FINGERPRINT_MAC,
                isValidHex(qimei, 40) ? qimei : DEFAULT_FINGERPRINT_QIMEI,
                isValidHex(oaid, 32) ? oaid : deriveHex(useGuid + "|oaid", 32),
                isValidSerial(serial) ? serial : deriveSerial(useGuid),
                isValidImei(imei) ? imei : deriveImei(useGuid),
                isValidDeviceValue(model) ? model : getRealModel(),
                isValidDeviceValue(brand) ? brand : getRealBrand(),
                isValidDeviceValue(manufacturer) ? manufacturer : getRealManufacturer(),
                isValidDeviceValue(device) ? device : getRealDevice());
    }

    /** Read the saved fingerprint values without changing this process's active snapshot. */
    public static FingerprintValues readSavedFingerprintValues(Context context) {
        return readFingerprintValuesFile(contextFingerprintValuesFile(context));
    }

    /** True when the user already has a saved fingerprint set (randomized or restored). */
    public static boolean hasSavedFingerprintValues(Context context) {
        File file = contextFingerprintValuesFile(context);
        if (file == null || !file.isFile() || file.length() <= 0) return false;
        BufferedReader reader = null;
        try {
            reader = new BufferedReader(new InputStreamReader(new FileInputStream(file), "UTF-8"));
            String line;
            while ((line = reader.readLine()) != null) {
                int eq = line.indexOf('=');
                if (eq <= 0) continue;
                String k = line.substring(0, eq).trim().toLowerCase(Locale.ROOT);
                if ("guid".equals(k)) {
                    return isValidHex(line.substring(eq + 1).trim().toLowerCase(Locale.ROOT), 32);
                }
            }
        } catch (Throwable ignored) {
        } finally {
            if (reader != null) {
                try { reader.close(); } catch (Throwable ignored) {}
            }
        }
        return false;
    }

    /** Save fingerprint values for the next QQ process start, keeping saved model info. */
    public static boolean saveFingerprintValues(Context context, String guid,
                                                String androidId, String mac, String qimei) {
        FingerprintValues existing = readFingerprintValuesFile(contextFingerprintValuesFile(context));
        return saveAllValues(context, guid, androidId, mac, qimei,
                existing.oaid, existing.serial, existing.imei,
                existing.model, existing.brand, existing.manufacturer, existing.device);
    }

    /** Save a full fingerprint + model snapshot for the next QQ process start. */
    public static boolean saveFingerprintValues(Context context, FingerprintValues fp) {
        if (fp == null) return false;
        return saveAllValues(context, fp.guid, fp.androidId, fp.mac, fp.qimei,
                fp.oaid, fp.serial, fp.imei,
                fp.model, fp.brand, fp.manufacturer, fp.device);
    }

    /** Save model/brand/manufacturer/device only, preserving saved fingerprint IDs. */
    public static boolean saveModelValues(Context context, String model, String brand,
                                          String manufacturer, String device) {
        if (!isValidDeviceValue(model) || !isValidDeviceValue(brand)
                || !isValidDeviceValue(manufacturer) || !isValidDeviceValue(device)) {
            return false;
        }
        File file = contextFingerprintValuesFile(context);
        if (file == null) return false;
        if (file.isFile() && hasSavedFingerprintValues(context)) {
            FingerprintValues existing = readFingerprintValuesFile(file);
            return saveAllValues(context, existing.guid, existing.androidId, existing.mac, existing.qimei,
                    existing.oaid, existing.serial, existing.imei,
                    model.trim(), brand.trim(), manufacturer.trim(), device.trim());
        }
        return writeModelOnly(file, model.trim(), brand.trim(), manufacturer.trim(), device.trim());
    }

    private static boolean writeModelOnly(File file, String model, String brand,
                                          String manufacturer, String device) {
        FileOutputStream out = null;
        try {
            File parent = file.getParentFile();
            if (parent != null && !parent.exists()) {
                //noinspection ResultOfMethodCallIgnored
                parent.mkdirs();
            }
            String body = "model=" + model + "\n"
                    + "brand=" + brand + "\n"
                    + "manufacturer=" + manufacturer + "\n"
                    + "device=" + device + "\n";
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

    private static boolean saveAllValues(Context context, String guid, String androidId,
                                         String mac, String qimei, String oaid, String serial,
                                         String imei, String model, String brand,
                                         String manufacturer, String device) {
        if (guid != null) guid = guid.trim().toLowerCase(Locale.ROOT);
        if (androidId != null) androidId = androidId.trim().toLowerCase(Locale.ROOT);
        if (mac != null) mac = mac.trim().toLowerCase(Locale.ROOT);
        if (qimei != null) qimei = qimei.trim().toLowerCase(Locale.ROOT);
        if (oaid != null) oaid = oaid.trim().toLowerCase(Locale.ROOT);
        if (serial != null) serial = serial.trim();
        if (imei != null) imei = imei.trim();
        if (!isValidHex(guid, 32) || !isValidHex(androidId, 16)
                || !isValidMac(mac) || !isValidHex(qimei, 40)
                || !isValidHex(oaid, 32) || !isValidSerial(serial) || !isValidImei(imei)) {
            return false;
        }
        if (!isValidDeviceValue(model) || !isValidDeviceValue(brand)
                || !isValidDeviceValue(manufacturer) || !isValidDeviceValue(device)) {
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
                    + "qimei=" + qimei + "\n"
                    + "oaid=" + oaid + "\n"
                    + "serial=" + serial + "\n"
                    + "imei=" + imei + "\n"
                    + "model=" + model.trim() + "\n"
                    + "brand=" + brand.trim() + "\n"
                    + "manufacturer=" + manufacturer.trim() + "\n"
                    + "device=" + device.trim() + "\n";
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

    /** Generate a fresh realistic-looking set for the current model (keeps active model values). */
    public static FingerprintValues generateRandomFingerprint() {
        return generateRandomValues(getActiveModel(), getActiveBrand(),
                getActiveManufacturer(), getActiveDevice());
    }

    /**
     * One-click new device: keep the real hardware model (V2337A) so Build/props stay
     * self-consistent, while rotating all software identity identifiers together.
     */
    public static FingerprintValues generateNewDeviceIdentity() {
        return generateRandomValues(getRealModel(), getRealBrand(),
                getRealManufacturer(), getRealDevice());
    }

    /** Generate and persist a new-device identity, enable fingerprint spoof, keep model spoof off. */
    public static boolean saveNewDeviceIdentity(Context context) {
        FingerprintValues fp = generateNewDeviceIdentity();
        if (!saveFingerprintValues(context, fp)) return false;
        if (!saveModelSpoof(context, false)) return false;
        return saveFingerprintSpoof(context, true);
    }

    private static FingerprintValues generateRandomValues(String model, String brand,
                                                          String manufacturer, String device) {
        SecureRandom random = new SecureRandom();
        String guid = randomHex(random, 32);
        String androidId = randomHex(random, 16);
        String qimei = randomHex(random, 40);
        String oaid = randomHex(random, 32);
        String serial = randomSerial(random);
        String imei = randomImei(random);
        byte[] macBytes = new byte[6];
        random.nextBytes(macBytes);
        macBytes[0] = (byte) ((macBytes[0] & 0xfe) | 0x02); // unicast, locally administered
        StringBuilder mac = new StringBuilder();
        for (int i = 0; i < macBytes.length; i++) {
            if (i > 0) mac.append(':');
            mac.append(String.format(Locale.ROOT, "%02x", macBytes[i] & 0xff));
        }
        return new FingerprintValues(guid, androidId, mac.toString(), qimei,
                oaid, serial, imei, model, brand, manufacturer, device);
    }

    public static FingerprintValues getActiveFingerprintValues() {
        return new FingerprintValues(activeFingerprintGuid, activeFingerprintAndroidId,
                activeFingerprintMac, activeFingerprintQimei,
                activeFingerprintOaid, activeFingerprintSerial, activeFingerprintImei,
                getActiveModel(), getActiveBrand(), getActiveManufacturer(), getActiveDevice());
    }

    public static String getFingerprintGuid() { return activeFingerprintGuid; }
    public static String getFingerprintAndroidId() { return activeFingerprintAndroidId; }
    public static String getFingerprintMac() { return activeFingerprintMac; }
    public static String getFingerprintQimei() { return activeFingerprintQimei; }
    public static String getFingerprintOaid() { return activeFingerprintOaid; }
    public static String getFingerprintSerial() { return activeFingerprintSerial; }
    public static String getFingerprintImei() { return activeFingerprintImei; }

    /** Model identity active in this process (saved value, else captured real device). */
    public static String getActiveModel() {
        return isValidDeviceValue(activeModel) ? activeModel : getRealModel();
    }
    public static String getActiveBrand() {
        return isValidDeviceValue(activeBrand) ? activeBrand : getRealBrand();
    }
    public static String getActiveManufacturer() {
        return isValidDeviceValue(activeManufacturer) ? activeManufacturer : getRealManufacturer();
    }
    public static String getActiveDevice() {
        return isValidDeviceValue(activeDevice) ? activeDevice : getRealDevice();
    }

    /**
     * Model identity that QQ should observe when fingerprint-only hooks need a
     * model value: follow the model-spoof switch, otherwise stay on the real one.
     */
    public static String getEffectiveModel() {
        return ENABLE_MODEL_SPOOF ? getActiveModel() : getRealModel();
    }
    public static String getEffectiveBrand() {
        return ENABLE_MODEL_SPOOF ? getActiveBrand() : getRealBrand();
    }
    public static String getEffectiveManufacturer() {
        return ENABLE_MODEL_SPOOF ? getActiveManufacturer() : getRealManufacturer();
    }
    public static String getEffectiveDevice() {
        return ENABLE_MODEL_SPOOF ? getActiveDevice() : getRealDevice();
    }

    public static String getRealModel() {
        return isValidDeviceValue(realDeviceModel) ? realDeviceModel : safeDeviceValue(Build.MODEL, FALLBACK_MODEL);
    }
    public static String getRealBrand() {
        return isValidDeviceValue(realDeviceBrand) ? realDeviceBrand : safeDeviceValue(Build.BRAND, FALLBACK_BRAND);
    }
    public static String getRealManufacturer() {
        return isValidDeviceValue(realDeviceManufacturer) ? realDeviceManufacturer : safeDeviceValue(Build.MANUFACTURER, FALLBACK_MANUFACTURER);
    }
    public static String getRealDevice() {
        return isValidDeviceValue(realDeviceDevice) ? realDeviceDevice : safeDeviceValue(Build.DEVICE, FALLBACK_DEVICE);
    }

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

    private static String randomSerial(SecureRandom random) {
        return "V2337A" + randomHex(random, 8).toUpperCase(Locale.ROOT);
    }

    private static String randomImei(SecureRandom random) {
        StringBuilder base = new StringBuilder("86");
        for (int i = 0; i < 12; i++) base.append(random.nextInt(10));
        return base.toString() + luhnCheckDigit(base.toString());
    }

    private static String luhnCheckDigit(String base14) {
        String full = base14 + "0";
        int sum = 0;
        for (int i = 0; i < full.length(); i++) {
            int d = full.charAt(full.length() - 1 - i) - '0';
            if (i % 2 == 1) { d *= 2; if (d > 9) d -= 9; }
            sum += d;
        }
        return String.valueOf((10 - (sum % 10)) % 10);
    }

    private static boolean isValidImei(String v) {
        if (v == null || v.length() != 15) return false;
        int sum = 0;
        for (int i = 0; i < 15; i++) {
            char c = v.charAt(i);
            if (c < '0' || c > '9') return false;
            int d = c - '0';
            int pos = 14 - i;
            if (pos % 2 == 1) { d *= 2; if (d > 9) d -= 9; }
            sum += d;
        }
        return sum % 10 == 0;
    }

    private static boolean isValidSerial(String v) {
        if (v == null) return false;
        String t = v.trim();
        if (t.length() < 6 || t.length() > 32) return false;
        for (int i = 0; i < t.length(); i++) {
            char c = t.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))) {
                return false;
            }
        }
        return true;
    }

    private static String deriveHex(String seed, int len) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(seed.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : d) {
                sb.append(String.format(Locale.ROOT, "%02x", b & 0xff));
                if (sb.length() >= len) break;
            }
            return sb.substring(0, len);
        } catch (Throwable t) {
            return DEFAULT_FINGERPRINT_OAID;
        }
    }

    private static String deriveSerial(String guid) {
        return "V2337A" + deriveHex(guid + "|serial", 8).toUpperCase(Locale.ROOT);
    }

    private static String deriveImei(String guid) {
        String hex = deriveHex(guid + "|imei", 24);
        StringBuilder base = new StringBuilder("86");
        for (int i = 0; i < 12; i++) {
            base.append(Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16) % 10);
        }
        return base.toString() + luhnCheckDigit(base.toString());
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

    /** Public validator used by the status UI before saving custom model fields. */
    public static boolean isValidModelValue(String v) {
        return isValidDeviceValue(v);
    }

    private static boolean isValidDeviceValue(String v) {
        if (v == null) return false;
        String t = v.trim();
        if (t.isEmpty() || t.length() > 64) return false;
        for (int i = 0; i < t.length(); i++) {
            char c = t.charAt(i);
            if (c < 0x20 || c == '\u007f' || c == '=' || c == '\n' || c == '\r') return false;
        }
        return true;
    }

    /** Called from the crash guard: disable fingerprint spoof for the next launch. */
    public static void disableFingerprintSpoofForNextStart(XC_LoadPackage.LoadPackageParam lpparam) {
        writeFlag(hostFile(lpparam, FINGERPRINT_FILE), false);
    }

    /** Called from the crash guard: disable model spoof for the next launch. */
    public static void disableModelSpoofForNextStart(XC_LoadPackage.LoadPackageParam lpparam) {
        writeFlag(hostFile(lpparam, MODEL_SPOOF_FILE), false);
    }

    /** Persist fingerprint switch for the next QQ process start. */
    public static boolean saveFingerprintSpoof(Context context, boolean enabled) {
        return writeFlag(contextFile(context, FINGERPRINT_FILE), enabled);
    }

    /** Persist model switch for the next QQ process start. */
    public static boolean saveModelSpoof(Context context, boolean enabled) {
        return writeFlag(contextFile(context, MODEL_SPOOF_FILE), enabled);
    }

    // ==================== 1.0.55: diagnostic switches (default ON) ====================

    public static boolean readSavedSecurityHooks(Context context) {
        return readFlagDefaultTrue(contextFile(context, SECURITY_HOOKS_FILE));
    }

    public static boolean saveSecurityHooks(Context context, boolean enabled) {
        return writeFlag(contextFile(context, SECURITY_HOOKS_FILE), enabled);
    }

    public static boolean readSavedFekitHooks(Context context) {
        return readFlagDefaultTrue(contextFile(context, SECURITY_FEKIT_FILE));
    }

    public static boolean saveFekitHooks(Context context, boolean enabled) {
        return writeFlag(contextFile(context, SECURITY_FEKIT_FILE), enabled);
    }

    public static boolean readSavedNativeSecurityHooks(Context context) {
        return readFlagDefaultTrue(contextFile(context, SECURITY_NATIVE_FILE));
    }

    public static boolean saveNativeSecurityHooks(Context context, boolean enabled) {
        return writeFlag(contextFile(context, SECURITY_NATIVE_FILE), enabled);
    }

    public static boolean readSavedTuringHooks(Context context) {
        return readFlagDefaultTrue(contextFile(context, SECURITY_TURING_FILE));
    }

    public static boolean saveTuringHooks(Context context, boolean enabled) {
        return writeFlag(contextFile(context, SECURITY_TURING_FILE), enabled);
    }

    public static boolean isFekitHooksActive() {
        return ENABLE_SECURITY_HOOKS && ENABLE_FEKIT_HOOKS;
    }

    public static boolean isNativeSecurityHooksActive() {
        return ENABLE_SECURITY_HOOKS && ENABLE_NATIVE_SECURITY_HOOKS;
    }

    public static boolean isTuringHooksActive() {
        return ENABLE_SECURITY_HOOKS && ENABLE_TURING_HOOKS;
    }

    public static boolean readSavedReportBlock(Context context) {
        return readFlagDefaultTrue(contextFile(context, REPORT_BLOCK_FILE));
    }

    public static boolean saveReportBlock(Context context, boolean enabled) {
        return writeFlag(contextFile(context, REPORT_BLOCK_FILE), enabled);
    }

    // ==================== 1.0.37: hidden module / hidden package ====================

    /** Default ON: file missing or unreadable => hidden packages stay enabled. */
    private static boolean readFlagDefaultTrue(File file) {
        if (file == null || !file.exists()) return true;
        FileInputStream in = null;
        try {
            in = new FileInputStream(file);
            byte[] buf = new byte[16];
            int n = in.read(buf);
            if (n <= 0) return true;
            String v = new String(buf, 0, n, "UTF-8").trim().toLowerCase();
            return !("0".equals(v) || "false".equals(v) || "off".equals(v) || "disabled".equals(v));
        } catch (Throwable t) {
            return true;
        } finally {
            if (in != null) {
                try { in.close(); } catch (Throwable ignored) {}
            }
        }
    }

    /** Read persisted hidden-package switch (default ON) without changing this process. */
    public static boolean readSavedHidePackages(Context context) {
        return readFlagDefaultTrue(contextFile(context, HIDE_PACKAGES_FILE));
    }

    public static boolean saveHidePackages(Context context, boolean enabled) {
        File f = contextFile(context, HIDE_PACKAGES_FILE);
        if (f == null) return false;
        return writeFlag(f, enabled);
    }

    /**
     * 1.0.38: raw byte read helper. Never use BufferedReader.readLine here:
     * our own stream shield hooks readLine and would replace module-name lines
     * (containing qfun/qwish/xposed/...) with "#", corrupting the saved list.
     */
    private static String readTextRaw(File f, long maxBytes) {
        if (f == null || !f.isFile()) return "";
        FileInputStream in = null;
        try {
            long len = f.length();
            if (len <= 0 || len > maxBytes) return "";
            byte[] buf = new byte[(int) len];
            in = new FileInputStream(f);
            int off = 0;
            while (off < buf.length) {
                int r = in.read(buf, off, buf.length - off);
                if (r <= 0) break;
                off += r;
            }
            return new String(buf, 0, off, StandardCharsets.UTF_8);
        } catch (Throwable t) {
            return "";
        } finally {
            if (in != null) {
                try { in.close(); } catch (Throwable ignored) {}
            }
        }
    }

    /** Read the custom extra hidden package list (files/qeb_hidden_packages.txt). */
    public static String readHiddenPackagesText(Context context) {
        return readTextRaw(contextFile(context, HIDDEN_PACKAGES_FILE), 256 * 1024L);
    }

    /** Write the custom extra hidden package list; effective after QQ force-stop + restart. */
    public static boolean saveHiddenPackagesText(Context context, String text) {
        File f = contextFile(context, HIDDEN_PACKAGES_FILE);
        if (f == null) return false;
        FileOutputStream out = null;
        try {
            File parent = f.getParentFile();
            if (parent != null && !parent.exists()) {
                //noinspection ResultOfMethodCallIgnored
                parent.mkdirs();
            }
            out = new FileOutputStream(f, false);
            out.write((text == null ? "" : text).getBytes(StandardCharsets.UTF_8));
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

    /** Read hidden-package switch from a host file at hook-install time (default ON). */
    public static boolean readHidePackagesFromHost(XC_LoadPackage.LoadPackageParam lpparam) {
        return readFlagDefaultTrue(hostDirFile(lpparam, HIDE_PACKAGES_FILE));
    }

    /** Read hidden package list from host files dir at hook-install time. */
    public static String readHiddenPackagesFromHost(XC_LoadPackage.LoadPackageParam lpparam) {
        return readTextRaw(hostDirFile(lpparam, HIDDEN_PACKAGES_FILE), 256 * 1024L);
    }

    public static ClassLoader getClassLoader() {
        return classLoader;
    }
}