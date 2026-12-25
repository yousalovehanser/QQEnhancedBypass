package io.github.xalsace.qqbypass.hooks;

import android.os.Build;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * Tablet-style device fingerprint replacement, opt-in via the status page switch.
 *
 * Ported from WeChatTablet's QQSafetyShield device identity spoof (own-device profile):
 *  - oicq.wlogin_sdk.tools.util: guid / mac / android_id + stop save/needChangeGuid
 *  - com.tencent.qimei.sdk.Qimei.getQimei16/getQimei36
 *  - Settings.Secure android_id
 * Linked with upstream PR #5: rebuild http.agent and Pandora model getters from the
 * current Build fields, plus suppress Pandora anomaly reports and QSec SocketStatus.
 *
 * When switch is OFF nothing in this class is installed, so launch behavior stays on
 * the proven baseline and no real device identifier is touched.
 */
public final class DeviceIdentitySpoofHook {

    private static volatile boolean httpAgentLogged = false;
    private static volatile boolean reporterLogged = false;
    private static volatile boolean socketLogged = false;

    private DeviceIdentitySpoofHook() {}

    public static void hook(XC_LoadPackage.LoadPackageParam lpparam) {
        if (!HookConfig.ENABLE_FINGERPRINT_SPOOF) {
            XposedEntry.log("Device fingerprint spoof: OFF, skip");
            return;
        }
        XposedEntry.log("Initializing tablet-style device fingerprint spoof");
        final HookConfig.FingerprintValues fp = HookConfig.getActiveFingerprintValues();
        installCrashGuard(lpparam);
        installWLoginSpoof(lpparam, fp);
        installQimeiSpoof(lpparam, fp.qimei);
        installAndroidIdSpoof(fp);
        installAdditionalIdentifiers(fp);
        installHttpAgent();
        installDeviceMonitor();
        installMonitorReporter();
        installQSecSocketStatus(lpparam);
        HookConfig.loadPackageParam = lpparam;
        XposedEntry.log("Device fingerprint spoof armed: guid=" + fp.guid
                + ", androidId=" + fp.androidId + ", mac=" + fp.mac
                + ", oaid=" + fp.oaid + ", serial=" + fp.serial + ", imei=" + fp.imei);
    }

    /**
     * Safety net: if this process dies with an uncaught exception while the
     * fingerprint spoof is active, persist OFF for the next launch so the user
     * never gets stuck in a boot loop and can retry after updating the module.
     */
    private static void installCrashGuard(final XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            final Thread.UncaughtExceptionHandler previous =
                    Thread.getDefaultUncaughtExceptionHandler();
            if (previous instanceof SpoofCrashGuard) return;
            Thread.setDefaultUncaughtExceptionHandler(new SpoofCrashGuard(previous, lpparam));
        } catch (Throwable t) {
            XposedEntry.log("Fingerprint spoof crash guard install failed: " + t);
        }
    }

    private static final class SpoofCrashGuard implements Thread.UncaughtExceptionHandler {
        private final Thread.UncaughtExceptionHandler previous;
        private final XC_LoadPackage.LoadPackageParam lpparam;

        SpoofCrashGuard(Thread.UncaughtExceptionHandler previous,
                        XC_LoadPackage.LoadPackageParam lpparam) {
            this.previous = previous;
            this.lpparam = lpparam;
        }

        @Override
        public void uncaughtException(Thread thread, Throwable throwable) {
            try {
                HookConfig.disableFingerprintSpoofForNextStart(lpparam);
            } catch (Throwable ignored) {}
            if (previous != null) {
                previous.uncaughtException(thread, throwable);
            } else {
                android.os.Process.killProcess(android.os.Process.myPid());
                System.exit(10);
            }
        }
    }

    // ------------------------------------------------------------ wlogin identity

    private static void installWLoginSpoof(XC_LoadPackage.LoadPackageParam lpparam,
                                           HookConfig.FingerprintValues fp) {
        Class<?> util = XposedHelpers.findClassIfExists("oicq.wlogin_sdk.tools.util",
                lpparam.classLoader);
        if (util == null) {
            XposedEntry.log("Fingerprint spoof: wlogin util not found");
            return;
        }
        byte[] guidBytes = hexToBytes(fp.guid);
        hookBytesOrString(util, setOf("generateGuid", "getGuidFromFile", "get_last_guid"),
                "wlogin.guid", guidBytes, fp.guid);
        hookBytesOrString(util, setOf("get_mac_addr", "get_last_mac"),
                "wlogin.mac", fp.mac.getBytes(StandardCharsets.UTF_8), fp.mac);
        hookBytesOrString(util, setOf("get_saved_android_id"),
                "wlogin.android_id", fp.androidId.getBytes(StandardCharsets.UTF_8), fp.androidId);
        hookBoolean(util, setOf("needChangeGuid"), "wlogin.needChangeGuid", false);
        suppressWrites(util, setOf("save_cur_guid", "save_cur_mac", "saveGuidToFile",
                "save_android_id", "save_cur_flag"));
    }

    private static Set<String> setOf(String... values) {
        return new HashSet<String>(Arrays.asList(values));
    }

    private static byte[] hexToBytes(String hex) {
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    private static void hookBytesOrString(Class<?> clazz, Set<String> names, String tag,
                                          final byte[] bytesValue, final String stringValue) {
        int bound = 0;
        for (final Method m : clazz.getDeclaredMethods()) {
            if (!names.contains(m.getName())) continue;
            if (Modifier.isAbstract(m.getModifiers())) continue;
            try {
                m.setAccessible(true);
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        if (m.getReturnType() == byte[].class && bytesValue != null) {
                            param.setResult(bytesValue.clone());
                        } else if (m.getReturnType() == String.class && stringValue != null) {
                            param.setResult(stringValue);
                        }
                    }
                });
                bound++;
            } catch (Throwable t) {
                XposedEntry.log("Fingerprint spoof " + tag + "." + m.getName() + " failed: " + t);
            }
        }
        XposedEntry.log("Fingerprint spoof " + tag + " bound=" + bound);
    }

    private static void hookBoolean(Class<?> clazz, Set<String> names, String tag, final boolean value) {
        int bound = 0;
        for (final Method m : clazz.getDeclaredMethods()) {
            if (!names.contains(m.getName())) continue;
            if (m.getReturnType() != boolean.class) continue;
            try {
                m.setAccessible(true);
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        param.setResult(value);
                    }
                });
                bound++;
            } catch (Throwable t) {
                XposedEntry.log("Fingerprint spoof " + tag + "." + m.getName() + " failed: " + t);
            }
        }
        XposedEntry.log("Fingerprint spoof " + tag + " bound=" + bound);
    }

    private static void suppressWrites(Class<?> clazz, Set<String> names) {
        int bound = 0;
        for (final Method m : clazz.getDeclaredMethods()) {
            if (!names.contains(m.getName())) continue;
            if (Modifier.isAbstract(m.getModifiers())) continue;
            try {
                m.setAccessible(true);
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        Class<?> rt = m.getReturnType();
                        if (rt == void.class) param.setResult(null);
                        else if (rt == boolean.class) param.setResult(false);
                        else if (rt == int.class) param.setResult(0);
                        else if (rt == long.class) param.setResult(0L);
                        else if (rt == byte[].class) param.setResult(new byte[0]);
                        else param.setResult(null);
                    }
                });
                bound++;
            } catch (Throwable t) {
                XposedEntry.log("Fingerprint spoof suppress " + m.getName() + " failed: " + t);
            }
        }
        XposedEntry.log("Fingerprint spoof suppressed writes bound=" + bound);
    }

    // ------------------------------------------------------------ Qimei

    private static void installQimeiSpoof(XC_LoadPackage.LoadPackageParam lpparam, String qimeiValue) {
        Class<?> qimei = XposedHelpers.findClassIfExists("com.tencent.qimei.sdk.Qimei",
                lpparam.classLoader);
        if (qimei == null) {
            XposedEntry.log("Fingerprint spoof: Qimei class not found, skipped");
            return;
        }
        hookBytesOrString(qimei, setOf("getQimei16", "getQimei36"),
                "qimei", qimeiValue.getBytes(StandardCharsets.UTF_8), qimeiValue);
    }

    // ------------------------------------------------------------ Settings.Secure

    private static void installAndroidIdSpoof(final HookConfig.FingerprintValues fp) {
        HookUtils.hookAllMethods("android.provider.Settings$Secure", "getString",
                new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        if (param.args == null || param.args.length == 0) return;
                        String key = null;
                        for (int i = param.args.length - 1; i >= 0; i--) {
                            if (param.args[i] instanceof String) { key = (String) param.args[i]; break; }
                        }
                        if (key == null) return;
                        if ("android_id".equalsIgnoreCase(key)) {
                            param.setResult(fp.androidId);
                        } else if ("oaid".equalsIgnoreCase(key)) {
                            param.setResult(fp.oaid);
                        }
                    }
                });
    }

    /**
     * Cover the remaining stable device identifiers that QQ/Pandora can cross-check
     * against Wlogin: OAID, serial number and IMEI. Values come from the same
     * fingerprint file snapshot so a new-device identity is all-or-nothing.
     */
    private static void installAdditionalIdentifiers(final HookConfig.FingerprintValues fp) {
        // Build.SERIAL field + Build.getSerial()
        try {
            Field serialField = Build.class.getField("SERIAL");
            serialField.setAccessible(true);
            serialField.set(null, fp.serial);
            XposedEntry.log("Fingerprint spoof Build.SERIAL field set");
        } catch (Throwable t) {
            XposedEntry.log("Fingerprint spoof Build.SERIAL field skipped: " + t);
        }
        HookUtils.hookMethod(Build.class, "getSerial", new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                param.setResult(fp.serial);
            }
        });

        // SystemProperties serial props
        HookUtils.hookAllMethods("android.os.SystemProperties", "get", new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                if (param.args == null || param.args.length == 0) return;
                if (!(param.args[0] instanceof String)) return;
                String key = (String) param.args[0];
                if ("ro.serialno".equals(key) || "ro.boot.serialno".equals(key)
                        || "persist.sys.serialno".equals(key) || "gsm.serial".equals(key)) {
                    param.setResult(fp.serial);
                }
            }
        });

        // Telephony identifiers: IMEI / legacy device id
        for (String method : new String[]{"getImei", "getDeviceId"}) {
            HookUtils.hookAllMethods("android.telephony.TelephonyManager", method,
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                            if (param.getResult() instanceof String) {
                                param.setResult(fp.imei);
                            }
                        }
                    });
        }

        // Pandora DeviceInfoMonitor additional getters
        hookMonitorString("getImei", new ValueProvider() {
            public String get() { return fp.imei; }
        });
        hookMonitorString("getSerial", new ValueProvider() {
            public String get() { return fp.serial; }
        });
        hookMonitorString("getOAID", new ValueProvider() {
            public String get() { return fp.oaid; }
        });
        hookMonitorString("getOaid", new ValueProvider() {
            public String get() { return fp.oaid; }
        });
        hookMonitorString("getAndroidId", new ValueProvider() {
            public String get() { return fp.androidId; }
        });
        hookMonitorString("getMacAddress", new ValueProvider() {
            public String get() { return fp.mac; }
        });
        hookMonitorString("getMac", new ValueProvider() {
            public String get() { return fp.mac; }
        });
    }

    // ------------------------------------------------------------ PR #5 linked hooks

    private static void installHttpAgent() {
        final String vmVersion = System.getProperty("java.vm.version", "2.1.0");
        HookUtils.hookAllMethods("java.lang.System", "getProperty", new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                if (param.args == null || param.args.length == 0) return;
                if (!(param.args[0] instanceof String)) return;
                if (!"http.agent".equals(param.args[0])) return;

                String ua = "Dalvik/" + vmVersion
                        + " (Linux; U; Android " + Build.VERSION.RELEASE
                        + "; " + HookConfig.getEffectiveModel() + " Build/" + Build.ID + ")";
                if (!httpAgentLogged) {
                    httpAgentLogged = true;
                    XposedEntry.log("System.getProperty(http.agent) rebuilt -> " + ua);
                }
                param.setResult(ua);
            }
        });
    }

    private static void installDeviceMonitor() {
        hookMonitorString("getModel", new ValueProvider() {
            public String get() { return HookConfig.getEffectiveModel(); }
        });
        hookMonitorString("getBrand", new ValueProvider() {
            public String get() { return HookConfig.getEffectiveBrand(); }
        });
        hookMonitorString("getManufacturer", new ValueProvider() {
            public String get() { return HookConfig.getEffectiveManufacturer(); }
        });
        hookMonitorString("getDevice", new ValueProvider() {
            public String get() { return HookConfig.getEffectiveDevice(); }
        });
    }

    private interface ValueProvider {
        String get();
    }

    private static void hookMonitorString(String methodName, final ValueProvider provider) {
        HookUtils.hookAllMethods(
                "com.tencent.qmethod.pandoraex.monitor.DeviceInfoMonitor", methodName,
                new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        if (param.getResult() instanceof String) {
                            param.setResult(provider.get());
                        }
                    }
                });
    }

    private static void installMonitorReporter() {
        HookUtils.hookAllMethods(
                "com.tencent.qmethod.pandoraex.core.MonitorReporter", "report",
                new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        if (!(param.method instanceof Method)) return;
                        if (((Method) param.method).getReturnType() != void.class) return;
                        param.setResult(null);
                        if (!reporterLogged) {
                            reporterLogged = true;
                            XposedEntry.log("Pandora MonitorReporter.report suppressed");
                        }
                    }
                });
    }

    private static void installQSecSocketStatus(XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            Class<?> clazz = XposedHelpers.findClassIfExists(
                    "com.tencent.mobileqq.qsec.qsecurity.utils.SocketStatus",
                    lpparam.classLoader);
            if (clazz == null) {
                XposedEntry.log("Fingerprint spoof: SocketStatus not present, skip");
                return;
            }
            int hooked = 0;
            for (Method m : clazz.getDeclaredMethods()) {
                if (!"checkSocket".equals(m.getName())) continue;
                if (m.getReturnType() != int.class) continue;
                if (m.getParameterTypes().length != 1 || m.getParameterTypes()[0] != String.class) continue;
                try {
                    m.setAccessible(true);
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                            param.setResult(0);
                            if (!socketLogged) {
                                socketLogged = true;
                                XposedEntry.log("QSec SocketStatus.checkSocket neutralized -> 0");
                            }
                        }
                    });
                    hooked++;
                } catch (Throwable t) {
                    XposedEntry.log("SocketStatus hook failed: " + t);
                }
            }
            XposedEntry.log("QSec SocketStatus checkSocket hooks: " + hooked);
        } catch (Throwable t) {
            XposedEntry.log("QSec SocketStatus hook failed: " + t);
        }
    }
}
