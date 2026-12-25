package io.github.xalsace.qqbypass.hooks;

import android.os.Build;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

import io.github.xalsace.qqbypass.NativeBypass;
import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * Device model calibration/spoof, opt-in via its own switch.
 *
 * The goal is to keep one model identity consistent across every layer QQ uses:
 *  - android.os.Build.MODEL / BRAND / MANUFACTURER / DEVICE static fields
 *  - android.os.SystemProperties.get("ro.product.*")
 *  - Pandora DeviceInfoMonitor getters (PR #5)
 *  - System.getProperty("http.agent") UA (PR #5)
 *  - Native __system_property_get("ro.product.*") via NativeBypass
 *
 * Values are stored in the same qeb_fingerprint_values.txt as GUID/android_id/MAC/
 * Qimei; when absent they default to the real Build values captured at startup.
 * This class is not a randomizer: random fake models are a strong device-tampering
 * signal and should not be used on an account that is already logged in.
 */
public final class ModelSpoofHook {

    private static volatile boolean httpAgentLogged = false;
    private static volatile boolean propertyLogged = false;
    private static volatile boolean monitorLogged = false;

    private ModelSpoofHook() {}

    public static void hook(XC_LoadPackage.LoadPackageParam lpparam) {
        if (!HookConfig.ENABLE_MODEL_SPOOF) {
            XposedEntry.log("Model spoof: OFF, skip");
            return;
        }

        final String model = HookConfig.getActiveModel();
        final String brand = HookConfig.getActiveBrand();
        final String manufacturer = HookConfig.getActiveManufacturer();
        final String device = HookConfig.getActiveDevice();

        XposedEntry.log("Initializing device model calibration/spoof");
        installCrashGuard(lpparam);

        // Apply the static Build fields first so every later hooks/readers see the
        // same identity. Some ROMs reject final-field reflection; the method hooks
        // below still keep QQ's collectors consistent if that happens.
        applyBuildFields(model, brand, manufacturer, device);

        hookSystemProperties(model, brand, manufacturer, device);
        hookDeviceMonitor(model, brand, manufacturer, device);
        hookHttpAgent(model);

        // Native property getter hook. NativeBypass is initialized later by
        // UnifiedHookCoordinator; this call only stores the values in native memory
        // so install_hooks_thread() can pick them up when it runs.
        try {
            if (NativeBypass.isLibraryLoaded()) {
                NativeBypass.setModelSpoof(model, brand, manufacturer, device, true);
                XposedEntry.log("Model spoof native config sent");
            }
        } catch (Throwable t) {
            XposedEntry.log("Model spoof native config failed: " + t);
        }

        HookConfig.loadPackageParam = lpparam;
        XposedEntry.log("Device model spoof armed: MODEL=" + model
                + ", BRAND=" + brand + ", MANUFACTURER=" + manufacturer
                + ", DEVICE=" + device);
    }

    private static void installCrashGuard(final XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            final Thread.UncaughtExceptionHandler previous =
                    Thread.getDefaultUncaughtExceptionHandler();
            if (previous instanceof ModelCrashGuard) return;
            Thread.setDefaultUncaughtExceptionHandler(new ModelCrashGuard(previous, lpparam));
        } catch (Throwable t) {
            XposedEntry.log("Model spoof crash guard install failed: " + t);
        }
    }

    private static final class ModelCrashGuard implements Thread.UncaughtExceptionHandler {
        private final Thread.UncaughtExceptionHandler previous;
        private final XC_LoadPackage.LoadPackageParam lpparam;

        ModelCrashGuard(Thread.UncaughtExceptionHandler previous,
                        XC_LoadPackage.LoadPackageParam lpparam) {
            this.previous = previous;
            this.lpparam = lpparam;
        }

        @Override
        public void uncaughtException(Thread thread, Throwable throwable) {
            try {
                HookConfig.disableModelSpoofForNextStart(lpparam);
            } catch (Throwable ignored) {}
            if (previous != null) {
                previous.uncaughtException(thread, throwable);
            } else {
                android.os.Process.killProcess(android.os.Process.myPid());
                System.exit(10);
            }
        }
    }

    // ------------------------------------------------------------ Build fields

    private static void applyBuildFields(String model, String brand,
                                        String manufacturer, String device) {
        int applied = 0;
        if (setStaticStringField("MODEL", model)) applied++;
        if (setStaticStringField("BRAND", brand)) applied++;
        if (setStaticStringField("MANUFACTURER", manufacturer)) applied++;
        if (setStaticStringField("DEVICE", device)) applied++;
        XposedEntry.log("Model spoof Build fields applied: " + applied + "/4"
                + " (MODEL=" + Build.MODEL + ", BRAND=" + Build.BRAND
                + ", MANUFACTURER=" + Build.MANUFACTURER + ", DEVICE=" + Build.DEVICE + ")");
    }

    private static boolean setStaticStringField(String fieldName, String value) {
        try {
            Field field = Build.class.getField(fieldName);
            field.setAccessible(true);
            try {
                field.set(null, value);
            } catch (IllegalAccessException first) {
                // Fallback for ROMs that still enforce final on static fields.
                try {
                    Field modifiers = Field.class.getDeclaredField("modifiers");
                    modifiers.setAccessible(true);
                    modifiers.setInt(field, field.getModifiers() & ~Modifier.FINAL);
                    field.set(null, value);
                } catch (Throwable second) {
                    throw first;
                }
            }
            Object actual = field.get(null);
            if (value.equals(actual)) return true;
            XposedEntry.log("Model spoof Build." + fieldName + " did not stick (actual=" + actual + ")");
            return false;
        } catch (Throwable t) {
            XposedEntry.log("Model spoof Build." + fieldName + " failed: " + t);
            return false;
        }
    }

    // ------------------------------------------------------------ SystemProperties

    private static void hookSystemProperties(final String model, final String brand,
                                             final String manufacturer, final String device) {
        try {
            HookUtils.hookAllMethods("android.os.SystemProperties", "get",
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                            if (param.args == null || param.args.length == 0) return;
                            if (!(param.args[0] instanceof String)) return;
                            String key = (String) param.args[0];
                            String replacement = propertyReplacement(key, model, brand, manufacturer, device);
                            if (replacement == null) return;
                            param.setResult(replacement);
                            if (!propertyLogged) {
                                propertyLogged = true;
                                XposedEntry.log("Model spoof SystemProperties.get -> " + key + "=" + replacement);
                            }
                        }
                    });
        } catch (Throwable t) {
            XposedEntry.log("Model spoof SystemProperties hook failed: " + t);
        }
    }

    private static String propertyReplacement(String key, String model, String brand,
                                              String manufacturer, String device) {
        if ("ro.product.model".equals(key)) return model;
        if ("ro.product.brand".equals(key)) return brand;
        if ("ro.product.manufacturer".equals(key)) return manufacturer;
        if ("ro.product.device".equals(key)) return device;
        return null;
    }

    // ------------------------------------------------------------ Pandora / HTTP UA

    private static void hookDeviceMonitor(final String model, final String brand,
                                          final String manufacturer, final String device) {
        hookMonitorString("getModel", model);
        hookMonitorString("getBrand", brand);
        hookMonitorString("getManufacturer", manufacturer);
        hookMonitorString("getDevice", device);
    }

    private static void hookMonitorString(String methodName, final String value) {
        try {
            HookUtils.hookAllMethods(
                    "com.tencent.qmethod.pandoraex.monitor.DeviceInfoMonitor", methodName,
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                            if (param.getResult() instanceof String) {
                                param.setResult(value);
                                if (!monitorLogged) {
                                    monitorLogged = true;
                                    XposedEntry.log("Model spoof DeviceInfoMonitor -> " + methodName + "=" + value);
                                }
                            }
                        }
                    });
        } catch (Throwable t) {
            XposedEntry.log("Model spoof DeviceInfoMonitor." + methodName + " failed: " + t);
        }
    }

    private static void hookHttpAgent(final String model) {
        final String vmVersion = System.getProperty("java.vm.version", "2.1.0");
        try {
            HookUtils.hookAllMethods("java.lang.System", "getProperty", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                    if (param.args == null || param.args.length == 0) return;
                    if (!(param.args[0] instanceof String)) return;
                    if (!"http.agent".equals(param.args[0])) return;

                    String ua = "Dalvik/" + vmVersion
                            + " (Linux; U; Android " + Build.VERSION.RELEASE
                            + "; " + model + " Build/" + Build.ID + ")";
                    if (!httpAgentLogged) {
                        httpAgentLogged = true;
                        XposedEntry.log("Model spoof http.agent -> " + ua);
                    }
                    param.setResult(ua);
                }
            });
        } catch (Throwable t) {
            XposedEntry.log("Model spoof http.agent hook failed: " + t);
        }
    }
}