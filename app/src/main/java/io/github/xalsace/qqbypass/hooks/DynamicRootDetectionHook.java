package io.github.xalsace.qqbypass.hooks;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

import org.luckypray.dexkit.result.MethodData;

import java.io.File;
import java.lang.reflect.Member;
import java.util.List;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.detector.DexKitDetector;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * DexKit-based Root Detection Bypass
 * Dynamically locates and hooks obfuscated su path checkers
 */
public class DynamicRootDetectionHook {

    private static final String[] SU_PATHS = {
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/su/bin/su",
        "/data/local/su",
        "/data/local/bin/su",
        "/data/local/xbin/su",
        "/system/sd/xbin/su",
        "/system/bin/failsafe/su",
        "/data/adb/magisk",
        "/data/adb/ksu"
    };

    public static void hook(XC_LoadPackage.LoadPackageParam lpparam) {
        // Universal hook: File.exists() - catches all path checks. Always on,
        // even in QQ950-only mode, because it is cheap and version independent.
        hookFileExists();

        if (!HookConfig.isDynamicEnabled() || !HookConfig.ENABLE_ROOT_BYPASS) {
            XposedEntry.log("DynamicRoot: DexKit branch disabled by mode ("
                    + HookConfig.getActiveModeLabel() + ")");
            return;
        }

        XposedEntry.log("Initializing DexKit-based Root Detection Bypass");

        // Dynamic hooks: DexKit-discovered su path checkers
        new Thread(() -> {
            try {
                // Wait for the shared scan to finish instead of a fixed sleep.
                // The old sleep(5000) raced the scan and read an empty cache;
                // awaitReady() blocks until the bridge is up (false = subprocess).
                if (!DexKitDetector.awaitReady(30000)) {
                    XposedEntry.log("DynamicRoot: DexKit not available, skipping dynamic hooks");
                    return;
                }
                hookSuPathCheckers(lpparam);
                hookPackageQueries(lpparam);

            } catch (Exception e) {
                XposedEntry.log("Dynamic root detection hook failed: " + e.getMessage());
            }
        }).start();
    }

    private static void hookFileExists() {
        HookUtils.hookMethod(File.class, "exists",
            new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    File file = (File) param.thisObject;
                    String path = file.getAbsolutePath();

                    if (isSuspiciousPath(path)) {
                        param.setResult(false);
                        XposedEntry.log("File.exists blocked: " + path);
                    }
                }
            });
    }

    private static void hookSuPathCheckers(XC_LoadPackage.LoadPackageParam lpparam) {
        List<MethodData> suCheckers = DexKitDetector.findSuPathCheckers();
        if (suCheckers.isEmpty()) {
            XposedEntry.log("DynamicRoot: No su path checkers found by DexKit");
            return;
        }

        XposedEntry.log("DynamicRoot: Hooking " + suCheckers.size() + " su path checkers");

        for (MethodData methodData : suCheckers) {
            try {
                String className = methodData.getClassName();
                String methodName = methodData.getMethodName();

                Member method;
                try {
                    method = methodData.getMethodInstance(lpparam.classLoader);
                } catch (Throwable t) {
                    continue;
                }

                XposedBridge.hookMethod(method, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        // If method returns boolean (isRooted check), force false
                        if (param.getResult() instanceof Boolean && (Boolean) param.getResult()) {
                            param.setResult(false);
                            XposedEntry.log("Su path checker neutralized: " + className);
                        }
                    }
                });

                XposedEntry.log("Hooked su path checker: " + className + "." + methodName);

            } catch (Exception e) {
                XposedEntry.log("Failed to hook su checker: " + e.getMessage());
            }
        }
    }

    private static void hookPackageQueries(XC_LoadPackage.LoadPackageParam lpparam) {
        List<MethodData> packageQueries = DexKitDetector.findSuspiciousPackageQueries();
        if (packageQueries.isEmpty()) {
            XposedEntry.log("DynamicRoot: No package queries found by DexKit");
            return;
        }

        XposedEntry.log("DynamicRoot: Hooking " + packageQueries.size() + " package queries");

        for (MethodData methodData : packageQueries) {
            try {
                String className = methodData.getClassName();
                String methodName = methodData.getMethodName();

                Member method;
                try {
                    method = methodData.getMethodInstance(lpparam.classLoader);
                } catch (Throwable t) {
                    continue;
                }

                XposedBridge.hookMethod(method, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        // getPackageInfo / getApplicationInfo style: hide suspicious packages.
                        for (Object arg : param.args) {
                            if (arg instanceof String) {
                                String pkg = (String) arg;
                                if (isSuspiciousPackage(pkg)) {
                                    throw new android.content.pm.PackageManager.NameNotFoundException(
                                        "Package not found: " + pkg);
                                }
                            }
                        }
                    }

                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        Object result = param.getResult();
                        if (!(result instanceof List)) return;
                        List<?> src = (List<?>) result;
                        java.util.ArrayList<Object> filtered = null;
                        for (int i = 0; i < src.size(); i++) {
                            Object item = src.get(i);
                            String pkg = extractPackageName(item);
                            if (pkg != null && isSuspiciousPackage(pkg)) {
                                if (filtered == null) {
                                    filtered = new java.util.ArrayList<>(src.size());
                                    for (int j = 0; j < i; j++) filtered.add(src.get(j));
                                }
                                XposedEntry.log("Package query result filtered: " + pkg);
                            } else if (filtered != null) {
                                filtered.add(item);
                            }
                        }
                        if (filtered != null) {
                            param.setResult(filtered);
                        }
                    }
                });

                XposedEntry.log("Hooked package query: " + className + "." + methodName);

            } catch (Exception e) {
                XposedEntry.log("Failed to hook package query: " + e.getMessage());
            }
        }
    }

    private static String extractPackageName(Object item) {
        if (item == null) return null;
        try {
            if (item instanceof android.content.pm.PackageInfo) {
                return ((android.content.pm.PackageInfo) item).packageName;
            }
            if (item instanceof android.content.pm.ApplicationInfo) {
                return ((android.content.pm.ApplicationInfo) item).packageName;
            }
            // ResolveInfo.activityInfo.packageName / serviceInfo / providerInfo
            for (String field : new String[]{"activityInfo", "serviceInfo", "providerInfo"}) {
                try {
                    java.lang.reflect.Field f = item.getClass().getField(field);
                    Object info = f.get(item);
                    if (info != null) {
                        Object pkg = info.getClass().getField("packageName").get(info);
                        if (pkg instanceof String) return (String) pkg;
                    }
                } catch (Throwable ignored) {}
            }
        } catch (Throwable ignored) {}
        return null;
    }

    private static boolean isSuspiciousPath(String path) {
        if (path == null) return false;
        String lower = path.toLowerCase();

        for (String suPath : SU_PATHS) {
            if (lower.contains(suPath)) return true;
        }

        return lower.contains("magisk") || lower.contains("supersu")
            || lower.contains("superuser") || lower.contains("ksu")
            || lower.contains("xposed") || lower.contains("lsposed")
            || lower.contains("lspatch") || lower.contains("lsplant")
            || lower.contains("vector") || lower.contains("pine") || lower.contains("fpa")
            || lower.contains("/data/adb");
    }

    private static boolean isSuspiciousPackage(String pkg) {
        if (pkg == null) return false;
        String lower = pkg.toLowerCase();

        return lower.contains("magisk") || lower.contains("supersu")
            || lower.contains("superuser") || lower.contains("xposed")
            || lower.contains("lsposed") || lower.contains("edxposed")
            || lower.contains("lspatch") || lower.contains("lsplant")
            || lower.contains("vector") || lower.contains("pine") || lower.contains("fpa")
            || lower.contains("kernelsu")
            || lower.contains("bluestacks") || lower.contains("genymotion")
            || lower.contains("ldplayer") || lower.contains("noxplayer");
    }
}
