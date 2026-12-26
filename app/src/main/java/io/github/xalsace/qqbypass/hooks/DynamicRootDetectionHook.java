package io.github.xalsace.qqbypass.hooks;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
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
        hookPackageManager();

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
        UnifiedHookCoordinator.recordMetric("core.file_exists", 1);
    }

    /**
     * Universal PackageManager API hook (safe layer). Applied on the real
     * framework implementation so callers get the normal NameNotFoundException
     * semantics instead of an exception thrown from an obfuscated wrapper.
     */
    private static void hookPackageManager() {
        try {
            Class<?> clazz = XposedHelpers.findClass(
                    "android.app.ApplicationPackageManager", HookConfig.getClassLoader());
            String[] methods = {
                "getPackageInfo", "getApplicationInfo", "getActivityInfo", "getServiceInfo",
                "getInstalledPackages", "getInstalledApplications", "queryIntentActivities",
                "queryBroadcastReceivers", "queryServices", "queryContentProviders",
                // 1.0.35: cover AsUser / multi-package / uid variants too
                "getPackageInfoAsUser", "getApplicationInfoAsUser",
                "getInstalledPackagesAsUser", "getInstalledApplicationsAsUser",
                "queryIntentActivitiesAsUser", "queryIntentServices", "queryIntentReceivers",
                "queryIntentActivityOptions", "getPackagesForUid", "getPackagesHoldingPermissions"
            };
            int hooked = 0;
            for (String name : methods) {
                XC_MethodHook callback = new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        hideSuspiciousPackageArgs(param);
                    }

                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        filterPackageListResult(param);
                    }
                };
                XposedBridge.hookAllMethods(clazz, name, callback);
                hooked++;
            }
            XposedEntry.log("Universal PackageManager hooks installed: " + hooked);
            UnifiedHookCoordinator.recordMetric("core.package_manager", hooked);
        } catch (Throwable t) {
            UnifiedHookCoordinator.recordMetric("core.package_manager", 0);
            XposedEntry.log("Universal PackageManager hooks unavailable: " + t.getMessage());
        }
    }

    private static void hideSuspiciousPackageArgs(XC_MethodHook.MethodHookParam param) throws Throwable {
        if (param.args == null) return;
        for (Object arg : param.args) {
            if (arg instanceof String) {
                String pkg = (String) arg;
                if (isSuspiciousPackage(pkg)) {
                    XposedEntry.log("Package query blocked: " + pkg);
                    throw new android.content.pm.PackageManager.NameNotFoundException(
                            "Package not found: " + pkg);
                }
                if (ProtectionShieldHook.isHiddenPackage(pkg)) {
                    ProtectionShieldHook.logHiddenPackageQuery(
                            ((java.lang.reflect.Method) param.method).getName(), pkg);
                    Class<?> rt = ((java.lang.reflect.Method) param.method).getReturnType();
                    if (rt != void.class && !rt.isPrimitive()
                            && !List.class.isAssignableFrom(rt) && !rt.isArray()) {
                        param.setResult(null);
                        return;
                    }
                }
            }
        }
    }

    private static void filterPackageListResult(XC_MethodHook.MethodHookParam param) {
        Object result = param.getResult();
        try {
            if (result instanceof String[]) {
                // getPackagesForUid(int) returns String[]
                String[] src = (String[]) result;
                java.util.ArrayList<String> kept = null;
                for (int i = 0; i < src.length; i++) {
                    String pkg = src[i];
                    if (pkg != null && (isSuspiciousPackage(pkg)
                            || ProtectionShieldHook.isHiddenPackage(pkg))) {
                        if (kept == null) {
                            kept = new java.util.ArrayList<>(src.length);
                            for (int j = 0; j < i; j++) kept.add(src[j]);
                        }
                        ProtectionShieldHook.logHiddenPackageQuery("getPackagesForUid", pkg);
                    } else if (kept != null) {
                        kept.add(pkg);
                    }
                }
                if (kept != null) {
                    param.setResult(kept.toArray(new String[0]));
                }
                return;
            }
            if (!(result instanceof List)) return;
            List<?> src = (List<?>) result;
            java.util.ArrayList<Object> filtered = null;
            for (int i = 0; i < src.size(); i++) {
                Object item = src.get(i);
                String pkg = extractPackageName(item);
                if (pkg != null && (isSuspiciousPackage(pkg)
                        || ProtectionShieldHook.isHiddenPackage(pkg))) {
                    if (filtered == null) {
                        filtered = new java.util.ArrayList<>(src.size());
                        for (int j = 0; j < i; j++) filtered.add(src.get(j));
                    }
                    ProtectionShieldHook.logFilteredPackages(
                            ((java.lang.reflect.Method) param.method).getName(), 1);
                } else if (filtered != null) {
                    filtered.add(item);
                }
            }
            if (filtered != null) param.setResult(filtered);
        } catch (Throwable t) {
            XposedEntry.log("Package list filter failed: " + t.getMessage());
        }
    }

    private static void hookSuPathCheckers(XC_LoadPackage.LoadPackageParam lpparam) {
        List<MethodData> suCheckers = DexKitDetector.findSuPathCheckers();
        if (suCheckers.isEmpty()) {
            XposedEntry.log("DynamicRoot: No su path checkers found by DexKit");
            UnifiedHookCoordinator.recordMetric("dyn.su_path", 0);
            return;
        }

        XposedEntry.log("DynamicRoot: Hooking " + suCheckers.size() + " su path checkers");
        int hooked = 0;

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
                hooked++;

            } catch (Exception e) {
                XposedEntry.log("Failed to hook su checker: " + e.getMessage());
            }
        }
        UnifiedHookCoordinator.recordMetric("dyn.su_path", hooked);
    }

    private static void hookPackageQueries(XC_LoadPackage.LoadPackageParam lpparam) {
        List<MethodData> packageQueries = DexKitDetector.findSuspiciousPackageQueries();
        if (packageQueries.isEmpty()) {
            XposedEntry.log("DynamicRoot: No package queries found by DexKit");
            UnifiedHookCoordinator.recordMetric("dyn.package_query", 0);
            return;
        }

        XposedEntry.log("DynamicRoot: Hooking " + packageQueries.size() + " package queries");
        int hooked = 0;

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
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        // The real ApplicationPackageManager hook already blocks and
                        // filters; only filter list results here for obfuscated
                        // wrappers that may synthesize their own List return value.
                        filterPackageListResult(param);
                    }
                });

                XposedEntry.log("Hooked package query: " + className + "." + methodName);
                hooked++;

            } catch (Exception e) {
                XposedEntry.log("Failed to hook package query: " + e.getMessage());
            }
        }
        UnifiedHookCoordinator.recordMetric("dyn.package_query", hooked);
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

        if (lower.contains("/data/adb")) return true;
        if (lower.endsWith("/su") || lower.endsWith("/ksu")) return true;
        // Distinctive tokens only: short substrings like "fpa"/"pine"/"ksu" can
        // occur in randomized /data/app/~~xxxx~~ paths and hiding those would
        // break QQ's own APK/resource access.
        return lower.contains("magisk") || lower.contains("supersu")
            || lower.contains("superuser") || lower.contains("kernelsu")
            || lower.contains("xposed") || lower.contains("lsposed")
            || lower.contains("lspatch") || lower.contains("lsplant")
            || lower.contains("frida") || lower.contains("substrate")
            || lower.contains("vector-manager") || lower.contains("vb2060.vector")
            || lower.contains("vb2060.pine") || lower.contains("com.fpa");
    }

    private static boolean isSuspiciousPackage(String pkg) {
        if (pkg == null) return false;
        String lower = pkg.toLowerCase();

        return lower.contains("magisk") || lower.contains("supersu")
            || lower.contains("superuser") || lower.contains("xposed")
            || lower.contains("lsposed") || lower.contains("edxposed")
            || lower.contains("lspatch") || lower.contains("lsplant")
            || lower.contains("kernelsu") || lower.contains("vvb2060")
            || lower.startsWith("com.fpa") || lower.contains(".fpa.")
            || lower.contains("bluestacks") || lower.contains("genymotion")
            || lower.contains("ldplayer") || lower.contains("noxplayer");
    }
}
