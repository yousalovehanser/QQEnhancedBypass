package io.github.xalsace.qqbypass.hooks;

import java.util.LinkedHashSet;
import java.util.concurrent.ConcurrentHashMap;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

import io.github.xalsace.qqbypass.ModuleStatus;
import io.github.xalsace.qqbypass.NativeBypass;
import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.detector.DexKitDetector;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * Unified Hook Coordinator
 *
 * This module coordinates between Java and Native hooks to provide
 * seamless protection across both layers.
 *
 * Java Hook → If failed → Try Native Hook
 * Native Hook → Notify Java layer
 */
public class UnifiedHookCoordinator {

    private static final ConcurrentHashMap<String, Integer> METRICS = new ConcurrentHashMap<>();
    private static final int NOT_APPLICABLE = -1;

    private static boolean nativeLayerAvailable = false;

    /**
     * Record an installed-hook metric. A value of -1 means the target class is
     * absent on this QQ build (not a gap); 0 means the target exists but no hook
     * was installed; >0 is the number of installed hooks/methods.
     */
    public static void recordMetric(String key, int count) {
        if (key == null) return;
        METRICS.put(key, count < 0 ? NOT_APPLICABLE : count);
    }

    public static void recordHook(String key, boolean installed) {
        recordMetric(key, installed ? 1 : 0);
    }

    public static int getMetric(String key) {
        Integer value = key == null ? null : METRICS.get(key);
        return value == null ? 0 : value;
    }

    public static void initialize(XC_LoadPackage.LoadPackageParam lpparam) {
        XposedEntry.log("=== Initializing Unified Hook Coordinator ===");

        // Check Native layer availability
        nativeLayerAvailable = NativeBypass.isLibraryLoaded();

        if (!HookConfig.isNativeSecurityHooksActive()) {
            XposedEntry.log("Native security hooks OFF - skip native FEKit/QSec/Turing hooks");
        } else if (nativeLayerAvailable) {
            XposedEntry.log("Native layer available - hooks installing asynchronously");
            initNativeIntegration();
        } else {
            XposedEntry.log("Native layer unavailable - Java layer only");
        }

        // Install coordinated hooks
        installCoordinatedHooks(lpparam);
    }

    /**
     * Initialize Native integration
     */
    private static void initNativeIntegration() {
        // Initialize Native hooks
        NativeBypass.initNativeHooks();

        // Register callback from Native layer
        registerNativeCallbacks();
    }

    /**
     * Register callbacks for Native → Java communication
     */
    private static void registerNativeCallbacks() {
        // Native layer can notify Java layer through JNI
        // e.g., when a detection is blocked at Native level
    }

    /**
     * Install hooks with Java/Native coordination
     */
    private static void installCoordinatedHooks(XC_LoadPackage.LoadPackageParam lpparam) {
        // Hook critical detection points with fallback
        hookWithFallback(lpparam);

        // Setup bidirectional communication
        setupCommunicationChannel(lpparam);
    }

    /**
     * Hook with Java → Native fallback
     */
    private static void hookWithFallback(XC_LoadPackage.LoadPackageParam lpparam) {
        // Example: File existence check
        // Java layer hooks File.exists()
        // If it fails, Native layer hooks access()

        HookUtils.hookMethod(java.io.File.class, "exists",
            new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    java.io.File file = (java.io.File) param.thisObject;
                    String path = file.getAbsolutePath();

                    // Check if this is a sensitive path
                    if (isSensitivePath(path)) {
                        param.setResult(false);
                        XposedEntry.log("[Java] Blocked file check: " + path);

                        // Notify Native layer (if available)
                        if (nativeLayerAvailable) {
                            notifyNativeLayer("file_blocked", path);
                        }
                    }
                }
            });
    }

    /**
     * Setup bidirectional communication
     */
    private static void setupCommunicationChannel(XC_LoadPackage.LoadPackageParam lpparam) {
        // Java can query Native status
        // Native can notify Java about detections

        if (nativeLayerAvailable) {
            // Check Native hook status periodically
            new Thread(() -> {
                try {
                    Thread.sleep(3000);
                    String status = NativeBypass.getHookStatus();
                    XposedEntry.log("[Coordinator] Native status: " + status);
                } catch (Exception e) {
                    XposedEntry.logError("[Coordinator] Status check failed", e);
                }
            }).start();
        }
    }

    /**
     * Notify Native layer about Java detections
     */
    private static void notifyNativeLayer(String event, String data) {
        if (!nativeLayerAvailable) return;

        try {
            // JNI call to Native layer
            NativeBypass.notifyDetection(event, data);
        } catch (Throwable t) {
            // Silent fail
        }
    }

    /**
     * Check if path is sensitive
     */
    private static boolean isSensitivePath(String path) {
        if (path == null) return false;

        String[] sensitivePaths = {
            "/system/bin/su",
            "/system/xbin/su",
            "/data/adb/magisk",
            "/data/adb/lsposed"
        };

        for (String sensitive : sensitivePaths) {
            if (path.contains(sensitive)) {
                return true;
            }
        }

        return false;
    }

    private static boolean anyInstalled(String... keys) {
        for (String key : keys) {
            if (getMetric(key) > 0) return true;
        }
        return false;
    }

    private static boolean isHandled(String key) {
        int value = getMetric(key);
        return value == NOT_APPLICABLE || value > 0;
    }

    private static int qq950GroupScore(String key, int weight, String label,
                                       java.util.Set<String> missing) {
        int value = getMetric(key);
        if (value == NOT_APPLICABLE || value > 0) return weight;
        missing.add(label);
        return 0;
    }

    private static final class Evaluation {
        int base;
        int nativeScore;
        int strategy;
        int coverage;
        int score;
        String grade;
        String missing;
    }

    private static Evaluation evaluate() {
        Evaluation r = new Evaluation();
        LinkedHashSet<String> missing = new LinkedHashSet<>();

        // ---- 1. Core Java layer (25) ----
        if (ModuleStatus.isLoaded()) {
            r.base += 5;
        } else {
            missing.add("模块入口未加载");
        }
        if (isHandled("core.file_exists")) {
            r.base += 5;
        } else {
            missing.add("File.exists 钩子");
        }
        if (isHandled("core.process_builder")) {
            r.base += 5;
        } else {
            missing.add("ProcessBuilder.start 钩子");
        }
        if (isHandled("core.runtime_exec")) {
            r.base += 5;
        } else {
            missing.add("Runtime.exec 钩子");
        }
        int pmHooks = Math.max(0, Math.min(10, getMetric("core.package_manager")));
        r.base += Math.round(pmHooks * 5f / 10f);
        if (pmHooks < 10) {
            missing.add("PackageManager 通用钩子 " + pmHooks + "/10");
        }

        // ---- 2. Native layer (25) ----
        boolean nativeLoaded = NativeBypass.isLibraryLoaded();
        boolean nativeInstalled = nativeLoaded && NativeBypass.isHooksInstalled();
        if (nativeLoaded) {
            r.nativeScore += 10;
        } else {
            missing.add("Native 库未加载");
        }
        if (nativeInstalled) {
            r.nativeScore += 15;
        } else {
            missing.add("Native Hook 未安装");
        }

        // ---- 3. Strategy layer (25, mode-aware) ----
        int strategySum = 0;
        int strategyCount = 0;

        if (HookConfig.isDynamicEnabled()) {
            int ds = 0;
            if (DexKitDetector.isEnabled()) {
                ds += 5;
            } else {
                missing.add("DexKit 未启用");
            }
            if (DexKitDetector.isReady()) {
                ds += 10;
            } else {
                missing.add("DexKit 未就绪");
            }

            int groups = 0;
            if (anyInstalled("dyn.su_path", "dyn.package_query")) {
                groups++;
            } else {
                missing.add("DexKit 根路径检测");
            }
            if (anyInstalled("dyn.runtime_exec", "dyn.process_builder")) {
                groups++;
            } else {
                missing.add("DexKit 命令执行检测");
            }
            if (anyInstalled("dyn.art", "dyn.maps", "dyn.qsec")) {
                groups++;
            } else {
                missing.add("DexKit Xposed/QSec 检测");
            }
            if (anyInstalled("dyn.debug", "dyn.emulator")) {
                groups++;
            } else {
                missing.add("DexKit 调试/模拟器检测");
            }
            if (anyInstalled("dyn.device")) {
                groups++;
            } else {
                missing.add("DexKit 设备信息检测");
            }
            ds += groups * 2; // max 10
            strategySum += Math.min(25, ds);
            strategyCount++;
        }

        if (HookConfig.isQQ950Enabled()) {
            int qs = 0;
            qs += qq950GroupScore("qq950.kick", 6, "NTKickProcessor 踢下线拦截", missing);
            qs += qq950GroupScore("qq950.ntlogin", 5, "NT 登录票据踢线拦截", missing);
            qs += qq950GroupScore("qq950.uid_kick", 4, "UID 失败踢线拦截", missing);
            qs += qq950GroupScore("qq950.turing", 4, "TuringWrapper 开关", missing);
            qs += qq950GroupScore("qq950.msf", 2, "MSF 遥测拦截", missing);
            qs += qq950GroupScore("qq950.channel", 1, "ChannelManager 检测", missing);
            qs += qq950GroupScore("qq950.risk", 2, "TuringRisk 风控", missing);
            qs += qq950GroupScore("qq950.did", 1, "TuringDID 指纹", missing);
            strategySum += Math.min(25, qs);
            strategyCount++;
        }

        r.strategy = strategyCount == 0 ? 0 : Math.round(strategySum / (float) strategyCount);

        // ---- 4. Cross-cutting coverage (25) ----
        if (isHandled("core.file_exists") || getMetric("dyn.su_path") > 0) {
            r.coverage += 5;
        } else {
            missing.add("Root 路径覆盖");
        }
        if (isHandled("core.process_builder") && isHandled("core.runtime_exec")) {
            r.coverage += 5;
        } else {
            missing.add("命令执行覆盖");
        }
        r.coverage += Math.round(pmHooks * 5f / 10f);
        if (pmHooks < 10) {
            missing.add("包查询覆盖");
        }
        boolean procCovered = nativeInstalled
                && (anyInstalled("dyn.maps", "dyn.qsec", "dyn.art")
                    || qq950GroupScore("qq950.turing", 1, "", new LinkedHashSet<>()) > 0
                    || qq950GroupScore("qq950.risk", 1, "", new LinkedHashSet<>()) > 0);
        if (procCovered) {
            r.coverage += 5;
        } else {
            missing.add("proc/so 检测覆盖");
        }
        boolean metaCovered = anyInstalled("dyn.debug", "dyn.emulator", "dyn.device")
                || qq950GroupScore("qq950.kick", 1, "", new LinkedHashSet<>()) > 0
                || qq950GroupScore("qq950.ntlogin", 1, "", new LinkedHashSet<>()) > 0
                || qq950GroupScore("qq950.uid_kick", 1, "", new LinkedHashSet<>()) > 0
                || qq950GroupScore("qq950.risk", 1, "", new LinkedHashSet<>()) > 0
                || qq950GroupScore("qq950.did", 1, "", new LinkedHashSet<>()) > 0;
        if (metaCovered) {
            r.coverage += 5;
        } else {
            missing.add("调试/设备/风控覆盖");
        }

        r.score = Math.max(0, Math.min(100, r.base + r.nativeScore + r.strategy + r.coverage));
        if (r.score >= 95) {
            r.grade = "Full";
        } else if (r.score >= 80) {
            r.grade = "High";
        } else if (r.score >= 60) {
            r.grade = "Partial";
        } else if (r.score >= 35) {
            r.grade = "Basic";
        } else {
            r.grade = "Minimal";
        }
        r.missing = missing.isEmpty() ? "无" : join(missing);
        return r;
    }

    private static String join(java.util.Set<String> items) {
        StringBuilder sb = new StringBuilder();
        for (String item : items) {
            if (item == null || item.isEmpty()) continue;
            if (sb.length() > 0) sb.append("、");
            sb.append(item);
        }
        return sb.toString();
    }

    /** Dynamic protection level, e.g. "Full (100%)". */
    public static String getProtectionLevel() {
        Evaluation r = evaluate();
        return r.grade + " (" + r.score + "%)";
    }

    /** Per-category score breakdown. */
    public static String getProtectionBreakdown() {
        Evaluation r = evaluate();
        return "核心 " + r.base + "/25 · Native " + r.nativeScore + "/25 · 策略 "
                + r.strategy + "/25 · 覆盖 " + r.coverage + "/25";
    }

    /** Missing/not-yet-installed items. */
    public static String getProtectionMissing() {
        return evaluate().missing;
    }

    /**
     * 异步等待 Native 层安装完成后，报告最终保护等级。
     *
     * Native hook 在后台线程延迟安装（约需 2-3 秒），动态模式下 DexKit 也要等
     * 解析完成；这里轮询等待，状态页打开时则会实时重新计算。
     */
    public static void reportFinalProtectionLevelAsync() {
        if (!nativeLayerAvailable) {
            logProtectionSummary("Final");
            return;
        }

        new Thread(() -> {
            final int maxWaitMs = 15000;
            final int intervalMs = 300;
            int waited = 0;

            while (waited < maxWaitMs) {
                boolean nativeReady = NativeBypass.isHooksInstalled();
                boolean dexReady = !HookConfig.isDynamicEnabled()
                        || !DexKitDetector.isEnabled()
                        || DexKitDetector.isReady();
                if (nativeReady && dexReady) {
                    try {
                        // Give the dynamic hook threads a moment to record their metrics.
                        Thread.sleep(800);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                    logProtectionSummary("Final");
                    XposedEntry.log("Native hook statistics:\n" + NativeBypass.getHookStatistics());
                    return;
                }
                try {
                    Thread.sleep(intervalMs);
                    waited += intervalMs;
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }

            // 超时仍未装完
            logProtectionSummary("Final (timeout)");
        }, "QQBypass-StatusReporter").start();
    }

    private static void logProtectionSummary(String tag) {
        XposedEntry.log("=== " + tag + " Protection Level: " + getProtectionLevel() + " ===");
        XposedEntry.log("Protection Breakdown: " + getProtectionBreakdown());
        XposedEntry.log("Protection Missing: " + getProtectionMissing());
    }
}
