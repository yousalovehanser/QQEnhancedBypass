package io.github.xalsace.qqbypass;

import android.content.Context;
import android.util.Log;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.detector.DexKitDetector;
import io.github.xalsace.qqbypass.hooks.*;
import io.github.xalsace.qqbypass.utils.KickCapture;
import io.github.xalsace.qqbypass.utils.ReportCapture;

/**
 * QQ Enhanced Bypass - Comprehensive Detection Bypass Module
 *
 * This module provides multi-layered protection against QQ's environment detection:
 * - Java Layer: Root/Xposed/Debug detection bypass (30%)
 * - Native Layer: libc/libfekit/libturingxq hooks (70%)
 * - Network reporting interception
 * - Device info spoofing with cross-validation protection
 */
public class XposedEntry implements IXposedHookLoadPackage {

    private static final String TAG = "QQEnhancedBypass";
    private static final String TARGET_PACKAGE = "com.tencent.mobileqq";

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
        if (!TARGET_PACKAGE.equals(lpparam.packageName)) {
            return;
        }

        boolean isMainProcess = lpparam.packageName.equals(lpparam.processName);
        ModuleStatus.markLoaded(lpparam.processName, isMainProcess);

        log("=== QQ Enhanced Bypass v" + BuildConfig.VERSION_NAME + " ===");
        log("Package: " + lpparam.packageName);
        log("Process: " + lpparam.processName);

        // Initialize configuration (including persisted strategy mode)
        HookConfig.init(lpparam);

        // 1.0.52: initialize capture helpers before any hook logs/captures, and
        // attach the real Application context in every process so subprocess
        // rings / report captures share the same qeb_logs directory.
        String earlyDataDir = lpparam.appInfo != null ? lpparam.appInfo.dataDir : null;
        try { KickCapture.init(earlyDataDir, lpparam.processName); } catch (Throwable ignored) {}
        try { ReportCapture.init(earlyDataDir, lpparam.processName); } catch (Throwable ignored) {}
        installContextAttachHook(lpparam);

        log("Host profile: QQ " + HookConfig.getHostProfileLabel());
        log("Hook mode: " + HookConfig.getActiveModeLabel()
                + " [" + HookConfig.getActiveMode() + "]"
                + " (dynamic=" + HookConfig.isDynamicEnabled()
                + ", qq950=" + HookConfig.isQQ950Enabled() + ")");
        log("Security chain hooks: " + (HookConfig.ENABLE_SECURITY_HOOKS ? "ON" : "OFF")
                + " [FEKitJava=" + (HookConfig.isFekitHooksActive() ? "ON" : "OFF")
                + ", Native=" + (HookConfig.isNativeSecurityHooksActive() ? "ON" : "OFF")
                + ", Turing=" + (HookConfig.isTuringHooksActive() ? "ON" : "OFF")
                + "], report block: " + (HookConfig.ENABLE_REPORT_BLOCK ? "ON" : "OFF"));

        // Opt-in model calibration/spoof with its own switch. Applied before the
        // fingerprint hooks so Build/SystemProperties/Pandora/UA/native all agree.
        if (HookConfig.ENABLE_MODEL_SPOOF) {
            try {
                ModelSpoofHook.hook(lpparam);
            } catch (Throwable t) {
                logError("ModelSpoofHook error", t);
            }
        } else {
            log("Device model spoof: OFF");
        }

        // Opt-in tablet-style device fingerprint spoof + PR #5 linkage.
        if (HookConfig.ENABLE_FINGERPRINT_SPOOF) {
            try {
                DeviceIdentitySpoofHook.hook(lpparam);
            } catch (Throwable t) {
                logError("DeviceIdentitySpoofHook error", t);
            }
        } else {
            log("Device fingerprint spoof: OFF");
        }

        // Process gate: DexKitBridge.create() parses the whole ~112MB APK. QQ runs
        // several processes (main, :MSF, ...); parsing in every one caused a
        // memory/CPU spike that could get the process killed on cold start (the
        // "1-2s flash-exit"). Only the main process runs DexKit; subprocesses keep
        // the cheap universal framework hooks. main process: processName == packageName.
        boolean dexKitEnabled = isMainProcess && HookConfig.isDynamicEnabled();
        DexKitDetector.setEnabled(dexKitEnabled);
        log("DexKit enabled for this process: " + dexKitEnabled
                + " (mainProcess=" + isMainProcess + ", mode=" + HookConfig.getActiveMode() + ")");

        // 1.0.43: read-only force-offline raw capture. Installed before
        // QQ950PatchHook so NTKickProcessor.b is recorded even when the kick
        // backstop suppresses it later. Runs in main and :MSF processes.
        try {
            KickRawCaptureHook.hook(lpparam);
        } catch (Throwable t) {
            logError("KickRawCaptureHook error", t);
        }

        // Settings status entry fallback: works immediately on Activity resume
        // and does not depend on DexKit being loadable in LSPatch Integrated.
        if (isMainProcess) {
            try {
                QQSettingEntry.install(lpparam);
            } catch (Throwable t) {
                log("QQSettingEntry provider install error: " + t.getMessage());
            }
            try {
                QQSettingEntry.installActivityFallback(lpparam);
            } catch (Throwable t) {
                log("QQSettingEntry activity fallback error: " + t.getMessage());
            }
            try {
                LoginTraceHook.hook(lpparam);
            } catch (Throwable t) {
                log("LoginTraceHook error: " + t.getMessage());
            }
        }

        // 1.0.55 diagnostic switch: security-chain hooks (FEKit / QQSecuritySign /
        // QSec / Turing) can be disabled together to isolate SsoInfoSync w21.
        if (HookConfig.isFekitHooksActive()) {
            // 1.0.34: FEKit / QSec / sign hooks must run in ALL processes too.
            // The SSO signature path (msf.core.security.a -> QSec/QQSecuritySign)
            // lives in the :MSF subprocess; main-only tracing missed it completely.
            try {
                FEKitTraceHook.hook(lpparam);
            } catch (Throwable t) {
                log("FEKitTraceHook error: " + t.getMessage());
            }
            // 1.0.34: neutralize FEKit hot-update (SoLoader) so QQ keeps using the
            // APK's bundled libfekit.so that our native hooks actually cover.
            try {
                FEKitGuardHook.hook(lpparam);
            } catch (Throwable t) {
                log("FEKitGuardHook error: " + t.getMessage());
            }
        } else {
            log("FEKit Java security hooks OFF: skip FEKitTraceHook/FEKitGuardHook");
        }

        // 1.0.35: absorb the tablet/fuwh-time Java protection into QEB:
        // hidden package list (modules + old wxtablet extra list), QSec report
        // blocks, BufferedReader /proc filter, SystemProperties/Settings flags.
        // Runs in ALL processes and before DynamicRootDetectionHook installs
        // the PackageManager hooks (they read ProtectionShieldHook.isHiddenPackage).
        try {
            ProtectionShieldHook.hook(lpparam);
        } catch (Throwable t) {
            logError("ProtectionShieldHook error", t);
        }

        // === DexKit Dynamic Detection (Background Thread) ===
        // Scan for obfuscated detection points to avoid version-specific hardcoding
        if (dexKitEnabled) new Thread(() -> {
            try {
                log("=== DexKit: Starting dynamic scan ===");
                Thread.sleep(3000); // Wait for app context

                android.content.Context context = (android.content.Context)
                    de.robv.android.xposed.XposedHelpers.callStaticMethod(
                        de.robv.android.xposed.XposedHelpers.findClass(
                            "android.app.ActivityThread", lpparam.classLoader),
                        "currentApplication");

                if (context != null) {
                    DexKitDetector.init(context);
                    try {
                        QQSettingEntry.install(lpparam, context);
                    } catch (Throwable t) {
                        log("QQSettingEntry install error: " + t.getMessage());
                    }

                    // Scan all detection points
                    log("DexKit: Scanning Runtime.exec callers...");
                    int runtimeExec = DexKitDetector.findRuntimeExecCallers().size();

                    log("DexKit: Scanning ProcessBuilder callers...");
                    int processBuilder = DexKitDetector.findProcessBuilderCallers().size();

                    log("DexKit: Scanning su path checkers...");
                    int suPath = DexKitDetector.findSuPathCheckers().size();

                    log("DexKit: Scanning package queries...");
                    int packageQuery = DexKitDetector.findSuspiciousPackageQueries().size();

                    log("DexKit: Scanning ArtMethod hook detectors...");
                    int artHook = DexKitDetector.findArtHookDetectors().size();

                    log("DexKit: Scanning /proc/self/maps readers...");
                    int mapsReader = DexKitDetector.findMapsReaders().size();

                    log("DexKit: Scanning wtlogin error handlers...");
                    int wtlogin = DexKitDetector.findWtloginErrorHandlers().size();

                    log("DexKit: Scanning QSec hook detectors...");
                    int qsec = DexKitDetector.findQSecHookDetectors().size();

                    log("=== DexKit Scan Complete ===");
                    log("  Runtime.exec callers: " + runtimeExec);
                    log("  ProcessBuilder callers: " + processBuilder);
                    log("  Su path checkers: " + suPath);
                    log("  Package queries: " + packageQuery);
                    log("  ArtMethod detectors: " + artHook);
                    log("  Maps readers: " + mapsReader);
                    log("  Wtlogin handlers: " + wtlogin);
                    log("  QSec detectors: " + qsec);

                    // Keep DexKit alive for runtime queries
                    // DexKitDetector.release(); // Don't release yet - hooks may need it
                }
            } catch (Exception e) {
                log("DexKit scan failed: " + e.getMessage());
            }
        }).start();

        try {
            // === Initialize Unified Hook Coordinator ===
            // This coordinates Java and Native layers seamlessly
            UnifiedHookCoordinator.initialize(lpparam);

            // === Java Layer Hooks (30% detection coverage) ===

            // Layer 1: Network reporting interception (highest priority)
            NetworkReportHook.hook(lpparam);

            // Layer 2: Root detection bypass (DexKit-based dynamic version)
            DynamicRootDetectionHook.hook(lpparam);

            // Layer 3: Xposed/Hook framework detection mitigation (DexKit-based dynamic version)
            DynamicXposedDetectionHook.hook(lpparam);

            // Layer 4: Device info consistency protection (DexKit-based dynamic version)
            DynamicDeviceInfoHook.hook(lpparam);

            // Layer 5: Debug/Emulator detection bypass (DexKit-based dynamic version)
            DynamicDebugDetectionHook.hook(lpparam);

            // Layer 6: Runtime monitoring bypass (DexKit-based dynamic version)
            DynamicRuntimeMonitorHook.hook(lpparam);

            // Layer 7: QQ 9.3.50 detection-point completion (real risk/kick targets)
            QQ950PatchHook.hook(lpparam);

            // === Report Status ===
            log("=== Java Hooks Initialized ===");
            log("Initial Protection Level: " + UnifiedHookCoordinator.getProtectionLevel());
            // Native 层在后台线程异步安装，稍后报告最终等级
            UnifiedHookCoordinator.reportFinalProtectionLevelAsync();

        } catch (Throwable t) {
            log("Error during hook initialization: " + t.getMessage());
            t.printStackTrace();
        }
    }

    /**
     * Initialize native layer hooks (deprecated - now handled by UnifiedHookCoordinator)
     */
    @Deprecated
    private void initNativeHooks() {
        // This method is kept for compatibility but functionality moved to UnifiedHookCoordinator
    }

    public static void log(String message) {
        ModuleStatus.addLog(message);
        Log.i(TAG, message);
    }

    public static void logError(String message, Throwable t) {
        ModuleStatus.addLog("ERROR: " + message
                + (t != null ? ": " + t.getMessage() : ""));
        Log.e(TAG, message, t);
    }
    private static void installContextAttachHook(final XC_LoadPackage.LoadPackageParam lpparam) {
        try {
            XposedHelpers.findAndHookMethod("android.app.Application", lpparam.classLoader,
                    "attach", Context.class, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            if (param.args != null && param.args.length > 0
                                    && param.args[0] instanceof Context) {
                                ModuleStatus.attachContext((Context) param.args[0]);
                            }
                        }
                    });
        } catch (Throwable t) {
            log("Application.attach hook skipped: " + t);
        }
        try {
            XposedBridge.hookAllMethods(XposedHelpers.findClass(
                    "android.app.Instrumentation", lpparam.classLoader),
                    "callApplicationOnCreate", new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            if (param.args != null && param.args.length > 0
                                    && param.args[0] instanceof Context) {
                                ModuleStatus.attachContext((Context) param.args[0]);
                            }
                        }
                    });
        } catch (Throwable ignored) {}
    }

}
