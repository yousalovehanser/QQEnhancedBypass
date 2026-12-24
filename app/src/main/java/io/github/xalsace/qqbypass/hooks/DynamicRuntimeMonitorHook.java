package io.github.xalsace.qqbypass.hooks;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

import org.luckypray.dexkit.result.MethodData;

import java.lang.reflect.Member;
import java.util.List;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.detector.DexKitDetector;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * DexKit-based Runtime Monitor Bypass
 * Dynamically locates and hooks obfuscated runtime command detection methods
 */
public class DynamicRuntimeMonitorHook {

    private static final String[] MONITORED_COMMANDS = {
        "ip", "pm", "getprop", "sh", "/system/bin/sh",
        "ps", "cat", "mount", "which", "su"
    };

    private static final String SAFE_NOOP_COMMAND = "/system/bin/sh -c exit 1";

    public static void hook(XC_LoadPackage.LoadPackageParam lpparam) {
        // Universal hooks: ProcessBuilder.start() and Runtime.exec() catch all
        // command execution, including Pandora RuntimeMonitor.exec, regardless of
        // whether DexKit dynamic discovery is enabled.
        hookProcessBuilder();
        hookRuntimeExecUniversal();

        if (!HookConfig.isDynamicEnabled() || !HookConfig.ENABLE_RUNTIME_BYPASS) {
            XposedEntry.log("DynamicRuntime: DexKit branch disabled by mode ("
                    + HookConfig.getActiveModeLabel() + ")");
            return;
        }

        XposedEntry.log("Initializing DexKit-based Runtime Monitor Bypass");

        // Dynamic hooks: DexKit-discovered Runtime.exec callers
        // Run in background thread; wait for the shared scan instead of a fixed
        // sleep (the old sleep(5000) raced the scan and read an empty cache).
        new Thread(() -> {
            try {
                if (!DexKitDetector.awaitReady(30000)) {
                    XposedEntry.log("DynamicRuntime: DexKit not available, skipping dynamic hooks");
                    return;
                }
                hookRuntimeExecCallers(lpparam);
                hookProcessBuilderCallers(lpparam);

            } catch (Exception e) {
                XposedEntry.log("Dynamic runtime hook setup failed: " + e.getMessage());
            }
        }).start();
    }

    private static void hookProcessBuilder() {
        // ProcessBuilder.start() is the UNIVERSAL choke point for command execution
        HookUtils.hookMethod(ProcessBuilder.class, "start",
            new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    ProcessBuilder pb = (ProcessBuilder) param.thisObject;
                    java.util.List<String> command = pb.command();
                    if (command == null || command.isEmpty()) return;

                    String joined = joinCommand(command);

                    if (isRootProbe(joined)) {
                        // Rewrite to harmless no-op: exit 1 (non-zero = su not found)
                        pb.command("/system/bin/sh", "-c", "exit 1");
                        XposedEntry.log("Neutralized ProcessBuilder root probe: " + joined);
                    } else if (isMonitoredCommand(joined) && !SAFE_NOOP_COMMAND.equals(joined)) {
                        XposedEntry.log("ProcessBuilder command intercepted: " + joined);
                    }
                }
            });
        UnifiedHookCoordinator.recordMetric("core.process_builder", 1);
    }

    private static void hookRuntimeExecUniversal() {
        // Runtime.exec(String / String[] / String,String[] / String[],String[] / String[],String[],File)
        // all funnel through java.lang.Runtime.exec. Universal hook covers direct
        // callers and Pandora RuntimeMonitor.exec wrappers without needing a string
        // marker in the wrapper method.
        try {
            XposedBridge.hookAllMethods(Runtime.class, "exec", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                    String joined = commandFromArgs(param.args);
                    if (joined == null || joined.isEmpty()) return;

                    if (isRootProbe(joined)) {
                        Process safe = createSafeProcess();
                        if (safe != null) {
                            param.setResult(safe);
                            XposedEntry.log("Neutralized Runtime.exec root probe: " + joined);
                        } else {
                            XposedEntry.log("Runtime.exec root probe safe process failed: " + joined);
                        }
                    } else if (isMonitoredCommand(joined) && !SAFE_NOOP_COMMAND.equals(joined)) {
                        XposedEntry.log("Runtime.exec command intercepted: " + joined);
                    }
                }
            });
            XposedEntry.log("Hooked universal Runtime.exec");
            UnifiedHookCoordinator.recordMetric("core.runtime_exec", 1);
        } catch (Throwable t) {
            UnifiedHookCoordinator.recordMetric("core.runtime_exec", 0);
            XposedEntry.log("Failed to hook universal Runtime.exec: " + t.getMessage());
        }
    }

    private static Process createSafeProcess() {
        try {
            return new ProcessBuilder("/system/bin/sh", "-c", "exit 1")
                    .redirectErrorStream(true)
                    .start();
        } catch (Throwable t) {
            XposedEntry.log("Failed to create safe no-op process: " + t.getMessage());
            return null;
        }
    }

    private static String commandFromArgs(Object[] args) {
        if (args == null || args.length == 0) return null;
        Object first = args[0];
        if (first instanceof String) {
            // Runtime.exec(String cmd, String[] envp, File dir)
            return (String) first;
        }
        if (first instanceof String[]) {
            return joinArray((String[]) first);
        }
        if (first instanceof java.util.List) {
            return joinCommand((java.util.List<String>) first);
        }
        return first == null ? null : first.toString();
    }

    private static String joinArray(String[] parts) {
        if (parts == null) return null;
        StringBuilder sb = new StringBuilder();
        for (String part : parts) {
            if (part == null) continue;
            if (sb.length() > 0) sb.append(' ');
            sb.append(part);
        }
        return sb.toString();
    }

    private static void hookRuntimeExecCallers(XC_LoadPackage.LoadPackageParam lpparam) {
        List<MethodData> execCallers = DexKitDetector.findRuntimeExecCallers();
        if (execCallers.isEmpty()) {
            XposedEntry.log("DynamicRuntime: No Runtime.exec callers found by DexKit");
            UnifiedHookCoordinator.recordMetric("dyn.runtime_exec", 0);
            return;
        }

        XposedEntry.log("DynamicRuntime: Hooking " + execCallers.size() + " Runtime.exec callers");
        int hooked = 0;

        for (MethodData methodData : execCallers) {
            try {
                String className = methodData.getClassName();
                String methodName = methodData.getMethodName();

                // Resolve the exact method (correct overload) from the full DEX descriptor
                Member method;
                try {
                    method = methodData.getMethodInstance(lpparam.classLoader);
                } catch (Throwable t) {
                    continue;
                }

                XposedBridge.hookMethod(method, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        logCommandArgs("Runtime.exec caller: " + className, param.args);
                    }
                });

                XposedEntry.log("Hooked Runtime.exec caller: " + className + "." + methodName);
                hooked++;

            } catch (Exception e) {
                XposedEntry.log("Failed to hook Runtime.exec caller: " + e.getMessage());
            }
        }
        UnifiedHookCoordinator.recordMetric("dyn.runtime_exec", hooked);
    }

    private static void hookProcessBuilderCallers(XC_LoadPackage.LoadPackageParam lpparam) {
        List<MethodData> pbCallers = DexKitDetector.findProcessBuilderCallers();
        if (pbCallers.isEmpty()) {
            XposedEntry.log("DynamicRuntime: No ProcessBuilder callers found by DexKit");
            UnifiedHookCoordinator.recordMetric("dyn.process_builder", 0);
            return;
        }

        XposedEntry.log("DynamicRuntime: Hooking " + pbCallers.size() + " ProcessBuilder callers");
        int hooked = 0;

        for (MethodData methodData : pbCallers) {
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
                        logCommandArgs("ProcessBuilder caller: " + className, param.args);
                    }
                });

                XposedEntry.log("Hooked ProcessBuilder caller: " + className + "." + methodName);
                hooked++;

            } catch (Exception e) {
                XposedEntry.log("Failed to hook ProcessBuilder caller: " + e.getMessage());
            }
        }
        UnifiedHookCoordinator.recordMetric("dyn.process_builder", hooked);
    }

    private static void logCommandArgs(String tag, Object[] args) {
        if (args == null) return;
        for (Object arg : args) {
            if (arg == null) continue;
            String s;
            if (arg instanceof String[]) {
                s = java.util.Arrays.toString((String[]) arg);
            } else {
                s = arg.toString();
            }
            if (isMonitoredCommand(s)) {
                XposedEntry.log(tag + " observed monitored command: " + s);
            }
        }
    }

    private static String joinCommand(java.util.List<String> command) {
        StringBuilder sb = new StringBuilder();
        for (String part : command) {
            if (part == null) continue;
            if (sb.length() > 0) sb.append(' ');
            sb.append(part);
        }
        return sb.toString();
    }

    private static boolean isRootProbe(String joined) {
        if (joined == null) return false;
        String s = joined.toLowerCase();

        if (s.contains("magisk") || s.contains("supersu") || s.contains("superuser")
                || s.contains("busybox") || s.contains("ksud")
                || s.contains("which su") || s.contains("type su") || s.contains("command -v su")
                || s.contains("/system/bin/su") || s.contains("/system/xbin/su")
                || s.contains("/sbin/su") || s.contains("/su/bin")
                || s.contains("/data/local/su")) {
            return true;
        }

        for (String tok : s.split("\\s+")) {
            if (tok.equals("su")) return true;
        }
        return false;
    }

    private static boolean isMonitoredCommand(String command) {
        if (command == null) return false;
        for (String monitored : MONITORED_COMMANDS) {
            if (command.contains(monitored)) {
                return true;
            }
        }
        return false;
    }
}
