package io.github.xalsace.qqbypass.hooks;

import android.os.Build;

import java.lang.reflect.Method;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * Always-on device consistency / environment-report hardening.
 *
 * Covers issues that are independent of the chosen dynamic/QQ950 strategy:
 *  - System.getProperty("http.agent") is built by zygote before modules load,
 *    so it still carries the real Build.MODEL / Build.ID unless rebuilt.
 *  - Pandora DeviceInfoMonitor returns model/brand directly, which must agree
 *    with Build fields and the rebuilt HTTP User-Agent.
 *  - Pandora MonitorReporter.report() ships anomaly/environment reports.
 *  - QSec SocketStatus.checkSocket() probes local LSPosed/Zygisk sockets.
 */
public final class DeviceConsistencyHook {

    private static volatile boolean httpAgentLogged = false;
    private static volatile boolean reporterLogged = false;
    private static volatile boolean socketLogged = false;

    private DeviceConsistencyHook() {}

    public static void hook(XC_LoadPackage.LoadPackageParam lpparam) {
        hookHttpAgent();
        hookDeviceInfoMonitor();
        hookMonitorReporter();
        hookQSecSocketStatus();
        UnifiedHookCoordinator.recordMetric("core.device_consistency", 1);
    }

    /** Rebuild cached http.agent from current Build fields (upstream PR #5). */
    private static void hookHttpAgent() {
        HookUtils.hookAllMethods("java.lang.System", "getProperty", new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                if (param.args == null || param.args.length == 0) return;
                if (!(param.args[0] instanceof String)) return;
                if (!"http.agent".equals(param.args[0])) return;

                String vmVersion = System.getProperty("java.vm.version", "2.1.0");
                String ua = "Dalvik/" + vmVersion
                        + " (Linux; U; Android " + Build.VERSION.RELEASE
                        + "; " + Build.MODEL + " Build/" + Build.ID + ")";
                if (!httpAgentLogged) {
                    httpAgentLogged = true;
                    XposedEntry.log("System.getProperty(http.agent) rebuilt -> " + ua);
                }
                param.setResult(ua);
            }
        });
        UnifiedHookCoordinator.recordMetric("core.http_agent", 1);
    }

    /** Keep Pandora's model/brand getters consistent with Build fields. */
    private static void hookDeviceInfoMonitor() {
        hookMonitorString("getModel", new ValueProvider() {
            public String get() { return Build.MODEL; }
        });
        hookMonitorString("getBrand", new ValueProvider() {
            public String get() { return Build.BRAND; }
        });
        hookMonitorString("getManufacturer", new ValueProvider() {
            public String get() { return Build.MANUFACTURER; }
        });
        hookMonitorString("getDevice", new ValueProvider() {
            public String get() { return Build.DEVICE; }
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

    /** Suppress Pandora anomaly/environment reports (void overloads only). */
    private static void hookMonitorReporter() {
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

    /** Hide LSPosed/Zygisk/Shamiko local socket probes in QSec. */
    private static void hookQSecSocketStatus() {
        try {
            Class<?> clazz = XposedHelpers.findClassIfExists(
                    "com.tencent.mobileqq.qsec.qsecurity.utils.SocketStatus",
                    HookConfig.getClassLoader());
            if (clazz == null) {
                XposedEntry.log("QSec SocketStatus not present, skip");
                return;
            }
            int hooked = 0;
            for (Method m : clazz.getDeclaredMethods()) {
                if (!"checkSocket".equals(m.getName())) continue;
                if (m.getReturnType() != int.class) continue;
                if (m.getParameterTypes().length != 1) continue;
                if (m.getParameterTypes()[0] != String.class) continue;
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        param.setResult(0); // 0 = cannot connect / no local daemon
                        if (!socketLogged) {
                            socketLogged = true;
                            XposedEntry.log("QSec SocketStatus.checkSocket neutralized -> 0");
                        }
                    }
                });
                hooked++;
            }
            XposedEntry.log("QSec SocketStatus checkSocket hooks: " + hooked);
            UnifiedHookCoordinator.recordMetric("core.socket_status", hooked);
        } catch (Throwable t) {
            XposedEntry.log("QSec SocketStatus hook failed: " + t.getMessage());
        }
    }
}
