package io.github.xalsace.qqbypass.hooks;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.utils.HookUtils;

/**
 * QQ 9.3.50 detection/report completion hooks.
 *
 * Targets the real risk-control data sources that the legacy hooks missed
 * (the legacy onExec/process/sendSsoMsg targets either did not exist on 9.3.50
 * or were on the wrong path). Every class/method below was verified to exist by
 * directly parsing QQ 9.3.50's dex class_data (not trusting the written reports,
 * which contained several fabricated method names).
 *
 * Return types were also verified. setResult(null) is only used where the method
 * returns void (V) or an Object (never a primitive) to avoid the uncatchable
 * ClassCastException class of crash. Object-returning blocks carry an NPE caveat
 * (caller may deref null) and are grouped separately so they can be toggled.
 *
 * Everything is gated by HookConfig.ENABLE_QQ950_PATCH and classExists() so a
 * missing class can never crash module init.
 */
public class QQ950PatchHook {

    public static void hook(XC_LoadPackage.LoadPackageParam lpparam) {
        if (!HookConfig.ENABLE_QQ950_PATCH) return;

        XposedEntry.log("Initializing QQ 9.3.50 detection-point patch");

        // Tier 1: void-return, crash-safe backstops (kick stays on for diagnostics)
        hookKickBackstop();
        hookLoginKickFallbacks();

        if (HookConfig.ENABLE_REPORT_BLOCK) {
            hookMsfTelemetry();
            hookChannelReport();
        } else {
            XposedEntry.log("[QQ950] report block OFF - skip MSF/channel telemetry blocks");
        }

        // Turing switches/risk/DID are part of the security chain; can be
        // disabled together for SsoInfoSync w21 isolation.
        if (HookConfig.isTuringHooksActive()) {
            hookTuringWrapper();
            hookTuringRiskDetect();
            hookTuringDID();
        } else {
            XposedEntry.log("[QQ950] Turing hooks OFF - skip TuringWrapper/TuringRiskDetect/TuringDID");
        }
    }

    private static int countMethodsNamed(Class<?> clazz, String name) {
        int count = 0;
        for (Method m : clazz.getDeclaredMethods()) {
            if (m.getName().equals(name)) count++;
        }
        return count;
    }

    // ==================== Tier 1: void-return, crash-safe ====================

    /**
     * Kick backstop: NTKickProcessor.b(...) : void is the method that actually
     * clears the login state on a server kick. Blocking it prevents the forced
     * logout. NOTE: if the server has already invalidated the session token this
     * may leave a non-functional session; kept as a backstop, observe behavior.
     */
    private static void hookKickBackstop() {
        final String cls = "com.tencent.mobileqq.kick.NTKickProcessor";
        Class<?> clazz = XposedHelpers.findClassIfExists(cls, HookConfig.getClassLoader());
        if (clazz == null) {
            XposedEntry.log("[QQ950] NTKickProcessor not present, skip kick backstop");
            UnifiedHookCoordinator.recordMetric("qq950.kick", -1);
            return;
        }
        // The kick-clearing method is obfuscated ("b" on 9.3.50) and will be
        // renamed across versions. Locate it by a stable signature instead: a
        // void method whose parameters include a Constants$LogoutReason. The
        // public entry a(AppRuntime, KickedInfo) lacks that param, so this
        // matches only the internal logout worker.
        int hooked = 0;
        for (Method m : clazz.getDeclaredMethods()) {
            if (m.getReturnType() != void.class) continue;
            boolean hasLogoutReason = false;
            for (Class<?> pt : m.getParameterTypes()) {
                if (pt.getName().contains("LogoutReason")) { hasLogoutReason = true; break; }
            }
            if (!hasLogoutReason) continue;
            XposedBridge.hookMethod(m, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam p) throws Throwable {
                    p.setResult(null); // void - crash-safe
                    XposedEntry.log("[QQ950] blocked kick worker (kick suppressed): " + m.getName()
                            + " args=" + describeArgs(p.args) + " caller=" + callerHint());
                }
            });
            hooked++;
            XposedEntry.log("[QQ950] hooked kick worker by signature: " + m.getName());
        }
        if (hooked == 0) {
            XposedEntry.log("[QQ950] no kick worker matched signature (void + LogoutReason)");
        }
        hookKickEntryDiagnostics(clazz);
        UnifiedHookCoordinator.recordMetric("qq950.kick", hooked);
    }

    /**
     * The other two client-side "kick back to login" paths reported in Issue #2:
     *  - NTLoginTicketManager.f(int, String): refresh failure (error codes
     *    140022014/15/16 or refreshMethodNeedKick). Class is obfuscated:
     *    9.3.50 -> com.tencent.mobileqq.login.ntlogin.ao
     *    9.2.66 -> com.tencent.mobileqq.login.ntlogin.ah (ao is a dialog Activity)
     *  - com.tencent.mobileqq.login.api.impl.UidServiceImpl.kickToLoginPage():
     *    startRequestUid failure fallback.
     * Both are hooked for observation only (not blocked) to avoid leaving the
     * login state inconsistent; only void overloads are hooked.
     */
    private static void hookLoginKickFallbacks() {
        final String[] ticketClasses = {
                "com.tencent.mobileqq.login.ntlogin.ao",
                "com.tencent.mobileqq.login.ntlogin.ah"
        };
        boolean anyClass = false;
        int ticketHooked = 0;
        for (final String ticketCls : ticketClasses) {
            Class<?> ticket = XposedHelpers.findClassIfExists(ticketCls, HookConfig.getClassLoader());
            if (ticket == null) continue;
            anyClass = true;
            int hooked = 0;
            for (final Method m : ticket.getDeclaredMethods()) {
                if (!"f".equals(m.getName())) continue;
                if (m.getReturnType() != void.class) continue;
                Class<?>[] pts = m.getParameterTypes();
                if (pts.length != 2 || pts[0] != int.class || pts[1] != String.class) continue;
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam p) throws Throwable {
                        Object errCode = p.args.length > 0 ? p.args[0] : null;
                        Object errMsg = p.args.length > 1 ? p.args[1] : null;
                        // Observe only: blocking this path may leave UID/ticket state
                        // inconsistent and cause downstream crashes. Keep logging so
                        // the actual kick channel is visible in the status export.
                        XposedEntry.log("[QQ950] observed " + ticketCls + " ticket kick: code="
                                + errCode + " msg=" + errMsg + " caller=" + callerHint());
                    }
                });
                hooked++;
                XposedEntry.log("[QQ950] hooked ntlogin ticket kick: " + ticketCls + ".f(int, String)");
            }
            if (hooked == 0) {
                XposedEntry.log("[QQ950] no void f(int, String) in " + ticketCls);
            }
            ticketHooked += hooked;
        }
        if (!anyClass) {
            XposedEntry.log("[QQ950] ntlogin.ao/ah not present, skip ticket-kick hook");
            UnifiedHookCoordinator.recordMetric("qq950.ntlogin", -1);
        } else {
            UnifiedHookCoordinator.recordMetric("qq950.ntlogin", ticketHooked);
        }

        final String uidCls = "com.tencent.mobileqq.login.api.impl.UidServiceImpl";
        Class<?> uid = XposedHelpers.findClassIfExists(uidCls, HookConfig.getClassLoader());
        if (uid == null) {
            XposedEntry.log("[QQ950] UidServiceImpl not present, skip uid-kick hook");
            UnifiedHookCoordinator.recordMetric("qq950.uid_kick", -1);
            return;
        }
        int hooked = 0;
        for (Method m : uid.getDeclaredMethods()) {
            if (!"kickToLoginPage".equals(m.getName())) continue;
            if (m.getReturnType() != void.class) continue;
            if (m.getParameterTypes().length != 0) continue;
            XposedBridge.hookMethod(m, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam p) throws Throwable {
                    // Observe only (see ntlogin.ao.f above); do not force a
                    // half-logged-in state that may crash the login UI.
                    XposedEntry.log("[QQ950] observed UidServiceImpl.kickToLoginPage caller=" + callerHint());
                }
            });
            hooked++;
            XposedEntry.log("[QQ950] hooked UidServiceImpl.kickToLoginPage()");
        }
        if (hooked == 0) {
            XposedEntry.log("[QQ950] no no-arg void kickToLoginPage in UidServiceImpl");
        }
        UnifiedHookCoordinator.recordMetric("qq950.uid_kick", hooked);
    }

    /**
     * Diagnostic-only observation of NTKickProcessor entry points (especially
     * a(AppRuntime, KickedInfo)); these hooks never change return values.
     */
    private static void hookKickEntryDiagnostics(Class<?> clazz) {
        int diagnostics = 0;
        for (Method m : clazz.getDeclaredMethods()) {
            if (Modifier.isAbstract(m.getModifiers()) || Modifier.isStatic(m.getModifiers())) continue;
            boolean mentionsKick = false;
            boolean hasLogoutReason = false;
            for (Class<?> pt : m.getParameterTypes()) {
                String n = pt.getName();
                if (n.contains("KickedInfo")) mentionsKick = true;
                if (n.contains("LogoutReason")) { mentionsKick = true; hasLogoutReason = true; }
            }
            if (!mentionsKick) continue;
            // The void + LogoutReason worker is already hooked by hookKickBackstop().
            if (m.getReturnType() == void.class && hasLogoutReason) continue;
            try {
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam p) {
                        try {
                            XposedEntry.log("[QQ950] observed NTKickProcessor." + m.getName()
                                    + " args=" + describeArgs(p.args) + " caller=" + callerHint());
                        } catch (Throwable ignored) {}
                    }
                });
                diagnostics++;
                XposedEntry.log("[QQ950] hook kick diagnostics: " + m.getName());
            } catch (Throwable t) {
                XposedEntry.log("[QQ950] kick diagnostics hook failed: " + m.getName() + " " + t);
            }
        }
        if (diagnostics == 0) {
            XposedEntry.log("[QQ950] no NTKickProcessor entry diagnostics hooked");
        }
    }

    private static String describeArgs(Object[] args) {
        if (args == null || args.length == 0) return "[]";
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < args.length; i++) {
            if (i > 0) sb.append(", ");
            sb.append(safeArgSummary(args[i]));
        }
        return sb.append("]").toString();
    }

    private static String safeArgSummary(Object arg) {
        if (arg == null) return "null";
        if (arg instanceof String || arg instanceof Number || arg instanceof Boolean) {
            return String.valueOf(arg);
        }
        try {
            Class<?> c = arg.getClass();
            StringBuilder sb = new StringBuilder(c.getName()).append("{");
            int count = 0;
            for (Field f : c.getDeclaredFields()) {
                if (Modifier.isStatic(f.getModifiers())) continue;
                try {
                    f.setAccessible(true);
                    Object v = f.get(arg);
                    if (v == null || v instanceof String || v instanceof Number || v instanceof Boolean) {
                        if (count++ > 0) sb.append(", ");
                        sb.append(f.getName()).append("=").append(v);
                        if (count >= 12) { sb.append(", ..."); break; }
                    }
                } catch (Throwable ignored) {}
            }
            return sb.append("}").toString();
        } catch (Throwable t) {
            return arg.getClass().getName();
        }
    }

    private static String callerHint() {
        try {
            StackTraceElement[] stack = new Throwable().getStackTrace();
            StringBuilder sb = new StringBuilder();
            int added = 0;
            for (StackTraceElement e : stack) {
                String cn = e.getClassName();
                if (cn.startsWith("de.robv.android.xposed")
                        || cn.startsWith("java.lang.reflect")
                        || cn.equals(QQ950PatchHook.class.getName())) continue;
                if (added > 0) sb.append(" <- ");
                sb.append(cn).append(".").append(e.getMethodName());
                if (++added >= 4) break;
            }
            return sb.length() == 0 ? "(unknown)" : sb.toString();
        } catch (Throwable t) {
            return "(unavailable)";
        }
    }

    /**
     * MSF telemetry: all void, pure reporting. sendAllMsg is intentionally
     * EXCLUDED (name implies message flushing, blocking could break send/recv).
     */
    private static void hookMsfTelemetry() {
        final String cls = "com.tencent.mobileqq.msf.core.MsfCore";
        Class<?> clazz = XposedHelpers.findClassIfExists(cls, HookConfig.getClassLoader());
        if (clazz == null) {
            UnifiedHookCoordinator.recordMetric("qq950.msf", -1);
            return;
        }
        String[] reportMethods = {
            "doReportOnInitComplete", "reportMsfCoreInit",
            "tryReportJobAlive", "tryReportLoadCfgTempFile",
            "tryReportMSFAlive", "tryReportSoLoadUseTxlib"
        };
        int hooked = 0;
        for (String m : reportMethods) {
            int found = countMethodsNamed(clazz, m);
            if (found == 0) continue;
            HookUtils.hookAllMethods(cls, m, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam p) throws Throwable {
                    p.setResult(null); // all void - crash-safe
                }
            });
            hooked += found;
        }
        UnifiedHookCoordinator.recordMetric("qq950.msf", hooked);
    }

    /**
     * Turing switches: TuringWrapper.b()/c() : void. a() returns AtomicBoolean
     * (state), left untouched to avoid NPE.
     */
    private static void hookTuringWrapper() {
        final String cls = "com.tencent.mobileqq.dt.model.TuringWrapper";
        Class<?> clazz = XposedHelpers.findClassIfExists(cls, HookConfig.getClassLoader());
        if (clazz == null) {
            UnifiedHookCoordinator.recordMetric("qq950.turing", -1);
            return;
        }
        // b()/c() are the obfuscated turing-cache writers: both static, void, no
        // args. a() returns AtomicBoolean (state getter) and is left untouched.
        // Match by signature so a version rename of b/c still resolves them.
        int hooked = 0;
        for (Method m : clazz.getDeclaredMethods()) {
            if (!Modifier.isStatic(m.getModifiers())) continue;
            if (m.getReturnType() != void.class) continue;
            if (m.getParameterTypes().length != 0) continue;
            XposedBridge.hookMethod(m, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam p) throws Throwable {
                    p.setResult(null); // void - crash-safe
                }
            });
            hooked++;
            XposedEntry.log("[QQ950] hooked TuringWrapper switch by signature: " + m.getName());
        }
        if (hooked == 0) {
            XposedEntry.log("[QQ950] no TuringWrapper switch matched (static void no-arg)");
        }
        UnifiedHookCoordinator.recordMetric("qq950.turing", hooked);
    }

    /**
     * ChannelManager.checkMethod() : void - the Java-side entry that arms the
     * report channel (initReport is private native, cannot be hooked directly).
     */
    private static void hookChannelReport() {
        final String cls = "com.tencent.mobileqq.channel.ChannelManager";
        Class<?> clazz = XposedHelpers.findClassIfExists(cls, HookConfig.getClassLoader());
        if (clazz == null) {
            UnifiedHookCoordinator.recordMetric("qq950.channel", -1);
            return;
        }
        int found = countMethodsNamed(clazz, "checkMethod");
        if (found > 0) {
            HookUtils.hookAllMethods(cls, "checkMethod", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam p) throws Throwable {
                    p.setResult(null); // void - crash-safe
                    XposedEntry.log("[QQ950] blocked ChannelManager.checkMethod");
                }
            });
        }
        UnifiedHookCoordinator.recordMetric("qq950.channel", found);
    }

    // ============ Tier 2: object-return risk detection (NPE-caveat) ============
    // These return Objects, so setResult(null) is TYPE-safe (no ClassCastException),
    // but a caller that dereferences the null result without a guard could NPE.
    // Turing SDKs generally null-check risk responses defensively. Gated so they
    // can be disabled independently if an NPE appears in logs.

    /**
     * TuringRiskService.reqRiskDetectV2(...) : RiskDetectResp - the core risk
     * detection call whose result feeds the server's cheat/anomaly judgment.
     * Both the wxa and xq SDK variants, 3 overloads each.
     */
    private static void hookTuringRiskDetect() {
        if (!HookConfig.ENABLE_QQ950_RISK_BLOCK) {
            UnifiedHookCoordinator.recordMetric("qq950.risk", 0);
            return;
        }
        String[] classes = {
            "com.tencent.tfd.sdk.wxa.TuringRiskService",
            "com.tencent.turingfd.sdk.xq.TuringRiskService"
        };
        boolean anyClass = false;
        int hooked = 0;
        for (final String cls : classes) {
            Class<?> clazz = XposedHelpers.findClassIfExists(cls, HookConfig.getClassLoader());
            if (clazz == null) continue;
            anyClass = true;
            int found = countMethodsNamed(clazz, "reqRiskDetectV2");
            if (found == 0) continue;
            HookUtils.hookAllMethods(cls, "reqRiskDetectV2", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam p) throws Throwable {
                    p.setResult(null); // RiskDetectResp (Object) - type-safe
                    XposedEntry.log("[QQ950] blocked reqRiskDetectV2 @ " + cls);
                }
            });
            hooked += found;
        }
        UnifiedHookCoordinator.recordMetric("qq950.risk", anyClass ? hooked : -1);
    }

    /**
     * TuringIDService.getTuringDID/getTuringDIDCached : ITuringDID (Object);
     * getTuringDIDAsync : void. The Turing device id is a fingerprint source.
     */
    private static void hookTuringDID() {
        if (!HookConfig.ENABLE_QQ950_RISK_BLOCK) {
            UnifiedHookCoordinator.recordMetric("qq950.did", 0);
            return;
        }
        String[] classes = {
            "com.tencent.tfd.sdk.wxa.TuringIDService",
            "com.tencent.turingfd.sdk.xq.TuringIDService"
        };
        String[] methods = {"getTuringDID", "getTuringDIDAsync", "getTuringDIDCached"};
        boolean anyClass = false;
        int hooked = 0;
        for (final String cls : classes) {
            Class<?> clazz = XposedHelpers.findClassIfExists(cls, HookConfig.getClassLoader());
            if (clazz == null) continue;
            anyClass = true;
            for (final String m : methods) {
                int found = countMethodsNamed(clazz, m);
                if (found == 0) continue;
                HookUtils.hookAllMethods(cls, m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam p) throws Throwable {
                        p.setResult(null); // Object or void - type-safe
                    }
                });
                hooked += found;
            }
        }
        UnifiedHookCoordinator.recordMetric("qq950.did", anyClass ? hooked : -1);
    }
}
