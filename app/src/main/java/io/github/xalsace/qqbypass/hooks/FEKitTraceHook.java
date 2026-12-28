package io.github.xalsace.qqbypass.hooks;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.HashMap;
import java.util.Map;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.utils.KickCapture;

/**
 * 1.0.33 observation layer (Phase A) for QQ's FEKit / QSec / TuringFD surface.
 *
 * Static analysis of QQ 9.3.50 showed the real anti-cheat path is:
 *   FEKit (libfekit.so) + QSec + QQSecuritySign -> SSO reserve fields
 *   (sec_sig / sec_device_token / sec_extra) on every SSO request.
 *
 * This class is OBSERVE-ONLY: it never changes return values or arguments.
 * It logs throttled summaries into the module log so the next exported log
 * shows which FEKit commands, sign calls, detectMethod probes and FEKit so
 * loader decisions actually happen on the device.
 */
public final class FEKitTraceHook {

    private static final long THROTTLE_MS = 30_000L;
    private static final int MAX_ARG = 100;

    private static final Map<String, long[]> THROTTLE = new HashMap<>();
    private static final Map<String, Integer> COUNTS = new HashMap<>();

    private FEKitTraceHook() {}

    public static void hook(XC_LoadPackage.LoadPackageParam lpparam) {
        ClassLoader cl = HookConfig.getClassLoader();
        try {
            hookFEKit(cl);
        } catch (Throwable t) {
            XposedEntry.log("[FEKIT-TRACE] hookFEKit error: " + t);
        }
        try {
            hookSoLoader(cl);
        } catch (Throwable t) {
            XposedEntry.log("[FEKIT-TRACE] hookSoLoader error: " + t);
        }
        try {
            hookQSec(cl);
        } catch (Throwable t) {
            XposedEntry.log("[FEKIT-TRACE] hookQSec error: " + t);
        }
        try {
            hookQQSecuritySign(cl);
        } catch (Throwable t) {
            XposedEntry.log("[FEKIT-TRACE] hookQQSecuritySign error: " + t);
        }
        try {
            hookMsfSecurity(cl);
        } catch (Throwable t) {
            XposedEntry.log("[FEKIT-TRACE] hookMsfSecurity error: " + t);
        }
        try {
            hookTuringWrapper(cl);
        } catch (Throwable t) {
            XposedEntry.log("[FEKIT-TRACE] hookTuringWrapper error: " + t);
        }
    }

    // ==================== helpers ====================

    private static void throttled(String key, String msg) {
        long now = System.currentTimeMillis();
        synchronized (THROTTLE) {
            long[] st = THROTTLE.get(key);
            Integer c = COUNTS.get(key);
            int count = (c == null ? 0 : c) + 1;
            COUNTS.put(key, count);
            if (st != null && now - st[0] < THROTTLE_MS) {
                return;
            }
            THROTTLE.put(key, new long[]{now});
            XposedEntry.log(msg + " (#" + count + ")");
        }
    }

    private static String clip(Object o, int max) {
        if (o == null) return "null";
        String s;
        try {
            s = String.valueOf(o);
        } catch (Throwable t) {
            s = "<err>";
        }
        s = s.replace('\n', ' ').replace('\r', ' ');
        if (s.length() > max) s = s.substring(0, max) + "...(" + s.length() + ")";
        return s;
    }

    /**
     * 1.0.36: byte[] returns (getLiteSign / getFeKitAttach / getEstInfo / ...)
     * are logged with a short hex head so we can compare payloads across
     * sessions (e.g. whether the 150-byte FEKit attach changes after login).
     */
    private static String byteSummary(Object r) {
        if (!(r instanceof byte[])) return clip(r, 60);
        byte[] b = (byte[]) r;
        StringBuilder sb = new StringBuilder("len=").append(b.length);
        int n = Math.min(b.length, 24);
        if (n > 0) {
            sb.append(" hex=");
            for (int i = 0; i < n; i++) {
                sb.append(String.format("%02x", b[i]));
            }
            if (b.length > n) sb.append("..");
        }
        return sb.toString();
    }

    /** Shallow caller hint (skips Xposed/reflect frames) for low-traffic hooks. */
    private static String callerHint() {
        try {
            StackTraceElement[] stack = new Throwable().getStackTrace();
            StringBuilder sb = new StringBuilder();
            int added = 0;
            for (StackTraceElement e : stack) {
                String cn = e.getClassName();
                if (cn.startsWith("de.robv.android.xposed")
                        || cn.startsWith("java.lang.reflect")
                        || cn.equals(FEKitTraceHook.class.getName())) continue;
                if (added > 0) sb.append(" <- ");
                sb.append(cn).append(".").append(e.getMethodName());
                if (++added >= 4) break;
            }
            return sb.length() == 0 ? "(unknown)" : sb.toString();
        } catch (Throwable t) {
            return "(unavailable)";
        }
    }

    private static int byteLen(Object field) {
        if (field instanceof byte[]) return ((byte[]) field).length;
        return -1;
    }

    private static String signResultSummary(Object result) {
        if (result == null) return "result=null";
        try {
            Field fSign = result.getClass().getDeclaredField("sign");
            Field fToken = result.getClass().getDeclaredField("token");
            Field fExtra = result.getClass().getDeclaredField("extra");
            fSign.setAccessible(true);
            fToken.setAccessible(true);
            fExtra.setAccessible(true);
            return "sign=" + byteLen(fSign.get(result))
                    + " token=" + byteLen(fToken.get(result))
                    + " extra=" + byteLen(fExtra.get(result));
        } catch (Throwable t) {
            return "result=" + clip(result, 60);
        }
    }

    private static void hookAll(Class<?> clazz, String methodName, XC_MethodHook cb, int[] hooked) {
        for (Method m : clazz.getDeclaredMethods()) {
            if (!m.getName().equals(methodName)) continue;
            try {
                XposedBridge.hookMethod(m, cb);
                hooked[0]++;
            } catch (Throwable t) {
                XposedEntry.log("[FEKIT-TRACE] hook fail " + clazz.getName() + "." + methodName + ": " + t);
            }
        }
    }

    // ==================== FEKit ====================

    private static void hookFEKit(ClassLoader cl) {
        Class<?> fekit = XposedHelpers.findClassIfExists("com.tencent.mobileqq.fe.FEKit", cl);
        if (fekit == null) {
            XposedEntry.log("[FEKIT-TRACE] com.tencent.mobileqq.fe.FEKit not found");
            return;
        }
        int[] hooked = {0};

        XC_MethodHook dispatchCb = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam p) {
                String cmd = p.args.length > 0 ? String.valueOf(p.args[0]) : "?";
                String data = p.args.length > 1 ? clip(p.args[1], MAX_ARG) : "";
                if (KickCapture.isKickEventName(cmd)) {
                    KickCapture.captureKickEvent("FEKIT_DISPATCH",
                            "cmd=" + cmd + "\ndata=" + data
                                    + "\nargs:\n" + KickCapture.dumpArgs(p.args)
                                    + "caller:\n" + KickCapture.captureStack(),
                            null, null, false);
                }
                throttled("fe.dispatch:" + cmd, "[FEKIT-TRACE] dispatchEvent cmd=" + clip(cmd, 60)
                        + " data=" + data);
            }
        };
        hookAll(fekit, "dispatchEvent", dispatchCb, hooked);
        hookAll(fekit, "realDispatchEvent", dispatchCb, hooked);

        XC_MethodHook getSignCb = new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam p) {
                String cmd = p.args.length > 0 ? clip(p.args[0], 60) : "?";
                throttled("fe.getSign:" + cmd,
                        "[FEKIT-TRACE] FEKit.getSign cmd=" + cmd
                                + " " + signResultSummary(p.getResult()));
            }
        };
        hookAll(fekit, "getSign", getSignCb, hooked);

        hookAll(fekit, "getFeKitAttach", new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam p) {
                Object r = p.getResult();
                throttled("fe.attach", "[FEKIT-TRACE] FEKit.getFeKitAttach len="
                        + (r instanceof byte[] ? ((byte[]) r).length : -1)
                        + " args=" + (p.args.length > 1 ? clip(p.args[1], 40) : "?"));
            }
        }, hooked);

        hookAll(fekit, "onReceiveSecError", new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam p) {
                throttled("fe.secerr", "[FEKIT-TRACE] FEKit.onReceiveSecError args="
                        + clip(java.util.Arrays.toString(p.args), 90));
            }
        }, hooked);

        hookAll(fekit, "checkSafeMode", new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam p) {
                throttled("fe.safemode", "[FEKIT-TRACE] FEKit.checkSafeMode -> " + clip(p.getResult(), 40));
            }
        }, hooked);

        hookAll(fekit, "init", new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam p) {
                throttled("fe.init", "[FEKIT-TRACE] FEKit.init args="
                        + clip(java.util.Arrays.toString(p.args), 90));
            }
        }, hooked);

        XposedEntry.log("[FEKIT-TRACE] FEKit hooks installed: " + hooked[0]);
    }

    /**
     * com.tencent.mobileqq.fe.e = FEKit_SoLoader: can download a newer libfekit.so
     * from the server. Log whether download / local load succeeds and which version.
     */
    private static void hookSoLoader(ClassLoader cl) {
        Class<?> loader = XposedHelpers.findClassIfExists("com.tencent.mobileqq.fe.e", cl);
        if (loader == null) {
            XposedEntry.log("[FEKIT-TRACE] com.tencent.mobileqq.fe.e (SoLoader) not found");
            return;
        }
        int[] hooked = {0};
        for (final Method m : loader.getDeclaredMethods()) {
            final String name = m.getName();
            if (!(name.equals("a") || name.equals("g") || name.equals("h")
                    || name.equals("d") || name.equals("i") || name.equals("j"))) continue;
            try {
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam p) {
                        throttled("fe.soloader:" + m.getName() + ":" + clip(p.getResult(), 30),
                                "[FEKIT-TRACE] SoLoader." + m.getName()
                                        + " args=" + clip(java.util.Arrays.toString(p.args), 60)
                                        + " -> " + clip(p.getResult(), 60));
                    }
                });
                hooked[0]++;
            } catch (Throwable t) {
                XposedEntry.log("[FEKIT-TRACE] SoLoader hook fail: " + t);
            }
        }
        XposedEntry.log("[FEKIT-TRACE] SoLoader hooks installed: " + hooked[0]);
    }

    // ==================== QSec ====================

    private static void hookQSec(ClassLoader cl) {
        Class<?> qsec = XposedHelpers.findClassIfExists("com.tencent.mobileqq.qsec.qsecurity.QSec", cl);
        if (qsec == null) {
            XposedEntry.log("[FEKIT-TRACE] QSec not found");
            return;
        }
        int[] hooked = {0};
        String[] methods = {"detectMethod", "getSignEntry", "getSign", "getLiteSign",
                "getFeKitAttach", "getEstInfo", "doReport", "reportLog", "updateO3DID"};
        for (final String name : methods) {
            final boolean wantCaller = name.equals("getFeKitAttach")
                    || name.equals("getLiteSign") || name.equals("getEstInfo");
            hookAll(qsec, name, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam p) {
                    Object r = p.getResult();
                    String rsum = byteSummary(r);
                    throttled("qsec:" + name + ":" + clip(java.util.Arrays.toString(p.args), 50),
                            "[FEKIT-TRACE] QSec." + name
                                    + " args=" + clip(java.util.Arrays.toString(p.args), 80)
                                    + " -> " + rsum
                                    + (wantCaller ? " caller=" + callerHint() : ""));
                }
            }, hooked);
        }
        XposedEntry.log("[FEKIT-TRACE] QSec hooks installed: " + hooked[0]);
    }

    // ==================== QQSecuritySign ====================

    private static void hookQQSecuritySign(ClassLoader cl) {
        Class<?> sign = XposedHelpers.findClassIfExists(
                "com.tencent.mobileqq.sign.QQSecuritySign", cl);
        if (sign == null) {
            XposedEntry.log("[FEKIT-TRACE] QQSecuritySign not found");
            return;
        }
        int[] hooked = {0};
        hookAll(sign, "getSign", new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam p) {
                // getSign(QSec, cmd, data, ...) - cmd is arg 1
                String cmd = p.args.length > 1 ? clip(p.args[1], 60) : "?";
                throttled("sign.getSign:" + cmd,
                        "[FEKIT-TRACE] QQSecuritySign.getSign cmd=" + cmd
                                + " " + signResultSummary(p.getResult()));
            }
        }, hooked);
        XposedEntry.log("[FEKIT-TRACE] QQSecuritySign hooks installed: " + hooked[0]);
    }

    // ==================== msf.core.security.a (9.3.50) / msf.core.c0.a (9.2.66) ====================

    private static void hookMsfSecurity(ClassLoader cl) {
        // QQ 9.3.50 keeps the MSF SSO-sign helper at msf.core.security.a;
        // QQ 9.2.66 obfuscates it to msf.core.c0.a with the same method shapes
        // a(ToServiceMsg,String) -> SignResult and a(String,long,long) void.
        final String[] candidates = {
                "com.tencent.mobileqq.msf.core.security.a",
                "com.tencent.mobileqq.msf.core.c0.a"
        };
        boolean foundAny = false;
        int totalHooked = 0;
        for (final String clsName : candidates) {
            Class<?> cls = XposedHelpers.findClassIfExists(clsName, cl);
            if (cls == null) continue;
            foundAny = true;
            final String shortName = clsName.substring(clsName.lastIndexOf('.') + 1);
            int[] hooked = {0};
            for (final Method m : cls.getDeclaredMethods()) {
                if (!m.getName().equals("a")) continue;
                Class<?>[] pt = m.getParameterTypes();
                // a(ToServiceMsg, String) -> SignResult
                if (pt.length == 2 && pt[1] == String.class
                        && m.getReturnType().getName().contains("SignResult")) {
                    try {
                        XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam p) {
                                String cmd = p.args[1] == null ? "null" : clip(p.args[1], 60);
                                Object r = p.getResult();
                                if (KickCapture.isForceOfflineCommand(cmd)) {
                                    KickCapture.captureKickEvent("MSF_SEC_A",
                                            "msf.sec." + shortName + " cmd=" + cmd + " "
                                                    + signResultSummary(r)
                                                    + "\nto:\n"
                                                    + KickCapture.describeToServiceMsg(
                                                            p.args.length > 0 ? p.args[0] : null)
                                                    + "caller:\n" + KickCapture.captureStack(),
                                            KickCapture.getWupBuffer(p.args.length > 0 ? p.args[0] : null),
                                            "to_" + cmd, true);
                                }
                                throttled("msf.sec:" + shortName + ":" + cmd,
                                        "[FEKIT-TRACE] msf.sec." + shortName + " cmd=" + cmd + " "
                                                + signResultSummary(r));
                            }
                        });
                        hooked[0]++;
                    } catch (Throwable t) {
                        XposedEntry.log("[FEKIT-TRACE] msf.sec(" + clsName + ") hook fail: " + t);
                    }
                }
            }
            // also log a(String,long,long) sec error callback
            for (final Method m : cls.getDeclaredMethods()) {
                if (!m.getName().equals("a")) continue;
                Class<?>[] pt = m.getParameterTypes();
                if (pt.length == 3 && pt[0] == String.class
                        && pt[1] == long.class && pt[2] == long.class) {
                    try {
                        XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam p) {
                                throttled("msf.secerr:" + shortName + ":" + clip(p.args[0], 40),
                                        "[FEKIT-TRACE] msf.sec." + shortName + ".onSecError args="
                                                + clip(java.util.Arrays.toString(p.args), 90));
                            }
                        });
                        hooked[0]++;
                    } catch (Throwable t) {
                        XposedEntry.log("[FEKIT-TRACE] msf.secerr(" + clsName + ") hook fail: " + t);
                    }
                }
            }
            XposedEntry.log("[FEKIT-TRACE] msf.security hooks installed ("
                    + clsName + "): " + hooked[0]);
            totalHooked += hooked[0];
        }
        if (!foundAny) {
            XposedEntry.log("[FEKIT-TRACE] msf.core.security.a / msf.core.c0.a not found");
        } else {
            XposedEntry.log("[FEKIT-TRACE] msf.security total hooks: " + totalHooked);
        }
    }

    // ==================== TuringFD wrapper ====================

    private static void hookTuringWrapper(ClassLoader cl) {
        Class<?> cls = XposedHelpers.findClassIfExists(
                "com.tencent.mobileqq.turingfd.i", cl);
        if (cls == null) {
            XposedEntry.log("[FEKIT-TRACE] turingfd.i not found");
            return;
        }
        int[] hooked = {0};
        for (final Method m : cls.getDeclaredMethods()) {
            try {
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam p) {
                        Object r = p.getResult();
                        String rsum = r == null ? "null" : clip(r, 60);
                        throttled("turing.i:" + m.getName() + ":" + rsum,
                                "[FEKIT-TRACE] turingfd.i." + m.getName() + " -> " + rsum);
                    }
                });
                hooked[0]++;
            } catch (Throwable t) {
                XposedEntry.log("[FEKIT-TRACE] turingfd.i hook fail: " + t);
            }
        }
        XposedEntry.log("[FEKIT-TRACE] turingfd wrapper hooks installed: " + hooked[0]);
    }
}