package io.github.xalsace.qqbypass.hooks;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

import java.lang.reflect.Method;
import java.util.HashMap;
import java.util.Map;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.utils.KickCapture;

/**
 * 1.0.43: observation-only capture of the real force-offline push path.
 *
 * Verified in QQ 9.3.50 classes.dex:
 *   - com.tencent.mobileqq.msf.core.t.a(FromServiceMsg, ToServiceMsg) handles
 *     MessageSvc.PushForceOffline and StatSvc.ReqMSFOffline. StatSvc.RspMSFForceOffline
 *     is the outbound ACK built there, so it is NOT the inbound packet.
 *   - msf.sdk.h.e / g.e reads FromServiceMsg._attr_sameDevice and dispatches
 *     onKicked / onKickedAndClearToken.
 *   - mqq.app.MainService$MyErrorHandler.onKickedInternal decodes
 *     RequestMSFForceOffline / RequestPushForceOffline (bSameDevice).
 *   - com.tencent.mobileqq.kick.NTKickProcessor.a/b consumes KickedInfo.sameDevice.
 *
 * This hook never changes args/results and never blocks anything.
 */
public final class KickRawCaptureHook {

    private static final String TAG = "[KICK-RAW]";
    private static final long DEDUPE_MS = 400;
    private static final Map<String, Long> LAST_SEEN = new HashMap<>();

    private KickRawCaptureHook() {}

    public static void hook(XC_LoadPackage.LoadPackageParam lpparam) {
        if (!HookConfig.isQQ950Enabled()) return;
        ClassLoader cl = HookConfig.getClassLoader();
        int installed = 0;
        int modules = 0;

        try {
            int n = hookMsfRespHandler(cl);
            if (n > 0) modules++;
            installed += n;
        } catch (Throwable t) {
            XposedEntry.log(TAG + " msf.core.t hook error: " + t);
        }
        try {
            int n = hookMsfErrorDispatch(cl, "com.tencent.mobileqq.msf.sdk.h");
            if (n > 0) modules++;
            installed += n;
        } catch (Throwable t) {
            XposedEntry.log(TAG + " msf.sdk.h hook error: " + t);
        }
        try {
            int n = hookMsfErrorDispatch(cl, "com.tencent.mobileqq.msf.sdk.g");
            if (n > 0) modules++;
            installed += n;
        } catch (Throwable t) {
            XposedEntry.log(TAG + " msf.sdk.g hook error: " + t);
        }
        try {
            int n = hookMainServiceErrorHandler(cl);
            if (n > 0) modules++;
            installed += n;
        } catch (Throwable t) {
            XposedEntry.log(TAG + " MainService$MyErrorHandler hook error: " + t);
        }
        try {
            int n = hookNTKickProcessor(cl);
            if (n > 0) modules++;
            installed += n;
        } catch (Throwable t) {
            XposedEntry.log(TAG + " NTKickProcessor hook error: " + t);
        }
        try {
            int n = hookKickApi(cl);
            if (n > 0) modules++;
            installed += n;
        } catch (Throwable t) {
            XposedEntry.log(TAG + " KickApiImpl hook error: " + t);
        }
        try {
            int n = hookLoginKickFallbacks(cl);
            if (n > 0) modules++;
            installed += n;
        } catch (Throwable t) {
            XposedEntry.log(TAG + " login kick fallback hook error: " + t);
        }
        try {
            int n = hookMsfServiceSdkSend(cl);
            if (n > 0) modules++;
            installed += n;
        } catch (Throwable t) {
            XposedEntry.log(TAG + " MsfServiceSdk hook error: " + t);
        }
        XposedEntry.log(TAG + " installed hooks=" + installed + " modules=" + modules
                + " process=" + KickCapture.getProcessTag());
    }

    // ==================== msf.core.t (inbound response / push) ====================

    private static int hookMsfRespHandler(ClassLoader cl) {
        final String clsName = "com.tencent.mobileqq.msf.core.t";
        Class<?> cls = XposedHelpers.findClassIfExists(clsName, cl);
        if (cls == null) {
            XposedEntry.log(TAG + " msf.core.t not present");
            return 0;
        }
        int n = 0;
        for (final Method m : cls.getDeclaredMethods()) {
            if (!"a".equals(m.getName())) continue;
            Class<?>[] pts = m.getParameterTypes();
            if (pts.length != 2) continue;
            final boolean fromTo = isType(pts[0], "com.tencent.qphone.base.remote.FromServiceMsg")
                    && isType(pts[1], "com.tencent.qphone.base.remote.ToServiceMsg");
            final boolean toFrom = isType(pts[0], "com.tencent.qphone.base.remote.ToServiceMsg")
                    && isType(pts[1], "com.tencent.qphone.base.remote.FromServiceMsg");
            if (!fromTo && !toFrom) continue;
            try {
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam p) {
                        try {
                            Object from = fromTo ? p.args[0] : p.args[1];
                            Object to = fromTo ? p.args[1] : p.args[0];
                            String cmd = KickCapture.getServiceCmd(from);
                            if (!KickCapture.isForceOfflineCommand(cmd)) {
                                KickCapture.recordSsoResponse("msf.core.t." + m.getName(), to, from);
                                return;
                            }
                            if (isDuplicate("msf.t:" + System.identityHashCode(from))) return;
                            byte[] raw = KickCapture.getWupBuffer(from);
                            String body = "handler=" + clsName + "." + m.getName()
                                    + (fromTo ? "(FromServiceMsg,ToServiceMsg)" : "(ToServiceMsg,FromServiceMsg)")
                                    + "\nfrom:\n" + KickCapture.describeFromServiceMsg(from)
                                    + "\nto:\n" + KickCapture.describeToServiceMsg(to)
                                    + "caller:\n" + KickCapture.captureStack();
                            KickCapture.captureKickEvent("MSF_RECV", body, raw,
                                    "from_" + cmd, true);
                        } catch (Throwable ignored) {}
                    }
                });
                n++;
            } catch (Throwable t) {
                XposedEntry.log(TAG + " hook msf.t." + m.getName() + " failed: " + t);
            }
        }
        XposedEntry.log(TAG + " msf.core.t hooks=" + n);
        return n;
    }

    // ==================== msf.sdk.h / g.e (app process error dispatch) ====================

    private static int hookMsfErrorDispatch(ClassLoader cl, final String clsName) {
        Class<?> cls = XposedHelpers.findClassIfExists(clsName, cl);
        if (cls == null) return 0;
        int n = 0;
        for (final Method m : cls.getDeclaredMethods()) {
            if (!"e".equals(m.getName())) continue;
            Class<?>[] pts = m.getParameterTypes();
            if (pts.length != 2
                    || !isType(pts[0], "com.tencent.qphone.base.remote.ToServiceMsg")
                    || !isType(pts[1], "com.tencent.qphone.base.remote.FromServiceMsg")) continue;
            try {
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam p) {
                        try {
                            Object to = p.args[0];
                            Object from = p.args[1];
                            String cmd = KickCapture.getServiceCmd(from);
                            if (!KickCapture.isForceOfflineCommand(cmd)) {
                                KickCapture.recordSsoResponse(clsName + ".e", to, from);
                                return;
                            }
                            byte[] raw = KickCapture.getWupBuffer(from);
                            String body = "handler=" + clsName + ".e(ToServiceMsg,FromServiceMsg)\nfrom:\n"
                                    + KickCapture.describeFromServiceMsg(from)
                                    + "\nto:\n" + KickCapture.describeToServiceMsg(to)
                                    + "caller:\n" + KickCapture.captureStack();
                            KickCapture.captureKickEvent("MSF_ERR_DISPATCH", body, raw,
                                    "from_" + cmd, true);
                        } catch (Throwable ignored) {}
                    }
                });
                n++;
            } catch (Throwable t) {
                XposedEntry.log(TAG + " hook " + clsName + ".e failed: " + t);
            }
        }
        XposedEntry.log(TAG + " " + clsName + " hooks=" + n);
        return n;
    }

    // ==================== MainService$MyErrorHandler (legacy MSF kick path) ====================

    private static int hookMainServiceErrorHandler(ClassLoader cl) {
        final String clsName = "mqq.app.MainService$MyErrorHandler";
        Class<?> cls = XposedHelpers.findClassIfExists(clsName, cl);
        if (cls == null) {
            XposedEntry.log(TAG + " MainService$MyErrorHandler not present");
            return 0;
        }
        int n = 0;
        for (final Method m : cls.getDeclaredMethods()) {
            String name = m.getName();
            final boolean isKick = "onKicked".equals(name) || "onKickedAndClearToken".equals(name)
                    || "onKickedInternal".equals(name);
            boolean hasFrom = false;
            for (Class<?> pt : m.getParameterTypes()) {
                if (isType(pt, "com.tencent.qphone.base.remote.FromServiceMsg")) { hasFrom = true; break; }
            }
            if (!isKick && !hasFrom) continue;
            try {
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam p) {
                        try {
                            Object to = null;
                            Object from = null;
                            for (Object a : p.args) {
                                if (a == null) continue;
                                String cn = a.getClass().getName();
                                if (cn.equals("com.tencent.qphone.base.remote.FromServiceMsg")) from = a;
                                else if (cn.equals("com.tencent.qphone.base.remote.ToServiceMsg")) to = a;
                            }
                            if (!isKick) {
                                KickCapture.recordSsoResponse(clsName + "." + m.getName(), to, from);
                                return;
                            }
                            String cmd = KickCapture.getServiceCmd(from);
                            byte[] raw = KickCapture.getWupBuffer(from);
                            String body = "handler=" + clsName + "." + m.getName()
                                    + " args:\n" + KickCapture.dumpArgs(p.args)
                                    + "from:\n" + KickCapture.describeFromServiceMsg(from)
                                    + "\nto:\n" + KickCapture.describeToServiceMsg(to)
                                    + "caller:\n" + KickCapture.captureStack();
                            KickCapture.captureKickEvent("MAIN_ERROR_HANDLER", body, raw,
                                    "from_" + (cmd == null ? "null" : cmd), false);
                        } catch (Throwable ignored) {}
                    }
                });
                n++;
            } catch (Throwable t) {
                XposedEntry.log(TAG + " hook MyErrorHandler." + name + " failed: " + t);
            }
        }
        XposedEntry.log(TAG + " MyErrorHandler hooks=" + n);
        return n;
    }

    // ==================== NTKickProcessor (KickedInfo path) ====================

    private static int hookNTKickProcessor(ClassLoader cl) {
        final String clsName = "com.tencent.mobileqq.kick.NTKickProcessor";
        Class<?> cls = XposedHelpers.findClassIfExists(clsName, cl);
        if (cls == null) {
            XposedEntry.log(TAG + " NTKickProcessor not present");
            return 0;
        }
        int n = 0;
        for (final Method m : cls.getDeclaredMethods()) {
            boolean hasKickedInfo = false;
            for (Class<?> pt : m.getParameterTypes()) {
                if (pt.getName().contains("KickedInfo")) { hasKickedInfo = true; break; }
            }
            if (!hasKickedInfo) continue;
            try {
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam p) {
                        try {
                            Object info = null;
                            for (Object a : p.args) {
                                if (a != null && a.getClass().getName().contains("KickedInfo")) {
                                    info = a;
                                    break;
                                }
                            }
                            String body = "handler=" + clsName + "." + m.getName()
                                    + " method=" + m.toString()
                                    + "\nargs:\n" + KickCapture.dumpArgs(p.args)
                                    + "KickedInfo fields:\n" + KickCapture.dumpKickedInfo(info)
                                    + "\ncaller:\n" + KickCapture.captureStack();
                            KickCapture.captureKickEvent("NT_KICK_PROCESSOR", body, null, null, false);
                        } catch (Throwable ignored) {}
                    }
                });
                n++;
            } catch (Throwable t) {
                XposedEntry.log(TAG + " hook NTKickProcessor." + m.getName() + " failed: " + t);
            }
        }
        XposedEntry.log(TAG + " NTKickProcessor hooks=" + n);
        return n;
    }

    private static int hookKickApi(ClassLoader cl) {
        final String clsName = "com.tencent.qqnt.kernel.api.impl.KickApiImpl";
        Class<?> cls = XposedHelpers.findClassIfExists(clsName, cl);
        if (cls == null) return 0;
        int n = 0;
        for (final Method m : cls.getDeclaredMethods()) {
            if (!"kick".equals(m.getName())) continue;
            Class<?>[] pts = m.getParameterTypes();
            if (pts.length != 1 || !pts[0].getName().contains("KickedInfo")) continue;
            try {
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam p) {
                        try {
                            Object info = p.args.length > 0 ? p.args[0] : null;
                            String body = "handler=" + clsName + ".kick(KickedInfo)\n"
                                    + "KickedInfo fields:\n" + KickCapture.dumpKickedInfo(info)
                                    + "\ncaller:\n" + KickCapture.captureStack();
                            KickCapture.captureKickEvent("NT_KICK_API", body, null, null, false);
                        } catch (Throwable ignored) {}
                    }
                });
                n++;
            } catch (Throwable t) {
                XposedEntry.log(TAG + " hook KickApiImpl.kick failed: " + t);
            }
        }
        XposedEntry.log(TAG + " KickApiImpl hooks=" + n);
        return n;
    }

    // ==================== app-side outgoing SSO requests ====================

    private static int hookMsfServiceSdkSend(ClassLoader cl) {
        final String clsName = "com.tencent.mobileqq.msf.sdk.MsfServiceSdk";
        Class<?> cls = XposedHelpers.findClassIfExists(clsName, cl);
        if (cls == null) return 0;
        int n = 0;
        for (final Method m : cls.getDeclaredMethods()) {
            if (!"sendMsg".equals(m.getName()) && !"sendSsoMsg".equals(m.getName())) continue;
            Class<?>[] pts = m.getParameterTypes();
            if (pts.length < 1 || !isType(pts[0], "com.tencent.qphone.base.remote.ToServiceMsg")) continue;
            try {
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam p) {
                        try {
                            Object to = p.args[0];
                            String cmd = KickCapture.getServiceCmd(to);
                            KickCapture.recordSsoEvent("MsfServiceSdk." + m.getName(), cmd, false, to);
                        } catch (Throwable ignored) {}
                    }
                });
                n++;
            } catch (Throwable t) {
                XposedEntry.log(TAG + " hook MsfServiceSdk." + m.getName() + " failed: " + t);
            }
        }
        XposedEntry.log(TAG + " MsfServiceSdk hooks=" + n);
        return n;
    }

    // ==================== login fallbacks ====================

    private static int hookLoginKickFallbacks(ClassLoader cl) {
        int n = 0;
        final String uidClsName = "com.tencent.mobileqq.login.api.impl.UidServiceImpl";
        Class<?> uid = XposedHelpers.findClassIfExists(uidClsName, cl);
        if (uid != null) {
            for (final Method m : uid.getDeclaredMethods()) {
                if (!"kickToLoginPage".equals(m.getName())) continue;
                if (m.getReturnType() != void.class || m.getParameterTypes().length != 0) continue;
                try {
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam p) {
                            try {
                                String body = "handler=" + uidClsName + ".kickToLoginPage()\n"
                                        + "caller:\n" + KickCapture.captureStack();
                                KickCapture.captureKickEvent("UID_KICK_TO_LOGIN", body,
                                        null, null, true);
                            } catch (Throwable ignored) {}
                        }
                    });
                    n++;
                } catch (Throwable t) {
                    XposedEntry.log(TAG + " hook UidServiceImpl.kickToLoginPage failed: " + t);
                }
            }
        }
        final String aoClsName = "com.tencent.mobileqq.login.ntlogin.ao";
        Class<?> ao = XposedHelpers.findClassIfExists(aoClsName, cl);
        if (ao != null) {
            for (final Method m : ao.getDeclaredMethods()) {
                if (!"f".equals(m.getName()) || m.getReturnType() != void.class) continue;
                Class<?>[] pts = m.getParameterTypes();
                if (pts.length != 2 || pts[0] != int.class || pts[1] != String.class) continue;
                try {
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam p) {
                            try {
                                String body = "handler=" + aoClsName + ".f(int,String)\n"
                                        + "args:\n" + KickCapture.dumpArgs(p.args)
                                        + "caller:\n" + KickCapture.captureStack();
                                KickCapture.captureKickEvent("NT_TICKET_KICK", body,
                                        null, null, false);
                            } catch (Throwable ignored) {}
                        }
                    });
                    n++;
                } catch (Throwable t) {
                    XposedEntry.log(TAG + " hook ntlogin.ao.f failed: " + t);
                }
            }
        }
        XposedEntry.log(TAG + " login fallback hooks=" + n);
        return n;
    }

    private static boolean isType(Class<?> actual, String expectedName) {
        return actual != null && expectedName.equals(actual.getName());
    }

    private static boolean isDuplicate(String key) {
        long now = System.currentTimeMillis();
        synchronized (LAST_SEEN) {
            Long last = LAST_SEEN.get(key);
            if (last != null && now - last < DEDUPE_MS) return true;
            LAST_SEEN.put(key, now);
            if (LAST_SEEN.size() > 32) LAST_SEEN.clear();
        }
        return false;
    }
}