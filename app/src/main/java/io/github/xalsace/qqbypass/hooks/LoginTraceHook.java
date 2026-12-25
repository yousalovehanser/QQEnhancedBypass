package io.github.xalsace.qqbypass.hooks;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Locale;
import java.util.Set;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;

/**
 * Observation-only diagnostics for silent logout / jump to login page.
 *
 * Both routers' 1.0.26/1.0.27 logs showed the same pattern: QQ switched from the
 * main UI to LoginActivity inside the same process, without touching any of the
 * known kick paths (NTKickProcessor / ntlogin.ao.f / UidServiceImpl). To find
 * out who initiates that switch, this hook logs:
 *  - every Activity resume transition inside com.tencent.mobileqq (activity flow)
 *  - Activity/Context startActivity* calls whose target component is a login activity
 *    (with the caller stack that triggered the jump)
 *  - LoginActivity onCreate/onNewIntent/onResume with intent extras
 *  - MsfCore methods whose names hint at kick/logout/offline/unauth/expire
 *
 * Nothing here changes return values or arguments; it must never alter behavior.
 */
public class LoginTraceHook {

    private static final String LOGIN_ACTIVITY = "com.tencent.mobileqq.activity.LoginActivity";

    private static volatile String lastResumedActivity = "";

    public static void hook(XC_LoadPackage.LoadPackageParam lpparam) {
        if (!HookConfig.isQQ950Enabled()) {
            // Diagnostics are only relevant for the fixed 9.3.50 observation setup.
            return;
        }
        try {
            hookLoginLifecycle();
        } catch (Throwable t) {
            XposedEntry.log("[DIAG] login lifecycle hook failed: " + t);
        }
        try {
            hookStartActivity();
        } catch (Throwable t) {
            XposedEntry.log("[DIAG] startActivity hook failed: " + t);
        }
        try {
            hookActivityResumeTrace();
        } catch (Throwable t) {
            XposedEntry.log("[DIAG] activity resume trace hook failed: " + t);
        }
        try {
            hookMsfLogoutSignals();
        } catch (Throwable t) {
            XposedEntry.log("[DIAG] MsfCore logout hook failed: " + t);
        }
        XposedEntry.log("[DIAG] login trace diagnostics armed (v1)");
    }

    // ==================== LoginActivity lifecycle + intent ====================

    private static void hookLoginLifecycle() {
        ClassLoader loader = HookConfig.getClassLoader();
        Class<?> login = XposedHelpers.findClassIfExists(LOGIN_ACTIVITY, loader);
        if (login == null) {
            XposedEntry.log("[DIAG] LoginActivity not found, skip lifecycle trace");
            return;
        }
        String[] methods = {"onCreate", "onNewIntent", "onResume"};
        int hooked = 0;
        for (final String name : methods) {
            try {
                for (Method m : login.getDeclaredMethods()) {
                    if (!m.getName().equals(name)) continue;
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam p) {
                            try {
                                Intent intent = null;
                                if (p.args != null && p.args.length > 0 && p.args[0] instanceof Intent) {
                                    intent = (Intent) p.args[0];
                                }
                                if (intent == null && p.thisObject instanceof Activity) {
                                    intent = ((Activity) p.thisObject).getIntent();
                                }
                                XposedEntry.log("[DIAG] LoginActivity." + name
                                        + " intent=" + summarizeIntent(intent)
                                        + " caller=" + stackHint(6));
                            } catch (Throwable ignored) {}
                        }
                    });
                    hooked++;
                }
            } catch (Throwable t) {
                XposedEntry.log("[DIAG] LoginActivity." + name + " hook failed: " + t);
            }
        }
        XposedEntry.log("[DIAG] LoginActivity lifecycle hooks: " + hooked);
    }

    // ==================== startActivity -> login ====================

    private static void hookStartActivity() {
        String[] classes = {
                "android.app.Activity",
                "android.content.ContextWrapper",
                "android.app.ContextImpl"
        };
        for (String clsName : classes) {
            try {
                Class<?> clazz = XposedHelpers.findClassIfExists(clsName, null);
                if (clazz == null) {
                    XposedEntry.log("[DIAG] startActivity class not found: " + clsName);
                    continue;
                }
                int hooked = 0;
                for (Method m : clazz.getDeclaredMethods()) {
                    String n = m.getName();
                    if (!"startActivity".equals(n) && !"startActivityForResult".equals(n)) continue;
                    Class<?>[] pts = m.getParameterTypes();
                    if (pts.length == 0 || pts[0] != Intent.class) continue;
                    try {
                        XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void beforeHookedMethod(MethodHookParam p) {
                                try {
                                    if (p.args == null || p.args.length == 0) return;
                                    Object a = p.args[0];
                                    if (!(a instanceof Intent)) return;
                                    Intent it = (Intent) a;
                                    if (!isLoginIntent(it)) return;
                                    XposedEntry.log("[DIAG] Jump to LoginActivity via "
                                            + clsName + "." + m.getName()
                                            + " intent=" + summarizeIntent(it)
                                            + " caller=" + stackHint(8));
                                } catch (Throwable ignored) {}
                            }
                        });
                        hooked++;
                    } catch (Throwable t) {
                        XposedEntry.log("[DIAG] startActivity hook failed: "
                                + clsName + "." + n + " " + t);
                    }
                }
                XposedEntry.log("[DIAG] startActivity trace " + clsName + ": " + hooked);
            } catch (Throwable t) {
                XposedEntry.log("[DIAG] startActivity class hook failed: " + clsName + " " + t);
            }
        }
    }

    private static boolean isLoginIntent(Intent it) {
        try {
            if (it.getComponent() != null) {
                String cn = it.getComponent().getClassName();
                if (cn != null && cn.contains("LoginActivity")) return true;
            }
        } catch (Throwable ignored) {}
        return false;
    }

    // ==================== Activity resume flow ====================

    private static void hookActivityResumeTrace() {
        Class<?> instrumentation = XposedHelpers.findClassIfExists("android.app.Instrumentation", null);
        if (instrumentation == null) {
            XposedEntry.log("[DIAG] Instrumentation not found, skip resume trace");
            return;
        }
        int hooked = 0;
        for (Method m : instrumentation.getDeclaredMethods()) {
            if (!"callActivityOnResume".equals(m.getName())) continue;
            try {
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam p) {
                        try {
                            if (p.args == null || p.args.length == 0) return;
                            Object a = p.args[0];
                            if (!(a instanceof Activity)) return;
                            String cn = a.getClass().getName();
                            if (!cn.startsWith("com.tencent.mobileqq.")) return;
                            if (cn.equals(lastResumedActivity)) return;
                            lastResumedActivity = cn;
                            XposedEntry.log("[DIAG] activity resume: " + cn);
                        } catch (Throwable ignored) {}
                    }
                });
                hooked++;
            } catch (Throwable t) {
                XposedEntry.log("[DIAG] Instrumentation.callActivityOnResume hook failed: " + t);
            }
        }
        XposedEntry.log("[DIAG] activity resume trace hooks: " + hooked);
    }

    // ==================== MsfCore logout/kick signals ====================

    private static void hookMsfLogoutSignals() {
        String cls = "com.tencent.mobileqq.msf.core.MsfCore";
        Class<?> clazz = XposedHelpers.findClassIfExists(cls, HookConfig.getClassLoader());
        if (clazz == null) {
            XposedEntry.log("[DIAG] MsfCore not found, skip logout signal hooks");
            return;
        }
        int hooked = 0;
        for (final Method m : clazz.getDeclaredMethods()) {
            if (Modifier.isAbstract(m.getModifiers())) continue;
            String n = m.getName().toLowerCase(Locale.ROOT);
            boolean match = n.contains("kick") || n.contains("logout")
                    || n.contains("offline") || n.contains("unauth")
                    || n.contains("expire") || n.contains("invalid")
                    || n.contains("connclose") || n.contains("connclosed");
            if (!match) continue;
            try {
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam p) {
                        try {
                            XposedEntry.log("[DIAG] MsfCore." + m.getName()
                                    + " args=" + describeArgs(p.args)
                                    + " caller=" + stackHint(5));
                        } catch (Throwable ignored) {}
                    }
                });
                hooked++;
                XposedEntry.log("[DIAG] MsfCore signal hooked: " + m.getName());
            } catch (Throwable t) {
                XposedEntry.log("[DIAG] MsfCore signal hook failed: "
                        + m.getName() + " " + t);
            }
        }
        XposedEntry.log("[DIAG] MsfCore signal hooks: " + hooked);
    }

    // ==================== formatting helpers ====================

    private static String summarizeIntent(Intent it) {
        if (it == null) return "null";
        StringBuilder sb = new StringBuilder("{");
        try {
            if (it.getComponent() != null) {
                sb.append("comp=").append(it.getComponent().getClassName());
            }
            if (it.getAction() != null) {
                sb.append(", action=").append(truncate(it.getAction(), 60));
            }
            if (it.getDataString() != null) {
                sb.append(", data=").append(truncate(it.getDataString(), 120));
            }
            Bundle extras = it.getExtras();
            if (extras != null) {
                sb.append(", extras={");
                Set<String> keys = extras.keySet();
                int count = 0;
                for (String key : keys) {
                    if (count++ > 0) sb.append(", ");
                    if (count > 15) {
                        sb.append("...");
                        break;
                    }
                    Object v = null;
                    try { v = extras.get(key); } catch (Throwable ignored) {}
                    sb.append(key).append("=").append(summarizeValue(v));
                }
                sb.append("}");
            }
        } catch (Throwable ignored) {}
        return sb.append("}").toString();
    }

    private static String summarizeValue(Object v) {
        if (v == null) return "null";
        if (v instanceof String) return "\"" + truncate((String) v, 100) + "\"";
        if (v instanceof Number || v instanceof Boolean) return String.valueOf(v);
        if (v instanceof Bundle) return "Bundle";
        return v.getClass().getSimpleName();
    }

    private static String describeArgs(Object[] args) {
        if (args == null || args.length == 0) return "[]";
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < args.length; i++) {
            if (i > 0) sb.append(", ");
            Object a = args[i];
            if (a == null) sb.append("null");
            else if (a instanceof String) sb.append("\"").append(truncate((String) a, 80)).append("\"");
            else if (a instanceof Number || a instanceof Boolean) sb.append(a);
            else sb.append(a.getClass().getSimpleName());
        }
        return sb.append("]").toString();
    }

    private static String truncate(String s, int max) {
        if (s == null) return "null";
        return s.length() <= max ? s : s.substring(0, max) + "…";
    }

    /**
     * Returns the first few application frames that called into the hooked
     * framework method, skipping Xposed/framework internals.
     */
    private static String stackHint(int maxFrames) {
        try {
            StackTraceElement[] stack = new Throwable().getStackTrace();
            StringBuilder sb = new StringBuilder();
            int added = 0;
            for (StackTraceElement e : stack) {
                String cn = e.getClassName();
                if (cn.startsWith("de.robv.android.xposed")
                        || cn.startsWith("java.")
                        || cn.startsWith("javax.")
                        || cn.startsWith("dalvik.")
                        || cn.startsWith("android.")
                        || cn.startsWith("com.android.")
                        || cn.startsWith("io.github.xalsace.qqbypass")) continue;
                if (added > 0) sb.append(" <- ");
                sb.append(cn).append(".").append(e.getMethodName());
                if (++added >= maxFrames) break;
            }
            return sb.length() == 0 ? "(unknown)" : sb.toString();
        } catch (Throwable t) {
            return "(unavailable)";
        }
    }
}