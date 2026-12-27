package io.github.xalsace.qqbypass.hooks;

import android.app.Activity;
import android.app.Notification;
import android.app.NotificationManager;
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
import io.github.xalsace.qqbypass.utils.KickCapture;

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

    private static volatile String lastResumedActivity = "";

    public static void hook(XC_LoadPackage.LoadPackageParam lpparam) {
        if (!HookConfig.isQQ950Enabled()) {
            // Diagnostics are only relevant for the fixed 9.3.50 observation setup.
            return;
        }
        try {
            hookInstrumentationTrace();
        } catch (Throwable t) {
            XposedEntry.log("[DIAG] activity/login trace hook failed: " + t);
        }
        try {
            hookStartActivity();
        } catch (Throwable t) {
            XposedEntry.log("[DIAG] startActivity hook failed: " + t);
        }
        try {
            hookExecStartActivity();
        } catch (Throwable t) {
            XposedEntry.log("[DIAG] execStartActivity hook failed: " + t);
        }
        try {
            hookNotificationPost();
        } catch (Throwable t) {
            XposedEntry.log("[DIAG] notification hook failed: " + t);
        }
        try {
            hookMsfLogoutSignals();
        } catch (Throwable t) {
            XposedEntry.log("[DIAG] MsfCore logout hook failed: " + t);
        }
        XposedEntry.log("[DIAG] login trace diagnostics armed (v5)");
    }

    // ==================== LoginActivity lifecycle + activity flow ====================
    // Hooked at Instrumentation level, not on LoginActivity's declared methods:
    // on QQ 9.3.50 LoginActivity inherits onCreate/onResume from a base Activity
    // (getDeclaredMethods() returned 0 in the 1.0.28 device log), so per-class
    // method hooks missed everything. Instrumentation callbacks fire for every
    // Activity regardless of where the lifecycle method is declared.

    private static void hookInstrumentationTrace() {
        Class<?> instrumentation = XposedHelpers.findClassIfExists("android.app.Instrumentation", null);
        if (instrumentation == null) {
            XposedEntry.log("[DIAG] Instrumentation not found, skip activity trace");
            return;
        }
        int onCreateHooks = 0, onNewIntentHooks = 0, onResumeHooks = 0;
        for (final Method m : instrumentation.getDeclaredMethods()) {
            String name = m.getName();
            boolean isCreate = "callActivityOnCreate".equals(name);
            boolean isNewIntent = "callActivityOnNewIntent".equals(name);
            boolean isResume = "callActivityOnResume".equals(name);
            if (!isCreate && !isNewIntent && !isResume) continue;
            final String kind = isCreate ? "onCreate" : (isNewIntent ? "onNewIntent" : "onResume");
            try {
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam p) {
                        try {
                            if (p.args == null || p.args.length == 0) return;
                            Object a = p.args[0];
                            if (!(a instanceof Activity)) return;
                            Activity activity = (Activity) a;
                            String cn = activity.getClass().getName();
                            boolean login = isLoginActivityClass(cn);
                            if ("onNewIntent".equals(kind)) {
                                Intent it = (p.args.length > 1 && p.args[1] instanceof Intent)
                                        ? (Intent) p.args[1] : null;
                                KickCapture.captureIntentIfKick("Activity." + kind + "(" + cn + ")", it);
                                if (login) {
                                    XposedEntry.log("[DIAG] LoginActivity." + kind
                                            + "(" + cn + ") intent=" + summarizeIntent(it)
                                            + " caller=" + stackHint(6));
                                }
                                return;
                            }
                            if ("onCreate".equals(kind)) {
                                Intent it = activity.getIntent();
                                KickCapture.captureIntentIfKick("Activity." + kind + "(" + cn + ")", it);
                                if (login) {
                                    XposedEntry.log("[DIAG] LoginActivity." + kind
                                            + "(" + cn + ") intent=" + summarizeIntent(it)
                                            + " caller=" + stackHint(6));
                                }
                                return;
                            }
                            // callActivityOnResume: activity flow + detailed login resume
                            if (!cn.startsWith("com.tencent.mobileqq.")) return;
                            boolean changed = !cn.equals(lastResumedActivity);
                            lastResumedActivity = cn;
                            KickCapture.captureIntentIfKick("Activity.onResume(" + cn + ")",
                                    activity.getIntent());
                            if (login) {
                                XposedEntry.log("[DIAG] LoginActivity.onResume(" + cn
                                        + ") intent=" + summarizeIntent(activity.getIntent())
                                        + " caller=" + stackHint(6));
                            } else if (changed) {
                                XposedEntry.log("[DIAG] activity resume: " + cn);
                            }
                        } catch (Throwable ignored) {}
                    }
                });
                if (isCreate) onCreateHooks++;
                else if (isNewIntent) onNewIntentHooks++;
                else onResumeHooks++;
            } catch (Throwable t) {
                XposedEntry.log("[DIAG] Instrumentation." + name + " hook failed: " + t);
            }
        }
        XposedEntry.log("[DIAG] instrumentation trace hooks: onCreate=" + onCreateHooks
                + ", onNewIntent=" + onNewIntentHooks + ", onResume=" + onResumeHooks);
    }

    private static boolean isLoginActivityClass(String cn) {
        if (cn == null) return false;
        String lower = cn.toLowerCase(Locale.ROOT);
        return lower.contains("login") && cn.endsWith("Activity");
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
                                    KickCapture.captureIntentIfKick(clsName + "." + m.getName(), it);
                                    if (!isLoginIntent(it)) return;
                                    XposedEntry.log("[DIAG] Jump to LoginActivity via "
                                            + clsName + "." + m.getName()
                                            + " intent=" + summarizeIntent(it)
                                            + " caller=" + stackHint(16));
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
            if (it.getAction() != null) {
                String act = it.getAction();
                if (act.contains("KICK_TO_LOGIN") || act.contains("ACCOUNT_KICKED")) return true;
            }
            try {
                Bundle ex = it.getExtras();
                if (ex != null && (ex.containsKey("login_page_action")
                        || ex.containsKey("isSameDevice"))) return true;
            } catch (Throwable ignored) {}
            if (it.getComponent() != null) {
                String cn = it.getComponent().getClassName();
                if (cn != null && cn.contains("LoginActivity")) return true;
            }
        } catch (Throwable ignored) {}
        return false;
    }

    // ==================== Instrumentation.execStartActivity -> login ====================
    // The 1.0.29 W21 log showed LoginActivity launched with
    // action=mqq.intent.action.KICK_TO_LOGIN without hitting the Activity /
    // ContextWrapper / ContextImpl startActivity hooks. Every Activity launch
    // funnels through Instrumentation.execStartActivity*, so hook it to capture
    // the QQ-side caller stack that builds the kick intent.

    private static void hookExecStartActivity() {
        Class<?> instrumentation = XposedHelpers.findClassIfExists("android.app.Instrumentation", null);
        if (instrumentation == null) {
            XposedEntry.log("[DIAG] Instrumentation not found, skip execStartActivity trace");
            return;
        }
        int hooked = 0;
        for (final Method m : instrumentation.getDeclaredMethods()) {
            String n = m.getName();
            if (!"execStartActivity".equals(n) && !"execStartActivities".equals(n)
                    && !"execStartActivityAsUser".equals(n)) continue;
            Class<?>[] pts = m.getParameterTypes();
            // Locate the first Intent parameter (signatures vary across API levels).
            final int intentIdx = firstIntentIndex(pts);
            if (intentIdx < 0) continue;
            try {
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam p) {
                        try {
                            if (p.args == null || p.args.length <= intentIdx) return;
                            Object a = p.args[intentIdx];
                            if (!(a instanceof Intent)) return;
                            Intent it = (Intent) a;
                            KickCapture.captureIntentIfKick("Instrumentation." + m.getName(), it);
                            if (!isLoginIntent(it)) return;
                            XposedEntry.log("[DIAG] execStartActivity via Instrumentation."
                                    + m.getName()
                                    + " intent=" + summarizeIntent(it)
                                    + " caller=" + stackHint(16));
                        } catch (Throwable ignored) {}
                    }
                });
                hooked++;
            } catch (Throwable t) {
                XposedEntry.log("[DIAG] execStartActivity hook failed: " + m.getName() + " " + t);
            }
        }
        XposedEntry.log("[DIAG] execStartActivity trace hooks: " + hooked);
    }

    // ==================== NotificationManager.notify -> kick notice ====================
    // The 1.0.31 log showed the ACCOUNT_KICKED login page was opened from a
    // system notification click (entrance=6, key_notification_click_action=true,
    // param_notifyid=275) with no startActivity trace: when QQ is in background
    // the kick is delivered as a "下线通知" notification. Hook notify() to catch
    // the moment that notification is posted and record the QQ caller stack.

    private static void hookNotificationPost() {
        Class<?> nm = XposedHelpers.findClassIfExists("android.app.NotificationManager", null);
        if (nm == null) {
            XposedEntry.log("[DIAG] NotificationManager not found, skip notification trace");
            return;
        }
        int hooked = 0;
        for (final Method m : nm.getDeclaredMethods()) {
            if (!"notify".equals(m.getName())) continue;
            Class<?>[] pts = m.getParameterTypes();
            int notifIdx = -1;
            for (int i = 0; i < pts.length; i++) {
                if (pts[i] == Notification.class) { notifIdx = i; break; }
            }
            if (notifIdx < 0) continue;
            final int idx = notifIdx;
            try {
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam p) {
                        try {
                            if (p.args == null || p.args.length <= idx) return;
                            Object n = p.args[idx];
                            if (!(n instanceof Notification)) return;
                            Notification notif = (Notification) n;
                            Bundle ex = notif.extras;
                            CharSequence title = ex == null ? null
                                    : ex.getCharSequence(Notification.EXTRA_TITLE);
                            CharSequence text = ex == null ? null
                                    : ex.getCharSequence(Notification.EXTRA_TEXT);
                            String t = title == null ? "" : title.toString();
                            String tx = text == null ? "" : text.toString();
                            String all = (t + " " + tx).toLowerCase(Locale.ROOT);
                            if (!(all.contains("下线") || all.contains("失效")
                                    || all.contains("登录") || all.contains("账号")
                                    || all.contains("异常") || all.contains("安全"))) return;
                            String tag = null;
                            int id = -1;
                            for (int i = 0; i < p.args.length; i++) {
                                if (i == idx || p.args[i] == null) continue;
                                if (p.args[i] instanceof String) tag = (String) p.args[i];
                                else if (p.args[i] instanceof Integer) id = (Integer) p.args[i];
                            }
                            XposedEntry.log("[DIAG] notification posted tag=" + tag + " id=" + id
                                    + " title=\"" + truncate(t, 60) + "\""
                                    + " text=\"" + truncate(tx, 100) + "\""
                                    + " caller=" + stackHint(16));
                        } catch (Throwable ignored) {}
                    }
                });
                hooked++;
            } catch (Throwable t) {
                XposedEntry.log("[DIAG] notification hook failed: " + m.getName() + " " + t);
            }
        }
        XposedEntry.log("[DIAG] notification trace hooks: " + hooked);
    }

    private static int firstIntentIndex(Class<?>[] pts) {
        if (pts == null) return -1;
        for (int i = 0; i < pts.length; i++) {
            if (pts[i] == Intent.class) return i;
        }
        return -1;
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
        if (v instanceof Bundle) return expandBundle((Bundle) v, 8);
        if (v instanceof Enum) return ((Enum<?>) v).name();
        return v.getClass().getSimpleName();
    }

    private static String expandBundle(Bundle b, int maxKeys) {
        if (b == null) return "Bundle(null)";
        StringBuilder sb = new StringBuilder("Bundle{");
        try {
            int count = 0;
            for (String key : b.keySet()) {
                if (count > 0) sb.append(", ");
                if (count >= maxKeys) { sb.append("..."); break; }
                Object v = null;
                try { v = b.get(key); } catch (Throwable ignored) {}
                if (v instanceof Bundle) {
                    sb.append(key).append("=Bundle");
                } else if (v instanceof String) {
                    sb.append(key).append("=\"").append(truncate((String) v, 80)).append("\"");
                } else if (v instanceof Number || v instanceof Boolean) {
                    sb.append(key).append("=").append(v);
                } else if (v instanceof Enum) {
                    sb.append(key).append("=").append(((Enum<?>) v).name());
                } else {
                    sb.append(key).append("=").append(v == null ? "null" : v.getClass().getSimpleName());
                }
                count++;
            }
        } catch (Throwable ignored) {}
        return sb.append("}").toString();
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
                String mn = e.getMethodName();
                if (cn.startsWith("de.robv.android.xposed")
                        || cn.startsWith("java.")
                        || cn.startsWith("javax.")
                        || cn.startsWith("dalvik.")
                        || cn.startsWith("android.")
                        || cn.startsWith("com.android.")
                        || cn.startsWith("io.github.xalsace.qqbypass")
                        || cn.startsWith("org.matrix.vector")
                        || cn.startsWith("LSPatch_")
                        || cn.contains("HookBridge")
                        || cn.contains("$$ExternalSyntheticLambda")
                        || cn.contains("$$Lambda$")
                        || mn.contains("access$")
                        || mn.contains("$ExternalSynthetic")) continue;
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