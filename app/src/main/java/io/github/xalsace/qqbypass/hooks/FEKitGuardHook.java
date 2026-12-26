package io.github.xalsace.qqbypass.hooks;

import java.lang.reflect.Method;
import java.util.HashSet;
import java.util.Set;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;

/**
 * 1.0.34 Phase B: neutralize FEKit hot-update.
 *
 * The 1.0.33 log showed the phone already had a downloaded, newer libfekit.so
 * (online 8.608.1109 vs APK-bundled 8.608.1079): SoLoader.a() returned true at
 * startup (loading the downloaded so) and SoLoader.h("8.608.1109") returned
 * true (online newer). That downloaded so is outside our hook coverage and
 * can bring new detection rules from the server.
 *
 * com.tencent.mobileqq.fe.e (FEKit_SoLoader) semantics (decompiled 9.3.50):
 *   a()Z  try to System.load(downloaded so) if downloaded version > local
 *   g()Z  if (!loaded) { if (!a()) loadLocal(); }  <- called by FEKit.loadSo
 *   h(String)Z  "is given online version newer than local 8.608.1079"
 *   i(String)V  persist downloaded so path
 *   j(String)V  persist downloaded so version
 *
 * We force a()/h() to false and skip i()/j(). Then FEKit.loadSo() -> g() falls
 * through to load the APK-bundled libfekit.so (known version, covered by
 * native ByteHook hooks in hook_libfekit / hook_dl / hook_libc).
 */
public final class FEKitGuardHook {

    private static final Set<String> LOGGED = new HashSet<>();

    private FEKitGuardHook() {}

    private static synchronized void logOnce(String key, String msg) {
        if (LOGGED.add(key)) XposedEntry.log("[FEKIT-GUARD] " + msg);
    }

    public static void hook(XC_LoadPackage.LoadPackageParam lpparam) {
        ClassLoader cl = HookConfig.getClassLoader();
        Class<?> loader = XposedHelpers.findClassIfExists("com.tencent.mobileqq.fe.e", cl);
        if (loader == null) return;

        int installed = 0;
        for (final Method m : loader.getDeclaredMethods()) {
            final String name = m.getName();
            Class<?>[] pt = m.getParameterTypes();
            try {
                if (name.equals("a") && pt.length == 0
                        && m.getReturnType() == boolean.class) {
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam p) {
                            Object orig = p.getResult();
                            if (orig instanceof Boolean && (Boolean) orig) {
                                logOnce("a_true",
                                        "SoLoader.a() returned true (downloaded libfekit) -> forced false, keep local libfekit.so");
                            }
                            p.setResult(Boolean.FALSE);
                        }
                    });
                    installed++;
                } else if (name.equals("h") && pt.length == 1 && pt[0] == String.class
                        && m.getReturnType() == boolean.class) {
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam p) {
                            Object orig = p.getResult();
                            String ver = p.args[0] == null ? "null" : String.valueOf(p.args[0]);
                            if (orig instanceof Boolean && (Boolean) orig) {
                                logOnce("h_true:" + ver,
                                        "SoLoader.h(\"" + ver + "\") online-newer -> forced false (hot-update disabled)");
                            }
                            p.setResult(Boolean.FALSE);
                        }
                    });
                    installed++;
                } else if ((name.equals("i") || name.equals("j")) && pt.length == 1
                        && pt[0] == String.class) {
                    final String key = name;
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam p) {
                            String v = p.args[0] == null ? "null" : String.valueOf(p.args[0]);
                            logOnce("persist:" + key,
                                    "SoLoader." + key + "(\"" + (v.length() > 90 ? v.substring(0, 90) + "..." : v)
                                            + "\") skipped (hot-update disabled)");
                            p.setResult(null);
                        }
                    });
                    installed++;
                }
            } catch (Throwable t) {
                XposedEntry.log("[FEKIT-GUARD] hook SoLoader." + name + " fail: " + t);
            }
        }
        logOnce("installed", "SoLoader guard installed: " + installed);
    }
}