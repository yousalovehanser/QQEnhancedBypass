package io.github.xalsace.qqbypass.hooks;

import android.content.pm.ApplicationInfo;
import android.content.pm.PackageItemInfo;
import android.content.pm.PackageInfo;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.os.Bundle;
import android.util.Base64;

import java.io.ByteArrayInputStream;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

import io.github.xalsace.qqbypass.XposedEntry;

/**
 * 1.0.57: LSPatch repackaging hardening - signature spoof.
 *
 * QQ 9.3.50's original signing certificate (CN=QQ / Tencent, SHA-256
 * ea6e97ad6c34f7039a9c6daba732c97d0e098e83ede2b4d52c76eb0184ac7a38)
 * is returned by PackageManager / SigningInfo for the host package instead of
 * the LSPatch test signature. Native signature checks are separately patched
 * in hook_deep_native (libmsfbootV2 / libMSFKernel).
 */
public final class AppSignatureSpoofHook {
    private static final String OFFICIAL_CERT_B64 =
            "MIICUzCCAbygAwIBAgIES7sDYTANBgkqhkiG9w0BAQUFADBtMQ4wDAYDVQQGEwVDaGluYTEPMA0GA1UECAwG5YyX5LqsMQ8wDQYDVQQHDAbljJfkuqwxDzANBgNVBAoMBuiFvuiurzEbMBkGA1UECwwS5peg57q/5Lia5Yqh57O757ufMQswCQYDVQQDEwJRUTAgFw0xMDA0MDYwOTQ4MTdaGA8yMjg0MDEyMDA5NDgxN1owbTEOMAwGA1UEBhMFQ2hpbmExDzANBgNVBAgMBuWMl+S6rDEPMA0GA1UEBwwG5YyX5LqsMQ8wDQYDVQQKDAbohb7orq8xGzAZBgNVBAsMEuaXoOe6v+S4muWKoeezu+e7nzELMAkGA1UEAxMCUVEwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBAKFel1Yhb2lMWRXgtSkJUlQ2fE5k+u/weuE0iNlGYVpY3cMaQV9xfQGe3G0wuWA9Pip7PeCrfgz1Lf7jk3O8Ry+plwJ9eY1Z+B1SWmns8Vbohf0eJ5CSQ4ayIwzJDjt63JVgPdz0xAvccvItsPIWqZw3HTv4nLpleMYGmeig1TaVAgMBAAEwDQYJKoZIhvcNAQEFBQADgYEAlKm4DoBpFkXdQtZhF3WoVfcbzU13y2Co4pQEA1peALIbzF1KViSCEmvZG2sOUHCTd86574wu/RLMixav2aFZ81C7JwsUIE/wZdhDgycgcC4otBSR+8OiBfXy9CUm1n8XYU2Kl03mSHsshm7+3jtOSaD5FrqjwTNv0u4bFillIEk=";

    private static volatile android.content.pm.Signature[] officialSigs;
    private static volatile String hostPackage = "com.tencent.mobileqq";
    private static final String OFFICIAL_APP_CLASS = "com.tencent.common.app.QFixApplicationImplProxy";
    private static volatile ClassLoader hostClassLoader;
    private static volatile boolean installed = false;
    private static final java.util.concurrent.atomic.AtomicBoolean LOGGED_APPINFO = new java.util.concurrent.atomic.AtomicBoolean();

    private AppSignatureSpoofHook() {}

    public static void install(XC_LoadPackage.LoadPackageParam lpparam) {
        if (installed) return;
        installed = true;
        try {
            if (lpparam != null) {
                if (lpparam.packageName != null && !lpparam.packageName.isEmpty()) {
                    hostPackage = lpparam.packageName;
                }
                hostClassLoader = lpparam.classLoader;
            }
        } catch (Throwable ignored) {}
        try {
            byte[] der = Base64.decode(OFFICIAL_CERT_B64, Base64.DEFAULT);
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            Certificate cert = cf.generateCertificate(new ByteArrayInputStream(der));
            officialSigs = new android.content.pm.Signature[]{
                    new android.content.pm.Signature(cert.getEncoded())
            };
        } catch (Throwable t) {
            XposedEntry.log("[sigspoof] init official cert failed: " + t);
            return;
        }
        int pmHooks = 0;
        pmHooks += hookPackageManager("android.app.ApplicationPackageManager");
        pmHooks += hookPackageManager("android.content.pm.PackageManager");
        int siHooks = hookSigningInfo();
        XposedEntry.log("[sigspoof] installed pmHooks=" + pmHooks
                + " signingInfoHooks=" + siHooks + " host=" + hostPackage
                + " certSha256=ea6e97ad...");
    }

    private static boolean isHost(String pkg) {
        return pkg != null && pkg.equals(hostPackage);
    }

    private static boolean isLspatchName(String name) {
        if (name == null) return false;
        String lower = name.toLowerCase(java.util.Locale.ROOT);
        return lower.contains("lspatch") || lower.contains("lsposed") || lower.contains("org.lspatch");
    }

    private static void sanitizeMetaData(ApplicationInfo ai) {
        if (ai == null) return;
        try {
            if (ai.className != null && isLspatchName(ai.className)) {
                if (LOGGED_APPINFO.compareAndSet(false, true)) {
                    XposedEntry.log("[sigspoof] sanitized ApplicationInfo.className: " + ai.className + " -> " + OFFICIAL_APP_CLASS);
                }
                ai.className = OFFICIAL_APP_CLASS;
            }
            Bundle md = ai.metaData;
            if (md != null) {
                java.util.ArrayList<String> keys = new java.util.ArrayList<>(md.keySet());
                for (String k : keys) {
                    if (isLspatchName(k)) {
                        try { md.remove(k); } catch (Throwable ignored) {}
                    }
                }
            }
        } catch (Throwable t) {
            XposedEntry.log("[sigspoof] sanitize ApplicationInfo failed: " + t);
        }
    }

    @SuppressWarnings("unchecked")
    private static <T extends PackageItemInfo> T[] filterComponents(T[] arr) {
        if (arr == null || arr.length == 0) return arr;
        try {
            java.util.ArrayList<T> kept = new java.util.ArrayList<>(arr.length);
            boolean changed = false;
            for (T c : arr) {
                if (c == null) continue;
                String n = c.getClass().getName();
                if (isLspatchName(n)) { changed = true; continue; }
                if (c.name != null && isLspatchName(c.name)) { changed = true; continue; }
                kept.add(c);
            }
            if (!changed) return arr;
            T[] out = (T[]) java.lang.reflect.Array.newInstance(
                    arr.getClass().getComponentType(), kept.size());
            return kept.toArray(out);
        } catch (Throwable t) {
            XposedEntry.log("[sigspoof] filter components failed: " + t);
            return arr;
        }
    }

    @SuppressWarnings("unchecked")
    private static void applyToApplicationInfo(Object result) {
        if (!(result instanceof ApplicationInfo)) return;
        sanitizeMetaData((ApplicationInfo) result);
    }

    @SuppressWarnings("unchecked")
    private static void applyToPackageInfo(Object result) {
        try {
            if (!(result instanceof PackageInfo)) return;
            PackageInfo pi = (PackageInfo) result;
            pi.signatures = officialSigs;
            sanitizeMetaData(pi.applicationInfo);
            if (pi.activities != null) pi.activities = filterComponents(pi.activities);
            if (pi.services != null) pi.services = filterComponents(pi.services);
            if (pi.receivers != null) pi.receivers = filterComponents(pi.receivers);
            if (pi.providers != null) pi.providers = filterComponents(pi.providers);
            if (pi.instrumentation != null) pi.instrumentation = filterComponents(pi.instrumentation);
        } catch (Throwable t) {
            XposedEntry.log("[sigspoof] apply PackageInfo failed: " + t);
        }
    }

    private static int hookPackageManager(String clsName) {
        int hooked = 0;
        try {
            Class<?> clazz = XposedHelpers.findClassIfExists(clsName, hostClassLoader);
            if (clazz == null) return 0;
            for (final Method m : clazz.getDeclaredMethods()) {
                String name = m.getName();
                boolean isPkg = "getPackageInfo".equals(name)
                        || "getPackageInfoAsUser".equals(name)
                        || "getPackageInfoVersioned".equals(name);
                boolean isApp = "getApplicationInfo".equals(name)
                        || "getApplicationInfoAsUser".equals(name);
                if (!isPkg && !isApp) continue;
                if (Modifier.isAbstract(m.getModifiers())) continue;
                Class<?>[] pts = m.getParameterTypes();
                if (pts.length < 1 || pts[0] != String.class) continue;
                try {
                    m.setAccessible(true);
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                            if (param.getResult() == null) return;
                            String pkg = (param.args != null && param.args.length > 0
                                    && param.args[0] instanceof String) ? (String) param.args[0] : null;
                            if (!isHost(pkg)) return;
                            if (param.getResult() instanceof ApplicationInfo) {
                                applyToApplicationInfo(param.getResult());
                            } else {
                                applyToPackageInfo(param.getResult());
                            }
                        }
                    });
                    hooked++;
                } catch (Throwable t) {
                    XposedEntry.log("[sigspoof] hook " + clsName + "." + name + " failed: " + t);
                }
            }
        } catch (Throwable t) {
            XposedEntry.log("[sigspoof] hook " + clsName + " failed: " + t);
        }
        return hooked;
    }

    private static int hookSigningInfo() {
        int hooked = 0;
        try {
            Class<?> clazz = XposedHelpers.findClassIfExists(
                    "android.content.pm.SigningInfo", hostClassLoader);
            if (clazz == null) return 0;
            for (final Method m : clazz.getDeclaredMethods()) {
                String name = m.getName();
                Class<?> rt = m.getReturnType();
                if (("getApkContentsSigners".equals(name) || "getSigningCertificateHistory".equals(name))
                        && rt == android.content.pm.Signature[].class) {
                    try {
                        m.setAccessible(true);
                        XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                                param.setResult(officialSigs.clone());
                            }
                        });
                        hooked++;
                    } catch (Throwable t) {
                        XposedEntry.log("[sigspoof] hook SigningInfo." + name + " failed: " + t);
                    }
                } else if (("hasMultipleSigners".equals(name) || "hasPastSigningCertificates".equals(name))
                        && rt == boolean.class) {
                    try {
                        m.setAccessible(true);
                        XposedBridge.hookMethod(m, new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                                param.setResult(false);
                            }
                        });
                        hooked++;
                    } catch (Throwable t) {
                        XposedEntry.log("[sigspoof] hook SigningInfo." + name + " failed: " + t);
                    }
                }
            }
        } catch (Throwable t) {
            XposedEntry.log("[sigspoof] hook SigningInfo failed: " + t);
        }
        return hooked;
    }

}
