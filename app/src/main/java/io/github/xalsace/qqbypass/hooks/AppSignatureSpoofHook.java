package io.github.xalsace.qqbypass.hooks;

import android.util.Base64;

import java.io.ByteArrayInputStream;
import java.lang.reflect.Method;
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
    private static volatile ClassLoader hostClassLoader;
    private static volatile boolean installed = false;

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

    private static void applyToPackageInfo(Object result) {
        try {
            if (!(result instanceof android.content.pm.PackageInfo)) return;
            android.content.pm.PackageInfo pi = (android.content.pm.PackageInfo) result;
            pi.signatures = officialSigs;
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
                if (!"getPackageInfo".equals(name)
                        && !"getPackageInfoAsUser".equals(name)
                        && !"getPackageInfoVersioned".equals(name)) continue;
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
                            applyToPackageInfo(param.getResult());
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
