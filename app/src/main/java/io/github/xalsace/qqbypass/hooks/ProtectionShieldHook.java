package io.github.xalsace.qqbypass.hooks;

import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.Enumeration;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

import io.github.xalsace.qqbypass.XposedEntry;
import io.github.xalsace.qqbypass.config.HookConfig;

/**
 * 1.0.35: protection that used to live in WeChatTablet/fuwh's QQSecurityShield,
 * now hosted inside QEB so the tablet/fuwh module can stay a pure UI/compat module.
 *
 * Covers:
 *  - hidden package list (integrated modules + old wxtablet extra list + root/hook managers)
 *  - QSec report channel blocks (QSecChannelImpl / QSecRptControllerImpl / QSec.doReport)
 *  - BufferedReader.readLine /proc stream filter (TracerPid + hook/module markers)
 *  - SystemProperties debug/emulator overrides
 *  - Settings.Global adb/developer flags forced off
 *
 * PackageManager hiding itself is implemented in DynamicRootDetectionHook
 * (hookPackageManager) which calls isHiddenPackage() from this class.
 */
public final class ProtectionShieldHook {

    private static final String TAG = "[shield]";

    private static final Set<String> BUILTIN_HIDDEN = new HashSet<>(Arrays.asList(
            // Integrated LSPatch modules (current + old + refactored tablet/fuwh)
            "top.hookvip.fuwh",
            "top.hookvip.wxtablet",
            "top.hookvip.wxtablet.qq",
            "top.hookvip.wxtablet.combined",
            "top.hookvip.pro",
            "me.yxp.qfun",
            "top.qwish.xposed",
            "io.github.xalsace.qqbypass",
            "me.teble.xposed.autodaily",
            // Root / hook managers
            "me.weishu.kernelsu",
            "com.topjohnwu.magisk",
            "me.bmax.apatch",
            "eu.chainfire.supersu",
            "com.koushikdutta.superuser",
            "com.noshufou.android.su",
            "com.thirdparty.superuser",
            "com.yellowes.su",
            "com.kingroot.kinguser",
            "com.kingo.root",
            "org.lsposed.manager",
            "org.lsposed.lspatch",
            "de.robv.android.xposed.installer",
            "org.meowcat.edxposed.manager",
            "com.solohsu.android.edxposed",
            "io.github.xiaotong6666.fusehide",
            "bin.mt.plus",
            "com.termux"
    ));

    private static final String[] HIDDEN_PREFIXES = {
            "top.hookvip.",
            "io.github.qauxv",
            "org.lsposed.",
            "me.weishu.",
            "com.topjohnwu.",
            "com.solohsu.",
            "org.meowcat.",
            "io.github.xalsace.",
            "me.yxp.qfun",
            "top.qwish.",
            "me.teble."
    };

    // Former WeChatTablet extra_hidden_packages list, embedded as defaults so
    // protection survives even when wxtablet_conf.xml is gone after the refactor.
    private static final String[] DEFAULT_EXTRA = {
            "own.moderpach.extinguish", "cn.mhook.mhook", "me.hooknext", "me.neko.lotus",
            "com.chekayo.xhssavefix", "fansirsqi.xposed.sesame", "com.leo.xposed.xradiant",
            "io.github.lazyimmortal.sesame", "com.example.dyhelper", "com.yuexin.panel",
            "com.htetz.srpatchx", "fun.fpa", "cc.aoeiuv020.hookfanqie", "me.fycz.fqweb",
            "cn.android.x", "just.trust.me", "com.network.proxy", "wx.repair.tool",
            "com.fkzhang.wechatxposed", "me.hd.wauxv", "have.fun", "lin.xposed",
            "icu.nullptr.twifucker", "top.bienvenido.saas.i18n", "moe.shizuku.privileged.api",
            "com.itos.dpm", "com.rosan.dhizuku", "com.absinthe.anywhere_",
            "ma.DeviceOptimizeHelper", "com.rosan.accounts"
    };

    private static final Set<String> EXTRA_HIDDEN = ConcurrentHashMap.newKeySet();
    private static volatile boolean extraLoaded = false;

    // 1.0.37: modules embedded into the LSPatch-patched host APK
    // (assets/lspatch/modules/<package>.apk), auto-discovered from sourceDir.
    private static final Set<String> AUTO_HIDDEN = ConcurrentHashMap.newKeySet();
    private static final Pattern PKG_NAME_PATTERN =
            Pattern.compile("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+");
    // 1.0.37: master switch for "hide module / hidden packages" (default ON).
    // When OFF, only package hiding is bypassed; report/stream/property/settings
    // shields in this class keep working.
    private static volatile boolean hidePackagesActive = true;

    private static final AtomicInteger HIDDEN_PKG_LOGS = new AtomicInteger();
    private static final AtomicInteger BLOCKED_REPORT_LOGS = new AtomicInteger();
    private static final AtomicInteger FILTERED_LINE_LOGS = new AtomicInteger();
    private static final AtomicInteger PROPERTY_LOGS = new AtomicInteger();
    private static final AtomicInteger SETTINGS_LOGS = new AtomicInteger();

    private static final Pattern WXTABLET_EXTRA_PATTERN = Pattern.compile(
            "<string\\s+name=\"extra_hidden_packages\">(.*?)</string>",
            Pattern.DOTALL);

    private static final String[] LINE_MARKERS = {
            "lsposed", "lspd", "zygisk", "riru", "frida", "substrate",
            "xposedbridge", "libsandhook", "yukihook", "top.hookvip",
            "org.lsposed", "lspatch", "lsplant", "bytehook", "native-bypass",
            "qfun", "qwish", "xalsace", "qqbypass", "wxtablet", "fuwh",
            "autodaily", "dexkit"
    };

    // 1.0.36: our own log lines (session.log / sub_*.log / logcat tags) contain
    // the same markers, so the readLine filter was swallowing them ("filter
    // stream line <...lspatch...>"). Lines carrying one of these tags are
    // skipped so diagnostics stay intact.
    private static final String[] OWN_LOG_MARKERS = {
            "[diag]", "[ndiag]", "[fekit", "[qq950]", "[shield]", "[hook]",
            "[proc]", "[java]", "[coordinator]", "[日志节流]", "[lib]",
            "===== qeb", "=== qq enhanced", "qqsettingentry:"
    };

    private static boolean isOwnLogLine(String lower) {
        for (String tag : OWN_LOG_MARKERS) {
            if (lower.contains(tag)) return true;
        }
        return false;
    }

    private ProtectionShieldHook() {}

    public static void hook(XC_LoadPackage.LoadPackageParam lpparam) {
        // 1.0.37: read the hidden-package switch before anything installs hooks.
        hidePackagesActive = HookConfig.readHidePackagesFromHost(lpparam);
        extraLoaded = false;
        EXTRA_HIDDEN.clear();
        AUTO_HIDDEN.clear();
        for (String pkg : DEFAULT_EXTRA) EXTRA_HIDDEN.add(pkg);
        loadExtraHiddenPackages(lpparam);
        discoverLspatchEmbeddedModules(lpparam);
        XposedEntry.log("[shield] hidden packages: builtin=" + BUILTIN_HIDDEN.size()
                + " extra=" + EXTRA_HIDDEN.size()
                + " autoLspatch=" + AUTO_HIDDEN.size()
                + " switch=" + (hidePackagesActive ? "ON" : "OFF")
                + " (extra: " + summarize(EXTRA_HIDDEN) + ")");
        if (!hidePackagesActive) {
            XposedEntry.log("[shield] hidden-package switch OFF: module/extra package hiding + PackageManager query interception disabled; report/stream/property/settings shields stay ON");
        }

        try {
            installReportShield(lpparam);
        } catch (Throwable t) {
            XposedEntry.log("[shield] report shield error: " + t);
        }
        try {
            installStreamShield();
        } catch (Throwable t) {
            XposedEntry.log("[shield] stream shield error: " + t);
        }
        try {
            installPropertyShield();
        } catch (Throwable t) {
            XposedEntry.log("[shield] property shield error: " + t);
        }
        try {
            installSettingsDebugShield();
        } catch (Throwable t) {
            XposedEntry.log("[shield] settings shield error: " + t);
        }
    }

    private static String summarize(Set<String> set) {
        StringBuilder sb = new StringBuilder();
        int n = 0;
        for (String s : set) {
            if (n++ >= 8) {
                sb.append(", ...");
                break;
            }
            if (sb.length() > 0) sb.append(", ");
            sb.append(s);
        }
        return sb.toString();
    }

    // ==================== 1.0.37: LSPatch embedded module discovery ====================

    /**
     * LSPatch local-mode repacks the host and embeds modules at
     * assets/lspatch/modules/<module-package>.apk. Reading them from our own
     * sourceDir gives the exact module list for this patched QQ build, so it
     * follows every RePatch without code changes.
     */
    private static void discoverLspatchEmbeddedModules(XC_LoadPackage.LoadPackageParam lpparam) {
        String apk = null;
        try {
            if (lpparam != null && lpparam.appInfo != null) apk = lpparam.appInfo.sourceDir;
        } catch (Throwable ignored) {}
        if (apk == null || apk.isEmpty()) {
            XposedEntry.log("[shield] lspatch embedded module discovery skipped: sourceDir unavailable");
            return;
        }
        ZipFile zf = null;
        try {
            zf = new ZipFile(apk);
            Enumeration<? extends ZipEntry> entries = zf.entries();
            while (entries.hasMoreElements()) {
                String name = entries.nextElement().getName();
                if (name.startsWith("assets/lspatch/modules/") && name.endsWith(".apk")) {
                    String pkg = name.substring("assets/lspatch/modules/".length(),
                            name.length() - 4);
                    if (pkg.indexOf('/') >= 0) continue;
                    if (PKG_NAME_PATTERN.matcher(pkg).matches()) {
                        AUTO_HIDDEN.add(pkg);
                    }
                }
            }
        } catch (Throwable t) {
            XposedEntry.log("[shield] lspatch embedded module discovery failed: " + t);
        } finally {
            if (zf != null) {
                try { zf.close(); } catch (Throwable ignored) {}
            }
        }
        if (AUTO_HIDDEN.isEmpty()) {
            XposedEntry.log("[shield] lspatch embedded modules: none in assets/lspatch/modules (not an LSPatch package or layout changed); hardcoded/extra list still applies");
        } else {
            XposedEntry.log("[shield] lspatch embedded modules auto-hidden (" + AUTO_HIDDEN.size()
                    + "): " + summarize(AUTO_HIDDEN));
        }
    }

    public static boolean isHidePackagesActive() {
        return hidePackagesActive;
    }

    public static int getAutoHiddenModulesCount() {
        return AUTO_HIDDEN.size();
    }

    public static String getAutoHiddenModulesSummary() {
        return summarize(AUTO_HIDDEN);
    }

    // ==================== Extra hidden packages ====================

    private static void loadExtraHiddenPackages(XC_LoadPackage.LoadPackageParam lpparam) {
        if (extraLoaded) return;
        extraLoaded = true;
        String dataDir = null;
        try {
            if (lpparam != null && lpparam.appInfo != null) dataDir = lpparam.appInfo.dataDir;
        } catch (Throwable ignored) {}
        if (dataDir == null) dataDir = "/data/data/com.tencent.mobileqq";
        File data = new File(dataDir);

        // 1) wxtablet_conf.xml (old WeChatTablet settings, read-only compat)
        File wxtabletConf = new File(new File(data, "shared_prefs"), "wxtablet_conf.xml");
        String xml = readFileText(wxtabletConf);
        if (!xml.isEmpty()) {
            Matcher m = WXTABLET_EXTRA_PATTERN.matcher(xml);
            if (m.find()) {
                addPackageTokens(unescapeXml(m.group(1)));
                XposedEntry.log("[shield] loaded extra_hidden_packages from wxtablet_conf.xml");
            }
        }

        // 2) Optional standalone list: files/qeb_hidden_packages.txt
        File extraFile = new File(new File(data, "files"), "qeb_hidden_packages.txt");
        String txt = readFileText(extraFile);
        if (!txt.isEmpty()) {
            addPackageTokens(txt);
            XposedEntry.log("[shield] loaded extra hidden package list from qeb_hidden_packages.txt");
        }
    }

    private static void addPackageTokens(String raw) {
        if (raw == null) return;
        for (String token : raw.split("[,;\\s]+")) {
            String p = token.trim();
            if (p.isEmpty() || p.startsWith("#")) continue;
            if (p.length() > 120) p = p.substring(0, 120);
            if (EXTRA_HIDDEN.size() < 300) EXTRA_HIDDEN.add(p);
        }
    }

    private static String unescapeXml(String s) {
        if (s == null) return "";
        return s.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
                .replace("&quot;", "\"").replace("&apos;", "'");
    }

    private static String readFileText(File file) {
        if (file == null || !file.isFile()) return "";
        BufferedReader reader = null;
        try {
            if (file.length() > 256 * 1024L) return "";
            reader = new BufferedReader(new InputStreamReader(
                    new FileInputStream(file), StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                sb.append(line).append('\n');
            }
            return sb.toString();
        } catch (Throwable t) {
            return "";
        } finally {
            if (reader != null) {
                try { reader.close(); } catch (Throwable ignored) {}
            }
        }
    }

    // ==================== Hidden package predicate ====================

    private static volatile boolean evaluatedOnce = false;

    /**
     * True for packages that must be invisible to QQ's package queries:
     * integrated modules (QFun/QWish/QEB/fuwh/wxtablet/XAutoDaily), the old
     * wxtablet extra list, root/hook managers, plus prefix matches.
     */
    public static boolean isHiddenPackage(String pkg) {
        if (!hidePackagesActive) return false;
        if (pkg == null || pkg.isEmpty()) return false;
        if (!evaluatedOnce) evaluatedOnce = true;
        String name = pkg.trim();
        if (BUILTIN_HIDDEN.contains(name)) return true;
        if (EXTRA_HIDDEN.contains(name)) return true;
        if (AUTO_HIDDEN.contains(name)) return true;
        String lower = name.toLowerCase(Locale.ROOT);
        for (String prefix : HIDDEN_PREFIXES) {
            if (lower.startsWith(prefix)) return true;
        }
        return false;
    }

    public static void logHiddenPackageQuery(String method, String pkg) {
        int n = HIDDEN_PKG_LOGS.incrementAndGet();
        if (n <= 60) {
            XposedEntry.log("[shield] hide package query " + method + "(" + pkg + ") #" + n);
        }
    }

    public static void logFilteredPackages(String method, int removed) {
        int n = HIDDEN_PKG_LOGS.incrementAndGet();
        if (n <= 60) {
            XposedEntry.log("[shield] filter " + method + " removed " + removed + " entries #" + n);
        }
    }

    // ==================== QSec report blocks ====================

    private static void installReportShield(XC_LoadPackage.LoadPackageParam lpparam) {
        if (!HookConfig.ENABLE_NETWORK_INTERCEPT) {
            XposedEntry.log("[shield] network intercept off, skip QSec report blocks");
            return;
        }
        ClassLoader cl = HookConfig.getClassLoader();

        // QSecChannelImpl.feEnvReport: front-end environment report
        Class<?> qsecChannel = XposedHelpers.findClassIfExists(
                "com.tencent.mobileqq.dt.api.impl.QSecChannelImpl", cl);
        if (qsecChannel != null) {
            int n = hookBeforeDefault(qsecChannel, new String[]{"feEnvReport"}, "QSecChannelImpl");
            XposedEntry.log("[shield] QSecChannelImpl.feEnvReport hooked=" + n);
        } else {
            XposedEntry.log("[shield] QSecChannelImpl not found");
        }

        // QSecRptControllerImpl: verified on QQ 9.3.50 dex — this class is a stub
        // with 0 declared methods (only <clinit>; superclass com.tencent.qqprotect.common.c
        // is empty too). So "hooked=0" is expected, not a missed hook; the live
        // report paths in 9.3.50 are QSecChannelImpl.feEnvReport + QSec.doReport/reportLog.
        Class<?> qsecRpt = XposedHelpers.findClassIfExists(
                "com.tencent.qqprotect.common.QSecRptControllerImpl", cl);
        if (qsecRpt != null) {
            int n = hookBeforeDefault(qsecRpt,
                    new String[]{"sendMessage", "report", "send", "b", "a"}, "QSecRptControllerImpl");
            int declared = 0;
            try { declared = qsecRpt.getDeclaredMethods().length; } catch (Throwable ignored) {}
            XposedEntry.log("[shield] QSecRptControllerImpl hooked=" + n
                    + " declared=" + declared
                    + (declared == 0 ? " (stub class in 9.3.50, expected)" : ""));
        } else {
            XposedEntry.log("[shield] QSecRptControllerImpl not found");
        }

        // QSec facade: doReport/reportLog are the "send local detection result" entries
        Class<?> qsec = XposedHelpers.findClassIfExists(
                "com.tencent.mobileqq.qsec.qsecurity.QSec", cl);
        if (qsec != null) {
            int n = hookBeforeDefault(qsec, new String[]{"doReport", "reportLog"}, "QSec");
            XposedEntry.log("[shield] QSec.doReport/reportLog hooked=" + n);
        } else {
            XposedEntry.log("[shield] QSec not found");
        }
    }

    private static int hookBeforeDefault(Class<?> clazz, String[] names, String tag) {
        Set<String> nameSet = new HashSet<>(Arrays.asList(names));
        int hooked = 0;
        for (final Method m : clazz.getDeclaredMethods()) {
            if (!nameSet.contains(m.getName())) continue;
            try {
                m.setAccessible(true);
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        Object def = defaultResult(m.getReturnType());
                        if (def == NO_RESULT) return;
                        param.setResult(def);
                        int n = BLOCKED_REPORT_LOGS.incrementAndGet();
                        if (n <= 60) {
                            XposedEntry.log("[shield] drop report " + tag + "." + m.getName()
                                    + "() #" + n + " args=" + describeArgs(param.args));
                        }
                    }
                });
                hooked++;
            } catch (Throwable t) {
                XposedEntry.log("[shield] hook " + tag + "." + m.getName() + " failed: " + t);
            }
        }
        return hooked;
    }

    private static final Object NO_RESULT = new Object();

    private static Object defaultResult(Class<?> rt) {
        if (rt == void.class) return null;
        if (rt == boolean.class) return false;
        if (rt == int.class) return 0;
        if (rt == long.class) return 0L;
        if (rt == short.class) return (short) 0;
        if (rt == byte.class) return (byte) 0;
        if (rt == float.class) return 0f;
        if (rt == double.class) return 0d;
        if (rt == char.class) return (char) 0;
        // Object return: null is what old QQSecurityShield returned (login still worked).
        return null;
    }

    private static String describeArgs(Object[] args) {
        if (args == null) return "[]";
        StringBuilder sb = new StringBuilder("[");
        int max = Math.min(args.length, 3);
        for (int i = 0; i < max; i++) {
            if (i > 0) sb.append(", ");
            Object a = args[i];
            String s = a == null ? "null" : String.valueOf(a);
            s = s.replace('\n', ' ').replace('\r', ' ');
            if (s.length() > 60) s = s.substring(0, 60) + "...";
            sb.append(s);
        }
        if (args.length > max) sb.append(", ...");
        return sb.append(']').toString();
    }

    // ==================== /proc text stream filter ====================

    private static void installStreamShield() {
        try {
            Method readLine = BufferedReader.class.getDeclaredMethod("readLine");
            XposedBridge.hookMethod(readLine, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                    Object r = param.getResult();
                    if (!(r instanceof String)) return;
                    String line = (String) r;
                    if (line.isEmpty()) return;
                    String lower = line.toLowerCase(Locale.ROOT);
                    if (lower.contains("tracerpid")) {
                        param.setResult("TracerPid:\t0");
                        return;
                    }
                    if (isOwnLogLine(lower)) return;
                    for (String marker : LINE_MARKERS) {
                        if (lower.contains(marker)) {
                            param.setResult("#");
                            int n = FILTERED_LINE_LOGS.incrementAndGet();
                            if (n <= 40) {
                                String preview = line.length() > 120 ? line.substring(0, 120) : line;
                                XposedEntry.log("[shield] filter stream line <" + preview + "> #" + n);
                            }
                            return;
                        }
                    }
                }
            });
            XposedEntry.log("[shield] BufferedReader.readLine filter installed");
        } catch (Throwable t) {
            XposedEntry.log("[shield] stream shield failed: " + t);
        }
    }

    // ==================== SystemProperties / Settings ====================

    private static final String[][] PROP_OVERRIDES = {
            // Keep serial/wlane identity keys untouched: fingerprint spoof owns them.
            {"ro.debuggable", "0"},
            {"ro.secure", "1"},
            {"ro.adb.secure", "1"},
            {"ro.kernel.qemu", "0"},
            {"ro.build.type", "user"},
            {"ro.build.tags", "release-keys"},
            {"service.adb.root", "0"},
            {"persist.sys.usb.config", "mtp"},
            {"init.svc.adbd", "stopped"},
            {"ro.boot.verifiedbootstate", "green"},
            {"ro.boot.flash.locked", "1"},
            {"ro.boot.veritymode", "enforcing"},
            {"sys.oem_unlock_allowed", "0"},
            {"ro.oem_unlock_supported", "0"},
            {"ro.build.selinux", "1"}
    };

    private static String lookupPropOverride(String key) {
        if (key == null) return null;
        for (String[] kv : PROP_OVERRIDES) {
            if (kv[0].equals(key)) return kv[1];
        }
        return null;
    }

    private static void installPropertyShield() {
        Class<?> sp = null;
        try {
            sp = XposedHelpers.findClassIfExists("android.os.SystemProperties",
                    HookConfig.getClassLoader());
        } catch (Throwable ignored) {}
        if (sp == null) {
            try {
                sp = XposedHelpers.findClassIfExists("android.os.SystemProperties", null);
            } catch (Throwable ignored) {}
        }
        if (sp == null) {
            XposedEntry.log("[shield] SystemProperties not reachable");
            return;
        }
        int hooked = 0;
        for (final Method m : sp.getDeclaredMethods()) {
            String name = m.getName();
            Class<?>[] pts = m.getParameterTypes();
            if ("get".equals(name)) {
                if (pts.length != 1 && pts.length != 2) continue;
                if (pts[0] != String.class) continue;
            } else if ("getBoolean".equals(name) || "getInt".equals(name) || "getLong".equals(name)) {
                if (pts.length < 1 || pts[0] != String.class) continue;
            } else {
                continue;
            }
            try {
                m.setAccessible(true);
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        if (param.args == null || param.args.length == 0) return;
                        if (!(param.args[0] instanceof String)) return;
                        String forced = lookupPropOverride((String) param.args[0]);
                        if (forced == null) return;
                        Class<?> rt = m.getReturnType();
                        Object target;
                        if (rt == boolean.class) target = "1".equals(forced) || "true".equalsIgnoreCase(forced);
                        else if (rt == int.class) {
                            try { target = Integer.parseInt(forced); } catch (Throwable t) { return; }
                        } else if (rt == long.class) {
                            try { target = Long.parseLong(forced); } catch (Throwable t) { return; }
                        } else target = forced;
                        if (!String.valueOf(target).equals(String.valueOf(param.getResult()))) {
                            param.setResult(target);
                            int n = PROPERTY_LOGS.incrementAndGet();
                            if (n <= 40) {
                                XposedEntry.log("[shield] SystemProperties." + m.getName()
                                        + "(" + param.args[0] + ") -> " + target + " #" + n);
                            }
                        }
                    }
                });
                hooked++;
            } catch (Throwable ignored) {}
        }
        XposedEntry.log("[shield] SystemProperties debug/emulator overrides hooked=" + hooked);
    }

    private static void installSettingsDebugShield() {
        Class<?> global = XposedHelpers.findClassIfExists(
                "android.provider.Settings$Global", HookConfig.getClassLoader());
        if (global == null) {
            XposedEntry.log("[shield] Settings.Global not found");
            return;
        }
        int hooked = 0;
        for (final Method m : global.getDeclaredMethods()) {
            String name = m.getName();
            if (!"getInt".equals(name) && !"getString".equals(name)) continue;
            Class<?>[] pts = m.getParameterTypes();
            if (pts.length < 2 || pts[1] != String.class) continue;
            try {
                m.setAccessible(true);
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        Object keyObj = param.args[1];
                        if (!(keyObj instanceof String)) return;
                        String key = (String) keyObj;
                        if (!"adb_enabled".equals(key)
                                && !"development_settings_enabled".equals(key)) {
                            return;
                        }
                        Object result = param.getResult();
                        boolean isString = m.getReturnType() == String.class;
                        boolean alreadyOff = isString ? "0".equals(result)
                                : (result instanceof Number && ((Number) result).intValue() == 0);
                        if (alreadyOff) return;
                        param.setResult(isString ? "0" : 0);
                        int n = SETTINGS_LOGS.incrementAndGet();
                        if (n <= 20) {
                            XposedEntry.log("[shield] Settings.Global." + key + " -> "
                                    + (isString ? "0" : "0") + " #" + n);
                        }
                    }
                });
                hooked++;
            } catch (Throwable ignored) {}
        }
        XposedEntry.log("[shield] Settings.Global debug flags hooked=" + hooked);
    }
}
