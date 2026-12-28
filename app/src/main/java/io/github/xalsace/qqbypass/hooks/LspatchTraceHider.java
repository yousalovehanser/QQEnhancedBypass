package io.github.xalsace.qqbypass.hooks;

import java.io.File;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

import io.github.xalsace.qqbypass.XposedEntry;

/**
 * 1.0.39 phase 1: hide LSPatch injection traces visible from the Java file API.
 *
 * Hides from QQ callers (but NOT from QEB / LSPatch framework callers):
 *  - host files/qeb_* (QEB config files + qeb_logs/ directory and logs)
 *  - host cache/lspatch and cache/vector (extracted module APKs)
 *  - host cache/qeb_probe_* (temporary probe APKs)
 *  - AssetManager.list() entries "lspatch" / "vector" in the host APK assets
 *
 * 1.0.42 phase 2: additionally hide in-memory Xposed/LSPatch/JEB traces from QQ:
 *  - Throwable.getStackTrace() / Thread.getStackTrace() / Thread.getAllStackTraces()
 *  (1.0.42b: ClassLoader.loadClass()/Class.forName() interception disabled to avoid startup crashes)
 *  - ClassLoader.getResource()/getResourceAsStream() probes for framework resources
 *  - ClassLoader.toString() sanitization
 * Trusted callers (QEB / LSPatch / Xposed framework itself) are never filtered.
 * Native /proc enumeration is handled by the native bypass layer.
 */
public final class LspatchTraceHider {

    private static volatile List<String> hostBases = new ArrayList<>();
    private static volatile boolean installed = false;
    private static final AtomicInteger HIDDEN_LOGS = new AtomicInteger();
    private static final AtomicInteger LIST_LOGS = new AtomicInteger();
    private static final AtomicInteger MEMORY_LOGS = new AtomicInteger();
    private static final ThreadLocal<Boolean> RAW_STACK_FOR_TRUST = new ThreadLocal<>();

    private static final String[] FRAMEWORK_CLASS_PREFIXES = {
            "de.robv.android.xposed.",
            "org.lsposed.",
            "org.lspatch.",
            "org.matrix.vector.",
            "me.weishu.",
            "io.github.xalsace.qqbypass.",
            "me.yxp.qfun.",
            "top.qwish.",
            "me.teble.xposed.",
            "top.hookvip.",
            "io.github.xalsace.qqeb."
    };

    private static final String[] SENSITIVE_RESOURCE_PREFIXES = {
            "de/robv/android/xposed/",
            "org/lsposed/",
            "org/lspatch/",
            "lspatch/",
            "assets/lspatch/",
            "org/matrix/vector/",
            "me/weishu/",
            "io/github/xalsace/qqbypass/"
    };

    private LspatchTraceHider() {}

    public static void install(XC_LoadPackage.LoadPackageParam lpparam) {
        if (installed) return;
        installed = true;
        try {
            buildBases(lpparam);
        } catch (Throwable ignored) {}
        int fileHooks = 0;
        fileHooks += hookFileBoolean("exists");
        fileHooks += hookFileBoolean("isDirectory");
        fileHooks += hookFileBoolean("isFile");
        fileHooks += hookFileBoolean("canRead");
        fileHooks += hookFileList("list");
        fileHooks += hookFileList("listFiles");
        int assetHooks = hookAssetList();
        int zipHooks = hookZipFile();
        int memoryHooks = 0;
        try {
            memoryHooks = hookMemoryTraceHiding();
        } catch (Throwable t) {
            XposedEntry.log("[shield] memory trace hider error: " + t);
        }
        XposedEntry.log("[shield] lspatch trace hider installed: fileHooks=" + fileHooks
                + " assetListHooks=" + assetHooks
                + " zipHooks=" + zipHooks
                + " memoryHooks=" + memoryHooks
                + " bases=" + hostBases.size());
    }

    private static void buildBases(XC_LoadPackage.LoadPackageParam lpparam) {
        List<String> bases = new ArrayList<>();
        String dataDir = null;
        try {
            if (lpparam != null && lpparam.appInfo != null) dataDir = lpparam.appInfo.dataDir;
        } catch (Throwable ignored) {}
        if (dataDir != null && !dataDir.isEmpty()) {
            addBase(bases, dataDir);
        }
        addBase(bases, "/data/data/com.tencent.mobileqq");
        addBase(bases, "/data/user/0/com.tencent.mobileqq");
        addBase(bases, "/data/user_de/0/com.tencent.mobileqq");
        hostBases = bases;
    }

    private static void addBase(List<String> bases, String b) {
        if (b == null) return;
        String n = normalize(b);
        if (!n.isEmpty() && !bases.contains(n)) bases.add(n);
    }

    private static String normalize(String p) {
        if (p == null) return "";
        String s = p.replace('\\', '/');
        while (s.length() > 1 && s.endsWith("/")) s = s.substring(0, s.length() - 1);
        return s;
    }

    /** Returns path relative to host data dir (starting with '/'), or null. */
    private static String hostRelative(String rawPath) {
        String p = normalize(rawPath);
        if (p.isEmpty()) return null;
        for (String base : hostBases) {
            if (p.equals(base)) return "/";
            if (p.startsWith(base + "/")) return p.substring(base.length());
        }
        return null;
    }

    private static boolean isHiddenPath(String rawPath) {
        String rel = hostRelative(rawPath);
        if (rel == null) return false;
        if (rel.startsWith("/files/qeb_")) return true;
        if (rel.startsWith("/cache/qeb_")) return true;
        if (rel.equals("/cache/lspatch") || rel.startsWith("/cache/lspatch/")) return true;
        if (rel.equals("/cache/vector") || rel.startsWith("/cache/vector/")) return true;
        return false;
    }

    private static boolean isFilesDir(String rawPath) {
        String rel = hostRelative(rawPath);
        return "/files".equals(rel);
    }

    private static boolean isCacheDir(String rawPath) {
        String rel = hostRelative(rawPath);
        return "/cache".equals(rel);
    }

    private static boolean isHiddenChildName(String name, boolean cacheDir) {
        if (name == null) return false;
        if (name.startsWith("qeb_")) return true;
        if (cacheDir && ("lspatch".equals(name) || "vector".equals(name))) return true;
        return false;
    }

    /**
     * Keep QEB's own file access and LSPatch/Xposed framework internals working;
     * only QQ's calls should see the hidden entries.
     */
    private static boolean isTrustedCaller() {
        boolean prev = Boolean.TRUE.equals(RAW_STACK_FOR_TRUST.get());
        RAW_STACK_FOR_TRUST.set(Boolean.TRUE);
        try {
            StackTraceElement[] st = Thread.currentThread().getStackTrace();
            for (StackTraceElement e : st) {
                if (e == null) continue;
                String c = e.getClassName();
                if (c == null) continue;
                if (c.startsWith("io.github.xalsace.qqbypass.hooks.LspatchTraceHider")) continue;
                if (c.startsWith("de.robv.android.xposed.XposedBridge")) continue;
                if (c.startsWith("de.robv.android.xposed.XC_MethodHook")) continue;
                if (c.startsWith("io.github.xalsace.qqbypass.")) return true;
                if (c.startsWith("org.lsposed.") || c.startsWith("me.weishu.")
                        || c.startsWith("de.robv.android.xposed.")) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        } finally {
            if (prev) RAW_STACK_FOR_TRUST.set(Boolean.TRUE);
            else RAW_STACK_FOR_TRUST.remove();
        }
        return false;
    }

    private static void logHidden(String op, String path) {
        int n = HIDDEN_LOGS.incrementAndGet();
        if (n <= 30) {
            String p = path == null ? "null" : path;
            if (p.length() > 140) p = p.substring(0, 140) + "...";
            XposedEntry.log("[shield] hid trace " + op + " " + p + " #" + n);
        }
    }

    private static void logListFiltered(String op, String path, int removed) {
        int n = LIST_LOGS.incrementAndGet();
        if (n <= 20) {
            String p = path == null ? "null" : path;
            if (p.length() > 120) p = p.substring(0, 120) + "...";
            XposedEntry.log("[shield] hid trace " + op + " filtered " + removed
                    + " entries in " + p + " #" + n);
        }
    }

    private static int hookFileBoolean(String methodName) {
        int count = 0;
        try {
            for (Method m : File.class.getDeclaredMethods()) {
                if (!methodName.equals(m.getName())) continue;
                if (m.getParameterTypes().length != 0) continue;
                if (m.getReturnType() != boolean.class) continue;
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        Object res = param.getResult();
                        if (!(res instanceof Boolean) || !((Boolean) res)) return;
                        Object self = param.thisObject;
                        if (!(self instanceof File)) return;
                        String path = ((File) self).getPath();
                        if (!isHiddenPath(path)) return;
                        if (isTrustedCaller()) return;
                        param.setResult(false);
                        logHidden("File." + methodName + "()", path);
                    }
                });
                count++;
            }
        } catch (Throwable t) {
            XposedEntry.log("[shield] trace hider hook File." + methodName + " failed: " + t);
        }
        return count;
    }

    private static int hookFileList(String methodName) {
        int count = 0;
        try {
            for (Method m : File.class.getDeclaredMethods()) {
                if (!methodName.equals(m.getName())) continue;
                Class<?> rt = m.getReturnType();
                if (rt != String[].class && rt != File[].class) continue;
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        Object res = param.getResult();
                        if (res == null) return;
                        Object self = param.thisObject;
                        if (!(self instanceof File)) return;
                        String path = ((File) self).getPath();
                        boolean hiddenSelf = isHiddenPath(path);
                        boolean filesDir = isFilesDir(path);
                        boolean cacheDir = isCacheDir(path);
                        if (!hiddenSelf && !filesDir && !cacheDir) return;
                        if (isTrustedCaller()) return;

                        if (hiddenSelf) {
                            if (res instanceof String[]) {
                                int n = ((String[]) res).length;
                                param.setResult(new String[0]);
                                if (n > 0) logListFiltered("File." + methodName + "()", path, n);
                            } else if (res instanceof File[]) {
                                int n = ((File[]) res).length;
                                param.setResult(new File[0]);
                                if (n > 0) logListFiltered("File." + methodName + "()", path, n);
                            }
                            return;
                        }

                        if (res instanceof String[]) {
                            String[] arr = (String[]) res;
                            List<String> kept = new ArrayList<>(arr.length);
                            int removed = 0;
                            for (String name : arr) {
                                if (isHiddenChildName(name, cacheDir)) {
                                    removed++;
                                } else {
                                    kept.add(name);
                                }
                            }
                            if (removed > 0) {
                                param.setResult(kept.toArray(new String[0]));
                                logListFiltered("File." + methodName + "()", path, removed);
                            }
                        } else if (res instanceof File[]) {
                            File[] arr = (File[]) res;
                            List<File> kept = new ArrayList<>(arr.length);
                            int removed = 0;
                            for (File f : arr) {
                                if (f == null) continue;
                                String name = f.getName();
                                if (isHiddenChildName(name, cacheDir)) {
                                    removed++;
                                } else {
                                    kept.add(f);
                                }
                            }
                            if (removed > 0) {
                                param.setResult(kept.toArray(new File[0]));
                                logListFiltered("File." + methodName + "()", path, removed);
                            }
                        }
                    }
                });
                count++;
            }
        } catch (Throwable t) {
            XposedEntry.log("[shield] trace hider hook File." + methodName + " failed: " + t);
        }
        return count;
    }

    private static boolean isSensitiveZipName(String name) {
        if (name == null) return false;
        String lower = name.toLowerCase(Locale.ROOT).replace('\\', '/');
        return lower.contains("lspatch") || lower.contains("assets/lspatch")
                || lower.contains("xposed") || lower.contains("qqbypass")
                || lower.contains("qqeb");
    }

    private static int hookZipFile() {
        int count = 0;
        try {
            Class<?> zf = Class.forName("java.util.zip.ZipFile");
            try {
                Method getEntry = zf.getDeclaredMethod("getEntry", String.class);
                XposedBridge.hookMethod(getEntry, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        if (isTrustedCaller()) return;
                        String name = (param.args != null && param.args.length > 0
                                && param.args[0] instanceof String) ? (String) param.args[0] : null;
                        if (isSensitiveZipName(name)) {
                            param.setResult(null);
                            logHidden("ZipFile.getEntry", name);
                        }
                    }
                });
                count++;
            } catch (Throwable t) {
                XposedEntry.log("[shield] hook ZipFile.getEntry failed: " + t);
            }
            try {
                Method entries = zf.getDeclaredMethod("entries");
                XposedBridge.hookMethod(entries, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        if (isTrustedCaller()) return;
                        Object res = param.getResult();
                        if (!(res instanceof Enumeration)) return;
                        final Enumeration<?> inner = (Enumeration<?>) res;
                        param.setResult(new Enumeration<Object>() {
                            @Override public boolean hasMoreElements() { return inner.hasMoreElements(); }
                            @Override public Object nextElement() {
                                Object o = inner.nextElement();
                                while (o instanceof java.util.zip.ZipEntry
                                        && isSensitiveZipName(((java.util.zip.ZipEntry) o).getName())) {
                                    logHidden("ZipFile.entries", ((java.util.zip.ZipEntry) o).getName());
                                    o = inner.hasMoreElements() ? inner.nextElement() : null;
                                }
                                return o;
                            }
                        });
                    }
                });
                count++;
            } catch (Throwable t) {
                XposedEntry.log("[shield] hook ZipFile.entries failed: " + t);
            }
        } catch (Throwable t) {
            XposedEntry.log("[shield] hook ZipFile failed: " + t);
        }
        return count;
    }

    private static int hookAssetList() {
        int count = 0;
        try {
            Class<?> am = Class.forName("android.content.res.AssetManager");
            for (Method m : am.getDeclaredMethods()) {
                if (!"list".equals(m.getName())) continue;
                if (m.getReturnType() != String[].class) continue;
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        Object res = param.getResult();
                        if (!(res instanceof String[])) return;
                        if (isTrustedCaller()) return;
                        String path = "";
                        if (param.args != null && param.args.length > 0 && param.args[0] instanceof String) {
                            path = (String) param.args[0];
                        }
                        String p = path == null ? "" : path.trim();
                        while (p.startsWith("/")) p = p.substring(1);
                        while (p.endsWith("/")) p = p.substring(0, p.length() - 1);
                        String lower = p.toLowerCase(Locale.ROOT);
                        if (lower.equals("lspatch") || lower.startsWith("lspatch/")
                                || lower.equals("vector") || lower.startsWith("vector/")) {
                            int n = ((String[]) res).length;
                            param.setResult(new String[0]);
                            if (n > 0) logListFiltered("AssetManager.list(" + p + ")", p, n);
                            return;
                        }
                        if (lower.isEmpty() || lower.equals(".")) {
                            String[] arr = (String[]) res;
                            List<String> kept = new ArrayList<>(arr.length);
                            int removed = 0;
                            for (String name : arr) {
                                String nl = name == null ? "" : name.toLowerCase(Locale.ROOT);
                                if ("lspatch".equals(nl) || "vector".equals(nl)) {
                                    removed++;
                                } else {
                                    kept.add(name);
                                }
                            }
                            if (removed > 0) {
                                param.setResult(kept.toArray(new String[0]));
                                logListFiltered("AssetManager.list()", p, removed);
                            }
                        }
                    }
                });
                count++;
            }
        } catch (Throwable t) {
            XposedEntry.log("[shield] trace hider hook AssetManager.list failed: " + t);
        }
        return count;
    }

    // ------------------------------------------------------------ 1.0.42 phase 2: in-memory trace hiding

    private static int hookMemoryTraceHiding() {
        int count = 0;
        count += hookThrowableStackTrace();
        count += hookThreadStackTrace();
        count += hookAllStackTraces();
        count += hookResourceProbe();
        count += hookClassLoaderToString();
        count += hookLogStackTraceString();
        return count;
    }

    private static int hookThrowableStackTrace() {
        try {
            for (Method m : Throwable.class.getDeclaredMethods()) {
                if (!"getStackTrace".equals(m.getName())) continue;
                if (m.getParameterTypes().length != 0) continue;
                if (m.getReturnType() != StackTraceElement[].class) continue;
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        Object res = param.getResult();
                        if (!(res instanceof StackTraceElement[])) return;
                        StackTraceElement[] filtered = filterForUntrusted((StackTraceElement[]) res, "Throwable.getStackTrace");
                        if (filtered != res) param.setResult(filtered);
                    }
                });
                return 1;
            }
        } catch (Throwable t) {
            XposedEntry.log("[shield] memory hook Throwable.getStackTrace failed: " + t);
        }
        return 0;
    }

    private static int hookThreadStackTrace() {
        int count = 0;
        try {
            for (Method m : Thread.class.getDeclaredMethods()) {
                if (!"getStackTrace".equals(m.getName())) continue;
                if (m.getParameterTypes().length != 0) continue;
                if (m.getReturnType() != StackTraceElement[].class) continue;
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        if (Boolean.TRUE.equals(RAW_STACK_FOR_TRUST.get())) return;
                        Object res = param.getResult();
                        if (!(res instanceof StackTraceElement[])) return;
                        StackTraceElement[] filtered = filterForUntrusted((StackTraceElement[]) res, "Thread.getStackTrace");
                        if (filtered != res) param.setResult(filtered);
                    }
                });
                count++;
            }
        } catch (Throwable t) {
            XposedEntry.log("[shield] memory hook Thread.getStackTrace failed: " + t);
        }
        return count;
    }

    private static int hookAllStackTraces() {
        try {
            for (Method m : Thread.class.getDeclaredMethods()) {
                if (!"getAllStackTraces".equals(m.getName())) continue;
                if (m.getParameterTypes().length != 0) continue;
                if (!Map.class.isAssignableFrom(m.getReturnType())) continue;
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    @SuppressWarnings("unchecked")
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        Object res = param.getResult();
                        if (!(res instanceof Map)) return;
                        Map<Thread, StackTraceElement[]> src = (Map<Thread, StackTraceElement[]>) res;
                        Map<Thread, StackTraceElement[]> out = null;
                        boolean changed = false;
                        for (Map.Entry<Thread, StackTraceElement[]> e : src.entrySet()) {
                            StackTraceElement[] arr = e.getValue();
                            StackTraceElement[] f = filterForUntrusted(arr, "Thread.getAllStackTraces");
                            if (f != arr) {
                                if (!changed) {
                                    out = new HashMap<>(src);
                                    changed = true;
                                }
                                out.put(e.getKey(), f);
                            }
                        }
                        if (changed && out != null) param.setResult(out);
                    }
                });
                return 1;
            }
        } catch (Throwable t) {
            XposedEntry.log("[shield] memory hook Thread.getAllStackTraces failed: " + t);
        }
        return 0;
    }

    private static int hookClassLoadingProbe() {
        int count = 0;
        try {
            for (Method m : ClassLoader.class.getDeclaredMethods()) {
                if (!"loadClass".equals(m.getName())) continue;
                Class<?>[] pt = m.getParameterTypes();
                if (pt.length < 1 || pt.length > 2 || pt[0] != String.class) continue;
                if (pt.length == 2 && pt[1] != boolean.class) continue;
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        if (param.args == null || param.args.length < 1) return;
                        if (!(param.args[0] instanceof String)) return;
                        String cn = (String) param.args[0];
                        if (!isSensitiveClassName(cn)) return;
                        if (isTrustedCaller()) return;
                        logMemoryBlocked("blocked ClassLoader.loadClass(" + cn + ")");
                        param.setThrowable(new ClassNotFoundException(cn));
                    }
                });
                count++;
            }
            for (Method m : Class.class.getDeclaredMethods()) {
                if (!"forName".equals(m.getName())) continue;
                Class<?>[] pt = m.getParameterTypes();
                if (pt.length < 1 || pt[0] != String.class) continue;
                if (pt.length != 1 && pt.length != 3) continue;
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        if (param.args == null || param.args.length < 1) return;
                        if (!(param.args[0] instanceof String)) return;
                        String cn = (String) param.args[0];
                        if (!isSensitiveClassName(cn)) return;
                        if (isTrustedCaller()) return;
                        logMemoryBlocked("blocked Class.forName(" + cn + ")");
                        param.setThrowable(new ClassNotFoundException(cn));
                    }
                });
                count++;
            }
        } catch (Throwable t) {
            XposedEntry.log("[shield] memory hook class loading probe failed: " + t);
        }
        return count;
    }

    private static int hookResourceProbe() {
        int count = 0;
        try {
            for (Method m : ClassLoader.class.getDeclaredMethods()) {
                if (!"getResource".equals(m.getName()) && !"getResourceAsStream".equals(m.getName())) continue;
                Class<?>[] pt = m.getParameterTypes();
                if (pt.length != 1 || pt[0] != String.class) continue;
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                        if (param.args == null || param.args.length < 1) return;
                        if (!(param.args[0] instanceof String)) return;
                        String name = (String) param.args[0];
                        if (!isSensitiveResource(name)) return;
                        if (isTrustedCaller()) return;
                        logMemoryBlocked("blocked ClassLoader resource(" + name + ")");
                        param.setResult(null);
                    }
                });
                count++;
            }
        } catch (Throwable t) {
            XposedEntry.log("[shield] memory hook resource probe failed: " + t);
        }
        return count;
    }

    private static int hookClassLoaderToString() {
        try {
            for (Method m : ClassLoader.class.getDeclaredMethods()) {
                if (!"toString".equals(m.getName())) continue;
                if (m.getParameterTypes().length != 0) continue;
                if (m.getReturnType() != String.class) continue;
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        Object res = param.getResult();
                        if (!(res instanceof String)) return;
                        String s = (String) res;
                        String lower = s.toLowerCase(Locale.ROOT);
                        if (!lower.contains("lspatch") && !lower.contains("lsposed")
                                && !lower.contains("xposed") && !lower.contains("lsplant")
                                && !lower.contains("matrix.vector") && !lower.contains("qqbypass")
                                && !lower.contains("weishu")) return;
                        String clean = s.replaceAll("(?i)lspatch", "dalvik")
                                .replaceAll("(?i)lsposed", "dalvik")
                                .replaceAll("(?i)xposed", "dalvik")
                                .replaceAll("(?i)lsplant", "dalvik")
                                .replaceAll("(?i)matrix\\.vector", "dalvik")
                                .replaceAll("(?i)qqbypass", "dalvik")
                                .replaceAll("(?i)weishu", "dalvik");
                        param.setResult(clean);
                        logMemoryBlocked("sanitized ClassLoader.toString");
                    }
                });
                return 1;
            }
        } catch (Throwable t) {
            XposedEntry.log("[shield] memory hook ClassLoader.toString failed: " + t);
        }
        return 0;
    }

    private static int hookLogStackTraceString() {
        try {
            for (Method m : android.util.Log.class.getDeclaredMethods()) {
                if (!"getStackTraceString".equals(m.getName())) continue;
                Class<?>[] pt = m.getParameterTypes();
                if (pt.length != 1 || pt[0] != Throwable.class) continue;
                if (m.getReturnType() != String.class) continue;
                XposedBridge.hookMethod(m, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                        Object res = param.getResult();
                        if (!(res instanceof String)) return;
                        String raw = (String) res;
                        String clean = sanitizeStackTraceText(raw);
                        if (!raw.equals(clean)) {
                            param.setResult(clean);
                            logMemoryBlocked("Log.getStackTraceString filtered");
                        }
                    }
                });
                return 1;
            }
        } catch (Throwable t) {
            XposedEntry.log("[shield] memory hook Log.getStackTraceString failed: " + t);
        }
        return 0;
    }

    private static String sanitizeStackTraceText(String raw) {
        if (raw == null || raw.isEmpty()) return raw;
        String[] lines = raw.split("\n", -1);
        StringBuilder sb = new StringBuilder(raw.length());
        int removed = 0;
        for (String line : lines) {
            if (isSensitiveStackLine(line)) {
                removed++;
                continue;
            }
            sb.append(line).append('\n');
        }
        if (removed == 0) return raw;
        if (sb.length() > 0) sb.setLength(sb.length() - 1);
        return sb.toString();
    }

    private static boolean isSensitiveStackLine(String line) {
        if (line == null) return false;
        String t = line.trim();
        if (t.startsWith("at ")) t = t.substring(3);
        else if (t.startsWith("Caused by:")) t = t.substring(9).trim();
        int paren = t.indexOf('(');
        if (paren > 0) t = t.substring(0, paren);
        String[] parts = t.split("\\.");
        for (String part : parts) {
            if (part.isEmpty()) continue;
            if (containsNonAscii(part)) return true;
        }
        return isSensitiveClassName(t) || t.contains("Parasitics") || t.contains("ProxyInstrumentation");
    }

    private static StackTraceElement[] filterForUntrusted(StackTraceElement[] arr, String where) {
        if (arr == null || arr.length == 0) return arr;
        int removed = 0;
        for (StackTraceElement e : arr) {
            if (e != null && isSensitiveStackClass(e.getClassName())) removed++;
        }
        if (removed == 0) return arr;
        StackTraceElement[] out = new StackTraceElement[arr.length - removed];
        int i = 0;
        for (StackTraceElement e : arr) {
            if (e != null && isSensitiveStackClass(e.getClassName())) continue;
            out[i++] = e;
        }
        logMemoryBlocked(where + " removed=" + removed);
        return out;
    }

    private static boolean isSensitiveStackClass(String className) {
        if (isSensitiveClassName(className)) return true;
        return containsNonAscii(className);
    }

    private static boolean containsNonAscii(String s) {
        if (s == null) return false;
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) > 0x7f) return true;
        }
        return false;
    }

    private static boolean isSensitiveClassName(String className) {
        if (className == null) return false;
        for (String p : FRAMEWORK_CLASS_PREFIXES) {
            if (className.startsWith(p)) return true;
        }
        return false;
    }

    private static boolean isSensitiveResource(String name) {
        if (name == null) return false;
        String s = name.replace('\\', '/');
        while (s.startsWith("/")) s = s.substring(1);
        String lower = s.toLowerCase(Locale.ROOT);
        for (String p : SENSITIVE_RESOURCE_PREFIXES) {
            if (lower.startsWith(p)) return true;
            if (lower.startsWith(p.replace('/', '.'))) return true;
        }
        return false;
    }

    private static void logMemoryBlocked(String msg) {
        int n = MEMORY_LOGS.incrementAndGet();
        if (n <= 40) {
            XposedEntry.log("[shield] hid memory " + msg + " #" + n);
        }
    }
}
