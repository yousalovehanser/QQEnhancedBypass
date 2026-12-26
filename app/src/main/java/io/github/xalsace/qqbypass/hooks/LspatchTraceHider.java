package io.github.xalsace.qqbypass.hooks;

import java.io.File;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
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
 * Only Java API layer; native /proc enumeration is handled elsewhere or out of
 * scope for phase 1.
 */
public final class LspatchTraceHider {

    private static volatile List<String> hostBases = new ArrayList<>();
    private static volatile boolean installed = false;
    private static final AtomicInteger HIDDEN_LOGS = new AtomicInteger();
    private static final AtomicInteger LIST_LOGS = new AtomicInteger();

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
        XposedEntry.log("[shield] lspatch trace hider installed: fileHooks=" + fileHooks
                + " assetListHooks=" + assetHooks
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
        } catch (Throwable ignored) {}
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
}