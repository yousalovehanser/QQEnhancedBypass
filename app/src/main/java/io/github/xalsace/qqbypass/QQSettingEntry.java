package io.github.xalsace.qqbypass;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Handler;
import android.os.Looper;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.lang.reflect.Array;
import java.lang.reflect.Constructor;
import java.lang.reflect.Executable;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * QQ settings entry, ported from our own WeChatTablet module
 * (top.hookvip.wxtablet.entry.QQSettingProviderEntry / QQSettingsEntry).
 *
 * It injects a real settings group through the concrete
 * SettingConfigProvider implementation (discovered by constructor and
 * ClassLoader.loadClass hooks, without depending on DexKit's native library),
 * and keeps the floating entry only as a fallback when list injection failed.
 */
public final class QQSettingEntry {
    private static final String GROUP_TITLE = "QQ增强";
    private static final String ITEM_TITLE = "状态检测";
    private static final int ITEM_ORDER = 10;
    private static final String OVERLAY_TAG = "qeb_status_entry";
    private static final String LOGIN_OVERLAY_TAG = "qeb_login_status_entry";

    private static final AtomicBoolean providerInstalled = new AtomicBoolean(false);
    private static final AtomicBoolean overlayInstalled = new AtomicBoolean(false);
    private static final Set<Method> HOOKED_METHODS =
            Collections.synchronizedSet(new HashSet<Method>());

    private static volatile boolean injectedOk = false;

    private QQSettingEntry() {}

    // ------------------------------------------------------------------ install

    /**
     * Install the real settings-list injection hook. Safe to call as soon as
     * handleLoadPackage runs; no Context is needed here.
     */
    public static void install(XC_LoadPackage.LoadPackageParam lpparam) {
        if (!providerInstalled.compareAndSet(false, true)) return;
        final ClassLoader loader = lpparam.classLoader;

        int bound = 0;
        // 1) Old QQ versions expose these concrete provider names directly.
        String[] known = {
                "com.tencent.mobileqq.setting.main.NewSettingConfigProvider",
                "com.tencent.mobileqq.setting.main.MainSettingConfigProvider"
        };
        for (String name : known) {
            try {
                Class<?> cls = Class.forName(name, false, loader);
                bound += hookProviderClass(cls, loader);
            } catch (Throwable ignored) {}
        }

        // 2) QQ 9.x obfuscates the concrete provider. Hook the abstract base
        //    constructor and ClassLoader.loadClass to discover every concrete
        //    subclass as soon as it is loaded/constructed.
        final Class<?> base;
        try {
            base = Class.forName(
                    "com.tencent.mobileqq.setting.processor.SettingConfigProvider",
                    false, loader);
        } catch (Throwable t) {
            ModuleStatus.setEntryStatus("未找到设置基类",
                    "SettingConfigProvider: " + t.getClass().getSimpleName());
            XposedEntry.log("QQSettingEntry: base SettingConfigProvider not found: " + t);
            return;
        }

        try {
            XposedBridge.hookAllConstructors(base, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    if (param.thisObject == null) return;
                    try {
                        hookProviderClass(param.thisObject.getClass(), loader);
                    } catch (Throwable t) {
                        XposedEntry.log("QQSettingEntry: hook constructed provider failed: " + t);
                    }
                }
            });
            XposedEntry.log("QQSettingEntry: base constructor hook installed");
        } catch (Throwable t) {
            XposedEntry.log("QQSettingEntry: base constructor hook failed: " + t);
        }

        try {
            XposedBridge.hookAllMethods(ClassLoader.class, "loadClass", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    try {
                        Object arg0 = param.args != null && param.args.length > 0 ? param.args[0] : null;
                        if (!(arg0 instanceof String)) return;
                        String name = (String) arg0;
                        if (!name.toLowerCase().contains("setting")) return;
                        Object result = param.getResult();
                        if (!(result instanceof Class)) return;
                        Class<?> cls = (Class<?>) result;
                        if (cls == base) return;
                        if (base.isAssignableFrom(cls)) hookProviderClass(cls, loader);
                    } catch (Throwable t) {
                        XposedEntry.log("QQSettingEntry: loadClass discovery failed: " + t);
                    }
                }
            });
            XposedEntry.log("QQSettingEntry: classloader discovery hook installed");
        } catch (Throwable t) {
            XposedEntry.log("QQSettingEntry: classloader hook failed: " + t);
        }

        if (bound > 0) {
            ModuleStatus.setEntryStatus("已挂载", "原生设置入口（" + bound + " 个方法）");
        } else {
            ModuleStatus.setEntryStatus("已挂载", "等待 QQ 加载设置提供者");
        }
        XposedEntry.log("QQSettingEntry: provider hook bound=" + bound + " (dynamic discovery armed)");
    }

    /** Kept for callers compiled against the older signature. */
    public static void install(XC_LoadPackage.LoadPackageParam lpparam, Context context) {
        install(lpparam);
    }

    /**
     * Floating fallback, same idea as WeChatTablet's QQSettingsEntry: only
     * attach it when the native provider injection has not succeeded.
     */
    public static void installActivityFallback(XC_LoadPackage.LoadPackageParam lpparam) {
        if (!overlayInstalled.compareAndSet(false, true)) return;
        try {
            XposedBridge.hookAllMethods(Activity.class, "onResume", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    try {
                        handleResumedActivity(param.thisObject);
                    } catch (Throwable t) {
                        XposedEntry.log("QQSettingEntry: fallback onResume error: " + t);
                    }
                }
            });
            try {
                XposedHelpers.findAndHookMethod(
                        "android.app.Instrumentation", lpparam.classLoader,
                        "callActivityOnResume", Activity.class,
                        new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                try {
                                    if (param.args == null || param.args.length == 0) return;
                                    handleResumedActivity(param.args[0]);
                                } catch (Throwable t) {
                                    XposedEntry.log("QQSettingEntry: fallback resume error: " + t);
                                }
                            }
                        });
            } catch (Throwable t) {
                XposedEntry.log("QQSettingEntry: hook Instrumentation failed: " + t);
            }
            XposedEntry.log("QQSettingEntry: activity fallback hooked");
        } catch (Throwable t) {
            XposedEntry.logError("QQSettingEntry activity fallback failed", t);
        }
    }

    // ------------------------------------------------------------------ provider hook

    private static int hookProviderClass(Class<?> cls, ClassLoader loader) {
        if (cls == null || cls.isInterface()) return 0;
        int count = 0;
        for (Method method : cls.getMethods()) {
            if (!List.class.isAssignableFrom(method.getReturnType())) continue;
            if (!acceptsContext(method)) continue;
            if (Modifier.isAbstract(method.getModifiers())) continue;
            if (!HOOKED_METHODS.add(method)) continue;
            try {
                method.setAccessible(true);
                XposedBridge.hookMethod(method, new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        try {
                            inject(param, loader);
                        } catch (Throwable t) {
                            ModuleStatus.setEntryStatus("注入失败",
                                    t.getClass().getSimpleName() + ": " + t.getMessage());
                            XposedEntry.logError("QQSettingEntry inject failed", t);
                        }
                    }
                });
                count++;
                XposedEntry.log("QQSettingEntry: hooked concrete "
                        + method.getDeclaringClass().getSimpleName() + "."
                        + method.getName() + " -> List");
            } catch (Throwable t) {
                XposedEntry.log("QQSettingEntry: hook " + cls.getSimpleName() + "."
                        + method.getName() + " failed: " + t);
            }
        }
        if (count > 0) {
            XposedEntry.log("QQSettingEntry: provider " + cls.getName()
                    + " hooked " + count + " method(s)");
        }
        return count;
    }

    /** Supports (Context) and newer versions' (Context, boolean/int). */
    private static boolean acceptsContext(Method method) {
        Class<?>[] params = method.getParameterTypes();
        if (params.length == 0 || params.length > 2) return false;
        if (!Context.class.isAssignableFrom(params[0])) return false;
        if (params.length == 2) {
            Class<?> second = params[1];
            if (second != boolean.class && second != int.class) return false;
        }
        return true;
    }

    @SuppressWarnings("unchecked")
    private static void inject(XC_MethodHook.MethodHookParam param, ClassLoader loader) {
        Object arg0 = param.args != null && param.args.length > 0 ? param.args[0] : null;
        if (!(arg0 instanceof Context)) return;
        Context context = (Context) arg0;
        ModuleStatus.attachContext(context);

        Object result = param.getResult();
        if (!(result instanceof List)) return;
        List<?> original = (List<?>) result;
        if (original.isEmpty()) return;
        List<Object> groups = (List<Object>) original;

        if (alreadyInjected(groups)) {
            injectedOk = true;
            return;
        }

        Object item = buildItem(groups, context, loader);
        if (item == null) {
            ModuleStatus.setEntryStatus("未注入", "未从设置列表找到可用条目类");
            XposedEntry.log("QQSettingEntry: no usable item class, floating fallback stays available");
            return;
        }
        Object group = buildGroup(groups, item);
        if (group == null) {
            ModuleStatus.setEntryStatus("未注入", "未构造出设置分组");
            XposedEntry.log("QQSettingEntry: no usable group class, floating fallback stays available");
            return;
        }

        List<Object> out = new ArrayList<Object>(groups);
        out.add(out.size() > 1 ? 1 : out.size(), group);
        param.setResult(out);
        injectedOk = true;
        ModuleStatus.setEntryStatus("已注入", "QQ设置 -> QQ增强 -> 状态检测");
        XposedEntry.log("QQSettingEntry: settings entry injected, groups "
                + groups.size() + " -> " + out.size());
    }

    private static boolean alreadyInjected(List<Object> groups) {
        for (Object group : groups) {
            List<Object> children = childrenOf(group);
            if (children == null) continue;
            for (Object child : children) {
                if (stringFields(child).contains(ITEM_TITLE)) return true;
            }
        }
        return false;
    }

    // ------------------------------------------------------------------ construct entries

    private static Object buildItem(List<Object> groups, Context context, ClassLoader loader) {
        List<Object> samples = new ArrayList<Object>();
        Set<Class<?>> seenClasses = new HashSet<Class<?>>();
        for (Object group : groups) {
            List<Object> children = childrenOf(group);
            if (children == null) continue;
            for (Object child : children) {
                if (child == null || child instanceof CharSequence || child instanceof Number) continue;
                if (seenClasses.add(child.getClass())) samples.add(child);
                if (samples.size() >= 8) break;
            }
            if (samples.size() >= 8) break;
        }
        if (samples.isEmpty()) {
            XposedEntry.log("QQSettingEntry: no sample child found, groupClasses="
                    + groupClassNames(groups));
            return null;
        }

        for (Object sample : samples) {
            Class<?> cls = sample.getClass();
            Method setter = findClickSetter(cls);
            if (setter == null) {
                XposedEntry.log("QQSettingEntry: " + cls.getSimpleName()
                        + " no click callback setter");
                continue;
            }
            Class<?> callbackType = setter.getParameterTypes()[0];
            Object proxy = clickProxy(loader, context, callbackType);
            if (proxy == null) {
                XposedEntry.log("QQSettingEntry: " + cls.getSimpleName()
                        + " callback is not an interface: " + callbackType.getName());
                continue;
            }
            int icon = iconRes(context, sample);
            Object item = instantiate(cls, context, ITEM_ORDER, ITEM_TITLE, icon, proxy, null);
            if (item == null) {
                XposedEntry.log("QQSettingEntry: construct item " + cls.getSimpleName()
                        + " failed, ctors=" + ctorSummary(cls));
                continue;
            }
            try {
                setter.setAccessible(true);
                setter.invoke(item, proxy);
            } catch (Throwable t) {
                XposedEntry.log("QQSettingEntry: set click on " + cls.getSimpleName()
                        + " failed: " + t);
                continue;
            }
            XposedEntry.log("QQSettingEntry: item built from " + cls.getSimpleName()
                    + ", clickSetter=" + setter.getName()
                    + "(" + callbackType.getSimpleName() + ")");
            return item;
        }
        return null;
    }

    private static Object buildGroup(List<Object> groups, Object item) {
        Class<?> groupCls = null;
        for (Object group : groups) {
            if (group != null && childrenOf(group) != null) {
                groupCls = group.getClass();
                break;
            }
        }
        if (groupCls == null) {
            for (Object group : groups) {
                if (group != null) {
                    groupCls = group.getClass();
                    break;
                }
            }
        }
        if (groupCls == null) return null;
        List<Object> children = new ArrayList<Object>();
        children.add(item);
        Object group = instantiate(groupCls, null, 0, GROUP_TITLE, 0, null, children);
        if (group == null) {
            XposedEntry.log("QQSettingEntry: construct group " + groupCls.getSimpleName()
                    + " failed, ctors=" + ctorSummary(groupCls));
            return null;
        }
        XposedEntry.log("QQSettingEntry: group built from " + groupCls.getSimpleName());
        return group;
    }

    /**
     * Fill constructor parameters by type rather than fixed order:
     * Context -> context, first String -> title, first int -> order, second -> icon,
     * boolean -> false, Function0 -> click proxy, List/Collection -> list.
     */
    private static Object instantiate(Class<?> cls, Context context, int order, String title,
                                      int icon, Object proxy, List<Object> list) {
        Constructor<?>[] ctors = cls.getDeclaredConstructors();
        // sort by parameter count ascending without relying on Java 8 stream APIs
        java.util.Arrays.sort(ctors, new java.util.Comparator<Constructor<?>>() {
            @Override
            public int compare(Constructor<?> a, Constructor<?> b) {
                return Integer.compare(a.getParameterCount(), b.getParameterCount());
            }
        });
        for (Constructor<?> ctor : ctors) {
            if (ctor.isSynthetic()) continue;
            Class<?>[] types = ctor.getParameterTypes();
            Object[] args = new Object[types.length];
            int strIdx = 0;
            int intIdx = 0;
            for (int i = 0; i < types.length; i++) {
                Class<?> t = types[i];
                if (context != null && Context.class.isAssignableFrom(t)) {
                    args[i] = context;
                } else if (t == String.class || t == CharSequence.class) {
                    args[i] = strIdx == 0 ? title : "";
                    strIdx++;
                } else if (t == int.class || t == Integer.class) {
                    args[i] = intIdx == 0 ? order : icon;
                    intIdx++;
                } else if (t == boolean.class || t == Boolean.class) {
                    args[i] = false;
                } else if (proxy != null && t.isInterface() && t.isInstance(proxy)) {
                    args[i] = proxy;
                } else if (list != null && (List.class.isAssignableFrom(t)
                        || Collection.class.isAssignableFrom(t))) {
                    args[i] = list;
                } else if (t == long.class || t == Long.class) {
                    args[i] = 0L;
                } else if (t == short.class || t == Short.class) {
                    args[i] = (short) 0;
                } else if (t == byte.class || t == Byte.class) {
                    args[i] = (byte) 0;
                } else if (t == float.class || t == Float.class) {
                    args[i] = 0f;
                } else if (t == double.class || t == Double.class) {
                    args[i] = 0.0;
                } else if (t == char.class || t == Character.class) {
                    args[i] = '\u0000';
                } else {
                    args[i] = null;
                }
            }
            try {
                ctor.setAccessible(true);
                Object obj = ctor.newInstance(args);
                if (obj != null) return obj;
            } catch (Throwable t) {
                Throwable cause = t instanceof InvocationTargetException && t.getCause() != null
                        ? t.getCause() : t;
                XposedEntry.log("QQSettingEntry: " + cls.getSimpleName() + " ctor("
                        + sig(ctor) + ") failed: " + cause);
            }
        }
        return null;
    }

    private static String sig(Executable m) {
        StringBuilder sb = new StringBuilder();
        Class<?>[] params = m.getParameterTypes();
        for (int i = 0; i < params.length; i++) {
            if (i > 0) sb.append(',');
            sb.append(params[i].getSimpleName());
        }
        if (m instanceof Method) {
            sb.append(" -> ").append(((Method) m).getReturnType().getSimpleName());
        }
        return sb.toString();
    }

    private static List<String> ctorSummary(Class<?> cls) {
        List<String> out = new ArrayList<String>();
        for (Constructor<?> c : cls.getDeclaredConstructors()) {
            out.add(sig(c));
        }
        return out;
    }

    private static List<String> groupClassNames(List<Object> groups) {
        List<String> out = new ArrayList<String>();
        for (Object g : groups) {
            if (g != null) out.add(g.getClass().getName());
        }
        return out;
    }

    // ------------------------------------------------------------------ click proxy

    private static Method findClickSetter(Class<?> cls) {
        List<Method> cands = new ArrayList<Method>();
        for (Class<?> c = cls; c != null && c != Object.class; c = c.getSuperclass()) {
            for (Method m : c.getDeclaredMethods()) {
                if (m.getParameterCount() != 1) continue;
                if (Modifier.isStatic(m.getModifiers())) continue;
                Class<?> p = m.getParameterTypes()[0];
                if (!p.isInterface() || !isClickCallback(p)) continue;
                m.setAccessible(true);
                cands.add(m);
            }
        }
        if (cands.isEmpty()) return null;
        Method best = null;
        int bestScore = -1;
        for (Method m : cands) {
            int score = 0;
            if (m.getName().toLowerCase().contains("click")) score += 4;
            Class<?> p = m.getParameterTypes()[0];
            for (Method im : p.getMethods()) {
                if ("onClick".equals(im.getName())) score += 2;
                if ("invoke".equals(im.getName())) {
                    score += (im.getParameterCount() == 0 ? 3 : 1);
                }
            }
            if (score > bestScore) {
                bestScore = score;
                best = m;
            }
        }
        return best;
    }

    private static boolean isClickCallback(Class<?> iface) {
        if (iface == null || !iface.isInterface()) return false;
        for (Method m : iface.getMethods()) {
            String n = m.getName();
            if ("invoke".equals(n) || "onClick".equals(n)) return true;
        }
        String n = iface.getName();
        return n.endsWith("OnClickListener") || n.contains("Function");
    }

    private static Object clickProxy(ClassLoader loader, final Context context,
                                     final Class<?> callbackType) {
        if (callbackType == null || !callbackType.isInterface()) return null;
        List<Class<?>> ifaces = new ArrayList<Class<?>>();
        ifaces.add(callbackType);
        if (callbackType != View.OnClickListener.class
                && View.OnClickListener.class.isInterface()) {
            ifaces.add(View.OnClickListener.class);
        }
        final ClassLoader cl = loader != null ? loader : QQSettingEntry.class.getClassLoader();
        return Proxy.newProxyInstance(cl, ifaces.toArray(new Class<?>[0]),
                new InvocationHandler() {
                    @Override
                    public Object invoke(Object proxy, Method method, Object[] args) {
                        String name = method.getName();
                        if ("invoke".equals(name) || "onClick".equals(name)) {
                            XposedEntry.log("QQSettingEntry: status entry clicked ("
                                    + callbackType.getSimpleName() + "." + name + ")");
                            showStatusDialog(context);
                            return defaultValue(method.getReturnType(), cl);
                        }
                        if ("toString".equals(name)) return "QQEnhancedBypassEntry";
                        if ("hashCode".equals(name)) return System.identityHashCode(proxy);
                        if ("equals".equals(name)) {
                            return args != null && args.length > 0 && proxy == args[0];
                        }
                        return defaultValue(method.getReturnType(), cl);
                    }
                });
    }

    private static Object defaultValue(Class<?> type, ClassLoader loader) {
        if (type == void.class) return null;
        if (type == boolean.class || type == Boolean.class) return false;
        if (type == int.class || type == Integer.class) return 0;
        if (type == long.class || type == Long.class) return 0L;
        if (type == float.class || type == Float.class) return 0f;
        if (type == double.class || type == Double.class) return 0.0;
        if (type == short.class || type == Short.class) return (short) 0;
        if (type == byte.class || type == Byte.class) return (byte) 0;
        if (type == char.class || type == Character.class) return '\u0000';
        return kotlinUnit(loader);
    }

    private static Object kotlinUnit(ClassLoader loader) {
        try {
            ClassLoader cl = loader != null ? loader : QQSettingEntry.class.getClassLoader();
            Class<?> unitClass = Class.forName("kotlin.Unit", false, cl);
            return unitClass.getField("INSTANCE").get(null);
        } catch (Throwable ignored) {
            return null;
        }
    }

    // ------------------------------------------------------------------ reflection helpers

    private static List<Object> childrenOf(Object item) {
        if (item == null) return null;
        if (item instanceof Collection || item.getClass().isArray()) return null;
        for (Class<?> c = item.getClass(); c != null && c != Object.class; c = c.getSuperclass()) {
            for (Field field : c.getDeclaredFields()) {
                Object value;
                try {
                    field.setAccessible(true);
                    value = field.get(item);
                } catch (Throwable ignored) {
                    continue;
                }
                if (value == null) continue;
                if (value instanceof List) {
                    List<?> l = (List<?>) value;
                    if (l.isEmpty()) continue;
                    List<Object> out = new ArrayList<Object>();
                    for (Object o : l) out.add(o);
                    return out;
                }
                if (value instanceof Collection) {
                    Collection<?> col = (Collection<?>) value;
                    if (col.isEmpty()) continue;
                    List<Object> out = new ArrayList<Object>();
                    for (Object o : col) out.add(o);
                    return out;
                }
                if (value.getClass().isArray()) {
                    int n = Array.getLength(value);
                    if (n == 0) continue;
                    List<Object> out = new ArrayList<Object>();
                    for (int i = 0; i < n; i++) out.add(Array.get(value, i));
                    return out;
                }
            }
        }
        return null;
    }

    private static List<String> stringFields(Object item) {
        List<String> out = new ArrayList<String>();
        if (item == null) return out;
        for (Class<?> c = item.getClass(); c != null; c = c.getSuperclass()) {
            for (Field field : c.getDeclaredFields()) {
                if (field.getType() != String.class) continue;
                try {
                    field.setAccessible(true);
                    Object value = field.get(item);
                    if (value instanceof String) out.add((String) value);
                } catch (Throwable ignored) {}
            }
        }
        return out;
    }

    private static List<Integer> intFields(Object item) {
        List<Integer> out = new ArrayList<Integer>();
        if (item == null) return out;
        for (Class<?> c = item.getClass(); c != null; c = c.getSuperclass()) {
            for (Field field : c.getDeclaredFields()) {
                if (field.getType() != int.class) continue;
                try {
                    field.setAccessible(true);
                    out.add(field.getInt(item));
                } catch (Throwable ignored) {}
            }
        }
        return out;
    }

    private static int iconRes(Context context, Object sample) {
        for (int value : intFields(sample)) {
            if (value <= 0) continue;
            try {
                if ("drawable".equals(context.getResources().getResourceTypeName(value))) {
                    return value;
                }
            } catch (Throwable ignored) {}
        }
        String[] names = {"qui_delete_light_selector", "qui_settings", "setting"};
        for (String name : names) {
            try {
                int id = context.getResources().getIdentifier(
                        name, "drawable", "com.tencent.mobileqq");
                if (id != 0) return id;
            } catch (Throwable ignored) {}
        }
        return 0;
    }

    // ------------------------------------------------------------------ floating fallback

    private static void handleResumedActivity(Object obj) {
        if (!(obj instanceof Activity)) return;
        Activity activity = (Activity) obj;
        if (!"com.tencent.mobileqq".equals(activity.getPackageName())) return;
        final Activity act = activity;
        final View decorView = activity.getWindow() != null
                ? activity.getWindow().getDecorView() : null;
        final ViewGroup decorGroup = decorView instanceof ViewGroup
                ? (ViewGroup) decorView : null;

        if (looksLikeLogin(activity)) {
            if (decorGroup != null) {
                decorGroup.post(new Runnable() {
                    @Override
                    public void run() {
                        attachOverlay(act, decorGroup, true);
                    }
                });
            } else {
                attachOverlay(act, null, true);
            }
            return;
        }

        // A login overlay may live inside an Activity that is reused after login.
        if (decorGroup != null) {
            decorGroup.post(new Runnable() {
                @Override
                public void run() {
                    removeLoginOverlay(act);
                }
            });
        }
        if (!looksLikeSettings(activity)) return;
        if (decorGroup != null) {
            decorGroup.post(new Runnable() {
                @Override
                public void run() {
                    attachOverlay(act, decorGroup, false);
                }
            });
        } else {
            attachOverlay(act, null, false);
        }
    }

    private static boolean looksLikeLogin(Activity activity) {
        String lower = activity.getClass().getName().toLowerCase();
        if (lower.contains("login")) return true;
        return hasLoginHint(activity);
    }

    private static boolean hasLoginHint(Activity activity) {
        try {
            View decor = activity.getWindow() != null
                    ? activity.getWindow().getDecorView() : null;
            if (!(decor instanceof ViewGroup)) return false;
            return scanForLoginHint((ViewGroup) decor, 0, new int[]{260});
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean scanForLoginHint(ViewGroup group, int depth, int[] budget) {
        if (budget[0] <= 0 || depth > 10) return false;
        for (int i = 0; i < group.getChildCount(); i++) {
            if (budget[0] <= 0) return false;
            budget[0]--;
            View child = group.getChildAt(i);
            if (child instanceof TextView && child.getVisibility() == View.VISIBLE) {
                CharSequence cs = ((TextView) child).getText();
                if (cs != null) {
                    String text = cs.toString().trim();
                    if ("切换账号".equals(text) || "账密登录".equals(text)
                            || "其他登录方式".equals(text) || "登录".equals(text)) {
                        return true;
                    }
                }
            }
            if (child instanceof ViewGroup
                    && scanForLoginHint((ViewGroup) child, depth + 1, budget)) {
                return true;
            }
        }
        return false;
    }

    private static void removeLoginOverlay(Activity activity) {
        try {
            View root = activity.findViewById(android.R.id.content);
            if (!(root instanceof ViewGroup)) return;
            View old = ((ViewGroup) root).findViewWithTag(LOGIN_OVERLAY_TAG);
            if (old != null && old.getParent() instanceof ViewGroup) {
                ((ViewGroup) old.getParent()).removeView(old);
            }
        } catch (Throwable ignored) {}
    }

    private static boolean looksLikeSettings(Activity activity) {
        String lower = activity.getClass().getName().toLowerCase();
        if (lower.contains("splash")) return false;
        if (lower.contains("setting") && !lower.contains("settingme")) return true;
        return hasSettingsTitle(activity);
    }

    /** Same heuristic as WeChatTablet: scan up to 300 visible nodes for a 「设置」 title. */
    private static boolean hasSettingsTitle(Activity activity) {
        try {
            View decor = activity.getWindow() != null
                    ? activity.getWindow().getDecorView() : null;
            if (!(decor instanceof ViewGroup)) return false;
            return scanForSettingsTitle((ViewGroup) decor, 0, new int[]{300});
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean scanForSettingsTitle(ViewGroup group, int depth, int[] budget) {
        if (budget[0] <= 0 || depth > 10) return false;
        for (int i = 0; i < group.getChildCount(); i++) {
            if (budget[0] <= 0) return false;
            budget[0]--;
            View child = group.getChildAt(i);
            if (child instanceof TextView && child.getVisibility() == View.VISIBLE) {
                CharSequence cs = ((TextView) child).getText();
                if (cs != null) {
                    String text = cs.toString().trim();
                    if ("设置".equals(text) || "QQ设置".equals(text)) return true;
                }
            }
            if (child instanceof ViewGroup
                    && scanForSettingsTitle((ViewGroup) child, depth + 1, budget)) {
                return true;
            }
        }
        return false;
    }

    private static void attachOverlay(final Activity activity, ViewGroup decorView,
                                      final boolean loginEntry) {
        // Provider injection succeeded -> do not show a second settings entry.
        // The login screen always gets its own entry so logs can be exported
        // while kicked back to login.
        if (!loginEntry && injectedOk) return;
        try {
            View root = activity.findViewById(android.R.id.content);
            if (!(root instanceof ViewGroup)) return;
            ViewGroup content = (ViewGroup) root;
            final String tag = loginEntry ? LOGIN_OVERLAY_TAG : OVERLAY_TAG;
            if (content.findViewWithTag(tag) != null) return;

            float density = activity.getResources().getDisplayMetrics().density;
            int padH = Math.round(14 * density);
            int padV = Math.round(9 * density);
            TextView chip = new TextView(activity);
            chip.setTag(tag);
            chip.setText(loginEntry ? "⚙ QQ增强" : "⚙ 状态检测");
            chip.setContentDescription("QQEnhancedBypass 状态检测");
            chip.setTextColor(Color.WHITE);
            chip.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
            chip.setPadding(padH, padV, padH, padV);
            chip.setElevation(6 * density);
            GradientDrawable bg = new GradientDrawable();
            bg.setColor(Color.parseColor("#3A76F0"));
            bg.setCornerRadius(22 * density);
            chip.setBackground(bg);
            chip.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    showStatusDialog(activity);
                }
            });

            if (content instanceof FrameLayout) {
                FrameLayout.LayoutParams lp;
                if (loginEntry) {
                    lp = new FrameLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            Gravity.END | Gravity.CENTER_VERTICAL);
                    lp.rightMargin = Math.round(8 * density);
                } else {
                    lp = new FrameLayout.LayoutParams(
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT,
                            Gravity.END | Gravity.BOTTOM);
                    lp.rightMargin = Math.round(16 * density);
                    lp.bottomMargin = Math.round(96 * density);
                }
                content.addView(chip, lp);
            } else {
                content.addView(chip, new ViewGroup.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));
            }
            XposedEntry.log("QQSettingEntry: " + (loginEntry ? "login " : "")
                    + "overlay entry added to " + activity.getClass().getName());
        } catch (Throwable t) {
            XposedEntry.logError("QQSettingEntry overlay add failed", t);
        }
    }

    // ------------------------------------------------------------------ status dialog

    private static void showStatusDialog(final Context context) {
        ModuleStatus.attachContext(context);
        new Handler(Looper.getMainLooper()).post(new Runnable() {
            @Override
            public void run() {
                try {
                    StatusUi.show(context);
                } catch (Throwable t) {
                    XposedEntry.logError("QQSettingEntry dialog failed", t);
                    try {
                        Toast.makeText(context, ModuleStatus.buildStatusHeaderText(context),
                                Toast.LENGTH_LONG).show();
                    } catch (Throwable ignored) {}
                }
            }
        });
    }

}