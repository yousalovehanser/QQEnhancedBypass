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

import org.luckypray.dexkit.DexKitBridge;
import org.luckypray.dexkit.query.FindClass;
import org.luckypray.dexkit.query.matchers.ClassMatcher;
import org.luckypray.dexkit.result.ClassData;

import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Set;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage;
import io.github.xalsace.qqbypass.detector.DexKitDetector;

/**
 * Injects an entry into QQ settings (same approach as QFun's QQSettingInject)
 * that opens a local status dialog, so module/native/DexKit loading can be
 * checked directly on the phone without adb logcat.
 */
public final class QQSettingEntry {
    private static final String GROUP_TITLE = "QQ增强";
    private static final String ITEM_TITLE = "模块状态";
    private static final int ITEM_ORDER = 10;
    private static final Set<Object> INJECTED_LISTS =
            Collections.synchronizedSet(Collections.newSetFromMap(new IdentityHashMap<Object, Boolean>()));

    private static boolean installed;
    private static boolean activityHooked;

    private QQSettingEntry() {}

    /**
     * Independent fallback that does not depend on DexKit/QQ hidden settings
     * classes: when a QQ settings Activity resumes, add a small fixed entry
     * button on top of the settings page. This keeps the status entry usable
     * in LSPatch Integrated hosts even if DexKit's native library or the
     * obfuscated SettingConfigProvider differs in a QQ build.
     */
    public static void installActivityFallback(XC_LoadPackage.LoadPackageParam lpparam) {
        synchronized (QQSettingEntry.class) {
            if (activityHooked) return;
            activityHooked = true;
        }
        try {
            de.robv.android.xposed.XposedHelpers.findAndHookMethod(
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
            } catch (Throwable t) {
                XposedEntry.log("QQSettingEntry: hook Activity.onResume failed: " + t);
            }
            ModuleStatus.setEntryStatus("已挂载", "设置页悬浮入口已启用（打开 QQ 设置可见）");
            XposedEntry.log("QQSettingEntry: activity fallback hooked");
        } catch (Throwable t) {
            ModuleStatus.setEntryStatus("悬浮入口失败",
                    t.getClass().getSimpleName() + ": " + t.getMessage());
            XposedEntry.logError("QQSettingEntry activity fallback failed", t);
        }
    }

    private static void handleResumedActivity(Object obj) {
        if (!(obj instanceof Activity)) return;
        Activity activity = (Activity) obj;
        String cls = activity.getClass().getName();
        if (!cls.startsWith("com.tencent.mobileqq")) return;
        String lower = cls.toLowerCase();
        if (!lower.contains("setting") && !lower.contains("preference")) return;
        addOverlayEntry(activity);
    }

    private static void addOverlayEntry(final Activity activity) {
        try {
            View root = activity.findViewById(android.R.id.content);
            if (!(root instanceof ViewGroup)) return;
            ViewGroup content = (ViewGroup) root;
            final String viewTag = "qeb_status_entry";
            if (content.findViewWithTag(viewTag) != null) return;

            float density = activity.getResources().getDisplayMetrics().density;
            int padH = Math.round(14 * density);
            int padV = Math.round(8 * density);
            TextView chip = new TextView(activity);
            chip.setTag(viewTag);
            chip.setText("QQ增强 · 模块状态");
            chip.setTextColor(Color.WHITE);
            chip.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
            chip.setPadding(padH, padV, padH, padV);
            chip.setElevation(6 * density);
            GradientDrawable bg = new GradientDrawable();
            bg.setColor(0xCC2B6CB0);
            bg.setCornerRadius(20 * density);
            chip.setBackground(bg);
            chip.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    showStatusDialog(activity);
                }
            });

            FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    Gravity.BOTTOM | Gravity.END);
            lp.setMargins(0, 0, Math.round(16 * density), Math.round(96 * density));
            content.addView(chip, lp);
            ModuleStatus.setEntryStatus("已显示", "设置页悬浮入口（" + activity.getClass().getSimpleName() + "）");
            XposedEntry.log("QQSettingEntry: overlay entry added to " + activity.getClass().getName());
        } catch (Throwable t) {
            XposedEntry.logError("QQSettingEntry overlay add failed", t);
        }
    }

    public static void install(XC_LoadPackage.LoadPackageParam lpparam, Context context) {
        synchronized (QQSettingEntry.class) {
            if (installed) return;
            installed = true;
        }
        try {
            List<String> providerCandidates = new ArrayList<>();
            List<String> itemCandidates = new ArrayList<>();
            DexKitBridge bridge = DexKitDetector.isReady() ? DexKitDetector.getBridge() : null;
            if (bridge != null) {
                providerCandidates.addAll(findProviders(bridge));
                itemCandidates.addAll(findItems(bridge));
            }
            Collections.addAll(providerCandidates,
                    "com.tencent.mobileqq.setting.main.NewSettingConfigProvider",
                    "com.tencent.mobileqq.setting.main.MainSettingConfigProvider");
            Collections.addAll(itemCandidates,
                    "com.tencent.mobileqq.setting.processor.SimpleItemProcessor",
                    "com.tencent.mobileqq.setting.processor.ItemProcessor");

            Class<?> providerClass = null;
            String providerName = null;
            for (String name : distinct(providerCandidates)) {
                try {
                    Class<?> candidate = Class.forName(name, false, lpparam.classLoader);
                    if (countListContextMethods(candidate) > 0) {
                        providerClass = candidate;
                        providerName = name;
                        break;
                    }
                } catch (Throwable ignored) {}
            }

            Class<?> itemClass = null;
            String itemName = null;
            for (String name : distinct(itemCandidates)) {
                try {
                    Class<?> candidate = Class.forName(name, false, lpparam.classLoader);
                    if (hasFunction0Setter(candidate) && hasItemConstructor(candidate, context)) {
                        itemClass = candidate;
                        itemName = name;
                        break;
                    }
                } catch (Throwable ignored) {}
            }

            if (providerClass == null || itemClass == null) {
                String detail = "provider=" + providerName + ", item=" + itemName;
                ModuleStatus.setEntryStatus("未注入", detail);
                XposedEntry.log("QQSettingEntry: usable setting classes not found (" + detail + ")");
                return;
            }

            int hooked = 0;
            for (Class<?> c = providerClass; c != null && c != Object.class; c = c.getSuperclass()) {
                for (Method method : c.getDeclaredMethods()) {
                    if (!isListContextMethod(method)) continue;
                    try {
                        method.setAccessible(true);
                        XposedBridge.hookMethod(method, new EntryHook(itemClass));
                        hooked++;
                    } catch (Throwable t) {
                        XposedEntry.log("QQSettingEntry: hook method failed: " + t);
                    }
                }
            }

            if (hooked == 0) {
                ModuleStatus.setEntryStatus("未注入", "设置列表方法未找到");
                XposedEntry.log("QQSettingEntry: no List(Context) method in " + providerName);
            } else {
                String detail = providerClass.getSimpleName() + " / " + itemClass.getSimpleName();
                ModuleStatus.setEntryStatus("已挂载", "打开 QQ 设置时注入（" + detail + "）");
                XposedEntry.log("QQSettingEntry: hooked " + providerName + " (" + hooked
                        + " method), item=" + itemName);
            }
        } catch (Throwable t) {
            ModuleStatus.setEntryStatus("注入失败",
                    t.getClass().getSimpleName() + ": " + t.getMessage());
            XposedEntry.logError("QQSettingEntry install failed", t);
        }
    }

    private static boolean isListContextMethod(Method method) {
        Class<?>[] params = method.getParameterTypes();
        return params.length == 1
                && Context.class.isAssignableFrom(params[0])
                && List.class.isAssignableFrom(method.getReturnType());
    }

    private static int countListContextMethods(Class<?> clazz) {
        int count = 0;
        for (Class<?> c = clazz; c != null && c != Object.class; c = c.getSuperclass()) {
            for (Method method : c.getDeclaredMethods()) {
                if (isListContextMethod(method)) count++;
            }
        }
        return count;
    }

    private static boolean hasFunction0Setter(Class<?> clazz) {
        for (Class<?> c = clazz; c != null && c != Object.class; c = c.getSuperclass()) {
            for (Method method : c.getDeclaredMethods()) {
                if (method.getParameterCount() != 1) continue;
                if ("kotlin.jvm.functions.Function0".equals(
                        method.getParameterTypes()[0].getName())) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean hasItemConstructor(Class<?> clazz, Context context) {
        if (hasConstructor(clazz, context, ITEM_ORDER, ITEM_TITLE, 1, null)) return true;
        return hasConstructor(clazz, context, ITEM_ORDER, ITEM_TITLE, 1);
    }

    private static boolean hasConstructor(Class<?> clazz, Object... args) {
        for (Constructor<?> ctor : clazz.getDeclaredConstructors()) {
            Class<?>[] params = ctor.getParameterTypes();
            if (params.length != args.length) continue;
            boolean compatible = true;
            for (int i = 0; i < params.length; i++) {
                if (!isCompatible(params[i], args[i])) {
                    compatible = false;
                    break;
                }
            }
            if (compatible) return true;
        }
        return false;
    }

    private static List<String> findProviders(DexKitBridge bridge) {
        List<String> result = new ArrayList<>();
        try {
            List<ClassData> list = bridge.findClass(FindClass.create()
                    .searchPackages("com.tencent.mobileqq.setting.main")
                    .matcher(ClassMatcher.create().superClass(
                            "com.tencent.mobileqq.setting.processor.SettingConfigProvider")));
            addNames(result, list);
            if (!result.isEmpty()) {
                XposedEntry.log("QQSettingEntry: DexKit providers=" + result);
            }
        } catch (Throwable t) {
            XposedEntry.log("QQSettingEntry: provider query failed: " + t);
        }
        return result;
    }

    private static List<String> findItems(DexKitBridge bridge) {
        List<String> result = new ArrayList<>();
        try {
            List<ClassData> list = bridge.findClass(FindClass.create()
                    .searchPackages("com.tencent.mobileqq.setting.processor")
                    .matcher(ClassMatcher.create().usingStrings("context", "leftText")));
            addNames(result, list);
            if (!result.isEmpty()) {
                XposedEntry.log("QQSettingEntry: DexKit items(package)=" + result);
            }
        } catch (Throwable t) {
            XposedEntry.log("QQSettingEntry: item package query failed: " + t);
        }
        try {
            List<ClassData> list = bridge.findClass(FindClass.create()
                    .matcher(ClassMatcher.create().usingStrings(
                            "context", "leftText", "SimpleItemProcessor")));
            addNames(result, list);
            if (!result.isEmpty()) {
                XposedEntry.log("QQSettingEntry: DexKit items(broad)=" + result);
            }
        } catch (Throwable t) {
            XposedEntry.log("QQSettingEntry: item broad query failed: " + t);
        }
        return result;
    }

    private static void addNames(List<String> out, List<ClassData> list) {
        if (list == null) return;
        for (ClassData data : list) {
            if (data == null) continue;
            String name = data.getName();
            if (name != null && !name.isEmpty() && !out.contains(name)) {
                out.add(name);
            }
        }
    }

    private static List<String> distinct(List<String> input) {
        List<String> out = new ArrayList<>();
        for (String name : input) {
            if (name != null && !name.isEmpty() && !out.contains(name)) {
                out.add(name);
            }
        }
        return out;
    }

    private static final class EntryHook extends XC_MethodHook {
        private final Class<?> itemClass;

        EntryHook(Class<?> itemClass) {
            this.itemClass = itemClass;
        }

        @Override
        protected void afterHookedMethod(MethodHookParam param) {
            try {
                Object result = param.getResult();
                if (!(result instanceof List)) return;
                @SuppressWarnings("unchecked")
                List<Object> list = (List<Object>) result;
                if (list.isEmpty()) return;
                synchronized (INJECTED_LISTS) {
                    if (INJECTED_LISTS.contains(list)) return;
                    INJECTED_LISTS.add(list);
                }
                Context context = null;
                if (param.args != null && param.args.length > 0 && param.args[0] instanceof Context) {
                    context = (Context) param.args[0];
                }
                if (context == null) return;

                addEntry(list, context);
            } catch (Throwable t) {
                ModuleStatus.setEntryStatus("注入失败",
                        t.getClass().getSimpleName() + ": " + t.getMessage());
                XposedEntry.logError("QQSettingEntry inject failed", t);
            }
        }

        private void addEntry(List<Object> list, Context context) throws Exception {
            int iconRes = 0;
            try {
                iconRes = context.getResources().getIdentifier(
                        "qui_delete_light_selector", "drawable", "com.tencent.mobileqq");
            } catch (Throwable ignored) {}
            if (iconRes == 0) {
                iconRes = android.R.drawable.ic_dialog_info;
            }

            Object item = makeItem(itemClass, context, ITEM_ORDER, ITEM_TITLE, iconRes);
            setClickListener(item, context);

            Object template = list.get(0);
            Class<?> groupClass = template.getClass();
            Object group;
            try {
                group = newInstanceWithArgs(groupClass, Arrays.asList(item), GROUP_TITLE, "", 0, null);
            } catch (NoSuchMethodException e) {
                group = newInstanceWithArgs(groupClass, Arrays.asList(item), GROUP_TITLE, "", 0);
            }

            int index = Math.min(1, list.size());
            list.add(index, group);
            ModuleStatus.setEntryStatus("已注入", "打开 QQ -> 设置即可查看");
            XposedEntry.log("QQSettingEntry: injected entry at index " + index);
        }
    }

    private static Object makeItem(Class<?> itemClass, Context context,
                                   int order, String title, int iconRes) throws Exception {
        try {
            return newInstanceWithArgs(itemClass, context, order, title, iconRes, null);
        } catch (NoSuchMethodException ignored) {
            return newInstanceWithArgs(itemClass, context, order, title, iconRes);
        }
    }

    private static void setClickListener(Object item, final Context context) throws Exception {
        Method setter = null;
        for (Class<?> c = item.getClass(); c != null && c != Object.class; c = c.getSuperclass()) {
            for (Method method : c.getDeclaredMethods()) {
                if (method.getParameterCount() != 1) continue;
                String paramName = method.getParameterTypes()[0].getName();
                if (!"kotlin.jvm.functions.Function0".equals(paramName)) continue;
                if (method.getReturnType() == void.class) {
                    setter = method;
                    break;
                }
                if (setter == null) setter = method;
            }
            if (setter != null && setter.getReturnType() == void.class) break;
        }
        if (setter == null) {
            throw new NoSuchMethodException("Function0 setter not found in " + item.getClass().getName());
        }
        setter.setAccessible(true);
        Class<?> functionType = setter.getParameterTypes()[0];
        ClassLoader loader = functionType.getClassLoader();
        if (loader == null) loader = QQSettingEntry.class.getClassLoader();
        Object proxy = Proxy.newProxyInstance(loader, new Class<?>[]{functionType},
                new ClickHandler(context));
        setter.invoke(item, proxy);
    }

    private static final class ClickHandler implements InvocationHandler {
        private final Context context;

        ClickHandler(Context context) {
            this.context = context;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            String name = method.getName();
            if ("invoke".equals(name)) {
                showStatusDialog(context);
                return kotlinUnit();
            }
            if ("toString".equals(name)) return "QQEnhancedBypassStatus";
            if ("hashCode".equals(name)) return System.identityHashCode(proxy);
            if ("equals".equals(name)) return proxy == (args != null && args.length > 0 ? args[0] : null);
            return null;
        }

        private Object kotlinUnit() {
            try {
                ClassLoader loader = context.getClassLoader();
                if (loader == null) loader = QQSettingEntry.class.getClassLoader();
                Class<?> unitClass = Class.forName("kotlin.Unit", false, loader);
                return unitClass.getField("INSTANCE").get(null);
            } catch (Throwable ignored) {
                return null;
            }
        }
    }

    private static void showStatusDialog(final Context context) {
        new Handler(Looper.getMainLooper()).post(new Runnable() {
            @Override
            public void run() {
                final String text = ModuleStatus.buildStatusText(context);
                try {
                    AlertDialog.Builder builder = new AlertDialog.Builder(context);
                    builder.setTitle("QQEnhancedBypass 状态");

                    ScrollView scrollView = new ScrollView(context);
                    TextView textView = new TextView(context);
                    float density = context.getResources().getDisplayMetrics().density;
                    int padH = Math.round(18 * density);
                    int padV = Math.round(8 * density);
                    textView.setPadding(padH, padV, padH, padV);
                    textView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
                    textView.setTypeface(Typeface.MONOSPACE);
                    textView.setTextIsSelectable(true);
                    textView.setText(text);
                    scrollView.addView(textView, new ViewGroup.LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT,
                            ViewGroup.LayoutParams.WRAP_CONTENT));
                    builder.setView(scrollView);
                    builder.setPositiveButton("关闭", null);
                    builder.setNeutralButton("复制状态", (dialog, which) -> {
                        try {
                            ClipboardManager cm = (ClipboardManager)
                                    context.getSystemService(Context.CLIPBOARD_SERVICE);
                            if (cm != null) {
                                cm.setPrimaryClip(ClipData.newPlainText(
                                        "QQEnhancedBypass status", text));
                            }
                        } catch (Throwable ignored) {}
                    });
                    builder.show();
                } catch (Throwable t) {
                    XposedEntry.logError("QQSettingEntry dialog failed", t);
                    try {
                        Toast.makeText(context, text, Toast.LENGTH_LONG).show();
                    } catch (Throwable ignored) {}
                }
            }
        });
    }

    private static Object newInstanceWithArgs(Class<?> clazz, Object... args) throws Exception {
        for (Constructor<?> ctor : clazz.getDeclaredConstructors()) {
            Class<?>[] params = ctor.getParameterTypes();
            if (params.length != args.length) continue;
            boolean compatible = true;
            for (int i = 0; i < params.length; i++) {
                if (!isCompatible(params[i], args[i])) {
                    compatible = false;
                    break;
                }
            }
            if (!compatible) continue;
            ctor.setAccessible(true);
            try {
                return ctor.newInstance(args);
            } catch (InvocationTargetException e) {
                Throwable cause = e.getCause() != null ? e.getCause() : e;
                throw new RuntimeException(cause);
            }
        }
        StringBuilder constructors = new StringBuilder();
        for (Constructor<?> ctor : clazz.getDeclaredConstructors()) {
            constructors.append(Arrays.toString(ctor.getParameterTypes())).append(' ');
        }
        throw new NoSuchMethodException("No constructor for " + Arrays.toString(args)
                + " in " + clazz.getName() + " constructors: " + constructors);
    }

    private static boolean isCompatible(Class<?> param, Object arg) {
        if (arg == null) return !param.isPrimitive();
        if (param.isInstance(arg)) return true;
        if (arg instanceof Integer) return param == int.class || param == Integer.class;
        if (arg instanceof Long) return param == long.class || param == Long.class;
        if (arg instanceof Boolean) return param == boolean.class || param == Boolean.class;
        if (arg instanceof Short) return param == short.class || param == Short.class;
        if (arg instanceof Byte) return param == byte.class || param == Byte.class;
        if (arg instanceof Character) return param == char.class || param == Character.class;
        if (arg instanceof Float) return param == float.class || param == Float.class;
        if (arg instanceof Double) return param == double.class || param == Double.class;
        return false;
    }
}