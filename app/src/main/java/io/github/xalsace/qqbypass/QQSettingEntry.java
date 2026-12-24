package io.github.xalsace.qqbypass;

import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.Typeface;
import android.os.Handler;
import android.os.Looper;
import android.util.TypedValue;
import android.view.ViewGroup;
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

    private QQSettingEntry() {}

    public static void install(XC_LoadPackage.LoadPackageParam lpparam, Context context) {
        synchronized (QQSettingEntry.class) {
            if (installed) return;
            installed = true;
        }
        try {
            String providerName = null;
            String itemName = null;
            DexKitBridge bridge = DexKitDetector.isReady() ? DexKitDetector.getBridge() : null;
            if (bridge != null) {
                providerName = findProvider(bridge);
                itemName = findItem(bridge);
            }
            if (providerName == null) {
                providerName = findKnownProvider(lpparam.classLoader);
            }
            if (itemName == null) {
                itemName = findKnownItem(lpparam.classLoader);
            }
            if (providerName == null || itemName == null) {
                String detail = "provider=" + providerName + ", item=" + itemName;
                ModuleStatus.setEntryStatus("未注入", detail);
                XposedEntry.log("QQSettingEntry: setting classes not found (" + detail + ")");
                return;
            }

            Class<?> providerClass = Class.forName(providerName, false, lpparam.classLoader);
            Class<?> itemClass = Class.forName(itemName, false, lpparam.classLoader);

            int hooked = 0;
            for (Class<?> c = providerClass; c != null && c != Object.class; c = c.getSuperclass()) {
                for (Method method : c.getDeclaredMethods()) {
                    Class<?>[] params = method.getParameterTypes();
                    if (params.length == 1
                            && Context.class.isAssignableFrom(params[0])
                            && List.class.isAssignableFrom(method.getReturnType())) {
                        try {
                            method.setAccessible(true);
                            XposedBridge.hookMethod(method, new EntryHook(itemClass));
                            hooked++;
                        } catch (Throwable t) {
                            XposedEntry.log("QQSettingEntry: hook method failed: " + t);
                        }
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

    private static String findProvider(DexKitBridge bridge) {
        try {
            List<ClassData> list = bridge.findClass(FindClass.create()
                    .searchPackages("com.tencent.mobileqq.setting.main")
                    .matcher(ClassMatcher.create().superClass(
                            "com.tencent.mobileqq.setting.processor.SettingConfigProvider")));
            String name = firstName(list);
            if (name != null) {
                XposedEntry.log("QQSettingEntry: DexKit provider=" + name);
                return name;
            }
        } catch (Throwable t) {
            XposedEntry.log("QQSettingEntry: provider query failed: " + t);
        }
        return null;
    }

    private static String findItem(DexKitBridge bridge) {
        try {
            List<ClassData> list = bridge.findClass(FindClass.create()
                    .matcher(ClassMatcher.create().usingStrings(
                            "context", "leftText", "SimpleItemProcessor")));
            String name = firstName(list);
            if (name != null) {
                XposedEntry.log("QQSettingEntry: DexKit item=" + name);
                return name;
            }
        } catch (Throwable t) {
            XposedEntry.log("QQSettingEntry: item query #1 failed: " + t);
        }
        try {
            List<ClassData> list = bridge.findClass(FindClass.create()
                    .searchPackages("com.tencent.mobileqq.setting.processor")
                    .matcher(ClassMatcher.create().usingStrings("context", "leftText")));
            String name = firstName(list);
            if (name != null) {
                XposedEntry.log("QQSettingEntry: DexKit item=" + name);
                return name;
            }
        } catch (Throwable t) {
            XposedEntry.log("QQSettingEntry: item query #2 failed: " + t);
        }
        return null;
    }

    private static String firstName(List<ClassData> list) {
        if (list == null) return null;
        for (ClassData data : list) {
            if (data != null) {
                String name = data.getName();
                if (name != null && !name.isEmpty()) return name;
            }
        }
        return null;
    }

    private static String findKnownProvider(ClassLoader classLoader) {
        String[] candidates = {
                "com.tencent.mobileqq.setting.main.NewSettingConfigProvider",
                "com.tencent.mobileqq.setting.main.MainSettingConfigProvider"
        };
        for (String name : candidates) {
            try {
                Class.forName(name, false, classLoader);
                return name;
            } catch (Throwable ignored) {}
        }
        return null;
    }

    private static String findKnownItem(ClassLoader classLoader) {
        String[] candidates = {
                "com.tencent.mobileqq.setting.processor.SimpleItemProcessor",
                "com.tencent.mobileqq.setting.processor.ItemProcessor"
        };
        for (String name : candidates) {
            try {
                Class.forName(name, false, classLoader);
                return name;
            } catch (Throwable ignored) {}
        }
        return null;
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