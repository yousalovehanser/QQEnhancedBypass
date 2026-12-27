package io.github.xalsace.qqeb;

import android.util.Log;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * qqeb：只做一件事——强制 libfekit.so 自校验返回 true。
 * 保留可见状态与日志导出（QQ 设置 -> qqeb -> 状态检测，或悬浮入口）。
 * 其余 QEB 的 Java/native 检测绕过、上报拦截、指纹伪装等全部删除。
 */
public class XposedEntry implements IXposedHookLoadPackage {

    private static final String TAG = "qqeb";
    private static final String TARGET_PACKAGE = "com.tencent.mobileqq";

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
        if (!TARGET_PACKAGE.equals(lpparam.packageName)) {
            return;
        }

        boolean isMainProcess = lpparam.packageName.equals(lpparam.processName);
        ModuleStatus.markLoaded(lpparam.processName, isMainProcess);

        log("=== qqeb v" + BuildConfig.VERSION_NAME + " ===");
        log("Package: " + lpparam.packageName);
        log("Process: " + lpparam.processName + (isMainProcess ? " (main)" : " (sub)"));

        // 所有进程都启动 native 补丁轮询：libfekit 自校验在主进程和 :MSF 均可能被调用。
        try {
            NativeBypass.start();
        } catch (Throwable t) {
            logError("NativeBypass.start failed", t);
        }

        // 主进程：只保留状态入口（设置项 + 悬浮兜底），用于查看状态/导出日志。
        if (isMainProcess) {
            try {
                QQSettingEntry.install(lpparam);
            } catch (Throwable t) {
                log("QQSettingEntry provider install error: " + t.getMessage());
            }
            try {
                QQSettingEntry.installActivityFallback(lpparam);
            } catch (Throwable t) {
                log("QQSettingEntry activity fallback error: " + t.getMessage());
            }
        }
    }

    public static void log(String message) {
        ModuleStatus.addLog(message);
        Log.i(TAG, message);
    }

    public static void logError(String message, Throwable t) {
        ModuleStatus.addLog("ERROR: " + message
                + (t != null ? ": " + t.getMessage() : ""));
        Log.e(TAG, message, t);
    }
}