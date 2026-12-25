package io.github.xalsace.qqbypass;

import android.content.Context;

import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.Date;
import java.util.Locale;

import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.detector.DexKitDetector;
import io.github.xalsace.qqbypass.hooks.UnifiedHookCoordinator;

/**
 * In-memory module state used by the QQ settings status entry.
 * Keeps the last log lines so loading/hook failures can be inspected without adb.
 */
public final class ModuleStatus {
    private static final int MAX_LOGS = 400;
    private static final ArrayDeque<String> LOGS = new ArrayDeque<>();
    private static final SimpleDateFormat TIME_FORMAT =
            new SimpleDateFormat("HH:mm:ss", Locale.US);

    private static volatile boolean loaded;
    private static volatile boolean mainProcess;
    private static volatile String processName = "";
    private static volatile String entryStatus = "未注入";
    private static volatile String entryDetail = "";

    private ModuleStatus() {}

    public static void markLoaded(String process, boolean isMain) {
        processName = process == null ? "" : process;
        mainProcess = isMain;
        loaded = true;
    }

    public static synchronized void addLog(String message) {
        String line = TIME_FORMAT.format(new Date()) + " " + (message == null ? "" : message);
        LOGS.addLast(line);
        while (LOGS.size() > MAX_LOGS) {
            LOGS.removeFirst();
        }
    }

    public static void setEntryStatus(String status, String detail) {
        entryStatus = status == null ? "" : status;
        entryDetail = detail == null ? "" : detail;
    }

    public static synchronized String getLogsText() {
        return getLogsText(0);
    }

    /**
     * @param maxLines 0 = all buffered lines; >0 = only the most recent N lines
     */
    public static synchronized String getLogsText(int maxLines) {
        if (LOGS.isEmpty()) return "(暂无日志)";
        int total = LOGS.size();
        int skip = maxLines > 0 && total > maxLines ? total - maxLines : 0;
        StringBuilder sb = new StringBuilder();
        int index = 0;
        for (String line : LOGS) {
            if (index++ < skip) continue;
            sb.append(line).append('\n');
        }
        return sb.toString();
    }

    public static synchronized int getLogCount() {
        return LOGS.size();
    }

    public static String getVersion() {
        return BuildConfig.VERSION_NAME;
    }

    public static String getProcessName() {
        return processName;
    }

    public static boolean isMainProcess() {
        return mainProcess;
    }

    public static boolean isLoaded() {
        return loaded;
    }

    public static String getEntryStatus() {
        return entryStatus;
    }

    public static String getEntryDetail() {
        return entryDetail;
    }

    public static String buildStatusText(Context context) {
        StringBuilder sb = new StringBuilder();
        sb.append("QQEnhancedBypass 模块状态\n");
        sb.append("模块版本：").append(BuildConfig.VERSION_NAME).append("-lspatch-adapt\n");
        try {
            sb.append("宿主：").append(context.getPackageName()).append('\n');
        } catch (Throwable ignored) {}
        sb.append("进程：").append(processName);
        sb.append(mainProcess ? "（主进程）" : "（子进程）").append('\n');
        sb.append("模块入口：").append(loaded ? "已加载" : "未加载").append('\n');
        sb.append("策略模式：").append(HookConfig.getActiveModeLabel())
                .append("（").append(HookConfig.getActiveMode()).append("）\n");
        sb.append("设备指纹修改：").append(HookConfig.ENABLE_FINGERPRINT_SPOOF ? "已开启" : "已关闭").append('\n');
        sb.append("机型校准：").append(HookConfig.ENABLE_MODEL_SPOOF ? "已开启" : "已关闭");
        if (HookConfig.ENABLE_MODEL_SPOOF) {
            sb.append("（MODEL=").append(HookConfig.getActiveModel())
                    .append(", BRAND=").append(HookConfig.getActiveBrand())
                    .append(", MANUFACTURER=").append(HookConfig.getActiveManufacturer())
                    .append(", DEVICE=").append(HookConfig.getActiveDevice()).append("）");
        }
        sb.append('\n');
        if (HookConfig.ENABLE_FINGERPRINT_SPOOF) {
            try {
                sb.append("生效指纹：guid=").append(HookConfig.getFingerprintGuid())
                        .append(", android_id=").append(HookConfig.getFingerprintAndroidId())
                        .append(", mac=").append(HookConfig.getFingerprintMac())
                        .append(", qimei=").append(HookConfig.getFingerprintQimei())
                        .append(", oaid=").append(HookConfig.getFingerprintOaid())
                        .append(", serial=").append(HookConfig.getFingerprintSerial())
                        .append(", imei=").append(HookConfig.getFingerprintImei()).append('\n');
            } catch (Throwable ignored) {}
        }

        try {
            sb.append("保护等级：").append(UnifiedHookCoordinator.getProtectionLevel()).append('\n');
            sb.append("评分构成：").append(UnifiedHookCoordinator.getProtectionBreakdown()).append('\n');
            sb.append("未覆盖：").append(UnifiedHookCoordinator.getProtectionMissing()).append('\n');
        } catch (Throwable t) {
            sb.append("保护等级：读取失败（").append(t.getClass().getSimpleName()).append("）\n");
        }

        try {
            sb.append("DexKit：").append(DexKitDetector.isEnabled() ? "已启用" : "未启用");
            sb.append(DexKitDetector.isReady() ? " / 已就绪" : " / 未就绪").append('\n');
        } catch (Throwable t) {
            sb.append("DexKit：读取失败（").append(t.getClass().getSimpleName()).append("）\n");
        }

        try {
            boolean libLoaded = NativeBypass.isLibraryLoaded();
            sb.append("Native：").append(libLoaded ? "库已加载" : "库未加载");
            if (libLoaded) {
                sb.append(" / Hook ").append(NativeBypass.isHooksInstalled() ? "已安装" : "未安装");
                String status = NativeBypass.getHookStatus();
                if (status != null && !status.isEmpty()) {
                    sb.append(" / ").append(status);
                }
            }
            sb.append('\n');
        } catch (Throwable t) {
            sb.append("Native：读取失败（").append(t.getClass().getSimpleName()).append("）\n");
        }

        sb.append("设置入口：").append(entryStatus);
        if (!entryDetail.isEmpty()) {
            sb.append("（").append(entryDetail).append("）");
        }
        sb.append('\n');
        sb.append("\n---- 完整日志（缓冲 ").append(getLogCount()).append(" 行）----\n");
        sb.append(getLogsText());
        return sb.toString();
    }
}