package io.github.xalsace.qqeb;

import android.content.Context;
import android.content.pm.PackageInfo;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.lang.reflect.Method;
import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * qqeb 精简状态与日志存储：只保留状态展示、日志环形缓存与落盘导出。
 * 落盘目录：files/qqeb_logs/
 *   session.log / prev1.log / prev2.log（主进程会话）
 *   sub_<进程后缀>.log（:MSF 等子进程）
 */
public final class ModuleStatus {
    private static final int MAX_LOGS = 400;
    private static final int MAX_EXPORT_BYTES = 256 * 1024;
    private static final String LOG_DIR_NAME = "qqeb_logs";

    private static final ArrayDeque<String> LOGS = new ArrayDeque<>();
    private static final ArrayDeque<String> PENDING = new ArrayDeque<>();
    private static final SimpleDateFormat TS = new SimpleDateFormat("HH:mm:ss.SSS", Locale.US);

    private static Context appContext;
    private static File logDir;
    private static File sessionFile;
    private static boolean storageInit = false;
    private static boolean storageAttempted = false;

    private static String processName = "";
    private static boolean mainProcess = false;
    private static boolean loaded = false;
    private static String entryStatus = "未挂载";
    private static String entryDetail = "";
    private static String[] rotationDoneFor = new String[0];

    private ModuleStatus() {}

    public static synchronized void markLoaded(String process, boolean isMain) {
        loaded = true;
        processName = process == null ? "" : process;
        mainProcess = isMain;
    }

    public static synchronized void attachContext(Context context) {
        if (context == null) return;
        appContext = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        tryInitStorageLocked();
    }

    private static Context resolveCurrentApplication() {
        try {
            Class<?> at = Class.forName("android.app.ActivityThread");
            Method m = at.getMethod("currentApplication");
            Object app = m.invoke(null);
            if (app instanceof Context) return (Context) app;
        } catch (Throwable ignored) {}
        return null;
    }

    private static String safeName(String s) {
        if (s == null) return "sub";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '_' || c == '-') {
                sb.append(c);
            }
        }
        return sb.length() == 0 ? "sub" : sb.toString();
    }

    private static void tryInitStorageLocked() {
        if (storageInit) return;
        storageAttempted = true;
        Context ctx = appContext != null ? appContext : resolveCurrentApplication();
        if (ctx == null) {
            storageAttempted = false;
            return;
        }
        appContext = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        try {
            File filesDir = appContext.getFilesDir();
            if (filesDir == null) return;
            File dir = new File(filesDir, LOG_DIR_NAME);
            if (!dir.exists() && !dir.mkdirs()) return;
            logDir = dir;

            if (mainProcess) {
                File prev1 = new File(dir, "prev1.log");
                File prev2 = new File(dir, "prev2.log");
                File session = new File(dir, "session.log");
                if (prev2.exists()) prev2.delete();
                if (prev1.exists()) prev1.renameTo(prev2);
                if (session.exists()) session.renameTo(prev1);
                sessionFile = new File(dir, "session.log");
            } else {
                int idx = processName.indexOf(':');
                String suffix = idx >= 0 ? processName.substring(idx + 1) : processName;
                sessionFile = new File(dir, "sub_" + safeName(suffix) + ".log");
            }
            storageInit = true;

            appendLineLocked(sessionFile, "===== qqeb session start " + nowFull() + " proc=" + processName + " =====");
            while (!PENDING.isEmpty()) {
                String line = PENDING.pollFirst();
                appendLineLocked(sessionFile, line);
            }
        } catch (Throwable ignored) {}
    }

    private static String nowFull() {
        return new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date());
    }

    private static String nowStamp() {
        return TS.format(new Date());
    }

    private static void appendLineLocked(File file, String line) {
        if (file == null) return;
        FileOutputStream fos = null;
        try {
            fos = new FileOutputStream(file, true);
            fos.write((line + "\n").getBytes("UTF-8"));
            fos.flush();
        } catch (Throwable ignored) {
        } finally {
            if (fos != null) {
                try { fos.close(); } catch (Throwable ignored) {}
            }
        }
    }

    public static synchronized void addLog(String message) {
        if (message == null) return;
        String line = nowStamp() + " " + message;
        LOGS.addLast(line);
        while (LOGS.size() > MAX_LOGS) LOGS.pollFirst();

        if (!storageInit && !storageAttempted) {
            tryInitStorageLocked();
        }
        if (storageInit && sessionFile != null) {
            appendLineLocked(sessionFile, line);
        } else {
            PENDING.addLast(line);
            while (PENDING.size() > MAX_LOGS) PENDING.pollFirst();
        }
    }

    public static synchronized void setEntryStatus(String status, String detail) {
        entryStatus = status == null ? "" : status;
        entryDetail = detail == null ? "" : detail;
    }

    public static synchronized String getEntryStatus() { return entryStatus; }
    public static synchronized String getEntryDetail() { return entryDetail; }
    public static synchronized String getProcessName() { return processName; }
    public static synchronized boolean isMainProcess() { return mainProcess; }
    public static synchronized String getLogDirPath() { return logDir == null ? "" : logDir.getAbsolutePath(); }
    public static String getVersion() { return BuildConfig.VERSION_NAME; }

    public static synchronized String getLogsText() {
        return getLogsTextLocked(MAX_LOGS);
    }

    private static String getLogsTextLocked(int maxLines) {
        List<String> list = new ArrayList<>(LOGS);
        int start = Math.max(0, list.size() - maxLines);
        StringBuilder sb = new StringBuilder();
        for (int i = start; i < list.size(); i++) sb.append(list.get(i)).append('\n');
        return sb.toString();
    }

    private static String readFileLimited(File file, int maxBytes) {
        if (file == null || !file.exists() || !file.isFile()) return "";
        FileInputStream fis = null;
        try {
            long len = file.length();
            long skip = Math.max(0, len - maxBytes);
            fis = new FileInputStream(file);
            if (skip > 0) {
                long skipped = 0;
                while (skipped < skip) {
                    long n = fis.skip(skip - skipped);
                    if (n <= 0) break;
                    skipped += n;
                }
            }
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = fis.read(buf)) > 0) bos.write(buf, 0, n);
            String text = new String(bos.toByteArray(), "UTF-8");
            if (skip > 0) text = "...(前文省略)...\n" + text;
            return text;
        } catch (Throwable t) {
            return "";
        } finally {
            if (fis != null) {
                try { fis.close(); } catch (Throwable ignored) {}
            }
        }
    }

    private static String hostVersion(Context context) {
        try {
            PackageInfo pi = context.getPackageManager().getPackageInfo("com.tencent.mobileqq", 0);
            return pi.versionName == null ? "?" : pi.versionName;
        } catch (Throwable t) {
            return "?";
        }
    }

    public static synchronized String buildStatusHeaderText(Context context) {
        if (!storageInit && context != null && appContext == null) {
            appContext = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        }
        if (!storageInit) tryInitStorageLocked();

        StringBuilder sb = new StringBuilder();
        sb.append("qqeb v").append(BuildConfig.VERSION_NAME).append(" 状态\n");
        sb.append("时间: ").append(nowFull()).append('\n');
        Context ctx = context != null ? context : appContext;
        sb.append("宿主: com.tencent.mobileqq");
        if (ctx != null) sb.append(" (").append(hostVersion(ctx)).append(")");
        sb.append('\n');
        sb.append("进程: ").append(processName).append(mainProcess ? "（主进程）" : "（子进程）").append('\n');
        sb.append("入口: ").append(entryStatus);
        if (entryDetail != null && entryDetail.length() > 0) sb.append(" - ").append(entryDetail);
        sb.append('\n');

        String loadErr = NativeBypass.getLoadError();
        sb.append("Native库: ").append(NativeBypass.isLibraryLoaded()
                ? "已加载 libqqeb-native.so"
                : ("未加载/加载失败" + (loadErr.length() > 0 ? " (" + loadErr + ")" : ""))).append('\n');
        sb.append("libfekit 补丁: ").append(NativeBypass.getStateLabel()).append('\n');
        long base = NativeBypass.getBase();
        sb.append("libfekit base: ").append(base == 0 ? "(未定位)" : "0x" + Long.toHexString(base)).append('\n');
        sb.append("sig校验 0x3a3258->0x3958b4: 命中 ").append(NativeBypass.getCounter(0)).append(" 次")
                .append("（原始true ").append(NativeBypass.getCounter(1))
                .append(" / 原始false ").append(NativeBypass.getCounter(2)).append("）→ 强制返回 true\n");
        sb.append("zip校验 0x3a31e8->0x395de8: 命中 ").append(NativeBypass.getCounter(3)).append(" 次")
                .append("（原始true ").append(NativeBypass.getCounter(4))
                .append(" / 原始false ").append(NativeBypass.getCounter(5)).append("）→ 强制返回 true\n");
        long err = NativeBypass.getErr();
        if (err != 0) sb.append("mprotect错误码: ").append(err).append('\n');
        sb.append("日志目录: ").append(logDir == null ? "(未初始化)" : logDir.getAbsolutePath()).append('\n');
        return sb.toString();
    }

    public static synchronized String buildStatusText(Context context) {
        StringBuilder sb = new StringBuilder();
        sb.append(buildStatusHeaderText(context));
        sb.append("\n--- 当前进程日志（最近）---\n");
        sb.append(getLogsTextLocked(MAX_LOGS));

        if (logDir != null && logDir.isDirectory()) {
            File[] files = logDir.listFiles();
            if (files != null) {
                for (File f : files) {
                    String name = f.getName();
                    if (!name.endsWith(".log") || name.equals("session.log")) continue;
                    if (sb.length() > MAX_EXPORT_BYTES) break;
                    String text = readFileLimited(f, Math.max(8192, MAX_EXPORT_BYTES / 4));
                    if (text.length() == 0) continue;
                    sb.append("\n--- ").append(name).append(" ---\n").append(text);
                }
            }
        }
        String out = sb.toString();
        if (out.length() > MAX_EXPORT_BYTES) {
            out = out.substring(out.length() - MAX_EXPORT_BYTES);
            out = "...(导出内容过长，已截断前部)...\n" + out;
        }
        return out;
    }
}