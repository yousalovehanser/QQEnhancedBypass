package io.github.xalsace.qqbypass;

import android.content.Context;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.detector.DexKitDetector;
import io.github.xalsace.qqbypass.hooks.ProtectionShieldHook;
import io.github.xalsace.qqbypass.hooks.UnifiedHookCoordinator;
import io.github.xalsace.qqbypass.utils.KickCapture;
import io.github.xalsace.qqbypass.utils.ReportCapture;

/**
 * In-memory module state used by the QQ settings status entry, plus a
 * best-effort on-disk session log that survives QQ being killed/kicked back to
 * the login screen.
 *
 * Files live in the host app's private files dir:
 *   files/qeb_logs/session.log   current main-process session
 *   files/qeb_logs/prev1.log     previous main-process session
 *   files/qeb_logs/prev2.log     session before that
 *   files/qeb_logs/last_kick.txt last observed local kick record
 */
public final class ModuleStatus {
    private static final int MAX_LOGS = 400;
    private static final int MAX_PENDING = 400;
    private static final int MAX_PREV_LINES = 300;
    private static final int MAX_CURRENT_EXPORT_LINES = 800;
    private static final ArrayDeque<String> LOGS = new ArrayDeque<>();
    private static final ArrayDeque<String> PENDING = new ArrayDeque<>();
    private static final SimpleDateFormat TIME_FORMAT =
            new SimpleDateFormat("HH:mm:ss", Locale.US);
    private static final SimpleDateFormat FULL_TIME_FORMAT =
            new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US);

    private static volatile boolean loaded;
    private static volatile boolean mainProcess;
    private static volatile String processName = "";
    private static volatile String entryStatus = "未注入";
    private static volatile String entryDetail = "";

    private static Context appContext;
    private static File logDir;
    private static File sessionFile;
    private static File subFile;
    private static File prev1File;
    private static File prev2File;
    private static File lastKickFile;
    private static File serverKickFile;
    private static boolean storageReady;
    private static boolean sessionRotated;
    private static String lastKickRecord;

    private static final Set<String> SEEN_MESSAGES = new HashSet<>();
    private static final AtomicInteger FEKIT_MANIFEST_BLOCKS = new AtomicInteger();

    private ModuleStatus() {}

    public static synchronized void markLoaded(String process, boolean isMain) {
        processName = process == null ? "" : process;
        mainProcess = isMain;
        loaded = true;
    }

    /** Attach the host Context so logs can be persisted to the app's private files dir. */
    public static synchronized void attachContext(Context context) {
        if (context == null) return;
        try {
            Context app = context.getApplicationContext();
            appContext = app != null ? app : context;
        } catch (Throwable ignored) {
            appContext = context;
        }
        tryInitStorageLocked();
    }

    public static File getLogDir() {
        return logDir;
    }

    private static Context resolveCurrentApplication() {
        try {
            Class<?> at = Class.forName("android.app.ActivityThread");
            java.lang.reflect.Method m = at.getMethod("currentApplication");
            Object app = m.invoke(null);
            if (app instanceof Context) return (Context) app;
        } catch (Throwable ignored) {}
        return null;
    }

    private static void tryInitStorageLocked() {
        if (storageReady) return;
        if (appContext == null) appContext = resolveCurrentApplication();
        if (appContext == null) return;
        try {
            Context app = appContext.getApplicationContext();
            if (app != null) appContext = app;
            File base = appContext.getFilesDir();
            if (base == null) return;
            File dir = new File(base, "qeb_logs");
            if (!dir.exists() && !dir.mkdirs()) return;
            logDir = dir;
            try { KickCapture.attachLogDir(dir); } catch (Throwable ignored) {}
            try { ReportCapture.attachLogDir(dir); } catch (Throwable ignored) {}
            // 1.0.36: :MSF subprocess persists the server force-offline signal here
            // so the main-process status export can show it even when the main
            // process never reaches a local KICK_TO_LOGIN intent.
            serverKickFile = new File(dir, "last_server_kick.txt");
            if (!mainProcess) {
                // 1.0.34: subprocesses (:MSF etc.) run FEKit/QSec/sign hooks too;
                // persist their logs separately so export from the main process
                // can show them. Each sub process starts a fresh file per launch.
                String p = processName == null ? "sub" : processName;
                int idx = p.indexOf(':');
                String tag = idx >= 0 ? p.substring(idx + 1) : p;
                tag = tag.replaceAll("[^A-Za-z0-9_.-]", "_");
                if (tag.isEmpty()) tag = "sub";
                subFile = new File(dir, "sub_" + tag + ".log");
                storageReady = true;
                if (!sessionRotated) {
                    sessionRotated = true;
                    try { new FileOutputStream(subFile, false).close(); } catch (Throwable ignored) {}
                    appendLineLocked(subFile,
                            "===== QEB sub session " + FULL_TIME_FORMAT.format(new Date())
                                    + " | v" + BuildConfig.VERSION_NAME + " | "
                                    + processName + " =====", false);
                }
                flushPendingLocked();
                return;
            }
            sessionFile = new File(dir, "session.log");
            prev1File = new File(dir, "prev1.log");
            prev2File = new File(dir, "prev2.log");
            lastKickFile = new File(dir, "last_kick.txt");
            storageReady = true;

            if (!sessionRotated) {
                sessionRotated = true;
                rotateSessionFilesLocked();
                appendLineLocked(sessionFile,
                        "===== QEB session " + FULL_TIME_FORMAT.format(new Date())
                                + " | v" + BuildConfig.VERSION_NAME + " | "
                                + processName + " =====", false);
            }
            if (lastKickRecord == null || lastKickRecord.trim().isEmpty()) {
                loadLastKickLocked();
            } else {
                writeLastKickLocked(lastKickRecord);
            }
            flushPendingLocked();
        } catch (Throwable ignored) {
            storageReady = false;
        }
    }

    private static void rotateSessionFilesLocked() {
        try {
            if (prev1File.exists()) {
                if (prev2File.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    prev2File.delete();
                }
                //noinspection ResultOfMethodCallIgnored
                prev1File.renameTo(prev2File);
            }
            if (sessionFile.exists()) {
                if (sessionFile.length() > 0L) {
                    //noinspection ResultOfMethodCallIgnored
                    sessionFile.renameTo(prev1File);
                } else {
                    //noinspection ResultOfMethodCallIgnored
                    sessionFile.delete();
                }
            }
        } catch (Throwable ignored) {}
    }

    private static void flushPendingLocked() {
        File target = mainProcess ? sessionFile : subFile;
        if (target == null) return;
        while (!PENDING.isEmpty()) {
            String line = PENDING.removeFirst();
            appendLineLocked(target, line, mainProcess && isKickRelated(line));
        }
    }

    public static synchronized void addLog(String message) {
        String msg = message == null ? "" : message;
        if (msg.trim().isEmpty()) return;
        if (isFekitManifestBlock(msg)) {
            FEKIT_MANIFEST_BLOCKS.incrementAndGet();
            return;
        }
        if (isUnneededLog(msg)) return;
        boolean keepRepeats = isKickRelated(msg);
        if (!keepRepeats && msg.startsWith("[NDIAG]")) {
            String cat = ndiagCategory(msg);
            if ("deep".equals(cat) || "hook".equals(cat)) keepRepeats = true;
        }
        if (!keepRepeats && !SEEN_MESSAGES.add(normalizeForDedup(msg))) {
            // 1.0.47: drop duplicate information silently; no throttle summary lines.
            return;
        }
        rawEmitLocked(msg);
    }

    private static boolean isUnneededLog(String msg) {
        if (msg == null) return true;
        if (msg.startsWith("[日志节流]")) return true;
        if (msg.startsWith("[shield] hid memory ")) return true;
        if (msg.startsWith("[shield] filter stream line")) return true;
        if (msg.startsWith("File.exists blocked: ")) return true;
        if (msg.startsWith("Neutralized Runtime.exec root probe: ")) return true;
        if (msg.startsWith("Package query blocked: ")) return true;
        if (msg.startsWith("Intercepted Wlogin device fingerprint")) return true;
        if (msg.startsWith("[FEKIT-TRACE]")) {
            return !(msg.contains("hooks installed") || msg.contains("hook fail")
                    || msg.contains("not found") || msg.contains("error"));
        }
        if (msg.startsWith("[NDIAG]")) {
            String cat = ndiagCategory(msg);
            if ("dl".equals(cat)) return true;
            if ("proc".equals(cat) && (msg.contains("intercepted ")
                    || msg.contains("hid maps:")
                    || msg.contains("hid maps total=")
                    || msg.contains("hidden access:")
                    || msg.contains("hid smaps total="))) return true;
            if ("fekit".equals(cat) && msg.contains("strstr-check")) return true;
            if ("fekit".equals(cat) && isFekitManifestBlock(msg)) return true;
            // Native diag prefixes repeated observations with xN. Keep xN only
            // for deep/hook diagnostics; other xN categories are duplicate noise.
            if (!"deep".equals(cat) && !"hook".equals(cat) && ndiagRepeatCount(msg) > 1) return true;
        }
        return false;
    }

    private static String normalizeForDedup(String msg) {
        String s = msg;
        if (s.startsWith("[NDIAG]")) {
            s = s.replaceFirst("^\\[NDIAG\\] x\\d+ ", "[NDIAG] ");
        }
        s = s.replaceAll("#\\d+$", "#N");
        s = s.replaceAll("\\bpid=\\d+", "pid=N");
        s = s.replaceAll("/proc/\\d+/", "/proc/PID/");
        return s;
    }

    private static boolean isFekitManifestBlock(String msg) {
        if (msg == null || !msg.startsWith("[NDIAG]")) return false;
        if (!"fekit".equals(ndiagCategory(msg))) return false;
        return msg.contains("strcmp BLOCK")
                && (msg.contains("META-INF/MANIFEST.MF") || msg.contains("qself.dat"));
    }

    private static int ndiagRepeatCount(String msg) {
        try {
            String rest = msg.substring(7).trim();
            if (rest.startsWith("x")) {
                int sp = rest.indexOf(' ');
                if (sp > 1) return Integer.parseInt(rest.substring(1, sp));
            }
        } catch (Throwable ignored) {}
        return 1;
    }

    private static boolean shouldSkipExportLine(String line, Set<String> seen) {
        if (line == null || line.isEmpty()) return false;
        String msg = line;
        if (line.length() >= 9 && line.charAt(2) == ':' && line.charAt(5) == ':'
                && line.charAt(8) == ' ') {
            msg = line.substring(9);
        }
        if (isFekitManifestBlock(msg)) return true;
        if (isUnneededLog(msg)) return true;
        if (isKickRelated(msg)) return false;
        if (msg.startsWith("[NDIAG]")) {
            String cat = ndiagCategory(msg);
            if ("deep".equals(cat) || "hook".equals(cat)) return false;
        }
        return !seen.add(normalizeForDedup(msg));
    }

    private static String ndiagCategory(String msg) {
        String rest = msg.substring(7).trim(); // after "[NDIAG]"
        if (rest.startsWith("x")) {
            int sp = rest.indexOf(' ');
            if (sp > 0) rest = rest.substring(sp + 1).trim();
        }
        if (rest.startsWith("[")) {
            int end = rest.indexOf(']');
            if (end > 1) return rest.substring(1, end);
        }
        return "";
    }

    private static boolean isKickRelated(String message) {
        if (message == null) return false;
        String l = message.toLowerCase(Locale.ROOT);
        // 1.0.35: only real kick observations/suppressions count. In 1.0.34
        // any LoginActivity.onResume/onCreate/execStartActivity line (e.g.
        // tapping the kick notification later) overwrote last_kick.txt.
        if (l.contains("observed ntkickprocessor")
                || l.contains("observed ntlogin ticket kick")
                || l.contains("observed uidserviceimpl.kicktologinpage")
                || l.contains("blocked kick worker")
                || l.contains("kick suppressed")
                || l.contains("w21")) {
            return true;
        }
        // Server force-offline / KICK_TO_LOGIN intent lines only.
        if (l.contains("action=mqq.intent.action.kick_to_login")) return true;
        if (l.contains("rspmsfforceoffline") || l.contains("dispatchEvent cmd=onkicked".toLowerCase(Locale.ROOT))) {
            return true;
        }
        if (l.contains("[diag] notification posted")
                && (l.contains("下线") || l.contains("失效") || l.contains("异常"))) {
            return true;
        }
        return false;
    }

    private static void rawEmitLocked(String message) {
        Date now = new Date();
        String line = TIME_FORMAT.format(now) + " " + (message == null ? "" : message);
        LOGS.addLast(line);
        while (LOGS.size() > MAX_LOGS) {
            LOGS.removeFirst();
        }

        boolean important = isKickRelated(message);
        if (mainProcess && important) {
            lastKickRecord = FULL_TIME_FORMAT.format(now) + " " + (message == null ? "" : message);
            if (storageReady) writeLastKickLocked(lastKickRecord);
        }

        if (!mainProcess) {
            // 1.0.34: persist subprocess (:MSF etc.) logs to sub_<proc>.log
            if (!storageReady) tryInitStorageLocked();
            if (storageReady && important && isServerKickSignal(message)) {
                writeTextFileLocked(serverKickFile,
                        FULL_TIME_FORMAT.format(now) + " [" + processName + "] "
                                + (message == null ? "" : message));
            }
            if (storageReady && subFile != null) {
                try {
                    if (subFile.length() > 400 * 1024L) {
                        File old = new File(subFile.getParentFile(), subFile.getName() + ".old");
                        if (old.exists()) old.delete();
                        //noinspection ResultOfMethodCallIgnored
                        subFile.renameTo(old);
                    }
                } catch (Throwable ignored) {}
                appendLineLocked(subFile, line, false);
            } else {
                PENDING.addLast(line);
                while (PENDING.size() > MAX_PENDING) PENDING.removeFirst();
            }
            return;
        }
        if (!storageReady) tryInitStorageLocked();
        if (storageReady && sessionFile != null) {
            appendLineLocked(sessionFile, line, important);
        } else {
            PENDING.addLast(line);
            while (PENDING.size() > MAX_PENDING) {
                PENDING.removeFirst();
            }
        }
    }

    private static void appendLineLocked(File file, String line, boolean sync) {
        if (file == null) return;
        FileOutputStream out = null;
        try {
            File parent = file.getParentFile();
            if (parent != null && !parent.exists()) {
                //noinspection ResultOfMethodCallIgnored
                parent.mkdirs();
            }
            out = new FileOutputStream(file, true);
            out.write((line + "\n").getBytes(StandardCharsets.UTF_8));
            out.flush();
            if (sync) out.getFD().sync();
        } catch (Throwable ignored) {
        } finally {
            if (out != null) {
                try { out.close(); } catch (Throwable ignored) {}
            }
        }
    }

    private static void writeLastKickLocked(String record) {
        if (lastKickFile == null || record == null) return;
        FileOutputStream out = null;
        try {
            out = new FileOutputStream(lastKickFile, false);
            out.write(record.getBytes(StandardCharsets.UTF_8));
            out.flush();
            out.getFD().sync();
        } catch (Throwable ignored) {
        } finally {
            if (out != null) {
                try { out.close(); } catch (Throwable ignored) {}
            }
        }
    }

    /** 1.0.36: server force-offline lines observed in :MSF / sub processes. */
    private static boolean isServerKickSignal(String message) {
        if (message == null) return false;
        String l = message.toLowerCase(Locale.ROOT);
        return l.contains("rspmsfforceoffline")
                || l.contains("dispatchEvent cmd=onkicked".toLowerCase(Locale.ROOT));
    }

    private static void writeTextFileLocked(File file, String text) {
        if (file == null || text == null) return;
        FileOutputStream out = null;
        try {
            out = new FileOutputStream(file, false);
            out.write(text.getBytes(StandardCharsets.UTF_8));
            out.flush();
            out.getFD().sync();
        } catch (Throwable ignored) {
        } finally {
            if (out != null) {
                try { out.close(); } catch (Throwable ignored) {}
            }
        }
    }

    /**
     * 1.0.38: raw byte reader used for our own log files / saved state.
     * BufferedReader.readLine is hooked by the stream shield (to hide hook
     * markers from QQ); reading our own files through it turned lines such as
     * "DexKit enabled..." into "#" in exported logs. This helper bypasses it.
     */
    private static String readRawText(File file, long maxBytes, boolean tail) {
        if (file == null || !file.isFile() || maxBytes <= 0) return "";
        FileInputStream in = null;
        try {
            long len = file.length();
            if (len <= 0) return "";
            long toRead = Math.min(len, maxBytes);
            long skip = len - toRead;
            byte[] buf = new byte[(int) toRead];
            in = new FileInputStream(file);
            long skipped = 0;
            while (skipped < skip) {
                long sk = in.skip(skip - skipped);
                if (sk <= 0) break;
                skipped += sk;
            }
            int off = 0;
            while (off < buf.length) {
                int r = in.read(buf, off, buf.length - off);
                if (r <= 0) break;
                off += r;
            }
            String text = new String(buf, 0, off, StandardCharsets.UTF_8);
            if (tail && skip > 0) {
                int nl = text.indexOf('\n');
                if (nl >= 0) text = text.substring(nl + 1);
            }
            return text;
        } catch (Throwable t) {
            return "";
        } finally {
            if (in != null) {
                try { in.close(); } catch (Throwable ignored) {}
            }
        }
    }

    private static List<String> splitLines(String text) {
        List<String> out = new ArrayList<>();
        if (text == null || text.isEmpty()) return out;
        int start = 0;
        int n = text.length();
        for (int i = 0; i < n; i++) {
            if (text.charAt(i) == '\n') {
                int end = i;
                if (end > start && text.charAt(end - 1) == '\r') end--;
                out.add(text.substring(start, end));
                start = i + 1;
            }
        }
        if (start < n) {
            int end = n;
            if (end > start && text.charAt(end - 1) == '\r') end--;
            out.add(text.substring(start, end));
        }
        return out;
    }

    private static String readSmallTextLocked(File file) {
        String text = readRawText(file, 64 * 1024L, false);
        if (text.isEmpty()) return "";
        StringBuilder sb = new StringBuilder();
        boolean first = true;
        for (String line : splitLines(text)) {
            if (!first) sb.append('\n');
            sb.append(line);
            first = false;
        }
        return sb.toString().trim();
    }

    private static void loadLastKickLocked() {
        if (lastKickFile == null || !lastKickFile.isFile()) return;
        try {
            String raw = readRawText(lastKickFile, 64 * 1024L, false);
            if (raw.isEmpty()) return;
            StringBuilder sb = new StringBuilder();
            boolean first = true;
            for (String line : splitLines(raw)) {
                if (!first) sb.append('\n');
                sb.append(line);
                first = false;
            }
            String text = sb.toString().trim();
            if (!text.isEmpty() && isKickRelated(text)) lastKickRecord = text;
        } catch (Throwable ignored) {
        }
    }

    public static synchronized void flushPersistentLog(Context context) {
        attachContext(context);
        if (!storageReady || sessionFile == null) return;
        FileOutputStream out = null;
        try {
            out = new FileOutputStream(sessionFile, true);
            out.flush();
            out.getFD().sync();
        } catch (Throwable ignored) {
        } finally {
            if (out != null) {
                try { out.close(); } catch (Throwable ignored) {}
            }
        }
    }

    private static String readTailLocked(File file, int maxLines) {
        if (file == null || !file.isFile() || maxLines <= 0) return "";
        ArrayDeque<String> tail = new ArrayDeque<>();
        try {
            // Tail read up to 4 MB raw bytes, bypassing the hooked readLine.
            String raw = readRawText(file, 4L * 1024 * 1024, true);
            Set<String> seen = new HashSet<>();
            for (String line : splitLines(raw)) {
                if (shouldSkipExportLine(line, seen)) continue;
                tail.addLast(line);
                while (tail.size() > maxLines) tail.removeFirst();
            }
        } catch (Throwable ignored) {
        }
        StringBuilder sb = new StringBuilder();
        for (String line : tail) sb.append(line).append('\n');
        return sb.toString();
    }

    private static String lastKickSummaryLocked() {
        if (lastKickRecord == null || lastKickRecord.trim().isEmpty()) {
            return "未捕获到下线/踢线事件";
        }
        String s = lastKickRecord.trim();
        return s.length() > 260 ? s.substring(0, 260) + "..." : s;
    }

    private static String readHeadTailLocked(File file, int headLines, int tailLines) {
        if (file == null || !file.isFile()) return "";
        List<String> all = new ArrayList<>();
        try {
            // 8 MB raw window (tail-aligned if larger); bypasses hooked readLine.
            String raw = readRawText(file, 8L * 1024 * 1024, true);
            Set<String> seen = new HashSet<>();
            for (String line : splitLines(raw)) {
                if (!shouldSkipExportLine(line, seen)) all.add(line);
            }
            if (all.size() > 12000) {
                all = new ArrayList<>(all.subList(all.size() - 12000, all.size()));
            }
        } catch (Throwable ignored) {
        }
        if (all.isEmpty()) return "";
        if (all.size() <= headLines + tailLines + 2) {
            StringBuilder sb = new StringBuilder();
            for (String line : all) sb.append(line).append('\n');
            return sb.toString();
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < headLines; i++) sb.append(all.get(i)).append('\n');
        sb.append("…（中间省略 ").append(all.size() - headLines - tailLines)
                .append(" 行）…\n");
        for (int i = all.size() - tailLines; i < all.size(); i++) {
            sb.append(all.get(i)).append('\n');
        }
        return sb.toString();
    }

    private static String subProcessesTextLocked(int headLines, int tailLines) {
        if (logDir == null) return "";
        File[] files = logDir.listFiles();
        if (files == null) return "";
        List<File> subs = new ArrayList<>();
        for (File f : files) {
            if (f != null && f.isFile() && f.getName().startsWith("sub_")) subs.add(f);
        }
        if (subs.isEmpty()) return "";
        Collections.sort(subs, (a, b) -> a.getName().compareTo(b.getName()));
        StringBuilder sb = new StringBuilder();
        for (File f : subs) {
            String t = readHeadTailLocked(f, headLines, tailLines);
            if (t.isEmpty()) continue;
            if (sb.length() > 0) sb.append('\n');
            sb.append("【").append(f.getName()).append("】\n").append(t);
        }
        return sb.toString();
    }

    private static String previousSessionsTextLocked(int maxLines) {
        String p1 = readTailLocked(prev1File, maxLines);
        String p2 = readTailLocked(prev2File, Math.max(60, maxLines / 2));
        StringBuilder sb = new StringBuilder();
        if (!p1.isEmpty()) {
            sb.append("【上一会话】\n").append(p1);
        }
        if (!p2.isEmpty()) {
            if (sb.length() > 0) sb.append('\n');
            sb.append("【上上会话】\n").append(p2);
        }
        if (sb.length() == 0) return "（暂无落盘的历史会话日志）\n";
        return sb.toString();
    }

    public static synchronized String getLastKickSummary(Context context) {
        attachContext(context);
        return lastKickSummaryLocked();
    }

    public static synchronized String getPreviousSessionsText(Context context) {
        attachContext(context);
        return previousSessionsTextLocked(MAX_PREV_LINES);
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

    /**
     * 1.0.38: status block only (no log tail). Used by the "复制状态" button so
     * the clipboard copy stays short enough to paste; the complete status +
     * logs goes into the exported .txt file.
     */
    public static synchronized String buildStatusHeaderText(Context context) {
        attachContext(context);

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
        sb.append("宿主版本适配：").append(HookConfig.getHostProfileLabel())
                .append("（9.3.50 / 9.2.66 自动选择定点 Hook）\n");
        try {
            sb.append("隐藏包开关：").append(ProtectionShieldHook.isHidePackagesActive() ? "开启" : "关闭")
                    .append(" / 自动发现内嵌模块：").append(ProtectionShieldHook.getAutoHiddenModulesCount()).append('\n');
        } catch (Throwable ignored) {}
        sb.append("安全链路 Hook：").append(HookConfig.ENABLE_SECURITY_HOOKS ? "已开启" : "已关闭")
                .append("（FEKit Java=").append(HookConfig.isFekitHooksActive() ? "开" : "关")
                .append(", Native=").append(HookConfig.isNativeSecurityHooksActive() ? "开" : "关")
                .append(", Turing=").append(HookConfig.isTuringHooksActive() ? "开" : "关").append("）\n");
        sb.append("上报拦截：").append(HookConfig.ENABLE_REPORT_BLOCK ? "已开启" : "已关闭").append('\n');
        sb.append("LSPatch 加固：官方签名/ApplicationInfo 伪装 + Zip/Asset 过滤 + QFun 栈帧隐藏 + Native dl/readlink 过滤\n");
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
        try {
            sb.append("踢线原始包：").append(KickCapture.buildFileSummary()).append('\n');
        } catch (Throwable ignored) {}
        int manifestBlocks = FEKIT_MANIFEST_BLOCKS.get();
        if (manifestBlocks > 0) {
            sb.append("fekit 资源扫描比对拦截：").append(manifestBlocks).append(" 次（同类已合并）\n");
        }
        // 1.0.36: re-read last_kick.txt so a record written by another
        // process/earlier instance is reflected; also show the :MSF server
        // force-offline signal separately.
        loadLastKickLocked();
        sb.append("上次下线/踢线记录：").append(lastKickSummaryLocked()).append('\n');
        String serverKick = readSmallTextLocked(serverKickFile);
        if (!serverKick.isEmpty()) {
            String sk = serverKick.length() > 260 ? serverKick.substring(0, 260) + "..." : serverKick;
            sb.append("上次服务端强制下线（:MSF）：").append(sk.replace('\n', ' ')).append('\n');
        }
        return sb.toString();
    }

    /** Complete status header + current/previous/sub-process logs (for file export). */
    public static synchronized String buildStatusText(Context context) {
        StringBuilder sb = new StringBuilder();
        sb.append(buildStatusHeaderText(context));
        // 1.0.43: kick raw capture goes BEFORE the line-limited logs so a
        // force-offline push cannot be swallowed by NDIAG noise or head/tail
        // truncation of subprocess logs.
        sb.append("\n---- 踢线原始包落盘（仅最近一次踢线，原始文件保留在 kick_raw.txt / kick_packets）----\n");
        try {
            String kickText = KickCapture.buildExportTail();
            sb.append(kickText == null || kickText.isEmpty() ? "（暂无踢线原始包捕获）\n" : kickText);
        } catch (Throwable t) {
            sb.append("（读取失败：").append(t.getClass().getSimpleName()).append("）\n");
        }
        sb.append("\n---- 本次会话日志（落盘保留，最多 ")
                .append(MAX_CURRENT_EXPORT_LINES).append(" 行）----\n");
        if (storageReady && sessionFile != null && sessionFile.isFile()) {
            String currentText = readTailLocked(sessionFile, MAX_CURRENT_EXPORT_LINES);
            sb.append(currentText.isEmpty() ? "（暂无落盘日志）\n" : currentText);
        } else {
            sb.append(getLogsText());
        }
        sb.append("\n---- 历史会话日志（落盘保留）----\n");
        sb.append(previousSessionsTextLocked(MAX_PREV_LINES));
        String subText = subProcessesTextLocked(150, 600);
        if (!subText.isEmpty()) {
            sb.append("\n---- 子进程日志（:MSF 等，每文件头 150 行 + 尾 600 行）----\n");
            sb.append(subText);
        }
        sb.append("\n---- 环境上报捕获（仅上报时刻内容，最近约 300KB）----\n");
        try {
            String envText = ReportCapture.buildExportTail();
            sb.append(envText == null || envText.isEmpty() ? "（暂无上报内容捕获）\n" : envText);
        } catch (Throwable t) {
            sb.append("（读取失败：").append(t.getClass().getSimpleName()).append("）\n");
        }
        return sb.toString();
    }
}
