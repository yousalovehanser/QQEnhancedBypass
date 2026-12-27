package io.github.xalsace.qqbypass.utils;

import android.content.Context;

import java.io.File;
import java.util.ArrayDeque;
import java.util.concurrent.atomic.AtomicInteger;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

import io.github.xalsace.qqbypass.ModuleStatus;

/**
 * 1.0.40: captures ONLY the content passed to the report call at the moment it
 * is reported (no return values, no surrounding logs).
 * Each record is written as its own newline-terminated line (1.0.39 forgot
 * the newline, which glued all records together and broke tail-on-export).
 *
 * Persisted to files/qeb_logs/env_reports.log with rolling:
 *   single record <= 16 KB, current file <= 2 MB, prev1/prev2 kept (~6 MB total).
 * The "导出日志" txt includes a tail of ~300 KB of captured records.
 */
public final class ReportCapture {

    public static final int MAX_RECORD_BYTES = 16 * 1024;
    public static final int MAX_EXPORT_BYTES = 300 * 1024;
    private static final long MAX_FILE_BYTES = 2L * 1024 * 1024;
    private static final int MAX_HEX_BYTES = 6000;
    private static final int MAX_ARG_CHARS = 6000;

    private static final String FILE_NAME = "env_reports.log";
    private static final String PREV1_NAME = "env_reports.prev1.log";
    private static final String PREV2_NAME = "env_reports.prev2.log";

    private static final Object LOCK = new Object();
    private static final ArrayDeque<byte[]> PENDING = new ArrayDeque<>();
    private static final int MAX_PENDING = 100;
    private static final AtomicInteger SIGN_POINT_DROPPED = new AtomicInteger();
    private static volatile File logDir;
    private static volatile String processTag = "main";
    private static final SimpleDateFormat TIME_FORMAT =
            new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US);

    private ReportCapture() {}

    /** Called once per process from ProtectionShieldHook. */
    public static void init(String dataDir, String processName) {
        try {
            String p = processName == null ? "" : processName;
            int idx = p.indexOf(':');
            String tag;
            if (idx >= 0) {
                tag = p.substring(idx + 1);
            } else if (p.isEmpty() || "com.tencent.mobileqq".equals(p)) {
                tag = "main";
            } else {
                // 1.0.53: colon-less remote processes such as
                // com.tencent.ilink.ServiceProcess are NOT the main process.
                int dot = p.lastIndexOf('.');
                tag = dot >= 0 ? p.substring(dot + 1) : p;
            }
            tag = tag.replaceAll("[^A-Za-z0-9_.-]", "_");
            if (tag.isEmpty()) tag = "main";
            processTag = tag;
            File dir = null;
            if (dataDir != null && !dataDir.isEmpty()) {
                dir = new File(new File(dataDir, "files"), "qeb_logs");
            }
            if (dir == null) {
                Context ctx = resolveCurrentApplication();
                if (ctx != null && ctx.getFilesDir() != null) {
                    dir = new File(ctx.getFilesDir(), "qeb_logs");
                }
            }
            if (dir != null) {
                if (!dir.exists()) dir.mkdirs();
                logDir = dir;
            }
        } catch (Throwable ignored) {}
    }

    /** Share the host app's qeb_logs directory once Application is attached. */
    public static void attachLogDir(File dir) {
        if (dir == null) return;
        synchronized (LOCK) {
            try {
                if (!dir.exists()) dir.mkdirs();
                logDir = dir;
                while (!PENDING.isEmpty()) {
                    appendBytesLocked(PENDING.removeFirst());
                }
            } catch (Throwable ignored) {}
        }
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

    /** Capture a report call's arguments only. */
    public static void recordArgs(String source, String method, Object[] args) {
        try {
            if ("QSec".equals(source) && "reportLog".equals(method)
                    && args != null && args.length > 0
                    && args[0] instanceof String && "sign_point".equals(args[0])) {
                SIGN_POINT_DROPPED.incrementAndGet();
                return;
            }
            StringBuilder sb = new StringBuilder();
            sb.append('[').append(now()).append("][").append(processTag).append("] ")
                    .append(source).append('.').append(method).append(" args=");
            if (args == null || args.length == 0) {
                sb.append("[]");
            } else {
                sb.append('[');
                int max = Math.min(args.length, 12);
                for (int i = 0; i < max; i++) {
                    if (i > 0) sb.append("; ");
                    sb.append('#').append(i).append(' ');
                    Object a = args[i];
                    if (a == null) {
                        sb.append("null");
                    } else {
                        sb.append(cap(a.getClass().getName())).append(": ")
                                .append(cap(dumpArg(a)));
                    }
                }
                if (args.length > max) sb.append("; ...(+").append(args.length - max).append(" args)");
                sb.append(']');
            }
            appendLine(sb.toString());
        } catch (Throwable ignored) {}
    }

    /** Capture a network report command and its request object/payload only. */
    public static void recordCommand(String source, String method, String command, Object[] args) {
        try {
            StringBuilder sb = new StringBuilder();
            sb.append('[').append(now()).append("][").append(processTag).append("] ")
                    .append(source).append('.').append(method)
                    .append(" cmd=").append(command == null ? "null" : cap(command));
            if (args != null && args.length > 0) {
                sb.append(" args=[");
                int max = Math.min(args.length, 8);
                for (int i = 0; i < max; i++) {
                    if (i > 0) sb.append("; ");
                    sb.append('#').append(i).append(' ');
                    Object a = args[i];
                    if (a == null) {
                        sb.append("null");
                    } else {
                        sb.append(cap(a.getClass().getName())).append(": ")
                                .append(cap(dumpArg(a)));
                    }
                }
                if (args.length > max) sb.append("; ...(+").append(args.length - max).append(" args)");
                sb.append(']');
            }
            appendLine(sb.toString());
        } catch (Throwable ignored) {}
    }

    private static String now() {
        synchronized (TIME_FORMAT) {
            return TIME_FORMAT.format(new Date());
        }
    }

    private static String cap(String s) {
        if (s == null) return "null";
        String one = s.replace("\r", "\\r").replace("\n", "\\n");
        if (one.length() > MAX_ARG_CHARS) {
            return one.substring(0, MAX_ARG_CHARS) + "...(truncated " + one.length() + " chars)";
        }
        return one;
    }

    private static String dumpArg(Object a) {
        if (a == null) return "null";
        try {
            if (a instanceof byte[]) return dumpBytes((byte[]) a);
            if (a instanceof String) return dumpString((String) a);
            if (a.getClass().isArray()) {
                int len = java.lang.reflect.Array.getLength(a);
                StringBuilder sb = new StringBuilder("array(len=").append(len).append(") [");
                int max = Math.min(len, 32);
                for (int i = 0; i < max; i++) {
                    if (i > 0) sb.append(", ");
                    sb.append(cap(dumpArg(java.lang.reflect.Array.get(a, i))));
                }
                if (len > max) sb.append(", ...");
                return sb.append(']').toString();
            }
            String sso = describeSsoObject(a);
            if (sso != null) return sso;
            return String.valueOf(a);
        } catch (Throwable t) {
            return "<dump failed: " + t.getClass().getSimpleName() + ">";
        }
    }

    private static String dumpString(String s) {
        // Strings (e.g. report JSON / hex payload) are stored whole up to the
        // per-arg limit; this is the actual report content.
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("\r", "\\r").replace("\n", "\\n") + "\"";
    }

    private static String dumpBytes(byte[] b) {
        int len = b.length;
        int n = Math.min(len, MAX_HEX_BYTES);
        StringBuilder sb = new StringBuilder(16 + n * 2);
        sb.append("bytes(len=").append(len).append(") hex=");
        final char[] HEX = "0123456789abcdef".toCharArray();
        for (int i = 0; i < n; i++) {
            int v = b[i] & 0xff;
            sb.append(HEX[v >>> 4]).append(HEX[v & 0x0f]);
        }
        if (len > n) sb.append("...(hex truncated at ").append(n).append(" bytes)");
        return sb.toString();
    }

    private static Method findNoArgMethod(Class<?> c, String name) {
        for (Class<?> k = c; k != null && k != Object.class; k = k.getSuperclass()) {
            try {
                Method m = k.getDeclaredMethod(name);
                m.setAccessible(true);
                return m;
            } catch (Throwable ignored) {}
        }
        return null;
    }

    /**
     * QQ SSO messages (ToServiceMsg / similar wrappers) carry the actual report
     * payload in getWupBuffer(); dump command + buffer bytes.
     */
    private static String describeSsoObject(Object o) {
        try {
            Method cmdM = findNoArgMethod(o.getClass(), "getServiceCmd");
            Method bufM = findNoArgMethod(o.getClass(), "getWupBuffer");
            if (cmdM == null && bufM == null) return null;
            Object cmd = null;
            Object buf = null;
            try { if (cmdM != null) cmd = cmdM.invoke(o); } catch (Throwable ignored) {}
            try { if (bufM != null) buf = bufM.invoke(o); } catch (Throwable ignored) {}
            StringBuilder sb = new StringBuilder("SsoMsg{cmd=");
            sb.append(cmd == null ? "null" : cap(String.valueOf(cmd))).append(", wupBuffer=");
            if (buf instanceof byte[]) {
                sb.append(dumpBytes((byte[]) buf));
            } else {
                sb.append(buf == null ? "null" : cap(String.valueOf(buf)));
            }
            return sb.append('}').toString();
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static void appendLine(String line) {
        try {
            byte[] body = capLine(line);
            byte[] bytes = new byte[body.length + 1];
            System.arraycopy(body, 0, bytes, 0, body.length);
            bytes[body.length] = '\n';
            appendBytes(bytes);
        } catch (Throwable ignored) {}
    }

    private static byte[] capLine(String line) {
        byte[] b = line.getBytes(StandardCharsets.UTF_8);
        if (b.length <= MAX_RECORD_BYTES) return b;
        byte[] suffix = (" ...[truncated " + b.length + " bytes]").getBytes(StandardCharsets.UTF_8);
        int cut = MAX_RECORD_BYTES - suffix.length;
        while (cut > 0 && (b[cut] & 0xC0) == 0x80) cut--;
        byte[] out = new byte[cut + suffix.length];
        System.arraycopy(b, 0, out, 0, cut);
        System.arraycopy(suffix, 0, out, cut, suffix.length);
        return out;
    }

    private static void appendBytes(byte[] bytes) {
        synchronized (LOCK) {
            try {
                File dir = logDir;
                if (dir == null) {
                    dir = ModuleStatus.getLogDir();
                    if (dir != null) logDir = dir;
                }
                if (dir == null) {
                    if (PENDING.size() >= MAX_PENDING) PENDING.removeFirst();
                    PENDING.addLast(bytes);
                    return;
                }
                appendBytesLocked(bytes);
            } catch (Throwable ignored) {}
        }
    }

    private static void appendBytesLocked(byte[] bytes) {
        try {
            File dir = logDir;
            if (dir == null) return;
                if (!dir.exists()) dir.mkdirs();
                File cur = new File(dir, FILE_NAME);
                if (cur.length() + bytes.length > MAX_FILE_BYTES) {
                    rotate(dir, cur);
                }
                if (cur.length() + bytes.length > MAX_FILE_BYTES) {
                    // rotation failed; truncate rather than grow forever
                    FileOutputStream out = new FileOutputStream(cur, false);
                    try { out.write(bytes); } finally { out.close(); }
                    return;
                }
                // If an older (1.0.39) file ended without a newline, terminate
                // its last concatenated record before appending the new one.
                boolean needLeadingNewline = false;
                long existing = cur.length();
                if (existing > 0) {
                    FileInputStream in = new FileInputStream(cur);
                    try {
                        long skip = existing - 1;
                        long skipped = 0;
                        while (skipped < skip) {
                            long n = in.skip(skip - skipped);
                            if (n <= 0) break;
                            skipped += n;
                        }
                        int last = in.read();
                        needLeadingNewline = last != '\n';
                    } finally {
                        in.close();
                    }
                }
                FileOutputStream out = new FileOutputStream(cur, true);
                try {
                    if (needLeadingNewline) out.write('\n');
                    out.write(bytes);
                } finally {
                    out.close();
                }
            } catch (Throwable ignored) {}
    }

    private static void rotate(File dir, File cur) {
        try {
            File prev1 = new File(dir, PREV1_NAME);
            File prev2 = new File(dir, PREV2_NAME);
            if (prev1.exists()) {
                if (prev2.exists()) prev2.delete();
                prev1.renameTo(prev2);
            }
            if (cur.exists() && cur.length() > 0) {
                cur.renameTo(prev1);
            }
        } catch (Throwable ignored) {}
    }

    /** Tail of captured report contents for the exported status/log txt (~300 KB max). */
    public static String buildExportTail() {
        try {
            File dir = logDir;
            if (dir == null) {
                Context ctx = resolveCurrentApplication();
                if (ctx != null && ctx.getFilesDir() != null) {
                    dir = new File(ctx.getFilesDir(), "qeb_logs");
                }
            }
            if (dir == null) return "";
            File cur = new File(dir, FILE_NAME);
            File prev1 = new File(dir, PREV1_NAME);
            byte[] curTail = readTail(cur, MAX_EXPORT_BYTES);
            int remain = MAX_EXPORT_BYTES - curTail.length;
            byte[] prevTail = remain > 1024 ? readTail(prev1, remain) : new byte[0];
            StringBuilder all = new StringBuilder();
            if (prevTail.length > 0) all.append(new String(prevTail, StandardCharsets.UTF_8));
            if (curTail.length > 0) all.append(new String(curTail, StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            int skipped = 0;
            for (String line : all.toString().split("\n")) {
                if (line.contains("QSec.reportLog args=[#0 java.lang.String: \"sign_point\"")) {
                    skipped++;
                    continue;
                }
                sb.append(line).append('\n');
            }
            if (skipped > 0 || SIGN_POINT_DROPPED.get() > 0) {
                sb.append("（已省略 QSec.reportLog sign_point 重复记录 ")
                        .append(skipped).append(" 条；本次运行又忽略 ")
                        .append(SIGN_POINT_DROPPED.get()).append(" 条）\n");
            }
            return sb.toString();
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static byte[] readTail(File f, int maxBytes) {
        if (f == null || !f.isFile() || maxBytes <= 0) return new byte[0];
        FileInputStream in = null;
        try {
            long len = f.length();
            if (len <= 0) return new byte[0];
            long skip = len > maxBytes ? len - maxBytes : 0;
            in = new FileInputStream(f);
            long skipped = 0;
            while (skipped < skip) {
                long n = in.skip(skip - skipped);
                if (n <= 0) break;
                skipped += n;
            }
            byte[] buf = new byte[maxBytes + 1];
            int off = 0;
            while (off < buf.length) {
                int r = in.read(buf, off, buf.length - off);
                if (r <= 0) break;
                off += r;
            }
            if (off <= 0) return new byte[0];
            int start = 0;
            if (skip > 0) {
                // drop partial first line after tail seek; if the whole tail is
                // one legacy line without newline, keep it instead of returning empty
                while (start < off && buf[start] != '\n') start++;
                if (start < off) start++;
                else start = 0;
            }
            int lenOut = Math.min(off - start, maxBytes);
            if (lenOut <= 0) return new byte[0];
            byte[] out = new byte[lenOut];
            System.arraycopy(buf, start, out, 0, lenOut);
            return out;
        } catch (Throwable ignored) {
            return new byte[0];
        } finally {
            if (in != null) {
                try { in.close(); } catch (Throwable ignored) {}
            }
        }
    }
}