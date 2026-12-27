package io.github.xalsace.qqbypass.utils;

import android.content.Context;
import android.content.Intent;
import android.os.Bundle;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.lang.reflect.Array;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import io.github.xalsace.qqbypass.ModuleStatus;
import io.github.xalsace.qqbypass.config.HookConfig;

/**
 * 1.0.43: read-only kick/force-offline raw packet capture.
 *
 * Writes to files/qeb_logs/kick_raw.txt and kick_packets/*.bin. Never changes
 * arguments, return values or network traffic. The export appends this section
 * separately (before the line-limited main/sub logs) so a force-offline push
 * cannot be truncated away by NDIAG noise or head/tail log windows.
 */
public final class KickCapture {

    public static final int MAX_RECORD_BYTES = 64 * 1024;
    public static final int MAX_EXPORT_BYTES = 240 * 1024;
    private static final long MAX_FILE_BYTES = 1024 * 1024L;
    private static final int MAX_RING = 128;
    private static final int MAX_PACKET_FILES = 24;
    private static final int MAX_HEX_BYTES = 16 * 1024;
    private static final int MAX_ARG_CHARS = 8000;

    private static final String FILE_NAME = "kick_raw.txt";
    private static final String PREV_NAME = "kick_raw.prev.log";
    private static final String PACKET_DIR_NAME = "kick_packets";

    private static final Object LOCK = new Object();
    private static final ArrayDeque<String> SSO_RING = new ArrayDeque<>();
    private static volatile File logDir;
    private static volatile File packetDir;
    private static volatile String processTag = "main";
    private static volatile ClassLoader hostClassLoader;
    private static volatile String lastIntentKey;
    private static volatile long lastIntentAt;
    private static final SimpleDateFormat TIME_FORMAT =
            new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US);
    private static final SimpleDateFormat HMS_FORMAT =
            new SimpleDateFormat("HH:mm:ss.SSS", Locale.US);
    private static final SimpleDateFormat FILE_TIME_FORMAT =
            new SimpleDateFormat("yyyyMMdd-HHmmss-SSS", Locale.US);

    private KickCapture() {}

    /** Called once per process from ProtectionShieldHook (all processes). */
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
            hostClassLoader = HookConfig.getClassLoader();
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
                File pd = new File(dir, PACKET_DIR_NAME);
                if (!pd.exists()) pd.mkdirs();
                packetDir = pd;
            }
        } catch (Throwable ignored) {}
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

    /** Share the host app's qeb_logs directory once Application is attached. */
    public static void attachLogDir(File dir) {
        if (dir == null) return;
        try {
            if (!dir.exists()) dir.mkdirs();
            logDir = dir;
            File pd = new File(dir, PACKET_DIR_NAME);
            if (!pd.exists()) pd.mkdirs();
            packetDir = pd;
            persistRingIfSubprocess();
        } catch (Throwable ignored) {}
    }

    private static File resolveLogDir() {
        File d = logDir;
        if (d != null) return d;
        try {
            d = ModuleStatus.getLogDir();
            if (d != null) {
                if (!d.exists()) d.mkdirs();
                logDir = d;
                File pd = new File(d, PACKET_DIR_NAME);
                if (!pd.exists()) pd.mkdirs();
                packetDir = pd;
                return d;
            }
        } catch (Throwable ignored) {}
        try {
            Context ctx = resolveCurrentApplication();
            if (ctx != null && ctx.getFilesDir() != null) {
                d = new File(ctx.getFilesDir(), "qeb_logs");
                if (!d.exists()) d.mkdirs();
                logDir = d;
                File pd = new File(d, PACKET_DIR_NAME);
                if (!pd.exists()) pd.mkdirs();
                packetDir = pd;
                return d;
            }
        } catch (Throwable ignored) {}
        return null;
    }

    private static File resolvePacketDir() {
        File pd = packetDir;
        if (pd != null) return pd;
        File d = resolveLogDir();
        if (d == null) return null;
        pd = new File(d, PACKET_DIR_NAME);
        if (!pd.exists()) pd.mkdirs();
        packetDir = pd;
        return pd;
    }

    public static String getProcessTag() {
        return processTag;
    }

    public static boolean isForceOfflineCommand(String cmd) {
        if (cmd == null) return false;
        String l = cmd.toLowerCase(Locale.ROOT);
        return l.contains("forceoffline") || l.contains("msfoffline")
                || l.contains("pushforceoffline");
    }

    public static boolean isKickEventName(String cmd) {
        if (cmd == null) return false;
        String l = cmd.toLowerCase(Locale.ROOT);
        return l.contains("onkicked") || l.contains("kicked")
                || l.contains("forceoffline");
    }

    // ==================== SSO event ring (heartbeat / RegisterProxy / reports) ====================

    /** Lightweight in-memory ring; persisted only when a kick event is captured. */
    public static void recordSsoEvent(String source, String cmd, boolean blocked, Object msg) {
        try {
            String realCmd = cmd;
            if (realCmd == null || realCmd.isEmpty()) realCmd = getServiceCmd(msg);
            if (realCmd == null) realCmd = "?";
            StringBuilder sb = new StringBuilder();
            sb.append('[').append(hms()).append("][").append(processTag).append("] ")
                    .append(source == null ? "?" : source)
                    .append(" cmd=").append(realCmd)
                    .append(" blocked=").append(blocked);
            if (msg != null) {
                Object seq = tryCall(msg, "getRequestSsoSeq");
                if (seq == null) seq = tryCall(msg, "getSsoSeq");
                sb.append(" seq=").append(seq == null ? "?" : seq);
                Object uin = tryCall(msg, "getUin");
                if (uin == null) uin = tryField(msg, "uin");
                sb.append(" uin=").append(uin == null ? "?" : uin);
                int len = getWupBuffer(msg) == null ? -1 : getWupBuffer(msg).length;
                sb.append(" wupLen=").append(len);
                Object attrs = tryCall(msg, "getAttributes");
                if (attrs == null) attrs = tryField(msg, "attributes");
                String as = formatMap(attrs, 500);
                if (!as.isEmpty()) sb.append(" attrs=").append(as);
            }
            String line = capChars(sb.toString(), 700);
            appendRingLine(line);
            persistRingIfSubprocess();
        } catch (Throwable ignored) {}
    }

    /** 1.0.49: record app/MSF error or auth SSO responses (e.g. -10003/w21). */
    public static void recordSsoResponse(String source, Object to, Object from) {
        try {
            if (from == null) return;
            String cmd = getServiceCmd(from);
            Object resultCode = tryCall(from, "getResultCode");
            Object bizCode = tryCall(from, "getBusinessFailCode");
            if (bizCode == null) bizCode = tryField(from, "businessFailCode");
            Object bizMsg = tryCall(from, "getBusinessFailMsg");
            Object errMsg = tryCall(from, "getErrorMsg");
            boolean error = isFailCode(resultCode) || isFailCode(bizCode)
                    || nonEmpty(bizMsg) || nonEmpty(errMsg);
            String lc = cmd == null ? "" : cmd.toLowerCase(Locale.ROOT);
            boolean auth = lc.contains("login") || lc.contains("auth")
                    || lc.contains("ticket") || lc.contains("account")
                    || lc.contains("token") || lc.contains("kick")
                    || lc.contains("offline") || lc.contains("wtlogin")
                    || lc.contains("session") || lc.contains("verify")
                    || lc.contains("refresh");
            if (!error && !auth) return;
            StringBuilder sb = new StringBuilder();
            sb.append('[').append(hms()).append("][").append(processTag).append("] ")
                    .append(source == null ? "?" : source)
                    .append(" RESP cmd=").append(cmd == null ? "?" : cmd)
                    .append(" resultCode=").append(resultCode == null ? "?" : resultCode)
                    .append(" bizFailCode=").append(bizCode == null ? "?" : bizCode)
                    .append(" bizFailMsg=").append(bizMsg == null ? "" : quote(String.valueOf(bizMsg)))
                    .append(" errorMsg=").append(errMsg == null ? "" : quote(String.valueOf(errMsg)));
            Object srcMsg = to != null ? to : from;
            Object seq = tryCall(srcMsg, "getRequestSsoSeq");
            if (seq == null) seq = tryCall(srcMsg, "getSsoSeq");
            sb.append(" seq=").append(seq == null ? "?" : seq);
            Object uin = tryCall(srcMsg, "getUin");
            if (uin == null) uin = tryField(srcMsg, "uin");
            sb.append(" uin=").append(uin == null ? "?" : uin);
            Object attrs = tryCall(from, "getAttributes");
            if (attrs == null) attrs = tryField(from, "attributes");
            String as = formatMap(attrs, 400);
            if (!as.isEmpty()) sb.append(" attrs=").append(as);
            byte[] raw = getWupBuffer(from);
            if (raw != null) {
                sb.append(" wupLen=").append(raw.length);
                if (error) sb.append(" wupHead=").append(hexHead(raw, 48));
            }
            String line = capChars(sb.toString(), 900);
            appendRingLine(line);
            persistRingIfSubprocess();
        } catch (Throwable ignored) {}
    }

    private static void appendRingLine(String line) {
        if (line == null) return;
        synchronized (SSO_RING) {
            SSO_RING.addLast(line);
            while (SSO_RING.size() > MAX_RING) SSO_RING.removeFirst();
        }
    }

    private static void persistRingIfSubprocess() {
        if ("main".equals(processTag)) return;
        try {
            File dir = resolveLogDir();
            if (dir == null) return;
            StringBuilder sb = new StringBuilder();
            synchronized (SSO_RING) {
                if (SSO_RING.isEmpty()) return;
                for (String line : SSO_RING) sb.append(line).append('\n');
            }
            File out = new File(dir, "sso_ring_" + processTag + ".txt");
            FileOutputStream fos = new FileOutputStream(out, false);
            try {
                fos.write(sb.toString().getBytes(StandardCharsets.UTF_8));
                fos.flush();
                fos.getFD().sync();
            } finally {
                fos.close();
            }
        } catch (Throwable ignored) {}
    }

    public static String buildSsoRingDump() {
        StringBuilder sb = new StringBuilder();
        synchronized (SSO_RING) {
            if (SSO_RING.isEmpty()) {
                sb.append("（当前主进程 SSO 环形缓冲暂无记录）\n");
            } else {
                sb.append("SSO ring（最近 ").append(SSO_RING.size())
                        .append(" 条，含心跳/RegisterProxy/上报/是否拦截/响应错误）：\n");
                for (String line : SSO_RING) sb.append("  ").append(line).append('\n');
            }
        }
        try {
            File dir = resolveLogDir();
            if (dir != null) {
                File[] files = dir.listFiles();
                if (files != null) {
                    List<File> rings = new ArrayList<>();
                    for (File f : files) {
                        if (f != null && f.isFile() && f.getName().startsWith("sso_ring_")
                                && f.getName().endsWith(".txt")) rings.add(f);
                    }
                    Collections.sort(rings, (a, b) -> a.getName().compareTo(b.getName()));
                    for (File f : rings) {
                        byte[] data = readTail(f, 12 * 1024);
                        if (data.length == 0) continue;
                        String text = new String(data, StandardCharsets.UTF_8);
                        sb.append("SSO ring [sub:").append(f.getName()).append("]:\n");
                        for (String line : text.split("\n")) {
                            if (!line.trim().isEmpty()) sb.append("  ").append(line).append('\n');
                        }
                    }
                }
            }
        } catch (Throwable ignored) {}
        return sb.toString();
    }

    private static boolean isFailCode(Object v) {
        // QQ MSF uses 1000 as the success code (not 0). Only non-zero,
        // non-1000 result/business codes are failures.
        if (v == null) return false;
        long n;
        if (v instanceof Number) n = ((Number) v).longValue();
        else if (v instanceof Boolean) return (Boolean) v;
        else { try { n = Long.parseLong(String.valueOf(v)); } catch (Throwable ignored) { return false; } }
        return n != 0L && n != 1000L;
    }

    private static boolean nonEmpty(Object v) {
        return v != null && !String.valueOf(v).trim().isEmpty();
    }

    private static String hexHead(byte[] b, int max) {
        if (b == null) return "";
        int n = Math.min(b.length, max);
        StringBuilder sb = new StringBuilder(n * 2);
        for (int i = 0; i < n; i++) {
            int v = b[i] & 0xff;
            if (v < 16) sb.append('0');
            sb.append(Integer.toHexString(v));
        }
        if (b.length > max) sb.append("...");
        return sb.toString();
    }

    // ==================== message wrappers ====================

    public static String getServiceCmd(Object msg) {
        if (msg == null) return null;
        Object v = tryCall(msg, "getServiceCmd");
        if (v == null) v = tryField(msg, "serviceCmd");
        return v == null ? null : String.valueOf(v);
    }

    public static byte[] getWupBuffer(Object msg) {
        if (msg == null) return null;
        Object v = tryCall(msg, "getWupBuffer");
        if (!(v instanceof byte[])) v = tryField(msg, "wupBuffer");
        return v instanceof byte[] ? (byte[]) v : null;
    }

    public static String describeFromServiceMsg(Object msg) {
        if (msg == null) return "FromServiceMsg=null\n";
        StringBuilder sb = new StringBuilder();
        try {
            sb.append("FromServiceMsg class=").append(msg.getClass().getName()).append('\n');
            sb.append("  serviceCmd=").append(getServiceCmd(msg)).append('\n');
            Object failCode = tryCall(msg, "getBusinessFailCode");
            if (failCode == null) failCode = tryField(msg, "resultCode");
            Object failMsg = tryCall(msg, "getBusinessFailMsg");
            if (failMsg == null) failMsg = tryField(msg, "errorMsg");
            sb.append("  businessFailCode=").append(failCode)
                    .append(" businessFailMsg=").append(quote(String.valueOf(failMsg))).append('\n');
            Object resultCode = tryField(msg, "resultCode");
            sb.append("  resultCode=").append(resultCode)
                    .append(" errorMsg=").append(quote(String.valueOf(tryField(msg, "errorMsg")))).append('\n');
            Object uin = tryCall(msg, "getUin");
            if (uin == null) uin = tryField(msg, "uin");
            Object uinType = tryCall(msg, "getUinType");
            if (uinType == null) uinType = tryField(msg, "uinType");
            sb.append("  uin=").append(uin).append(" uinType=").append(uinType).append('\n');
            Object seq = tryCall(msg, "getRequestSsoSeq");
            if (seq == null) seq = tryField(msg, "ssoSeq");
            sb.append("  requestSsoSeq=").append(seq)
                    .append(" appSeq=").append(tryField(msg, "appSeq"))
                    .append(" appId=").append(tryField(msg, "appId")).append('\n');
            Object msfCmd = tryCall(msg, "getMsfCommand");
            if (msfCmd == null) msfCmd = tryField(msg, "msfCommand");
            sb.append("  msfCommand=").append(msfCmd)
                    .append(" flag=").append(tryField(msg, "flag"))
                    .append(" mSsoEnc=").append(tryField(msg, "mSsoEnc")).append('\n');
            Object attrs = tryCall(msg, "getAttributes");
            if (attrs == null) attrs = tryField(msg, "attributes");
            sb.append("  attributes=").append(formatMap(attrs, 24000)).append('\n');
            Object sameDev = getAttribute(msg, "_attr_sameDevice");
            sb.append("  _attr_sameDevice=").append(sameDev == null ? "<absent>" : sameDev)
                    .append(" (source=FromServiceMsg.attributes)\n");
            byte[] wup = getWupBuffer(msg);
            if (wup != null) {
                sb.append("  wupBuffer.len=").append(wup.length)
                        .append(" hex=").append(toHex(wup, MAX_HEX_BYTES)).append('\n');
            } else {
                sb.append("  wupBuffer=null\n");
            }
            sb.append("  decoded:\n").append(decodeForceOfflinePayload(wup, getServiceCmd(msg)));
            Object extra = tryCall(msg, "getExtraData");
            if (extra == null) extra = tryField(msg, "extraData");
            if (extra != null) sb.append("  extraData=").append(dumpValue(extra, 2,
                    new IdentityHashMap<>())).append('\n');
            Object trans = tryCall(msg, "getTransInfo");
            if (trans == null) trans = tryField(msg, "transInfo");
            if (trans != null) sb.append("  transInfo=").append(formatMap(trans, 4000)).append('\n');
            Object trpcErr = tryField(msg, "trpcRspErrorMsg");
            if (trpcErr instanceof byte[]) {
                sb.append("  trpcRspErrorMsg=").append(toHex((byte[]) trpcErr, 4096)).append('\n');
            }
        } catch (Throwable t) {
            sb.append("  <dump error: ").append(t).append(">\n");
        }
        return sb.toString();
    }

    public static String describeToServiceMsg(Object msg) {
        if (msg == null) return "ToServiceMsg=null\n";
        StringBuilder sb = new StringBuilder();
        try {
            sb.append("ToServiceMsg class=").append(msg.getClass().getName()).append('\n');
            sb.append("  serviceCmd=").append(getServiceCmd(msg)).append('\n');
            Object uin = tryCall(msg, "getUin");
            if (uin == null) uin = tryField(msg, "uin");
            Object seq = tryCall(msg, "getRequestSsoSeq");
            if (seq == null) seq = tryField(msg, "ssoSeq");
            Object msfCmd = tryCall(msg, "getMsfCommand");
            if (msfCmd == null) msfCmd = tryField(msg, "msfCommand");
            sb.append("  uin=").append(uin)
                    .append(" requestSsoSeq=").append(seq)
                    .append(" msfCommand=").append(msfCmd).append('\n');
            Object attrs = tryCall(msg, "getAttributes");
            if (attrs == null) attrs = tryField(msg, "attributes");
            sb.append("  attributes=").append(formatMap(attrs, 12000)).append('\n');
            byte[] wup = getWupBuffer(msg);
            if (wup != null) {
                sb.append("  wupBuffer.len=").append(wup.length)
                        .append(" hex=").append(toHex(wup, MAX_HEX_BYTES)).append('\n');
                sb.append("  decoded:\n").append(decodeForceOfflinePayload(wup, getServiceCmd(msg)));
            } else {
                sb.append("  wupBuffer=null\n");
            }
        } catch (Throwable t) {
            sb.append("  <dump error: ").append(t).append(">\n");
        }
        return sb.toString();
    }

    private static Object getAttribute(Object msg, String key) {
        try {
            Object attrs = tryCall(msg, "getAttributes");
            if (attrs == null) attrs = tryField(msg, "attributes");
            if (attrs instanceof Map) return ((Map<?, ?>) attrs).get(key);
        } catch (Throwable ignored) {}
        return null;
    }

    private static String decodeForceOfflinePayload(byte[] wup, String cmd) {
        if (wup == null || wup.length == 0) return "    (empty payload)\n";
        StringBuilder sb = new StringBuilder();
        String l = cmd == null ? "" : cmd.toLowerCase(Locale.ROOT);
        boolean preferMsf = l.contains("reqmsfoffline") || l.contains("rspmsf")
                || l.contains("requestmsf");
        boolean preferPush = l.contains("pushforceoffline") || l.contains("message");
        // Always try both known JCE structs: the branch depends on
        // isTokenExpired / business code, not only on the command string.
        String[] classes = {
                "com.tencent.msf.service.protocol.push.RequestMSFForceOffline",
                "PushNotifyPack.RequestPushForceOffline"
        };
        String[] keys = {"RequestMSFForceOffline", "req_PushForceOffline"};
        if (preferPush) {
            classes = new String[]{classes[1], classes[0]};
            keys = new String[]{keys[1], keys[0]};
        } else if (!preferMsf) {
            // keep default order
        }
        boolean any = false;
        for (int i = 0; i < classes.length; i++) {
            try {
                Object decoded = decodePacket(wup, keys[i], classes[i]);
                if (decoded == null) continue;
                any = true;
                sb.append("    ").append(keys[i]).append(" -> ")
                        .append(dumpObjectFields(decoded, 2, new IdentityHashMap<>()))
                        .append('\n');
            } catch (Throwable t) {
                sb.append("    decode ").append(keys[i]).append(" failed: ")
                        .append(t.getClass().getSimpleName()).append('\n');
            }
        }
        if (!any) sb.append("    (no RequestMSFForceOffline/RequestPushForceOffline decode)\n");
        return sb.toString();
    }

    private static Object decodePacket(byte[] wup, String key, String className) throws Throwable {
        ClassLoader cl = hostClassLoader != null ? hostClassLoader : HookConfig.getClassLoader();
        if (cl == null) cl = KickCapture.class.getClassLoader();
        Class<?> packetCls = Class.forName("mqq.app.Packet", false, cl);
        Class<?> dataCls = Class.forName(className, false, cl);
        Method dec = null;
        for (Method m : packetCls.getDeclaredMethods()) {
            if (!"decodePacket".equals(m.getName())) continue;
            Class<?>[] pts = m.getParameterTypes();
            if (pts.length == 3 && pts[0] == byte[].class
                    && pts[1] == String.class && !pts[2].isPrimitive()) {
                dec = m;
                break;
            }
        }
        if (dec == null) return null;
        dec.setAccessible(true);
        Constructor<?> ctor = dataCls.getDeclaredConstructor();
        ctor.setAccessible(true);
        Object inst = ctor.newInstance();
        return dec.invoke(null, wup, key, inst);
    }

    // ==================== object / intent dumps ====================

    public static String dumpKickedInfo(Object info) {
        if (info == null) return "KickedInfo=null\n";
        return dumpObjectFields(info, 2, new IdentityHashMap<>());
    }

    public static String dumpArgs(Object[] args) {
        if (args == null || args.length == 0) return "[]\n";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < args.length; i++) {
            sb.append("  #").append(i).append(" ");
            Object a = args[i];
            if (a == null) {
                sb.append("null\n");
            } else {
                String cn = a.getClass().getName();
                if (cn.contains("AppRuntime")) {
                    sb.append("AppRuntime(").append(cn).append(")\n");
                } else {
                    sb.append(cn).append(" = ")
                            .append(dumpValue(a, 2, new IdentityHashMap<>())).append('\n');
                }
            }
        }
        return sb.toString();
    }

    private static String dumpObjectFields(Object o, int depth, IdentityHashMap<Object, Boolean> seen) {
        if (o == null) return "null";
        try {
            if (o instanceof String) return quote((String) o);
            if (o instanceof Number || o instanceof Boolean) return String.valueOf(o);
            if (o instanceof Enum) return ((Enum<?>) o).name();
            if (o instanceof byte[]) return "bytes(len=" + ((byte[]) o).length + ") hex="
                    + toHex((byte[]) o, MAX_HEX_BYTES);
            if (o.getClass().isArray()) return dumpArray(o, depth, seen);
            if (depth <= 0) return o.getClass().getSimpleName();
            if (seen.containsKey(o)) return "<cycle " + o.getClass().getSimpleName() + ">";
            seen.put(o, Boolean.TRUE);
            StringBuilder sb = new StringBuilder(o.getClass().getName()).append("{");
            int count = 0;
            for (Class<?> k = o.getClass(); k != null && k != Object.class; k = k.getSuperclass()) {
                for (Field f : k.getDeclaredFields()) {
                    if (Modifier.isStatic(f.getModifiers()) || f.isSynthetic()) continue;
                    String fn = f.getName();
                    if (fn.contains("$redirector") || fn.contains("$$")) continue;
                    try {
                        f.setAccessible(true);
                        Object v = f.get(o);
                        if (count++ > 0) sb.append(", ");
                        sb.append(fn).append('=');
                        if (v == null) sb.append("null");
                        else if (v instanceof String || v instanceof Number || v instanceof Boolean
                                || v instanceof Enum || v instanceof byte[] || v.getClass().isArray()) {
                            sb.append(dumpValue(v, Math.max(0, depth - 1), seen));
                        } else {
                            String vcn = v.getClass().getName();
                            if (vcn.startsWith("java.") || vcn.startsWith("android.os.Bundle")
                                    || vcn.startsWith("android.content.Intent")) {
                                sb.append(dumpValue(v, Math.max(0, depth - 1), seen));
                            } else {
                                sb.append(dumpObjectFields(v, depth - 1, seen));
                            }
                        }
                        if (count >= 48) { sb.append(", ..."); return sb.append('}').toString(); }
                    } catch (Throwable ignored) {}
                }
            }
            sb.append('}');
            seen.remove(o);
            return sb.toString();
        } catch (Throwable t) {
            return "<dump err " + t.getClass().getSimpleName() + ">";
        }
    }

    private static String dumpArray(Object arr, int depth, IdentityHashMap<Object, Boolean> seen) {
        int len = Array.getLength(arr);
        StringBuilder sb = new StringBuilder("array(len=").append(len).append(")[");
        int max = Math.min(len, 32);
        for (int i = 0; i < max; i++) {
            if (i > 0) sb.append(", ");
            sb.append(dumpValue(Array.get(arr, i), Math.max(0, depth - 1), seen));
        }
        if (len > max) sb.append(", ...");
        return sb.append(']').toString();
    }

    private static String dumpValue(Object v, int depth, IdentityHashMap<Object, Boolean> seen) {
        if (v == null) return "null";
        try {
            if (v instanceof String) return quote((String) v);
            if (v instanceof Number || v instanceof Boolean) return String.valueOf(v);
            if (v instanceof Enum) return ((Enum<?>) v).name();
            if (v instanceof byte[]) {
                byte[] b = (byte[]) v;
                return "bytes(len=" + b.length + ") hex=" + toHex(b, MAX_HEX_BYTES);
            }
            if (v.getClass().isArray()) return dumpArray(v, depth, seen);
            if (v instanceof Map) return formatMap(v, 12000);
            if (v instanceof Bundle) return dumpBundle((Bundle) v, depth, seen);
            if (v instanceof Intent) return dumpIntent((Intent) v);
            if (depth <= 0) return v.getClass().getSimpleName();
            return dumpObjectFields(v, depth, seen);
        } catch (Throwable t) {
            return "<dump err>";
        }
    }

    private static String dumpBundle(Bundle b, int depth, IdentityHashMap<Object, Boolean> seen) {
        if (b == null) return "Bundle(null)";
        StringBuilder sb = new StringBuilder("Bundle{");
        try {
            int count = 0;
            for (String key : b.keySet()) {
                if (count++ > 0) sb.append(", ");
                if (count > 64) { sb.append("..."); break; }
                Object v = null;
                try { v = b.get(key); } catch (Throwable ignored) {}
                sb.append(key).append('=').append(dumpValue(v, Math.max(0, depth - 1), seen));
            }
        } catch (Throwable ignored) {}
        return sb.append('}').toString();
    }

    public static boolean isKickIntent(Intent it) {
        if (it == null) return false;
        try {
            String action = it.getAction();
            if (action != null) {
                String a = action.toLowerCase(Locale.ROOT);
                if (a.contains("kick_to_login") || a.contains("account_kicked")) return true;
            }
            Bundle ex = it.getExtras();
            if (ex != null) {
                if (ex.containsKey("login_page_action") || ex.containsKey("isSameDevice")) return true;
            }
        } catch (Throwable ignored) {}
        return false;
    }

    public static String dumpIntent(Intent it) {
        if (it == null) return "Intent=null\n";
        StringBuilder sb = new StringBuilder();
        try {
            sb.append("  action=").append(it.getAction()).append('\n');
            sb.append("  component=").append(it.getComponent())
                    .append(" package=").append(it.getPackage()).append('\n');
            sb.append("  flags=0x").append(Integer.toHexString(it.getFlags()))
                    .append(" data=").append(it.getDataString()).append('\n');
            Bundle ex = it.getExtras();
            if (ex == null) {
                sb.append("  extras=null\n");
            } else {
                sb.append("  extras(").append(ex.size()).append("):\n");
                IdentityHashMap<Object, Boolean> seen = new IdentityHashMap<>();
                for (String key : ex.keySet()) {
                    Object v = null;
                    try { v = ex.get(key); } catch (Throwable ignored) {}
                    sb.append("    ").append(key).append(" = ")
                            .append(dumpValue(v, 3, seen)).append('\n');
                }
            }
        } catch (Throwable t) {
            sb.append("  <intent dump err: ").append(t).append(">\n");
        }
        return sb.toString();
    }

    public static void captureIntentIfKick(String source, Intent it) {
        try {
            if (!isKickIntent(it)) return;
            if (source != null && source.contains("Activity.onResume(")) return;
            String action = it.getAction();
            String msg = null, reason = null, pageAction = null;
            Bundle ex = it.getExtras();
            if (ex != null) {
                try { msg = ex.getString("msg"); } catch (Throwable ignored) {}
                try { reason = ex.getString("reason"); } catch (Throwable ignored) {}
                try { pageAction = ex.getString("login_page_action"); } catch (Throwable ignored) {}
            }
            String key = action + "|" + pageAction + "|" + reason + "|" + msg;
            long now = System.currentTimeMillis();
            synchronized (KickCapture.class) {
                if (key.equals(lastIntentKey) && now - lastIntentAt < 10000L) return;
                lastIntentKey = key;
                lastIntentAt = now;
            }
            String body = "source=" + source + "\nstack:\n" + captureStack()
                    + "intent:\n" + dumpIntent(it);
            captureKickEvent("KICK_INTENT", body, null, null, true);
        } catch (Throwable ignored) {}
    }

    // ==================== event file / packet file ====================

    public static void captureKickEvent(String tag, String body, byte[] rawPacket,
                                        String packetLabel, boolean includeRing) {
        try {
            StringBuilder sb = new StringBuilder();
            sb.append("===== [").append(fullTime()).append("][").append(processTag)
                    .append("] ").append(tag == null ? "?" : tag).append(" =====\n");
            if (body != null) sb.append(body);
            if (!sb.toString().endsWith("\n")) sb.append('\n');
            if (rawPacket != null && rawPacket.length > 0) {
                String fileName = writePacketFile(rawPacket, packetLabel);
                sb.append("packetFile=").append(fileName)
                        .append(" len=").append(rawPacket.length).append('\n');
            }
            if (includeRing) {
                sb.append("---- ").append(buildSsoRingDump());
                if (!sb.toString().endsWith("\n")) sb.append('\n');
            }
            String record = capChars(sb.toString(), MAX_RECORD_BYTES);
            appendRaw(record.getBytes(StandardCharsets.UTF_8));
        } catch (Throwable ignored) {}
    }

    private static String writePacketFile(byte[] raw, String label) {
        try {
            File dir = resolvePacketDir();
            if (dir == null) return "(no-packet-dir)";
            String safe = label == null ? "packet" : label.replaceAll("[^A-Za-z0-9_.-]", "_");
            if (safe.length() > 80) safe = safe.substring(0, 80);
            String name = fileTime() + "_" + processTag + "_" + safe + ".bin";
            File f = new File(dir, name);
            FileOutputStream out = new FileOutputStream(f, false);
            try {
                out.write(raw);
                out.flush();
                out.getFD().sync();
            } finally {
                out.close();
            }
            prunePackets(dir);
            return PACKET_DIR_NAME + "/" + name;
        } catch (Throwable t) {
            return "(packet-write-failed:" + t.getClass().getSimpleName() + ")";
        }
    }

    private static void prunePackets(File dir) {
        try {
            File[] files = dir.listFiles();
            if (files == null) return;
            List<String> names = new ArrayList<>();
            for (File f : files) {
                if (f != null && f.isFile() && f.getName().endsWith(".bin")) names.add(f.getName());
            }
            if (names.size() <= MAX_PACKET_FILES) return;
            Collections.sort(names);
            int remove = names.size() - MAX_PACKET_FILES;
            for (int i = 0; i < remove; i++) {
                //noinspection ResultOfMethodCallIgnored
                new File(dir, names.get(i)).delete();
            }
        } catch (Throwable ignored) {}
    }

    private static void appendRaw(byte[] bytes) {
        synchronized (LOCK) {
            try {
                File dir = resolveLogDir();
                if (dir == null) return;
                File cur = new File(dir, FILE_NAME);
                if (cur.length() + bytes.length > MAX_FILE_BYTES) {
                    File prev = new File(dir, PREV_NAME);
                    if (prev.exists()) prev.delete();
                    if (cur.exists()) cur.renameTo(prev);
                }
                FileOutputStream out = new FileOutputStream(cur, true);
                try {
                    out.write(bytes);
                    if (bytes.length == 0 || bytes[bytes.length - 1] != '\n') out.write('\n');
                    out.flush();
                    out.getFD().sync();
                } finally {
                    out.close();
                }
            } catch (Throwable ignored) {}
        }
    }

    public static String buildFileSummary() {
        try {
            File dir = resolveLogDir();
            if (dir == null) return "目录未就绪";
            File raw = new File(dir, FILE_NAME);
            long len = raw.isFile() ? raw.length() : 0L;
            int packets = 0;
            File pd = new File(dir, PACKET_DIR_NAME);
            File[] fs = pd.listFiles();
            if (fs != null) {
                for (File f : fs) if (f != null && f.isFile() && f.getName().endsWith(".bin")) packets++;
            }
            return "kick_raw.txt=" + len + "B, kick_packets=" + packets + " 个";
        } catch (Throwable t) {
            return "读取失败";
        }
    }

    /** Dedicated export section: latest kick group only + its packet files. */
    public static String buildExportTail() {
        try {
            File dir = resolveLogDir();
            if (dir == null) return "（日志目录未就绪）\n";
            StringBuilder raw = new StringBuilder();
            File cur = new File(dir, FILE_NAME);
            File prev = new File(dir, PREV_NAME);
            byte[] curTail = readTail(cur, MAX_EXPORT_BYTES);
            int remain = MAX_EXPORT_BYTES - curTail.length;
            byte[] prevTail = remain > 1024 ? readTail(prev, remain) : new byte[0];
            if (prevTail.length > 0) raw.append(new String(prevTail, StandardCharsets.UTF_8));
            if (curTail.length > 0) raw.append(new String(curTail, StandardCharsets.UTF_8));

            String kept = latestKickGroup(raw.toString());
            StringBuilder sb = new StringBuilder();
            if (kept.isEmpty()) {
                sb.append("（暂无踢线原始包捕获记录）\n");
            } else {
                sb.append("（仅保留最近一次踢线；完整原始记录仍保存在 kick_raw.txt）\n");
                sb.append(kept);
                if (!kept.endsWith("\n")) sb.append('\n');
            }

            File pd = new File(dir, PACKET_DIR_NAME);
            File[] files = pd.listFiles();
            List<File> bins = new ArrayList<>();
            if (files != null) {
                for (File f : files) {
                    if (f != null && f.isFile() && f.getName().endsWith(".bin")) bins.add(f);
                }
            }
            Collections.sort(bins, (a, b) -> a.getName().compareTo(b.getName()));
            List<String> used = new ArrayList<>();
            for (File f : bins) {
                if (kept.contains("kick_packets/" + f.getName())) used.add(f.getName());
            }
            sb.append("---- kick_packets 原始二进制文件（共 ").append(bins.size())
                    .append(" 个；最近一次踢线关联 ").append(used.size()).append(" 个）----\n");
            if (used.isEmpty()) {
                sb.append("（最近一次踢线未引用 .bin 文件）\n");
            } else {
                for (String name : used) {
                    File f = new File(pd, name);
                    sb.append(name).append("  ").append(f.length()).append(" bytes\n");
                }
            }
            return sb.toString();
        } catch (Throwable t) {
            return "（读取失败：" + t.getClass().getSimpleName() + "）\n";
        }
    }

    private static String latestKickGroup(String raw) {
        if (raw == null || raw.isEmpty()) return "";
        int first = raw.indexOf("===== [");
        if (first < 0) return "";
        String body = raw.substring(first);
        String[] recs = body.split("(?m)(?=^===== \\[)");
        SimpleDateFormat fmt = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US);
        long[] times = new long[recs.length];
        long latest = Long.MIN_VALUE;
        for (int i = 0; i < recs.length; i++) {
            times[i] = Long.MIN_VALUE;
            String r = recs[i];
            if (isStaleKickRecord(r)) continue;
            int end = r.indexOf(']');
            if (end > 8) {
                String ts = r.substring(7, Math.min(end, r.length()));
                try {
                    Date d = fmt.parse(ts);
                    if (d != null) {
                        times[i] = d.getTime();
                        if (times[i] > latest) latest = times[i];
                    }
                } catch (Throwable ignored) {}
            }
        }
        if (latest == Long.MIN_VALUE) return "";
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < recs.length; i++) {
            if (isStaleKickRecord(recs[i])) continue;
            if (times[i] != Long.MIN_VALUE && latest - times[i] <= 3000L) {
                out.append(recs[i]);
                if (!recs[i].endsWith("\n")) out.append('\n');
            }
        }
        String s = out.toString();
        if (s.length() > 80 * 1024) s = s.substring(s.length() - 80 * 1024);
        return s;
    }

    private static boolean isStaleKickRecord(String rec) {
        return rec != null && rec.contains(" KICK_INTENT =====")
                && rec.contains("source=Activity.onResume(");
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
            byte[] buf = new byte[(int) Math.min(len - skip, maxBytes) + 1];
            int off = 0;
            while (off < buf.length) {
                int r = in.read(buf, off, buf.length - off);
                if (r <= 0) break;
                off += r;
            }
            if (off <= 0) return new byte[0];
            int start = 0;
            if (skip > 0) {
                while (start < off && buf[start] != '\n') start++;
                if (start < off) start++;
                else start = 0;
            }
            int outLen = Math.min(off - start, maxBytes);
            if (outLen <= 0) return new byte[0];
            byte[] out = new byte[outLen];
            System.arraycopy(buf, start, out, 0, outLen);
            return out;
        } catch (Throwable ignored) {
            return new byte[0];
        } finally {
            if (in != null) {
                try { in.close(); } catch (Throwable ignored) {}
            }
        }
    }

    // ==================== formatting / reflection helpers ====================

    public static String captureStack() {
        try {
            StackTraceElement[] st = new Throwable().getStackTrace();
            StringBuilder sb = new StringBuilder();
            int added = 0;
            for (StackTraceElement e : st) {
                String cn = e.getClassName();
                if (cn.startsWith("io.github.xalsace.qqbypass")
                        || cn.startsWith("de.robv.android.xposed")
                        || cn.startsWith("org.matrix.vector")
                        || cn.startsWith("LSPatch_")
                        || cn.contains("HookBridge")
                        || cn.startsWith("java.lang.reflect")) continue;
                sb.append("  at ").append(cn).append('.').append(e.getMethodName())
                        .append('(').append(e.getFileName()).append(':').append(e.getLineNumber())
                        .append(")\n");
                if (++added >= 24) break;
            }
            return sb.length() == 0 ? "  (unknown)\n" : sb.toString();
        } catch (Throwable t) {
            return "  (unavailable)\n";
        }
    }

    private static Object tryCall(Object o, String methodName) {
        if (o == null) return null;
        try {
            for (Class<?> k = o.getClass(); k != null && k != Object.class; k = k.getSuperclass()) {
                Method m = null;
                try {
                    m = k.getDeclaredMethod(methodName);
                } catch (Throwable ignored) {}
                if (m != null) {
                    m.setAccessible(true);
                    return m.invoke(o);
                }
            }
        } catch (Throwable ignored) {}
        return null;
    }

    private static Object tryField(Object o, String fieldName) {
        if (o == null) return null;
        try {
            for (Class<?> k = o.getClass(); k != null && k != Object.class; k = k.getSuperclass()) {
                try {
                    Field f = k.getDeclaredField(fieldName);
                    f.setAccessible(true);
                    return f.get(o);
                } catch (Throwable ignored) {}
            }
        } catch (Throwable ignored) {}
        return null;
    }

    private static String formatMap(Object mapObj, int maxChars) {
        if (!(mapObj instanceof Map)) return "{}";
        StringBuilder sb = new StringBuilder("{");
        try {
            int count = 0;
            for (Object entryObj : ((Map<?, ?>) mapObj).entrySet()) {
                Map.Entry<?, ?> e = (Map.Entry<?, ?>) entryObj;
                if (count++ > 0) sb.append(", ");
                if (count > 64) { sb.append("..."); break; }
                sb.append(e.getKey()).append('=');
                Object v = e.getValue();
                if (v == null) sb.append("null");
                else if (v instanceof byte[]) {
                    sb.append("bytes(len=").append(((byte[]) v).length).append(") hex=")
                            .append(toHex((byte[]) v, 1024));
                } else if (v instanceof String) sb.append(quote((String) v));
                else sb.append(String.valueOf(v));
            }
        } catch (Throwable ignored) {}
        sb.append('}');
        return capChars(sb.toString(), maxChars);
    }

    private static String toHex(byte[] b, int maxBytes) {
        if (b == null) return "null";
        int n = Math.min(b.length, maxBytes);
        final char[] HEX = "0123456789abcdef".toCharArray();
        StringBuilder sb = new StringBuilder(n * 2 + 48);
        sb.append("bytes(len=").append(b.length).append(") hex=");
        for (int i = 0; i < n; i++) {
            int v = b[i] & 0xff;
            sb.append(HEX[v >>> 4]).append(HEX[v & 0x0f]);
        }
        if (b.length > n) sb.append("...(hex truncated at ").append(n).append(" bytes)");
        return sb.toString();
    }

    private static String quote(String s) {
        if (s == null) return "null";
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("\r", "\\r").replace("\n", "\\n") + "\"";
    }

    private static String capChars(String s, int max) {
        if (s == null) return "";
        if (s.length() <= max) return s;
        return s.substring(0, max) + "...(truncated " + s.length() + " chars)";
    }

    private static String fullTime() {
        synchronized (TIME_FORMAT) {
            return TIME_FORMAT.format(new Date());
        }
    }

    private static String hms() {
        synchronized (HMS_FORMAT) {
            return HMS_FORMAT.format(new Date());
        }
    }

    private static String fileTime() {
        synchronized (FILE_TIME_FORMAT) {
            return FILE_TIME_FORMAT.format(new Date());
        }
    }
}