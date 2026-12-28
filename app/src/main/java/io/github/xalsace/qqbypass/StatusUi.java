package io.github.xalsace.qqbypass;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Dialog;
import android.content.ContentResolver;
import android.content.ContentValues;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.MediaStore;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.DialogInterface;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.text.InputType;
import android.util.DisplayMetrics;
import android.util.TypedValue;
import android.view.ContextThemeWrapper;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

import io.github.xalsace.qqbypass.config.HookConfig;
import io.github.xalsace.qqbypass.detector.DexKitDetector;
import io.github.xalsace.qqbypass.hooks.ProtectionShieldHook;
import io.github.xalsace.qqbypass.hooks.UnifiedHookCoordinator;

/**
 * 状态检测界面。沿用 WeChatTablet 的设置 UI 方式：
 * 全部使用系统控件，LSPatch 集成模式下直接在 QQ 宿主进程里弹 Dialog，
 * 并用 ContextThemeWrapper 套框架浅色主题，避免 QQ 主题把控件改成它自己的样式。
 */
public final class StatusUi {

    private final Context context;
    private final Dialog dialog;

    private StatusUi(Context context, Dialog dialog) {
        this.context = context;
        this.dialog = dialog;
    }

    public static void show(Context context) {
        Context base = unwrapActivity(context);
        if (base == null) base = context;
        ModuleStatus.attachContext(base);
        Context themed = new ContextThemeWrapper(base, android.R.style.Theme_DeviceDefault_Light);
        Dialog dialog = new Dialog(themed, android.R.style.Theme_DeviceDefault_Light);
        dialog.setTitle("QQEnhancedBypass 状态检测");
        StatusUi ui = new StatusUi(themed, dialog);
        dialog.setContentView(ui.build(), new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        dialog.show();
        Window window = dialog.getWindow();
        if (window != null) {
            DisplayMetrics dm = base.getResources().getDisplayMetrics();
            window.setLayout((int) (dm.widthPixels * 0.94f), (int) (dm.heightPixels * 0.85f));
        }
    }

    private static Activity unwrapActivity(Context context) {
        Context c = context;
        while (c instanceof ContextWrapper) {
            if (c instanceof Activity) return (Activity) c;
            Context base = ((ContextWrapper) c).getBaseContext();
            if (base == null || base == c) break;
            c = base;
        }
        return null;
    }

    private View build() {
        ScrollView scroll = new ScrollView(context);
        scroll.setBackgroundColor(Color.WHITE);
        scroll.setFillViewport(true);

        LinearLayout root = new LinearLayout(context);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.WHITE);
        root.setPadding(dp(20), dp(16), dp(20), dp(28));
        scroll.addView(root, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));

        root.addView(header());

        addActionPair(root,
                "导出日志", new View.OnClickListener() {
                    @Override public void onClick(View v) { exportLogFile(); }
                },
                "重启 QQ", new View.OnClickListener() {
                    @Override public void onClick(View v) { confirmRestartQQ(); }
                });

        section(root, "模块状态");
        statusRow(root, "模块版本", BuildConfig.VERSION_NAME + "-lspatch-adapt");
        String host = "";
        try {
            host = context.getPackageName();
        } catch (Throwable ignored) {}
        statusRow(root, "宿主", host);
        statusRow(root, "进程", ModuleStatus.getProcessName()
                + (ModuleStatus.isMainProcess() ? "（主进程）" : "（子进程）"));
        statusRow(root, "模块入口", ModuleStatus.isLoaded() ? "已加载" : "未加载");
        statusRow(root, "保护等级", protectionText());
        statusRow(root, "DexKit", dexKitText());
        statusRow(root, "Native", nativeText());

        String entry = ModuleStatus.getEntryStatus();
        String detail = ModuleStatus.getEntryDetail();
        statusRow(root, "设置入口", entry
                + (detail == null || detail.isEmpty() ? "" : "（" + detail + "）"));
        statusRow(root, "上次下线/踢线记录", ModuleStatus.getLastKickSummary(context));

        section(root, "策略模式");
        modeSection(root);

        section(root, "诊断开关（排查 w21 用）");
        diagnosticSection(root);

        section(root, "设备指纹修改（Tablet 同款）");
        fingerprintSection(root);

        section(root, "机型校准（独立开关）");
        modelSection(root);

        section(root, "隐藏模块 / 隐藏包");
        hiddenPackagesSection(root);

        addActionPair(root,
                "复制状态", new View.OnClickListener() {
                    @Override public void onClick(View v) { copyStatus(); }
                },
                "刷新", new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        Context base = unwrapActivity(context);
                        dialog.dismiss();
                        show(base != null ? base : context);
                    }
                });

        root.addView(primaryButton("关闭", new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                dialog.dismiss();
            }
        }));

        TextView note = new TextView(context);
        note.setText("LSPatch 集成模式下直接在 QQ 宿主进程内显示状态，不依赖模块 App。\n"
                + "“状态检测”入口由 QQ 设置列表原生注入，失败时才会在设置页显示悬浮按钮。");
        note.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        note.setTextColor(Color.parseColor("#757575"));
        note.setPadding(0, dp(18), 0, 0);
        note.setLineSpacing(dp(3), 1f);
        root.addView(note);

        section(root, "最近日志");
        root.addView(logView());

        return scroll;
    }

    private TextView header() {
        TextView v = new TextView(context);
        v.setText("QQEnhancedBypass " + BuildConfig.VERSION_NAME + "\n"
                + BuildConfig.APPLICATION_ID);
        v.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        v.setTextColor(Color.parseColor("#757575"));
        v.setPadding(0, 0, 0, dp(8));
        return v;
    }

    private void section(LinearLayout root, String title) {
        TextView v = new TextView(context);
        v.setText(title);
        v.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f);
        v.setTextColor(Color.parseColor("#111111"));
        v.setTypeface(v.getTypeface(), Typeface.BOLD);
        v.setPadding(0, dp(20), 0, dp(6));
        root.addView(v);
    }

    private void statusRow(LinearLayout root, String label, String value) {
        LinearLayout box = new LinearLayout(context);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(0, dp(8), 0, dp(8));

        TextView labelView = new TextView(context);
        labelView.setText(label);
        labelView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        labelView.setTextColor(Color.parseColor("#757575"));
        box.addView(labelView);

        TextView valueView = new TextView(context);
        valueView.setText(value == null ? "" : value);
        valueView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        valueView.setTextColor(Color.parseColor("#111111"));
        valueView.setTextIsSelectable(true);
        valueView.setPadding(0, dp(3), 0, 0);
        valueView.setLineSpacing(dp(2), 1f);
        box.addView(valueView);

        root.addView(box);
    }

    private TextView logView() {
        TextView log = new TextView(context);
        log.setText(ModuleStatus.getLogsText(80));
        log.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        log.setTypeface(Typeface.MONOSPACE);
        log.setTextColor(Color.parseColor("#222222"));
        log.setTextIsSelectable(true);
        log.setLineSpacing(dp(2), 1f);
        log.setPadding(dp(10), dp(10), dp(10), dp(10));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.parseColor("#F5F5F5"));
        bg.setCornerRadius(dp(8));
        log.setBackground(bg);
        return log;
    }

    private void addActionPair(LinearLayout root, String leftText,
                               View.OnClickListener leftListener,
                               String rightText,
                               View.OnClickListener rightListener) {
        LinearLayout row = new LinearLayout(context);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, dp(4), 0, dp(2));
        row.addView(menuButton(leftText, leftListener));
        row.addView(menuButton(rightText, rightListener));
        root.addView(row);
    }

    private Button menuButton(String text, View.OnClickListener listener) {
        Button b = new Button(context);
        b.setText(text);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        b.setSingleLine(true);
        b.setGravity(android.view.Gravity.CENTER);
        b.setMinHeight(dp(48));
        b.setPadding(dp(4), 0, dp(4), 0);
        b.setOnClickListener(listener);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                0, dp(48), 1f);
        lp.setMargins(dp(4), dp(2), dp(4), dp(2));
        b.setLayoutParams(lp);
        return b;
    }

    private Button smallButton(String text, View.OnClickListener listener) {
        Button b = new Button(context);
        b.setText(text);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        b.setOnClickListener(listener);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMargins(dp(4), 0, dp(4), 0);
        b.setLayoutParams(lp);
        return b;
    }

    private Button primaryButton(String text, View.OnClickListener listener) {
        Button b = new Button(context);
        b.setText(text);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f);
        b.setOnClickListener(listener);
        b.setGravity(android.view.Gravity.CENTER);
        b.setPadding(0, dp(10), 0, dp(10));
        return b;
    }

    private void copyStatus() {
        try {
            // 1.0.38: copy the short status block only; full status + logs is
            // written by "导出日志" (clipboard couldn't hold the whole log).
            String text = ModuleStatus.buildStatusHeaderText(context);
            ClipboardManager cm = (ClipboardManager) context.getSystemService(
                    Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("QQEnhancedBypass status", text));
            }
            Toast.makeText(context, "已复制模块状态（不含日志）；完整状态+日志请点「导出日志」",
                    Toast.LENGTH_LONG).show();
        } catch (Throwable t) {
            XposedEntry.logError("QQSettingEntry copy status failed", t);
            Toast.makeText(context, "复制失败：" + t.getMessage(), Toast.LENGTH_SHORT).show();
        }
    }

    /**
     * One-click export: writes status + full in-memory ring buffer to
     * Download/QQEnhancedBypass/ (MediaStore on Android 10+), so it can be sent
     * from any file manager without adb or root.
     */
    private void exportLogFile() {
        String text = ModuleStatus.buildStatusText(context);
        String stamp = new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(new Date());
        String fileName = "QQEnhancedBypass-" + stamp + ".txt";
        try {
            String location;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                ContentValues values = new ContentValues();
                values.put(MediaStore.MediaColumns.DISPLAY_NAME, fileName);
                values.put(MediaStore.MediaColumns.MIME_TYPE, "text/plain");
                values.put(MediaStore.MediaColumns.RELATIVE_PATH,
                        Environment.DIRECTORY_DOWNLOADS + "/QQEnhancedBypass");
                ContentResolver resolver = context.getContentResolver();
                Uri uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
                if (uri == null) throw new IllegalStateException("MediaStore insert 返回空");
                try (OutputStream out = resolver.openOutputStream(uri)) {
                    if (out == null) throw new IllegalStateException("无法打开导出文件");
                    out.write(text.getBytes(StandardCharsets.UTF_8));
                }
                location = "下载/QQEnhancedBypass/" + fileName;
            } else {
                File dir = new File(Environment.getExternalStoragePublicDirectory(
                        Environment.DIRECTORY_DOWNLOADS), "QQEnhancedBypass");
                if (!dir.exists() && !dir.mkdirs()) {
                    throw new IllegalStateException("无法创建目录 " + dir);
                }
                File file = new File(dir, fileName);
                try (FileOutputStream out = new FileOutputStream(file)) {
                    out.write(text.getBytes(StandardCharsets.UTF_8));
                }
                location = "下载/QQEnhancedBypass/" + fileName;
            }
            Toast.makeText(context, "已导出：" + location, Toast.LENGTH_LONG).show();
        } catch (Throwable t) {
            // Fallback: app-specific external dir, always writable without permission.
            try {
                File dir = new File(context.getExternalFilesDir(null), "logs");
                if (!dir.exists()) dir.mkdirs();
                File file = new File(dir, fileName);
                try (FileOutputStream out = new FileOutputStream(file)) {
                    out.write(text.getBytes(StandardCharsets.UTF_8));
                }
                Toast.makeText(context, "已导出：" + file.getAbsolutePath(), Toast.LENGTH_LONG).show();
            } catch (Throwable t2) {
                XposedEntry.logError("QQSettingEntry export log failed", t);
                Toast.makeText(context, "导出失败：" + t.getMessage(), Toast.LENGTH_LONG).show();
            }
        }
    }

    private void modeSection(LinearLayout root) {
        String active = HookConfig.getActiveMode();
        String saved = HookConfig.readSavedMode(context);
        statusRow(root, "当前生效", HookConfig.labelFor(active)
                + "（" + active + "）\n" + HookConfig.getModeDescription(active));
        if (!active.equals(saved)) {
            statusRow(root, "待生效（重启 QQ 后）", HookConfig.labelFor(saved)
                    + "（" + saved + "）");
        }

        LinearLayout row = new LinearLayout(context);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, dp(4), 0, dp(2));
        row.addView(smallButton("动态", new View.OnClickListener() {
            @Override public void onClick(View v) { selectMode(HookConfig.MODE_DYNAMIC); }
        }));
        row.addView(smallButton("混合", new View.OnClickListener() {
            @Override public void onClick(View v) { selectMode(HookConfig.MODE_HYBRID); }
        }));
        row.addView(smallButton("9.3.50", new View.OnClickListener() {
            @Override public void onClick(View v) { selectMode(HookConfig.MODE_QQ950); }
        }));
        root.addView(row);

        TextView hint = new TextView(context);
        hint.setText("切换后需强停并重启 QQ 才会生效；通用 Hook 在三种模式下始终启用。");
        hint.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        hint.setTextColor(Color.parseColor("#757575"));
        hint.setPadding(0, dp(2), 0, dp(4));
        root.addView(hint);
    }

    private void selectMode(String mode) {
        boolean ok = HookConfig.saveMode(context, mode);
        if (!ok) {
            Toast.makeText(context, "保存模式失败", Toast.LENGTH_SHORT).show();
            return;
        }
        Toast.makeText(context, "已选择" + HookConfig.labelFor(mode)
                + "，请强停并重启 QQ 生效", Toast.LENGTH_LONG).show();
        Context base = unwrapActivity(context);
        dialog.dismiss();
        show(base != null ? base : context);
    }

    private void diagnosticSection(LinearLayout root) {
        boolean secActive = HookConfig.ENABLE_SECURITY_HOOKS;
        boolean secSaved = HookConfig.readSavedSecurityHooks(context);
        boolean rptActive = HookConfig.ENABLE_REPORT_BLOCK;
        boolean rptSaved = HookConfig.readSavedReportBlock(context);

        statusRow(root, "安全链路 Hook", "当前生效：" + (secActive ? "已开启" : "已关闭")
                + "（FEKit / QQSecuritySign / QSec / Turing）");
        if (secActive != secSaved) {
            statusRow(root, "待生效（重启 QQ 后）", "安全链路 Hook：" + (secSaved ? "开启" : "关闭"));
        }
        LinearLayout secRow = new LinearLayout(context);
        secRow.setOrientation(LinearLayout.HORIZONTAL);
        secRow.setPadding(0, dp(4), 0, dp(2));
        secRow.addView(smallButton("总关闭", new View.OnClickListener() {
            @Override public void onClick(View v) { setDiagnosticSwitch(0, false); }
        }));
        secRow.addView(smallButton("总开启", new View.OnClickListener() {
            @Override public void onClick(View v) { setDiagnosticSwitch(0, true); }
        }));
        root.addView(secRow);

        addSubSwitch(root, "· FEKit / QQSecuritySign Java Hook", "该组 Hook", HookConfig.isFekitHooksActive(),
                HookConfig.readSavedFekitHooks(context), 1);
        addSubSwitch(root, "· Native 安全 Hook（FEKit/QSec/Turing/proc）", "该组 Hook", HookConfig.isNativeSecurityHooksActive(),
                HookConfig.readSavedNativeSecurityHooks(context), 2);
        addSubSwitch(root, "· Turing Hook（开关/风控/DID）", "该组 Hook", HookConfig.isTuringHooksActive(),
                HookConfig.readSavedTuringHooks(context), 3);

        statusRow(root, "上报拦截", "当前生效：" + (rptActive ? "已开启" : "已关闭")
                + "（关闭后仅记录不拦截）");
        if (rptActive != rptSaved) {
            statusRow(root, "待生效（重启 QQ 后）", "上报拦截：" + (rptSaved ? "开启" : "关闭"));
        }
        LinearLayout rptRow = new LinearLayout(context);
        rptRow.setOrientation(LinearLayout.HORIZONTAL);
        rptRow.setPadding(0, dp(4), 0, dp(2));
        rptRow.addView(smallButton("关闭上报拦截", new View.OnClickListener() {
            @Override public void onClick(View v) { setDiagnosticSwitch(4, false); }
        }));
        rptRow.addView(smallButton("开启上报拦截", new View.OnClickListener() {
            @Override public void onClick(View v) { setDiagnosticSwitch(4, true); }
        }));
        root.addView(rptRow);

        TextView hint = new TextView(context);
        hint.setText("用于定位 SsoInfoSync w21：关闭安全链路 Hook 会跳过 FEKit/QQSecuritySign/QSec/Turing 相关 Java 与 Native Hook；关闭上报拦截后保留日志捕获但不丢包。修改后需强停并重启 QQ 生效。");
        hint.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        hint.setTextColor(Color.parseColor("#757575"));
        hint.setPadding(0, dp(2), 0, dp(4));
        hint.setLineSpacing(dp(2), 1f);
        root.addView(hint);
    }

    private void addSubSwitch(LinearLayout root, String title, String activeLabel, boolean active, boolean saved, final int which) {
        statusRow(root, title, "当前生效：" + (active ? "已开启" : "已关闭"));
        if (active != saved) {
            statusRow(root, "待生效（重启 QQ 后）", "该组：" + (saved ? "开启" : "关闭"));
        }
        LinearLayout row = new LinearLayout(context);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, dp(2), 0, dp(4));
        row.addView(smallButton("关闭", new View.OnClickListener() {
            @Override public void onClick(View v) { setDiagnosticSwitch(which, false); }
        }));
        row.addView(smallButton("开启", new View.OnClickListener() {
            @Override public void onClick(View v) { setDiagnosticSwitch(which, true); }
        }));
        root.addView(row);
    }

    private void setDiagnosticSwitch(int which, boolean enabled) {
        boolean ok;
        String label;
        if (which == 0) { ok = HookConfig.saveSecurityHooks(context, enabled); label = "安全链路 Hook 总开关"; }
        else if (which == 1) { ok = HookConfig.saveFekitHooks(context, enabled); label = "FEKit/QQSecuritySign Java Hook"; }
        else if (which == 2) { ok = HookConfig.saveNativeSecurityHooks(context, enabled); label = "Native 安全 Hook"; }
        else if (which == 3) { ok = HookConfig.saveTuringHooks(context, enabled); label = "Turing Hook"; }
        else { ok = HookConfig.saveReportBlock(context, enabled); label = "上报拦截"; }
        if (!ok) {
            Toast.makeText(context, "保存诊断开关失败", Toast.LENGTH_SHORT).show();
            return;
        }
        Toast.makeText(context, label + "已" + (enabled ? "开启" : "关闭")
                + "，请强停并重启 QQ 生效", Toast.LENGTH_LONG).show();
        reopen();
    }

    private void fingerprintSection(LinearLayout root) {
        boolean active = HookConfig.ENABLE_FINGERPRINT_SPOOF;
        boolean saved = HookConfig.readSavedFingerprintSpoof(context);
        statusRow(root, "当前生效", active
                ? "已开启：替换 wlogin guid/mac/android_id + Qimei + OAID/序列号/IMEI + http.agent"
                : "已关闭：保持真实设备指纹，不安装设备指纹 Hook");
        if (active != saved) {
            statusRow(root, "待生效（重启 QQ 后）", saved ? "开启" : "关闭");
        }

        HookConfig.FingerprintValues savedVals = HookConfig.readSavedFingerprintValues(context);
        statusRow(root, "已保存指纹（开启并重启 QQ 后生效）",
                "GUID: " + savedVals.guid
                + "\nandroid_id: " + savedVals.androidId
                + "\nMAC: " + savedVals.mac
                + "\nQimei: " + savedVals.qimei
                + "\nOAID: " + savedVals.oaid
                + "\nSERIAL: " + savedVals.serial
                + "\nIMEI: " + savedVals.imei);
        if (active) {
            HookConfig.FingerprintValues activeVals = HookConfig.getActiveFingerprintValues();
            statusRow(root, "当前进程生效指纹", "GUID: " + activeVals.guid
                    + "\nandroid_id: " + activeVals.androidId
                    + "\nMAC: " + activeVals.mac
                    + "\nQimei: " + activeVals.qimei
                    + "\nOAID: " + activeVals.oaid
                    + "\nSERIAL: " + activeVals.serial
                    + "\nIMEI: " + activeVals.imei);
        } else {
            statusRow(root, "当前进程生效指纹", "未开启，正在使用真实设备指纹");
        }

        LinearLayout newDeviceRow = new LinearLayout(context);
        newDeviceRow.setOrientation(LinearLayout.HORIZONTAL);
        newDeviceRow.setPadding(0, dp(4), 0, dp(2));
        newDeviceRow.addView(smallButton("一键生成新设备（保持真实机型）", new View.OnClickListener() {
            @Override public void onClick(View v) { createNewDevice(); }
        }));
        root.addView(newDeviceRow);

        LinearLayout row = new LinearLayout(context);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, dp(2), 0, dp(2));
        row.addView(smallButton("开启指纹修改", new View.OnClickListener() {
            @Override public void onClick(View v) { selectFingerprintSpoof(true); }
        }));
        row.addView(smallButton("关闭指纹修改", new View.OnClickListener() {
            @Override public void onClick(View v) { selectFingerprintSpoof(false); }
        }));
        root.addView(row);

        LinearLayout fpRow = new LinearLayout(context);
        fpRow.setOrientation(LinearLayout.HORIZONTAL);
        fpRow.setPadding(0, dp(2), 0, dp(2));
        fpRow.addView(smallButton("随机生成一套指纹", new View.OnClickListener() {
            @Override public void onClick(View v) { randomizeFingerprint(); }
        }));
        fpRow.addView(smallButton("恢复默认指纹", new View.OnClickListener() {
            @Override public void onClick(View v) { resetFingerprint(); }
        }));
        root.addView(fpRow);

        TextView hint = new TextView(context);
        hint.setText("「一键生成新设备」会保持真实机型，同时整组随机并原子保存 GUID / android_id / MAC / "
                + "Qimei / OAID / 序列号 / IMEI，强制关闭机型校准并开启指纹修改，让服务端把本次登录视为同型号的新设备。"
                + "「随机生成一套指纹」也覆盖同样 7 项标识但保留当前机型设置；首次开启自动随机一套，不会使用固定默认值。"
                + "保存后会询问是否立即强制重启 QQ；也可点页面底部「重启 QQ」。日志会落盘保留上一会话，"
                + "被踢回登录页后重新登录再导出也能看到上一会话与上次踢线记录。");
        hint.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        hint.setTextColor(Color.parseColor("#757575"));
        hint.setPadding(0, dp(2), 0, dp(4));
        root.addView(hint);
    }

    private void modelSection(LinearLayout root) {
        boolean active = HookConfig.ENABLE_MODEL_SPOOF;
        boolean saved = HookConfig.readSavedModelSpoof(context);
        statusRow(root, "当前生效", active
                ? "已开启：统一覆盖 Build / SystemProperties / Pandora / http.agent / Native"
                : "已关闭：保持真实机型，不安装机型 Hook");
        if (active != saved) {
            statusRow(root, "待生效（重启 QQ 后）", saved ? "开启" : "关闭");
        }

        HookConfig.FingerprintValues savedVals = HookConfig.readSavedFingerprintValues(context);
        statusRow(root, "已保存机型（开启并重启 QQ 后生效）",
                "MODEL: " + savedVals.model
                + "\nBRAND: " + savedVals.brand
                + "\nMANUFACTURER: " + savedVals.manufacturer
                + "\nDEVICE: " + savedVals.device);
        statusRow(root, "真实机型（启动时采集）",
                "MODEL: " + HookConfig.getRealModel()
                + "\nBRAND: " + HookConfig.getRealBrand()
                + "\nMANUFACTURER: " + HookConfig.getRealManufacturer()
                + "\nDEVICE: " + HookConfig.getRealDevice());
        HookConfig.FingerprintValues activeVals = HookConfig.getActiveFingerprintValues();
        statusRow(root, "当前进程生效机型", active
                ? "MODEL: " + activeVals.model
                    + "\nBRAND: " + activeVals.brand
                    + "\nMANUFACTURER: " + activeVals.manufacturer
                    + "\nDEVICE: " + activeVals.device
                : "未开启，正在使用真实机型");

        EditText modelInput = modelField(root, "MODEL（可自定义）", savedVals.model, HookConfig.getRealModel());
        EditText brandInput = modelField(root, "BRAND（可自定义）", savedVals.brand, HookConfig.getRealBrand());
        EditText manufacturerInput = modelField(root, "MANUFACTURER（可自定义）", savedVals.manufacturer,
                HookConfig.getRealManufacturer());
        EditText deviceInput = modelField(root, "DEVICE（可自定义）", savedVals.device, HookConfig.getRealDevice());

        LinearLayout row = new LinearLayout(context);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, dp(4), 0, dp(2));
        row.addView(smallButton("开启机型校准", new View.OnClickListener() {
            @Override public void onClick(View v) { selectModelSpoof(true); }
        }));
        row.addView(smallButton("关闭机型校准", new View.OnClickListener() {
            @Override public void onClick(View v) { selectModelSpoof(false); }
        }));
        root.addView(row);

        LinearLayout restoreRow = new LinearLayout(context);
        restoreRow.setOrientation(LinearLayout.HORIZONTAL);
        restoreRow.setPadding(0, dp(2), 0, dp(2));
        restoreRow.addView(smallButton("保存自定义并启用", new View.OnClickListener() {
            @Override public void onClick(View v) {
                saveCustomModel(modelInput, brandInput, manufacturerInput, deviceInput);
            }
        }));
        restoreRow.addView(smallButton("恢复真实机型", new View.OnClickListener() {
            @Override public void onClick(View v) { restoreRealModel(); }
        }));
        root.addView(restoreRow);

        TextView hint = new TextView(context);
        hint.setText("默认关闭。开启后会统一覆盖 android.os.Build、SystemProperties、Pandora DeviceInfoMonitor、"
                + "http.agent 以及 Native __system_property_get，避免只改一层出现跨层不一致。"
                + "四个值可手动填写后点「保存自定义并启用」，建议一起修改，避免跨层不一致；"
                + "留空保存会校验失败，恢复真实机型会填回启动时采集的值。"
                + "不要和 QFun 的机型伪装同时开启；需强停并重启 QQ 生效，"
                + "若发生未捕获闪退，下次启动会自动关闭开关。");
        hint.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        hint.setTextColor(Color.parseColor("#757575"));
        hint.setPadding(0, dp(2), 0, dp(4));
        root.addView(hint);
    }

    /**
     * 1.0.37: hidden module / hidden package master switch + custom extra list.
     * The switch only affects package hiding (module/extra list + PackageManager
     * query interception); report blocks, stream filter, property/settings
     * shields stay enabled. Custom list is saved to host
     * files/qeb_hidden_packages.txt (can be pasted from the companion scanner app).
     */
    private void hiddenPackagesSection(LinearLayout root) {
        boolean active = ProtectionShieldHook.isHidePackagesActive();
        boolean saved = HookConfig.readSavedHidePackages(context);
        statusRow(root, "当前生效（重启 QQ 后按新开关）", active
                ? "已开启：隐藏模块包名与额外隐藏包，并拦截 PackageManager 包查询"
                : "已关闭：不隐藏模块包名/额外隐藏包，也不拦截 PackageManager 包查询\n（上报阻断、流过滤、属性/调试开关等其余防护保持开启）");
        if (active != saved) {
            statusRow(root, "待生效（重启 QQ 后）", saved ? "开启" : "关闭");
        }
        String autoSummary = ProtectionShieldHook.getAutoHiddenModulesSummary();
        statusRow(root, "自动发现的内嵌模块（" + ProtectionShieldHook.getAutoHiddenModulesCount()
                        + " 个，来自 LSPatch 内嵌/缓存目录）",
                autoSummary == null || autoSummary.isEmpty()
                        ? "（未发现：可能不是 LSPatch 包或目录结构变化；仍使用内置清单）"
                        : autoSummary);

        LinearLayout row = new LinearLayout(context);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setPadding(0, dp(4), 0, dp(2));
        row.addView(smallButton("开启隐藏包", new View.OnClickListener() {
            @Override public void onClick(View v) { selectHidePackages(true); }
        }));
        row.addView(smallButton("关闭隐藏包", new View.OnClickListener() {
            @Override public void onClick(View v) { selectHidePackages(false); }
        }));
        root.addView(row);

        LinearLayout box = new LinearLayout(context);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(0, dp(8), 0, dp(2));

        TextView labelView = new TextView(context);
        labelView.setText("自定义额外隐藏包（每行一个，或用英文逗号分隔；可与模块扫描器复制结果一起粘贴）");
        labelView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        labelView.setTextColor(Color.parseColor("#757575"));
        box.addView(labelView);

        final EditText extraInput = new EditText(context);
        extraInput.setText(HookConfig.readHiddenPackagesText(context));
        extraInput.setHint("例如：me.yxp.qfun\ntop.qwish.xposed");
        extraInput.setSingleLine(false);
        extraInput.setMinLines(4);
        extraInput.setGravity(android.view.Gravity.TOP | android.view.Gravity.START);
        extraInput.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        extraInput.setTypeface(Typeface.MONOSPACE);
        extraInput.setInputType(InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        extraInput.setPadding(dp(10), dp(8), dp(10), dp(8));
        box.addView(extraInput, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        root.addView(box);

        root.addView(primaryButton("保存隐藏包清单", new View.OnClickListener() {
            @Override public void onClick(View v) {
                String text = extraInput.getText().toString();
                if (!HookConfig.saveHiddenPackagesText(context, text)) {
                    Toast.makeText(context, "保存隐藏包清单失败", Toast.LENGTH_SHORT).show();
                    return;
                }
                int n = ProtectionShieldHook.countPackageTokens(text);
                Toast.makeText(context, "已保存 " + n + " 个自定义隐藏包，强停并重启 QQ 后生效",
                        Toast.LENGTH_LONG).show();
            }
        }));

        TextView hint = new TextView(context);
        hint.setText("关闭「隐藏包」后不再隐藏模块包名与额外隐藏包，也不再拦截 PackageManager 包查询；"
                + "上报阻断、readLine 流过滤、SystemProperties 覆盖、Settings.Global 调试开关、自毁防护等其余防护保持开启。"
                + "内嵌进 QQ 的 LSPatch 模块会自动从宿主 assets/lspatch、assets/vector 与 cache/lspatch 目录识别并隐藏，无需手填；"
                + "未嵌入、单独安装的模块可用辅助 App「模块扫描器」点「扫描」→「复制全部包名」，再粘贴到上面的输入框并保存。"
                + "输入框支持换行、英文逗号、分号、中文逗号「，」、顿号「、」分隔；# 开头的注释行会被忽略。"
                + "继续兼容读取旧 wxtablet_conf.xml 的 extra_hidden_packages。所有改动均需强停并重启 QQ 生效。");
        hint.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        hint.setTextColor(Color.parseColor("#757575"));
        hint.setPadding(0, dp(2), 0, dp(4));
        root.addView(hint);
    }

    private void selectHidePackages(boolean enabled) {
        if (!HookConfig.saveHidePackages(context, enabled)) {
            Toast.makeText(context, "保存隐藏包开关失败", Toast.LENGTH_SHORT).show();
            return;
        }
        Toast.makeText(context, enabled
                ? "已开启隐藏包，请强停并重启 QQ 生效"
                : "已关闭隐藏包（仅关闭隐藏包相关的拦截，其余防护保持开启），请强停并重启 QQ 生效",
                Toast.LENGTH_LONG).show();
        reopen();
    }

    private EditText modelField(LinearLayout root, String label, String value, String hint) {
        LinearLayout box = new LinearLayout(context);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(0, dp(4), 0, dp(2));

        TextView labelView = new TextView(context);
        labelView.setText(label);
        labelView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        labelView.setTextColor(Color.parseColor("#757575"));
        box.addView(labelView);

        EditText input = new EditText(context);
        input.setText(value == null ? "" : value);
        input.setHint(hint == null ? "" : hint);
        input.setSingleLine(true);
        input.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
        input.setPadding(dp(10), dp(8), dp(10), dp(8));
        box.addView(input, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        root.addView(box);
        return input;
    }

    private void saveCustomModel(EditText modelInput, EditText brandInput,
                                 EditText manufacturerInput, EditText deviceInput) {
        String model = modelInput.getText().toString().trim();
        String brand = brandInput.getText().toString().trim();
        String manufacturer = manufacturerInput.getText().toString().trim();
        String device = deviceInput.getText().toString().trim();
        if (!HookConfig.isValidModelValue(model)) {
            showInvalidModelField("MODEL");
            return;
        }
        if (!HookConfig.isValidModelValue(brand)) {
            showInvalidModelField("BRAND");
            return;
        }
        if (!HookConfig.isValidModelValue(manufacturer)) {
            showInvalidModelField("MANUFACTURER");
            return;
        }
        if (!HookConfig.isValidModelValue(device)) {
            showInvalidModelField("DEVICE");
            return;
        }
        if (!HookConfig.saveModelValues(context, model, brand, manufacturer, device)) {
            Toast.makeText(context, "保存自定义机型失败", Toast.LENGTH_SHORT).show();
            return;
        }
        if (!HookConfig.saveModelSpoof(context, true)) {
            Toast.makeText(context, "机型值已保存，但开启机型校准失败", Toast.LENGTH_LONG).show();
            return;
        }
        Toast.makeText(context, "已保存自定义机型并开启机型校准，请强停并重启 QQ 生效",
                Toast.LENGTH_LONG).show();
        reopen();
    }

    private void showInvalidModelField(String field) {
        Toast.makeText(context, field + " 无效：不能为空，长度 1-64，不能包含 = 或控制字符",
                Toast.LENGTH_LONG).show();
    }

    private void selectModelSpoof(boolean enabled) {
        if (!HookConfig.saveModelSpoof(context, enabled)) {
            Toast.makeText(context, "保存机型校准开关失败", Toast.LENGTH_SHORT).show();
            return;
        }
        Toast.makeText(context, enabled
                ? "已开启机型校准，请强停并重启 QQ 生效"
                : "已关闭机型校准，请强停并重启 QQ 生效", Toast.LENGTH_LONG).show();
        reopen();
    }

    private void restoreRealModel() {
        String model = HookConfig.getRealModel();
        String brand = HookConfig.getRealBrand();
        String manufacturer = HookConfig.getRealManufacturer();
        String device = HookConfig.getRealDevice();
        if (!HookConfig.saveModelValues(context, model, brand, manufacturer, device)) {
            Toast.makeText(context, "保存真实机型失败", Toast.LENGTH_SHORT).show();
            return;
        }
        Toast.makeText(context, "已恢复真实机型 " + model + "，强停重启 QQ 后生效",
                Toast.LENGTH_LONG).show();
        reopen();
    }

    private void createNewDevice() {
        if (!HookConfig.saveNewDeviceIdentity(context)) {
            Toast.makeText(context, "生成新设备身份失败", Toast.LENGTH_LONG).show();
            return;
        }
        reopen();
        new AlertDialog.Builder(context)
                .setTitle("新设备身份已保存")
                .setMessage("已保持真实机型并开启指纹修改、关闭机型校准。\n是否立即强制重启 QQ 使其生效？")
                .setPositiveButton("立即重启", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int which) {
                        if (!QqRestart.restartQQ(context)) {
                            Toast.makeText(context, "重启失败，请手动强停 QQ 后重新打开",
                                    Toast.LENGTH_LONG).show();
                        }
                    }
                })
                .setNegativeButton("稍后", null)
                .show();
    }

    private void confirmRestartQQ() {
        new AlertDialog.Builder(context)
                .setTitle("强制重启 QQ")
                .setMessage("将立即结束当前 QQ 进程并重新启动，未保存的聊天操作请先完成。确定现在重启？")
                .setPositiveButton("立即重启", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface d, int which) {
                        if (!QqRestart.restartQQ(context)) {
                            Toast.makeText(context, "重启失败，请手动强停 QQ 后重新打开",
                                    Toast.LENGTH_LONG).show();
                        }
                    }
                })
                .setNegativeButton("取消", null)
                .show();
    }

    private void selectFingerprintSpoof(boolean enabled) {
        boolean autoRandomized = false;
        if (enabled && !HookConfig.hasSavedFingerprintValues(context)) {
            HookConfig.FingerprintValues fp = HookConfig.generateRandomFingerprint();
            if (!HookConfig.saveFingerprintValues(context, fp)) {
                Toast.makeText(context, "生成随机指纹失败", Toast.LENGTH_SHORT).show();
                return;
            }
            autoRandomized = true;
        }
        if (!HookConfig.saveFingerprintSpoof(context, enabled)) {
            Toast.makeText(context, "保存设备指纹开关失败", Toast.LENGTH_SHORT).show();
            return;
        }
        String msg = enabled
                ? (autoRandomized
                    ? "已开启设备指纹修改，并自动随机生成一套指纹，请强停并重启 QQ 生效"
                    : "已开启设备指纹修改，请强停并重启 QQ 生效")
                : "已关闭设备指纹修改，请强停并重启 QQ 生效";
        Toast.makeText(context, msg, Toast.LENGTH_LONG).show();
        reopen();
    }

    private void randomizeFingerprint() {
        HookConfig.FingerprintValues fp = HookConfig.generateRandomFingerprint();
        if (!HookConfig.saveFingerprintValues(context, fp)) {
            Toast.makeText(context, "保存随机指纹失败", Toast.LENGTH_SHORT).show();
            return;
        }
        if (!HookConfig.saveFingerprintSpoof(context, true)) {
            Toast.makeText(context, "保存设备指纹开关失败", Toast.LENGTH_SHORT).show();
            return;
        }
        Toast.makeText(context, "已随机生成一套指纹并开启指纹修改，请强停并重启 QQ 生效",
                Toast.LENGTH_LONG).show();
        reopen();
    }

    private void resetFingerprint() {
        HookConfig.FingerprintValues fp = HookConfig.FingerprintValues.defaults();
        if (!HookConfig.saveFingerprintValues(context, fp)) {
            Toast.makeText(context, "恢复默认指纹失败", Toast.LENGTH_SHORT).show();
            return;
        }
        Toast.makeText(context, "已恢复默认指纹，强停重启 QQ 后生效", Toast.LENGTH_LONG).show();
        reopen();
    }

    private void reopen() {
        Context base = unwrapActivity(context);
        dialog.dismiss();
        show(base != null ? base : context);
    }

    private String protectionText() {
        try {
            return UnifiedHookCoordinator.getProtectionLevel()
                    + "\n" + UnifiedHookCoordinator.getProtectionBreakdown()
                    + "\n未覆盖：" + UnifiedHookCoordinator.getProtectionMissing();
        } catch (Throwable t) {
            return "读取失败（" + t.getClass().getSimpleName() + "）";
        }
    }

    private String dexKitText() {
        try {
            return (DexKitDetector.isEnabled() ? "已启用" : "未启用")
                    + (DexKitDetector.isReady() ? " / 已就绪" : " / 未就绪");
        } catch (Throwable t) {
            return "读取失败（" + t.getClass().getSimpleName() + "）";
        }
    }

    private String nativeText() {
        try {
            boolean libLoaded = NativeBypass.isLibraryLoaded();
            StringBuilder sb = new StringBuilder();
            sb.append(libLoaded ? "库已加载" : "库未加载");
            if (libLoaded) {
                sb.append(" / Hook ").append(NativeBypass.isHooksInstalled() ? "已安装" : "未安装");
                String status = NativeBypass.getHookStatus();
                if (status != null && !status.isEmpty()) {
                    sb.append(" / ").append(status);
                }
            }
            return sb.toString();
        } catch (Throwable t) {
            return "读取失败（" + t.getClass().getSimpleName() + "）";
        }
    }

    private int dp(int value) {
        return (int) (value * context.getResources().getDisplayMetrics().density + 0.5f);
    }
}
