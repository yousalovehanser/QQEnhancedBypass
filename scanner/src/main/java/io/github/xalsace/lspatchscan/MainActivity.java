package io.github.xalsace.lspatchscan;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * 辅助扫描器：列出「已安装的 Xposed/LSPatch 模块」以及「LSPatch 重打包宿主里内嵌的模块」，
 * 一键复制为多行包名，粘贴到 QQEnhancedBypass 状态页「隐藏模块 / 隐藏包」输入框即可。
 * 只读扫描，不修改任何系统或其它应用数据。
 */
public class MainActivity extends Activity {

    private static final String LSPATCH_MODULE_PREFIX = "assets/lspatch/modules/";
    private static final Pattern PKG_NAME =
            Pattern.compile("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+");

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final LinkedHashMap<String, String> embedded = new LinkedHashMap<>(); // 内嵌模块包名 -> 宿主包名
    private final TreeSet<String> standalone = new TreeSet<>();                   // 独立安装的模块
    private final TreeSet<String> patchedHosts = new TreeSet<>();                 // 被 LSPatch 重打包的宿主
    private final TreeSet<String> managers = new TreeSet<>();                     // LSPatch 管理器
    private volatile boolean scanning = false;

    private TextView statusView;
    private TextView resultView;
    private Button scanButton;
    private Button copyAllButton;
    private Button copyStandaloneButton;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(buildUi());
    }

    private View buildUi() {
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(Color.WHITE);
        scroll.setFillViewport(true);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(18), dp(16), dp(18), dp(28));

        TextView title = new TextView(this);
        title.setText("模块扫描器");
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 20f);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextColor(Color.parseColor("#111111"));
        root.addView(title);

        TextView desc = new TextView(this);
        desc.setText("点「扫描」列出本机已安装的 Xposed/LSPatch 模块，以及 LSPatch 重打包 QQ 时内嵌的模块；"
                + "点「复制」后，到 QQ → 设置 → QQ增强 → 状态检测 → 「隐藏模块 / 隐藏包」输入框粘贴并保存，"
                + "再强停重启 QQ 生效。只读扫描，不修改任何东西。");
        desc.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        desc.setTextColor(Color.parseColor("#555555"));
        desc.setPadding(0, dp(6), 0, dp(12));
        desc.setLineSpacing(dp(2), 1f);
        root.addView(desc);

        LinearLayout row1 = new LinearLayout(this);
        row1.setOrientation(LinearLayout.HORIZONTAL);
        scanButton = makeButton("扫描", new View.OnClickListener() {
            @Override public void onClick(View v) { startScan(); }
        });
        copyAllButton = makeButton("复制全部包名", new View.OnClickListener() {
            @Override public void onClick(View v) { copyAll(); }
        });
        copyStandaloneButton = makeButton("复制仅独立模块", new View.OnClickListener() {
            @Override public void onClick(View v) { copyStandalone(); }
        });
        row1.addView(scanButton);
        row1.addView(copyAllButton);
        row1.addView(copyStandaloneButton);
        root.addView(row1);

        statusView = new TextView(this);
        statusView.setText("尚未扫描。点「扫描」开始。");
        statusView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        statusView.setTextColor(Color.parseColor("#333333"));
        statusView.setPadding(0, dp(12), 0, dp(8));
        root.addView(statusView);

        resultView = new TextView(this);
        resultView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        resultView.setTypeface(Typeface.MONOSPACE);
        resultView.setTextColor(Color.parseColor("#111111"));
        resultView.setTextIsSelectable(true);
        resultView.setLineSpacing(dp(2), 1f);
        root.addView(resultView);

        scroll.addView(root, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return scroll;
    }

    private Button makeButton(String text, View.OnClickListener l) {
        Button b = new Button(this);
        b.setText(text);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        b.setSingleLine(true);
        b.setAllCaps(false);
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setPadding(dp(6), 0, dp(6), 0);
        b.setOnClickListener(l);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, dp(46), 1f);
        lp.setMargins(dp(3), 0, dp(3), 0);
        b.setLayoutParams(lp);
        return b;
    }

    private void startScan() {
        if (scanning) {
            Toast.makeText(this, "正在扫描，请稍等", Toast.LENGTH_SHORT).show();
            return;
        }
        scanning = true;
        scanButton.setEnabled(false);
        statusView.setText("正在扫描已安装应用…");
        resultView.setText("");
        new Thread(new Runnable() {
            @Override public void run() {
                final ScanResult r = doScan();
                ui.post(new Runnable() {
                    @Override public void run() {
                        scanning = false;
                        scanButton.setEnabled(true);
                        applyResult(r);
                    }
                });
            }
        }, "qeb-module-scan").start();
    }

    private static final class ScanResult {
        final int totalApps;
        final List<String> embeddedPkgs = new ArrayList<>();
        final Map<String, String> embeddedHost = new LinkedHashMap<>();
        final List<String> standalone = new ArrayList<>();
        final List<String> patchedHosts = new ArrayList<>();
        final List<String> managers = new ArrayList<>();
        final String error;

        ScanResult(int totalApps, String error) {
            this.totalApps = totalApps;
            this.error = error;
        }
    }

    private ScanResult doScan() {
        PackageManager pm = getPackageManager();
        List<PackageInfo> apps;
        try {
            apps = pm.getInstalledPackages(PackageManager.GET_META_DATA);
        } catch (Throwable t) {
            return new ScanResult(0, "枚举已安装应用失败：" + t);
        }
        ScanResult r = new ScanResult(apps.size(), null);
        int idx = 0;
        for (PackageInfo pi : apps) {
            idx++;
            final int done = idx;
            if (idx % 25 == 0) {
                ui.post(new Runnable() {
                    @Override public void run() {
                        if (scanning) statusView.setText("扫描中 " + done + "/" + r.totalApps + "…");
                    }
                });
            }
            String pkg = pi.packageName;
            if (pkg == null) continue;
            ApplicationInfo ai = pi.applicationInfo;
            if (ai == null) continue;

            boolean isXposedModule = false;
            try {
                Bundle md = ai.metaData;
                if (md != null) {
                    if (md.containsKey("xposedmodule") || md.containsKey("xposedminversion")
                            || md.containsKey("xposeddescription")) {
                        isXposedModule = true;
                    }
                }
            } catch (Throwable ignored) {}

            String src = ai.sourceDir;
            if (src != null && !src.isEmpty()) {
                ZipFile zf = null;
                try {
                    zf = new ZipFile(src);
                    if (!isXposedModule && zf.getEntry("assets/xposed_init") != null) {
                        isXposedModule = true;
                    }
                    if (zf.getEntry("assets/lspatch/loader.dex") != null) {
                        r.patchedHosts.add(pkg);
                        Enumeration<? extends ZipEntry> en = zf.entries();
                        while (en.hasMoreElements()) {
                            String name = en.nextElement().getName();
                            if (name.startsWith(LSPATCH_MODULE_PREFIX) && name.endsWith(".apk")) {
                                String mod = name.substring(LSPATCH_MODULE_PREFIX.length(),
                                        name.length() - 4);
                                if (mod.indexOf('/') < 0 && PKG_NAME.matcher(mod).matches()) {
                                    if (!r.embeddedHost.containsKey(mod)) {
                                        r.embeddedHost.put(mod, pkg);
                                        r.embeddedPkgs.add(mod);
                                    }
                                }
                            }
                        }
                    }
                } catch (Throwable ignored) {
                } finally {
                    if (zf != null) {
                        try { zf.close(); } catch (Throwable ignored) {}
                    }
                }
            }

            if ("org.lsposed.lspatch".equals(pkg)) {
                r.managers.add(pkg);
            }
            if (isXposedModule) {
                r.standalone.add(pkg);
            }
        }
        java.util.Collections.sort(r.embeddedPkgs);
        java.util.Collections.sort(r.standalone);
        java.util.Collections.sort(r.patchedHosts);
        java.util.Collections.sort(r.managers);
        return r;
    }

    private void applyResult(ScanResult r) {
        embedded.clear();
        standalone.clear();
        patchedHosts.clear();
        managers.clear();
        if (r.error != null) {
            statusView.setText(r.error);
            return;
        }
        embedded.putAll(r.embeddedHost);
        standalone.addAll(r.standalone);
        patchedHosts.addAll(r.patchedHosts);
        managers.addAll(r.managers);

        StringBuilder body = new StringBuilder();
        body.append("【LSPatch 内嵌模块】(").append(r.embeddedPkgs.size()).append(")\n");
        if (r.embeddedPkgs.isEmpty()) {
            body.append("  （未发现；可能本机没有 LSPatch 重打包应用，或其 APK 不可读）\n");
        } else {
            for (String m : r.embeddedPkgs) {
                body.append("  ").append(m).append("  ← ").append(r.embeddedHost.get(m)).append('\n');
            }
        }
        body.append("\n【已安装的 Xposed / LSPatch 模块】(").append(r.standalone.size()).append(")\n");
        if (r.standalone.isEmpty()) {
            body.append("  （无）\n");
        } else {
            for (String m : r.standalone) body.append("  ").append(m).append('\n');
        }
        if (!r.managers.isEmpty()) {
            body.append("\n【LSPatch 管理器】\n");
            for (String m : r.managers) body.append("  ").append(m).append('\n');
        }
        if (!r.patchedHosts.isEmpty()) {
            body.append("\n【被 LSPatch 重打包的应用（仅参考）】(").append(r.patchedHosts.size()).append(")\n");
            for (String h : r.patchedHosts) body.append("  ").append(h).append('\n');
        }
        resultView.setText(body.toString());
        statusView.setText("扫描完成：共 " + r.totalApps + " 个应用｜内嵌模块 "
                + r.embeddedPkgs.size() + " 个｜独立模块 " + r.standalone.size()
                + " 个｜重打包宿主 " + r.patchedHosts.size() + " 个");
    }

    private List<String> allPackages() {
        TreeSet<String> all = new TreeSet<>();
        all.addAll(embedded.keySet());
        all.addAll(standalone);
        all.addAll(managers);
        return new ArrayList<>(all);
    }

    private void copyAll() {
        List<String> list = allPackages();
        if (list.isEmpty()) {
            Toast.makeText(this, "没有可复制的包名，请先点「扫描」", Toast.LENGTH_SHORT).show();
            return;
        }
        copyJoin(list, "全部包名");
    }

    private void copyStandalone() {
        List<String> list = new ArrayList<>(standalone);
        if (list.isEmpty()) {
            Toast.makeText(this, "没有扫描到独立安装的模块，请先点「扫描」", Toast.LENGTH_SHORT).show();
            return;
        }
        copyJoin(list, "独立模块包名");
    }

    private void copyJoin(List<String> list, String label) {
        StringBuilder sb = new StringBuilder();
        for (String p : list) {
            if (sb.length() > 0) sb.append('\n');
            sb.append(p);
        }
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm == null) throw new IllegalStateException("剪贴板不可用");
            cm.setPrimaryClip(ClipData.newPlainText("QEB hidden packages", sb.toString()));
            Toast.makeText(this, "已复制 " + list.size() + " 个" + label
                    + "，去 QQ 状态页「隐藏模块 / 隐藏包」粘贴并保存", Toast.LENGTH_LONG).show();
        } catch (Throwable t) {
            Toast.makeText(this, "复制失败：" + t, Toast.LENGTH_LONG).show();
        }
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
