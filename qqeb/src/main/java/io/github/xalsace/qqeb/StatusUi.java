package io.github.xalsace.qqeb;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ContentValues;
import android.content.Context;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.provider.MediaStore;
import android.text.method.ScrollingMovementMethod;
import android.util.TypedValue;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/**
 * qqeb 精简界面：仅保留状态展示、复制状态、导出日志、刷新、关闭。
 */
public final class StatusUi {
    private StatusUi() {}

    public static void show(final Context context) {
        if (context == null) return;
        try {
            ModuleStatus.attachContext(context);

            final LinearLayout root = new LinearLayout(context);
            root.setOrientation(LinearLayout.VERTICAL);
            int pad = dp(context, 14);
            root.setPadding(pad, pad, pad, pad);

            final TextView statusView = new TextView(context);
            statusView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
            statusView.setTypeface(Typeface.MONOSPACE);
            statusView.setText(ModuleStatus.buildStatusHeaderText(context));
            root.addView(statusView, new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT));

            final TextView logView = new TextView(context);
            logView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f);
            logView.setTypeface(Typeface.MONOSPACE);
            logView.setMovementMethod(new ScrollingMovementMethod());
            logView.setText(ModuleStatus.getLogsText());
            ScrollView scroll = new ScrollView(context);
            scroll.setFillViewport(true);
            scroll.addView(logView, new ScrollView.LayoutParams(
                    ScrollView.LayoutParams.MATCH_PARENT,
                    ScrollView.LayoutParams.WRAP_CONTENT));
            LinearLayout.LayoutParams scrollLp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
            scrollLp.topMargin = dp(context, 8);
            root.addView(scroll, scrollLp);

            final LinearLayout buttons = new LinearLayout(context);
            buttons.setOrientation(LinearLayout.HORIZONTAL);
            LinearLayout.LayoutParams btnLp = new LinearLayout.LayoutParams(0,
                    LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            buttons.setLayoutParams(btnLp);
            int gap = dp(context, 6);

            Button copyBtn = new Button(context);
            copyBtn.setText("复制状态");
            copyBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
            copyBtn.setAllCaps(false);

            Button exportBtn = new Button(context);
            exportBtn.setText("导出日志");
            exportBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
            exportBtn.setAllCaps(false);

            Button refreshBtn = new Button(context);
            refreshBtn.setText("刷新");
            refreshBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
            refreshBtn.setAllCaps(false);

            LinearLayout.LayoutParams one = new LinearLayout.LayoutParams(0,
                    LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            buttons.addView(copyBtn, one);
            LinearLayout.LayoutParams one2 = new LinearLayout.LayoutParams(0,
                    LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            one2.leftMargin = gap;
            buttons.addView(exportBtn, one2);
            LinearLayout.LayoutParams one3 = new LinearLayout.LayoutParams(0,
                    LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            one3.leftMargin = gap;
            buttons.addView(refreshBtn, one3);

            LinearLayout.LayoutParams rowLp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            rowLp.topMargin = dp(context, 8);
            root.addView(buttons, rowLp);

            final AlertDialog dialog = new AlertDialog.Builder(context,
                    android.R.style.Theme_DeviceDefault_Light_Dialog_Alert)
                    .setTitle("qqeb 状态检测")
                    .setView(root)
                    .setNegativeButton("关闭", null)
                    .create();

            final Handler mainHandler = new Handler(Looper.getMainLooper());

            copyBtn.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    try {
                        String text = ModuleStatus.buildStatusHeaderText(context);
                        ClipboardManager cm = (ClipboardManager)
                                context.getSystemService(Context.CLIPBOARD_SERVICE);
                        if (cm != null) {
                            cm.setPrimaryClip(ClipData.newPlainText("qqeb-status", text));
                            Toast.makeText(context, "已复制 qqeb 状态", Toast.LENGTH_SHORT).show();
                        }
                    } catch (Throwable t) {
                        Toast.makeText(context, "复制失败: " + t, Toast.LENGTH_SHORT).show();
                    }
                }
            });

            exportBtn.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    Toast.makeText(context, "正在导出 qqeb 日志...", Toast.LENGTH_SHORT).show();
                    new Thread(new Runnable() {
                        @Override
                        public void run() {
                            final String result = exportLog(context);
                            mainHandler.post(new Runnable() {
                                @Override
                                public void run() {
                                    try {
                                        Toast.makeText(context, result, Toast.LENGTH_LONG).show();
                                    } catch (Throwable ignored) {}
                                }
                            });
                        }
                    }, "qqeb-export").start();
                }
            });

            refreshBtn.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    statusView.setText(ModuleStatus.buildStatusHeaderText(context));
                    logView.setText(ModuleStatus.getLogsText());
                    scroll.scrollTo(0, logView.getHeight());
                }
            });

            dialog.setOnShowListener(new android.content.DialogInterface.OnShowListener() {
                @Override
                public void onShow(android.content.DialogInterface di) {
                    try {
                        Window w = dialog.getWindow();
                        if (w != null && context instanceof Activity) {
                            WindowManager.LayoutParams lp = w.getAttributes();
                            int width = context.getResources().getDisplayMetrics().widthPixels;
                            int height = context.getResources().getDisplayMetrics().heightPixels;
                            lp.width = (int) (width * 0.92f);
                            lp.height = (int) (height * 0.80f);
                            w.setAttributes(lp);
                        }
                    } catch (Throwable ignored) {}
                }
            });

            dialog.show();
        } catch (Throwable t) {
            XposedEntry.logError("StatusUi.show failed", t);
            try {
                Toast.makeText(context, "qqeb 打开状态界面失败: " + t, Toast.LENGTH_LONG).show();
            } catch (Throwable ignored) {}
        }
    }

    private static int dp(Context context, int value) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value,
                context.getResources().getDisplayMetrics());
    }

    private static String exportLog(Context context) {
        String text = ModuleStatus.buildStatusText(context);
        String name = "qqeb-" + new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US)
                .format(new Date()) + ".txt";
        byte[] data;
        try {
            data = text.getBytes("UTF-8");
        } catch (Throwable t) {
            data = text.getBytes();
        }

        // Android 10+：写入公共 Download/qqeb，文件管理器可直接看到
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            OutputStream os = null;
            try {
                ContentValues cv = new ContentValues();
                cv.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
                cv.put(MediaStore.MediaColumns.MIME_TYPE, "text/plain");
                cv.put(MediaStore.MediaColumns.RELATIVE_PATH,
                        Environment.DIRECTORY_DOWNLOADS + "/qqeb");
                Uri uri = context.getContentResolver().insert(
                        MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv);
                if (uri != null) {
                    os = context.getContentResolver().openOutputStream(uri);
                    if (os != null) {
                        os.write(data);
                        os.flush();
                        return "qqeb 日志已导出: Download/qqeb/" + name;
                    }
                }
            } catch (Throwable ignored) {
            } finally {
                if (os != null) {
                    try { os.close(); } catch (Throwable ignored) {}
                }
            }
        }

        // 回退 1：宿主外部私有目录
        try {
            File base = context.getExternalFilesDir("qqeb");
            if (base != null) {
                if (!base.exists()) base.mkdirs();
                File out = new File(base, name);
                FileOutputStream fos = new FileOutputStream(out);
                fos.write(data);
                fos.flush();
                fos.close();
                return "qqeb 日志已导出: " + out.getAbsolutePath();
            }
        } catch (Throwable ignored) {}

        // 回退 2：宿主内部私有目录
        try {
            File base = new File(context.getFilesDir(), "qqeb_logs");
            if (!base.exists()) base.mkdirs();
            File out = new File(base, name);
            FileOutputStream fos = new FileOutputStream(out);
            fos.write(data);
            fos.flush();
            fos.close();
            return "qqeb 日志已导出: " + out.getAbsolutePath();
        } catch (Throwable t) {
            return "qqeb 日志导出失败: " + t;
        }
    }
}