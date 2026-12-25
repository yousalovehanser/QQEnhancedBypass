package io.github.xalsace.qqbypass;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.Process;
import android.os.SystemClock;

/**
 * Force-stop the current QQ process and relaunch QQ through AlarmManager.
 * The relaunch PendingIntent is owned by the system AlarmManager, so it still
 * fires after Process.killProcess() terminates this process.
 */
public final class QqRestart {
    private static final int RELAUNCH_REQUEST_CODE = 0x51454225;
    private static final long RELAUNCH_DELAY_MS = 1200L;

    private QqRestart() {}

    public static boolean restartQQ(Context context) {
        if (context == null) return false;
        try {
            Context app = context.getApplicationContext();
            if (app == null) app = context;

            ModuleStatus.attachContext(app);
            ModuleStatus.addLog("QQ restart requested from settings UI");
            ModuleStatus.flushPersistentLog(app);

            boolean scheduled = false;
            try {
                Intent launch = app.getPackageManager().getLaunchIntentForPackage(app.getPackageName());
                if (launch != null) {
                    launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK);
                    int piFlags = PendingIntent.FLAG_UPDATE_CURRENT;
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                        piFlags |= PendingIntent.FLAG_IMMUTABLE;
                    }
                    PendingIntent pending = PendingIntent.getActivity(
                            app, RELAUNCH_REQUEST_CODE, launch, piFlags);
                    AlarmManager am = (AlarmManager) app.getSystemService(Context.ALARM_SERVICE);
                    if (pending != null && am != null) {
                        long triggerAt = SystemClock.elapsedRealtime() + RELAUNCH_DELAY_MS;
                        try {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                                am.setExactAndAllowWhileIdle(
                                        AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pending);
                            } else {
                                am.setExact(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pending);
                            }
                        } catch (Throwable exactError) {
                            am.set(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pending);
                        }
                        scheduled = true;
                    }
                }
            } catch (Throwable t) {
                ModuleStatus.addLog("QQ restart schedule failed: " + t);
            }

            ModuleStatus.addLog("QQ restart: scheduled=" + scheduled
                    + ", pid=" + Process.myPid());
            ModuleStatus.flushPersistentLog(app);

            try {
                Thread.sleep(150L);
            } catch (InterruptedException ignored) {}

            Process.killProcess(Process.myPid());
            System.exit(0);
            return true;
        } catch (Throwable t) {
            XposedEntry.logError("QQ restart failed", t);
            return false;
        }
    }
}
