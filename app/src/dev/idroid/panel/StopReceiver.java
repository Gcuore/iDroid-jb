// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/**
 * Handles actions from the ongoing notification: Respring restarts SpringBoard/backboardd in
 * the running iOS/iPadOS guest, and Stop cleanly shuts down ikernel and gpu-host (allowing
 * gpu-host to flush its Vulkan pipeline cache), closes MainActivity, and exits the app process.
 */
public final class StopReceiver extends BroadcastReceiver {
    static final String ACTION_STOP = "dev.idroid.panel.STOP";
    static final String ACTION_RESPRING = "dev.idroid.panel.RESPRING";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null) return;
        String action = intent.getAction();
        if (ACTION_RESPRING.equals(action)) {
            final PendingResult pr = goAsync();
            new Thread(() -> {
                try {
                    Installer.respring(context);
                } finally {
                    pr.finish();
                }
            }, "idroid-respring").start();
            return;
        }
        if (!ACTION_STOP.equals(action)) return;
        BackgroundService.stop();
        RunningNotification.cancel(context);
        MainActivity.finishCurrent();
        final PendingResult pr = goAsync();
        new Thread(() -> {
            try {
                Kernel.shutdown();
            } finally {
                pr.finish();
                android.os.Process.killProcess(android.os.Process.myPid());
            }
        }, "idroid-stop").start();
    }
}
