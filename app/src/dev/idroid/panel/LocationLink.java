// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.Context;
import android.content.pm.PackageManager;
import android.location.Location;
import android.location.LocationListener;
import android.location.LocationManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Looper;
import android.util.Log;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Bridges Android's GPS / fused / network location fixes into iOS's /private/var/idroid/location.bin,
 * where guest/location/idroid-locationd.m reads them and feeds locationd via CLSimulationManager.
 */
final class LocationLink {
    private static final String TAG = "iDroid";
    static final int REQUEST = 203;
    private static final int MAGIC = 0x49444C4F;  // "IDLO"
    private static final int VERSION = 1;
    private static final int RECORD_SIZE = 80;
    private static final long MIN_TIME_MS = 3000;
    private static final float MIN_DISTANCE_M = 2.0f;

    private final Context app;
    private final LocationManager manager;
    private final File target;
    private long seq;
    private boolean listening;

    private final LocationListener listener = new LocationListener() {
        @Override
        public void onLocationChanged(Location location) {
            publish(location);
        }

        @Override public void onStatusChanged(String provider, int status, Bundle extras) { }
        @Override public void onProviderEnabled(String provider) { }
        @Override public void onProviderDisabled(String provider) { }
    };

    LocationLink(Context c) {
        this.app = c.getApplicationContext();
        this.manager = app.getSystemService(LocationManager.class);
        this.target = new File(Kernel.home(app), "root/private/var/idroid/location.bin");
    }

    static boolean hasPermission(Context c) {
        return c.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
                || c.checkSelfPermission(Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED;
    }

    static void requestPermissionIfNeeded(Activity a) {
        if (hasPermission(a)) return;
        a.requestPermissions(new String[] {
                Manifest.permission.ACCESS_FINE_LOCATION,
                Manifest.permission.ACCESS_COARSE_LOCATION
        }, REQUEST);
    }

    @SuppressLint("MissingPermission")
    synchronized void start() {
        if (listening || manager == null || !hasPermission(app)) return;
        Location best = null;
        String[] providers = Build.VERSION.SDK_INT >= 31
                ? new String[] { LocationManager.FUSED_PROVIDER, LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER }
                : new String[] { LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER };
        for (String provider : providers) {
            try {
                if (!manager.isProviderEnabled(provider)) continue;
                Location last = manager.getLastKnownLocation(provider);
                if (last != null && (best == null || last.getTime() > best.getTime())) {
                    best = last;
                }
                manager.requestLocationUpdates(provider, MIN_TIME_MS, MIN_DISTANCE_M, listener, Looper.getMainLooper());
                listening = true;
            } catch (IllegalArgumentException | SecurityException ignored) {
            }
        }
        if (best != null) publish(best);
    }

    synchronized void stop() {
        if (!listening || manager == null) return;
        listening = false;
        try {
            manager.removeUpdates(listener);
        } catch (SecurityException ignored) {
        }
    }

    private synchronized void publish(Location loc) {
        if (loc == null) return;
        double lat = loc.getLatitude();
        double lon = loc.getLongitude();
        if (Double.isNaN(lat) || Double.isNaN(lon)) return;
        double alt = loc.hasAltitude() ? loc.getAltitude() : 0.0;
        double hAcc = loc.hasAccuracy() ? Math.max(1.0, loc.getAccuracy()) : 65.0;
        double vAcc = -1.0;
        if (Build.VERSION.SDK_INT >= 26 && loc.hasVerticalAccuracy()) {
            vAcc = loc.getVerticalAccuracyMeters();
        }
        double speed = loc.hasSpeed() ? loc.getSpeed() : -1.0;
        double course = loc.hasBearing() ? loc.getBearing() : -1.0;
        double ts = loc.getTime() > 0 ? loc.getTime() / 1000.0 : System.currentTimeMillis() / 1000.0;

        ByteBuffer buf = ByteBuffer.allocate(RECORD_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        buf.putInt(MAGIC);
        buf.putInt(VERSION);
        buf.putLong(++seq);
        buf.putDouble(lat);
        buf.putDouble(lon);
        buf.putDouble(alt);
        buf.putDouble(hAcc);
        buf.putDouble(vAcc);
        buf.putDouble(speed);
        buf.putDouble(course);
        buf.putDouble(ts);

        File dir = target.getParentFile();
        if (dir != null) {
            if (!dir.isDirectory()) dir.mkdirs();
            dir.setReadable(true, false);
            dir.setExecutable(true, false);
        }
        File tmp = new File(dir, ".location.bin.tmp");
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            out.write(buf.array());
            out.getFD().sync();
        } catch (IOException e) {
            Log.w(TAG, "location write failed", e);
            return;
        }
        tmp.setReadable(true, false);
        if (!tmp.renameTo(target)) {
            tmp.delete();
        }
    }
}
