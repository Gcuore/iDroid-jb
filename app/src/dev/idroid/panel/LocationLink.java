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
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Log;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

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
    private static final long MAX_CACHED_FIX_AGE_MS = 15L * 60L * 1000L;

    private static final Object FILE_LOCK = new Object();
    private static final AtomicLong SEQUENCE = new AtomicLong(System.currentTimeMillis() << 16);
    private static volatile boolean sessionPublished;

    private final Context app;
    private final LocationManager manager;
    private final File target;
    private HandlerThread worker;
    private Handler workerHandler;
    private boolean listening;

    private final LocationListener listener = new LocationListener() {
        @Override
        public void onLocationChanged(Location location) {
            writeLocation(location);
        }

        @Override public void onStatusChanged(String provider, int status, Bundle extras) { }

        @Override
        @SuppressLint("MissingPermission")
        public void onProviderEnabled(String provider) {
            if (manager == null || !hasPermission(app)) return;
            try {
                Location last = manager.getLastKnownLocation(provider);
                if (isFresh(last)) writeLocation(last);
            } catch (IllegalArgumentException | SecurityException ignored) {
            }
        }

        @Override
        public void onProviderDisabled(String provider) {
            if (!anyProviderEnabled()) writeInactive(target);
        }
    };

    LocationLink(Context c) {
        this.app = c.getApplicationContext();
        this.manager = app.getSystemService(LocationManager.class);
        this.target = locationFile(app);
    }

    static File locationFile(Context c) {
        return new File(Kernel.home(c), "root/private/var/idroid/location.bin");
    }

    /** Clears any stale location record left by an earlier boot before a new guest starts. */
    static void forget(Context c) {
        synchronized (FILE_LOCK) {
            if (sessionPublished) return;
            File f = locationFile(c);
            f.delete();
            File dir = f.getParentFile();
            if (dir != null) new File(dir, ".location.bin.tmp").delete();
        }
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

    private static String[] candidateProviders() {
        return Build.VERSION.SDK_INT >= 31
                ? new String[] { LocationManager.FUSED_PROVIDER, LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER }
                : new String[] { LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER };
    }

    private static boolean isFresh(Location loc) {
        if (loc == null) return false;
        long time = loc.getTime();
        if (time <= 0) return true;
        long age = System.currentTimeMillis() - time;
        return age >= -60_000L && age <= MAX_CACHED_FIX_AGE_MS;
    }

    private boolean anyProviderEnabled() {
        if (manager == null) return false;
        for (String provider : candidateProviders()) {
            try {
                if (manager.isProviderEnabled(provider)) return true;
            } catch (IllegalArgumentException ignored) {
            }
        }
        return false;
    }

    /** Marks the location bridge inactive off the UI thread so the guest clears any prior fix. */
    void invalidate() {
        final File f = target;
        Handler h;
        synchronized (this) {
            h = workerHandler;
        }
        if (h != null) {
            h.post(() -> writeInactive(f));
        } else {
            new Thread(() -> writeInactive(f), "location-clear").start();
        }
    }

    @SuppressLint("MissingPermission")
    synchronized void start() {
        if (manager == null) return;
        if (!hasPermission(app)) {
            stop();
            invalidate();
            return;
        }
        if (listening) return;

        HandlerThread thread = new HandlerThread("location-link");
        thread.start();
        Handler handler = new Handler(thread.getLooper());
        List<String> available = manager.getAllProviders();
        boolean registered = false;
        for (String provider : candidateProviders()) {
            if (available != null && !available.contains(provider)) continue;
            try {
                // Register even when currently disabled so enabling Location from Quick Settings
                // starts delivering fixes immediately without requiring an activity restart.
                manager.requestLocationUpdates(provider, MIN_TIME_MS, MIN_DISTANCE_M, listener, thread.getLooper());
                registered = true;
            } catch (IllegalArgumentException | SecurityException ignored) {
            }
        }
        if (!registered) {
            thread.quitSafely();
            return;
        }
        worker = thread;
        workerHandler = handler;
        listening = true;
        handler.post(this::publishInitial);
    }

    @SuppressLint("MissingPermission")
    private void publishInitial() {
        if (manager == null || !hasPermission(app)) {
            writeInactive(target);
            return;
        }
        Location best = null;
        for (String provider : candidateProviders()) {
            try {
                if (!manager.isProviderEnabled(provider)) continue;
                Location last = manager.getLastKnownLocation(provider);
                if (isFresh(last) && (best == null || last.getTime() > best.getTime())) {
                    best = last;
                }
            } catch (IllegalArgumentException | SecurityException ignored) {
            }
        }
        if (best != null) {
            writeLocation(best);
        } else if (!anyProviderEnabled()) {
            writeInactive(target);
        }
    }

    synchronized void stop() {
        if (!listening) return;
        listening = false;
        if (manager != null) {
            try {
                manager.removeUpdates(listener);
            } catch (SecurityException ignored) {
            }
        }
        if (worker != null) {
            worker.quitSafely();
            worker = null;
            workerHandler = null;
        }
    }

    private void writeLocation(Location loc) {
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
        writeRecord(target, lat, lon, alt, hAcc, vAcc, speed, course, ts);
        sessionPublished = true;
    }

    private static void writeInactive(File target) {
        writeRecord(target, 0.0, 0.0, 0.0, -1.0, -1.0, -1.0, -1.0, 0.0);
        sessionPublished = true;
    }

    private static long nextSeq() {
        long s = SEQUENCE.incrementAndGet();
        return s != 0 ? s : SEQUENCE.incrementAndGet();
    }

    private static void writeRecord(File target, double lat, double lon, double alt,
                                    double hAcc, double vAcc, double speed, double course, double ts) {
        ByteBuffer buf = ByteBuffer.allocate(RECORD_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        buf.putInt(MAGIC);
        buf.putInt(VERSION);
        buf.putLong(nextSeq());
        buf.putDouble(lat);
        buf.putDouble(lon);
        buf.putDouble(alt);
        buf.putDouble(hAcc);
        buf.putDouble(vAcc);
        buf.putDouble(speed);
        buf.putDouble(course);
        buf.putDouble(ts);

        synchronized (FILE_LOCK) {
            File dir = target.getParentFile();
            if (dir != null) {
                if (!dir.isDirectory()) dir.mkdirs();
                dir.setReadable(true, false);
                dir.setExecutable(true, false);
            }
            File tmp = new File(dir, ".location.bin.tmp");
            try (FileOutputStream out = new FileOutputStream(tmp)) {
                out.write(buf.array());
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
}
