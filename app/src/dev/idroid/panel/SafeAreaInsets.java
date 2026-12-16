// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

/**
 * Computes safe-area padding for the iPad panel container so top/bottom iPadOS chrome and
 * edge swipes (Control Center, Notification Center, Home / Dock) stay clear of Android's
 * status bar, Quick Settings pull-down, taskbar, and mandatory system gesture zones.
 */
final class SafeAreaInsets {
    private SafeAreaInsets() {}

    static final class Padding {
        final int left, top, right, bottom;

        Padding(int left, int top, int right, int bottom) {
            this.left = left;
            this.top = top;
            this.right = right;
            this.bottom = bottom;
        }
    }

    static Padding compute(
            boolean inPictureInPicture,
            int sysLeft, int sysTop, int sysRight, int sysBottom,
            int mandTop, int mandBottom,
            int cutLeft, int cutTop, int cutRight, int cutBottom) {
        if (inPictureInPicture) {
            return new Padding(0, 0, 0, 0);
        }
        // Top and bottom always clear system bars, mandatory system gestures (active even when
        // bars are hidden in sticky immersive mode, e.g. 105 px top / 42 px bottom on OnePlus
        // Pad 3), and display cutouts. Left and right clear side navigation bars and cutouts
        // while leaving side back-gesture zones to PanelView's gesture exclusion and back bridge.
        int left = max2(clampNonNeg(sysLeft), clampNonNeg(cutLeft));
        int top = max3(clampNonNeg(sysTop), clampNonNeg(mandTop), clampNonNeg(cutTop));
        int right = max2(clampNonNeg(sysRight), clampNonNeg(cutRight));
        int bottom = max3(clampNonNeg(sysBottom), clampNonNeg(mandBottom), clampNonNeg(cutBottom));
        return new Padding(left, top, right, bottom);
    }

    private static int clampNonNeg(int v) {
        return v > 0 ? v : 0;
    }

    private static int max2(int a, int b) {
        return a >= b ? a : b;
    }

    private static int max3(int a, int b, int c) {
        return max2(max2(a, b), c);
    }
}
