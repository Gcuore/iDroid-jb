// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

/**
 * Computes slim safe-area padding for the iPad panel container so top/bottom iPadOS edge
 * swipes (Control Center, Notification Center, Home / Dock) stay clear of Android's status
 * bar and gesture pill without shrinking the 4:3 panel with wide letterbox bars. Can also be
 * turned off completely via Settings ("Screen border").
 */
final class SafeAreaInsets {
    static final int MAX_TOP_BORDER_DP = 16;
    static final int MAX_BOTTOM_BORDER_DP = 12;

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
            boolean borderEnabled,
            boolean inPictureInPicture,
            float density,
            int sysLeft, int sysTop, int sysRight, int sysBottom,
            int mandTop, int mandBottom,
            int cutLeft, int cutTop, int cutRight, int cutBottom) {
        if (!borderEnabled || inPictureInPicture) {
            return new Padding(0, 0, 0, 0);
        }
        float d = density > 0f ? density : 1f;
        int maxTopPx = Math.round(MAX_TOP_BORDER_DP * d);
        int maxBottomPx = Math.round(MAX_BOTTOM_BORDER_DP * d);
        int rawTop = max2(clampNonNeg(sysTop), clampNonNeg(mandTop));
        int rawBottom = max2(clampNonNeg(sysBottom), clampNonNeg(mandBottom));
        // Cap non-cutout top/bottom safe margins to a slim 16dp / 12dp band so 7:5 / 16:10
        // tablets don't lose 140+ vertical pixels (and 190+ horizontal pixels from 4:3 scaling),
        // while still clearing any physical camera cutout when border mode is enabled.
        int left = clampNonNeg(cutLeft);
        int top = max2(Math.min(rawTop, maxTopPx), clampNonNeg(cutTop));
        int right = clampNonNeg(cutRight);
        int bottom = max2(Math.min(rawBottom, maxBottomPx), clampNonNeg(cutBottom));
        return new Padding(left, top, right, bottom);
    }

    private static int clampNonNeg(int v) {
        return v > 0 ? v : 0;
    }

    private static int max2(int a, int b) {
        return a >= b ? a : b;
    }
}
