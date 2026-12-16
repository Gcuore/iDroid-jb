// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

public final class SafeAreaInsetsTest {
    private static void checkEq(int actual, int expected, String msg) {
        if (actual != expected) {
            throw new AssertionError(msg + ": expected " + expected + " got " + actual);
        }
    }

    public static void main(String[] args) {
        // 1. OnePlus Pad 3 (3392x2400 landscape, immersive fullscreen):
        // statusBars=[0,105,0,0], navigationBars=[0,0,0,42], mandatorySystemGestures=[0,105,0,42].
        SafeAreaInsets.Padding pad3 = SafeAreaInsets.compute(
                false,
                0, 105, 0, 42,
                105, 42,
                0, 0, 0, 0);
        checkEq(pad3.left, 0, "Pad 3 left");
        checkEq(pad3.top, 105, "Pad 3 top safe area clears status bar & Quick Settings zone");
        checkEq(pad3.right, 0, "Pad 3 right");
        checkEq(pad3.bottom, 42, "Pad 3 bottom safe area clears gesture bar zone");

        // 2. Even if visible systemBars report 0 in multi-window / immersive, mandatory top/bottom
        // system gestures remain protected.
        SafeAreaInsets.Padding mandOnly = SafeAreaInsets.compute(
                false,
                0, 0, 0, 0,
                96, 48,
                0, 0, 0, 0);
        checkEq(mandOnly.top, 96, "mandatory top gesture preserved");
        checkEq(mandOnly.bottom, 48, "mandatory bottom gesture preserved");

        // 3. Display cutout on left edge + 3-button bottom navigation bar.
        SafeAreaInsets.Padding cutoutAnd3Btn = SafeAreaInsets.compute(
                false,
                0, 80, 0, 126,
                80, 60,
                72, 88, 0, 0);
        checkEq(cutoutAnd3Btn.left, 72, "left camera cutout padded");
        checkEq(cutoutAnd3Btn.top, 88, "top max(statusBar, cutout)");
        checkEq(cutoutAnd3Btn.right, 0, "right clear");
        checkEq(cutoutAnd3Btn.bottom, 126, "bottom 3-button nav bar padded");

        // 4. Picture-in-Picture mode disables outer safe-area padding.
        SafeAreaInsets.Padding pip = SafeAreaInsets.compute(
                true,
                0, 105, 0, 42,
                105, 42,
                72, 0, 0, 0);
        checkEq(pip.left, 0, "PiP left 0");
        checkEq(pip.top, 0, "PiP top 0");
        checkEq(pip.right, 0, "PiP right 0");
        checkEq(pip.bottom, 0, "PiP bottom 0");

        System.out.println("SafeAreaInsetsTest: ok");
    }
}
