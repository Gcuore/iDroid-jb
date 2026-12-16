// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

public final class SafeAreaInsetsTest {
    private static void checkEq(int actual, int expected, String msg) {
        if (actual != expected) {
            throw new AssertionError(msg + ": expected " + expected + " got " + actual);
        }
    }

    public static void main(String[] args) {
        final float pad3Density = 2.225f;

        // 1. OnePlus Pad 3 (3392x2400 landscape, density=2.225) with Screen border ON:
        // caps raw 105 px top / 42 px bottom to a slim 16dp (36 px) / 12dp (27 px) safe margin
        // so the 4:3 iPad panel doesn't shrink horizontally by 196 px.
        SafeAreaInsets.Padding pad3On = SafeAreaInsets.compute(
                true, false, pad3Density,
                0, 105, 0, 42,
                105, 42,
                0, 0, 0, 0);
        checkEq(pad3On.left, 0, "Pad 3 left");
        checkEq(pad3On.top, 36, "Pad 3 top capped to 16dp (36 px)");
        checkEq(pad3On.right, 0, "Pad 3 right");
        checkEq(pad3On.bottom, 27, "Pad 3 bottom capped to 12dp (27 px)");

        // 2. Screen border OFF in Settings: full edge-to-edge (0, 0, 0, 0).
        SafeAreaInsets.Padding pad3Off = SafeAreaInsets.compute(
                false, false, pad3Density,
                0, 105, 0, 42,
                105, 42,
                72, 88, 0, 0);
        checkEq(pad3Off.left, 0, "border OFF left 0");
        checkEq(pad3Off.top, 0, "border OFF top 0");
        checkEq(pad3Off.right, 0, "border OFF right 0");
        checkEq(pad3Off.bottom, 0, "border OFF bottom 0");

        // 3. Mandatory gestures preserved up to the slim 16dp/12dp cap even when systemBars report 0.
        SafeAreaInsets.Padding mandOnly = SafeAreaInsets.compute(
                true, false, 2.0f,
                0, 0, 0, 0,
                96, 48,
                0, 0, 0, 0);
        checkEq(mandOnly.top, 32, "mandatory top capped at 16dp * 2.0 = 32 px");
        checkEq(mandOnly.bottom, 24, "mandatory bottom capped at 12dp * 2.0 = 24 px");

        // 4. Physical camera cutout still cleared when border is ON.
        SafeAreaInsets.Padding cutout = SafeAreaInsets.compute(
                true, false, 2.0f,
                64, 80, 0, 126,
                80, 60,
                72, 88, 0, 0);
        checkEq(cutout.left, 72, "left camera cutout padded");
        checkEq(cutout.top, 88, "top physical camera cutout cleared");
        checkEq(cutout.right, 0, "right clear");
        checkEq(cutout.bottom, 24, "bottom capped to 12dp");

        // 5. Picture-in-Picture mode disables outer safe-area padding regardless of setting.
        SafeAreaInsets.Padding pip = SafeAreaInsets.compute(
                true, true, pad3Density,
                0, 105, 0, 42,
                105, 42,
                72, 88, 0, 0);
        checkEq(pip.left, 0, "PiP left 0");
        checkEq(pip.top, 0, "PiP top 0");
        checkEq(pip.right, 0, "PiP right 0");
        checkEq(pip.bottom, 0, "PiP bottom 0");

        System.out.println("SafeAreaInsetsTest: ok");
    }
}
