// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.util.ArrayList;
import java.util.List;

public final class TouchpadGesturesTest {
    private static final class Recorded {
        final boolean pinch;
        final long nanos;
        final int phase;
        final float a, b;

        Recorded(boolean pinch, long nanos, int phase, float a, float b) {
            this.pinch = pinch;
            this.nanos = nanos;
            this.phase = phase;
            this.a = a;
            this.b = b;
        }
    }

    private static final class RecordingSink implements TouchpadGestures.Sink {
        final List<Recorded> events = new ArrayList<>();

        @Override
        public void onScroll(long nanos, int phase, float dy, float dx) {
            events.add(new Recorded(false, nanos, phase, dy, dx));
        }

        @Override
        public void onPinch(long nanos, int phase, float scaleDelta) {
            events.add(new Recorded(true, nanos, phase, scaleDelta, 0f));
        }
    }

    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    private static void checkNear(float actual, float expected, float eps, String msg) {
        if (Float.isNaN(actual) || Math.abs(actual - expected) > eps) {
            throw new AssertionError(msg + ": expected " + expected + " got " + actual);
        }
    }

    public static void main(String[] args) {
        // 1. Button synthesis guard: multi-finger classifications must never synthesize left click.
        check(TouchpadGestures.shouldSynthesizePrimaryButton(
                TouchpadGestures.ACTION_DOWN, TouchpadGestures.CLASSIFICATION_NONE, 1, 0),
                "single-pointer NONE synthesizes primary click for virtual mice");
        check(!TouchpadGestures.shouldSynthesizePrimaryButton(
                TouchpadGestures.ACTION_DOWN, TouchpadGestures.CLASSIFICATION_TWO_FINGER_SWIPE, 1, 0),
                "TWO_FINGER_SWIPE must not synthesize primary button");
        check(!TouchpadGestures.shouldSynthesizePrimaryButton(
                TouchpadGestures.ACTION_DOWN, TouchpadGestures.CLASSIFICATION_PINCH, 1, 0),
                "PINCH (5) must not synthesize primary button");
        check(!TouchpadGestures.shouldSynthesizePrimaryButton(
                TouchpadGestures.ACTION_DOWN, TouchpadGestures.CLASSIFICATION_MULTI_FINGER_SWIPE, 1, 0),
                "MULTI_FINGER_SWIPE (4) must not synthesize primary button");
        check(!TouchpadGestures.shouldSynthesizePrimaryButton(
                TouchpadGestures.ACTION_MOVE, TouchpadGestures.CLASSIFICATION_AMBIGUOUS_GESTURE, 1, 0),
                "AMBIGUOUS_GESTURE (1) must not synthesize primary button");
        check(!TouchpadGestures.shouldSynthesizePrimaryButton(
                TouchpadGestures.ACTION_MOVE, TouchpadGestures.CLASSIFICATION_NONE, 2, 0),
                "2+ pointers must not synthesize primary button");

        // 2. Two-finger swipe trace from OnePlus Pad 3 pogo_touchpad + post-fling 0 ms DOWN/CANCEL.
        TouchpadGestures g = new TouchpadGestures();
        RecordingSink sink = new RecordingSink();
        final float density = 2.225f;
        final float step = density * 12f;

        g.onSwipeDown(1_000_000L, 3158.4443f, 290.70898f, sink);
        check(g.isSwipeActive(), "swipe tracking active after DOWN");
        check(sink.events.isEmpty(), "PHASE_BEGAN deferred until first non-zero move");

        g.onSwipeMove(9_000_000L, 3170.4443f, 390.70898f, density, true, sink);
        check(sink.events.size() == 1, "first move emits PHASE_BEGAN");
        check(!sink.events.get(0).pinch && sink.events.get(0).phase == TouchpadGestures.PHASE_BEGAN,
                "scroll PHASE_BEGAN");
        checkNear(sink.events.get(0).a, 100f / step, 1e-4f, "natural vertical scroll dy > 0");
        checkNear(sink.events.get(0).b, 12f / step, 1e-4f, "natural horizontal scroll dx > 0 (not inverted)");

        g.onSwipeMove(17_000_000L, 3157.0498f, 555.75586f, density, true, sink);
        check(sink.events.size() == 2 && sink.events.get(1).phase == TouchpadGestures.PHASE_CHANGED,
                "second move emits PHASE_CHANGED");

        g.onSwipeEnd(25_000_000L, false, sink);
        check(!g.isSwipeActive(), "swipe inactive after UP");
        check(sink.events.size() == 3 && sink.events.get(2).phase == TouchpadGestures.PHASE_ENDED,
                "UP emits PHASE_ENDED");

        // Android 17 synthetic 0 ms post-fling marker: ACTION_DOWN + ACTION_CANCEL with no move.
        g.onSwipeDown(255_000_000L, 3158.4443f, 290.70898f, sink);
        g.onSwipeEnd(255_000_000L, true, sink);
        check(sink.events.size() == 3, "0 ms post-fling DOWN+CANCEL emits zero HID scroll events");

        // Non-natural scrolling flips signs.
        sink.events.clear();
        g.onSwipeDown(300_000_000L, 100f, 100f, sink);
        g.onSwipeMove(308_000_000L, 124f, 148f, 2.0f, false, sink);
        checkNear(sink.events.get(0).a, -48f / 24f, 1e-5f, "non-natural dy flipped");
        checkNear(sink.events.get(0).b, -24f / 24f, 1e-5f, "non-natural dx flipped");
        g.onSwipeEnd(316_000_000L, true, sink);
        check(sink.events.get(1).phase == TouchpadGestures.PHASE_CANCELLED, "mid-swipe CANCEL emits PHASE_CANCELLED");

        // 3. Two-finger pinch trace from OnePlus Pad 3 pogo_touchpad (L7649..7812, GoodNotes zoom).
        sink.events.clear();
        g.onPinchDown(500_000_000L, sink);
        check(g.isPinchActive() && sink.events.isEmpty(), "PINCH ACTION_DOWN consumed without events");

        // Fake-finger initial span = 400 px centered at (2129.8652, 1878.5742).
        g.onPinchPointerDown(500_200_000L, 2129.8652f, 2078.5742f, 2129.8652f, 1678.5742f, sink);
        check(sink.events.size() == 1 && sink.events.get(0).pinch
                && sink.events.get(0).phase == TouchpadGestures.PHASE_BEGAN,
                "ACTION_POINTER_DOWN emits scale PHASE_BEGAN");
        checkNear(sink.events.get(0).a, 0f, 1e-6f, "initial PHASE_BEGAN delta is 0");

        // Expand span 400 -> 500 (+0.25) -> 754.4883 (+0.5089766).
        g.onPinchMove(508_000_000L, 2129.8652f, 2128.5742f, 2129.8652f, 1628.5742f, sink);
        g.onPinchMove(516_000_000L, 2129.8652f, 2255.8184f, 2129.8652f, 1501.3301f, sink);
        check(sink.events.size() == 3, "two pinch moves recorded");
        check(sink.events.get(1).phase == TouchpadGestures.PHASE_CHANGED, "pinch move 1 PHASE_CHANGED");
        checkNear(sink.events.get(1).a, 0.25f, 1e-4f, "400 -> 500 incremental delta +0.25");
        checkNear(sink.events.get(2).a, (754.4883f - 500f) / 500f, 1e-4f, "500 -> 754.49 incremental delta");

        // ACTION_POINTER_UP ends the scale phase, while pinchTracking stays true through trailing ACTION_UP.
        g.onPinchPointerUp(524_000_000L, sink);
        check(sink.events.size() == 4 && sink.events.get(3).phase == TouchpadGestures.PHASE_ENDED,
                "ACTION_POINTER_UP emits scale PHASE_ENDED");
        check(g.isPinchActive(), "pinch stays active to swallow trailing single-pointer ACTION_UP");

        g.onPinchEnd(525_000_000L, false, sink);
        check(!g.isPinchActive(), "pinch inactive after trailing ACTION_UP");
        check(sink.events.size() == 4, "trailing ACTION_UP does not emit duplicate PHASE_ENDED");

        // 4. Ambiguous gesture promoted to two-finger swipe preserves initial anchor.
        sink.events.clear();
        g.onAmbiguous(TouchpadGestures.ACTION_DOWN, 500f, 600f, 600_000_000L, sink);
        g.onSwipeMove(608_000_000L, 500f, 636f, 3.0f, true, sink);
        check(sink.events.size() == 1 && sink.events.get(0).phase == TouchpadGestures.PHASE_BEGAN,
                "ambiguous -> swipe emits PHASE_BEGAN from anchor");
        checkNear(sink.events.get(0).a, 1.0f, 1e-5f, "36 px / (3.0 * 12) = 1.0 scroll unit");
        g.cancelActive(616_000_000L, sink);
        check(sink.events.size() == 2 && sink.events.get(1).phase == TouchpadGestures.PHASE_CANCELLED,
                "cancelActive closes open swipe with PHASE_CANCELLED");

        System.out.println("TouchpadGesturesTest: ok");
    }
}
