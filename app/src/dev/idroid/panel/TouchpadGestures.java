// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

/**
 * Stateful translator for Android external touchpad multi-finger gestures
 * (TouchpadInputMapper / GestureConverter fake-finger streams with SOURCE_MOUSE).
 *
 * Verified against Android 14-17 MotionEvent constants and iPadOS 27.2.1 (24B156)
 * BackBoardHIDTouchEventProcessor / UIKitCore disassembly:
 * - CLASSIFICATION_TWO_FINGER_SWIPE (3): emits phased IOHIDEventTypeScroll (type 6)
 *   deltas (1.0 unit = 10 iOS pt in UIScrollEvent). Defers PHASE_BEGAN until the first
 *   non-zero move so Android 17's 0 ms post-fling ACTION_DOWN + ACTION_CANCEL marker
 *   emits zero HID events and never interrupts iPadOS momentum coasting.
 * - CLASSIFICATION_PINCH (5): emits phased IOHIDEventTypeScale (type 7) incremental
 *   ScaleZ deltas ((span - prevSpan) / prevSpan) for BKMouseEventAccumulator while
 *   keeping the guest pointer locked at the pinch center instead of jumping +/-200 px.
 */
final class TouchpadGestures {
    // Mirror android.view.MotionEvent action & classification constants (pure JVM testable).
    static final int ACTION_DOWN = 0;
    static final int ACTION_UP = 1;
    static final int ACTION_MOVE = 2;
    static final int ACTION_CANCEL = 3;
    static final int ACTION_POINTER_DOWN = 5;
    static final int ACTION_POINTER_UP = 6;

    static final int CLASSIFICATION_NONE = 0;
    static final int CLASSIFICATION_AMBIGUOUS_GESTURE = 1;
    static final int CLASSIFICATION_DEEP_PRESS = 2;
    static final int CLASSIFICATION_TWO_FINGER_SWIPE = 3;
    static final int CLASSIFICATION_MULTI_FINGER_SWIPE = 4;
    static final int CLASSIFICATION_PINCH = 5;

    static final int PHASE_NONE = 0;
    static final int PHASE_BEGAN = 1;
    static final int PHASE_CHANGED = 2;
    static final int PHASE_ENDED = 4;
    static final int PHASE_CANCELLED = 8;

    private static final float SCROLL_DP_PER_UNIT = 12f;
    private static final float MIN_PINCH_SPAN_PX = 1e-3f;
    private static final float MIN_SCALE_DELTA = -0.75f;
    private static final float MAX_SCALE_DELTA = 2.0f;

    interface Sink {
        void onScroll(long nanos, int phase, float dy, float dx);
        void onPinch(long nanos, int phase, float scaleDelta);
    }

    private boolean swipeTracking;
    private boolean swipeBegan;
    private float swipeLastX, swipeLastY;

    private boolean pinchTracking;
    private boolean pinchBegan;
    private float pinchLastSpan;

    private boolean ambiguousDown;
    private float ambiguousX, ambiguousY;

    static boolean isMultiFingerGesture(int classification, int pointerCount) {
        return classification == CLASSIFICATION_TWO_FINGER_SWIPE
                || classification == CLASSIFICATION_PINCH
                || classification == CLASSIFICATION_MULTI_FINGER_SWIPE
                || classification == CLASSIFICATION_AMBIGUOUS_GESTURE
                || pointerCount >= 2;
    }

    static boolean shouldSynthesizePrimaryButton(int action, int classification, int pointerCount, int buttons) {
        if (buttons != 0 || pointerCount != 1) return false;
        if (classification != CLASSIFICATION_NONE && classification != CLASSIFICATION_DEEP_PRESS) {
            return false;
        }
        return action == ACTION_DOWN || action == ACTION_MOVE;
    }

    boolean isSwipeActive() {
        return swipeTracking;
    }

    boolean isPinchActive() {
        return pinchTracking;
    }

    void reset() {
        swipeTracking = false;
        swipeBegan = false;
        pinchTracking = false;
        pinchBegan = false;
        pinchLastSpan = 0f;
        ambiguousDown = false;
    }

    void cancelActive(long nanos, Sink sink) {
        if (swipeBegan && sink != null) {
            sink.onScroll(nanos, PHASE_CANCELLED, 0f, 0f);
        }
        if (pinchBegan && sink != null) {
            sink.onPinch(nanos, PHASE_CANCELLED, 0f);
        }
        reset();
    }

    void onAmbiguous(int action, float x, float y, long nanos, Sink sink) {
        if (action == ACTION_DOWN) {
            cancelActive(nanos, sink);
            ambiguousDown = true;
            ambiguousX = x;
            ambiguousY = y;
        } else if (action == ACTION_MOVE && ambiguousDown) {
            ambiguousX = x;
            ambiguousY = y;
        } else if (action == ACTION_UP || action == ACTION_CANCEL) {
            ambiguousDown = false;
        }
    }

    void onSwipeDown(long nanos, float x, float y, Sink sink) {
        if (pinchTracking) {
            if (pinchBegan && sink != null) sink.onPinch(nanos, PHASE_CANCELLED, 0f);
            pinchTracking = false;
            pinchBegan = false;
            pinchLastSpan = 0f;
        }
        if (swipeBegan && sink != null) {
            sink.onScroll(nanos, PHASE_ENDED, 0f, 0f);
        }
        swipeTracking = true;
        swipeBegan = false;
        swipeLastX = x;
        swipeLastY = y;
        ambiguousDown = false;
    }

    void onSwipeMove(long nanos, float x, float y, float density, boolean naturalScroll, Sink sink) {
        if (pinchTracking) {
            if (pinchBegan && sink != null) sink.onPinch(nanos, PHASE_CANCELLED, 0f);
            pinchTracking = false;
            pinchBegan = false;
            pinchLastSpan = 0f;
        }
        if (!swipeTracking) {
            swipeTracking = true;
            swipeBegan = false;
            swipeLastX = ambiguousDown ? ambiguousX : x;
            swipeLastY = ambiguousDown ? ambiguousY : y;
            ambiguousDown = false;
        }
        float sdx = x - swipeLastX;
        float sdy = y - swipeLastY;
        swipeLastX = x;
        swipeLastY = y;
        if (sdx == 0f && sdy == 0f) return;
        float step = Math.max(1f, density) * SCROLL_DP_PER_UNIT;
        float sign = naturalScroll ? 1f : -1f;
        float dy = (sdy / step) * sign;
        float dx = (sdx / step) * sign;
        int phase = swipeBegan ? PHASE_CHANGED : PHASE_BEGAN;
        swipeBegan = true;
        if (sink != null) sink.onScroll(nanos, phase, dy, dx);
    }

    void onSwipeEnd(long nanos, boolean canceled, Sink sink) {
        if (swipeBegan && sink != null) {
            sink.onScroll(nanos, canceled ? PHASE_CANCELLED : PHASE_ENDED, 0f, 0f);
        }
        swipeTracking = false;
        swipeBegan = false;
        ambiguousDown = false;
    }

    void onPinchDown(long nanos, Sink sink) {
        if (swipeTracking) {
            if (swipeBegan && sink != null) sink.onScroll(nanos, PHASE_CANCELLED, 0f, 0f);
            swipeTracking = false;
            swipeBegan = false;
        }
        if (pinchBegan && sink != null) {
            sink.onPinch(nanos, PHASE_ENDED, 0f);
        }
        pinchTracking = true;
        pinchBegan = false;
        pinchLastSpan = 0f;
        ambiguousDown = false;
    }

    void onPinchPointerDown(long nanos, float x0, float y0, float x1, float y1, Sink sink) {
        if (swipeTracking) {
            if (swipeBegan && sink != null) sink.onScroll(nanos, PHASE_CANCELLED, 0f, 0f);
            swipeTracking = false;
            swipeBegan = false;
        }
        pinchTracking = true;
        ambiguousDown = false;
        float span = (float) Math.hypot(x1 - x0, y1 - y0);
        if (span <= MIN_PINCH_SPAN_PX) return;
        pinchLastSpan = span;
        if (!pinchBegan) {
            pinchBegan = true;
            if (sink != null) sink.onPinch(nanos, PHASE_BEGAN, 0f);
        }
    }

    void onPinchMove(long nanos, float x0, float y0, float x1, float y1, Sink sink) {
        pinchTracking = true;
        ambiguousDown = false;
        float span = (float) Math.hypot(x1 - x0, y1 - y0);
        if (span <= MIN_PINCH_SPAN_PX) return;
        if (!pinchBegan || pinchLastSpan <= MIN_PINCH_SPAN_PX) {
            pinchBegan = true;
            pinchLastSpan = span;
            if (sink != null) sink.onPinch(nanos, PHASE_BEGAN, 0f);
            return;
        }
        float delta = (span - pinchLastSpan) / pinchLastSpan;
        pinchLastSpan = span;
        if (Float.isNaN(delta) || Float.isInfinite(delta) || delta == 0f) return;
        if (delta < MIN_SCALE_DELTA) delta = MIN_SCALE_DELTA;
        else if (delta > MAX_SCALE_DELTA) delta = MAX_SCALE_DELTA;
        if (sink != null) sink.onPinch(nanos, PHASE_CHANGED, delta);
    }

    void onPinchPointerUp(long nanos, Sink sink) {
        if (pinchBegan && sink != null) {
            sink.onPinch(nanos, PHASE_ENDED, 0f);
        }
        pinchBegan = false;
        pinchLastSpan = 0f;
    }

    void onPinchEnd(long nanos, boolean canceled, Sink sink) {
        if (pinchBegan && sink != null) {
            sink.onPinch(nanos, canceled ? PHASE_CANCELLED : PHASE_ENDED, 0f);
        }
        pinchTracking = false;
        pinchBegan = false;
        pinchLastSpan = 0f;
        ambiguousDown = false;
    }
}
