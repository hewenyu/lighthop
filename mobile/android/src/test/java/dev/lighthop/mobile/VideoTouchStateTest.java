package dev.lighthop.mobile;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public final class VideoTouchStateTest {
    private static final class RecordingSink implements VideoTouchState.Sink {
        final List<int[]> pointers = new ArrayList<>();
        boolean holdScheduled;
        boolean confirmScheduled;
        float lastAlpha = -1f;

        @Override
        public void sendPointer(int action, int x, int y) {
            pointers.add(new int[]{action, x, y});
        }

        @Override
        public void scheduleHold(long delayMs) { holdScheduled = true; }

        @Override
        public void cancelHold() { holdScheduled = false; }

        @Override
        public void scheduleDragConfirm(long delayMs) { confirmScheduled = true; }

        @Override
        public void cancelDragConfirm() { confirmScheduled = false; }

        @Override
        public void onTransformChanged(float scaleX, float scaleY, float translationX, float translationY, float alpha) {
            lastAlpha = alpha;
        }

        void clear() {
            pointers.clear();
        }
    }

    private static VideoTouchState createReady(RecordingSink sink) {
        VideoTouchState state = new VideoTouchState(sink, 8, 500);
        state.setAttached(true);
        state.setViewportSize(1080, 1920);
        state.onVideoSize(1920, 1080);
        sink.clear();
        return state;
    }

    private static void checkOnVideoSizeZeroCancelsDrag() {
        RecordingSink sink = new RecordingSink();
        VideoTouchState state = createReady(sink);
        state.touch(VideoTouchState.ACTION_DOWN, 0, 1, new float[]{540f}, new float[]{960f}, true);
        state.startDrag();
        if (!state.isDragging() || !sink.confirmScheduled) {
            throw new AssertionError("expected drag to be active");
        }
        sink.clear();
        state.onVideoSize(0, 0);
        if (state.isDragging() || sink.confirmScheduled || sink.lastAlpha != 0f) {
            throw new AssertionError("expected onVideoSize(0,0) to cancel drag and hide video");
        }
        if (sink.pointers.size() != 1 || !Arrays.equals(sink.pointers.get(0), new int[]{VideoTouchState.UP, 1, 0})) {
            throw new AssertionError("expected UP(1,0) on onVideoSize(0,0), got " + format(sink.pointers));
        }
    }

    private static void checkUpAndCancelBypassVisibilityGuard() {
        for (int endAction : new int[]{VideoTouchState.ACTION_UP, VideoTouchState.ACTION_CANCEL}) {
            RecordingSink sink = new RecordingSink();
            VideoTouchState state = createReady(sink);
            state.touch(VideoTouchState.ACTION_DOWN, 0, 1, new float[]{540f}, new float[]{960f}, true);
            state.startDrag();
            sink.clear();
            state.touch(endAction, 0, 1, new float[]{540f}, new float[]{960f}, false);
            if (state.isDragging() || sink.confirmScheduled) {
                throw new AssertionError("action " + endAction + " was swallowed when video not visible");
            }
            if (sink.pointers.size() != 1 || !Arrays.equals(sink.pointers.get(0), new int[]{VideoTouchState.UP, 1, 0})) {
                throw new AssertionError("expected UP(1,0) for action " + endAction + ", got " + format(sink.pointers));
            }
        }
    }

    private static void checkTwoFingerTapPreservesMidpointAndPointerUpReanchors() {
        RecordingSink sink = new RecordingSink();
        VideoTouchState state = createReady(sink);
        state.setDirect(true);
        state.touch(VideoTouchState.ACTION_DOWN, 0, 1, new float[]{200f}, new float[]{960f}, true);
        state.touch(VideoTouchState.ACTION_POINTER_DOWN, 1, 2, new float[]{200f, 600f}, new float[]{960f, 960f}, true);
        // Finger 1 lifts slightly before finger 0, followed by a 2px tremor on finger 0.
        state.touch(VideoTouchState.ACTION_POINTER_UP, 1, 2, new float[]{200f, 600f}, new float[]{960f, 960f}, true);
        state.touch(VideoTouchState.ACTION_MOVE, 0, 1, new float[]{202f}, new float[]{960f}, true);
        state.touch(VideoTouchState.ACTION_UP, 0, 1, new float[]{202f}, new float[]{960f}, true);

        int expectedX = Math.round((400f - state.imageLeft()) / state.imageWidth() * 65535f);
        int expectedY = Math.round((960f - state.imageTop()) / state.imageHeight() * 65535f);
        if (sink.pointers.size() != 2
                || !Arrays.equals(sink.pointers.get(0), new int[]{VideoTouchState.ABSOLUTE, expectedX, expectedY})
                || !Arrays.equals(sink.pointers.get(1), new int[]{VideoTouchState.CLICK, 2, 0})) {
            throw new AssertionError("expected two-finger right-click at initial midpoint (400,960), got " + format(sink.pointers));
        }
    }

    private static void checkPointerUpReanchorsRemainingPointerWithoutJump() {
        RecordingSink sink = new RecordingSink();
        VideoTouchState state = createReady(sink);
        state.onScale(2f, 540f, 960f);
        float initialLeft = state.imageLeft();
        state.touch(VideoTouchState.ACTION_DOWN, 0, 1, new float[]{100f}, new float[]{960f}, true);
        state.touch(VideoTouchState.ACTION_POINTER_DOWN, 1, 2, new float[]{100f, 300f}, new float[]{960f, 960f}, true);
        state.touch(VideoTouchState.ACTION_POINTER_DOWN, 2, 3, new float[]{100f, 300f, 700f}, new float[]{960f, 960f, 960f}, true);
        // Finger 0 lifts; remaining midpoint jumps from 200 to 500 unless re-anchored.
        state.touch(VideoTouchState.ACTION_POINTER_UP, 0, 3, new float[]{100f, 300f, 700f}, new float[]{960f, 960f, 960f}, true);
        state.touch(VideoTouchState.ACTION_MOVE, 0, 2, new float[]{300f, 700f}, new float[]{960f, 960f}, true);
        if (Math.abs(state.imageLeft() - initialLeft) > 0.01f) {
            throw new AssertionError("expected no pan jump on ACTION_POINTER_UP, shifted from "
                + initialLeft + " to " + state.imageLeft());
        }
    }

    private static void checkActivelyScalingBlocksScrollUntilEnd() {
        RecordingSink sink = new RecordingSink();
        VideoTouchState state = createReady(sink);
        state.touch(VideoTouchState.ACTION_DOWN, 0, 1, new float[]{400f}, new float[]{800f}, true);
        state.touch(VideoTouchState.ACTION_POINTER_DOWN, 1, 2, new float[]{400f, 600f}, new float[]{800f, 800f}, true);
        state.onScaleBegin();
        if (!state.isActivelyScaling()) {
            throw new AssertionError("expected activelyScaling=true after onScaleBegin");
        }
        state.touch(VideoTouchState.ACTION_MOVE, 0, 2, new float[]{400f, 600f}, new float[]{900f, 900f}, true);
        if (!sink.pointers.isEmpty()) {
            throw new AssertionError("expected scroll blocked while activelyScaling, got " + format(sink.pointers));
        }
        state.onScaleEnd();
        if (state.isActivelyScaling()) {
            throw new AssertionError("expected activelyScaling=false after onScaleEnd");
        }
        state.touch(VideoTouchState.ACTION_MOVE, 0, 2, new float[]{400f, 600f}, new float[]{960f, 960f}, true);
        if (sink.pointers.isEmpty() || sink.pointers.get(0)[0] != VideoTouchState.SCROLL) {
            throw new AssertionError("expected scroll after onScaleEnd, got " + format(sink.pointers));
        }
    }

    private static void checkFractionalTrackpadAccumulator() {
        RecordingSink sink = new RecordingSink();
        VideoTouchState state = createReady(sink);
        // Zoom to 5x so imageWidth = 5400, ratio = 1920 / 5400 ~= 0.3556 remote px per screen px.
        state.onScale(5f, 540f, 960f);
        sink.clear();
        state.touch(VideoTouchState.ACTION_DOWN, 0, 1, new float[]{500f}, new float[]{960f}, true);
        // Move past slop (8px) first, then send 9 slow 1px moves (+3.2 remote px total).
        float x = 509f;
        state.touch(VideoTouchState.ACTION_MOVE, 0, 1, new float[]{x}, new float[]{960f}, true);
        sink.clear();
        for (int i = 0; i < 9; i++) {
            x += 1f;
            state.touch(VideoTouchState.ACTION_MOVE, 0, 1, new float[]{x}, new float[]{960f}, true);
        }
        int totalX = 0;
        for (int[] p : sink.pointers) {
            if (p[0] == VideoTouchState.RELATIVE) totalX += p[1];
        }
        if (totalX != 3) {
            throw new AssertionError("expected accumulated slow trackpad delta = 3, got " + totalX
                + " events=" + format(sink.pointers));
        }
    }

    private static String format(List<int[]> pointers) {
        StringBuilder sb = new StringBuilder("[");
        for (int[] p : pointers) sb.append(Arrays.toString(p));
        return sb.append("]").toString();
    }

    @FunctionalInterface
    private interface Check {
        void run();
    }

    private static void runCheck(String name, Check check, List<String> failures) {
        try {
            check.run();
        } catch (Throwable t) {
            failures.add(name + ": " + t.getMessage());
        }
    }

    public static void main(String[] args) {
        List<String> failures = new ArrayList<>();
        runCheck("onVideoSizeZeroCancelsDrag", VideoTouchStateTest::checkOnVideoSizeZeroCancelsDrag, failures);
        runCheck("upAndCancelBypassVisibilityGuard", VideoTouchStateTest::checkUpAndCancelBypassVisibilityGuard, failures);
        runCheck("twoFingerTapPreservesMidpoint", VideoTouchStateTest::checkTwoFingerTapPreservesMidpointAndPointerUpReanchors, failures);
        runCheck("pointerUpReanchorsWithoutJump", VideoTouchStateTest::checkPointerUpReanchorsRemainingPointerWithoutJump, failures);
        runCheck("activelyScalingBlocksScroll", VideoTouchStateTest::checkActivelyScalingBlocksScrollUntilEnd, failures);
        runCheck("fractionalTrackpadAccumulator", VideoTouchStateTest::checkFractionalTrackpadAccumulator, failures);
        if (!failures.isEmpty()) {
            for (String f : failures) System.err.println("FAIL " + f);
            throw new AssertionError(failures.size() + " test(s) failed");
        }
        System.out.println("VideoTouchState drag cancellation, visibility guard, pointer-up reanchor, two-finger midpoint, activelyScaling, and fractional accumulator tests passed");
    }
}
