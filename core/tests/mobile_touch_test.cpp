#include "lighthop/mobile_touch.hpp"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <set>
#include <utility>
#include <vector>

#define CHECK(expr)                                                                         \
    do {                                                                                    \
        if (!(expr)) {                                                                      \
            std::fprintf(stderr, "mobile_touch_test: CHECK failed at %s:%d: %s\n",          \
                __FILE__, __LINE__, #expr);                                                 \
            std::exit(1);                                                                   \
        }                                                                                   \
    } while (0)

namespace {

using namespace lighthop;
using namespace lighthop::mobile;

struct RecordingSink final : input::IInputSink {
    std::vector<std::pair<std::uint16_t, bool>> keys;
    std::vector<std::pair<std::uint8_t, bool>> buttons;
    std::set<std::uint16_t> held_keys;
    std::uint8_t held_buttons = 0;

    void on_key(std::uint16_t hid_usage, bool pressed) override {
        keys.emplace_back(hid_usage, pressed);
        if (pressed) held_keys.insert(hid_usage);
        else held_keys.erase(hid_usage);
    }

    void on_mouse_button(std::uint8_t button_bit, bool pressed) override {
        buttons.emplace_back(button_bit, pressed);
        if (pressed) held_buttons = static_cast<std::uint8_t>(held_buttons | button_bit);
        else held_buttons = static_cast<std::uint8_t>(held_buttons & ~button_bit);
    }
};

void test_trackpad_mode() {
    MobileTouchEngine engine;
    RecordingSink sink;
    engine.set_viewport(1000.0, 600.0, 1920.0, 1080.0);
    engine.set_mode(TouchMode::Trackpad, sink);

    const auto slow = engine.on_one_finger_move(2.0, 1.0, 1000, sink);
    CHECK(slow.has_motion && !slow.is_absolute);
    CHECK(slow.dx == 2 && slow.dy == 1);

    const auto fast = engine.on_one_finger_move(20.0, 0.0, 2000, sink);
    CHECK(fast.has_motion && !fast.is_absolute);
    CHECK(fast.dx > 30);

    (void)engine.on_one_finger_tap(100.0, 100.0, 3000, sink);
    CHECK(sink.held_buttons == 0u);
    CHECK(sink.buttons.size() == 2u);
    CHECK(sink.buttons[0].first == input::kMouseLeft && sink.buttons[0].second);
    CHECK(sink.buttons[1].first == input::kMouseLeft && !sink.buttons[1].second);

    sink.buttons.clear();
    (void)engine.on_two_finger_tap(4000, sink);
    CHECK(sink.held_buttons == 0u);
    CHECK(sink.buttons.size() == 2u);
    CHECK(sink.buttons[0].first == input::kMouseRight && sink.buttons[0].second);
    CHECK(sink.buttons[1].first == input::kMouseRight && !sink.buttons[1].second);

    const auto pan = engine.on_two_finger_pan(-3.0, 12.0);
    CHECK(pan.wheel_x == -3 && pan.wheel_y == 12);

    engine.on_long_press_drag_start(5000, sink);
    CHECK(engine.dragging() && sink.held_buttons == input::kMouseLeft);
    engine.on_touch_end(6000, sink);
    CHECK(!engine.dragging() && sink.held_buttons == 0u);
}

void test_direct_touch_letterbox_and_zoom() {
    MobileTouchEngine engine;
    RecordingSink sink;
    engine.set_viewport(800.0, 600.0, 1920.0, 1080.0);
    engine.set_mode(TouchMode::DirectTouch, sink);

    const auto bar_tap = engine.on_one_finger_tap(400.0, 20.0, 1000, sink);
    CHECK(!bar_tap.has_motion);
    CHECK(sink.buttons.empty());

    const auto center_tap = engine.on_one_finger_tap(400.0, 300.0, 2000, sink);
    CHECK(center_tap.has_motion && center_tap.is_absolute);
    CHECK(std::abs(static_cast<int>(center_tap.abs_x) - 32768) <= 2);
    CHECK(std::abs(static_cast<int>(center_tap.abs_y) - 32768) <= 2);

    engine.apply_pinch_pan(2.0, 0.0, 0.0);
    CHECK(std::abs(engine.transform().scale - 2.0) < 1e-6);
    const auto zoomed_tap = engine.on_one_finger_tap(600.0, 300.0, 3000, sink);
    CHECK(zoomed_tap.has_motion && zoomed_tap.is_absolute);
    CHECK(std::abs(static_cast<int>(zoomed_tap.abs_x) - 40960) <= 5);

    engine.apply_pinch_pan(10.0, 0.0, 0.0);
    CHECK(std::abs(engine.transform().scale - 5.0) < 1e-6);
    engine.reset_zoom();
    CHECK(std::abs(engine.transform().scale - 1.0) < 1e-6);

    MobileTouchEngine pillar;
    RecordingSink psink;
    pillar.set_viewport(1950.0, 900.0, 1200.0, 900.0);
    pillar.set_mode(TouchMode::DirectTouch, psink);
    const auto p_bar = pillar.on_one_finger_tap(50.0, 450.0, 1000, psink);
    CHECK(!p_bar.has_motion && psink.buttons.empty());
    const auto p_ok = pillar.on_one_finger_tap(975.0, 450.0, 2000, psink);
    CHECK(p_ok.has_motion && p_ok.is_absolute);
}

void test_sticky_keybar_and_resets() {
    MobileTouchEngine engine;
    RecordingSink sink;

    CHECK(engine.toggle_sticky_modifier(input::kModLCtrl, 1000, sink));
    CHECK(engine.sticky_modifiers() == input::kModLCtrl);
    CHECK(sink.held_keys.count(input::kHidLCtrl) == 1u);

    engine.tap_key(kHidEsc, 2000, sink);
    CHECK(engine.sticky_modifiers() == 0u);
    CHECK(sink.held_keys.empty());

    CHECK(engine.toggle_sticky_modifier(input::kModLShift, 3000, sink));
    CHECK(engine.toggle_sticky_modifier(input::kModLAlt, 3100, sink));
    CHECK(engine.toggle_sticky_modifier(input::kModLGui, 3200, sink));
    engine.send_ctrl_alt_del(4000, sink);
    CHECK(engine.sticky_modifiers() == 0u);
    CHECK(sink.held_keys.empty());

    engine.tap_key(kHidTab, 4100, sink);
    engine.tap_key(kHidUp, 4200, sink);
    engine.tap_key(kHidDown, 4300, sink);
    engine.tap_key(kHidLeft, 4400, sink);
    engine.tap_key(kHidRight, 4500, sink);
    engine.tap_key(kHidF1, 4600, sink);
    engine.tap_key(kHidF12, 4700, sink);
    CHECK(sink.held_keys.empty());

    CHECK(engine.toggle_sticky_modifier(input::kModLCtrl, 5000, sink));
    engine.on_long_press_drag_start(5100, sink);
    engine.set_mode(TouchMode::DirectTouch, sink);
    CHECK(engine.sticky_modifiers() == 0u);
    CHECK(!engine.dragging());
    CHECK(sink.held_keys.empty() && sink.held_buttons == 0u);

    CHECK(engine.toggle_sticky_modifier(input::kModLAlt, 6000, sink));
    engine.on_long_press_drag_start(6100, sink);
    engine.on_app_backgrounded(sink);
    CHECK(engine.sticky_modifiers() == 0u && !engine.dragging());
    CHECK(sink.held_keys.empty() && sink.held_buttons == 0u);

    CHECK(engine.toggle_sticky_modifier(input::kModLGui, 7000, sink));
    engine.on_disconnect(sink);
    CHECK(engine.sticky_modifiers() == 0u && sink.held_keys.empty());
}

}

int main() {
    test_trackpad_mode();
    test_direct_touch_letterbox_and_zoom();
    test_sticky_keybar_and_resets();
    std::cout << "mobile_touch_test: all checks passed\n";
    return 0;
}
