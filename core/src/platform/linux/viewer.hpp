#pragma once

#include "lighthop/platform.hpp"

namespace lighthop::platform {

struct ViewerInput {
    std::function<void(input::PointerEvent)> pointer;
    std::function<void(input::KeyEvent)> key;
    std::function<void()> reset;
    std::function<void()> unlock;
};

class ViewerWindow : public ISessionWindow {
public:
    virtual bool process_events(const ViewerInput& input) = 0;
};

std::unique_ptr<ViewerWindow> create_viewer_window();

}
