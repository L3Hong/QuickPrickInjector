#pragma once

#include "core/types.hpp"
#include <Windows.h>
#include <optional>
#include <string>

namespace qpi::gui {

class WindowPicker {
public:
    void begin_pick(HWND ownerWindow);
    void cancel();
    [[nodiscard]] bool active() const noexcept { return active_; }
    [[nodiscard]] DWORD hovered_pid() const noexcept { return hoveredPid_; }
    [[nodiscard]] const std::string& hovered_label() const noexcept { return hoveredLabel_; }

    // Call once per frame; returns chosen PID when user clicks a target window.
    std::optional<DWORD> update();

private:
    bool active_ = false;
    bool wasMouseDown_ = false;
    HWND owner_ = nullptr;
    DWORD hoveredPid_ = 0;
    std::string hoveredLabel_;
};

} // namespace qpi::gui
