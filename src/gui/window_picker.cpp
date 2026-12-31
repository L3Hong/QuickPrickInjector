#include "gui/window_picker.hpp"
#include "core/error_utils.hpp"
#include "core/process_manager.hpp"

#include <format>

namespace qpi::gui {

void WindowPicker::begin_pick(HWND ownerWindow) {
    active_ = true;
    owner_ = ownerWindow;
    hoveredPid_ = 0;
    hoveredLabel_ = "Hover over any window and click to select (ESC to cancel)...";
    wasMouseDown_ = (::GetAsyncKeyState(VK_LBUTTON) & 0x8000) != 0;
    ::SetCursor(::LoadCursorW(nullptr, IDC_CROSS));
}

void WindowPicker::cancel() {
    active_ = false;
    hoveredPid_ = 0;
    hoveredLabel_.clear();
}

std::optional<DWORD> WindowPicker::update() {
    if (!active_) return std::nullopt;

    if ((::GetAsyncKeyState(VK_ESCAPE) & 0x8000) != 0) {
        cancel();
        return std::nullopt;
    }

    POINT pt{};
    ::GetCursorPos(&pt);
    HWND hit = ::WindowFromPoint(pt);
    if (hit != nullptr) {
        HWND root = ::GetAncestor(hit, GA_ROOT);
        if (root != nullptr) hit = root;
    }

    DWORD pid = 0;
    if (hit != nullptr && hit != owner_) {
        ::GetWindowThreadProcessId(hit, &pid);
        if (pid != 0 && pid != ::GetCurrentProcessId()) {
            if (pid != hoveredPid_) {
                hoveredPid_ = pid;
                if (auto proc = get_process_info(pid)) {
                    hoveredLabel_ = std::format("{} [PID {}] [{}]",
                        proc->name, proc->pid, arch_to_string(proc->arch));
                } else {
                    hoveredLabel_ = std::format("PID {}", pid);
                }
            }
        }
    }

    ::SetCursor(::LoadCursorW(nullptr, IDC_CROSS));

    const bool mouseDown = (::GetAsyncKeyState(VK_LBUTTON) & 0x8000) != 0;
    if (mouseDown && !wasMouseDown_ && hoveredPid_ != 0) {
        const DWORD picked = hoveredPid_;
        cancel();
        return picked;
    }
    wasMouseDown_ = mouseDown;
    return std::nullopt;
}

} // namespace qpi::gui
