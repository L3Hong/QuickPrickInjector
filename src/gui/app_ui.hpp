#pragma once

#include "gui/app_state.hpp"
#include <filesystem>
#include <vector>

namespace qpi::gui {

void initialize_app_state(AppState& state, HWND hwnd, float dpiScale);
void shutdown_app_state(AppState& state);
void handle_dropped_files(AppState& state, const std::vector<std::filesystem::path>& paths);
void render_main_ui(AppState& state);

} // namespace qpi::gui
