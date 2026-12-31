#pragma once

#include <imgui.h>
#include <string_view>

namespace qpi::gui {

struct VsCodePalette {
    static constexpr ImVec4 BgActivityBar   = ImVec4(0.094f, 0.094f, 0.094f, 1.0f); // #181818
    static constexpr ImVec4 BgSideBar       = ImVec4(0.122f, 0.122f, 0.122f, 1.0f); // #1f1f1f
    static constexpr ImVec4 BgEditor        = ImVec4(0.122f, 0.122f, 0.122f, 1.0f); // #1f1f1f
    static constexpr ImVec4 BgCard          = ImVec4(0.145f, 0.145f, 0.149f, 1.0f); // #252526
    static constexpr ImVec4 BgElevated      = ImVec4(0.176f, 0.176f, 0.180f, 1.0f); // #2d2d2e
    static constexpr ImVec4 BgInput         = ImVec4(0.200f, 0.200f, 0.204f, 1.0f); // #333334
    static constexpr ImVec4 BgTerminal      = ImVec4(0.094f, 0.094f, 0.094f, 1.0f); // #181818
    static constexpr ImVec4 Border          = ImVec4(0.169f, 0.169f, 0.169f, 1.0f); // #2b2b2b
    static constexpr ImVec4 BorderSubtle    = ImVec4(0.235f, 0.235f, 0.235f, 1.0f); // #3c3c3c
    static constexpr ImVec4 TextPrimary     = ImVec4(0.800f, 0.800f, 0.800f, 1.0f); // #cccccc
    static constexpr ImVec4 TextBright      = ImVec4(0.950f, 0.950f, 0.950f, 1.0f); // #f2f2f2
    static constexpr ImVec4 TextMuted       = ImVec4(0.550f, 0.550f, 0.550f, 1.0f); // #8c8c8c
    static constexpr ImVec4 AccentBlue      = ImVec4(0.000f, 0.471f, 0.831f, 1.0f); // #0078d4
    static constexpr ImVec4 AccentBlueHover = ImVec4(0.067f, 0.533f, 0.898f, 1.0f);
    static constexpr ImVec4 AccentCyan      = ImVec4(0.216f, 0.580f, 1.000f, 1.0f); // #3794ff
    static constexpr ImVec4 SuccessGreen    = ImVec4(0.180f, 0.627f, 0.263f, 1.0f); // #2ea043
    static constexpr ImVec4 SuccessGreenHov = ImVec4(0.220f, 0.720f, 0.310f, 1.0f);
    static constexpr ImVec4 DangerRed       = ImVec4(0.973f, 0.318f, 0.286f, 1.0f); // #f85149
    static constexpr ImVec4 WarningAmber    = ImVec4(0.824f, 0.600f, 0.133f, 1.0f); // #d29922
    static constexpr ImVec4 PurpleX86       = ImVec4(0.639f, 0.443f, 0.969f, 1.0f); // #a371f7
};

struct FontSet {
    ImFont* uiRegular = nullptr;
    ImFont* uiHeading = nullptr;
    ImFont* mono = nullptr;
    ImFont* icons = nullptr;
    bool hasFluentIcons = false;
};

void apply_vscode_dark_theme(float dpiScale = 1.0f);
FontSet load_vscode_fonts(float dpiScale = 1.0f);

void draw_pill_badge(std::string_view text, const ImVec4& bgColor, const ImVec4& textColor = ImVec4(1, 1, 1, 1));
void draw_arch_badge(bool isX64, bool isX86, bool isUnknown);
void draw_section_header(std::string_view label);
bool draw_primary_button(const char* label, const ImVec2& size = ImVec2(0, 0), bool enabled = true);
bool draw_success_button(const char* label, const ImVec2& size = ImVec2(0, 0), bool enabled = true);
bool draw_danger_button(const char* label, const ImVec2& size = ImVec2(0, 0), bool enabled = true);

// Segoe Fluent Icon codepoints (UTF-8 encoded) with ASCII fallbacks when font missing.
namespace icons {
    constexpr const char* Lightning = "\xEE\xA5\x85"; // E945
    constexpr const char* Layers    = "\xEE\xA0\x9E"; // E81E
    constexpr const char* Search    = "\xEE\x9C\xA1"; // E721
    constexpr const char* Folder    = "\xEE\xA2\xB7"; // E8B7
    constexpr const char* Settings  = "\xEE\x9C\x93"; // E713
    constexpr const char* Refresh   = "\xEE\x9C\xAC"; // E72C
    constexpr const char* Shield    = "\xEE\xA8\x98"; // EA18
    constexpr const char* Target    = "\xEE\x9F\x84"; // E7C4
    constexpr const char* Add       = "\xEE\x9C\x90"; // E710
    constexpr const char* Trash     = "\xEE\x9D\x8D"; // E74D
    constexpr const char* Terminal  = "\xEE\x9D\x96"; // E756
    constexpr const char* Check     = "\xEE\x9C\xBE"; // E73E
    constexpr const char* Warning   = "\xEE\x9E\xBA"; // E7BA
    constexpr const char* Error     = "\xEE\x9E\x83"; // E783
    constexpr const char* Play      = "\xEE\x9D\xA8"; // E768
    constexpr const char* Copy      = "\xEE\xA3\x88"; // E8C8
    constexpr const char* Eject     = "\xEE\xA2\xAB"; // E8AB
} // namespace icons

} // namespace qpi::gui
