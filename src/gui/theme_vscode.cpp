#include "gui/theme_vscode.hpp"

#include <Windows.h>
#include <filesystem>
#include <string>

namespace qpi::gui {

void apply_vscode_dark_theme(float dpiScale) {
    ImGuiStyle& style = ImGui::GetStyle();
    style = ImGuiStyle{};
    ImGui::StyleColorsDark(&style);

    style.WindowRounding    = 0.0f;
    style.ChildRounding     = 6.0f;
    style.FrameRounding     = 4.0f;
    style.PopupRounding     = 6.0f;
    style.ScrollbarRounding = 6.0f;
    style.GrabRounding      = 4.0f;
    style.TabRounding       = 4.0f;
    style.WindowBorderSize  = 0.0f;
    style.ChildBorderSize   = 1.0f;
    style.PopupBorderSize   = 1.0f;
    style.FrameBorderSize   = 1.0f;
    style.WindowPadding     = ImVec2(10.0f, 10.0f);
    style.FramePadding      = ImVec2(10.0f, 6.0f);
    style.ItemSpacing       = ImVec2(8.0f, 6.0f);
    style.ItemInnerSpacing  = ImVec2(6.0f, 4.0f);
    style.ScrollbarSize     = 11.0f;

    auto& c = style.Colors;
    c[ImGuiCol_Text]                  = VsCodePalette::TextPrimary;
    c[ImGuiCol_TextDisabled]          = VsCodePalette::TextMuted;
    c[ImGuiCol_WindowBg]              = VsCodePalette::BgEditor;
    c[ImGuiCol_ChildBg]               = VsCodePalette::BgCard;
    c[ImGuiCol_PopupBg]               = VsCodePalette::BgElevated;
    c[ImGuiCol_Border]                = VsCodePalette::BorderSubtle;
    c[ImGuiCol_BorderShadow]          = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_FrameBg]               = VsCodePalette::BgInput;
    c[ImGuiCol_FrameBgHovered]        = ImVec4(0.24f, 0.24f, 0.25f, 1.0f);
    c[ImGuiCol_FrameBgActive]         = ImVec4(0.28f, 0.28f, 0.30f, 1.0f);
    c[ImGuiCol_TitleBg]               = VsCodePalette::BgActivityBar;
    c[ImGuiCol_TitleBgActive]         = VsCodePalette::BgActivityBar;
    c[ImGuiCol_MenuBarBg]             = VsCodePalette::BgActivityBar;
    c[ImGuiCol_ScrollbarBg]           = ImVec4(0, 0, 0, 0.12f);
    c[ImGuiCol_ScrollbarGrab]         = ImVec4(0.35f, 0.35f, 0.36f, 0.8f);
    c[ImGuiCol_ScrollbarGrabHovered]  = ImVec4(0.45f, 0.45f, 0.46f, 0.9f);
    c[ImGuiCol_ScrollbarGrabActive]   = ImVec4(0.55f, 0.55f, 0.56f, 1.0f);
    c[ImGuiCol_CheckMark]             = VsCodePalette::AccentCyan;
    c[ImGuiCol_SliderGrab]            = VsCodePalette::AccentBlue;
    c[ImGuiCol_SliderGrabActive]      = VsCodePalette::AccentBlueHover;
    c[ImGuiCol_Button]                = VsCodePalette::BgElevated;
    c[ImGuiCol_ButtonHovered]         = ImVec4(0.24f, 0.24f, 0.25f, 1.0f);
    c[ImGuiCol_ButtonActive]          = VsCodePalette::AccentBlue;
    c[ImGuiCol_Header]                = ImVec4(0.00f, 0.471f, 0.831f, 0.28f);
    c[ImGuiCol_HeaderHovered]         = ImVec4(0.00f, 0.471f, 0.831f, 0.42f);
    c[ImGuiCol_HeaderActive]          = ImVec4(0.00f, 0.471f, 0.831f, 0.58f);
    c[ImGuiCol_Separator]             = VsCodePalette::BorderSubtle;
    c[ImGuiCol_SeparatorHovered]      = VsCodePalette::AccentBlue;
    c[ImGuiCol_SeparatorActive]       = VsCodePalette::AccentCyan;
    c[ImGuiCol_Tab]                   = VsCodePalette::BgSideBar;
    c[ImGuiCol_TabHovered]            = VsCodePalette::BgElevated;
    c[ImGuiCol_TabActive]             = VsCodePalette::BgCard;
    c[ImGuiCol_TabUnfocused]          = VsCodePalette::BgSideBar;
    c[ImGuiCol_TabUnfocusedActive]    = VsCodePalette::BgCard;
    c[ImGuiCol_TableHeaderBg]         = VsCodePalette::BgSideBar;
    c[ImGuiCol_TableBorderStrong]     = VsCodePalette::BorderSubtle;
    c[ImGuiCol_TableBorderLight]      = VsCodePalette::Border;
    c[ImGuiCol_TableRowBg]            = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_TableRowBgAlt]         = ImVec4(1, 1, 1, 0.025f);
    c[ImGuiCol_TextSelectedBg]        = ImVec4(0.0f, 0.471f, 0.831f, 0.35f);
    c[ImGuiCol_NavHighlight]          = VsCodePalette::AccentCyan;

    if (dpiScale > 1.0f) {
        style.ScaleAllSizes(dpiScale);
    }
}

FontSet load_vscode_fonts(float dpiScale) {
    FontSet fs;
    ImGuiIO& io = ImGui::GetIO();
    io.Fonts->Clear();

    const float uiSize = 15.0f * dpiScale;
    const float headSize = 19.0f * dpiScale;
    const float monoSize = 14.0f * dpiScale;
    const float iconSize = 18.0f * dpiScale;

    const std::filesystem::path winFonts = L"C:\\Windows\\Fonts";
    const auto segoePath = winFonts / L"segoeui.ttf";
    const auto segoeBold = winFonts / L"segoeuib.ttf";
    const auto fluentPath = winFonts / L"SegoeIcons.ttf";
    const auto cascadiaPath = winFonts / L"CascadiaMono.ttf";
    const auto consolaPath = winFonts / L"consola.ttf";

    if (std::filesystem::exists(segoePath)) {
        fs.uiRegular = io.Fonts->AddFontFromFileTTF(segoePath.string().c_str(), uiSize);
    } else {
        fs.uiRegular = io.Fonts->AddFontDefault();
    }

    if (std::filesystem::exists(segoeBold)) {
        fs.uiHeading = io.Fonts->AddFontFromFileTTF(segoeBold.string().c_str(), headSize);
    } else {
        fs.uiHeading = fs.uiRegular;
    }

    if (std::filesystem::exists(cascadiaPath)) {
        fs.mono = io.Fonts->AddFontFromFileTTF(cascadiaPath.string().c_str(), monoSize);
    } else if (std::filesystem::exists(consolaPath)) {
        fs.mono = io.Fonts->AddFontFromFileTTF(consolaPath.string().c_str(), monoSize);
    } else {
        fs.mono = fs.uiRegular;
    }

    static const ImWchar iconRanges[] = { 0xE700, 0xF8FF, 0 };
    if (std::filesystem::exists(fluentPath)) {
        ImFontConfig cfg;
        cfg.PixelSnapH = true;
        fs.icons = io.Fonts->AddFontFromFileTTF(fluentPath.string().c_str(), iconSize, &cfg, iconRanges);
        fs.hasFluentIcons = (fs.icons != nullptr);
    }

    io.Fonts->Build();
    return fs;
}

void draw_pill_badge(std::string_view text, const ImVec4& bgColor, const ImVec4& textColor) {
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 pos = ImGui::GetCursorScreenPos();
    const ImVec2 textSize = ImGui::CalcTextSize(text.data(), text.data() + text.size());
    const float padX = 7.0f;
    const float padY = 2.0f;
    const ImVec2 end(pos.x + textSize.x + padX * 2.0f, pos.y + textSize.y + padY * 2.0f);
    dl->AddRectFilled(pos, end, ImGui::ColorConvertFloat4ToU32(bgColor), 9.0f);
    dl->AddText(ImVec2(pos.x + padX, pos.y + padY),
        ImGui::ColorConvertFloat4ToU32(textColor), text.data(), text.data() + text.size());
    ImGui::Dummy(ImVec2(end.x - pos.x, end.y - pos.y));
}

void draw_arch_badge(bool isX64, bool isX86, bool isUnknown) {
    if (isX64) {
        draw_pill_badge("x64", ImVec4(0.00f, 0.471f, 0.831f, 0.85f));
    } else if (isX86) {
        draw_pill_badge("x86", ImVec4(0.54f, 0.33f, 0.86f, 0.85f));
    } else if (isUnknown) {
        draw_pill_badge("?", ImVec4(0.32f, 0.32f, 0.34f, 0.85f));
    }
}

void draw_section_header(std::string_view label) {
    ImGui::PushStyleColor(ImGuiCol_Text, VsCodePalette::TextMuted);
    ImGui::TextUnformatted(label.data(), label.data() + label.size());
    ImGui::PopStyleColor();
    ImGui::Separator();
}

bool draw_primary_button(const char* label, const ImVec2& size, bool enabled) {
    if (!enabled) ImGui::BeginDisabled();
    ImGui::PushStyleColor(ImGuiCol_Button, VsCodePalette::AccentBlue);
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, VsCodePalette::AccentBlueHover);
    ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.00f, 0.39f, 0.70f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1, 1, 1, 1));
    ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 0.0f);
    const bool clicked = ImGui::Button(label, size);
    ImGui::PopStyleVar();
    ImGui::PopStyleColor(4);
    if (!enabled) ImGui::EndDisabled();
    return clicked;
}

bool draw_success_button(const char* label, const ImVec2& size, bool enabled) {
    if (!enabled) ImGui::BeginDisabled();
    ImGui::PushStyleColor(ImGuiCol_Button, VsCodePalette::SuccessGreen);
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, VsCodePalette::SuccessGreenHov);
    ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.14f, 0.50f, 0.21f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1, 1, 1, 1));
    ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 0.0f);
    const bool clicked = ImGui::Button(label, size);
    ImGui::PopStyleVar();
    ImGui::PopStyleColor(4);
    if (!enabled) ImGui::EndDisabled();
    return clicked;
}

bool draw_danger_button(const char* label, const ImVec2& size, bool enabled) {
    if (!enabled) ImGui::BeginDisabled();
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.65f, 0.16f, 0.16f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, VsCodePalette::DangerRed);
    ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.55f, 0.12f, 0.12f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1, 1, 1, 1));
    ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 0.0f);
    const bool clicked = ImGui::Button(label, size);
    ImGui::PopStyleVar();
    ImGui::PopStyleColor(4);
    if (!enabled) ImGui::EndDisabled();
    return clicked;
}

} // namespace qpi::gui
