#include "gui/app_ui.hpp"
#include "core/cross_arch_bridge.hpp"
#include "core/error_utils.hpp"
#include "core/injector_engine.hpp"
#include "core/pe_inspector.hpp"
#include "core/privilege.hpp"
#include "core/process_manager.hpp"
#include "core/profile_store.hpp"

#include <commdlg.h>
#include <imgui.h>
#include <algorithm>
#include <chrono>
#include <ctime>
#include <format>
#include <functional>
#include <ranges>
#include <set>
#include <string>

namespace qpi::gui {

namespace {

std::string current_timestamp() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm local{};
    localtime_s(&local, &tt);
    return std::format("{:02}:{:02}:{:02}", local.tm_hour, local.tm_min, local.tm_sec);
}

std::vector<std::filesystem::path> open_file_dialog(HWND owner, const wchar_t* filter, bool multi) {
    std::vector<wchar_t> buf(multi ? 32768 : 2048, L'\0');
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter;
    ofn.lpstrFile = buf.data();
    ofn.nMaxFile = static_cast<DWORD>(buf.size());
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_EXPLORER | (multi ? OFN_ALLOWMULTISELECT : 0);

    std::vector<std::filesystem::path> results;
    if (!::GetOpenFileNameW(&ofn)) return results;

    if (!multi) {
        results.emplace_back(buf.data());
        return results;
    }

    const wchar_t* ptr = buf.data();
    std::filesystem::path first(ptr);
    ptr += wcslen(ptr) + 1;
    if (*ptr == L'\0') {
        results.push_back(std::move(first));
    } else {
        while (*ptr != L'\0') {
            results.push_back(first / ptr);
            ptr += wcslen(ptr) + 1;
        }
    }
    return results;
}

void copy_to_clipboard(const std::string& text) {
    ImGui::SetClipboardText(text.c_str());
}

ImVec4 severity_color(LogSeverity sev) {
    switch (sev) {
    case LogSeverity::Success: return VsCodePalette::SuccessGreenHov;
    case LogSeverity::Warning: return VsCodePalette::WarningAmber;
    case LogSeverity::Error:   return VsCodePalette::DangerRed;
    case LogSeverity::Debug:   return VsCodePalette::TextMuted;
    default:                   return VsCodePalette::TextPrimary;
    }
}

const char* severity_tag(LogSeverity sev) {
    switch (sev) {
    case LogSeverity::Success: return "OK  ";
    case LogSeverity::Warning: return "WARN";
    case LogSeverity::Error:   return "ERR ";
    case LogSeverity::Debug:   return "DBG ";
    default:                   return "INFO";
    }
}

bool process_passes_filter(const ProcessInfo& p, const AppState& s) {
    if (s.filterUserAppsOnly && p.windowTitle.empty() && p.pid > 4 &&
        !icontains_ascii(p.name, s.processFilter)) {
        if (s.processFilter[0] == '\0') return false;
    }
    if (s.filterArchMode == 1 && p.arch != Arch::X64) return false;
    if (s.filterArchMode == 2 && p.arch != Arch::X86) return false;
    if (s.processFilter[0] != '\0') {
        const std::string q = s.processFilter;
        if (!icontains_ascii(p.name, q) &&
            !icontains_ascii(p.windowTitle, q) &&
            std::to_string(p.pid).find(q) == std::string::npos) {
            return false;
        }
    }
    return true;
}

void draw_compat_badge_for_dll(const ProcessInfo* proc, const DllQueueItem& item) {
    if (!item.cachedPe.fileExists) {
        draw_pill_badge("MISSING", ImVec4(0.65f, 0.16f, 0.16f, 0.9f));
        return;
    }
    if (!item.cachedPe.valid) {
        draw_pill_badge("INVALID PE", ImVec4(0.65f, 0.16f, 0.16f, 0.9f));
        return;
    }
    if (!item.cachedPe.isDll) {
        draw_pill_badge("NOT DLL", VsCodePalette::WarningAmber, ImVec4(0, 0, 0, 1));
        return;
    }
    if (proc == nullptr) {
        draw_arch_badge(item.cachedPe.arch == Arch::X64, item.cachedPe.arch == Arch::X86, item.cachedPe.arch == Arch::Unknown);
        return;
    }
    if (proc->arch != Arch::Unknown && item.cachedPe.arch != proc->arch) {
        draw_pill_badge("MISMATCH", VsCodePalette::DangerRed);
    } else if (proc->arch == Arch::X86 && item.cachedPe.arch == Arch::X86) {
        draw_pill_badge("MATCH (H32)", VsCodePalette::SuccessGreen);
    } else {
        draw_pill_badge("MATCH", VsCodePalette::SuccessGreen);
    }
}

bool all_enabled_dlls_ready(const AppState& s, std::string& outBlockReason) {
    if (!s.selectedProcess) {
        outBlockReason = "Select a target process first (Step 1).";
        return false;
    }
    if (s.selectedProcess->isProtected) {
        outBlockReason = "Target is a Protected Process (PPL). Windows blocks user-mode loading.";
        return false;
    }
    size_t enabled = 0;
    for (const auto& d : s.dllQueue) {
        if (!d.enabled) continue;
        ++enabled;
        if (!d.cachedPe.fileExists) {
            outBlockReason = std::format("File missing: {}", wide_to_utf8(d.path.filename().wstring()));
            return false;
        }
        if (!d.cachedPe.valid || !d.cachedPe.isDll) {
            outBlockReason = std::format("Not a valid DLL: {}", wide_to_utf8(d.path.filename().wstring()));
            return false;
        }
        if (s.selectedProcess->arch != Arch::Unknown && d.cachedPe.arch != s.selectedProcess->arch) {
            outBlockReason = std::format("Architecture mismatch: {} is {} but {} is {}.",
                s.selectedProcess->name, arch_to_string(s.selectedProcess->arch),
                wide_to_utf8(d.path.filename().wstring()), arch_to_string(d.cachedPe.arch));
            return false;
        }
        if (s.selectedProcess->arch == Arch::X86 && !s.helper32Available) {
            outBlockReason = "QuickPrickHelper32.exe is missing (required for x86 targets).";
            return false;
        }
    }
    if (enabled == 0) {
        outBlockReason = "Add at least one DLL file (Step 2).";
        return false;
    }
    if (!s.selectedProcess->canOpenInject) {
        outBlockReason = "Access denied opening target process. Try Relaunch as Administrator.";
        return false;
    }
    return true;
}

} // namespace

// ---------------- AppState methods ----------------

void AppState::add_log(LogSeverity sev, std::string msg) {
    std::lock_guard lock(logMutex);
    logs.push_back({ sev, current_timestamp(), std::move(msg) });
    if (logs.size() > 2000) {
        logs.erase(logs.begin(), logs.begin() + 500);
    }
    scrollLogToBottom = true;
}

void AppState::show_toast(std::string text, const ImVec4& color, double seconds) {
    toastText = std::move(text);
    toastColor = color;
    toastExpireTime = ImGui::GetTime() + seconds;
}

void AppState::refresh_processes() {
    processes = enumerate_processes();
    if (selectedPid != 0) {
        auto it = std::ranges::find_if(processes, [&](const ProcessInfo& p) { return p.pid == selectedPid; });
        if (it != processes.end()) {
            selectedProcess = *it;
        } else {
            selectedProcess.reset();
            selectedModules.clear();
        }
    }
}

void AppState::refresh_modules() {
    if (selectedPid != 0) {
        selectedModules = enumerate_modules(selectedPid);
    } else {
        selectedModules.clear();
    }
}

void AppState::refresh_profiles() {
    profiles = list_profiles();
}

void AppState::add_dll_path(const std::filesystem::path& path) {
    const auto pe = inspect_pe_file(path);
    const std::string lowerNew = to_lower_ascii(wide_to_utf8(path.wstring()));
    for (const auto& existing : dllQueue) {
        if (to_lower_ascii(wide_to_utf8(existing.path.wstring())) == lowerNew) {
            add_log(LogSeverity::Warning, std::format("Already in queue: {}", wide_to_utf8(path.filename().wstring())));
            return;
        }
    }
    DllQueueItem item;
    item.enabled = true;
    item.path = path;
    item.cachedPe = pe;
    dllQueue.push_back(std::move(item));
    selectedDllIndex = static_cast<int>(dllQueue.size()) - 1;
    inspectedPe = pe;

    if (pe.valid && pe.isDll) {
        add_log(LogSeverity::Info, std::format("Added {} [{} | {}]",
            wide_to_utf8(path.filename().wstring()), arch_to_string(pe.arch), format_bytes(pe.fileSize)));
    } else {
        add_log(LogSeverity::Warning, std::format("Added {} - {}",
            wide_to_utf8(path.filename().wstring()), pe.valid ? "Not a DLL" : pe.errorMessage));
    }
}

void AppState::select_process(DWORD pid) {
    selectedPid = pid;
    selectedProcess = get_process_info(pid);
    if (selectedProcess) {
        add_log(LogSeverity::Info, std::format("Selected process: {} [PID {}] [{}]",
            selectedProcess->name, selectedProcess->pid, arch_to_string(selectedProcess->arch)));
        refresh_modules();
    }
}

void AppState::inspect_path(const std::filesystem::path& path) {
    inspectedPe = inspect_pe_file(path);
    activeView = ActiveView::PeInspector;
    add_log(LogSeverity::Info, std::format("Inspected PE file: {}", wide_to_utf8(path.filename().wstring())));
}

void AppState::trigger_inject_async() {
    if (workerBusy.load() || !selectedProcess) return;
    const DWORD pid = selectedProcess->pid;
    const auto queueCopy = dllQueue;
    const auto optsCopy = options;
    const std::string globalExport = customExportBuf;

    workerBusy.store(true);
    workerThread = std::jthread([this, pid, queueCopy, optsCopy, globalExport](std::stop_token) {
        size_t okCount = 0;
        size_t total = 0;
        for (const auto& item : queueCopy) {
            if (!item.enabled) continue;
            ++total;
            auto opts = optsCopy;
            opts.delayMs = item.delayMs > 0 ? item.delayMs : optsCopy.delayMs;
            opts.customExportName = !item.customExportName.empty() ? item.customExportName : globalExport;
            const auto res = inject_dll(pid, item.path, opts);
            for (const auto& s : res.steps) {
                add_log(s.severity, s.message);
            }
            if (res.success) {
                ++okCount;
                add_log(LogSeverity::Success, std::format("{} ({:.1f} ms)", res.summary, res.elapsedMs));
            } else {
                add_log(LogSeverity::Error, std::format("{} ({:.1f} ms)", res.summary, res.elapsedMs));
                if (!res.hint.empty()) add_log(LogSeverity::Warning, std::format("Hint: {}", res.hint));
            }
        }
        if (okCount == total && total > 0) {
            show_toast(std::format("Injected {}/{} DLL(s) successfully!", okCount, total), VsCodePalette::SuccessGreen);
        } else {
            show_toast(std::format("Completed with issues ({}/{} succeeded)", okCount, total), VsCodePalette::DangerRed);
        }
        refresh_modules();
        workerBusy.store(false);
    });
}

void AppState::trigger_launch_inject_async() {
    if (workerBusy.load() || launchExePath[0] == '\0') return;
    const std::filesystem::path exe(utf8_to_wide(launchExePath));
    const std::wstring args = utf8_to_wide(launchArgs);
    const std::filesystem::path workDir = utf8_to_wide(launchWorkDir);
    const auto queueCopy = dllQueue;
    const auto optsCopy = options;

    workerBusy.store(true);
    workerThread = std::jthread([this, exe, args, workDir, queueCopy, optsCopy](std::stop_token) {
        const auto res = launch_and_inject(exe, args, workDir, queueCopy, optsCopy);
        for (const auto& s : res.steps) add_log(s.severity, s.message);
        if (res.success) {
            add_log(LogSeverity::Success, std::format("{} ({:.1f} ms)", res.summary, res.elapsedMs));
            show_toast("Launch & Inject succeeded!", VsCodePalette::SuccessGreen);
        } else {
            add_log(LogSeverity::Error, res.summary);
            show_toast("Launch & Inject failed", VsCodePalette::DangerRed);
        }
        refresh_processes();
        workerBusy.store(false);
    });
}

void AppState::trigger_eject_async(uint64_t base, std::string name) {
    if (workerBusy.load() || selectedPid == 0) return;
    const DWORD pid = selectedPid;
    workerBusy.store(true);
    workerThread = std::jthread([this, pid, base, name](std::stop_token) {
        const auto res = eject_module(pid, base, utf8_to_wide(name));
        for (const auto& s : res.steps) add_log(s.severity, s.message);
        add_log(res.success ? LogSeverity::Success : LogSeverity::Error, res.summary);
        show_toast(res.success ? std::format("Ejected {}", name) : std::format("Failed to eject {}", name),
            res.success ? VsCodePalette::SuccessGreen : VsCodePalette::DangerRed);
        refresh_modules();
        workerBusy.store(false);
    });
}

void AppState::start_watcher() {
    if (watcherRunning.load() || watcherTargetName[0] == '\0') return;
    const std::string target = to_lower_ascii(watcherTargetName);
    const int delayMs = watcherDelayMs;
    const auto queueCopy = dllQueue;
    const auto optsCopy = options;

    watcherRunning.store(true);
    add_log(LogSeverity::Info, std::format("Auto-Inject Watcher started for '{}'.", target));
    watcherThread = std::jthread([this, target, delayMs, queueCopy, optsCopy](std::stop_token st) {
        std::set<DWORD> seenPids;
        for (const auto& p : enumerate_processes()) {
            if (to_lower_ascii(p.name) == target) seenPids.insert(p.pid);
        }
        while (!st.stop_requested()) {
            for (const auto& p : enumerate_processes()) {
                if (st.stop_requested()) break;
                if (to_lower_ascii(p.name) != target) continue;
                if (seenPids.contains(p.pid)) continue;
                seenPids.insert(p.pid);
                add_log(LogSeverity::Info, std::format("Watcher detected {} (PID {}); waiting {} ms...", p.name, p.pid, delayMs));
                if (delayMs > 0) std::this_thread::sleep_for(std::chrono::milliseconds(delayMs));
                for (const auto& item : queueCopy) {
                    if (!item.enabled) continue;
                    auto opts = optsCopy;
                    opts.delayMs = item.delayMs;
                    const auto res = inject_dll(p.pid, item.path, opts);
                    add_log(res.success ? LogSeverity::Success : LogSeverity::Error, res.summary);
                }
            }
            for (int i = 0; i < 5 && !st.stop_requested(); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        }
        watcherRunning.store(false);
        add_log(LogSeverity::Info, "Auto-Inject Watcher stopped.");
    });
}

void AppState::stop_watcher() {
    if (watcherThread.joinable()) {
        watcherThread.request_stop();
        watcherThread.join();
    }
    watcherRunning.store(false);
}

// ---------------- UI Views ----------------

namespace {

void draw_activity_bar(AppState& s, float height) {
    ImGui::PushStyleColor(ImGuiCol_ChildBg, VsCodePalette::BgActivityBar);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 8));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0, 4));
    ImGui::BeginChild("##ActivityBar", ImVec2(48.0f * s.dpiScale, height), false);

    struct NavItem { ActiveView view; const char* icon; const char* fallback; const char* tooltip; };
    const NavItem items[] = {
        { ActiveView::QuickInject,  icons::Lightning, "Q", "Quick Inject (Beginner Mode)" },
        { ActiveView::ProWorkspace, icons::Layers,    "P", "Pro Workspace (Queue, Modules, Watcher)" },
        { ActiveView::PeInspector,  icons::Search,    "I", "PE Inspector (Arch, Sections, Imports, Exports)" },
        { ActiveView::Profiles,     icons::Folder,    "F", "Saved Profiles & CLI Export" },
        { ActiveView::Settings,     icons::Settings,  "S", "Diagnostics & Settings" },
    };

    const float btnW = 48.0f * s.dpiScale;
    const float btnH = 44.0f * s.dpiScale;

    for (const auto& item : items) {
        const bool active = (s.activeView == item.view);
        const ImVec2 pos = ImGui::GetCursorScreenPos();
        ImDrawList* dl = ImGui::GetWindowDrawList();

        ImGui::PushID(static_cast<int>(item.view));
        if (ImGui::InvisibleButton("##nav", ImVec2(btnW, btnH))) {
            s.activeView = item.view;
        }
        const bool hovered = ImGui::IsItemHovered();
        if (active) {
            dl->AddRectFilled(pos, ImVec2(pos.x + 3.0f, pos.y + btnH),
                ImGui::ColorConvertFloat4ToU32(VsCodePalette::AccentBlueHover));
        } else if (hovered) {
            dl->AddRectFilled(pos, ImVec2(pos.x + btnW, pos.y + btnH),
                IM_COL32(255, 255, 255, 14));
        }

        if (s.fonts.hasFluentIcons) ImGui::PushFont(s.fonts.icons);
        const char* glyph = s.fonts.hasFluentIcons ? item.icon : item.fallback;
        const ImVec2 tsz = ImGui::CalcTextSize(glyph);
        const ImVec4 col = active ? VsCodePalette::TextBright
            : (hovered ? VsCodePalette::TextPrimary : VsCodePalette::TextMuted);
        dl->AddText(ImVec2(pos.x + (btnW - tsz.x) * 0.5f, pos.y + (btnH - tsz.y) * 0.5f),
            ImGui::ColorConvertFloat4ToU32(col), glyph);
        if (s.fonts.hasFluentIcons) ImGui::PopFont();

        if (hovered) ImGui::SetTooltip("%s", item.tooltip);
        ImGui::PopID();
    }

    // Bottom terminal toggle icon
    ImGui::SetCursorPosY(height - btnH - 8.0f);
    const ImVec2 tPos = ImGui::GetCursorScreenPos();
    if (ImGui::InvisibleButton("##termToggle", ImVec2(btnW, btnH))) {
        s.showBottomPanel = !s.showBottomPanel;
    }
    if (ImGui::IsItemHovered()) ImGui::SetTooltip("Toggle Output Panel (Ctrl+`)");
    if (s.fonts.hasFluentIcons) ImGui::PushFont(s.fonts.icons);
    const char* tg = s.fonts.hasFluentIcons ? icons::Terminal : ">_";
    const ImVec2 tgsz = ImGui::CalcTextSize(tg);
    ImGui::GetWindowDrawList()->AddText(
        ImVec2(tPos.x + (btnW - tgsz.x) * 0.5f, tPos.y + (btnH - tgsz.y) * 0.5f),
        ImGui::ColorConvertFloat4ToU32(s.showBottomPanel ? VsCodePalette::AccentCyan : VsCodePalette::TextMuted), tg);
    if (s.fonts.hasFluentIcons) ImGui::PopFont();

    ImGui::EndChild();
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor();
}

void draw_process_table(AppState& s, float height, bool compact) {
    ImGui::BeginChild("##ProcTableWrap", ImVec2(0, height), false);
    const int cols = compact ? 3 : 5;
    if (ImGui::BeginTable("##ProcTable", cols,
            ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable | ImGuiTableFlags_BordersInnerH)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Process", ImGuiTableColumnFlags_WidthStretch, 1.5f);
        ImGui::TableSetupColumn("PID", ImGuiTableColumnFlags_WidthFixed, 62.0f);
        ImGui::TableSetupColumn("Arch", ImGuiTableColumnFlags_WidthFixed, 48.0f);
        if (!compact) {
            ImGui::TableSetupColumn("Window Title", ImGuiTableColumnFlags_WidthStretch, 1.8f);
            ImGui::TableSetupColumn("Integrity", ImGuiTableColumnFlags_WidthFixed, 82.0f);
        }
        ImGui::TableHeadersRow();

        for (const auto& p : s.processes) {
            if (!process_passes_filter(p, s)) continue;
            ImGui::TableNextRow();
            const bool isSel = (p.pid == s.selectedPid);

            ImGui::TableSetColumnIndex(0);
            ImGui::PushID(static_cast<int>(p.pid));
            if (ImGui::Selectable(p.name.c_str(), isSel, ImGuiSelectableFlags_SpanAllColumns)) {
                s.select_process(p.pid);
            }
            ImGui::PopID();

            ImGui::TableSetColumnIndex(1);
            ImGui::Text("%lu", p.pid);

            ImGui::TableSetColumnIndex(2);
            draw_arch_badge(p.arch == Arch::X64, p.arch == Arch::X86, p.arch == Arch::Unknown);

            if (!compact) {
                ImGui::TableSetColumnIndex(3);
                ImGui::TextDisabled("%s", p.windowTitle.c_str());

                ImGui::TableSetColumnIndex(4);
                if (p.isProtected) {
                    draw_pill_badge("PPL", VsCodePalette::DangerRed);
                } else {
                    const auto lvl = integrity_to_string(p.integrity);
                    ImGui::TextUnformatted(lvl.data(), lvl.data() + lvl.size());
                }
            }
        }
        ImGui::EndTable();
    }
    ImGui::EndChild();
}

void draw_quick_inject_view(AppState& s) {
    ImGui::PushFont(s.fonts.uiHeading);
    ImGui::TextColored(VsCodePalette::TextBright, "Quick Inject");
    ImGui::PopFont();
    ImGui::SameLine();
    ImGui::TextDisabled("  Beginner-friendly 3-step DLL loader with automatic x86 / x64 verification");
    ImGui::Spacing();

    const float availW = ImGui::GetContentRegionAvail().x;
    const float availH = ImGui::GetContentRegionAvail().y;
    const float leftW = availW * 0.50f;
    const float rightW = availW - leftW - 10.0f;

    // ---- Card 1: Select Target Process ----
    ImGui::BeginChild("##Step1", ImVec2(leftW, availH), true);
    draw_section_header("STEP 1  |  SELECT TARGET PROCESS");
    ImGui::Spacing();

    ImGui::SetNextItemWidth(leftW - 220.0f);
    ImGui::InputTextWithHint("##QuickProcSearch", "Search process name, title, or PID...",
        s.processFilter, sizeof(s.processFilter));
    ImGui::SameLine();
    if (draw_primary_button("Pick Window", ImVec2(100, 0))) {
        s.picker.begin_pick(s.hwnd);
    }
    ImGui::SameLine();
    if (ImGui::Button("Refresh", ImVec2(80, 0))) {
        s.refresh_processes();
    }

    ImGui::Checkbox("Apps with windows", &s.filterUserAppsOnly);
    ImGui::SameLine();
    if (ImGui::RadioButton("All", s.filterArchMode == 0)) s.filterArchMode = 0;
    ImGui::SameLine();
    if (ImGui::RadioButton("x64", s.filterArchMode == 1)) s.filterArchMode = 1;
    ImGui::SameLine();
    if (ImGui::RadioButton("x86", s.filterArchMode == 2)) s.filterArchMode = 2;

    if (s.picker.active()) {
        ImGui::Spacing();
        ImGui::PushStyleColor(ImGuiCol_Text, VsCodePalette::AccentCyan);
        ImGui::TextWrapped("Crosshair active: %s", s.picker.hovered_label().c_str());
        ImGui::PopStyleColor();
    }

    ImGui::Spacing();
    draw_process_table(s, ImGui::GetContentRegionAvail().y, false);
    ImGui::EndChild();

    ImGui::SameLine();

    // ---- Right Column: Step 2 (DLLs) + Step 3 (Verify & Inject) ----
    ImGui::BeginGroup();

    const float step2H = availH * 0.50f;
    ImGui::BeginChild("##Step2", ImVec2(rightW, step2H), true);
    draw_section_header("STEP 2  |  CHOOSE DLL(S)");
    ImGui::Spacing();

    if (draw_primary_button("+ Browse DLL(s)...", ImVec2(150, 0))) {
        const auto files = open_file_dialog(s.hwnd, L"DLL Files (*.dll)\0*.dll\0All Files (*.*)\0*.*\0", true);
        for (const auto& f : files) s.add_dll_path(f);
    }
    ImGui::SameLine();
    if (ImGui::Button("Clear List") && !s.dllQueue.empty()) {
        s.dllQueue.clear();
        s.selectedDllIndex = -1;
    }
    ImGui::SameLine();
    ImGui::TextDisabled("  or drag & drop .dll files here");

    ImGui::Spacing();
    if (s.dllQueue.empty()) {
        ImGui::PushStyleColor(ImGuiCol_ChildBg, VsCodePalette::BgSideBar);
        ImGui::BeginChild("##DropPlaceholder", ImVec2(0, ImGui::GetContentRegionAvail().y), true);
        const char* hint = "Drop one or more .dll files onto QuickPrickInjector";
        const ImVec2 hsz = ImGui::CalcTextSize(hint);
        const ImVec2 av = ImGui::GetContentRegionAvail();
        ImGui::SetCursorPos(ImVec2((av.x - hsz.x) * 0.5f, (av.y - hsz.y) * 0.5f));
        ImGui::TextDisabled("%s", hint);
        ImGui::EndChild();
        ImGui::PopStyleColor();
    } else if (ImGui::BeginTable("##QuickDllTable", 5,
            ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerH)) {
        ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, 28.0f);
        ImGui::TableSetupColumn("DLL Name", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Arch", ImGuiTableColumnFlags_WidthFixed, 46.0f);
        ImGui::TableSetupColumn("Status", ImGuiTableColumnFlags_WidthFixed, 96.0f);
        ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, 68.0f);
        ImGui::TableHeadersRow();

        int removeIdx = -1;
        for (size_t i = 0; i < s.dllQueue.size(); ++i) {
            auto& item = s.dllQueue[i];
            ImGui::TableNextRow();
            ImGui::PushID(static_cast<int>(i));
            ImGui::TableSetColumnIndex(0);
            ImGui::Checkbox("##en", &item.enabled);
            ImGui::TableSetColumnIndex(1);
            ImGui::TextUnformatted(wide_to_utf8(item.path.filename().wstring()).c_str());
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", wide_to_utf8(item.path.wstring()).c_str());
            ImGui::TableSetColumnIndex(2);
            draw_arch_badge(item.cachedPe.arch == Arch::X64, item.cachedPe.arch == Arch::X86, item.cachedPe.arch == Arch::Unknown);
            ImGui::TableSetColumnIndex(3);
            draw_compat_badge_for_dll(s.selectedProcess ? &*s.selectedProcess : nullptr, item);
            ImGui::TableSetColumnIndex(4);
            if (ImGui::SmallButton("PE")) s.inspect_path(item.path);
            ImGui::SameLine();
            if (ImGui::SmallButton("X")) removeIdx = static_cast<int>(i);
            ImGui::PopID();
        }
        ImGui::EndTable();
        if (removeIdx >= 0) {
            s.dllQueue.erase(s.dllQueue.begin() + removeIdx);
        }
    }
    ImGui::EndChild();

    ImGui::Spacing();

    // ---- Card 3: Verify & Inject ----
    ImGui::BeginChild("##Step3", ImVec2(rightW, ImGui::GetContentRegionAvail().y), true);
    draw_section_header("STEP 3  |  COMPATIBILITY CHECK & INJECT");
    ImGui::Spacing();

    std::string blockReason;
    const bool ready = all_enabled_dlls_ready(s, blockReason);

    // Checklist items
    const bool hasProc = s.selectedProcess.has_value();
    ImGui::TextColored(hasProc ? VsCodePalette::SuccessGreenHov : VsCodePalette::TextMuted,
        hasProc ? "[PASS] Target: %s (PID %lu, %.*s)" : "[WAIT] Target process not selected",
        hasProc ? s.selectedProcess->name.c_str() : "",
        hasProc ? s.selectedProcess->pid : 0,
        hasProc ? static_cast<int>(arch_to_string(s.selectedProcess->arch).size()) : 0,
        hasProc ? arch_to_string(s.selectedProcess->arch).data() : "");

    const bool anyEnabled = std::ranges::any_of(s.dllQueue, [](const DllQueueItem& d) { return d.enabled; });
    ImGui::TextColored(anyEnabled ? VsCodePalette::SuccessGreenHov : VsCodePalette::TextMuted,
        anyEnabled ? "[PASS] DLL file(s) queued" : "[WAIT] Add a DLL file above");

    if (ready) {
        ImGui::TextColored(VsCodePalette::SuccessGreenHov, "[PASS] Architecture & permissions verified!");
        if (s.selectedProcess->arch == Arch::X86) {
            ImGui::TextColored(VsCodePalette::AccentCyan, "       Will use native 32-bit QuickPrickHelper32.exe");
        }
    } else if (hasProc && anyEnabled) {
        ImGui::TextColored(VsCodePalette::DangerRed, "[FAIL] %s", blockReason.c_str());
    }

    ImGui::Spacing();
    const char* methodNames[] = {
        "CreateRemoteThread (LoadLibraryW) - Recommended",
        "NtCreateThreadEx (LoadLibraryW) - Modern NTSTATUS",
        "QueueUserAPC - Alertable Thread",
        "SetWindowsHookEx - GUI Hook"
    };
    int mIdx = static_cast<int>(s.options.method);
    ImGui::SetNextItemWidth(rightW - 140.0f);
    if (ImGui::Combo("Method", &mIdx, methodNames, IM_ARRAYSIZE(methodNames))) {
        s.options.method = static_cast<InjectionMethod>(mIdx);
    }

    ImGui::Spacing();
    const bool busy = s.workerBusy.load();
    const char* btnLabel = busy ? "INJECTING..." : "INJECT NOW";
    if (draw_success_button(btnLabel, ImVec2(rightW - 24.0f, 44.0f * s.dpiScale), ready && !busy)) {
        s.trigger_inject_async();
    }

    if (!s.isElevated && s.selectedProcess && !s.selectedProcess->canOpenInject) {
        ImGui::Spacing();
        if (draw_primary_button("Relaunch as Administrator", ImVec2(rightW - 24.0f, 34.0f))) {
            if (relaunch_self_elevated()) {
                ::PostQuitMessage(0);
            }
        }
    }

    ImGui::EndChild();
    ImGui::EndGroup();
}

void draw_pro_workspace_view(AppState& s) {
    const float availW = ImGui::GetContentRegionAvail().x;
    const float availH = ImGui::GetContentRegionAvail().y;
    const float sideW = std::clamp(availW * 0.30f, 260.0f, 380.0f);

    // Left Sidebar: Process Explorer + Launch & Inject + Watcher
    ImGui::BeginChild("##ProSidebar", ImVec2(sideW, availH), true);
    draw_section_header("PROCESS EXPLORER");
    ImGui::SetNextItemWidth(sideW - 108.0f);
    ImGui::InputTextWithHint("##ProProcSearch", "Filter processes...", s.processFilter, sizeof(s.processFilter));
    ImGui::SameLine();
    if (ImGui::Button("Pick")) s.picker.begin_pick(s.hwnd);
    ImGui::SameLine();
    if (ImGui::Button("R")) s.refresh_processes();

    ImGui::Checkbox("Apps only", &s.filterUserAppsOnly);
    ImGui::SameLine();
    if (ImGui::RadioButton("All##p", s.filterArchMode == 0)) s.filterArchMode = 0;
    ImGui::SameLine();
    if (ImGui::RadioButton("x64##p", s.filterArchMode == 1)) s.filterArchMode = 1;
    ImGui::SameLine();
    if (ImGui::RadioButton("x86##p", s.filterArchMode == 2)) s.filterArchMode = 2;

    draw_process_table(s, availH - 220.0f, true);

    ImGui::Spacing();
    draw_section_header("AUTO-INJECT WATCHER");
    ImGui::SetNextItemWidth(sideW - 24.0f);
    ImGui::InputTextWithHint("##WatchTarget", "Target exe (e.g. game.exe)", s.watcherTargetName, sizeof(s.watcherTargetName));
    ImGui::SetNextItemWidth(110.0f);
    ImGui::InputInt("Delay ms", &s.watcherDelayMs);
    if (s.watcherDelayMs < 0) s.watcherDelayMs = 0;
    if (!s.watcherRunning.load()) {
        if (draw_primary_button("Start Watcher", ImVec2(sideW - 24.0f, 0))) s.start_watcher();
    } else {
        if (draw_danger_button("Stop Watcher", ImVec2(sideW - 24.0f, 0))) s.stop_watcher();
    }
    ImGui::EndChild();

    ImGui::SameLine();

    // Right Main Editor Area: Tabs
    ImGui::BeginChild("##ProMain", ImVec2(0, availH), true);
    if (ImGui::BeginTabBar("##ProTabs")) {
        if (ImGui::BeginTabItem("Injection Pipeline")) {
            if (draw_primary_button("+ Add DLL(s)")) {
                for (const auto& f : open_file_dialog(s.hwnd, L"DLL Files (*.dll)\0*.dll\0All Files (*.*)\0*.*\0", true)) {
                    s.add_dll_path(f);
                }
            }
            ImGui::SameLine();
            if (ImGui::Button("Copy CLI Command")) {
                const auto cmd = build_cli_command(
                    s.selectedProcess ? s.selectedProcess->name : "",
                    s.selectedPid,
                    s.launchExePath,
                    s.dllQueue,
                    s.options);
                copy_to_clipboard(cmd);
                s.show_toast("Copied QuickPrickCLI command!", VsCodePalette::AccentBlue);
            }
            ImGui::SameLine();
            std::string block;
            const bool canInj = all_enabled_dlls_ready(s, block);
            if (draw_success_button(s.workerBusy.load() ? "Working..." : "Inject Queue", ImVec2(130, 0), canInj && !s.workerBusy.load())) {
                s.trigger_inject_async();
            }

            ImGui::Spacing();
            if (ImGui::BeginTable("##ProDllTable", 6,
                    ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable | ImGuiTableFlags_BordersInnerH)) {
                ImGui::TableSetupColumn("On", ImGuiTableColumnFlags_WidthFixed, 34.0f);
                ImGui::TableSetupColumn("DLL", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Arch", ImGuiTableColumnFlags_WidthFixed, 48.0f);
                ImGui::TableSetupColumn("Match", ImGuiTableColumnFlags_WidthFixed, 96.0f);
                ImGui::TableSetupColumn("Export", ImGuiTableColumnFlags_WidthFixed, 130.0f);
                ImGui::TableSetupColumn("Actions", ImGuiTableColumnFlags_WidthFixed, 110.0f);
                ImGui::TableHeadersRow();

                int moveUp = -1, moveDown = -1, removeIdx = -1;
                for (size_t i = 0; i < s.dllQueue.size(); ++i) {
                    auto& item = s.dllQueue[i];
                    ImGui::TableNextRow();
                    ImGui::PushID(static_cast<int>(i));
                    ImGui::TableSetColumnIndex(0);
                    ImGui::Checkbox("##en", &item.enabled);
                    ImGui::TableSetColumnIndex(1);
                    ImGui::TextUnformatted(wide_to_utf8(item.path.filename().wstring()).c_str());
                    ImGui::TableSetColumnIndex(2);
                    draw_arch_badge(item.cachedPe.arch == Arch::X64, item.cachedPe.arch == Arch::X86, item.cachedPe.arch == Arch::Unknown);
                    ImGui::TableSetColumnIndex(3);
                    draw_compat_badge_for_dll(s.selectedProcess ? &*s.selectedProcess : nullptr, item);
                    ImGui::TableSetColumnIndex(4);
                    const char* expPreview = item.customExportName.empty() ? "(none)" : item.customExportName.c_str();
                    ImGui::SetNextItemWidth(-FLT_MIN);
                    if (ImGui::BeginCombo("##exp", expPreview)) {
                        if (ImGui::Selectable("(none)", item.customExportName.empty())) item.customExportName.clear();
                        for (const auto& e : item.cachedPe.exports) {
                            if (ImGui::Selectable(e.name.c_str(), item.customExportName == e.name)) {
                                item.customExportName = e.name;
                            }
                        }
                        ImGui::EndCombo();
                    }
                    ImGui::TableSetColumnIndex(5);
                    if (ImGui::SmallButton("^") && i > 0) moveUp = static_cast<int>(i);
                    ImGui::SameLine();
                    if (ImGui::SmallButton("v") && i + 1 < s.dllQueue.size()) moveDown = static_cast<int>(i);
                    ImGui::SameLine();
                    if (ImGui::SmallButton("PE")) s.inspect_path(item.path);
                    ImGui::SameLine();
                    if (ImGui::SmallButton("X")) removeIdx = static_cast<int>(i);
                    ImGui::PopID();
                }
                ImGui::EndTable();

                if (moveUp > 0) std::swap(s.dllQueue[moveUp], s.dllQueue[moveUp - 1]);
                if (moveDown >= 0) std::swap(s.dllQueue[moveDown], s.dllQueue[moveDown + 1]);
                if (removeIdx >= 0) s.dllQueue.erase(s.dllQueue.begin() + removeIdx);
            }

            ImGui::Spacing();
            draw_section_header("METHOD & TIMING");
            const char* methodNames[] = {
                "CreateRemoteThread (LoadLibraryW)",
                "NtCreateThreadEx (LoadLibraryW)",
                "QueueUserAPC (Alertable Thread)",
                "SetWindowsHookEx (GUI Hook)"
            };
            int mIdx = static_cast<int>(s.options.method);
            if (ImGui::Combo("Method##pro", &mIdx, methodNames, IM_ARRAYSIZE(methodNames))) {
                s.options.method = static_cast<InjectionMethod>(mIdx);
            }
            const auto desc = method_description(s.options.method);
            ImGui::TextDisabled("%.*s", static_cast<int>(desc.size()), desc.data());

            int delayMs = static_cast<int>(s.options.delayMs);
            int timeoutMs = static_cast<int>(s.options.timeoutMs);
            if (ImGui::InputInt("Default Delay (ms)", &delayMs)) s.options.delayMs = static_cast<uint32_t>((std::max)(0, delayMs));
            if (ImGui::InputInt("Timeout (ms)", &timeoutMs)) s.options.timeoutMs = static_cast<uint32_t>((std::max)(500, timeoutMs));
            ImGui::InputTextWithHint("Global Post-Load Export", "Optional exported function name", s.customExportBuf, sizeof(s.customExportBuf));

            ImGui::Spacing();
            draw_section_header("LAUNCH & INJECT (CREATE_SUSPENDED)");
            ImGui::InputTextWithHint("Executable (.exe)", "Path to executable...", s.launchExePath, sizeof(s.launchExePath));
            ImGui::SameLine();
            if (ImGui::Button("Browse##exe")) {
                auto files = open_file_dialog(s.hwnd, L"Executables (*.exe)\0*.exe\0", false);
                if (!files.empty()) {
                    const auto u8 = wide_to_utf8(files[0].wstring());
                    strncpy_s(s.launchExePath, u8.c_str(), _TRUNCATE);
                }
            }
            ImGui::InputTextWithHint("Arguments", "Optional CLI arguments...", s.launchArgs, sizeof(s.launchArgs));
            if (draw_primary_button("Launch & Inject", ImVec2(160, 0), s.launchExePath[0] != '\0' && !s.workerBusy.load())) {
                s.trigger_launch_inject_async();
            }
            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("Loaded Modules")) {
            if (ImGui::Button("Refresh Modules")) s.refresh_modules();
            ImGui::SameLine();
            ImGui::SetNextItemWidth(240.0f);
            ImGui::InputTextWithHint("##ModFilter", "Filter modules...", s.moduleFilter, sizeof(s.moduleFilter));
            ImGui::SameLine();
            ImGui::TextDisabled("(%zu loaded)", s.selectedModules.size());

            if (ImGui::BeginTable("##ModTable", 4,
                    ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable | ImGuiTableFlags_BordersInnerH)) {
                ImGui::TableSetupScrollFreeze(0, 1);
                ImGui::TableSetupColumn("Module", ImGuiTableColumnFlags_WidthFixed, 190.0f);
                ImGui::TableSetupColumn("Base", ImGuiTableColumnFlags_WidthFixed, 130.0f);
                ImGui::TableSetupColumn("Size", ImGuiTableColumnFlags_WidthFixed, 84.0f);
                ImGui::TableSetupColumn("Action / Path", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableHeadersRow();

                for (size_t i = 0; i < s.selectedModules.size(); ++i) {
                    const auto& m = s.selectedModules[i];
                    if (s.moduleFilter[0] != '\0' &&
                        !icontains_ascii(m.name, s.moduleFilter) &&
                        !icontains_ascii(m.fullPath, s.moduleFilter)) {
                        continue;
                    }
                    ImGui::TableNextRow();
                    ImGui::PushID(static_cast<int>(i));
                    ImGui::TableSetColumnIndex(0);
                    ImGui::TextUnformatted(m.name.c_str());
                    ImGui::TableSetColumnIndex(1);
                    ImGui::PushFont(s.fonts.mono);
                    ImGui::TextUnformatted(format_hex(m.baseAddress, s.selectedProcess && s.selectedProcess->arch == Arch::X86 ? 8 : 16).c_str());
                    ImGui::PopFont();
                    ImGui::TableSetColumnIndex(2);
                    ImGui::TextUnformatted(format_bytes(m.size).c_str());
                    ImGui::TableSetColumnIndex(3);
                    if (ImGui::SmallButton("Eject")) {
                        s.trigger_eject_async(m.baseAddress, m.name);
                    }
                    ImGui::SameLine();
                    ImGui::TextDisabled("%s", m.fullPath.c_str());
                    ImGui::PopID();
                }
                ImGui::EndTable();
            }
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
    ImGui::EndChild();
}

void draw_pe_inspector_view(AppState& s) {
    ImGui::PushFont(s.fonts.uiHeading);
    ImGui::TextColored(VsCodePalette::TextBright, "PE Inspector");
    ImGui::PopFont();
    ImGui::SameLine();
    if (draw_primary_button("Open DLL / EXE...")) {
        auto files = open_file_dialog(s.hwnd, L"PE Files (*.dll;*.exe;*.asi)\0*.dll;*.exe;*.asi\0All Files (*.*)\0*.*\0", false);
        if (!files.empty()) s.inspect_path(files[0]);
    }
    ImGui::Spacing();

    if (!s.inspectedPe) {
        ImGui::TextDisabled("Select a DLL from Quick Inject or click 'Open DLL / EXE...' to inspect its architecture, sections, imports, and exports.");
        return;
    }
    const auto& pe = *s.inspectedPe;
    if (!pe.valid) {
        ImGui::TextColored(VsCodePalette::DangerRed, "Invalid PE: %s", pe.errorMessage.c_str());
        return;
    }

    ImGui::BeginChild("##PeSummary", ImVec2(0, 108), true);
    ImGui::TextColored(VsCodePalette::TextBright, "%s", wide_to_utf8(pe.filePath.filename().wstring()).c_str());
    ImGui::SameLine();
    draw_arch_badge(pe.arch == Arch::X64, pe.arch == Arch::X86, pe.arch == Arch::Unknown);
    ImGui::SameLine();
    draw_pill_badge(pe.isDll ? "DLL" : "EXE", pe.isDll ? VsCodePalette::SuccessGreen : VsCodePalette::AccentBlue);
    if (pe.isDotNetAssembly) { ImGui::SameLine(); draw_pill_badge(".NET", VsCodePalette::PurpleX86); }
    if (pe.hasTlsCallbacks)  { ImGui::SameLine(); draw_pill_badge("TLS", VsCodePalette::WarningAmber, ImVec4(0, 0, 0, 1)); }
    if (pe.hasAuthenticodeSignature) { ImGui::SameLine(); draw_pill_badge("SIGNED", VsCodePalette::SuccessGreen); }
    if (pe.aslrEnabled) { ImGui::SameLine(); draw_pill_badge("ASLR", VsCodePalette::BgElevated); }
    if (pe.depEnabled)  { ImGui::SameLine(); draw_pill_badge("DEP", VsCodePalette::BgElevated); }
    if (pe.cfgEnabled)  { ImGui::SameLine(); draw_pill_badge("CFG", VsCodePalette::BgElevated); }

    ImGui::Spacing();
    ImGui::PushFont(s.fonts.mono);
    ImGui::Text("Format: %s   Subsystem: %.*s   Size: %s   ImageSize: %s",
        pe.isPe32Plus ? "PE32+ (64-bit)" : "PE32 (32-bit)",
        static_cast<int>(pe_subsystem_to_string(pe.subsystem).size()), pe_subsystem_to_string(pe.subsystem).data(),
        format_bytes(pe.fileSize).c_str(), format_bytes(pe.sizeOfImage).c_str());
    ImGui::Text("ImageBase: %s   EntryPoint RVA: %s   Sections: %zu   Imports: %zu mod   Exports: %zu",
        format_hex(pe.imageBase).c_str(), format_hex(pe.entryPointRva).c_str(),
        pe.sections.size(), pe.imports.size(), pe.exports.size());
    ImGui::PopFont();
    ImGui::EndChild();

    ImGui::Spacing();
    if (ImGui::BeginTabBar("##PeTabs")) {
        if (ImGui::BeginTabItem("Sections")) {
            if (ImGui::BeginTable("##SecTbl", 6, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerH)) {
                ImGui::TableSetupColumn("Name");
                ImGui::TableSetupColumn("VA");
                ImGui::TableSetupColumn("VirtualSize");
                ImGui::TableSetupColumn("RawSize");
                ImGui::TableSetupColumn("Flags");
                ImGui::TableSetupColumn("Entropy");
                ImGui::TableHeadersRow();
                for (const auto& sec : pe.sections) {
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0); ImGui::TextUnformatted(sec.name.c_str());
                    ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(format_hex(sec.virtualAddress).c_str());
                    ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(format_bytes(sec.virtualSize).c_str());
                    ImGui::TableSetColumnIndex(3); ImGui::TextUnformatted(format_bytes(sec.rawDataSize).c_str());
                    ImGui::TableSetColumnIndex(4);
                    ImGui::Text("%c%c%c", sec.readable() ? 'R' : '-', sec.writable() ? 'W' : '-', sec.executable() ? 'X' : '-');
                    ImGui::TableSetColumnIndex(5);
                    ImGui::ProgressBar(static_cast<float>(sec.entropy / 8.0), ImVec2(120, 14),
                        std::format("{:.2f}", sec.entropy).c_str());
                }
                ImGui::EndTable();
            }
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Imports")) {
            ImGui::BeginChild("##ImpTree", ImVec2(0, 0), false);
            for (const auto& mod : pe.imports) {
                const std::string header = std::format("{} ({} imports)", mod.moduleName, mod.functions.size());
                if (ImGui::TreeNode(header.c_str())) {
                    ImGui::PushFont(s.fonts.mono);
                    for (const auto& fn : mod.functions) {
                        if (fn.byOrdinal) ImGui::Text("Ordinal #%u", fn.ordinal);
                        else ImGui::TextUnformatted(fn.name.c_str());
                    }
                    ImGui::PopFont();
                    ImGui::TreePop();
                }
            }
            ImGui::EndChild();
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Exports")) {
            ImGui::InputTextWithHint("##ExpFilter", "Search exports...", s.inspectorFilter, sizeof(s.inspectorFilter));
            if (ImGui::BeginTable("##ExpTbl", 3, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerH)) {
                ImGui::TableSetupColumn("Ordinal", ImGuiTableColumnFlags_WidthFixed, 70.0f);
                ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("RVA / Forwarder", ImGuiTableColumnFlags_WidthFixed, 220.0f);
                ImGui::TableHeadersRow();
                for (const auto& e : pe.exports) {
                    if (s.inspectorFilter[0] != '\0' && !icontains_ascii(e.name, s.inspectorFilter)) continue;
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0); ImGui::Text("%u", e.ordinal);
                    ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(e.name.c_str());
                    ImGui::TableSetColumnIndex(2);
                    if (e.forwarded) ImGui::Text("-> %s", e.forwarderName.c_str());
                    else ImGui::TextUnformatted(format_hex(e.rva).c_str());
                }
                ImGui::EndTable();
            }
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
}

void draw_profiles_view(AppState& s) {
    ImGui::PushFont(s.fonts.uiHeading);
    ImGui::TextColored(VsCodePalette::TextBright, "Profiles");
    ImGui::PopFont();
    ImGui::Spacing();

    ImGui::SetNextItemWidth(280.0f);
    ImGui::InputText("Profile Name", s.profileNameBuf, sizeof(s.profileNameBuf));
    ImGui::SameLine();
    if (draw_primary_button("Save Current State")) {
        InjectionProfile p;
        p.name = s.profileNameBuf;
        p.targetProcessName = s.selectedProcess ? s.selectedProcess->name : "";
        p.launchExePath = s.launchExePath;
        p.launchArgs = s.launchArgs;
        p.launchWorkingDir = s.launchWorkDir;
        p.options = s.options;
        p.dlls = s.dllQueue;
        std::string err;
        std::filesystem::path savedPath;
        if (save_profile(p, &savedPath, &err)) {
            s.refresh_profiles();
            s.show_toast("Profile saved!", VsCodePalette::SuccessGreen);
            s.add_log(LogSeverity::Success, std::format("Saved profile to {}", wide_to_utf8(savedPath.wstring())));
        } else {
            s.show_toast("Failed to save profile", VsCodePalette::DangerRed);
        }
    }
    ImGui::SameLine();
    if (ImGui::Button("Refresh")) s.refresh_profiles();

    ImGui::Spacing();
    if (ImGui::BeginTable("##ProfTbl", 4, ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH)) {
        ImGui::TableSetupColumn("Name");
        ImGui::TableSetupColumn("Target");
        ImGui::TableSetupColumn("DLLs");
        ImGui::TableSetupColumn("Actions", ImGuiTableColumnFlags_WidthFixed, 170.0f);
        ImGui::TableHeadersRow();

        for (size_t i = 0; i < s.profiles.size(); ++i) {
            const auto& [path, p] = s.profiles[i];
            ImGui::TableNextRow();
            ImGui::PushID(static_cast<int>(i));
            ImGui::TableSetColumnIndex(0); ImGui::TextUnformatted(p.name.c_str());
            ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(!p.launchExePath.empty() ? p.launchExePath.c_str() : p.targetProcessName.c_str());
            ImGui::TableSetColumnIndex(2); ImGui::Text("%zu", p.dlls.size());
            ImGui::TableSetColumnIndex(3);
            if (ImGui::SmallButton("Load")) {
                s.dllQueue = p.dlls;
                s.options = p.options;
                strncpy_s(s.launchExePath, p.launchExePath.c_str(), _TRUNCATE);
                strncpy_s(s.launchArgs, p.launchArgs.c_str(), _TRUNCATE);
                strncpy_s(s.profileNameBuf, p.name.c_str(), _TRUNCATE);
                s.activeView = ActiveView::ProWorkspace;
                s.show_toast(std::format("Loaded '{}'", p.name), VsCodePalette::AccentBlue);
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("Delete")) {
                delete_profile(path);
                s.refresh_profiles();
                ImGui::PopID();
                break;
            }
            ImGui::PopID();
        }
        ImGui::EndTable();
    }
}

void draw_settings_view(AppState& s) {
    ImGui::PushFont(s.fonts.uiHeading);
    ImGui::TextColored(VsCodePalette::TextBright, "Settings & Diagnostics");
    ImGui::PopFont();
    ImGui::Spacing();

    ImGui::BeginChild("##DiagCard", ImVec2(0, 210), true);
    draw_section_header("ENVIRONMENT DIAGNOSTICS");
    ImGui::Spacing();
    ImGui::Text("Host Build:        C++23/26 (/std:c++latest, MSVC AVX2 + LTCG) | x64");
    ImGui::Text("Elevation:         %s", s.isElevated ? "Administrator (Elevated)" : "Standard User");
    ImGui::Text("SeDebugPrivilege:  %s", s.seDebugEnabled ? "Enabled" : "Not Enabled");
    if (!s.seDebugEnabled && !s.seDebugError.empty()) {
        ImGui::TextDisabled("                   (%s)", s.seDebugError.c_str());
    }
    ImGui::Text("Helper32 (x86):    %s", s.helper32Available ? "Available (x86 <-> x86 ready)" : "MISSING");
    ImGui::Text("Fonts Loaded:      Fluent Icons = %s", s.fonts.hasFluentIcons ? "Yes" : "Fallback ASCII");
    ImGui::Spacing();
    if (!s.isElevated) {
        if (draw_primary_button("Relaunch as Administrator")) {
            if (relaunch_self_elevated()) ::PostQuitMessage(0);
        }
    } else if (!s.seDebugEnabled) {
        if (draw_primary_button("Enable SeDebugPrivilege")) {
            s.seDebugEnabled = enable_debug_privilege(&s.seDebugError);
        }
    }
    ImGui::EndChild();
}

void draw_bottom_panel(AppState& s, float width, float height) {
    ImGui::PushStyleColor(ImGuiCol_ChildBg, VsCodePalette::BgTerminal);
    ImGui::BeginChild("##BottomPanel", ImVec2(width, height), true);

    if (ImGui::BeginTabBar("##BottomTabs")) {
        if (ImGui::BeginTabItem("OUTPUT")) {
            ImGui::SameLine(width - 330.0f);
            ImGui::SetNextItemWidth(160.0f);
            ImGui::InputTextWithHint("##LogFilter", "Filter logs...", s.logFilter, sizeof(s.logFilter));
            ImGui::SameLine();
            if (ImGui::SmallButton("Copy")) {
                std::string all;
                std::lock_guard lock(s.logMutex);
                for (const auto& l : s.logs) {
                    all += std::format("[{}] [{}] {}\n", l.timestamp, severity_tag(l.severity), l.message);
                }
                copy_to_clipboard(all);
                s.show_toast("Copied output log", VsCodePalette::AccentBlue);
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("Clear")) {
                std::lock_guard lock(s.logMutex);
                s.logs.clear();
            }

            ImGui::BeginChild("##LogScroll", ImVec2(0, 0), false);
            ImGui::PushFont(s.fonts.mono);
            {
                std::lock_guard lock(s.logMutex);
                for (const auto& l : s.logs) {
                    if (s.logFilter[0] != '\0' && !icontains_ascii(l.message, s.logFilter)) continue;
                    ImGui::TextColored(VsCodePalette::TextMuted, "[%s]", l.timestamp.c_str());
                    ImGui::SameLine();
                    ImGui::TextColored(severity_color(l.severity), "[%s] %s", severity_tag(l.severity), l.message.c_str());
                }
            }
            if (s.scrollLogToBottom) {
                ImGui::SetScrollHereY(1.0f);
                s.scrollLogToBottom = false;
            }
            ImGui::PopFont();
            ImGui::EndChild();
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
    ImGui::EndChild();
    ImGui::PopStyleColor();
}

void draw_status_bar(AppState& s, float width) {
    ImGui::PushStyleColor(ImGuiCol_ChildBg, VsCodePalette::AccentBlue);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(10, 3));
    ImGui::BeginChild("##StatusBar", ImVec2(width, 24.0f * s.dpiScale), false);

    ImGui::TextColored(ImVec4(1, 1, 1, 1), "%s", s.isElevated ? "ADMIN" : "STANDARD");
    ImGui::SameLine();
    ImGui::TextColored(ImVec4(1, 1, 1, 0.7f), "|");
    ImGui::SameLine();
    ImGui::TextColored(ImVec4(1, 1, 1, 1), "Helper32: %s", s.helper32Available ? "x64+x86 Ready" : "Missing");
    ImGui::SameLine();
    ImGui::TextColored(ImVec4(1, 1, 1, 0.7f), "|");
    ImGui::SameLine();
    if (s.selectedProcess) {
        ImGui::TextColored(ImVec4(1, 1, 1, 1), "Target: %s [PID %lu] [%.*s]",
            s.selectedProcess->name.c_str(), s.selectedProcess->pid,
            static_cast<int>(arch_to_string(s.selectedProcess->arch).size()),
            arch_to_string(s.selectedProcess->arch).data());
    } else {
        ImGui::TextColored(ImVec4(1, 1, 1, 0.9f), "Target: None selected");
    }

    const char* modeStr = s.activeView == ActiveView::QuickInject ? "Quick Mode" : "Pro Mode";
    const float modeW = ImGui::CalcTextSize(modeStr).x + 28.0f;
    ImGui::SameLine(width - modeW);
    if (ImGui::SmallButton(modeStr)) {
        s.activeView = (s.activeView == ActiveView::QuickInject)
            ? ActiveView::ProWorkspace : ActiveView::QuickInject;
    }

    ImGui::EndChild();
    ImGui::PopStyleVar();
    ImGui::PopStyleColor();
}

void draw_command_palette(AppState& s) {
    if (!s.showCommandPalette) return;
    const ImGuiIO& io = ImGui::GetIO();
    ImGui::SetNextWindowPos(ImVec2(io.DisplaySize.x * 0.5f, 90.0f), ImGuiCond_Always, ImVec2(0.5f, 0.0f));
    ImGui::SetNextWindowSize(ImVec2(520.0f, 300.0f));
    if (ImGui::Begin("Command Palette", &s.showCommandPalette,
            ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove)) {
        ImGui::SetKeyboardFocusHere();
        ImGui::InputTextWithHint("##CmdInput", "Type a command... (Esc to close)", s.commandFilter, sizeof(s.commandFilter));
        ImGui::Separator();

        struct Cmd { const char* name; std::function<void()> run; };
        const std::vector<Cmd> cmds = {
            { "View: Quick Inject (Beginner Mode)", [&] { s.activeView = ActiveView::QuickInject; } },
            { "View: Pro Workspace",                [&] { s.activeView = ActiveView::ProWorkspace; } },
            { "View: PE Inspector",                 [&] { s.activeView = ActiveView::PeInspector; } },
            { "View: Profiles",                     [&] { s.activeView = ActiveView::Profiles; } },
            { "View: Settings & Diagnostics",       [&] { s.activeView = ActiveView::Settings; } },
            { "Action: Refresh Processes",          [&] { s.refresh_processes(); } },
            { "Action: Pick Target Window",         [&] { s.picker.begin_pick(s.hwnd); } },
            { "Action: Toggle Output Terminal",     [&] { s.showBottomPanel = !s.showBottomPanel; } },
            { "Action: Relaunch as Administrator",  [&] { if (relaunch_self_elevated()) ::PostQuitMessage(0); } },
        };
        for (const auto& c : cmds) {
            if (s.commandFilter[0] != '\0' && !icontains_ascii(c.name, s.commandFilter)) continue;
            if (ImGui::Selectable(c.name)) {
                c.run();
                s.showCommandPalette = false;
                s.commandFilter[0] = '\0';
            }
        }
        if (ImGui::IsKeyPressed(ImGuiKey_Escape)) s.showCommandPalette = false;
        ImGui::End();
    }
}

} // namespace

// ---------------- Entry points ----------------

void initialize_app_state(AppState& state, HWND hwnd, float dpiScale) {
    state.hwnd = hwnd;
    state.dpiScale = dpiScale;
    state.isElevated = is_current_process_elevated();
    state.seDebugEnabled = enable_debug_privilege(&state.seDebugError);
    state.helper32Available = is_helper32_available();
    state.refresh_processes();
    state.refresh_profiles();
    state.add_log(LogSeverity::Info, std::format(
        "QuickPrickInjector v1.0.0 ready (x64 host | Helper32: {} | Elevated: {} | SeDebug: {})",
        state.helper32Available ? "OK" : "MISSING",
        state.isElevated ? "Yes" : "No",
        state.seDebugEnabled ? "Yes" : "No"));
}

void shutdown_app_state(AppState& state) {
    state.stop_watcher();
    if (state.workerThread.joinable()) {
        state.workerThread.request_stop();
        state.workerThread.join();
    }
}

void handle_dropped_files(AppState& state, const std::vector<std::filesystem::path>& paths) {
    for (const auto& p : paths) {
        const auto ext = to_lower_ascii(wide_to_utf8(p.extension().wstring()));
        if (ext == ".exe") {
            const auto u8 = wide_to_utf8(p.wstring());
            strncpy_s(state.launchExePath, u8.c_str(), _TRUNCATE);
            state.inspect_path(p);
        } else {
            state.add_dll_path(p);
        }
    }
}

void render_main_ui(AppState& s) {
    // Handle live window picker completion.
    if (auto pickedPid = s.picker.update()) {
        s.refresh_processes();
        s.select_process(*pickedPid);
        s.show_toast("Selected window process!", VsCodePalette::SuccessGreen);
    }

    // Global shortcuts
    const ImGuiIO& io = ImGui::GetIO();
    if (io.KeyCtrl && io.KeyShift && ImGui::IsKeyPressed(ImGuiKey_P)) {
        s.showCommandPalette = !s.showCommandPalette;
    }
    if (io.KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_GraveAccent)) {
        s.showBottomPanel = !s.showBottomPanel;
    }

    const ImGuiViewport* vp = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(vp->Pos);
    ImGui::SetNextWindowSize(vp->Size);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0, 0));

    ImGui::Begin("##Root", nullptr,
        ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove |
        ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoBringToFrontOnFocus |
        ImGuiWindowFlags_NoSavedSettings);
    ImGui::PopStyleVar(2);

    const float statusH = 24.0f * s.dpiScale;
    const float bodyH = vp->Size.y - statusH;
    const float actW = 48.0f * s.dpiScale;
    const float mainW = vp->Size.x - actW;
    const float panelH = s.showBottomPanel ? std::clamp(s.bottomPanelHeight, 100.0f, bodyH * 0.5f) : 0.0f;
    const float contentH = bodyH - panelH;

    draw_activity_bar(s, bodyH);
    ImGui::SameLine(0, 0);

    ImGui::BeginGroup();
    ImGui::PushStyleColor(ImGuiCol_ChildBg, VsCodePalette::BgEditor);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(14, 12));
    ImGui::BeginChild("##MainContent", ImVec2(mainW, contentH), false);

    switch (s.activeView) {
    case ActiveView::QuickInject:  draw_quick_inject_view(s); break;
    case ActiveView::ProWorkspace: draw_pro_workspace_view(s); break;
    case ActiveView::PeInspector:  draw_pe_inspector_view(s); break;
    case ActiveView::Profiles:     draw_profiles_view(s); break;
    case ActiveView::Settings:     draw_settings_view(s); break;
    }

    ImGui::EndChild();
    ImGui::PopStyleVar();
    ImGui::PopStyleColor();

    if (s.showBottomPanel) {
        draw_bottom_panel(s, mainW, panelH);
    }
    ImGui::EndGroup();

    draw_status_bar(s, vp->Size.x);
    ImGui::End();

    draw_command_palette(s);

    // Toast notification overlay
    if (!s.toastText.empty() && ImGui::GetTime() < s.toastExpireTime) {
        ImGui::SetNextWindowPos(ImVec2(vp->Size.x - 20.0f, vp->Size.y - statusH - 16.0f), ImGuiCond_Always, ImVec2(1.0f, 1.0f));
        ImGui::PushStyleColor(ImGuiCol_WindowBg, s.toastColor);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 6.0f);
        ImGui::Begin("##Toast", nullptr, ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoFocusOnAppearing);
        ImGui::TextColored(ImVec4(1, 1, 1, 1), "%s", s.toastText.c_str());
        ImGui::End();
        ImGui::PopStyleVar();
        ImGui::PopStyleColor();
    }
}

} // namespace qpi::gui
