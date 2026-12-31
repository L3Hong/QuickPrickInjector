#pragma once

#include "core/types.hpp"
#include "gui/theme_vscode.hpp"
#include "gui/window_picker.hpp"

#include <Windows.h>
#include <atomic>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace qpi::gui {

enum class ActiveView : int {
    QuickInject = 0,
    ProWorkspace,
    PeInspector,
    Profiles,
    Settings
};

struct UiLogEntry {
    LogSeverity severity = LogSeverity::Info;
    std::string timestamp;
    std::string message;
};

struct AppState {
    HWND hwnd = nullptr;
    float dpiScale = 1.0f;
    FontSet fonts;

    ActiveView activeView = ActiveView::QuickInject;
    bool showBottomPanel = true;
    float bottomPanelHeight = 190.0f;
    bool showCommandPalette = false;
    char commandFilter[128]{};

    // Environment status
    bool isElevated = false;
    bool seDebugEnabled = false;
    bool helper32Available = false;
    std::string seDebugError;

    // Process explorer state
    std::vector<ProcessInfo> processes;
    char processFilter[128]{};
    bool filterUserAppsOnly = true;
    int filterArchMode = 0; // 0=All, 1=x64, 2=x86
    DWORD selectedPid = 0;
    std::optional<ProcessInfo> selectedProcess;
    std::vector<ModuleInfo> selectedModules;
    char moduleFilter[128]{};

    // DLL queue
    std::vector<DllQueueItem> dllQueue;
    int selectedDllIndex = -1;

    // Injection options
    InjectionOptions options;
    char customExportBuf[128]{};

    // Launch & inject
    char launchExePath[512]{};
    char launchArgs[256]{};
    char launchWorkDir[512]{};

    // Auto-inject watcher
    std::atomic<bool> watcherRunning{ false };
    char watcherTargetName[128]{};
    int watcherDelayMs = 250;
    std::jthread watcherThread;

    // PE Inspector
    std::optional<PeInfo> inspectedPe;
    char inspectorFilter[128]{};

    // Profiles
    std::vector<std::pair<std::filesystem::path, InjectionProfile>> profiles;
    char profileNameBuf[128] = "Default Profile";

    // Output log (thread-safe append)
    std::mutex logMutex;
    std::vector<UiLogEntry> logs;
    int logSeverityFilter = -1; // -1=All
    char logFilter[128]{};
    bool scrollLogToBottom = false;

    // Worker thread for non-blocking injection/ejection
    std::atomic<bool> workerBusy{ false };
    std::jthread workerThread;

    // Live crosshair window picker
    WindowPicker picker;

    // Toast notification
    std::string toastText;
    ImVec4 toastColor = VsCodePalette::SuccessGreen;
    double toastExpireTime = 0.0;

    // Helpers
    void add_log(LogSeverity sev, std::string msg);
    void show_toast(std::string text, const ImVec4& color, double seconds = 3.5);
    void refresh_processes();
    void refresh_modules();
    void refresh_profiles();
    void add_dll_path(const std::filesystem::path& path);
    void select_process(DWORD pid);
    void inspect_path(const std::filesystem::path& path);
    void trigger_inject_async();
    void trigger_launch_inject_async();
    void trigger_eject_async(uint64_t base, std::string name);
    void start_watcher();
    void stop_watcher();
};

} // namespace qpi::gui
