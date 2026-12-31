#include "core/cross_arch_bridge.hpp"
#include "core/error_utils.hpp"
#include "core/injector_engine.hpp"
#include "core/pe_inspector.hpp"
#include "core/privilege.hpp"
#include "core/process_manager.hpp"
#include "core/raii.hpp"

#include <Windows.h>
#include <filesystem>
#include <format>
#include <print>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool cond, std::string_view name, std::string_view detail = {}) {
    if (cond) {
        ++g_passed;
        std::println("  [PASS] {}", name);
    } else {
        ++g_failed;
        if (detail.empty()) std::println(stderr, "  [FAIL] {}", name);
        else std::println(stderr, "  [FAIL] {} - {}", name, detail);
    }
}

std::filesystem::path exe_dir() {
    std::wstring buf(MAX_PATH, L'\0');
    const DWORD len = ::GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    buf.resize(len);
    return std::filesystem::path(buf).parent_path();
}

struct ScopedTarget {
    DWORD pid = 0;
    qpi::UniqueHandle hProc;
    qpi::UniqueHandle hLoadEvent;
    qpi::UniqueHandle hExportEvent;
    qpi::UniqueHandle hStopEvent;

    explicit ScopedTarget(const std::filesystem::path& exePath) {
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        std::wstring cmd = L"\"" + exePath.wstring() + L"\"";
        if (::CreateProcessW(exePath.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                CREATE_NO_WINDOW, nullptr, exePath.parent_path().c_str(), &si, &pi)) {
            pid = pi.dwProcessId;
            hProc.reset(pi.hProcess);
            ::CloseHandle(pi.hThread);

            hLoadEvent.reset(::CreateEventW(nullptr, TRUE, FALSE,
                std::format(L"Local\\QpiTestEvent_{}", pid).c_str()));
            hExportEvent.reset(::CreateEventW(nullptr, TRUE, FALSE,
                std::format(L"Local\\QpiTestExportEvent_{}", pid).c_str()));
            hStopEvent.reset(::CreateEventW(nullptr, TRUE, FALSE,
                std::format(L"Local\\QpiStopTarget_{}", pid).c_str()));

            // Give the target process a brief moment to create its message-only window.
            ::Sleep(150);
        }
    }

    ~ScopedTarget() {
        if (hStopEvent) ::SetEvent(hStopEvent.get());
        if (hProc) {
            if (::WaitForSingleObject(hProc.get(), 1500) == WAIT_TIMEOUT) {
                ::TerminateProcess(hProc.get(), 0);
            }
        }
    }

    ScopedTarget(const ScopedTarget&) = delete;
    ScopedTarget& operator=(const ScopedTarget&) = delete;

    [[nodiscard]] bool valid() const noexcept { return pid != 0 && hProc.valid(); }
};

void run_arch_matrix(
    std::string_view label,
    const std::filesystem::path& targetExe,
    const std::filesystem::path& dllPath) {
    std::println("\n--- Injection Matrix: {} ---", label);

    // 1. CreateRemoteThread + full-width HMODULE + Eject
    {
        ScopedTarget t(targetExe);
        check(t.valid(), std::format("{} spawn target (CreateRemoteThread)", label));
        qpi::InjectionOptions opts;
        opts.method = qpi::InjectionMethod::LoadLibraryCreateRemoteThread;
        const auto res = qpi::inject_dll(t.pid, dllPath, opts);
        check(res.success, std::format("{} CreateRemoteThread succeeded", label), res.summary);
        check(res.remoteModuleHandle != 0, std::format("{} CreateRemoteThread returned valid base", label));
        check(::WaitForSingleObject(t.hLoadEvent.get(), 3000) == WAIT_OBJECT_0,
            std::format("{} CreateRemoteThread DllMain event signaled", label));

        const auto ejectRes = qpi::eject_module(t.pid, res.remoteModuleHandle);
        check(ejectRes.success, std::format("{} eject_module unloaded DLL", label), ejectRes.summary);
    }

    // 2. NtCreateThreadEx + Custom Export invocation
    {
        ScopedTarget t(targetExe);
        check(t.valid(), std::format("{} spawn target (NtCreateThreadEx)", label));
        qpi::InjectionOptions opts;
        opts.method = qpi::InjectionMethod::LoadLibraryNtCreateThreadEx;
        opts.customExportName = "QpiTestExport";
        const auto res = qpi::inject_dll(t.pid, dllPath, opts);
        check(res.success, std::format("{} NtCreateThreadEx succeeded", label), res.summary);
        check(::WaitForSingleObject(t.hLoadEvent.get(), 3000) == WAIT_OBJECT_0,
            std::format("{} NtCreateThreadEx DllMain event signaled", label));
        check(::WaitForSingleObject(t.hExportEvent.get(), 3000) == WAIT_OBJECT_0,
            std::format("{} NtCreateThreadEx QpiTestExport invoked", label));
    }

    // 3. QueueUserAPC
    {
        ScopedTarget t(targetExe);
        check(t.valid(), std::format("{} spawn target (QueueUserAPC)", label));
        qpi::InjectionOptions opts;
        opts.method = qpi::InjectionMethod::QueueUserAPC;
        const auto res = qpi::inject_dll(t.pid, dllPath, opts);
        check(res.success, std::format("{} QueueUserAPC succeeded", label), res.summary);
        check(::WaitForSingleObject(t.hLoadEvent.get(), 3000) == WAIT_OBJECT_0,
            std::format("{} QueueUserAPC DllMain event signaled", label));
    }

    // 4. SetWindowsHookEx
    {
        ScopedTarget t(targetExe);
        check(t.valid(), std::format("{} spawn target (SetWindowsHookEx)", label));
        qpi::InjectionOptions opts;
        opts.method = qpi::InjectionMethod::SetWindowsHookEx;
        const auto res = qpi::inject_dll(t.pid, dllPath, opts);
        check(res.success, std::format("{} SetWindowsHookEx succeeded", label), res.summary);
        check(::WaitForSingleObject(t.hLoadEvent.get(), 3000) == WAIT_OBJECT_0,
            std::format("{} SetWindowsHookEx DllMain event signaled", label));
    }
}

} // namespace

int wmain() {
    std::println("=== QuickPrickInjector Automated Verification Suite ===");
    qpi::enable_debug_privilege(nullptr);

    const auto dir = exe_dir();
    const auto dll64 = dir / L"QpiTestDll64.dll";
    const auto dll32 = dir / L"QpiTestDll32.dll";
    const auto tgt64 = dir / L"QpiTestTarget64.exe";
    const auto tgt32 = dir / L"QpiTestTarget32.exe";

    std::println("\n--- PE Inspector & Fixture Checks ---");
    check(qpi::is_helper32_available(), "QuickPrickHelper32.exe is available");

    const auto pe64 = qpi::inspect_pe_file(dll64);
    check(pe64.valid && pe64.isDll && pe64.arch == qpi::Arch::X64, "QpiTestDll64.dll identified as x64 DLL");
    check(std::ranges::any_of(pe64.exports, [](const auto& e) { return e.name == "QpiTestExport"; }),
        "QpiTestDll64.dll exports QpiTestExport");

    const auto pe32 = qpi::inspect_pe_file(dll32);
    check(pe32.valid && pe32.isDll && pe32.arch == qpi::Arch::X86, "QpiTestDll32.dll identified as x86 DLL");
    check(std::ranges::any_of(pe32.exports, [](const auto& e) { return e.name == "QpiHookProc"; }),
        "QpiTestDll32.dll exports QpiHookProc");

    const auto peExe = qpi::inspect_pe_file(tgt64);
    check(peExe.valid && !peExe.isDll && peExe.arch == qpi::Arch::X64, "QpiTestTarget64.exe identified as non-DLL x64 EXE");

    const auto peMissing = qpi::inspect_pe_file(dir / L"does_not_exist.dll");
    check(!peMissing.fileExists && !peMissing.valid, "Missing file reported cleanly");

    std::println("\n--- Strict Architecture Mismatch Guard Tests ---");
    {
        ScopedTarget t64(tgt64);
        const auto compat = qpi::check_compatibility(t64.pid, dll32);
        check(compat.status == qpi::CompatibilityStatus::ArchMismatch && !compat.canInject,
            "check_compatibility rejects x86 DLL -> x64 process");
        const auto res = qpi::inject_dll(t64.pid, dll32, {});
        check(!res.success, "inject_dll refuses x86 DLL -> x64 process");
    }
    {
        ScopedTarget t32(tgt32);
        const auto compat = qpi::check_compatibility(t32.pid, dll64);
        check(compat.status == qpi::CompatibilityStatus::ArchMismatch && !compat.canInject,
            "check_compatibility rejects x64 DLL -> x86 process");
        const auto res = qpi::inject_dll(t32.pid, dll64, {});
        check(!res.success, "inject_dll refuses x64 DLL -> x86 process");
    }

    run_arch_matrix("x64 -> x64", tgt64, dll64);
    run_arch_matrix("x86 -> x86 (Helper32)", tgt32, dll32);

    std::println("\n--- Launch & Inject (CREATE_SUSPENDED) Tests ---");
    for (const auto& [label, exe, dll] : std::vector<std::tuple<std::string_view, std::filesystem::path, std::filesystem::path>>{
            { "x64 Launch & Inject", tgt64, dll64 },
            { "x86 Launch & Inject", tgt32, dll32 } }) {
        qpi::DllQueueItem item;
        item.enabled = true;
        item.path = dll;
        qpi::InjectionOptions opts;
        opts.method = qpi::InjectionMethod::LoadLibraryNtCreateThreadEx;
        const auto res = qpi::launch_and_inject(exe, L"", exe.parent_path(), { item }, opts);
        check(res.success, label, res.summary);
    }
    // Terminate any lingering QpiTestTarget processes created by launch_and_inject tests.
    for (const auto& p : qpi::enumerate_processes()) {
        if (qpi::icontains_ascii(p.name, "QpiTestTarget")) {
            if (auto hStop = qpi::UniqueHandle(::OpenEventW(EVENT_MODIFY_STATE, FALSE,
                    std::format(L"Local\\QpiStopTarget_{}", p.pid).c_str()))) {
                ::SetEvent(hStop.get());
            }
        }
    }

    std::println("\n=== Summary: {} passed, {} failed ===", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
