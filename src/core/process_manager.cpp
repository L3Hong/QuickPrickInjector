#include "core/process_manager.hpp"
#include "core/cross_arch_bridge.hpp"
#include "core/error_utils.hpp"
#include "core/pe_inspector.hpp"
#include "core/privilege.hpp"
#include "core/raii.hpp"

#include <TlHelp32.h>
#include <algorithm>
#include <flat_map>
#include <format>

namespace qpi {

namespace {

using IsWow64Process2Fn = BOOL(WINAPI*)(HANDLE, USHORT*, USHORT*);

Arch machine_code_to_arch(USHORT machine) noexcept {
    switch (machine) {
    case IMAGE_FILE_MACHINE_I386:  return Arch::X86;
    case IMAGE_FILE_MACHINE_AMD64: return Arch::X64;
    case IMAGE_FILE_MACHINE_ARM64: return Arch::Arm64;
    default:                       return Arch::Unknown;
    }
}

Arch query_process_arch(HANDLE hProcess) noexcept {
    static const auto fnWow64_2 = reinterpret_cast<IsWow64Process2Fn>(
        ::GetProcAddress(::GetModuleHandleW(L"kernel32.dll"), "IsWow64Process2"));

    if (fnWow64_2 != nullptr) {
        USHORT processMachine = IMAGE_FILE_MACHINE_UNKNOWN;
        USHORT nativeMachine = IMAGE_FILE_MACHINE_UNKNOWN;
        if (fnWow64_2(hProcess, &processMachine, &nativeMachine)) {
            if (processMachine != IMAGE_FILE_MACHINE_UNKNOWN) {
                return machine_code_to_arch(processMachine);
            }
            return machine_code_to_arch(nativeMachine);
        }
    }

    BOOL isWow64 = FALSE;
    if (::IsWow64Process(hProcess, &isWow64)) {
        if (isWow64) return Arch::X86;
        SYSTEM_INFO si{};
        ::GetNativeSystemInfo(&si);
        if (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64) return Arch::X64;
        if (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM64) return Arch::Arm64;
        if (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL) return Arch::X86;
    }
    return Arch::Unknown;
}

std::flat_map<DWORD, std::string> collect_window_titles() {
    struct Ctx {
        std::flat_map<DWORD, std::string> titles;
    } ctx;

    ::EnumWindows([](HWND hwnd, LPARAM lParam) -> BOOL {
        if (!::IsWindowVisible(hwnd)) return TRUE;
        if (::GetWindow(hwnd, GW_OWNER) != nullptr) return TRUE;
        const int len = ::GetWindowTextLengthW(hwnd);
        if (len <= 0) return TRUE;

        DWORD pid = 0;
        ::GetWindowThreadProcessId(hwnd, &pid);
        if (pid == 0) return TRUE;

        auto* c = reinterpret_cast<Ctx*>(lParam);
        if (c->titles.contains(pid)) return TRUE;

        std::wstring title(static_cast<size_t>(len), L'\0');
        const int copied = ::GetWindowTextW(hwnd, title.data(), len + 1);
        if (copied > 0) {
            title.resize(static_cast<size_t>(copied));
            c->titles.emplace(pid, wide_to_utf8(title));
        }
        return TRUE;
    }, reinterpret_cast<LPARAM>(&ctx));

    return ctx.titles;
}

ProcessInfo populate_process_details(
    DWORD pid,
    DWORD parentPid,
    std::string name,
    const std::flat_map<DWORD, std::string>& titles) {
    ProcessInfo info;
    info.pid = pid;
    info.parentPid = parentPid;
    info.name = std::move(name);

    DWORD sessionId = 0;
    if (::ProcessIdToSessionId(pid, &sessionId)) {
        info.sessionId = sessionId;
    }

    if (auto it = titles.find(pid); it != titles.end()) {
        info.windowTitle = it->second;
    }

    if (pid == 0 || pid == 4) {
        info.isProtected = true;
        info.integrity = IntegrityLevel::System;
        return info;
    }

    HANDLE hQuery = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hQuery != nullptr) {
        UniqueHandle guard(hQuery);
        info.canOpenQuery = true;

        std::wstring pathBuf(MAX_PATH, L'\0');
        DWORD pathLen = static_cast<DWORD>(pathBuf.size());
        if (::QueryFullProcessImageNameW(guard.get(), 0, pathBuf.data(), &pathLen)) {
            pathBuf.resize(pathLen);
            info.fullPath = wide_to_utf8(pathBuf);
        }

        info.arch = query_process_arch(guard.get());
        info.integrity = query_process_integrity(guard.get());
        info.isProtected = is_process_protected(guard.get());
    } else {
        info.accessError = ::GetLastError();
    }

    constexpr DWORD kInjectAccess =
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
        PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ;
    HANDLE hInject = ::OpenProcess(kInjectAccess, FALSE, pid);
    if (hInject != nullptr) {
        info.canOpenInject = true;
        ::CloseHandle(hInject);
    } else if (info.accessError == 0) {
        info.accessError = ::GetLastError();
    }

    return info;
}

} // namespace

std::vector<ProcessInfo> enumerate_processes() {
    std::vector<ProcessInfo> result;
    UniqueHandle snap(::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap) return result;

    const auto titles = collect_window_titles();

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (::Process32FirstW(snap.get(), &pe)) {
        do {
            result.push_back(populate_process_details(
                pe.th32ProcessID,
                pe.th32ParentProcessID,
                wide_to_utf8(pe.szExeFile),
                titles));
        } while (::Process32NextW(snap.get(), &pe));
    }

    std::ranges::sort(result, [](const ProcessInfo& a, const ProcessInfo& b) {
        const bool aHasWin = !a.windowTitle.empty();
        const bool bHasWin = !b.windowTitle.empty();
        if (aHasWin != bHasWin) return aHasWin > bHasWin;
        return to_lower_ascii(a.name) < to_lower_ascii(b.name);
    });

    return result;
}

std::optional<ProcessInfo> get_process_info(DWORD pid) {
    if (pid == 0) return std::nullopt;
    UniqueHandle snap(::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap) return std::nullopt;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (::Process32FirstW(snap.get(), &pe)) {
        do {
            if (pe.th32ProcessID == pid) {
                const auto titles = collect_window_titles();
                return populate_process_details(
                    pe.th32ProcessID,
                    pe.th32ParentProcessID,
                    wide_to_utf8(pe.szExeFile),
                    titles);
            }
        } while (::Process32NextW(snap.get(), &pe));
    }
    return std::nullopt;
}

std::vector<ModuleInfo> enumerate_modules(DWORD pid) {
    std::vector<ModuleInfo> modules;
    if (pid == 0) return modules;

    UniqueHandle snap(::CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid));
    if (!snap) return modules;

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (::Module32FirstW(snap.get(), &me)) {
        do {
            ModuleInfo mi;
            mi.baseAddress = reinterpret_cast<uint64_t>(me.modBaseAddr);
            mi.size = me.modBaseSize;
            mi.name = wide_to_utf8(me.szModule);
            mi.fullPath = wide_to_utf8(me.szExePath);
            modules.push_back(std::move(mi));
        } while (::Module32NextW(snap.get(), &me));
    }

    std::ranges::sort(modules, [](const ModuleInfo& a, const ModuleInfo& b) {
        return to_lower_ascii(a.name) < to_lower_ascii(b.name);
    });
    return modules;
}

CompatibilityReport check_compatibility(DWORD pid, const std::filesystem::path& dllPath) {
    CompatibilityReport report;
    report.peInfo = inspect_pe_file(dllPath);
    report.dllArch = report.peInfo.arch;

    if (!report.peInfo.fileExists) {
        report.status = CompatibilityStatus::FileNotFound;
        report.summary = "DLL file was not found.";
        report.recommendation = "Browse to an existing .dll file or drag it into the window.";
        return report;
    }
    if (!report.peInfo.valid) {
        report.status = CompatibilityStatus::InvalidPe;
        report.summary = std::format("Invalid PE file: {}", report.peInfo.errorMessage);
        report.recommendation = "Select a valid compiled Windows DLL (PE32 or PE32+).";
        return report;
    }
    if (!report.peInfo.isDll) {
        report.status = CompatibilityStatus::NotADll;
        report.summary = "The selected PE file is an executable (.exe), not a DLL.";
        report.recommendation = "Select a file compiled as a Dynamic Link Library (.dll).";
        return report;
    }

    auto procOpt = get_process_info(pid);
    if (!procOpt) {
        report.status = CompatibilityStatus::ProcessNotFound;
        report.summary = std::format("Target process PID {} is no longer running.", pid);
        report.recommendation = "Refresh the process list and choose an active process.";
        return report;
    }
    report.processInfo = std::move(*procOpt);
    report.processArch = report.processInfo.arch;

    if (report.processInfo.isProtected) {
        report.status = CompatibilityStatus::ProtectedProcess;
        report.summary = std::format("{} (PID {}) is a Protected Process (PPL).",
            report.processInfo.name, pid);
        report.recommendation = "Windows blocks user-mode DLL loading into protected system processes.";
        return report;
    }

    if (report.processArch != Arch::Unknown && report.dllArch != Arch::Unknown &&
        report.processArch != report.dllArch) {
        report.status = CompatibilityStatus::ArchMismatch;
        report.summary = std::format(
            "Architecture mismatch: {} is {} but DLL is {}.",
            report.processInfo.name,
            arch_to_string(report.processArch),
            arch_to_string(report.dllArch));
        report.recommendation = std::format(
            "Select a {} DLL for {} (or choose a {} target process).",
            arch_to_string(report.processArch),
            report.processInfo.name,
            arch_to_string(report.dllArch));
        return report;
    }

    if (!report.processInfo.canOpenInject) {
        if (report.processInfo.accessError == ERROR_ACCESS_DENIED && !is_current_process_elevated()) {
            report.status = CompatibilityStatus::AccessDeniedElevationNeeded;
            report.needsElevation = true;
            report.summary = std::format("Access denied opening {} (PID {}). Elevation required.",
                report.processInfo.name, pid);
            report.recommendation = "Click 'Relaunch as Administrator' to access elevated processes.";
            return report;
        }
        report.status = CompatibilityStatus::AccessDeniedElevationNeeded;
        report.needsElevation = true;
        report.summary = std::format("Cannot open {} (PID {}) with required rights: {}",
            report.processInfo.name, pid, format_win32_error(report.processInfo.accessError));
        report.recommendation = "The target may be protected or owned by a higher privilege account.";
        return report;
    }

    constexpr Arch kHostArch = current_process_arch();
    if (kHostArch == Arch::X64 && report.processArch == Arch::X86 && report.dllArch == Arch::X86) {
        if (!is_helper32_available()) {
            report.status = CompatibilityStatus::Helper32Missing;
            report.summary = "QuickPrickHelper32.exe is missing (required for x86 -> x86 targets from x64 host).";
            report.recommendation = "Place QuickPrickHelper32.exe in the same folder as QuickPrickInjector.exe.";
            return report;
        }
        report.status = CompatibilityStatus::ReadyViaHelper32;
        report.canInject = true;
        report.usesHelper32 = true;
        report.summary = std::format("Ready: x86 DLL matches x86 process {} (via QuickPrickHelper32).",
            report.processInfo.name);
        report.recommendation = "Will seamlessly invoke native 32-bit helper for accurate WoW64 loading.";
        return report;
    }

    report.status = CompatibilityStatus::Ready;
    report.canInject = true;
    report.summary = std::format("Ready: {} DLL matches {} process {}.",
        arch_to_string(report.dllArch),
        arch_to_string(report.processArch),
        report.processInfo.name);
    report.recommendation = "All pre-flight checks passed.";
    return report;
}

} // namespace qpi
