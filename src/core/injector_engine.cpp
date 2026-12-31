#include "core/injector_engine.hpp"
#include "core/cross_arch_bridge.hpp"
#include "core/error_utils.hpp"
#include "core/pe_inspector.hpp"
#include "core/process_manager.hpp"
#include "core/raii.hpp"

#include <TlHelp32.h>
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <format>
#include <optional>
#include <thread>

namespace qpi {

namespace {

using NtCreateThreadExFn = LONG(NTAPI*)(
    PHANDLE ThreadHandle,
    ACCESS_MASK DesiredAccess,
    PVOID ObjectAttributes,
    HANDLE ProcessHandle,
    PVOID StartRoutine,
    PVOID Argument,
    ULONG CreateFlags,
    SIZE_T ZeroBits,
    SIZE_T StackSize,
    SIZE_T MaximumStackSize,
    PVOID AttributeList);

void add_step(InjectionResult& res, LogSeverity sev, std::string msg) {
    res.steps.push_back({ sev, std::move(msg) });
}

[[nodiscard]] std::optional<ModuleInfo> find_loaded_module(DWORD pid, const std::filesystem::path& dllPath) {
    const std::string targetName = to_lower_ascii(wide_to_utf8(dllPath.filename().wstring()));
    const std::string targetFull = to_lower_ascii(wide_to_utf8(dllPath.wstring()));
    const auto mods = enumerate_modules(pid);
    for (const auto& m : mods) {
        if (to_lower_ascii(m.fullPath) == targetFull) {
            return m;
        }
    }
    for (const auto& m : mods) {
        if (to_lower_ascii(m.name) == targetName) {
            return m;
        }
    }
    return std::nullopt;
}

[[nodiscard]] std::optional<ModuleInfo> find_module_by_base(DWORD pid, uint64_t base) {
    const auto mods = enumerate_modules(pid);
    for (const auto& m : mods) {
        if (m.baseAddress == base) return m;
    }
    return std::nullopt;
}

[[nodiscard]] std::optional<ModuleInfo> poll_for_module(
    DWORD pid,
    const std::filesystem::path& dllPath,
    uint32_t timeoutMs) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    while (std::chrono::steady_clock::now() < deadline) {
        if (auto mod = find_loaded_module(pid, dllPath)) {
            return mod;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return find_loaded_module(pid, dllPath);
}

[[nodiscard]] NtCreateThreadExFn resolve_nt_create_thread_ex() noexcept {
    static const auto fn = reinterpret_cast<NtCreateThreadExFn>(
        ::GetProcAddress(::GetModuleHandleW(L"ntdll.dll"), "NtCreateThreadEx"));
    return fn;
}

[[nodiscard]] LPTHREAD_START_ROUTINE resolve_load_library_w() noexcept {
    return reinterpret_cast<LPTHREAD_START_ROUTINE>(
        ::GetProcAddress(::GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW"));
}

[[nodiscard]] LPTHREAD_START_ROUTINE resolve_free_library() noexcept {
    return reinterpret_cast<LPTHREAD_START_ROUTINE>(
        ::GetProcAddress(::GetModuleHandleW(L"kernel32.dll"), "FreeLibrary"));
}

[[nodiscard]] bool write_remote_wstring(
    HANDLE hProcess,
    const std::wstring& str,
    UniqueRemoteMemory& outMem,
    std::string& outError) {
    const SIZE_T byteCount = (str.size() + 1) * sizeof(wchar_t);
    void* remote = ::VirtualAllocEx(hProcess, nullptr, byteCount, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (remote == nullptr) {
        outError = format_win32_error(::GetLastError());
        return false;
    }
    outMem = UniqueRemoteMemory(hProcess, remote, byteCount);
    SIZE_T written = 0;
    if (!::WriteProcessMemory(hProcess, remote, str.c_str(), byteCount, &written) || written != byteCount) {
        outError = format_win32_error(::GetLastError());
        outMem.reset();
        return false;
    }
    return true;
}

[[nodiscard]] std::vector<DWORD> enumerate_process_threads(DWORD pid) {
    std::vector<DWORD> tids;
    UniqueHandle snap(::CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0));
    if (!snap) return tids;
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    if (::Thread32First(snap.get(), &te)) {
        do {
            if (te.th32OwnerProcessID == pid) {
                tids.push_back(te.th32ThreadID);
            }
        } while (::Thread32Next(snap.get(), &te));
    }
    return tids;
}

[[nodiscard]] DWORD find_gui_thread_for_pid(DWORD pid) {
    struct Ctx {
        DWORD pid = 0;
        DWORD tid = 0;
    } ctx{ pid, 0 };

    ::EnumWindows([](HWND hwnd, LPARAM lParam) -> BOOL {
        auto* c = reinterpret_cast<Ctx*>(lParam);
        DWORD wpid = 0;
        const DWORD tid = ::GetWindowThreadProcessId(hwnd, &wpid);
        if (wpid == c->pid && tid != 0) {
            c->tid = tid;
            return FALSE;
        }
        return TRUE;
    }, reinterpret_cast<LPARAM>(&ctx));

    if (ctx.tid != 0) return ctx.tid;

    // Also inspect message-only windows (HWND_MESSAGE).
    HWND msgWin = nullptr;
    while ((msgWin = ::FindWindowExW(HWND_MESSAGE, msgWin, nullptr, nullptr)) != nullptr) {
        DWORD wpid = 0;
        const DWORD tid = ::GetWindowThreadProcessId(msgWin, &wpid);
        if (wpid == pid && tid != 0) {
            return tid;
        }
    }
    return 0;
}

bool invoke_remote_export(
    HANDLE hProcess,
    DWORD pid,
    uint64_t remoteBase,
    const PeInfo& pe,
    const std::string& exportName,
    uint32_t timeoutMs,
    InjectionResult& res) {
    const auto it = std::ranges::find_if(pe.exports, [&](const PeExportInfo& e) {
        return e.name == exportName;
    });
    if (it == pe.exports.end()) {
        add_step(res, LogSeverity::Warning,
            std::format("Export '{}' was not found in DLL export table.", exportName));
        return false;
    }
    if (it->forwarded) {
        add_step(res, LogSeverity::Warning,
            std::format("Export '{}' is forwarded to '{}'; direct invocation skipped.",
                exportName, it->forwarderName));
        return false;
    }

    const auto remoteAddr = reinterpret_cast<LPTHREAD_START_ROUTINE>(
        static_cast<uintptr_t>(remoteBase + it->rva));
    add_step(res, LogSeverity::Info,
        std::format("Invoking export '{}' at remote address {} (RVA {}).",
            exportName, format_hex(remoteBase + it->rva), format_hex(it->rva)));

    UniqueHandle hThread;
    if (auto ntCreate = resolve_nt_create_thread_ex()) {
        HANDLE raw = nullptr;
        const LONG st = ntCreate(&raw, THREAD_ALL_ACCESS, nullptr, hProcess,
            reinterpret_cast<PVOID>(remoteAddr), nullptr, 0, 0, 0, 0, nullptr);
        if (st < 0 || raw == nullptr) {
            res.ntStatus = st;
            add_step(res, LogSeverity::Error,
                std::format("NtCreateThreadEx for export '{}' failed: {}", exportName, format_ntstatus(st)));
            return false;
        }
        hThread.reset(raw);
    } else {
        DWORD tid = 0;
        HANDLE raw = ::CreateRemoteThread(hProcess, nullptr, 0, remoteAddr, nullptr, 0, &tid);
        if (raw == nullptr) {
            res.win32Error = ::GetLastError();
            add_step(res, LogSeverity::Error,
                std::format("CreateRemoteThread for export '{}' failed: {}",
                    exportName, format_win32_error(res.win32Error)));
            return false;
        }
        hThread.reset(raw);
    }

    const DWORD wait = ::WaitForSingleObject(hThread.get(), timeoutMs);
    if (wait != WAIT_OBJECT_0) {
        add_step(res, LogSeverity::Warning,
            std::format("Export '{}' in PID {} did not finish within {} ms.", exportName, pid, timeoutMs));
        return false;
    }

    DWORD exitCode = 0;
    ::GetExitCodeThread(hThread.get(), &exitCode);
    add_step(res, LogSeverity::Success,
        std::format("Export '{}' returned (exit code 0x{:X}).", exportName, exitCode));
    return true;
}

} // namespace

InjectionResult inject_dll(
    DWORD pid,
    const std::filesystem::path& dllPath,
    const InjectionOptions& opts) {
    const auto t0 = std::chrono::steady_clock::now();
    InjectionResult res;

    auto finish = [&](bool ok, std::string summary) {
        const auto t1 = std::chrono::steady_clock::now();
        res.elapsedMs = std::chrono::duration<double, std::milli>(t1 - t0).count();
        res.success = ok;
        res.summary = std::move(summary);
        if (!ok && res.hint.empty()) {
            res.hint = actionable_hint(res.win32Error, res.ntStatus, Arch::Unknown, Arch::Unknown);
        }
        return res;
    };

    if (opts.delayMs > 0) {
        add_step(res, LogSeverity::Info, std::format("Waiting {} ms before loading...", opts.delayMs));
        std::this_thread::sleep_for(std::chrono::milliseconds(opts.delayMs));
    }

    // Resolve canonical absolute path so the target process finds the DLL reliably.
    std::error_code ec;
    const std::filesystem::path absPath = std::filesystem::absolute(dllPath, ec);
    const std::filesystem::path effectivePath = ec ? dllPath : absPath;

    add_step(res, LogSeverity::Info,
        std::format("Running pre-flight compatibility check for PID {} <- {}",
            pid, wide_to_utf8(effectivePath.filename().wstring())));

    const auto compat = check_compatibility(pid, effectivePath);
    if (!compat.canInject) {
        res.hint = compat.recommendation;
        add_step(res, LogSeverity::Error, compat.summary);
        if (!compat.recommendation.empty()) {
            add_step(res, LogSeverity::Info, std::format("Hint: {}", compat.recommendation));
        }
        return finish(false, compat.summary);
    }

    // Transparently delegate x86 -> x86 from x64 host to native 32-bit helper.
    if (compat.usesHelper32) {
        return inject_via_helper32(pid, effectivePath, opts);
    }

    add_step(res, LogSeverity::Success,
        std::format("Architecture match confirmed: {} ({}) <- {} ({})",
            compat.processInfo.name, arch_to_string(compat.processArch),
            wide_to_utf8(effectivePath.filename().wstring()), arch_to_string(compat.dllArch)));

    const auto widePath = effectivePath.wstring();

    if (opts.method == InjectionMethod::SetWindowsHookEx) {
        const DWORD guiTid = find_gui_thread_for_pid(pid);
        if (guiTid == 0) {
            res.hint = "Target process has no GUI or message-only window thread. Switch method to CreateRemoteThread or NtCreateThreadEx.";
            add_step(res, LogSeverity::Error, "No GUI window thread found for SetWindowsHookEx.");
            return finish(false, "SetWindowsHookEx requires a target process with a GUI message loop.");
        }

        // Choose exported hook procedure: explicit customExportName -> "QpiHookProc" -> any exported name containing "Hook".
        std::string hookExport;
        if (!opts.customExportName.empty()) {
            hookExport = opts.customExportName;
        } else {
            for (const auto& e : compat.peInfo.exports) {
                if (e.name == "QpiHookProc" || icontains_ascii(e.name, "hookproc") || icontains_ascii(e.name, "hook")) {
                    hookExport = e.name;
                    break;
                }
            }
        }
        if (hookExport.empty()) {
            res.hint = "SetWindowsHookEx requires an exported HOOKPROC function in the DLL (or specify one in Custom Export). Alternatively, use CreateRemoteThread or NtCreateThreadEx.";
            add_step(res, LogSeverity::Error, "No exported hook procedure found in target DLL.");
            return finish(false, "DLL has no exported HOOKPROC for SetWindowsHookEx.");
        }

        UniqueLibrary localMod(::LoadLibraryExW(widePath.c_str(), nullptr, DONT_RESOLVE_DLL_REFERENCES));
        if (!localMod) {
            res.win32Error = ::GetLastError();
            res.hint = actionable_hint(res.win32Error, 0, compat.processArch, compat.dllArch);
            add_step(res, LogSeverity::Error,
                std::format("LoadLibraryExW(DONT_RESOLVE_DLL_REFERENCES) failed: {}", format_win32_error(res.win32Error)));
            return finish(false, "Failed to map DLL locally for SetWindowsHookEx.");
        }

        const auto hookProc = reinterpret_cast<HOOKPROC>(::GetProcAddress(localMod.get(), hookExport.c_str()));
        if (hookProc == nullptr) {
            res.win32Error = ::GetLastError();
            add_step(res, LogSeverity::Error,
                std::format("Export '{}' not found via GetProcAddress.", hookExport));
            return finish(false, std::format("Hook export '{}' could not be resolved.", hookExport));
        }

        add_step(res, LogSeverity::Info,
            std::format("Installing WH_GETMESSAGE hook using '{}' on GUI thread {}.", hookExport, guiTid));

        HHOOK hook = ::SetWindowsHookExW(WH_GETMESSAGE, hookProc, localMod.get(), guiTid);
        if (hook == nullptr) {
            res.win32Error = ::GetLastError();
            add_step(res, LogSeverity::Error,
                std::format("SetWindowsHookExW failed: {}", format_win32_error(res.win32Error)));
            return finish(false, "SetWindowsHookExW failed.");
        }

        ::PostThreadMessageW(guiTid, WM_NULL, 0, 0);
        const auto modOpt = poll_for_module(pid, effectivePath, opts.timeoutMs);
        ::UnhookWindowsHookEx(hook);

        if (!modOpt) {
            res.win32Error = WAIT_TIMEOUT;
            res.hint = "The target GUI thread did not process WM_NULL before timeout. Try CreateRemoteThread or NtCreateThreadEx.";
            add_step(res, LogSeverity::Error, "Timed out waiting for Windows hook loader to map DLL.");
            return finish(false, "SetWindowsHookEx timed out before DLL loaded.");
        }

        res.remoteModuleHandle = modOpt->baseAddress;
        add_step(res, LogSeverity::Success,
            std::format("Module loaded via SetWindowsHookEx at {}.", format_hex(res.remoteModuleHandle)));
        return finish(true, std::format("Loaded {} into {} (PID {}) at {} via SetWindowsHookEx.",
            modOpt->name, compat.processInfo.name, pid, format_hex(res.remoteModuleHandle)));
    }

    constexpr DWORD kAccess =
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
        PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ;
    UniqueHandle hProcess(::OpenProcess(kAccess, FALSE, pid));
    if (!hProcess) {
        res.win32Error = ::GetLastError();
        res.hint = actionable_hint(res.win32Error, 0, compat.processArch, compat.dllArch);
        add_step(res, LogSeverity::Error,
            std::format("OpenProcess({}) failed: {}", pid, format_win32_error(res.win32Error)));
        return finish(false, "Failed to open target process.");
    }

    UniqueRemoteMemory remotePath;
    std::string writeErr;
    if (!write_remote_wstring(hProcess.get(), widePath, remotePath, writeErr)) {
        add_step(res, LogSeverity::Error, std::format("Remote path allocation/write failed: {}", writeErr));
        return finish(false, "Failed to write DLL path into target process memory.");
    }
    add_step(res, LogSeverity::Info,
        std::format("Wrote DLL path ({} bytes) at remote address {}.",
            remotePath.size(), format_hex(reinterpret_cast<uint64_t>(remotePath.get()))));

    const auto loadLib = resolve_load_library_w();
    if (loadLib == nullptr) {
        res.win32Error = ::GetLastError();
        return finish(false, "Failed to resolve kernel32!LoadLibraryW.");
    }

    if (opts.method == InjectionMethod::QueueUserAPC) {
        const auto tids = enumerate_process_threads(pid);
        if (tids.empty()) {
            add_step(res, LogSeverity::Error, "No threads found in target process.");
            return finish(false, "Target process has no enumerable threads.");
        }

        size_t queuedCount = 0;
        for (DWORD tid : tids) {
            UniqueHandle hThread(::OpenThread(THREAD_SET_CONTEXT, FALSE, tid));
            if (!hThread) continue;
            if (::QueueUserAPC(reinterpret_cast<PAPCFUNC>(loadLib), hThread.get(),
                    reinterpret_cast<ULONG_PTR>(remotePath.get())) != 0) {
                ++queuedCount;
            }
        }
        add_step(res, LogSeverity::Info,
            std::format("Queued APC to {} of {} thread(s); waiting up to {} ms for alertable execution...",
                queuedCount, tids.size(), opts.timeoutMs));

        if (queuedCount == 0) {
            res.win32Error = ::GetLastError();
            return finish(false, "Failed to queue APC on any target thread.");
        }

        const auto modOpt = poll_for_module(pid, effectivePath, opts.timeoutMs);
        if (!modOpt) {
            // Leave the remote path buffer allocated because the queued APC may still execute later.
            remotePath.release();
            res.win32Error = WAIT_TIMEOUT;
            res.hint = "No target thread entered an alertable wait state before timeout. Remote path buffer kept allocated for safety. Try CreateRemoteThread.";
            add_step(res, LogSeverity::Warning, "QueueUserAPC timed out waiting for module load.");
            return finish(false, "QueueUserAPC timed out (target thread not alertable).");
        }

        res.remoteModuleHandle = modOpt->baseAddress;
        add_step(res, LogSeverity::Success,
            std::format("Confirmed module '{}' loaded at {}.", modOpt->name, format_hex(res.remoteModuleHandle)));

        if (!opts.customExportName.empty()) {
            invoke_remote_export(hProcess.get(), pid, res.remoteModuleHandle, compat.peInfo,
                opts.customExportName, opts.timeoutMs, res);
        }
        return finish(true, std::format("Loaded {} into {} (PID {}) at {} via QueueUserAPC.",
            modOpt->name, compat.processInfo.name, pid, format_hex(res.remoteModuleHandle)));
    }

    // CreateRemoteThread or NtCreateThreadEx path
    UniqueHandle hThread;
    if (opts.method == InjectionMethod::LoadLibraryNtCreateThreadEx) {
        auto ntCreate = resolve_nt_create_thread_ex();
        if (!ntCreate) {
            return finish(false, "Could not resolve ntdll!NtCreateThreadEx.");
        }
        HANDLE rawThread = nullptr;
        const LONG st = ntCreate(
            &rawThread, THREAD_ALL_ACCESS, nullptr, hProcess.get(),
            reinterpret_cast<PVOID>(loadLib), remotePath.get(),
            0, 0, 0, 0, nullptr);
        res.ntStatus = st;
        if (st < 0 || rawThread == nullptr) {
            res.hint = actionable_hint(0, st, compat.processArch, compat.dllArch);
            add_step(res, LogSeverity::Error,
                std::format("NtCreateThreadEx failed: {}", format_ntstatus(st)));
            return finish(false, "NtCreateThreadEx failed to start LoadLibraryW.");
        }
        hThread.reset(rawThread);
        add_step(res, LogSeverity::Info,
            std::format("NtCreateThreadEx succeeded ({}).", format_ntstatus(st)));
    } else {
        DWORD remoteTid = 0;
        HANDLE rawThread = ::CreateRemoteThread(
            hProcess.get(), nullptr, 0, loadLib, remotePath.get(), 0, &remoteTid);
        if (rawThread == nullptr) {
            res.win32Error = ::GetLastError();
            res.hint = actionable_hint(res.win32Error, 0, compat.processArch, compat.dllArch);
            add_step(res, LogSeverity::Error,
                std::format("CreateRemoteThread failed: {}", format_win32_error(res.win32Error)));
            return finish(false, "CreateRemoteThread failed to start LoadLibraryW.");
        }
        hThread.reset(rawThread);
        add_step(res, LogSeverity::Info,
            std::format("Created remote loader thread TID {}.", remoteTid));
    }

    const DWORD waitRes = ::WaitForSingleObject(hThread.get(), opts.timeoutMs);
    if (waitRes == WAIT_TIMEOUT) {
        // Release remote path buffer to prevent use-after-free if LoadLibraryW completes later.
        remotePath.release();
        res.win32Error = WAIT_TIMEOUT;
        res.hint = actionable_hint(WAIT_TIMEOUT, 0, compat.processArch, compat.dllArch);
        add_step(res, LogSeverity::Error,
            std::format("Remote LoadLibraryW thread timed out after {} ms.", opts.timeoutMs));
        return finish(false, "Remote loader thread timed out.");
    }

    // Never trust 32-bit GetExitCodeThread on x64 - always query the full-width module base.
    DWORD exitCode32 = 0;
    ::GetExitCodeThread(hThread.get(), &exitCode32);
    const auto modOpt = poll_for_module(pid, effectivePath, 1500);
    if (modOpt) {
        res.remoteModuleHandle = modOpt->baseAddress;
        add_step(res, LogSeverity::Success,
            std::format("Confirmed module '{}' loaded at full-width base {} (size {}).",
                modOpt->name, format_hex(modOpt->baseAddress), format_bytes(modOpt->size)));
    } else if (exitCode32 == 0) {
        res.hint = "LoadLibraryW returned NULL inside the target process. Check missing dependencies in PE Inspector (e.g., VC++ Runtime) or DllMain returning FALSE.";
        add_step(res, LogSeverity::Error, "LoadLibraryW returned NULL inside target process.");
        return finish(false, "LoadLibraryW failed inside target process (returned NULL).");
    } else {
        if constexpr (current_process_arch() == Arch::X86) {
            res.remoteModuleHandle = exitCode32;
        }
        if (opts.verifyModuleLoaded) {
            add_step(res, LogSeverity::Warning,
                "LoadLibraryW returned non-zero, but module was not visible in snapshot (may have self-unloaded).");
        }
    }

    if (!opts.customExportName.empty() && res.remoteModuleHandle != 0) {
        invoke_remote_export(hProcess.get(), pid, res.remoteModuleHandle, compat.peInfo,
            opts.customExportName, opts.timeoutMs, res);
    }

    return finish(true, std::format("Loaded {} into {} (PID {}) at {} via {}.",
        wide_to_utf8(effectivePath.filename().wstring()),
        compat.processInfo.name, pid,
        format_hex(res.remoteModuleHandle),
        method_to_string(opts.method)));
}

InjectionResult launch_and_inject(
    const std::filesystem::path& exePath,
    const std::wstring& args,
    const std::filesystem::path& workingDir,
    const std::vector<DllQueueItem>& dlls,
    const InjectionOptions& defaultOpts) {
    const auto t0 = std::chrono::steady_clock::now();
    InjectionResult res;

    auto finish = [&](bool ok, std::string summary) {
        const auto t1 = std::chrono::steady_clock::now();
        res.elapsedMs = std::chrono::duration<double, std::milli>(t1 - t0).count();
        res.success = ok;
        res.summary = std::move(summary);
        return res;
    };

    const auto exePe = inspect_pe_file(exePath);
    if (!exePe.fileExists || !exePe.valid || exePe.isDll) {
        res.hint = "Choose a valid Windows executable (.exe) to launch.";
        return finish(false, exePe.fileExists ? "Target file is not a valid executable (.exe)." : "Executable file not found.");
    }

    // Validate EVERY enabled DLL matches the target executable architecture before launching!
    size_t enabledCount = 0;
    for (const auto& item : dlls) {
        if (!item.enabled) continue;
        ++enabledCount;
        const auto dllPe = inspect_pe_file(item.path);
        if (!dllPe.valid || !dllPe.isDll) {
            return finish(false, std::format("Queued file '{}' is not a valid DLL.",
                wide_to_utf8(item.path.filename().wstring())));
        }
        if (dllPe.arch != exePe.arch) {
            res.hint = std::format("All queued DLLs must match the executable architecture ({}).",
                arch_to_string(exePe.arch));
            return finish(false, std::format("Architecture mismatch: '{}' is {} but '{}' is {}.",
                wide_to_utf8(exePath.filename().wstring()), arch_to_string(exePe.arch),
                wide_to_utf8(item.path.filename().wstring()), arch_to_string(dllPe.arch)));
        }
    }
    if (enabledCount == 0) {
        return finish(false, "No enabled DLLs in queue.");
    }

    std::wstring cmdLine = L"\"" + exePath.wstring() + L"\"";
    if (!args.empty()) {
        cmdLine += L" " + args;
    }

    const std::wstring workDir = workingDir.empty() ? exePath.parent_path().wstring() : workingDir.wstring();
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    if (!::CreateProcessW(
            exePath.c_str(), cmdLine.data(), nullptr, nullptr, FALSE,
            CREATE_SUSPENDED, nullptr, workDir.empty() ? nullptr : workDir.c_str(), &si, &pi)) {
        res.win32Error = ::GetLastError();
        res.hint = actionable_hint(res.win32Error, 0, exePe.arch, exePe.arch);
        return finish(false, std::format("CreateProcessW failed: {}", format_win32_error(res.win32Error)));
    }

    UniqueHandle hProc(pi.hProcess);
    UniqueHandle hMainThread(pi.hThread);
    add_step(res, LogSeverity::Info,
        std::format("Launched '{}' (PID {}, {}) suspended.",
            wide_to_utf8(exePath.filename().wstring()), pi.dwProcessId, arch_to_string(exePe.arch)));

    // Use NtCreateThreadEx / CreateRemoteThread so suspended process initializes cleanly and loads each DLL.
    bool allOk = true;
    for (const auto& item : dlls) {
        if (!item.enabled) continue;
        InjectionOptions itemOpts = defaultOpts;
        itemOpts.delayMs = item.delayMs;
        if (!item.customExportName.empty()) {
            itemOpts.customExportName = item.customExportName;
        }
        if (itemOpts.method == InjectionMethod::QueueUserAPC ||
            itemOpts.method == InjectionMethod::SetWindowsHookEx) {
            itemOpts.method = InjectionMethod::LoadLibraryNtCreateThreadEx;
        }

        const auto one = inject_dll(pi.dwProcessId, item.path, itemOpts);
        for (const auto& step : one.steps) {
            res.steps.push_back(step);
        }
        if (!one.success) {
            allOk = false;
            res.win32Error = one.win32Error;
            res.ntStatus = one.ntStatus;
            res.hint = one.hint;
        } else {
            res.remoteModuleHandle = one.remoteModuleHandle;
        }
    }

    ::ResumeThread(hMainThread.get());
    add_step(res, LogSeverity::Info, std::format("Resumed main thread of PID {}.", pi.dwProcessId));

    return finish(allOk, allOk
        ? std::format("Launched PID {} and loaded {} DLL(s).", pi.dwProcessId, enabledCount)
        : std::format("Launched PID {}, but one or more DLLs failed to load.", pi.dwProcessId));
}

InjectionResult eject_module(
    DWORD pid,
    uint64_t moduleBase,
    std::wstring_view moduleName) {
    const auto t0 = std::chrono::steady_clock::now();
    InjectionResult res;

    auto finish = [&](bool ok, std::string summary) {
        const auto t1 = std::chrono::steady_clock::now();
        res.elapsedMs = std::chrono::duration<double, std::milli>(t1 - t0).count();
        res.success = ok;
        res.summary = std::move(summary);
        return res;
    };

    auto procOpt = get_process_info(pid);
    if (!procOpt) {
        return finish(false, std::format("Process PID {} not found.", pid));
    }

    constexpr Arch kHostArch = current_process_arch();
    if (kHostArch == Arch::X64 && procOpt->arch == Arch::X86) {
        return eject_via_helper32(pid, moduleBase, moduleName);
    }

    if (moduleBase == 0 && !moduleName.empty()) {
        const std::string target = to_lower_ascii(wide_to_utf8(moduleName));
        for (const auto& m : enumerate_modules(pid)) {
            if (to_lower_ascii(m.name) == target) {
                moduleBase = m.baseAddress;
                break;
            }
        }
    }
    if (moduleBase == 0) {
        return finish(false, "Target module was not found in process.");
    }

    UniqueHandle hProcess(::OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_READ,
        FALSE, pid));
    if (!hProcess) {
        res.win32Error = ::GetLastError();
        res.hint = actionable_hint(res.win32Error, 0, procOpt->arch, procOpt->arch);
        return finish(false, std::format("OpenProcess failed: {}", format_win32_error(res.win32Error)));
    }

    const auto freeLib = resolve_free_library();
    if (freeLib == nullptr) {
        return finish(false, "Failed to resolve kernel32!FreeLibrary.");
    }

    UniqueHandle hThread;
    PVOID arg = reinterpret_cast<PVOID>(static_cast<uintptr_t>(moduleBase));
    if (auto ntCreate = resolve_nt_create_thread_ex()) {
        HANDLE raw = nullptr;
        const LONG st = ntCreate(&raw, THREAD_ALL_ACCESS, nullptr, hProcess.get(),
            reinterpret_cast<PVOID>(freeLib), arg, 0, 0, 0, 0, nullptr);
        res.ntStatus = st;
        if (st < 0 || raw == nullptr) {
            return finish(false, std::format("NtCreateThreadEx(FreeLibrary) failed: {}", format_ntstatus(st)));
        }
        hThread.reset(raw);
    } else {
        DWORD tid = 0;
        HANDLE raw = ::CreateRemoteThread(hProcess.get(), nullptr, 0, freeLib, arg, 0, &tid);
        if (raw == nullptr) {
            res.win32Error = ::GetLastError();
            return finish(false, std::format("CreateRemoteThread(FreeLibrary) failed: {}", format_win32_error(res.win32Error)));
        }
        hThread.reset(raw);
    }

    ::WaitForSingleObject(hThread.get(), 10000);
    const auto stillThere = find_module_by_base(pid, moduleBase);
    if (!stillThere) {
        add_step(res, LogSeverity::Success,
            std::format("Confirmed module at {} was unloaded from PID {}.", format_hex(moduleBase), pid));
        return finish(true, std::format("Unloaded module at {} from PID {}.", format_hex(moduleBase), pid));
    }

    add_step(res, LogSeverity::Warning,
        std::format("FreeLibrary returned, but module '{}' is still mapped (reference count > 1).", stillThere->name));
    return finish(false, "Module reference count may still be above zero.");
}

} // namespace qpi
