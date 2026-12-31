#include "core/cross_arch_bridge.hpp"
#include "core/error_utils.hpp"
#include "core/raii.hpp"

#include <nlohmann/json.hpp>
#include <chrono>
#include <format>
#include <string>

namespace qpi {

namespace {

std::filesystem::path current_exe_dir() {
    std::wstring buf(MAX_PATH, L'\0');
    DWORD len = ::GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    while (len >= buf.size() && buf.size() < 32768) {
        buf.resize(buf.size() * 2);
        len = ::GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    }
    buf.resize(len);
    return std::filesystem::path(buf).parent_path();
}

InjectionResult run_helper32_json(const nlohmann::json& request) {
    const auto t0 = std::chrono::steady_clock::now();
    InjectionResult res;

    std::filesystem::path helperPath;
    if (!is_helper32_available(&helperPath)) {
        res.summary = "QuickPrickHelper32.exe not found.";
        res.hint = "Place QuickPrickHelper32.exe alongside QuickPrickInjector.exe.";
        res.steps.push_back({ LogSeverity::Error, res.summary });
        return res;
    }

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE rawChildStdinRead = nullptr, rawChildStdinWrite = nullptr;
    HANDLE rawChildStdoutRead = nullptr, rawChildStdoutWrite = nullptr;
    if (!::CreatePipe(&rawChildStdinRead, &rawChildStdinWrite, &sa, 0) ||
        !::CreatePipe(&rawChildStdoutRead, &rawChildStdoutWrite, &sa, 0)) {
        res.win32Error = ::GetLastError();
        res.summary = std::format("Failed to create helper32 IPC pipes: {}", format_win32_error(res.win32Error));
        return res;
    }

    UniqueHandle childStdinRead(rawChildStdinRead);
    UniqueHandle childStdinWrite(rawChildStdinWrite);
    UniqueHandle childStdoutRead(rawChildStdoutRead);
    UniqueHandle childStdoutWrite(rawChildStdoutWrite);

    ::SetHandleInformation(childStdinWrite.get(), HANDLE_FLAG_INHERIT, 0);
    ::SetHandleInformation(childStdoutRead.get(), HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = childStdinRead.get();
    si.hStdOutput = childStdoutWrite.get();
    si.hStdError = childStdoutWrite.get();

    PROCESS_INFORMATION pi{};
    std::wstring cmdLine = L"\"" + helperPath.wstring() + L"\"";
    if (!::CreateProcessW(
            helperPath.c_str(), cmdLine.data(), nullptr, nullptr, TRUE,
            CREATE_NO_WINDOW, nullptr, helperPath.parent_path().c_str(), &si, &pi)) {
        res.win32Error = ::GetLastError();
        res.summary = std::format("Failed to launch QuickPrickHelper32.exe: {}", format_win32_error(res.win32Error));
        return res;
    }

    UniqueHandle hProc(pi.hProcess);
    UniqueHandle hThread(pi.hThread);

    // Close child ends in parent so EOF propagates cleanly.
    childStdinRead.reset();
    childStdoutWrite.reset();

    const std::string payload = request.dump();
    DWORD written = 0;
    ::WriteFile(childStdinWrite.get(), payload.data(), static_cast<DWORD>(payload.size()), &written, nullptr);
    childStdinWrite.reset();

    std::string stdoutBuf;
    char chunk[4096];
    DWORD readBytes = 0;
    while (::ReadFile(childStdoutRead.get(), chunk, sizeof(chunk), &readBytes, nullptr) && readBytes > 0) {
        stdoutBuf.append(chunk, readBytes);
    }

    ::WaitForSingleObject(hProc.get(), 30000);
    const auto t1 = std::chrono::steady_clock::now();
    const double elapsed = std::chrono::duration<double, std::milli>(t1 - t0).count();

    if (stdoutBuf.empty()) {
        res.elapsedMs = elapsed;
        res.summary = "QuickPrickHelper32.exe exited without returning a response.";
        res.steps.push_back({ LogSeverity::Error, res.summary });
        return res;
    }

    try {
        const auto j = nlohmann::json::parse(stdoutBuf);
        res.success = j.value("success", false);
        res.remoteModuleHandle = j.value("remoteModuleHandle", uint64_t{0});
        res.win32Error = j.value("win32Error", DWORD{0});
        res.ntStatus = j.value("ntStatus", LONG{0});
        res.elapsedMs = j.value("elapsedMs", elapsed);
        res.summary = j.value("summary", std::string{});
        res.hint = j.value("hint", std::string{});
        if (j.contains("steps") && j["steps"].is_array()) {
            for (const auto& s : j["steps"]) {
                const int sev = s.value("severity", static_cast<int>(LogSeverity::Info));
                res.steps.push_back({
                    static_cast<LogSeverity>(sev),
                    s.value("message", std::string{})
                });
            }
        }
    } catch (const std::exception& ex) {
        res.elapsedMs = elapsed;
        res.summary = std::format("Failed to parse QuickPrickHelper32 response: {}", ex.what());
        res.steps.push_back({ LogSeverity::Error, res.summary });
    }
    return res;
}

} // namespace

bool is_helper32_available(std::filesystem::path* outPath) {
    const auto exeDir = current_exe_dir();
    std::error_code ec;
    const std::filesystem::path direct = exeDir / L"QuickPrickHelper32.exe";
    if (std::filesystem::exists(direct, ec) && !ec) {
        if (outPath) *outPath = direct;
        return true;
    }
    const std::filesystem::path devFallback = exeDir.parent_path() / L"x86" / L"QuickPrickHelper32.exe";
    if (std::filesystem::exists(devFallback, ec) && !ec) {
        if (outPath) *outPath = devFallback;
        return true;
    }
    return false;
}

InjectionResult inject_via_helper32(
    DWORD pid,
    const std::filesystem::path& dllPath,
    const InjectionOptions& opts) {
    nlohmann::json req{
        { "action", "inject" },
        { "pid", pid },
        { "dllPath", wide_to_utf8(dllPath.wstring()) },
        { "method", static_cast<int>(opts.method) },
        { "timeoutMs", opts.timeoutMs },
        { "delayMs", opts.delayMs },
        { "customExportName", opts.customExportName },
        { "verifyModuleLoaded", opts.verifyModuleLoaded }
    };
    auto res = run_helper32_json(req);
    res.steps.insert(res.steps.begin(), {
        LogSeverity::Info,
        std::format("Delegated x86 target PID {} to native 32-bit QuickPrickHelper32.exe", pid)
    });
    return res;
}

InjectionResult eject_via_helper32(
    DWORD pid,
    uint64_t moduleBase,
    std::wstring_view moduleName) {
    nlohmann::json req{
        { "action", "eject" },
        { "pid", pid },
        { "moduleBase", moduleBase },
        { "moduleName", wide_to_utf8(moduleName) }
    };
    return run_helper32_json(req);
}

} // namespace qpi
