#include "core/error_utils.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <format>

namespace qpi {

std::wstring utf8_to_wide(std::string_view input) {
    if (input.empty()) return {};
    const int needed = ::MultiByteToWideChar(
        CP_UTF8, 0, input.data(), static_cast<int>(input.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<size_t>(needed), L'\0');
    ::MultiByteToWideChar(
        CP_UTF8, 0, input.data(), static_cast<int>(input.size()), out.data(), needed);
    return out;
}

std::string wide_to_utf8(std::wstring_view input) {
    if (input.empty()) return {};
    const int needed = ::WideCharToMultiByte(
        CP_UTF8, 0, input.data(), static_cast<int>(input.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    ::WideCharToMultiByte(
        CP_UTF8, 0, input.data(), static_cast<int>(input.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::string format_win32_error(DWORD code) {
    if (code == 0) return "No error (0x0)";
    LPWSTR buffer = nullptr;
    const DWORD len = ::FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
    std::string msg;
    if (len > 0 && buffer != nullptr) {
        msg = wide_to_utf8(std::wstring_view(buffer, len));
        ::LocalFree(buffer);
        while (!msg.empty() && (msg.back() == '\r' || msg.back() == '\n' || msg.back() == ' ')) {
            msg.pop_back();
        }
    } else {
        msg = "Unknown Win32 error";
    }
    return std::format("{} (Win32 {} / 0x{:08X})", msg, code, code);
}

std::string format_ntstatus(LONG status) {
    if (status == 0) return "STATUS_SUCCESS (0x00000000)";

    const HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
    LPWSTR buffer = nullptr;
    if (ntdll != nullptr) {
        const DWORD len = ::FormatMessageW(
            FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS,
            ntdll, static_cast<DWORD>(status), MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
            reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
        if (len > 0 && buffer != nullptr) {
            std::string msg = wide_to_utf8(std::wstring_view(buffer, len));
            ::LocalFree(buffer);
            while (!msg.empty() && (msg.back() == '\r' || msg.back() == '\n' || msg.back() == ' ')) {
                msg.pop_back();
            }
            return std::format("{} (NTSTATUS 0x{:08X})", msg, static_cast<uint32_t>(status));
        }
    }

    struct Fallback { LONG code; std::string_view name; };
    static constexpr std::array<Fallback, 6> kKnown{{
        { static_cast<LONG>(0xC0000022L), "STATUS_ACCESS_DENIED" },
        { static_cast<LONG>(0xC000007BL), "STATUS_INVALID_IMAGE_FORMAT" },
        { static_cast<LONG>(0xC0000135L), "STATUS_DLL_NOT_FOUND" },
        { static_cast<LONG>(0xC0000138L), "STATUS_ORDINAL_NOT_FOUND" },
        { static_cast<LONG>(0xC0000139L), "STATUS_ENTRYPOINT_NOT_FOUND" },
        { static_cast<LONG>(0xC0000005L), "STATUS_ACCESS_VIOLATION" },
    }};
    for (const auto& entry : kKnown) {
        if (entry.code == status) {
            return std::format("{} (NTSTATUS 0x{:08X})", entry.name, static_cast<uint32_t>(status));
        }
    }
    return std::format("NTSTATUS 0x{:08X}", static_cast<uint32_t>(status));
}

std::string actionable_hint(DWORD win32Err, LONG ntStatus, Arch targetArch, Arch dllArch) {
    if (targetArch != Arch::Unknown && dllArch != Arch::Unknown && targetArch != dllArch) {
        return std::format(
            "Rebuild the DLL for {} or pick a {} target process. You cannot load a {} DLL into a {} process.",
            arch_to_string(targetArch), arch_to_string(targetArch),
            arch_to_string(dllArch), arch_to_string(targetArch));
    }
    if (win32Err == ERROR_ACCESS_DENIED || ntStatus == static_cast<LONG>(0xC0000022L)) {
        return "Try relaunching QuickPrickInjector as Administrator. Protected (PPL) system processes block standard user-mode access.";
    }
    if (win32Err == ERROR_MOD_NOT_FOUND || ntStatus == static_cast<LONG>(0xC0000135L)) {
        return "A dependency DLL required by this module could not be found. Check the Imports tab in PE Inspector (e.g., VC++ Redistributable).";
    }
    if (win32Err == ERROR_BAD_EXE_FORMAT || ntStatus == static_cast<LONG>(0xC000007BL)) {
        return "Invalid or mismatched PE image format. Inspect the file in PE Inspector to verify its architecture and headers.";
    }
    if (win32Err == ERROR_PROC_NOT_FOUND || ntStatus == static_cast<LONG>(0xC0000139L)) {
        return "An imported function or requested export could not be resolved. Check the Exports/Imports tabs in PE Inspector.";
    }
    if (win32Err == ERROR_INVALID_PARAMETER) {
        return "Verify the target process is still running and the DLL path exists and is accessible.";
    }
    if (win32Err == WAIT_TIMEOUT) {
        return "The remote loader did not finish before timeout. The target may be paused, hung, or not entering an alertable state (for APC).";
    }
    return {};
}

std::string format_hex(uint64_t value, int width) {
    if (width <= 0) {
        return std::format("0x{:X}", value);
    }
    return std::format("0x{:0{}X}", value, width);
}

std::string format_bytes(uint64_t bytes) {
    if (bytes < 1024) return std::format("{} B", bytes);
    const double kb = static_cast<double>(bytes) / 1024.0;
    if (kb < 1024.0) return std::format("{:.1f} KB", kb);
    const double mb = kb / 1024.0;
    if (mb < 1024.0) return std::format("{:.2f} MB", mb);
    const double gb = mb / 1024.0;
    return std::format("{:.2f} GB", gb);
}

std::string to_lower_ascii(std::string_view s) {
    std::string out(s);
    std::ranges::transform(out, out.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return out;
}

bool icontains_ascii(std::string_view haystack, std::string_view needle) {
    if (needle.empty()) return true;
    if (needle.size() > haystack.size()) return false;
    auto it = std::search(
        haystack.begin(), haystack.end(),
        needle.begin(), needle.end(),
        [](char a, char b) {
            return std::tolower(static_cast<unsigned char>(a)) ==
                   std::tolower(static_cast<unsigned char>(b));
        });
    return it != haystack.end();
}

} // namespace qpi
