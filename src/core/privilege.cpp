#include "core/privilege.hpp"
#include "core/error_utils.hpp"
#include "core/raii.hpp"

#include <shellapi.h>
#include <vector>

namespace qpi {

bool is_current_process_elevated() noexcept {
    HANDLE rawToken = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &rawToken)) {
        return false;
    }
    UniqueHandle token(rawToken);
    TOKEN_ELEVATION elev{};
    DWORD retLen = 0;
    if (!::GetTokenInformation(token.get(), TokenElevation, &elev, sizeof(elev), &retLen)) {
        return false;
    }
    return elev.TokenIsElevated != 0;
}

bool enable_debug_privilege(std::string* outError) {
    HANDLE rawToken = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &rawToken)) {
        if (outError) *outError = format_win32_error(::GetLastError());
        return false;
    }
    UniqueHandle token(rawToken);

    LUID luid{};
    if (!::LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) {
        if (outError) *outError = format_win32_error(::GetLastError());
        return false;
    }

    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    ::SetLastError(ERROR_SUCCESS);
    if (!::AdjustTokenPrivileges(token.get(), FALSE, &tp, sizeof(tp), nullptr, nullptr)) {
        if (outError) *outError = format_win32_error(::GetLastError());
        return false;
    }
    const DWORD err = ::GetLastError();
    if (err == ERROR_NOT_ALL_ASSIGNED) {
        if (outError) *outError = "SeDebugPrivilege is not held by the current token (run as Administrator).";
        return false;
    }
    return true;
}

IntegrityLevel query_process_integrity(HANDLE hProcess) noexcept {
    if (hProcess == nullptr) return IntegrityLevel::Unknown;
    HANDLE rawToken = nullptr;
    if (!::OpenProcessToken(hProcess, TOKEN_QUERY, &rawToken)) {
        return IntegrityLevel::Unknown;
    }
    UniqueHandle token(rawToken);

    DWORD needed = 0;
    ::GetTokenInformation(token.get(), TokenIntegrityLevel, nullptr, 0, &needed);
    if (needed == 0) return IntegrityLevel::Unknown;

    std::vector<BYTE> buf(needed);
    if (!::GetTokenInformation(token.get(), TokenIntegrityLevel, buf.data(), needed, &needed)) {
        return IntegrityLevel::Unknown;
    }

    const auto* til = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(buf.data());
    const PUCHAR countPtr = ::GetSidSubAuthorityCount(til->Label.Sid);
    if (countPtr == nullptr || *countPtr == 0) return IntegrityLevel::Unknown;
    const DWORD rid = *::GetSidSubAuthority(til->Label.Sid, static_cast<DWORD>(*countPtr - 1));

    if (rid >= SECURITY_MANDATORY_PROTECTED_PROCESS_RID) return IntegrityLevel::Protected;
    if (rid >= SECURITY_MANDATORY_SYSTEM_RID)            return IntegrityLevel::System;
    if (rid >= SECURITY_MANDATORY_HIGH_RID)              return IntegrityLevel::High;
    if (rid >= SECURITY_MANDATORY_MEDIUM_RID)            return IntegrityLevel::Medium;
    if (rid >= SECURITY_MANDATORY_LOW_RID)               return IntegrityLevel::Low;
    return IntegrityLevel::Untrusted;
}

bool is_process_protected(HANDLE hProcess) noexcept {
    if (hProcess == nullptr) return false;
    struct ProtectionInfo {
        UCHAR level;
    };
    using NtQueryInformationProcessFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static const auto fn = reinterpret_cast<NtQueryInformationProcessFn>(
        ::GetProcAddress(::GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
    if (fn == nullptr) return false;
    ProtectionInfo info{};
    constexpr ULONG kProcessProtectionInformation = 61;
    const LONG st = fn(hProcess, kProcessProtectionInformation, &info, sizeof(info), nullptr);
    return st >= 0 && info.level != 0;
}

bool relaunch_self_elevated(std::wstring_view args) {
    std::wstring exePath(MAX_PATH, L'\0');
    DWORD len = ::GetModuleFileNameW(nullptr, exePath.data(), static_cast<DWORD>(exePath.size()));
    while (len >= exePath.size() && exePath.size() < 32768) {
        exePath.resize(exePath.size() * 2);
        len = ::GetModuleFileNameW(nullptr, exePath.data(), static_cast<DWORD>(exePath.size()));
    }
    exePath.resize(len);

    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = L"runas";
    sei.lpFile = exePath.c_str();
    std::wstring params(args);
    sei.lpParameters = params.empty() ? nullptr : params.c_str();
    sei.nShow = SW_SHOWNORMAL;

    if (!::ShellExecuteExW(&sei)) {
        return false;
    }
    if (sei.hProcess != nullptr) {
        ::CloseHandle(sei.hProcess);
    }
    return true;
}

} // namespace qpi
