#pragma once

#include <Windows.h>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace qpi {

enum class Arch : uint8_t {
    Unknown = 0,
    X86,
    X64,
    Arm64,
    Arm64EC
};

[[nodiscard]] constexpr std::string_view arch_to_string(Arch arch) noexcept {
    switch (arch) {
    case Arch::X86:     return "x86";
    case Arch::X64:     return "x64";
    case Arch::Arm64:   return "ARM64";
    case Arch::Arm64EC: return "ARM64EC";
    default:            return "Unknown";
    }
}

[[nodiscard]] constexpr Arch arch_from_string(std::string_view s) noexcept {
    if (s == "x86" || s == "X86" || s == "x32" || s == "32") return Arch::X86;
    if (s == "x64" || s == "X64" || s == "amd64" || s == "64") return Arch::X64;
    if (s == "arm64" || s == "ARM64") return Arch::Arm64;
    if (s == "arm64ec" || s == "ARM64EC") return Arch::Arm64EC;
    return Arch::Unknown;
}

[[nodiscard]] consteval Arch current_process_arch() noexcept {
#if defined(_M_X64)
    return Arch::X64;
#elif defined(_M_IX86)
    return Arch::X86;
#elif defined(_M_ARM64)
    return Arch::Arm64;
#else
    return Arch::Unknown;
#endif
}

enum class IntegrityLevel : uint8_t {
    Unknown = 0,
    Untrusted,
    Low,
    Medium,
    High,
    System,
    Protected
};

[[nodiscard]] constexpr std::string_view integrity_to_string(IntegrityLevel lvl) noexcept {
    switch (lvl) {
    case IntegrityLevel::Untrusted: return "Untrusted";
    case IntegrityLevel::Low:       return "Low";
    case IntegrityLevel::Medium:    return "Medium";
    case IntegrityLevel::High:      return "High";
    case IntegrityLevel::System:    return "System";
    case IntegrityLevel::Protected: return "Protected";
    default:                        return "Unknown";
    }
}

enum class InjectionMethod : uint8_t {
    LoadLibraryCreateRemoteThread = 0,
    LoadLibraryNtCreateThreadEx,
    QueueUserAPC,
    SetWindowsHookEx
};

[[nodiscard]] constexpr std::string_view method_to_string(InjectionMethod m) noexcept {
    switch (m) {
    case InjectionMethod::LoadLibraryCreateRemoteThread: return "CreateRemoteThread (LoadLibraryW)";
    case InjectionMethod::LoadLibraryNtCreateThreadEx:   return "NtCreateThreadEx (LoadLibraryW)";
    case InjectionMethod::QueueUserAPC:                  return "QueueUserAPC (Alertable Thread)";
    case InjectionMethod::SetWindowsHookEx:              return "SetWindowsHookEx (GUI Hook)";
    default:                                             return "Unknown";
    }
}

[[nodiscard]] constexpr std::string_view method_cli_name(InjectionMethod m) noexcept {
    switch (m) {
    case InjectionMethod::LoadLibraryCreateRemoteThread: return "loadlib";
    case InjectionMethod::LoadLibraryNtCreateThreadEx:   return "ntthread";
    case InjectionMethod::QueueUserAPC:                  return "apc";
    case InjectionMethod::SetWindowsHookEx:              return "hook";
    default:                                             return "loadlib";
    }
}

[[nodiscard]] constexpr InjectionMethod method_from_cli_name(std::string_view s) noexcept {
    if (s == "ntthread" || s == "nt") return InjectionMethod::LoadLibraryNtCreateThreadEx;
    if (s == "apc")                   return InjectionMethod::QueueUserAPC;
    if (s == "hook")                  return InjectionMethod::SetWindowsHookEx;
    return InjectionMethod::LoadLibraryCreateRemoteThread;
}

[[nodiscard]] constexpr std::string_view method_description(InjectionMethod m) noexcept {
    switch (m) {
    case InjectionMethod::LoadLibraryCreateRemoteThread:
        return "Recommended for beginners. Standard Win32 remote thread invoking LoadLibraryW. Works on virtually all processes.";
    case InjectionMethod::LoadLibraryNtCreateThreadEx:
        return "Uses ntdll!NtCreateThreadEx directly and reports exact NTSTATUS diagnostics. Great for Windows 11 diagnostics.";
    case InjectionMethod::QueueUserAPC:
        return "Queues an Asynchronous Procedure Call on target threads. Executes when a thread enters an alertable wait state.";
    case InjectionMethod::SetWindowsHookEx:
        return "Uses Windows WH_GETMESSAGE hook to load a DLL into a GUI window thread. Requires an exported hook procedure.";
    default:
        return "";
    }
}

enum class CompatibilityStatus : uint8_t {
    Ready = 0,
    ReadyViaHelper32,
    ArchMismatch,
    NotADll,
    InvalidPe,
    ProcessNotFound,
    AccessDeniedElevationNeeded,
    ProtectedProcess,
    FileNotFound,
    Helper32Missing
};

[[nodiscard]] constexpr std::string_view compat_status_to_string(CompatibilityStatus s) noexcept {
    switch (s) {
    case CompatibilityStatus::Ready:                       return "Ready";
    case CompatibilityStatus::ReadyViaHelper32:            return "Ready (via 32-bit Helper)";
    case CompatibilityStatus::ArchMismatch:                return "Architecture Mismatch";
    case CompatibilityStatus::NotADll:                     return "Not a DLL";
    case CompatibilityStatus::InvalidPe:                   return "Invalid PE File";
    case CompatibilityStatus::ProcessNotFound:             return "Process Not Found";
    case CompatibilityStatus::AccessDeniedElevationNeeded: return "Access Denied (Run as Admin)";
    case CompatibilityStatus::ProtectedProcess:            return "Protected Process (PPL)";
    case CompatibilityStatus::FileNotFound:                return "File Not Found";
    case CompatibilityStatus::Helper32Missing:             return "32-bit Helper Missing";
    default:                                               return "Unknown";
    }
}

struct ErrorInfo {
    DWORD win32Code = 0;
    LONG ntStatus = 0;
    std::string message;
};

struct PeSectionInfo {
    std::string name;
    uint32_t virtualAddress = 0;
    uint32_t virtualSize = 0;
    uint32_t rawDataOffset = 0;
    uint32_t rawDataSize = 0;
    uint32_t characteristics = 0;
    double entropy = 0.0;

    [[nodiscard]] bool readable() const noexcept { return (characteristics & IMAGE_SCN_MEM_READ) != 0; }
    [[nodiscard]] bool writable() const noexcept { return (characteristics & IMAGE_SCN_MEM_WRITE) != 0; }
    [[nodiscard]] bool executable() const noexcept { return (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0; }
};

struct PeImportEntry {
    std::string name;
    uint16_t ordinal = 0;
    bool byOrdinal = false;
};

struct PeImportModule {
    std::string moduleName;
    std::vector<PeImportEntry> functions;
};

struct PeExportInfo {
    std::string name;
    uint16_t ordinal = 0;
    uint32_t rva = 0;
    bool forwarded = false;
    std::string forwarderName;
};

struct PeInfo {
    bool valid = false;
    bool fileExists = false;
    bool isDll = false;
    bool isPe32Plus = false;
    bool hasRelocations = false;
    bool hasTlsCallbacks = false;
    bool isDotNetAssembly = false;
    bool hasAuthenticodeSignature = false;
    bool aslrEnabled = false;
    bool depEnabled = false;
    bool cfgEnabled = false;
    Arch arch = Arch::Unknown;
    uint16_t machine = 0;
    uint16_t subsystem = 0;
    uint32_t timeDateStamp = 0;
    uint32_t entryPointRva = 0;
    uint64_t imageBase = 0;
    uint32_t sizeOfImage = 0;
    uint64_t fileSize = 0;
    std::filesystem::path filePath;
    std::string errorMessage;
    std::vector<PeSectionInfo> sections;
    std::vector<PeImportModule> imports;
    std::vector<PeExportInfo> exports;
};

struct ProcessInfo {
    DWORD pid = 0;
    DWORD parentPid = 0;
    DWORD sessionId = 0;
    Arch arch = Arch::Unknown;
    IntegrityLevel integrity = IntegrityLevel::Unknown;
    bool isProtected = false;
    bool canOpenQuery = false;
    bool canOpenInject = false;
    DWORD accessError = 0;
    std::string name;
    std::string windowTitle;
    std::string fullPath;
};

struct ModuleInfo {
    uint64_t baseAddress = 0;
    uint32_t size = 0;
    std::string name;
    std::string fullPath;
};

struct CompatibilityReport {
    CompatibilityStatus status = CompatibilityStatus::InvalidPe;
    bool canInject = false;
    bool usesHelper32 = false;
    bool needsElevation = false;
    Arch processArch = Arch::Unknown;
    Arch dllArch = Arch::Unknown;
    std::string summary;
    std::string recommendation;
    PeInfo peInfo;
    ProcessInfo processInfo;
};

struct InjectionOptions {
    InjectionMethod method = InjectionMethod::LoadLibraryCreateRemoteThread;
    uint32_t timeoutMs = 10000;
    uint32_t delayMs = 0;
    std::string customExportName;
    bool verifyModuleLoaded = true;
};

enum class LogSeverity : uint8_t {
    Debug = 0,
    Info,
    Success,
    Warning,
    Error
};

struct InjectionStepLog {
    LogSeverity severity = LogSeverity::Info;
    std::string message;
};

struct InjectionResult {
    bool success = false;
    uint64_t remoteModuleHandle = 0;
    DWORD win32Error = 0;
    LONG ntStatus = 0;
    double elapsedMs = 0.0;
    std::string summary;
    std::string hint;
    std::vector<InjectionStepLog> steps;
};

struct DllQueueItem {
    bool enabled = true;
    std::filesystem::path path;
    uint32_t delayMs = 0;
    std::string customExportName;
    PeInfo cachedPe;
};

struct InjectionProfile {
    std::string name;
    std::string targetProcessName;
    std::string launchExePath;
    std::string launchArgs;
    std::string launchWorkingDir;
    InjectionOptions options;
    std::vector<DllQueueItem> dlls;
};

} // namespace qpi
