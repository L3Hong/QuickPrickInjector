#pragma once

#include "core/types.hpp"
#include <filesystem>
#include <optional>
#include <vector>

namespace qpi {

[[nodiscard]] std::vector<ProcessInfo> enumerate_processes();
[[nodiscard]] std::optional<ProcessInfo> get_process_info(DWORD pid);
[[nodiscard]] std::vector<ModuleInfo> enumerate_modules(DWORD pid);
[[nodiscard]] CompatibilityReport check_compatibility(DWORD pid, const std::filesystem::path& dllPath);

} // namespace qpi
