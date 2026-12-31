#pragma once

#include "core/types.hpp"
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace qpi {

[[nodiscard]] InjectionResult inject_dll(
    DWORD pid,
    const std::filesystem::path& dllPath,
    const InjectionOptions& opts);

[[nodiscard]] InjectionResult launch_and_inject(
    const std::filesystem::path& exePath,
    const std::wstring& args,
    const std::filesystem::path& workingDir,
    const std::vector<DllQueueItem>& dlls,
    const InjectionOptions& defaultOpts);

[[nodiscard]] InjectionResult eject_module(
    DWORD pid,
    uint64_t moduleBase,
    std::wstring_view moduleName = L"");

} // namespace qpi
