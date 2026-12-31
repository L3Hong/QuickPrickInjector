#pragma once

#include "core/types.hpp"
#include <filesystem>
#include <string_view>

namespace qpi {

[[nodiscard]] bool is_helper32_available(std::filesystem::path* outPath = nullptr);
[[nodiscard]] InjectionResult inject_via_helper32(
    DWORD pid,
    const std::filesystem::path& dllPath,
    const InjectionOptions& opts);
[[nodiscard]] InjectionResult eject_via_helper32(
    DWORD pid,
    uint64_t moduleBase,
    std::wstring_view moduleName);

} // namespace qpi
