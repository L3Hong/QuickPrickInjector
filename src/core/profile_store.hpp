#pragma once

#include "core/types.hpp"
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace qpi {

[[nodiscard]] std::filesystem::path profiles_directory();
bool save_profile(const InjectionProfile& profile, std::filesystem::path* outPath = nullptr, std::string* outError = nullptr);
[[nodiscard]] std::optional<InjectionProfile> load_profile(const std::filesystem::path& path, std::string* outError = nullptr);
[[nodiscard]] std::vector<std::pair<std::filesystem::path, InjectionProfile>> list_profiles();
bool delete_profile(const std::filesystem::path& path);

[[nodiscard]] std::string build_cli_command(
    const std::string& targetProcessName,
    DWORD targetPid,
    const std::string& launchExePath,
    const std::vector<DllQueueItem>& dlls,
    const InjectionOptions& opts);

} // namespace qpi
