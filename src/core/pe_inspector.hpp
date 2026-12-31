#pragma once

#include "core/types.hpp"
#include <filesystem>
#include <string_view>

namespace qpi {

[[nodiscard]] PeInfo inspect_pe_file(const std::filesystem::path& path);
[[nodiscard]] std::string_view pe_subsystem_to_string(uint16_t subsystem) noexcept;

} // namespace qpi
