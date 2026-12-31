#pragma once

#include "core/types.hpp"
#include <Windows.h>
#include <string>
#include <string_view>

namespace qpi {

[[nodiscard]] bool is_current_process_elevated() noexcept;
bool enable_debug_privilege(std::string* outError = nullptr);
[[nodiscard]] IntegrityLevel query_process_integrity(HANDLE hProcess) noexcept;
[[nodiscard]] bool is_process_protected(HANDLE hProcess) noexcept;
bool relaunch_self_elevated(std::wstring_view args = L"");

} // namespace qpi
