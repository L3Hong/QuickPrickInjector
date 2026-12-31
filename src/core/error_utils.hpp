#pragma once

#include "core/types.hpp"
#include <Windows.h>
#include <string>
#include <string_view>

namespace qpi {

[[nodiscard]] std::wstring utf8_to_wide(std::string_view input);
[[nodiscard]] std::string wide_to_utf8(std::wstring_view input);

[[nodiscard]] std::string format_win32_error(DWORD code);
[[nodiscard]] std::string format_ntstatus(LONG status);

[[nodiscard]] std::string actionable_hint(DWORD win32Err, LONG ntStatus, Arch targetArch, Arch dllArch);

[[nodiscard]] std::string format_hex(uint64_t value, int width = 0);
[[nodiscard]] std::string format_bytes(uint64_t bytes);
[[nodiscard]] std::string to_lower_ascii(std::string_view s);
[[nodiscard]] bool icontains_ascii(std::string_view haystack, std::string_view needle);

} // namespace qpi
