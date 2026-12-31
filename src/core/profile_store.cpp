#include "core/profile_store.hpp"
#include "core/error_utils.hpp"
#include "core/pe_inspector.hpp"

#include <nlohmann/json.hpp>
#include <Windows.h>
#include <algorithm>
#include <format>
#include <fstream>

namespace qpi {

namespace {

std::filesystem::path sanitize_filename(std::string_view name) {
    std::string out;
    out.reserve(name.size());
    for (char c : name) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == ' ') {
            out.push_back(c);
        } else {
            out.push_back('_');
        }
    }
    if (out.empty()) out = "profile";
    return std::filesystem::path(out + ".json");
}

} // namespace

std::filesystem::path profiles_directory() {
    std::wstring buf(MAX_PATH, L'\0');
    const DWORD len = ::GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
    buf.resize(len);
    const auto dir = std::filesystem::path(buf).parent_path() / L"profiles";
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    return dir;
}

bool save_profile(
    const InjectionProfile& profile,
    std::filesystem::path* outPath,
    std::string* outError) {
    const auto dir = profiles_directory();
    const auto filePath = dir / sanitize_filename(profile.name);

    nlohmann::json dllArr = nlohmann::json::array();
    for (const auto& d : profile.dlls) {
        dllArr.push_back({
            { "enabled", d.enabled },
            { "path", wide_to_utf8(d.path.wstring()) },
            { "delayMs", d.delayMs },
            { "customExportName", d.customExportName }
        });
    }

    nlohmann::json j{
        { "version", 1 },
        { "name", profile.name },
        { "targetProcessName", profile.targetProcessName },
        { "launchExePath", profile.launchExePath },
        { "launchArgs", profile.launchArgs },
        { "launchWorkingDir", profile.launchWorkingDir },
        { "options", {
            { "method", std::string(method_cli_name(profile.options.method)) },
            { "timeoutMs", profile.options.timeoutMs },
            { "delayMs", profile.options.delayMs },
            { "customExportName", profile.options.customExportName },
            { "verifyModuleLoaded", profile.options.verifyModuleLoaded }
        }},
        { "dlls", std::move(dllArr) }
    };

    std::ofstream out(filePath, std::ios::binary | std::ios::trunc);
    if (!out) {
        if (outError) *outError = "Failed to open profile file for writing.";
        return false;
    }
    out << j.dump(2);
    if (outPath) *outPath = filePath;
    return true;
}

std::optional<InjectionProfile> load_profile(const std::filesystem::path& path, std::string* outError) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        if (outError) *outError = "Failed to open profile file.";
        return std::nullopt;
    }
    try {
        const auto j = nlohmann::json::parse(in);
        InjectionProfile p;
        p.name = j.value("name", path.stem().string());
        p.targetProcessName = j.value("targetProcessName", std::string{});
        p.launchExePath = j.value("launchExePath", std::string{});
        p.launchArgs = j.value("launchArgs", std::string{});
        p.launchWorkingDir = j.value("launchWorkingDir", std::string{});
        if (j.contains("options") && j["options"].is_object()) {
            const auto& o = j["options"];
            p.options.method = method_from_cli_name(o.value("method", std::string("loadlib")));
            p.options.timeoutMs = o.value("timeoutMs", uint32_t{10000});
            p.options.delayMs = o.value("delayMs", uint32_t{0});
            p.options.customExportName = o.value("customExportName", std::string{});
            p.options.verifyModuleLoaded = o.value("verifyModuleLoaded", true);
        }
        if (j.contains("dlls") && j["dlls"].is_array()) {
            for (const auto& dj : j["dlls"]) {
                DllQueueItem item;
                item.enabled = dj.value("enabled", true);
                item.path = std::filesystem::path(utf8_to_wide(dj.value("path", std::string{})));
                item.delayMs = dj.value("delayMs", uint32_t{0});
                item.customExportName = dj.value("customExportName", std::string{});
                if (!item.path.empty()) {
                    item.cachedPe = inspect_pe_file(item.path);
                }
                p.dlls.push_back(std::move(item));
            }
        }
        return p;
    } catch (const std::exception& ex) {
        if (outError) *outError = ex.what();
        return std::nullopt;
    }
}

std::vector<std::pair<std::filesystem::path, InjectionProfile>> list_profiles() {
    std::vector<std::pair<std::filesystem::path, InjectionProfile>> list;
    const auto dir = profiles_directory();
    std::error_code ec;
    for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
        if (!entry.is_regular_file() || entry.path().extension() != L".json") continue;
        if (auto p = load_profile(entry.path())) {
            list.emplace_back(entry.path(), std::move(*p));
        }
    }
    std::ranges::sort(list, [](const auto& a, const auto& b) {
        return to_lower_ascii(a.second.name) < to_lower_ascii(b.second.name);
    });
    return list;
}

bool delete_profile(const std::filesystem::path& path) {
    std::error_code ec;
    return std::filesystem::remove(path, ec) && !ec;
}

std::string build_cli_command(
    const std::string& targetProcessName,
    DWORD targetPid,
    const std::string& launchExePath,
    const std::vector<DllQueueItem>& dlls,
    const InjectionOptions& opts) {
    std::string cmd = "QuickPrickCLI.exe inject";
    if (!launchExePath.empty()) {
        cmd += std::format(" --launch \"{}\"", launchExePath);
    } else if (targetPid != 0) {
        cmd += std::format(" --pid {}", targetPid);
    } else if (!targetProcessName.empty()) {
        cmd += std::format(" --process \"{}\"", targetProcessName);
    } else {
        cmd += " --process \"Target.exe\"";
    }

    for (const auto& d : dlls) {
        if (!d.enabled) continue;
        cmd += std::format(" --dll \"{}\"", wide_to_utf8(d.path.wstring()));
    }
    cmd += std::format(" --method {}", method_cli_name(opts.method));
    if (opts.delayMs > 0) {
        cmd += std::format(" --delay {}", opts.delayMs);
    }
    if (!opts.customExportName.empty()) {
        cmd += std::format(" --export \"{}\"", opts.customExportName);
    }
    return cmd;
}

} // namespace qpi
