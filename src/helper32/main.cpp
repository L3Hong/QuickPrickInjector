#include "core/error_utils.hpp"
#include "core/injector_engine.hpp"
#include "core/privilege.hpp"

#include <nlohmann/json.hpp>
#include <iostream>
#include <string>

namespace {

nlohmann::json result_to_json(const qpi::InjectionResult& res) {
    nlohmann::json steps = nlohmann::json::array();
    for (const auto& s : res.steps) {
        steps.push_back({
            { "severity", static_cast<int>(s.severity) },
            { "message", s.message }
        });
    }
    return {
        { "success", res.success },
        { "remoteModuleHandle", res.remoteModuleHandle },
        { "win32Error", res.win32Error },
        { "ntStatus", res.ntStatus },
        { "elapsedMs", res.elapsedMs },
        { "summary", res.summary },
        { "hint", res.hint },
        { "steps", std::move(steps) }
    };
}

} // namespace

int wmain() {
    static_assert(qpi::current_process_arch() == qpi::Arch::X86, "QuickPrickHelper32 must be built for x86.");

    std::string input((std::istreambuf_iterator<char>(std::cin)), std::istreambuf_iterator<char>());
    if (input.empty()) {
        nlohmann::json err{
            { "success", false },
            { "summary", "No JSON command received on stdin." }
        };
        std::cout << err.dump() << std::endl;
        return 1;
    }

    qpi::enable_debug_privilege(nullptr);

    try {
        const auto req = nlohmann::json::parse(input);
        const std::string action = req.value("action", std::string{});

        if (action == "inject") {
            const DWORD pid = req.value("pid", DWORD{0});
            const std::filesystem::path dllPath(qpi::utf8_to_wide(req.value("dllPath", std::string{})));
            qpi::InjectionOptions opts;
            opts.method = static_cast<qpi::InjectionMethod>(req.value("method", 0));
            opts.timeoutMs = req.value("timeoutMs", uint32_t{10000});
            opts.delayMs = req.value("delayMs", uint32_t{0});
            opts.customExportName = req.value("customExportName", std::string{});
            opts.verifyModuleLoaded = req.value("verifyModuleLoaded", true);

            const auto res = qpi::inject_dll(pid, dllPath, opts);
            std::cout << result_to_json(res).dump() << std::endl;
            return res.success ? 0 : 1;
        }

        if (action == "eject") {
            const DWORD pid = req.value("pid", DWORD{0});
            const uint64_t base = req.value("moduleBase", uint64_t{0});
            const std::wstring name = qpi::utf8_to_wide(req.value("moduleName", std::string{}));
            const auto res = qpi::eject_module(pid, base, name);
            std::cout << result_to_json(res).dump() << std::endl;
            return res.success ? 0 : 1;
        }

        nlohmann::json err{
            { "success", false },
            { "summary", std::string("Unknown helper32 action: ") + action }
        };
        std::cout << err.dump() << std::endl;
        return 1;
    } catch (const std::exception& ex) {
        nlohmann::json err{
            { "success", false },
            { "summary", std::string("Helper32 JSON error: ") + ex.what() }
        };
        std::cout << err.dump() << std::endl;
        return 1;
    }
}
