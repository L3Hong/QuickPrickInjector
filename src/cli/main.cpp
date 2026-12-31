#include "core/error_utils.hpp"
#include "core/injector_engine.hpp"
#include "core/pe_inspector.hpp"
#include "core/privilege.hpp"
#include "core/process_manager.hpp"
#include "core/profile_store.hpp"

#include <nlohmann/json.hpp>
#include <algorithm>
#include <cstdlib>
#include <format>
#include <print>
#include <string>
#include <string_view>
#include <vector>

namespace {

void print_usage() {
    std::println("QuickPrickCLI v1.0.0 (C++23/26 Native x64 + x86 Helper)");
    std::println("Usage:");
    std::println("  QuickPrickCLI list [--filter <name>] [--arch x86|x64] [--json]");
    std::println("  QuickPrickCLI inspect <dll_or_exe> [--json]");
    std::println("  QuickPrickCLI inject (--pid <pid> | --process <name> | --launch <exe>) --dll <path> [--method loadlib|ntthread|apc|hook] [--export <fn>] [--delay <ms>] [--json]");
    std::println("  QuickPrickCLI eject --pid <pid> --module <name_or_hex_base> [--json]");
    std::println("  QuickPrickCLI profile run <profile.json> [--json]");
}

nlohmann::json result_to_json(const qpi::InjectionResult& res) {
    nlohmann::json steps = nlohmann::json::array();
    for (const auto& s : res.steps) {
        steps.push_back({ { "severity", static_cast<int>(s.severity) }, { "message", s.message } });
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

int cmd_list(const std::vector<std::string>& args) {
    std::string filter;
    qpi::Arch archFilter = qpi::Arch::Unknown;
    bool jsonOut = false;

    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--filter" && i + 1 < args.size()) filter = args[++i];
        else if (args[i] == "--arch" && i + 1 < args.size()) archFilter = qpi::arch_from_string(args[++i]);
        else if (args[i] == "--json") jsonOut = true;
    }

    auto procs = qpi::enumerate_processes();
    std::vector<qpi::ProcessInfo> filtered;
    for (const auto& p : procs) {
        if (archFilter != qpi::Arch::Unknown && p.arch != archFilter) continue;
        if (!filter.empty() &&
            !qpi::icontains_ascii(p.name, filter) &&
            !qpi::icontains_ascii(p.windowTitle, filter)) {
            continue;
        }
        filtered.push_back(p);
    }

    if (jsonOut) {
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& p : filtered) {
            arr.push_back({
                { "pid", p.pid },
                { "name", p.name },
                { "arch", std::string(qpi::arch_to_string(p.arch)) },
                { "integrity", std::string(qpi::integrity_to_string(p.integrity)) },
                { "protected", p.isProtected },
                { "windowTitle", p.windowTitle },
                { "path", p.fullPath }
            });
        }
        std::println("{}", arr.dump(2));
        return 0;
    }

    std::println("{:>7}  {:>7}  {:>9}  {:<28}  {}", "PID", "Arch", "Integrity", "Name", "Window Title");
    std::println("{}", std::string(84, '-'));
    for (const auto& p : filtered) {
        std::println("{:>7}  {:>7}  {:>9}  {:<28}  {}",
            p.pid,
            qpi::arch_to_string(p.arch),
            qpi::integrity_to_string(p.integrity),
            p.name.substr(0, 28),
            p.windowTitle);
    }
    std::println("\nTotal: {} process(es)", filtered.size());
    return 0;
}

int cmd_inspect(const std::vector<std::string>& args) {
    if (args.empty()) {
        std::println(stderr, "Error: missing file path for inspect.");
        return 1;
    }
    bool jsonOut = false;
    std::string target;
    for (const auto& a : args) {
        if (a == "--json") jsonOut = true;
        else if (target.empty()) target = a;
    }
    const auto pe = qpi::inspect_pe_file(qpi::utf8_to_wide(target));
    if (jsonOut) {
        nlohmann::json secs = nlohmann::json::array();
        for (const auto& s : pe.sections) {
            secs.push_back({
                { "name", s.name },
                { "virtualAddress", s.virtualAddress },
                { "virtualSize", s.virtualSize },
                { "rawSize", s.rawDataSize },
                { "entropy", s.entropy }
            });
        }
        nlohmann::json exps = nlohmann::json::array();
        for (const auto& e : pe.exports) {
            exps.push_back({ { "ordinal", e.ordinal }, { "name", e.name }, { "rva", e.rva } });
        }
        nlohmann::json imps = nlohmann::json::array();
        for (const auto& m : pe.imports) {
            imps.push_back({ { "module", m.moduleName }, { "count", m.functions.size() } });
        }
        nlohmann::json j{
            { "valid", pe.valid },
            { "fileExists", pe.fileExists },
            { "isDll", pe.isDll },
            { "arch", std::string(qpi::arch_to_string(pe.arch)) },
            { "isPe32Plus", pe.isPe32Plus },
            { "entryPointRva", pe.entryPointRva },
            { "imageBase", pe.imageBase },
            { "sizeOfImage", pe.sizeOfImage },
            { "fileSize", pe.fileSize },
            { "hasTlsCallbacks", pe.hasTlsCallbacks },
            { "isDotNet", pe.isDotNetAssembly },
            { "hasSignature", pe.hasAuthenticodeSignature },
            { "aslr", pe.aslrEnabled },
            { "dep", pe.depEnabled },
            { "cfg", pe.cfgEnabled },
            { "errorMessage", pe.errorMessage },
            { "sections", std::move(secs) },
            { "imports", std::move(imps) },
            { "exports", std::move(exps) }
        };
        std::println("{}", j.dump(2));
        return pe.valid ? 0 : 1;
    }

    if (!pe.valid) {
        std::println(stderr, "Invalid PE: {}", pe.errorMessage);
        return 1;
    }
    std::println("File:       {}", qpi::wide_to_utf8(pe.filePath.wstring()));
    std::println("Type:       {}", pe.isDll ? "DLL (Dynamic Link Library)" : "Executable (EXE)");
    std::println("Arch:       {} ({})", qpi::arch_to_string(pe.arch), pe.isPe32Plus ? "PE32+" : "PE32");
    std::println("Subsystem:  {}", qpi::pe_subsystem_to_string(pe.subsystem));
    std::println("EntryPoint: {}", qpi::format_hex(pe.entryPointRva));
    std::println("ImageBase:  {}", qpi::format_hex(pe.imageBase));
    std::println("Size:       {} (image: {})", qpi::format_bytes(pe.fileSize), qpi::format_bytes(pe.sizeOfImage));
    std::println("Flags:      ASLR={} DEP={} CFG={} TLS={} .NET={} Signed={}",
        pe.aslrEnabled, pe.depEnabled, pe.cfgEnabled, pe.hasTlsCallbacks,
        pe.isDotNetAssembly, pe.hasAuthenticodeSignature);
    std::println("Sections:   {} | Imports: {} module(s) | Exports: {}",
        pe.sections.size(), pe.imports.size(), pe.exports.size());
    return 0;
}

int cmd_inject(const std::vector<std::string>& args) {
    DWORD pid = 0;
    std::string procName;
    std::string launchExe;
    std::vector<std::filesystem::path> dlls;
    qpi::InjectionOptions opts;
    bool jsonOut = false;

    for (size_t i = 0; i < args.size(); ++i) {
        const auto& a = args[i];
        if (a == "--pid" && i + 1 < args.size()) pid = static_cast<DWORD>(std::stoul(args[++i]));
        else if (a == "--process" && i + 1 < args.size()) procName = args[++i];
        else if (a == "--launch" && i + 1 < args.size()) launchExe = args[++i];
        else if (a == "--dll" && i + 1 < args.size()) dlls.emplace_back(qpi::utf8_to_wide(args[++i]));
        else if (a == "--method" && i + 1 < args.size()) opts.method = qpi::method_from_cli_name(args[++i]);
        else if (a == "--export" && i + 1 < args.size()) opts.customExportName = args[++i];
        else if (a == "--delay" && i + 1 < args.size()) opts.delayMs = static_cast<uint32_t>(std::stoul(args[++i]));
        else if (a == "--timeout" && i + 1 < args.size()) opts.timeoutMs = static_cast<uint32_t>(std::stoul(args[++i]));
        else if (a == "--json") jsonOut = true;
    }

    if (dlls.empty()) {
        std::println(stderr, "Error: at least one --dll <path> is required.");
        return 1;
    }

    qpi::enable_debug_privilege(nullptr);

    if (!launchExe.empty()) {
        std::vector<qpi::DllQueueItem> queue;
        for (const auto& d : dlls) {
            queue.push_back({ true, d, opts.delayMs, opts.customExportName, {} });
        }
        const auto res = qpi::launch_and_inject(qpi::utf8_to_wide(launchExe), L"", {}, queue, opts);
        if (jsonOut) {
            std::println("{}", result_to_json(res).dump(2));
        } else {
            for (const auto& s : res.steps) std::println("  - {}", s.message);
            std::println("{}: {} ({:.1f} ms)", res.success ? "SUCCESS" : "FAILED", res.summary, res.elapsedMs);
            if (!res.hint.empty()) std::println("Hint: {}", res.hint);
        }
        return res.success ? 0 : 1;
    }

    if (pid == 0 && !procName.empty()) {
        const std::string target = qpi::to_lower_ascii(procName);
        for (const auto& p : qpi::enumerate_processes()) {
            if (qpi::to_lower_ascii(p.name) == target) {
                pid = p.pid;
                break;
            }
        }
        if (pid == 0) {
            std::println(stderr, "Error: process '{}' not found.", procName);
            return 1;
        }
    }

    if (pid == 0) {
        std::println(stderr, "Error: specify --pid, --process, or --launch.");
        return 1;
    }

    bool allOk = true;
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& d : dlls) {
        const auto res = qpi::inject_dll(pid, d, opts);
        if (!res.success) allOk = false;
        if (jsonOut) {
            arr.push_back(result_to_json(res));
        } else {
            for (const auto& s : res.steps) std::println("  - {}", s.message);
            std::println("{}: {} ({:.1f} ms)", res.success ? "SUCCESS" : "FAILED", res.summary, res.elapsedMs);
            if (!res.hint.empty()) std::println("Hint: {}", res.hint);
        }
    }
    if (jsonOut) {
        std::println("{}", arr.size() == 1 ? arr[0].dump(2) : arr.dump(2));
    }
    return allOk ? 0 : 1;
}

int cmd_eject(const std::vector<std::string>& args) {
    DWORD pid = 0;
    std::string modSpec;
    bool jsonOut = false;
    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--pid" && i + 1 < args.size()) pid = static_cast<DWORD>(std::stoul(args[++i]));
        else if (args[i] == "--module" && i + 1 < args.size()) modSpec = args[++i];
        else if (args[i] == "--json") jsonOut = true;
    }
    if (pid == 0 || modSpec.empty()) {
        std::println(stderr, "Error: --pid and --module are required.");
        return 1;
    }

    uint64_t base = 0;
    std::wstring name;
    if (modSpec.starts_with("0x") || modSpec.starts_with("0X")) {
        base = std::stoull(modSpec, nullptr, 16);
    } else {
        name = qpi::utf8_to_wide(modSpec);
    }
    const auto res = qpi::eject_module(pid, base, name);
    if (jsonOut) std::println("{}", result_to_json(res).dump(2));
    else std::println("{}: {}", res.success ? "SUCCESS" : "FAILED", res.summary);
    return res.success ? 0 : 1;
}

int cmd_profile(const std::vector<std::string>& args) {
    if (args.size() < 2 || args[0] != "run") {
        std::println(stderr, "Usage: QuickPrickCLI profile run <profile.json> [--json]");
        return 1;
    }
    std::string err;
    auto profOpt = qpi::load_profile(qpi::utf8_to_wide(args[1]), &err);
    if (!profOpt) {
        std::println(stderr, "Failed to load profile: {}", err);
        return 1;
    }
    qpi::enable_debug_privilege(nullptr);
    const auto& p = *profOpt;
    if (!p.launchExePath.empty()) {
        const auto res = qpi::launch_and_inject(
            qpi::utf8_to_wide(p.launchExePath),
            qpi::utf8_to_wide(p.launchArgs),
            qpi::utf8_to_wide(p.launchWorkingDir),
            p.dlls, p.options);
        std::println("{}: {}", res.success ? "SUCCESS" : "FAILED", res.summary);
        return res.success ? 0 : 1;
    }
    DWORD pid = 0;
    const std::string target = qpi::to_lower_ascii(p.targetProcessName);
    for (const auto& proc : qpi::enumerate_processes()) {
        if (qpi::to_lower_ascii(proc.name) == target) {
            pid = proc.pid;
            break;
        }
    }
    if (pid == 0) {
        std::println(stderr, "Target process '{}' not running.", p.targetProcessName);
        return 1;
    }
    bool allOk = true;
    for (const auto& d : p.dlls) {
        if (!d.enabled) continue;
        auto opts = p.options;
        opts.delayMs = d.delayMs;
        if (!d.customExportName.empty()) opts.customExportName = d.customExportName;
        const auto res = qpi::inject_dll(pid, d.path, opts);
        std::println("{}: {}", res.success ? "SUCCESS" : "FAILED", res.summary);
        if (!res.success) allOk = false;
    }
    return allOk ? 0 : 1;
}

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    if (argc < 2) {
        print_usage();
        return 0;
    }
    const std::string cmd = qpi::wide_to_utf8(argv[1]);
    std::vector<std::string> rest;
    for (int i = 2; i < argc; ++i) {
        rest.push_back(qpi::wide_to_utf8(argv[i]));
    }
    if (cmd == "list")    return cmd_list(rest);
    if (cmd == "inspect") return cmd_inspect(rest);
    if (cmd == "inject")  return cmd_inject(rest);
    if (cmd == "eject")   return cmd_eject(rest);
    if (cmd == "profile") return cmd_profile(rest);
    print_usage();
    return 1;
}
