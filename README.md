# QuickPrickInjector

A native C++ (`/std:c++latest`) Windows 11 DLL injector supporting both **x64** and **x86 (WoW64)** targets with strict PE and process architecture validation, a Direct3D 11 + Dear ImGui dark interface, a 32-bit companion helper (`QuickPrickHelper32.exe`), and a scriptable CLI (`QuickPrickCLI.exe`).

All targets link against the static MSVC runtime (`/MT`).

## Features

- **Strict Architecture Matching (x64 & x86)**: Every DLL and target process is inspected before loading. Mismatched pairs (x86 DLL into x64 process, or x64 DLL into x86 process) are blocked with a clear message.
- **Automatic x86 Delegation**: When both the target process and DLL are 32-bit (x86/WoW64), `QuickPrickInjector` automatically delegates to the native 32-bit `QuickPrickHelper32.exe` over JSON stdin/stdout pipes.
- **Direct3D 11 + Dear ImGui Interface**: VS Code-inspired dark theme with Windows 11 DWM dark chrome, rounded corners, Per-Monitor DPI v2 scaling, and `Segoe UI` / `Segoe Fluent Icons` / `Cascadia Mono` typography.
- **Quick Inject Workflow**: 3-step guided layout (1. Select a process or use the live crosshair window picker -> 2. Drag & drop `.dll` files with instant `MATCH` / `MISMATCH` badges -> 3. Pre-flight checklist and **INJECT NOW**).
- **Injection Methods**:
  - `CreateRemoteThread (LoadLibraryW)` - default
  - `NtCreateThreadEx (LoadLibraryW)` - exact `NTSTATUS` reporting
  - `QueueUserAPC` - alertable thread execution
  - `SetWindowsHookEx (WH_GETMESSAGE)` - GUI hook loader
- **Full-Width Module Verification**: Queries the full 64-bit `HMODULE` base instead of relying on 32-bit `GetExitCodeThread`.
- **Multi-DLL Queue**: Ordered queue with per-DLL delay and optional export invocation (populated from PE exports).
- **Loaded Modules & Eject**: Inspect loaded modules in the target process and unload via `FreeLibrary`.
- **Launch & Inject**: Spawn executables suspended (`CREATE_SUSPENDED`) with upfront executable vs DLL architecture verification.
- **Auto-Inject Process Watcher**: Background watcher using `std::jthread` with cooperative `std::stop_token` cancellation.
- **PE Inspector**: Architecture, PE32/PE32+, subsystem, ASLR/DEP/CFG/TLS/.NET/Signed flags, sections with Shannon entropy bars, imports tree, and searchable exports table.
- **Profiles & CLI Command Builder**: Save/load JSON profiles and copy ready-to-run `QuickPrickCLI.exe` commands.
- **Command Palette & Output Log**: `Ctrl+Shift+P` command palette and collapsible output terminal (`Ctrl+\``).

## Implementation Notes

Built with MSVC `/std:c++latest` using:
- `std::format`, `std::println`, `std::flat_map`, `std::span`, `std::ranges`, `std::jthread` / `std::stop_token`, `consteval`, and move-only RAII wrappers (`UniqueHandle`, `UniqueRemoteMemory`, `UniqueLibrary`).
- Release flags: `/O2 /Ob3 /Oi /Ot /Oy /GT /Gw /Gy /GL /LTCG /OPT:REF /OPT:ICF /INCREMENTAL:NO`, `/arch:AVX2` (x64) and `/arch:SSE2` (x86), `/DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA`, static CRT (`/MT`).

## Building & Testing

Prerequisites:
- Windows 10/11
- Visual Studio with MSVC C++ x64/x86 build tools supporting `/std:c++latest` (C++23/26, e.g. Visual Studio 2022 17.12+ or Visual Studio 2026/18)
- CMake 3.25+
- Ninja
- Windows 11 SDK

```powershell
# Auto-detect Visual Studio, build Release (x86 helper + x64 GUI/CLI/Tests), and run tests
powershell -ExecutionPolicy Bypass -File .\build.ps1 -Config Release -Test

# Or specify a Visual Studio installation path explicitly
powershell -ExecutionPolicy Bypass -File .\build.ps1 -Config Release -VsPath "C:\Path\To\VisualStudio" -Test
```

Staged binaries are written to `dist/`:
- `dist\QuickPrickInjector.exe` (x64 GUI)
- `dist\QuickPrickHelper32.exe` (x86 helper; keep beside the host executable)
- `dist\QuickPrickCLI.exe` (x64 CLI)

## CLI Reference

```text
QuickPrickCLI list [--filter <name>] [--arch x86|x64] [--json]
QuickPrickCLI inspect <dll_or_exe> [--json]
QuickPrickCLI inject (--pid <pid> | --process <name> | --launch <exe>) --dll <path> [--method loadlib|ntthread|apc|hook] [--export <fn>] [--delay <ms>] [--json]
QuickPrickCLI eject --pid <pid> --module <name_or_hex_base> [--json]
QuickPrickCLI profile run <profile.json> [--json]
```

## License

MIT - see [LICENSE](LICENSE).
