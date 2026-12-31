cmake_minimum_required(VERSION 3.25)

# Keep static runtime consistent across all targets and dependencies.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

project(QuickPrickInjector VERSION 1.0.0 LANGUAGES CXX)

if(NOT WIN32 OR NOT MSVC)
    message(FATAL_ERROR "QuickPrickInjector requires Windows and MSVC with C++23/latest support.")
endif()

include(FetchContent)

# Detect target architecture.
if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    set(QPI_IS_X64 TRUE)
    set(QPI_ARCH_SUFFIX "64")
    set(QPI_ARCH_NAME "x64")
elseif(CMAKE_SIZEOF_VOID_P EQUAL 4)
    set(QPI_IS_X64 FALSE)
    set(QPI_ARCH_SUFFIX "32")
    set(QPI_ARCH_NAME "x86")
else()
    message(FATAL_ERROR "Unsupported pointer size: ${CMAKE_SIZEOF_VOID_P}")
endif()

message(STATUS "Configuring QuickPrickInjector for ${QPI_ARCH_NAME} (${CMAKE_BUILD_TYPE})")

# Global C++23/26 latest standard and optimization settings.
set(QPI_COMMON_COMPILE_OPTIONS
    /std:c++latest
    /W4
    /permissive-
    /utf-8
    /EHsc
    /Zc:__cplusplus
    /Zc:inline
    /Zc:preprocessor
    /Zc:throwingNew
)

if(QPI_IS_X64)
    set(QPI_RELEASE_ARCH_FLAG /arch:AVX2)
    set(QPI_RELEASE_LINK_FLAGS /LTCG /OPT:REF /OPT:ICF /INCREMENTAL:NO /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA)
else()
    set(QPI_RELEASE_ARCH_FLAG /arch:SSE2)
    set(QPI_RELEASE_LINK_FLAGS /LTCG /OPT:REF /OPT:ICF /INCREMENTAL:NO /DYNAMICBASE /NXCOMPAT)
endif()

set(QPI_RELEASE_COMPILE_OPTIONS
    $<$<CONFIG:Release>:/O2;/Ob3;/Oi;/Ot;/Oy;/GT;/Gw;/Gy;/GL;${QPI_RELEASE_ARCH_FLAG}>
)

set(QPI_COMMON_DEFINES
    UNICODE
    _UNICODE
    NOMINMAX
    WIN32_LEAN_AND_MEAN
    _CRT_SECURE_NO_WARNINGS
)

# Apply LTCG flag to static lib archiver in Release and remove default /Ob2 to avoid D9025 with /Ob3.
string(REPLACE "/Ob2" "" CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE}")
set(CMAKE_STATIC_LINKER_FLAGS_RELEASE "${CMAKE_STATIC_LINKER_FLAGS_RELEASE} /LTCG")

# Fetch nlohmann/json (header-only single include, no upstream CMake needed).
FetchContent_Declare(
    nlohmann_json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG v3.12.0
    GIT_SHALLOW TRUE
    SOURCE_SUBDIR __nonexistent_subdir__
)
FetchContent_MakeAvailable(nlohmann_json)

add_library(qpi_json INTERFACE)
target_include_directories(qpi_json INTERFACE "${nlohmann_json_SOURCE_DIR}/single_include")

# Helper macro to apply our strict C++23/26 options to project targets.
function(qpi_configure_target target_name)
    target_compile_options(${target_name} PRIVATE
        ${QPI_COMMON_COMPILE_OPTIONS}
        ${QPI_RELEASE_COMPILE_OPTIONS}
    )
    target_compile_definitions(${target_name} PRIVATE ${QPI_COMMON_DEFINES})
    target_link_options(${target_name} PRIVATE
        $<$<CONFIG:Release>:${QPI_RELEASE_LINK_FLAGS}>
    )
endfunction()

# Core static library (compiled for both x64 and x86).
add_library(qpi_core STATIC
    src/core/error_utils.cpp
    src/core/pe_inspector.cpp
    src/core/privilege.cpp
    src/core/process_manager.cpp
    src/core/cross_arch_bridge.cpp
    src/core/injector_engine.cpp
    src/core/profile_store.cpp
)
target_include_directories(qpi_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_libraries(qpi_core PUBLIC qpi_json advapi32 user32 shell32 ntdll)
qpi_configure_target(qpi_core)

# Test DLL fixture (built as QpiTestDll64.dll and QpiTestDll32.dll).
add_library(QpiTestDll SHARED tests/test_dll/test_dll.cpp tests/test_dll/test_dll.def)
set_target_properties(QpiTestDll PROPERTIES OUTPUT_NAME "QpiTestDll${QPI_ARCH_SUFFIX}")
target_link_libraries(QpiTestDll PRIVATE user32)
qpi_configure_target(QpiTestDll)

# Test Target executable fixture (built as QpiTestTarget64.exe and QpiTestTarget32.exe).
add_executable(QpiTestTarget tests/test_target/test_target.cpp)
set_target_properties(QpiTestTarget PROPERTIES OUTPUT_NAME "QpiTestTarget${QPI_ARCH_SUFFIX}")
target_link_libraries(QpiTestTarget PRIVATE user32)
qpi_configure_target(QpiTestTarget)

if(NOT QPI_IS_X64)
    # 32-bit helper executable invoked transparently by the x64 host for x86 targets.
    add_executable(QuickPrickHelper32 src/helper32/main.cpp)
    target_link_libraries(QuickPrickHelper32 PRIVATE qpi_core)
    qpi_configure_target(QuickPrickHelper32)
else()
    # Fetch Dear ImGui v1.91.9 (no upstream CMakeLists.txt).
    FetchContent_Declare(
        imgui
        GIT_REPOSITORY https://github.com/ocornut/imgui.git
        GIT_TAG v1.91.9
        GIT_SHALLOW TRUE
    )
    FetchContent_MakeAvailable(imgui)

    add_library(imgui STATIC
        "${imgui_SOURCE_DIR}/imgui.cpp"
        "${imgui_SOURCE_DIR}/imgui_draw.cpp"
        "${imgui_SOURCE_DIR}/imgui_tables.cpp"
        "${imgui_SOURCE_DIR}/imgui_widgets.cpp"
        "${imgui_SOURCE_DIR}/backends/imgui_impl_win32.cpp"
        "${imgui_SOURCE_DIR}/backends/imgui_impl_dx11.cpp"
    )
    target_include_directories(imgui PUBLIC
        "${imgui_SOURCE_DIR}"
        "${imgui_SOURCE_DIR}/backends"
    )
    target_compile_options(imgui PRIVATE /W0 /utf-8 /EHsc $<$<CONFIG:Release>:/O2;/Ob3;/Oi;/Ot;/Gw;/Gy;/GL;${QPI_RELEASE_ARCH_FLAG}>)
    target_compile_definitions(imgui PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
    target_link_libraries(imgui PUBLIC d3d11 dxgi dwmapi)

    # Main GUI executable (VS Code-inspired D3D11 + Dear ImGui).
    add_executable(QuickPrickInjector WIN32
        src/gui/main.cpp
        src/gui/theme_vscode.cpp
        src/gui/window_picker.cpp
        src/gui/app_ui.cpp
    )
    target_link_options(QuickPrickInjector PRIVATE
        "/MANIFEST:EMBED"
        "/MANIFESTINPUT:${CMAKE_CURRENT_SOURCE_DIR}/src/gui/app.manifest"
    )
    target_link_libraries(QuickPrickInjector PRIVATE
        qpi_core
        imgui
        d3d11
        dxgi
        dwmapi
        shell32
        comdlg32
        uxtheme
        ole32
        shlwapi
    )
    qpi_configure_target(QuickPrickInjector)

    # Command-line interface.
    add_executable(QuickPrickCLI src/cli/main.cpp)
    target_link_libraries(QuickPrickCLI PRIVATE qpi_core)
    qpi_configure_target(QuickPrickCLI)

    # Automated unit & integration test suite.
    add_executable(QpiUnitTests tests/unit_tests.cpp)
    target_link_libraries(QpiUnitTests PRIVATE qpi_core user32)
    qpi_configure_target(QpiUnitTests)
endif()
