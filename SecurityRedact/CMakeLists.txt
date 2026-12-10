cmake_minimum_required(VERSION 3.16)
project(SecurityRedact VERSION 1.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Statische MSVC-Laufzeit: die DLL braucht so kein VC++-Redistributable.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

option(SECURITYREDACT_WERROR "Warnungen in Redactor und Tests als Fehler behandeln (CI)" OFF)

# ── Erkennungslogik (plattformunabhängig, getestet) ──────────────────────────
add_library(redactor STATIC src/Redactor.cpp)
target_include_directories(redactor PUBLIC src)

if (MSVC)
    set(STRICT_WARNINGS /W4 /permissive- /utf-8)
    set(STRICT_WERROR /WX)
else()
    set(STRICT_WARNINGS -Wall -Wextra -Wpedantic)
    set(STRICT_WERROR -Werror)
endif()
target_compile_options(redactor PRIVATE ${STRICT_WARNINGS})
if (SECURITYREDACT_WERROR)
    target_compile_options(redactor PRIVATE ${STRICT_WERROR})
endif()

# ── Tests ─────────────────────────────────────────────────────────────────────
enable_testing()
add_executable(redactor_test tests/redactor_test.cpp)
target_link_libraries(redactor_test PRIVATE redactor)
target_compile_options(redactor_test PRIVATE ${STRICT_WARNINGS})
if (SECURITYREDACT_WERROR)
    target_compile_options(redactor_test PRIVATE ${STRICT_WERROR})
endif()
add_test(NAME redactor_test COMMAND redactor_test)

# ── Notepad++-Plugin (nur Windows) ────────────────────────────────────────────
if (WIN32)
    if (MSVC)
        enable_language(RC)
    endif()

    add_library(SecurityRedact SHARED
        src/SecurityRedact.cpp
        src/PluginDefinition.cpp
        src/SecurityRedact.rc
    )
    target_include_directories(SecurityRedact PRIVATE src)
    # NOMINMAX: windows.h definiert sonst min/max als Makro und bricht std::min.
    target_compile_definitions(SecurityRedact PRIVATE UNICODE _UNICODE _CRT_SECURE_NO_WARNINGS NOMINMAX)
    if (MSVC)
        target_compile_options(SecurityRedact PRIVATE /W3 /utf-8 /EHsc)
    else()
        target_compile_options(SecurityRedact PRIVATE -Wall -Wextra)
        # MinGW: statisch linken für eine portable DLL.
        target_link_options(SecurityRedact PRIVATE -static -static-libgcc -static-libstdc++)
    endif()
    target_link_libraries(SecurityRedact PRIVATE redactor user32 comctl32 shlwapi)

    set_target_properties(SecurityRedact PROPERTIES
        OUTPUT_NAME "SecurityRedact"
        SUFFIX      ".dll"
        PREFIX      ""
    )
endif()
