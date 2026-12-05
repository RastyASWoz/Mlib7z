# 7z Refactoring Project — Root CMakeLists.txt
# Phase 0: Build system infrastructure
# Targets: lib7z_algo → lib7z_core → lib7z_ffi → 7z

cmake_minimum_required(VERSION 3.16)
project(lib7z
    VERSION 1.5.0
    DESCRIPTION "7z compression library — modern C++ refactoring"
    LANGUAGES C CXX
)

# Keep the standalone public C header in sync with the package version.
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/include/lib7z/ffi/lib7z.h" mlib7z_ffi_header)
foreach(component IN ITEMS MAJOR MINOR PATCH STRING)
    if(component STREQUAL "STRING")
        set(expected_version "\"${PROJECT_VERSION}\"")
    else()
        set(expected_version "${PROJECT_VERSION_${component}}")
    endif()
    if(NOT mlib7z_ffi_header MATCHES "#define MLIB7Z_VERSION_${component} ${expected_version}[\r\n]")
        message(FATAL_ERROR "MLIB7Z_VERSION_${component} must match project version ${PROJECT_VERSION}")
    endif()
endforeach()

# ---- CMake Modules ----
list(APPEND CMAKE_MODULE_PATH "${PROJECT_SOURCE_DIR}/cmake")

include(CompilerSettings)
include(DetectAsm)
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

# ---- Options ----
option(MLIB7Z_ENABLE_LTO "Enable Link-Time Optimization (LTCG/LTO) in Release builds" ON)
option(MLIB7Z_ENABLE_EXTENDED_FORMATS "Enable optional extended read-only archive formats and legacy codecs (subject to LGPL-2.1-or-later)" OFF)
option(MLIB7Z_ENABLE_UNRAR "Enable optional RAR read-only decompression (subject to LGPL-2.1-or-later and unRAR license restrictions)" OFF)
if(MLIB7Z_ENABLE_UNRAR)
    message(STATUS "Mlib7z license profile: LGPL-2.1-or-later + unRAR restrictions (RAR read-only enabled; must not be used for RAR encoding)")
elseif(MLIB7Z_ENABLE_EXTENDED_FORMATS)
    message(STATUS "Mlib7z license profile: LGPL-2.1-or-later (extended read-only formats enabled)")
else()
    message(STATUS "Mlib7z license profile: MIT (core 6 formats; third-party algorithms: Public Domain + BSD)")
endif()
if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    add_compile_definitions(Z7_LARGE_PAGES)
endif()

option(BUILD_7Z_CLI      "Build the 7z command-line tool" ON)
option(BUILD_LIB7Z_FFI   "Build the C ABI shared library (lib7z_ffi)" ON)
option(USE_ASM_OPT       "Use assembly optimizations if available" ON)
option(Z7_LZMA_DEC_OPT   "Use LZMA decoder assembly optimization" ON)
option(Z7_MULTI_THREAD   "Enable multi-threading support" ON)
option(Z7_AFFINITY_SUPPORT "Enable CPU affinity support" ON)

detect_asm()

# Enable optional languages in directory scope so their compile rules are also
# available to the isolated object targets below.
if(LZMA_DEC_ASM_BACKEND STREQUAL "MASM")
    enable_language(ASM_MASM)
elseif(LZMA_DEC_ASM_BACKEND STREQUAL "ARM64")
    enable_language(ASM)
endif()

# ---- lib7z_algo: Algorithm Library (STATIC) ----
# Collect C sources from the isolated algorithm backend
# Exclude C/Util/ (standalone utilities)

file(GLOB C_ALGO_SOURCES
    "${PROJECT_SOURCE_DIR}/third_party/7z-algo/C/*.c"
)
# Remove Util directory sources and test files
list(FILTER C_ALGO_SOURCES EXCLUDE REGEX "/C/Util/")
list(FILTER C_ALGO_SOURCES EXCLUDE REGEX "test_varint")

add_library(lib7z_algo STATIC ${C_ALGO_SOURCES})
set_property(TARGET lib7z_algo PROPERTY EXPORT_NAME algorithms)
setup_c_compiler(lib7z_algo)

# Only the decoder hot loop uses ASM. Fold its object into the static archive
# so installed consumers need neither an assembler nor an exported ASM target.
# Do not apply setup_c_compiler: its C-only options are invalid for ml64.
set(LZMA_DEC_ASM_DIR "${PROJECT_SOURCE_DIR}/third_party/7z-algo/Asm")
if(LZMA_DEC_ASM_BACKEND STREQUAL "MASM")
    add_library(lib7z_lzma_dec_asm OBJECT "${LZMA_DEC_ASM_DIR}/x86/LzmaDecOpt.asm")
    target_include_directories(lib7z_lzma_dec_asm PRIVATE "${LZMA_DEC_ASM_DIR}/x86")
    target_sources(lib7z_algo PRIVATE $<TARGET_OBJECTS:lib7z_lzma_dec_asm>)
elseif(LZMA_DEC_ASM_BACKEND STREQUAL "ARM64")
    add_library(lib7z_lzma_dec_asm OBJECT "${LZMA_DEC_ASM_DIR}/arm64/LzmaDecOpt.S")
    target_include_directories(lib7z_lzma_dec_asm PRIVATE "${LZMA_DEC_ASM_DIR}/arm64")
    set_property(TARGET lib7z_lzma_dec_asm PROPERTY POSITION_INDEPENDENT_CODE ON)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_compile_options(lib7z_lzma_dec_asm PRIVATE -Wa,--noexecstack -fPIC)
    endif()
    target_sources(lib7z_algo PRIVATE $<TARGET_OBJECTS:lib7z_lzma_dec_asm>)
elseif(LZMA_DEC_ASM_BACKEND STREQUAL "ELF64")
    set(lzma_dec_object "${CMAKE_CURRENT_BINARY_DIR}/lzma-dec-asm/LzmaDecOpt.o")
    add_custom_command(OUTPUT "${lzma_dec_object}"
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/lzma-dec-asm"
        COMMAND "${LZMA_DEC_ASSEMBLER}" -elf64 -DABI_LINUX
            "-I${LZMA_DEC_ASM_DIR}/x86" "-Fo${lzma_dec_object}"
            "${LZMA_DEC_ASM_DIR}/x86/LzmaDecOpt.asm"
        COMMAND "${CMAKE_OBJCOPY}"
            --add-section .note.GNU-stack=/dev/null
            --set-section-flags .note.GNU-stack=noload,readonly "${lzma_dec_object}"
        DEPENDS "${LZMA_DEC_ASM_DIR}/x86/LzmaDecOpt.asm"
            "${LZMA_DEC_ASM_DIR}/x86/7zAsm.asm" "${LZMA_DEC_ASSEMBLER}" "${CMAKE_OBJCOPY}"
        VERBATIM)
    set_source_files_properties("${lzma_dec_object}" PROPERTIES EXTERNAL_OBJECT TRUE GENERATED TRUE)
    target_sources(lib7z_algo PRIVATE "${lzma_dec_object}")
endif()
if(LZMA_DEC_ASM_BACKEND)
    set_property(SOURCE "${PROJECT_SOURCE_DIR}/third_party/7z-algo/C/LzmaDec.c"
        APPEND PROPERTY COMPILE_DEFINITIONS Z7_LZMA_DEC_OPT)
endif()

# Decoder-only Apple LZFSE backend. Keep its C11 dialect and strict warnings
# private, and fold the objects into the existing static algorithm library.
if(MLIB7Z_ENABLE_EXTENDED_FORMATS)
    add_library(lib7z_lzfse_algo OBJECT
        "${PROJECT_SOURCE_DIR}/third_party/7z-algo/C/lzfse/lzfse_decode_base.c"
        "${PROJECT_SOURCE_DIR}/third_party/7z-algo/C/lzfse/lzfse_fse.c"
        "${PROJECT_SOURCE_DIR}/third_party/7z-algo/C/lzfse/lzvn_decode_base.c")
    setup_c_compiler(lib7z_lzfse_algo)
    set_property(TARGET lib7z_lzfse_algo PROPERTY C_STANDARD 11)
    if(NOT MSVC)
        # Preserve the upstream decoder's signed loop counters locally.
        target_compile_options(lib7z_lzfse_algo PRIVATE -Wno-sign-compare)
    endif()
    target_sources(lib7z_algo PRIVATE $<TARGET_OBJECTS:lib7z_lzfse_algo>)
endif()

# C/ headers are in the C/ directory
target_include_directories(lib7z_algo
    PUBLIC
        "$<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/third_party/7z-algo/C>"
)

# Multi-threading support
if(Z7_MULTI_THREAD)
    target_compile_definitions(lib7z_algo PRIVATE Z7_MT)
    if(Z7_AFFINITY_SUPPORT)
        target_compile_definitions(lib7z_algo PRIVATE Z7_AFFINITY_SUPPORT)
    endif()
endif()

# Windows-specific
if(WIN32)
    target_compile_definitions(lib7z_algo PRIVATE _WIN32)
endif()

target_compile_definitions(lib7z_algo PRIVATE
    $<$<CONFIG:Debug>:Z7_DEBUG>
)

# ---- lib7z_core: Modern C++ Core Library (STATIC) ----
# Populated in Phase 1-4. Source files gathered via glob automatically.
file(GLOB_RECURSE CORE_SOURCES
    "${PROJECT_SOURCE_DIR}/src/lib7z_core/*.cpp"
)
if(NOT MLIB7Z_ENABLE_EXTENDED_FORMATS)
    list(FILTER CORE_SOURCES EXCLUDE REGEX "/Archive/(Ar|Cab|Chm|Cpio|Dmg|Hfs|Iso|Rpm|Udf|Wim|Z|Zstd)/")
    list(FILTER CORE_SOURCES EXCLUDE REGEX "/Compress/(LzmsDecoder|LzxDecoder|QuantumDecoder|ImplodeDecoder|ShrinkDecoder|LzhDecoder|LzfseDecoder|XpressDecoder|ZDecoder|ZstdDecoder)\\.cpp$")
endif()
if(NOT MLIB7Z_ENABLE_UNRAR)
    list(FILTER CORE_SOURCES EXCLUDE REGEX "/(Archive/Rar/|Compress/Rar)")
endif()
add_library(lib7z_core STATIC ${CORE_SOURCES})
add_library(Mlib7z::core ALIAS lib7z_core)
set_property(TARGET lib7z_core PROPERTY EXPORT_NAME core)
setup_cxx_compiler(lib7z_core)
target_compile_features(lib7z_core PUBLIC cxx_std_17)
# Export enabled features to linked tests and installed C++ consumers.
if(MLIB7Z_ENABLE_EXTENDED_FORMATS)
    target_compile_definitions(lib7z_core PUBLIC MLIB7Z_ENABLE_EXTENDED_FORMATS=1)
endif()
if(MLIB7Z_ENABLE_UNRAR)
    target_compile_definitions(lib7z_core PUBLIC MLIB7Z_ENABLE_UNRAR=1)
endif()

# Keep registration-only objects reachable for ordinary static-library users.
# Empty private anchors are compiled into each core translation unit. Registry
# entry points reference the generated anchor list, without consumer link flags.
set(REGISTRATION_HEADER "${CMAKE_CURRENT_BINARY_DIR}/RegistrationAnchor.h")
function(mlib7z_write_if_changed path content)
    if(EXISTS "${path}")
        file(READ "${path}" previous)
        if("${previous}" STREQUAL "${content}")
            return()
        endif()
    endif()
    file(WRITE "${path}" "${content}")
endfunction()
mlib7z_write_if_changed("${REGISTRATION_HEADER}" "#pragma once\nvoid MLIB7Z_REGISTRATION_ANCHOR() {}\n")
set(REGISTRATION_SOURCE "${CMAKE_CURRENT_BINARY_DIR}/RegistrationAnchors.cpp")
set(REGISTRATION_DECLARATIONS "")
set(REGISTRATION_CALLS "")
foreach(source IN LISTS CORE_SOURCES)
    file(RELATIVE_PATH registration_path "${PROJECT_SOURCE_DIR}" "${source}")
    string(MD5 registration_key "${registration_path}")
    set(anchor "mlib7z_registration_${registration_key}")
    set_property(SOURCE "${source}" APPEND PROPERTY COMPILE_DEFINITIONS "MLIB7Z_REGISTRATION_ANCHOR=${anchor}")
    if(MSVC)
        set_property(SOURCE "${source}" APPEND PROPERTY COMPILE_OPTIONS "/FI${REGISTRATION_HEADER}")
    else()
        set_property(SOURCE "${source}" APPEND PROPERTY COMPILE_OPTIONS "-include" "${REGISTRATION_HEADER}")
    endif()
    string(APPEND REGISTRATION_DECLARATIONS "void ${anchor}();\n")
    string(APPEND REGISTRATION_CALLS "${anchor}();\n")
endforeach()
mlib7z_write_if_changed("${REGISTRATION_SOURCE}" "${REGISTRATION_DECLARATIONS}\nnamespace lib7z::core::detail {\nvoid ensureRegistrationObjectsLinked() {\nstatic const bool linked=[] {\n${REGISTRATION_CALLS}return true;\n}();\n(void)linked;\n}\n}\n")
target_sources(lib7z_core PRIVATE "${REGISTRATION_SOURCE}")

target_include_directories(lib7z_core
    PUBLIC
        "$<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>"
        "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>"
    PRIVATE
        "${PROJECT_SOURCE_DIR}/third_party/7z-algo/C"
        "${PROJECT_SOURCE_DIR}/third_party/7z-algo" # for "C/CpuArch.h" style includes
        "${PROJECT_SOURCE_DIR}/src/lib7z_core"
)

target_link_libraries(lib7z_core PUBLIC lib7z_algo)

if(NOT WIN32)
    find_package(Iconv)
    if(Iconv_FOUND)
        target_link_libraries(lib7z_core PRIVATE Iconv::Iconv)
    endif()
endif()

# ---- lib7z_ffi: C ABI Shared Library ----
# C API prototype wrapping lib7z_core
if(BUILD_LIB7Z_FFI)
    add_library(lib7z_ffi SHARED
        "${PROJECT_SOURCE_DIR}/src/lib7z_ffi/lib7z.cpp"
    )
    add_library(Mlib7z::ffi ALIAS lib7z_ffi)
    set_property(TARGET lib7z_ffi PROPERTY EXPORT_NAME ffi)
    if(UNIX)
        set_target_properties(lib7z_ffi PROPERTIES
            VERSION "${PROJECT_VERSION}" SOVERSION "${PROJECT_VERSION_MAJOR}")
    endif()
    setup_cxx_compiler(lib7z_ffi)

    target_compile_definitions(lib7z_ffi PRIVATE LIB7Z_BUILDING_DLL)

    target_include_directories(lib7z_ffi
        PUBLIC
            "$<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>"
            "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>"
        PRIVATE
            "${PROJECT_SOURCE_DIR}/src/lib7z_ffi"
    )

    target_link_libraries(lib7z_ffi PRIVATE lib7z_core)

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        # Keep the embedded static core private when a consumer also links core.
        # Otherwise its globals/typeinfo interpose across the two copies (ASan ODR).
        target_link_options(lib7z_ffi PRIVATE "LINKER:--exclude-libs,ALL")
    endif()

    # Force inclusion of all .obj files from lib7z_core so static
    # registration constructors fire in the FFI shared library.
    if(MSVC)
        target_link_options(lib7z_ffi PRIVATE "/WHOLEARCHIVE:$<TARGET_FILE:lib7z_core>")
    elseif(APPLE)
        target_link_options(lib7z_ffi PRIVATE "LINKER:-force_load,$<TARGET_FILE:lib7z_core>")
    else()
        target_link_options(lib7z_ffi PRIVATE "LINKER:--whole-archive" "$<TARGET_FILE:lib7z_core>" "LINKER:--no-whole-archive")
    endif()
endif()

# ---- 7z CLI Executable ----
# Phase 6: Modern CLI linking directly to lib7z_core
if(BUILD_7Z_CLI)
    file(GLOB CLI_SOURCES "${PROJECT_SOURCE_DIR}/src/7z/*.cpp")
    add_executable(7z ${CLI_SOURCES})
    setup_cxx_compiler(7z)

    target_include_directories(7z
        PRIVATE
            "${PROJECT_SOURCE_DIR}/include"
            "${PROJECT_SOURCE_DIR}/src/7z"
    )

    target_link_libraries(7z PRIVATE lib7z_core)

    # WHOLEARCHIVE needed to pull in all handler static constructors
    if(MSVC)
        target_link_options(7z PRIVATE "/WHOLEARCHIVE:$<TARGET_FILE:lib7z_core>")
    endif()
endif()

# ---- C++17 Example ----
add_executable(quick_extract "${PROJECT_SOURCE_DIR}/examples/quick_extract.cpp")
setup_cxx_compiler(quick_extract)
target_link_libraries(quick_extract PRIVATE lib7z_core)
if(MSVC)
    target_link_options(quick_extract PRIVATE "/WHOLEARCHIVE:$<TARGET_FILE:lib7z_core>")
endif()

add_executable(quick_create "${PROJECT_SOURCE_DIR}/examples/quick_create.cpp")
setup_cxx_compiler(quick_create)
target_link_libraries(quick_create PRIVATE lib7z_core)
if(MSVC)
    target_link_options(quick_create PRIVATE "/WHOLEARCHIVE:$<TARGET_FILE:lib7z_core>")
endif()

# ---- Testing ----
option(BUILD_TESTS "Build test suite" ON)
if(BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)

    add_executable(test_format_detector "${PROJECT_SOURCE_DIR}/tests/unit/test_format_detector.cpp")
    setup_cxx_compiler(test_format_detector)
    target_link_libraries(test_format_detector PRIVATE lib7z_core)
    add_test(NAME test_format_detector COMMAND test_format_detector)

    add_executable(test_archive_facade_open "${PROJECT_SOURCE_DIR}/tests/unit/test_archive_facade_open.cpp")
    setup_cxx_compiler(test_archive_facade_open)
    target_link_libraries(test_archive_facade_open PRIVATE lib7z_core)
    if(MSVC)
        target_link_options(test_archive_facade_open PRIVATE "/WHOLEARCHIVE:$<TARGET_FILE:lib7z_core>")
    endif()
    add_test(NAME test_archive_facade_open COMMAND test_archive_facade_open)

    add_executable(test_archive_facade_extract "${PROJECT_SOURCE_DIR}/tests/unit/test_archive_facade_extract.cpp")
    setup_cxx_compiler(test_archive_facade_extract)
    target_link_libraries(test_archive_facade_extract PRIVATE lib7z_core)
    if(MSVC)
        target_link_options(test_archive_facade_extract PRIVATE "/WHOLEARCHIVE:$<TARGET_FILE:lib7z_core>")
    endif()
    add_test(NAME test_archive_facade_extract COMMAND test_archive_facade_extract)

    add_executable(test_archive_facade_create "${PROJECT_SOURCE_DIR}/tests/unit/test_archive_facade_create.cpp")
    setup_cxx_compiler(test_archive_facade_create)
    target_link_libraries(test_archive_facade_create PRIVATE lib7z_core)
    if(MSVC)
        target_link_options(test_archive_facade_create PRIVATE "/WHOLEARCHIVE:$<TARGET_FILE:lib7z_core>")
    endif()
    if(BUILD_LIB7Z_FFI)
        target_link_libraries(test_archive_facade_create PRIVATE lib7z_ffi)
        target_compile_definitions(test_archive_facade_create PRIVATE MLIB7Z_TEST_FFI)
    endif()
    add_test(NAME test_archive_facade_create COMMAND test_archive_facade_create)

    add_executable(test_archive_facade_update "${PROJECT_SOURCE_DIR}/tests/unit/test_archive_facade_update.cpp")
    setup_cxx_compiler(test_archive_facade_update)
    target_link_libraries(test_archive_facade_update PRIVATE lib7z_core)
    if(MSVC)
        target_link_options(test_archive_facade_update PRIVATE "/WHOLEARCHIVE:$<TARGET_FILE:lib7z_core>")
    endif()
    add_test(NAME test_archive_facade_update COMMAND test_archive_facade_update)

    # Smoke test executable — links against lib7z_core to verify stream layer
    add_executable(test_stream_smoke
        "${PROJECT_SOURCE_DIR}/tests/unit/test_stream_smoke.cpp"
    )
    setup_cxx_compiler(test_stream_smoke)
    target_include_directories(test_stream_smoke
        PRIVATE "${PROJECT_SOURCE_DIR}/include"
    )
    target_link_libraries(test_stream_smoke PRIVATE lib7z_core)
    # WHOLEARCHIVE needed on MSVC to pull in static constructors
    if(MSVC)
        target_link_options(test_stream_smoke PRIVATE "/WHOLEARCHIVE:$<TARGET_FILE:lib7z_core>")
    endif()
    add_test(NAME StreamSmoke COMMAND test_stream_smoke)

    # LZMA codec round-trip test
    add_executable(test_codec_smoke
        "${PROJECT_SOURCE_DIR}/tests/unit/test_codec_smoke.cpp"
    )
    setup_cxx_compiler(test_codec_smoke)
    target_include_directories(test_codec_smoke
        PRIVATE "${PROJECT_SOURCE_DIR}/include"
    )
    target_link_libraries(test_codec_smoke PRIVATE lib7z_core)
    if(MSVC)
        target_link_options(test_codec_smoke PRIVATE "/WHOLEARCHIVE:$<TARGET_FILE:lib7z_core>")
    endif()
    add_test(NAME CodecSmoke COMMAND test_codec_smoke)

    # Tar archive reader test
    add_executable(test_archive_smoke
        "${PROJECT_SOURCE_DIR}/tests/unit/test_archive_smoke.cpp"
    )
    setup_cxx_compiler(test_archive_smoke)
    target_include_directories(test_archive_smoke
        PRIVATE "${PROJECT_SOURCE_DIR}/include"
    )
    target_link_libraries(test_archive_smoke PRIVATE lib7z_core)
    if(MSVC)
        target_link_options(test_archive_smoke PRIVATE "/WHOLEARCHIVE:$<TARGET_FILE:lib7z_core>")
    endif()
    add_test(NAME ArchiveSmoke COMMAND test_archive_smoke)

    # Hash + CopyCoder smoke test
    add_executable(test_hash_smoke
        "${PROJECT_SOURCE_DIR}/tests/unit/test_hash_smoke.cpp"
    )
    setup_cxx_compiler(test_hash_smoke)
    target_include_directories(test_hash_smoke
        PRIVATE "${PROJECT_SOURCE_DIR}/include"
    )
    target_link_libraries(test_hash_smoke PRIVATE lib7z_core)
    if(MSVC)
        target_link_options(test_hash_smoke PRIVATE "/WHOLEARCHIVE:$<TARGET_FILE:lib7z_core>")
    endif()
    add_test(NAME HashSmoke COMMAND test_hash_smoke)

    # Archive roundtrip test
    add_executable(test_roundtrip
        "${PROJECT_SOURCE_DIR}/tests/unit/test_roundtrip.cpp"
    )
    setup_cxx_compiler(test_roundtrip)
    target_include_directories(test_roundtrip
        PRIVATE "${PROJECT_SOURCE_DIR}/include"
    )
    target_link_libraries(test_roundtrip PRIVATE lib7z_core)
    if(MSVC)
        target_link_options(test_roundtrip PRIVATE "/WHOLEARCHIVE:$<TARGET_FILE:lib7z_core>")
    endif()
    add_test(NAME Roundtrip COMMAND test_roundtrip)

    # Z extraction test
    if(MLIB7Z_ENABLE_EXTENDED_FORMATS)
        add_executable(test_extract_formats
            "${PROJECT_SOURCE_DIR}/tests/unit/test_extract_formats.cpp"
        )
        setup_cxx_compiler(test_extract_formats)
        target_include_directories(test_extract_formats
            PRIVATE "${PROJECT_SOURCE_DIR}/include"
        )
        target_link_libraries(test_extract_formats PRIVATE lib7z_core)
        if(MSVC)
            target_link_options(test_extract_formats PRIVATE "/WHOLEARCHIVE:$<TARGET_FILE:lib7z_core>")
        endif()
        add_test(NAME ExtractFormats COMMAND test_extract_formats)
    endif()

    # Split stream parser test
    add_executable(test_format_parsers
        "${PROJECT_SOURCE_DIR}/tests/unit/test_format_parsers.cpp"
    )
    setup_cxx_compiler(test_format_parsers)
    target_include_directories(test_format_parsers
        PRIVATE "${PROJECT_SOURCE_DIR}/include" "${PROJECT_SOURCE_DIR}/third_party/7z-algo"
    )
    target_link_libraries(test_format_parsers PRIVATE lib7z_core)
    if(MSVC)
        target_link_options(test_format_parsers PRIVATE "/WHOLEARCHIVE:$<TARGET_FILE:lib7z_core>")
    endif()
    add_test(NAME FormatParsers COMMAND test_format_parsers)

    if(MLIB7Z_ENABLE_UNRAR)
        add_executable(test_rar_reader "${PROJECT_SOURCE_DIR}/tests/unit/test_rar_reader.cpp")
        setup_cxx_compiler(test_rar_reader)
        target_include_directories(test_rar_reader PRIVATE "${PROJECT_SOURCE_DIR}/include")
        target_link_libraries(test_rar_reader PRIVATE lib7z_core)
        if(MSVC)
            target_link_options(test_rar_reader PRIVATE "/WHOLEARCHIVE:$<TARGET_FILE:lib7z_core>")
        endif()
        add_test(NAME RarReaderState COMMAND test_rar_reader "${PROJECT_SOURCE_DIR}/tests/fixtures/rar" "${PROJECT_SOURCE_DIR}/tests/fixtures/rar-advanced")
    endif()

    if(MLIB7Z_ENABLE_EXTENDED_FORMATS)
        add_executable(test_optical_reader "${PROJECT_SOURCE_DIR}/tests/unit/test_optical_reader.cpp")
        setup_cxx_compiler(test_optical_reader)
        target_include_directories(test_optical_reader PRIVATE "${PROJECT_SOURCE_DIR}/include")
        target_link_libraries(test_optical_reader PRIVATE lib7z_core)
        if(MSVC)
            target_link_options(test_optical_reader PRIVATE "/WHOLEARCHIVE:$<TARGET_FILE:lib7z_core>")
        endif()
        add_test(NAME OpticalReaderState COMMAND test_optical_reader "${PROJECT_SOURCE_DIR}/tests/fixtures/optical")

        add_executable(test_unix_package_reader "${PROJECT_SOURCE_DIR}/tests/unit/test_unix_package_reader.cpp")
        setup_cxx_compiler(test_unix_package_reader)
        target_include_directories(test_unix_package_reader PRIVATE "${PROJECT_SOURCE_DIR}/include")
        target_link_libraries(test_unix_package_reader PRIVATE lib7z_core)
        if(MSVC)
            target_link_options(test_unix_package_reader PRIVATE "/WHOLEARCHIVE:$<TARGET_FILE:lib7z_core>")
        endif()
        add_test(NAME UnixPackageReaderState COMMAND test_unix_package_reader "${PROJECT_SOURCE_DIR}/tests/fixtures/unix-packages")

        add_executable(test_hfs_dmg_reader "${PROJECT_SOURCE_DIR}/tests/unit/test_hfs_dmg_reader.cpp")
        setup_cxx_compiler(test_hfs_dmg_reader)
        target_include_directories(test_hfs_dmg_reader PRIVATE "${PROJECT_SOURCE_DIR}/include")
        target_link_libraries(test_hfs_dmg_reader PRIVATE lib7z_core)
        if(MSVC)
            target_link_options(test_hfs_dmg_reader PRIVATE "/WHOLEARCHIVE:$<TARGET_FILE:lib7z_core>")
        endif()
        add_test(NAME HfsDmgReaderState COMMAND test_hfs_dmg_reader "${PROJECT_SOURCE_DIR}/tests/fixtures/hfs-dmg")

        add_executable(test_lzfse_codec "${PROJECT_SOURCE_DIR}/tests/unit/test_lzfse_codec.cpp")
        setup_cxx_compiler(test_lzfse_codec)
        target_include_directories(test_lzfse_codec PRIVATE "${PROJECT_SOURCE_DIR}/include")
        target_link_libraries(test_lzfse_codec PRIVATE lib7z_core)
        if(MSVC)
            target_link_options(test_lzfse_codec PRIVATE "/WHOLEARCHIVE:$<TARGET_FILE:lib7z_core>")
        endif()
        add_test(NAME LzfseCodecState COMMAND test_lzfse_codec "${PROJECT_SOURCE_DIR}/tests/fixtures/lzfse")
    endif()

    add_executable(test_cpp_registry_link "${PROJECT_SOURCE_DIR}/tests/unit/test_cpp_registry_link.cpp")
    setup_cxx_compiler(test_cpp_registry_link)
    target_include_directories(test_cpp_registry_link PRIVATE "${PROJECT_SOURCE_DIR}/include")
    target_link_libraries(test_cpp_registry_link PRIVATE lib7z_core)
    add_test(NAME CppRegistryOrdinaryLink COMMAND test_cpp_registry_link)
    find_package(Python3 COMPONENTS Interpreter QUIET)
    set(sdk_ffi_library "")
    if(BUILD_LIB7Z_FFI)
        if(WIN32)
            set(sdk_ffi_library "${CMAKE_INSTALL_BINDIR}/$<TARGET_FILE_NAME:lib7z_ffi>")
        else()
            set(sdk_ffi_library "${CMAKE_INSTALL_LIBDIR}/$<TARGET_FILE_NAME:lib7z_ffi>")
        endif()
    endif()
    add_test(NAME SdkInstalledConsumer
        COMMAND "${CMAKE_COMMAND}"
            "-DBUILD_ROOT=${CMAKE_CURRENT_BINARY_DIR}"
            "-DSOURCE_ROOT=${PROJECT_SOURCE_DIR}"
            "-DBUILD_CONFIG=$<CONFIG>"
            "-DHOST_GENERATOR=${CMAKE_GENERATOR}"
            "-DHOST_PLATFORM=${CMAKE_GENERATOR_PLATFORM}"
            "-DHOST_C_COMPILER=${CMAKE_C_COMPILER}"
            "-DHOST_CXX_COMPILER=${CMAKE_CXX_COMPILER}"
            "-DREQUIRE_FFI=${BUILD_LIB7Z_FFI}"
            "-DINSTALL_INCLUDEDIR=${CMAKE_INSTALL_INCLUDEDIR}"
            "-DFFI_INSTALL_LIBRARY=${sdk_ffi_library}"
            "-DPYTHON_EXECUTABLE=${Python3_EXECUTABLE}"
            -P "${PROJECT_SOURCE_DIR}/tests/tools/check_sdk_consumer.cmake")

    add_executable(test_writer_options "${PROJECT_SOURCE_DIR}/tests/unit/test_writer_options.cpp")
    setup_cxx_compiler(test_writer_options)
    target_include_directories(test_writer_options PRIVATE "${PROJECT_SOURCE_DIR}/include")
    target_link_libraries(test_writer_options PRIVATE lib7z_core)
    add_test(NAME WriterOptions COMMAND test_writer_options)

    if(BUILD_7Z_CLI AND Python3_Interpreter_FOUND AND WIN32 AND EXISTS "${PROJECT_SOURCE_DIR}/tools/reference-bin/7z.exe")
        foreach(suite IN ITEMS comprehensive corpus cli_operations 7z_pipelines zip_compat stream_formats zstd cab wim chm rar rar_volumes rar_modern optical unix_packages hfs_dmg)
            if(suite MATCHES "^rar" AND NOT MLIB7Z_ENABLE_UNRAR)
                continue()
            endif()
            if(suite MATCHES "^(zstd|cab|wim|chm|optical|unix_packages|hfs_dmg)$" AND NOT MLIB7Z_ENABLE_EXTENDED_FORMATS)
                continue()
            endif()
            add_test(NAME Cli_${suite}
                COMMAND "${CMAKE_COMMAND}" -E env
                    "MLIB7Z_BIN_DIR=$<TARGET_FILE_DIR:7z>" "PYTHONIOENCODING=utf-8"
                    "${Python3_EXECUTABLE}" -B "${PROJECT_SOURCE_DIR}/tests/integration/test_${suite}.py")
            set_tests_properties(Cli_${suite} PROPERTIES TIMEOUT 180)
        endforeach()
    else()
        message(STATUS "CLI reference tests require CLI, Python3, Windows and tools/reference-bin/7z.exe")
    endif()

    if(BUILD_LIB7Z_FFI)
        # Compile and link a C consumer against the shared ABI alone.
        add_executable(test_ffi_c "${PROJECT_SOURCE_DIR}/tests/unit/test_ffi_c.c")
        setup_c_compiler(test_ffi_c)
        target_link_libraries(test_ffi_c PRIVATE lib7z_ffi)
        add_test(NAME FfiC COMMAND test_ffi_c "${CMAKE_CURRENT_BINARY_DIR}/ffi-c-smoke.tar")

        # Pass the actual target path; never discover an older DLL in build/.
        if(Python3_Interpreter_FOUND)
            add_test(NAME FfiPython
                COMMAND "${Python3_EXECUTABLE}" -B
                    "${PROJECT_SOURCE_DIR}/tests/integration/test_ffi.py"
                    --library "$<TARGET_FILE:lib7z_ffi>")
            add_test(NAME test_smoke_c_abi
                COMMAND "${Python3_EXECUTABLE}" -B
                    "${PROJECT_SOURCE_DIR}/tests/ffi/test_smoke_c_abi.py"
                    --library "$<TARGET_FILE:lib7z_ffi>")
            add_test(NAME test_python_binding
                COMMAND "${Python3_EXECUTABLE}" -B
                    "${PROJECT_SOURCE_DIR}/tests/ffi/test_python_binding.py"
                    --library "$<TARGET_FILE:lib7z_ffi>")
        else()
            message(STATUS "Python3 not found: FfiPython test is not registered")
        endif()
    endif()
    # Common archive workflows are the release focus; preserve other evidence
    # as opt-in regressions instead of expanding peripheral acceptance gates.
    get_property(mlib_registered_tests DIRECTORY PROPERTY TESTS)
    set_tests_properties(${mlib_registered_tests} PROPERTIES
        LABELS "extended"
        WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")
    foreach(common_native IN ITEMS StreamSmoke CodecSmoke ArchiveSmoke HashSmoke Roundtrip RarReaderState CppRegistryOrdinaryLink SdkInstalledConsumer WriterOptions test_format_detector test_archive_facade_open test_archive_facade_extract test_archive_facade_create test_archive_facade_update test_smoke_c_abi test_python_binding)
        if(TEST ${common_native})
            set_tests_properties(${common_native} PROPERTIES LABELS "common")
        endif()
    endforeach()
    if(TEST test_archive_facade_open)
        set_tests_properties(test_archive_facade_open PROPERTIES WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}")
    endif()
    if(TEST test_archive_facade_extract)
        set_tests_properties(test_archive_facade_extract PROPERTIES WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}")
    endif()
    if(TEST test_smoke_c_abi)
        set_tests_properties(test_smoke_c_abi PROPERTIES WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}")
    endif()
    if(TEST test_python_binding)
        set_tests_properties(test_python_binding PROPERTIES WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}")
    endif()
    foreach(common_suite IN ITEMS comprehensive corpus cli_operations 7z_pipelines zip_compat stream_formats zstd rar rar_volumes rar_modern)
        if(TEST Cli_${common_suite})
            set_tests_properties(Cli_${common_suite} PROPERTIES LABELS "common")
        endif()
    endforeach()
endif()

# ---- Install Rules ----
include(GNUInstallDirs)
install(FILES LICENSE THIRD_PARTY_LICENSES.md
    DESTINATION "${CMAKE_INSTALL_DATADIR}/licenses/Mlib7z")
configure_package_config_file("${PROJECT_SOURCE_DIR}/cmake/Mlib7zConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/Mlib7zConfig.cmake"
    INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/Mlib7z")
write_basic_package_version_file("${CMAKE_CURRENT_BINARY_DIR}/Mlib7zConfigVersion.cmake"
    VERSION "${PROJECT_VERSION}" COMPATIBILITY SameMajorVersion)
install(EXPORT lib7zTargets FILE Mlib7zTargets.cmake NAMESPACE Mlib7z::
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/Mlib7z")
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/Mlib7zConfig.cmake" "${CMAKE_CURRENT_BINARY_DIR}/Mlib7zConfigVersion.cmake"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/Mlib7z")

install(TARGETS lib7z_algo lib7z_core
    EXPORT lib7zTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
)

if(BUILD_LIB7Z_FFI)
    install(TARGETS lib7z_ffi
        EXPORT lib7zTargets
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    )
    if(UNIX)
        # Relative to the .pc location so --prefix installs stay relocatable.
        file(RELATIVE_PATH MLIB7Z_PC_PREFIX "/${CMAKE_INSTALL_LIBDIR}/pkgconfig" "/")
        configure_file("${PROJECT_SOURCE_DIR}/cmake/mlib7z.pc.in"
            "${CMAKE_CURRENT_BINARY_DIR}/mlib7z.pc" @ONLY)
        install(FILES "${CMAKE_CURRENT_BINARY_DIR}/mlib7z.pc"
            DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig")
    endif()
endif()

if(BUILD_7Z_CLI)
    install(TARGETS 7z
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    )
endif()

install(DIRECTORY include/lib7z
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
    FILES_MATCHING
        PATTERN "*.h"
        PATTERN "*.hpp"
)

# ---- IDE Source Group Organization ----
# Organizes files in Visual Studio / Xcode project trees
source_group(TREE "${PROJECT_SOURCE_DIR}/third_party/7z-algo/C" PREFIX "C Sources" FILES ${C_ALGO_SOURCES})
