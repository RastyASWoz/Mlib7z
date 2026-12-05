# Optional LzmaDec_DecodeReal_3 backends. All other algorithms keep their
# portable C implementations (including their existing SIMD intrinsics).
include(CheckLanguage)

function(detect_asm)
    set(LZMA_DEC_ASM_BACKEND "" PARENT_SCOPE)

    if(NOT USE_ASM_OPT OR NOT Z7_LZMA_DEC_OPT)
        message(STATUS "LzmaDecOpt: pure C branchless fallback (USE_ASM_OPT=${USE_ASM_OPT}, Z7_LZMA_DEC_OPT=${Z7_LZMA_DEC_OPT})")
        return()
    endif()

    # A Windows host's processor is not necessarily the build target. Prefer
    # explicit MSVC target information, even for unsupported targets like ARM64EC.
    set(target_arch "${CMAKE_SYSTEM_PROCESSOR}")
    if(MSVC)
        foreach(platform_var IN ITEMS CMAKE_GENERATOR_PLATFORM CMAKE_VS_PLATFORM_NAME CMAKE_C_COMPILER_ARCHITECTURE_ID)
            if(NOT "${${platform_var}}" STREQUAL "")
                string(REGEX REPLACE ",.*$" "" target_arch "${${platform_var}}")
                break()
            endif()
        endforeach()
    elseif(APPLE AND CMAKE_OSX_ARCHITECTURES)
        # A single ARM64 object cannot serve an x64 or universal Apple build.
        set(target_arch "${CMAKE_OSX_ARCHITECTURES}")
    endif()
    string(TOLOWER "${target_arch}" target_arch)
    set(is_x64 OFF)
    set(is_arm64 OFF)
    if(CMAKE_SIZEOF_VOID_P EQUAL 8)
        if(target_arch MATCHES "^(x86_64|amd64|x64)$")
            set(is_x64 ON)
        elseif(target_arch MATCHES "^(aarch64|arm64)$")
            set(is_arm64 ON)
        endif()
    endif()

    if(WIN32 AND MSVC AND is_x64)
        # check_language(ASM_MASM) probes in a C-less subproject where CMAKE_CL_64
        # is unset, causing Ninja/Makefile generators to pick 32-bit `ml` instead
        # of `ml64.exe`. Locate the matching toolchain's ml64.exe explicitly and
        # verify it can assemble LzmaDecOpt.asm before enabling ASM_MASM.
        get_filename_component(_msvc_bin_dir "${CMAKE_C_COMPILER}" DIRECTORY)
        find_program(LZMA_DEC_ML64 NAMES ml64 ml64.exe HINTS "${_msvc_bin_dir}")
        set(fallback_reason "ml64.exe unavailable")
        if(LZMA_DEC_ML64)
            set(asm_dir "${PROJECT_SOURCE_DIR}/third_party/7z-algo/Asm/x86")
            set(probe_dir "${CMAKE_CURRENT_BINARY_DIR}/CMakeFiles/LzmaDecOpt-check")
            set(probe_obj "${probe_dir}/LzmaDecOpt.obj")
            file(MAKE_DIRECTORY "${probe_dir}")
            file(REMOVE "${probe_obj}")
            execute_process(
                COMMAND "${LZMA_DEC_ML64}" /nologo /c "-I${asm_dir}" "-Fo${probe_obj}" "${asm_dir}/LzmaDecOpt.asm"
                WORKING_DIRECTORY "${probe_dir}"
                RESULT_VARIABLE probe_result
                OUTPUT_QUIET ERROR_QUIET TIMEOUT 15)
            if(probe_result STREQUAL "0" AND EXISTS "${probe_obj}")
                set(CMAKE_ASM_MASM_COMPILER "${LZMA_DEC_ML64}" CACHE FILEPATH "MASM x64 assembler" FORCE)
                set(LZMA_DEC_ASM_BACKEND MASM PARENT_SCOPE)
                message(STATUS "LzmaDecOpt: enabled MASM x64 backend (${LZMA_DEC_ML64})")
                return()
            endif()
            set(fallback_reason "ml64.exe failed the LzmaDecOpt assembly check")
        endif()
    elseif(NOT MSVC AND is_arm64 AND
           (CMAKE_SYSTEM_NAME STREQUAL "Linux" OR CMAKE_SYSTEM_NAME STREQUAL "Darwin"))
        check_language(ASM)
        if(CMAKE_ASM_COMPILER)
            set(LZMA_DEC_ASM_BACKEND ARM64 PARENT_SCOPE)
            message(STATUS "LzmaDecOpt: enabled ARM64 ASM backend (${CMAKE_ASM_COMPILER})")
            return()
        endif()
        set(fallback_reason "ARM64 assembler unavailable")
    elseif(NOT MSVC AND is_x64 AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
        # These sources use MASM syntax with the Linux x64 calling convention;
        # NASM cannot assemble them. Validate the actual source and ELF target
        # before accepting a possibly unrelated program named uasm or asmc.
        find_program(LZMA_DEC_ASSEMBLER NAMES uasm asmc)
        set(fallback_reason "uasm/asmc unavailable")
        if(LZMA_DEC_ASSEMBLER AND NOT CMAKE_OBJCOPY)
            set(fallback_reason "objcopy unavailable for ELF non-executable stack metadata")
        endif()
        if(LZMA_DEC_ASSEMBLER AND CMAKE_OBJCOPY)
            set(asm_dir "${PROJECT_SOURCE_DIR}/third_party/7z-algo/Asm/x86")
            set(probe_dir "${CMAKE_CURRENT_BINARY_DIR}/CMakeFiles/LzmaDecOpt-check")
            set(probe_obj "${probe_dir}/LzmaDecOpt.o")
            file(MAKE_DIRECTORY "${probe_dir}")
            file(REMOVE "${probe_obj}")
            execute_process(
                COMMAND "${LZMA_DEC_ASSEMBLER}" -elf64 -DABI_LINUX
                    "-I${asm_dir}" "-Fo${probe_obj}" "${asm_dir}/LzmaDecOpt.asm"
                WORKING_DIRECTORY "${probe_dir}"
                RESULT_VARIABLE probe_result
                OUTPUT_QUIET ERROR_QUIET TIMEOUT 15)
            if(probe_result STREQUAL "0" AND EXISTS "${probe_obj}")
                # UASM does not emit GNU-stack metadata. Keep this on the
                # object so installed static consumers inherit a safe stack.
                execute_process(
                    COMMAND "${CMAKE_OBJCOPY}"
                        --add-section .note.GNU-stack=/dev/null
                        --set-section-flags .note.GNU-stack=noload,readonly "${probe_obj}"
                    RESULT_VARIABLE probe_result
                    OUTPUT_QUIET ERROR_QUIET TIMEOUT 15)
            endif()
            if(probe_result STREQUAL "0" AND EXISTS "${probe_obj}")
                file(READ "${probe_obj}" elf_header LIMIT 20 HEX)
                # ELF64, little endian, relocatable, EM_X86_64.
                if(elf_header MATCHES "^7f454c46020101[0-9a-f]*01003e00$")
                    set(LZMA_DEC_ASM_BACKEND ELF64 PARENT_SCOPE)
                    message(STATUS "LzmaDecOpt: enabled Linux x64 backend (${LZMA_DEC_ASSEMBLER})")
                    return()
                endif()
            endif()
            set(fallback_reason "uasm/asmc failed the ELF64 LzmaDecOpt assembly/stack metadata check")
        endif()
    else()
        set(fallback_reason "unsupported target ${CMAKE_SYSTEM_NAME}/${target_arch} (${CMAKE_SIZEOF_VOID_P}-byte pointers)")
    endif()

    message(STATUS "LzmaDecOpt: pure C branchless fallback (${fallback_reason})")
endfunction()
