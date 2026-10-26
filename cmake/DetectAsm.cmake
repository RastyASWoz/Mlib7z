# DetectAsm.cmake — 7z refactoring project
# Detects assembly compiler and selects ASM files per architecture.
# C fallbacks always exist, so ASM is fully optional.

function(detect_asm)
    set(HAS_X86_ASM OFF PARENT_SCOPE)
    set(HAS_X64_ASM OFF PARENT_SCOPE)
    set(HAS_ARM64_ASM OFF PARENT_SCOPE)
    set(ASM_FILES "" PARENT_SCOPE)

    if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|amd64")
        set(IS_X64 ON)
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "i[3456]86")
        set(IS_X86 ON)
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|ARM64|arm64")
        set(IS_ARM64 ON)
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^arm")
        set(IS_ARM ON)
    endif()

    if((IS_X86 OR IS_X64) AND MSVC)
        # MASM (ml64.exe / ml.exe) — Windows only
        enable_language(ASM_MASM)
        set(HAS_X86_ASM ON)
        if(IS_X86)
            set(HAS_X86_ASM ON PARENT_SCOPE)
        elseif(IS_X64)
            set(HAS_X64_ASM ON PARENT_SCOPE)
        endif()
        message(STATUS "ASM: MASM detected — x86/x64 optimized routines enabled")
    elseif((IS_X86 OR IS_X64) AND (NOT MSVC))
        # NASM — cross-platform x86 assembler
        find_program(NASM_EXECUTABLE nasm)
        if(NASM_EXECUTABLE)
            enable_language(ASM_NASM)
            if(IS_X86)
                set(HAS_X86_ASM ON PARENT_SCOPE)
            elseif(IS_X64)
                set(HAS_X64_ASM ON PARENT_SCOPE)
            endif()
            message(STATUS "ASM: NASM found — x86/x64 optimized routines enabled")
        else()
            message(STATUS "ASM: NASM not found — using C fallbacks for x86/x64")
        endif()
    endif()

    if(IS_ARM64 OR IS_ARM)
        # GAS (.S files) — Linux/macOS standard
        enable_language(ASM)
        set(HAS_ARM64_ASM ON PARENT_SCOPE)
        message(STATUS "ASM: GAS — ARM/ARM64 optimized routines enabled")
    endif()

    set(HAS_X86_ASM ${HAS_X86_ASM} PARENT_SCOPE)
    set(HAS_X64_ASM ${HAS_X64_ASM} PARENT_SCOPE)
    set(HAS_ARM64_ASM ${HAS_ARM64_ASM} PARENT_SCOPE)
endfunction()

# Returns list of ASM source files for the target architecture.
# If no assembler, returns C fallback sources.
function(get_asm_sources OUT_VAR)
    set(ASM_DIR "${CMAKE_SOURCE_DIR}/third_party/7z-algo/Asm")
    set(C_SOURCES "")

    if(HAS_X86_ASM OR HAS_X64_ASM)
        list(APPEND C_SOURCES
            "${ASM_DIR}/x86/7zCrcOpt.asm"
            "${ASM_DIR}/x86/XzCrc64Opt.asm"
            "${ASM_DIR}/x86/Sha1Opt.asm"
            "${ASM_DIR}/x86/Sha256Opt.asm"
            "${ASM_DIR}/x86/Sort.asm"
            "${ASM_DIR}/x86/AesOpt.asm"
        )
        if(HAS_X64_ASM)
            list(APPEND C_SOURCES "${ASM_DIR}/x86/LzFindOpt.asm")
        endif()
        if(USE_LZMA_DEC_ASM AND HAS_X64_ASM)
            list(APPEND C_SOURCES "${ASM_DIR}/x86/LzmaDecOpt.asm")
        endif()
    elseif(IS_ARM64 OR IS_ARM)
        list(APPEND C_SOURCES
            "${ASM_DIR}/arm64/LzmaDecOpt.S"
            "${ASM_DIR}/arm64/7zAsm.S"
        )
        if(IS_ARM)
            list(APPEND C_SOURCES
                "${ASM_DIR}/arm/7zCrcOpt.asm"
                "${ASM_DIR}/arm/7zAsm.S"
                "${ASM_DIR}/arm/LzmaDecOpt.S"
            )
        endif()
    else()
        # C fallbacks — always compiled
        message(STATUS "ASM: Using C fallback implementations")
    endif()

    # Always compile C fallbacks for unused architectures
    # These are compiled as part of lib7z_algo

    set(${OUT_VAR} "${C_SOURCES}" PARENT_SCOPE)
endfunction()
