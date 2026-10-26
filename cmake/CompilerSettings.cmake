# CompilerSettings.cmake — 7z refactoring project
# Maps existing .mak compiler flags to CMake target_compile_options

include(CheckCCompilerFlag)
include(CheckCXXCompilerFlag)

# ---- C89 Standard for lib7z_algo ----
function(setup_c_compiler target)
    set_property(TARGET ${target} PROPERTY C_STANDARD 90)
    set_property(TARGET ${target} PROPERTY C_STANDARD_REQUIRED ON)
    set_property(TARGET ${target} PROPERTY C_EXTENSIONS OFF)

    if(MSVC)
        target_compile_options(${target} PRIVATE
            /nologo /W4 /WX /GS- /Gy /GR- /GF /utf-8
            $<$<NOT:$<CONFIG:Debug>>:/O2>
            /Zc:wchar_t /Zc:throwingNew /Zc:forScope
        )
        target_compile_definitions(${target} PRIVATE
            _CRT_SECURE_NO_WARNINGS
            _CRT_NONSTDC_NO_WARNINGS
            $<$<CONFIG:Debug>:_DEBUG>
            $<$<CONFIG:Release>:NDEBUG>
        )
    else()
        target_compile_options(${target} PRIVATE
            -Werror -Wall -Wextra
            $<$<NOT:$<CONFIG:Debug>>:-O2>
            -D_REENTRANT -D_FILE_OFFSET_BITS=64 -D_LARGEFILE_SOURCE
            $<$<CONFIG:Debug>:-g>
            $<$<CONFIG:Release>:-DNDEBUG>
        )
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            target_compile_options(${target} PRIVATE -fPIC)
        endif()
        if(NOT WIN32)
            target_link_libraries(${target} PRIVATE pthread)
        endif()
    endif()
endfunction()

# ---- C++17 Standard for lib7z_core/lib7z_ffi/7z ----
function(setup_cxx_compiler target)
    set_property(TARGET ${target} PROPERTY CXX_STANDARD 17)
    set_property(TARGET ${target} PROPERTY CXX_STANDARD_REQUIRED ON)
    set_property(TARGET ${target} PROPERTY CXX_EXTENSIONS OFF)

    if(MSVC)
        target_compile_options(${target} PRIVATE
            /nologo /W4 /WX /GS- /Gy /GR- /GF /EHsc /utf-8
            $<$<NOT:$<CONFIG:Debug>>:/O2>
            /Zc:wchar_t /Zc:throwingNew /Zc:forScope
        )
        target_compile_definitions(${target} PRIVATE
            _CRT_SECURE_NO_WARNINGS
            _CRT_NONSTDC_NO_WARNINGS
            UNICODE _UNICODE
            $<$<CONFIG:Debug>:_DEBUG>
            $<$<CONFIG:Release>:NDEBUG>
        )
    else()
        target_compile_options(${target} PRIVATE
            -Werror -Wall -Wextra
            $<$<NOT:$<CONFIG:Debug>>:-O2>
            $<$<CONFIG:Debug>:-g>
            $<$<CONFIG:Release>:-DNDEBUG>
        )
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            target_compile_options(${target} PRIVATE -fPIC)
        endif()
        target_compile_definitions(${target} PRIVATE
            _REENTRANT _FILE_OFFSET_BITS=64 _LARGEFILE_SOURCE
        )
        if(NOT WIN32)
            target_link_libraries(${target} PRIVATE pthread dl)
        endif()
    endif()
endfunction()
