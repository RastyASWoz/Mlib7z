cmake_minimum_required(VERSION 3.16)
project(Mlib7zInstalledConsumer LANGUAGES C CXX)
find_package(Mlib7z CONFIG REQUIRED)
add_executable(sdk_consumer "${CONSUMER_SOURCE}")
target_link_libraries(sdk_consumer PRIVATE Mlib7z::core)
enable_testing()
add_test(NAME InstalledCppApi COMMAND sdk_consumer)
set_tests_properties(InstalledCppApi PROPERTIES WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")

if(REQUIRE_FFI AND NOT TARGET Mlib7z::ffi)
    message(FATAL_ERROR "Installed SDK does not export Mlib7z::ffi")
endif()
if(TARGET Mlib7z::ffi)
    add_executable(sdk_c_consumer "${C_CONSUMER_SOURCE}")
    set_target_properties(sdk_c_consumer PROPERTIES
        C_STANDARD 99
        C_STANDARD_REQUIRED ON
        C_EXTENSIONS OFF)
    target_link_libraries(sdk_c_consumer PRIVATE Mlib7z::ffi)
    if(WIN32)
        add_custom_command(TARGET sdk_c_consumer POST_BUILD
            COMMAND "${CMAKE_COMMAND}" -E copy_if_different
                "$<TARGET_FILE:Mlib7z::ffi>" "$<TARGET_FILE_DIR:sdk_c_consumer>"
            VERBATIM)
    endif()
    add_test(NAME InstalledCApi COMMAND sdk_c_consumer)
    set_tests_properties(InstalledCApi PROPERTIES WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")
endif()
