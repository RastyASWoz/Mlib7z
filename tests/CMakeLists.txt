find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_executable(test_seamless_open unit/test_seamless_open.cpp)
setup_cxx_compiler(test_seamless_open)
target_link_libraries(test_seamless_open PRIVATE lib7z_core)
add_test(NAME test_seamless_open COMMAND test_seamless_open)
set_tests_properties(test_seamless_open PROPERTIES LABELS "common")
set(fuzz_corpus "${CMAKE_CURRENT_BINARY_DIR}/fuzz-corpus")
set(fuzz_corpus_stamp "${CMAKE_CURRENT_BINARY_DIR}/fuzz-corpus.stamp")
add_custom_command(OUTPUT "${fuzz_corpus_stamp}"
    COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/fuzzing/build_corpus.py" "${fuzz_corpus}"
    COMMAND "${CMAKE_COMMAND}" -E touch "${fuzz_corpus_stamp}"
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/fuzzing/build_corpus.py"
    COMMENT "Building 7z/ZIP/TAR fuzz seeds"
    VERBATIM)
add_custom_target(fuzz_corpus DEPENDS "${fuzz_corpus_stamp}")

foreach(boundary_test IN ITEMS test_extreme_boundaries test_fuzz_smoke)
    if(boundary_test STREQUAL "test_fuzz_smoke")
        add_executable(${boundary_test} fuzzing/fuzz_archive.cpp)
        target_compile_definitions(${boundary_test} PRIVATE LIB7Z_FUZZ_SMOKE)
    else()
        add_executable(${boundary_test} unit/test_extreme_boundaries.cpp)
    endif()
    setup_cxx_compiler(${boundary_test})
    target_link_libraries(${boundary_test} PRIVATE lib7z_core)
    add_dependencies(${boundary_test} fuzz_corpus)
    add_test(NAME ${boundary_test} COMMAND ${boundary_test} "${fuzz_corpus}")
    set_tests_properties(${boundary_test} PROPERTIES LABELS "common" TIMEOUT 60)
endforeach()

add_executable(test_metadata_links unit/test_metadata_links.cpp)
setup_cxx_compiler(test_metadata_links)
target_link_libraries(test_metadata_links PRIVATE lib7z_core)
add_test(NAME test_metadata_links COMMAND test_metadata_links)
set_tests_properties(test_metadata_links PROPERTIES LABELS "common")

add_executable(test_progress_cancellation unit/test_progress_cancellation.cpp)
setup_cxx_compiler(test_progress_cancellation)
target_link_libraries(test_progress_cancellation PRIVATE lib7z_core)
if(BUILD_LIB7Z_FFI)
    target_link_libraries(test_progress_cancellation PRIVATE lib7z_ffi)
    target_compile_definitions(test_progress_cancellation PRIVATE MLIB7Z_TEST_FFI)
    if(WIN32)
        add_custom_command(TARGET test_progress_cancellation POST_BUILD
            COMMAND "${CMAKE_COMMAND}" -E copy_if_different
                "$<TARGET_FILE:lib7z_ffi>" "$<TARGET_FILE_DIR:test_progress_cancellation>")
    endif()
endif()
add_test(NAME test_progress_cancellation COMMAND test_progress_cancellation)
set_property(TEST test_progress_cancellation PROPERTY LABELS "common")

if(MLIB7Z_ENABLE_EXTENDED_FORMATS)
    add_executable(test_tier2_formats unit/test_tier2_formats.cpp)
    setup_cxx_compiler(test_tier2_formats)
    target_link_libraries(test_tier2_formats PRIVATE lib7z_core)
    if(BUILD_LIB7Z_FFI)
        target_link_libraries(test_tier2_formats PRIVATE lib7z_ffi)
        target_compile_definitions(test_tier2_formats PRIVATE MLIB7Z_TEST_FFI)
        if(WIN32)
            add_custom_command(TARGET test_tier2_formats POST_BUILD
                COMMAND "${CMAKE_COMMAND}" -E copy_if_different
                    "$<TARGET_FILE:lib7z_ffi>" "$<TARGET_FILE_DIR:test_tier2_formats>")
        endif()
    endif()
    add_test(NAME test_tier2_formats COMMAND test_tier2_formats
        "${CMAKE_SOURCE_DIR}/tests/fixtures" "${CMAKE_CURRENT_BINARY_DIR}/tier2-output")
    set_property(TEST test_tier2_formats PROPERTY LABELS "common")
endif()

add_executable(test_offset_substream unit/test_offset_substream.cpp)
setup_cxx_compiler(test_offset_substream)
target_link_libraries(test_offset_substream PRIVATE lib7z_core)
add_test(NAME test_offset_substream COMMAND test_offset_substream)
set_tests_properties(test_offset_substream PROPERTIES
    LABELS "common"
    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}")

add_executable(test_encoding unit/test_encoding.cpp)
setup_cxx_compiler(test_encoding)
target_link_libraries(test_encoding PRIVATE lib7z_core)
if(BUILD_LIB7Z_FFI)
    target_link_libraries(test_encoding PRIVATE lib7z_ffi)
    target_compile_definitions(test_encoding PRIVATE MLIB7Z_TEST_FFI)
    if(WIN32)
        add_custom_command(TARGET test_encoding POST_BUILD
            COMMAND "${CMAKE_COMMAND}" -E copy_if_different
                "$<TARGET_FILE:lib7z_ffi>" "$<TARGET_FILE_DIR:test_encoding>")
    endif()
endif()
add_test(NAME test_encoding COMMAND test_encoding "${CMAKE_CURRENT_BINARY_DIR}/encoding-output")
set_tests_properties(test_encoding PROPERTIES LABELS "common")

add_executable(test_extract_resilience unit/test_extract_resilience.cpp)
setup_cxx_compiler(test_extract_resilience)
target_link_libraries(test_extract_resilience PRIVATE lib7z_core)
if(BUILD_LIB7Z_FFI)
    target_link_libraries(test_extract_resilience PRIVATE lib7z_ffi)
    target_compile_definitions(test_extract_resilience PRIVATE MLIB7Z_TEST_FFI)
    if(WIN32)
        add_custom_command(TARGET test_extract_resilience POST_BUILD
            COMMAND "${CMAKE_COMMAND}" -E copy_if_different
                "$<TARGET_FILE:lib7z_ffi>" "$<TARGET_FILE_DIR:test_extract_resilience>")
    endif()
endif()
add_test(NAME test_extract_resilience COMMAND test_extract_resilience
    "${CMAKE_SOURCE_DIR}/tests/fixtures/header-encryption/headers.7z")
set_property(TEST test_extract_resilience PROPERTY LABELS "common")

add_executable(test_smart_volume_resolver unit/test_smart_volume_resolver.cpp)
setup_cxx_compiler(test_smart_volume_resolver)
target_link_libraries(test_smart_volume_resolver PRIVATE lib7z_core)
if(BUILD_LIB7Z_FFI)
    target_link_libraries(test_smart_volume_resolver PRIVATE lib7z_ffi)
    target_compile_definitions(test_smart_volume_resolver PRIVATE MLIB7Z_TEST_FFI)
    if(WIN32)
        add_custom_command(TARGET test_smart_volume_resolver POST_BUILD
            COMMAND "${CMAKE_COMMAND}" -E copy_if_different
                "$<TARGET_FILE:lib7z_ffi>" "$<TARGET_FILE_DIR:test_smart_volume_resolver>")
    endif()
endif()
add_test(NAME test_smart_volume_resolver COMMAND test_smart_volume_resolver
    "${CMAKE_SOURCE_DIR}/tests/fixtures" "${CMAKE_CURRENT_BINARY_DIR}")
set_property(TEST test_smart_volume_resolver PROPERTY LABELS "common")

if(BUILD_LIB7Z_FFI)
    add_executable(test_header_encryption unit/test_header_encryption.cpp)
    setup_cxx_compiler(test_header_encryption)
    target_link_libraries(test_header_encryption PRIVATE lib7z_core lib7z_ffi)
    if(WIN32)
        add_custom_command(TARGET test_header_encryption POST_BUILD
            COMMAND "${CMAKE_COMMAND}" -E copy_if_different
                "$<TARGET_FILE:lib7z_ffi>" "$<TARGET_FILE_DIR:test_header_encryption>")
    endif()
    add_test(NAME test_header_encryption COMMAND test_header_encryption
        "${CMAKE_SOURCE_DIR}/tests/fixtures/header-encryption"
        "${CMAKE_CURRENT_BINARY_DIR}/header-encryption-output")
    set_tests_properties(test_header_encryption PROPERTIES LABELS "common")
endif()
