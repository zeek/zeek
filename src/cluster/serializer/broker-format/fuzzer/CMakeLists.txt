# Only build this if other fuzzers are enabled.
if (NOT ZEEK_ENABLE_FUZZERS)
    return()
endif ()

# -fsanitize=fuzzer only works with clang.
if (NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    return()
endif ()

add_executable(broker-format-fuzzer Fuzzer.cc)

target_compile_features(broker-format-fuzzer PRIVATE ${ZEEK_CXX_STD})
target_compile_options(broker-format-fuzzer PRIVATE -fsanitize=fuzzer)
target_link_options(broker-format-fuzzer PRIVATE -fsanitize=fuzzer)
zeek_link_lib(broker-format-fuzzer)
