option(ZEEK_ENABLE_BENCHMARKS "Enable benchmarks in src/benchmarks" ON)

if (NOT ZEEK_ENABLE_BENCHMARKS)
    return()
endif ()

# On Debian/Ubuntu, libbenchmark-dev ships a benchmarkConfig.cmake, so
# can just try to find it.
find_package(benchmark)

if (NOT TARGET benchmark::benchmark)
    message(STATUS_"Failed to find libbenchmark. Install libbenchmark-dev")
    return()
endif ()

# Convenience function to add benchmark executables, called zeek-${name}-benchmark.
function (zeek_add_benchmark name)
    cmake_parse_arguments(FN_ARGS "" "" "SOURCES" ${ARGN})
    if (NOT FN_ARGS_SOURCES)
        message(FATAL_ERROR "zeek_add_benchmark missing SOURCES")
    endif ()

    set(target_name "zeek-${name}-benchmark")
    add_executable(${target_name} ${FN_ARGS_SOURCES})

    set_target_properties(${target_name} PROPERTIES RUNTIME_OUTPUT_NAME ${name})
    set_target_properties(${target_name} PROPERTIES CXX_EXTENSIONS OFF)
    target_compile_features(${target_name} PRIVATE ${ZEEK_CXX_STD})
    target_link_libraries(${target_name} PRIVATE benchmark::benchmark)

    zeek_link_lib(${target_name})
endfunction ()

add_subdirectory(cluster)
