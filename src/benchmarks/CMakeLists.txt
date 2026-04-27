if (NOT TARGET benchmark::benchmark)
    return()
endif ()

# Convenience function to add benchmark executables.
function (zeek_add_benchmark name)
    cmake_parse_arguments(FN_ARGS "" "" "SOURCES" ${ARGN})
    if (NOT FN_ARGS_SOURCES)
        message(FATAL_ERROR "add_benchmark called without any SOURCES")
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
