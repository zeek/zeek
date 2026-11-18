corrosion_import_crate(
    MANIFEST_PATH ${CMAKE_SOURCE_DIR}/Cargo.toml
    CRATES zeek-dns
    LOCKED
    FEATURES cxx
)
corrosion_set_env_vars(zeek_dns "CXXFLAGS=-DZEEK_PLUGIN_SKIP_VERSION_CHECK")

corrosion_add_cxxbridge(zeek-dns-cxx
    CRATE zeek_dns
    FILES cxx.rs
)

target_include_directories(zeek-dns-cxx PRIVATE
    ${CMAKE_BINARY_DIR}
    ${CMAKE_BINARY_DIR}/src
    ${CMAKE_BINARY_DIR}/src/include
    ${CMAKE_SOURCE_DIR}/src/include)
target_link_libraries(zeek-dns-cxx PRIVATE $<BUILD_INTERFACE:zeek_internal>)

target_link_libraries(zeek-dns-cxx PRIVATE zeek_ffi_cxx)

# Create placeholders for CXX-generated headers so CMake can validate
# `target_sources(PUBLIC)` references at configure time on fresh builds.
file(TOUCH
    "${CMAKE_CURRENT_BINARY_DIR}/corrosion_generated/cxxbridge/zeek-dns-cxx/include/rust/cxx.h"
    "${CMAKE_CURRENT_BINARY_DIR}/corrosion_generated/cxxbridge/zeek-dns-cxx/include/zeek-dns-cxx/cxx.h"
)

zeek_add_plugin(
    Zeek DNS
    SOURCES DNS.cc Plugin.cc
    BIFS events.bif
    DEPENDENCIES zeek-dns-cxx)
