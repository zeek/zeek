cmake_minimum_required(VERSION 3.25)

project(Zeek-Plugin-Conflict-Plugin)

if (NOT ZEEK_DIST)
    message(FATAL_ERROR "ZEEK_DIST not set")
endif ()

set(CMAKE_MODULE_PATH ${ZEEK_DIST}/cmake)

include(ZeekPlugin)

zeek_plugin_begin(Zeek AsciiReader)
zeek_plugin_cc(src/Plugin.cc)
zeek_plugin_end()
