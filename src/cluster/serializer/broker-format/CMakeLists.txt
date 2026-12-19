zeek_add_plugin(
    Zeek Cluster_Serializer_Broker_Format
    INCLUDE_DIRS ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_BINARY_DIR}
    SOURCES Plugin.cc Serializer.cc Test.cc)

add_subdirectory(fuzzer)
