cmake_minimum_required(VERSION 3.22)
project(lighthop_android_jni LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(LIGHTHOP_CONTROLLER_ONLY ON CACHE BOOL "" FORCE)
add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../../../core" "${CMAKE_CURRENT_BINARY_DIR}/core")

add_library(lighthop_jni SHARED lighthop_jni.cpp)
target_include_directories(lighthop_jni PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../../../core/include")
target_link_libraries(lighthop_jni PRIVATE lighthop_core android mediandk log)
target_link_options(lighthop_jni PRIVATE "-Wl,-z,max-page-size=16384")
install(TARGETS lighthop_jni LIBRARY DESTINATION "lib/${ANDROID_ABI}" COMPONENT apk)
