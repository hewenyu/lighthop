cmake_minimum_required(VERSION 3.22)
project(lighthop_core LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Threads REQUIRED)

add_library(lighthop_core STATIC
    src/engine.cpp
    src/wire.cpp
)
target_include_directories(lighthop_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
if(MSVC)
    target_compile_options(lighthop_core PRIVATE /W4)
else()
    target_compile_options(lighthop_core PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion)
endif()

enable_testing()

add_executable(c_abi_smoke_test tests/c_abi_smoke_test.c)
target_link_libraries(c_abi_smoke_test PRIVATE lighthop_core)
add_test(NAME c_abi_smoke_test COMMAND c_abi_smoke_test)

add_executable(engine_abi_test tests/engine_abi_test.cpp)
target_link_libraries(engine_abi_test PRIVATE lighthop_core)
add_test(NAME engine_abi_test COMMAND engine_abi_test)

add_executable(handle_table_test tests/handle_table_test.cpp)
target_link_libraries(handle_table_test PRIVATE lighthop_core Threads::Threads)
add_test(NAME handle_table_test COMMAND handle_table_test)

add_executable(wire_test tests/wire_test.cpp)
target_link_libraries(wire_test PRIVATE lighthop_core)
add_test(NAME wire_test COMMAND wire_test "${CMAKE_CURRENT_SOURCE_DIR}/../protocol/wire-v1-vectors.json")

if(MSVC)
    foreach(test_target c_abi_smoke_test engine_abi_test handle_table_test wire_test)
        target_compile_options(${test_target} PRIVATE /W4)
    endforeach()
else()
    foreach(test_target c_abi_smoke_test engine_abi_test handle_table_test wire_test)
        target_compile_options(${test_target} PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion)
    endforeach()
endif()
