cmake_minimum_required(VERSION 3.22)
project(lighthop_core LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Threads REQUIRED)
include(cmake/dependencies.cmake)

add_library(lighthop_core STATIC
    src/audio_codec.cpp
    src/crypto.cpp
    src/e2ee.cpp
    src/engine.cpp
    src/ipc_server.cpp
    src/keystore.cpp
    src/wire.cpp
)
target_include_directories(lighthop_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(lighthop_core PRIVATE
    lighthop_sodium
    opus
    Threads::Threads
)
if(WIN32)
    target_link_libraries(lighthop_core PRIVATE ws2_32 advapi32 crypt32)
elseif(APPLE)
    target_link_libraries(lighthop_core PRIVATE "-framework CoreFoundation" "-framework Security")
endif()

add_executable(lighthop_ipc_daemon src/ipc_daemon.cpp)
target_link_libraries(lighthop_ipc_daemon PRIVATE lighthop_core Threads::Threads)

if(MSVC)
    target_compile_options(lighthop_core PRIVATE /W4)
    target_compile_options(lighthop_ipc_daemon PRIVATE /W4)
else()
    target_compile_options(lighthop_core PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion)
    target_compile_options(lighthop_ipc_daemon PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion)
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

add_executable(crypto_audio_test tests/crypto_audio_test.cpp)
target_link_libraries(crypto_audio_test PRIVATE lighthop_core)
add_test(NAME crypto_audio_test COMMAND crypto_audio_test)

add_executable(session_lifecycle_test tests/session_lifecycle_test.cpp)
target_link_libraries(session_lifecycle_test PRIVATE lighthop_core Threads::Threads)
add_test(NAME session_lifecycle_test COMMAND session_lifecycle_test)

add_executable(ipc_server_test tests/ipc_server_test.cpp)
target_link_libraries(ipc_server_test PRIVATE lighthop_core Threads::Threads)
if(WIN32)
    target_link_libraries(ipc_server_test PRIVATE ws2_32)
endif()
add_test(NAME ipc_server_test COMMAND ipc_server_test)

add_executable(e2ee_test tests/e2ee_test.cpp)
target_link_libraries(e2ee_test PRIVATE lighthop_core)
add_test(NAME e2ee_test COMMAND e2ee_test)

set(_lighthop_test_targets
    c_abi_smoke_test
    engine_abi_test
    handle_table_test
    wire_test
    crypto_audio_test
    session_lifecycle_test
    ipc_server_test
    e2ee_test
)
if(MSVC)
    foreach(test_target ${_lighthop_test_targets})
        target_compile_options(${test_target} PRIVATE /W4)
    endforeach()
else()
    foreach(test_target ${_lighthop_test_targets})
        target_compile_options(${test_target} PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion)
    endforeach()
endif()
