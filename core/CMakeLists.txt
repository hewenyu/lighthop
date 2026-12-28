cmake_minimum_required(VERSION 3.22)
if(APPLE AND NOT CMAKE_SYSTEM_NAME STREQUAL "iOS")
    set(CMAKE_OSX_DEPLOYMENT_TARGET "14.0" CACHE STRING "Minimum macOS deployment version")
    set(CMAKE_SKIP_RPATH ON)
endif()
project(lighthop_core LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Threads REQUIRED)
include(cmake/dependencies.cmake)

if(APPLE)
    enable_language(OBJCXX)
endif()

if(IOS OR ANDROID)
    set(_lh_default_controller_only ON)
else()
    set(_lh_default_controller_only OFF)
endif()
option(LIGHTHOP_CONTROLLER_ONLY "Build controller-only client without host capture/injection/unattended modules" ${_lh_default_controller_only})
option(LIGHTHOP_ENABLE_X11 "Build the Linux X11 desktop with OpenH264" OFF)
set(LIGHTHOP_CORE_VERSION "" CACHE STRING "Override reported core version (defaults to 0.1.0 when empty)")

add_library(lighthop_core STATIC
    src/audio_codec.cpp
    src/av_pipeline.cpp
    src/clipboard_sync.cpp
    src/control_client.cpp
    src/control_runtime.cpp
    src/desktop_stream.cpp
    src/crypto.cpp
    src/e2ee.cpp
    src/engine.cpp
    src/http_ws.cpp
    src/input_ledger.cpp
    src/ipc_server.cpp
    src/keystore.cpp
    src/mux.cpp
    src/platform/platform_common.cpp
    src/rpc_dispatcher.cpp
    src/stun.cpp
    src/transport.cpp
    src/wire.cpp
)
target_include_directories(lighthop_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
if(NOT "${LIGHTHOP_CORE_VERSION}" STREQUAL "")
    if(NOT LIGHTHOP_CORE_VERSION MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z-]+(\\.[0-9A-Za-z-]+)*)?$")
        message(FATAL_ERROR "Invalid LIGHTHOP_CORE_VERSION: ${LIGHTHOP_CORE_VERSION}")
    endif()
    target_compile_definitions(lighthop_core PRIVATE LIGHTHOP_CORE_VERSION="${LIGHTHOP_CORE_VERSION}")
endif()
if(LIGHTHOP_CONTROLLER_ONLY)
    target_compile_definitions(lighthop_core PUBLIC LH_CONTROLLER_ONLY=1)
endif()
target_link_libraries(lighthop_core PRIVATE
    lighthop_sodium
    opus
    Threads::Threads
)
if(WIN32)
    target_sources(lighthop_core PRIVATE
        src/platform/windows/win_http_ws.cpp
        src/platform/windows/win_codec.cpp
        src/platform/windows/win_session_window.cpp
        src/platform/windows/win_input_clipboard.cpp
    )
    target_link_libraries(lighthop_core PRIVATE
        ws2_32 advapi32 crypt32 winhttp iphlpapi
        d3d11 dxgi mfplat mfreadwrite mfuuid ole32 user32 gdi32
    )
    if(NOT LIGHTHOP_CONTROLLER_ONLY)
        target_sources(lighthop_core PRIVATE
            src/platform/windows/win_capture.cpp
        )
    endif()
elseif(APPLE)
    target_sources(lighthop_core PRIVATE src/platform/apple/apple_http_ws.mm)
    set_source_files_properties(src/platform/apple/apple_http_ws.mm PROPERTIES COMPILE_OPTIONS "-fobjc-arc")
    target_link_libraries(lighthop_core PRIVATE "-framework Foundation" "-framework CoreFoundation" "-framework Security")
    if(NOT IOS)
        set(_lh_macos_sources
            src/platform/macos/macos_codec.mm
            src/platform/macos/macos_session_window.mm
            src/platform/macos/macos_input_clipboard.mm
        )
        if(NOT LIGHTHOP_CONTROLLER_ONLY)
            list(APPEND _lh_macos_sources
                src/platform/macos/macos_capture.mm
            )
            target_link_libraries(lighthop_core PRIVATE "-weak_framework ScreenCaptureKit")
        endif()
        target_sources(lighthop_core PRIVATE ${_lh_macos_sources})
        set_source_files_properties(${_lh_macos_sources} PROPERTIES COMPILE_OPTIONS "-fobjc-arc")
        target_link_libraries(lighthop_core PRIVATE
            "-framework AppKit"
            "-framework Metal"
            "-framework QuartzCore"
            "-framework VideoToolbox"
            "-framework CoreMedia"
            "-framework CoreVideo"
            "-framework ApplicationServices"
        )
    endif()
elseif(NOT ANDROID)
    find_package(OpenSSL REQUIRED)
    target_compile_definitions(lighthop_core PRIVATE LIGHTHOP_HAS_OPENSSL=1)
    target_link_libraries(lighthop_core PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    if(LIGHTHOP_ENABLE_X11 AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
        find_package(X11 REQUIRED)
        find_path(OPENH264_INCLUDE_DIR wels/codec_api.h REQUIRED)
        find_library(OPENH264_LIBRARY openh264 REQUIRED)
        find_path(YUV_INCLUDE_DIR libyuv.h REQUIRED)
        find_library(YUV_LIBRARY yuv REQUIRED)
        target_compile_definitions(lighthop_core PUBLIC LH_X11=1)
        target_sources(lighthop_core PRIVATE
            src/platform/linux/openh264.cpp
            src/platform/linux/x11_viewer.cpp
            src/platform/linux/x11_clipboard.cpp)
        target_include_directories(lighthop_core PRIVATE ${OPENH264_INCLUDE_DIR} ${YUV_INCLUDE_DIR})
        target_link_libraries(lighthop_core PRIVATE
            X11::X11 ${OPENH264_LIBRARY} ${YUV_LIBRARY})
        if(NOT LIGHTHOP_CONTROLLER_ONLY)
            find_package(X11 REQUIRED COMPONENTS Xtst Xfixes Xext)
            target_sources(lighthop_core PRIVATE
                src/platform/linux/x11_desktop.cpp)
            target_link_libraries(lighthop_core PRIVATE
                X11::Xtst X11::Xfixes X11::Xext)
        endif()
    endif()
endif()

install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/../LICENSE"
    DESTINATION . COMPONENT client_notices EXCLUDE_FROM_ALL)
install(FILES "${libsodium_SOURCE_DIR}/LICENSE"
    DESTINATION licenses COMPONENT client_notices RENAME libsodium.txt EXCLUDE_FROM_ALL)
install(FILES "${opus_SOURCE_DIR}/COPYING"
    DESTINATION licenses COMPONENT client_notices RENAME opus.txt EXCLUDE_FROM_ALL)
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/../third_party/nsh/LICENSE-APACHE"
    DESTINATION licenses COMPONENT client_notices RENAME nsh.txt EXCLUDE_FROM_ALL)

if(NOT IOS AND NOT ANDROID)
add_executable(lighthop_ipc_daemon src/ipc_daemon.cpp)
target_link_libraries(lighthop_ipc_daemon PRIVATE lighthop_core Threads::Threads)
install(TARGETS lighthop_ipc_daemon RUNTIME DESTINATION . COMPONENT desktop)

if(WIN32 AND NOT LIGHTHOP_CONTROLLER_ONLY)
    add_executable(lighthop_win_launcher WIN32 src/platform/windows/win_launcher.cpp)
    set_target_properties(lighthop_win_launcher PROPERTIES
        OUTPUT_NAME Lighthop
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/launcher"
    )
    target_link_libraries(lighthop_win_launcher PRIVATE advapi32 bcrypt)
    target_compile_options(lighthop_win_launcher PRIVATE $<$<BOOL:${MSVC}>:/W4>)
    install(TARGETS lighthop_win_launcher RUNTIME DESTINATION . COMPONENT desktop)
endif()

if(APPLE AND NOT IOS AND NOT LIGHTHOP_CONTROLLER_ONLY)
    add_executable(lighthop_macos_launcher src/platform/macos/macos_launcher.cpp)
    set_target_properties(lighthop_macos_launcher PROPERTIES
        OUTPUT_NAME Lighthop
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/launcher"
    )
    target_compile_options(lighthop_macos_launcher PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion)
    install(TARGETS lighthop_macos_launcher RUNTIME DESTINATION . COMPONENT desktop)
endif()

if(MSVC)
    target_compile_options(lighthop_ipc_daemon PRIVATE /W4)
else()
    target_compile_options(lighthop_ipc_daemon PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion)
endif()

enable_testing()

add_executable(c_abi_smoke_test tests/c_abi_smoke_test.c)
target_link_libraries(c_abi_smoke_test PRIVATE lighthop_core)
add_test(NAME c_abi_smoke_test COMMAND c_abi_smoke_test)

add_executable(engine_abi_test tests/engine_abi_test.cpp)
target_link_libraries(engine_abi_test PRIVATE lighthop_core)
add_test(NAME engine_abi_test COMMAND engine_abi_test)

add_executable(wire_test tests/wire_test.cpp)
target_link_libraries(wire_test PRIVATE lighthop_core)
add_test(NAME wire_test COMMAND wire_test "${CMAKE_CURRENT_SOURCE_DIR}/../protocol/wire-v1-vectors.json")

add_executable(crypto_audio_test tests/crypto_audio_test.cpp)
target_link_libraries(crypto_audio_test PRIVATE lighthop_core)
add_test(NAME crypto_audio_test COMMAND crypto_audio_test)

add_executable(ipc_server_test tests/ipc_server_test.cpp)
target_include_directories(ipc_server_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(ipc_server_test PRIVATE lighthop_core Threads::Threads)
if(WIN32)
    target_link_libraries(ipc_server_test PRIVATE ws2_32)
endif()
add_test(NAME ipc_server_test COMMAND ipc_server_test)

add_executable(e2ee_test tests/e2ee_test.cpp)
target_link_libraries(e2ee_test PRIVATE lighthop_core)
add_test(NAME e2ee_test COMMAND e2ee_test)

add_executable(transport_migration_test tests/transport_migration_test.cpp)
target_compile_definitions(transport_migration_test PRIVATE LIGHTHOP_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(transport_migration_test PRIVATE lighthop_core Threads::Threads)
if(WIN32)
    target_link_libraries(transport_migration_test PRIVATE ws2_32)
endif()
add_test(NAME transport_migration_test COMMAND transport_migration_test)

add_executable(mux_input_clipboard_test tests/mux_input_clipboard_test.cpp)
target_link_libraries(mux_input_clipboard_test PRIVATE lighthop_core)
add_test(NAME mux_input_clipboard_test COMMAND mux_input_clipboard_test)

add_executable(av_pipeline_test tests/av_pipeline_test.cpp)
target_link_libraries(av_pipeline_test PRIVATE lighthop_core)
add_test(NAME av_pipeline_test COMMAND av_pipeline_test)

add_executable(platform_state_test tests/platform_state_test.cpp)
target_link_libraries(platform_state_test PRIVATE lighthop_core)
add_test(NAME platform_state_test COMMAND platform_state_test)

if(LIGHTHOP_ENABLE_X11 AND NOT LIGHTHOP_CONTROLLER_ONLY AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(linux_desktop_test tests/linux_desktop_test.cpp)
    target_link_libraries(linux_desktop_test PRIVATE lighthop_core X11::X11)
    add_test(NAME linux_desktop_test COMMAND xvfb-run -a -s "-screen 0 640x400x24 -nolisten tcp" $<TARGET_FILE:linux_desktop_test>)
endif()

add_executable(controller_only_role_test tests/controller_only_role_test.cpp)
target_link_libraries(controller_only_role_test PRIVATE lighthop_core Threads::Threads)
if(WIN32)
    target_link_libraries(controller_only_role_test PRIVATE ws2_32)
endif()
add_test(NAME controller_only_role_test COMMAND controller_only_role_test)

add_executable(http_ws_test tests/http_ws_test.cpp)
target_link_libraries(http_ws_test PRIVATE lighthop_core Threads::Threads)
if(WIN32)
    target_link_libraries(http_ws_test PRIVATE ws2_32)
elseif(NOT APPLE)
    target_link_libraries(http_ws_test PRIVATE OpenSSL::SSL OpenSSL::Crypto)
endif()
add_test(NAME http_ws_test COMMAND http_ws_test)

set(_lighthop_test_targets
    c_abi_smoke_test
    engine_abi_test
    wire_test
    crypto_audio_test
    ipc_server_test
    e2ee_test
    transport_migration_test
    mux_input_clipboard_test
    av_pipeline_test
    platform_state_test
    controller_only_role_test
    http_ws_test
)

if(APPLE AND NOT IOS AND NOT LIGHTHOP_CONTROLLER_ONLY)
    add_executable(macos_platform_test tests/macos_platform_test.mm)
    set_source_files_properties(tests/macos_platform_test.mm PROPERTIES COMPILE_OPTIONS "-fobjc-arc")
    target_include_directories(macos_platform_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_link_libraries(macos_platform_test PRIVATE lighthop_core Threads::Threads "-framework AppKit" "-framework Foundation")
    add_test(NAME macos_platform_test COMMAND macos_platform_test)
    list(APPEND _lighthop_test_targets macos_platform_test)
endif()
if(WIN32 AND NOT LIGHTHOP_CONTROLLER_ONLY)
    add_executable(windows_platform_test tests/windows_platform_test.cpp)
    target_include_directories(windows_platform_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_link_libraries(windows_platform_test PRIVATE lighthop_core advapi32 user32 gdi32 ws2_32)
    add_test(NAME windows_platform_test COMMAND windows_platform_test)
    list(APPEND _lighthop_test_targets windows_platform_test)
endif()
if(MSVC)
    foreach(test_target ${_lighthop_test_targets})
        target_compile_options(${test_target} PRIVATE /W4)
    endforeach()
else()
    foreach(test_target ${_lighthop_test_targets})
        target_compile_options(${test_target} PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion)
    endforeach()
endif()
endif()

if(MSVC)
    target_compile_options(lighthop_core PRIVATE /W4)
else()
    target_compile_options(lighthop_core PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion)
endif()
