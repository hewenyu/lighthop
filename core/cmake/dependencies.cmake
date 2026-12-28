if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()

include(FetchContent)

set(OPUS_BUILD_PROGRAMS OFF CACHE BOOL "" FORCE)
set(OPUS_BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(OPUS_BUILD_SHARED_LIBRARY OFF CACHE BOOL "" FORCE)
set(OPUS_BUILD_FRAMEWORK OFF CACHE BOOL "" FORCE)
set(OPUS_STATIC_RUNTIME OFF CACHE BOOL "" FORCE)
set(OPUS_INSTALL_PKG_CONFIG_MODULE OFF CACHE BOOL "" FORCE)
set(OPUS_INSTALL_CMAKE_CONFIG_MODULE OFF CACHE BOOL "" FORCE)
if(IOS OR ANDROID)
    set(OPUS_DISABLE_INTRINSICS ON CACHE BOOL "" FORCE)
endif()

FetchContent_Declare(
    opus
    URL "https://downloads.xiph.org/releases/opus/opus-1.6.1.tar.gz"
    URL_HASH SHA256=6ffcb593207be92584df15b32466ed64bbec99109f007c82205f0194572411a1
)
FetchContent_MakeAvailable(opus)

get_target_property(_lighthop_opus_includes opus INTERFACE_INCLUDE_DIRECTORIES)
if(_lighthop_opus_includes)
    set_target_properties(opus PROPERTIES
        INTERFACE_SYSTEM_INCLUDE_DIRECTORIES "${_lighthop_opus_includes}"
    )
endif()

FetchContent_Declare(
    libsodium
    URL "https://download.libsodium.org/libsodium/releases/libsodium-1.0.23.tar.gz"
    URL_HASH SHA256=7a43b97568d3a6b6dbfe1ccef8f13a7a0a04d8ec06499c0353014d5bfe47adf4
    SOURCE_SUBDIR __no_cmake__
)
FetchContent_MakeAvailable(libsodium)

if(MSVC OR IOS OR ANDROID OR CMAKE_CROSSCOMPILING)
    set(_sodium_gen_dir "${CMAKE_CURRENT_BINARY_DIR}/libsodium-gen")
    file(COPY "${libsodium_SOURCE_DIR}/src/libsodium/include" DESTINATION "${_sodium_gen_dir}")
    configure_file(
        "${libsodium_SOURCE_DIR}/builds/msvc/version.h"
        "${_sodium_gen_dir}/include/sodium/version.h"
        COPYONLY
    )
    file(GLOB_RECURSE _sodium_sources CONFIGURE_DEPENDS "${libsodium_SOURCE_DIR}/src/libsodium/*.c")
    add_library(lighthop_sodium STATIC ${_sodium_sources})
    set_target_properties(lighthop_sodium PROPERTIES
        C_EXTENSIONS ON
    )
    target_include_directories(lighthop_sodium SYSTEM PUBLIC "${_sodium_gen_dir}/include")
    target_include_directories(lighthop_sodium PRIVATE "${_sodium_gen_dir}/include/sodium")
    if(MSVC)
        target_compile_definitions(lighthop_sodium
            PUBLIC SODIUM_STATIC
            PRIVATE inline=__inline NATIVE_LITTLE_ENDIAN _CRT_SECURE_NO_WARNINGS
        )
        target_compile_options(lighthop_sodium PRIVATE /w)
        target_link_libraries(lighthop_sodium PUBLIC advapi32)
    else()
        set(_sodium_defs
            NATIVE_LITTLE_ENDIAN=1
            HAVE_PTHREAD=1
            HAVE_GETPID=1
            HAVE_SYS_MMAN_H=1
            HAVE_MMAP=1
            HAVE_MPROTECT=1
            HAVE_MLOCK=1
            HAVE_MADVISE=1
            HAVE_POSIX_MEMALIGN=1
            HAVE_SYSCONF=1
        )
        if(APPLE AND NOT IOS)
            list(APPEND _sodium_defs
                HAVE_SYS_RANDOM_H=1
                HAVE_GETENTROPY=1
            )
        elseif(ANDROID)
            if(DEFINED ANDROID_PLATFORM_LEVEL AND ANDROID_PLATFORM_LEVEL GREATER_EQUAL 28)
                list(APPEND _sodium_defs
                    HAVE_SYS_RANDOM_H=1
                    HAVE_GETRANDOM=1
                    HAVE_GETENTROPY=1
                )
            endif()
        elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            list(APPEND _sodium_defs
                HAVE_SYS_RANDOM_H=1
                HAVE_GETRANDOM=1
                HAVE_GETENTROPY=1
            )
        endif()
        target_compile_definitions(lighthop_sodium
            PUBLIC SODIUM_STATIC
            PRIVATE ${_sodium_defs}
        )
        target_compile_options(lighthop_sodium PRIVATE -w)
    endif()
else()
    set(_sodium_build_dir "${CMAKE_CURRENT_BINARY_DIR}/libsodium-build")
    set(_sodium_prefix "${CMAKE_CURRENT_BINARY_DIR}/libsodium-prefix")
    set(_sodium_lib "${_sodium_prefix}/lib/libsodium.a")
    set(_sodium_include_dir "${_sodium_prefix}/include")
    file(MAKE_DIRECTORY "${_sodium_build_dir}")
    file(MAKE_DIRECTORY "${_sodium_include_dir}")

    include(ProcessorCount)
    ProcessorCount(_sodium_jobs)
    if(NOT _sodium_jobs OR _sodium_jobs EQUAL 0)
        set(_sodium_jobs 2)
    endif()

    find_program(_lighthop_make_program NAMES gmake make REQUIRED)

    set(_sodium_env "CC=${CMAKE_C_COMPILER}")
    set(_sodium_configure_args
        --enable-static
        --disable-shared
        --disable-dependency-tracking
        --with-pic
        "--prefix=${_sodium_prefix}"
    )
    if(APPLE)
        if(CMAKE_OSX_DEPLOYMENT_TARGET)
            list(APPEND _sodium_env "MACOSX_DEPLOYMENT_TARGET=${CMAKE_OSX_DEPLOYMENT_TARGET}")
        endif()
        if(CMAKE_OSX_ARCHITECTURES)
            list(LENGTH CMAKE_OSX_ARCHITECTURES _sodium_arch_count)
            if(_sodium_arch_count GREATER 1)
                message(FATAL_ERROR "libsodium autotools build supports a single CMAKE_OSX_ARCHITECTURES value, got: ${CMAKE_OSX_ARCHITECTURES}")
            endif()
            set(_sodium_arch_flags "-arch ${CMAKE_OSX_ARCHITECTURES}")
            if(CMAKE_OSX_DEPLOYMENT_TARGET)
                set(_sodium_arch_flags "${_sodium_arch_flags} -mmacosx-version-min=${CMAKE_OSX_DEPLOYMENT_TARGET}")
            endif()
            list(APPEND _sodium_env
                "CFLAGS=-O2 ${_sodium_arch_flags}"
                "LDFLAGS=${_sodium_arch_flags}"
            )
            if(CMAKE_OSX_ARCHITECTURES STREQUAL "x86_64" AND NOT CMAKE_HOST_SYSTEM_PROCESSOR STREQUAL "x86_64")
                list(APPEND _sodium_configure_args "--host=x86_64-apple-darwin")
            elseif(CMAKE_OSX_ARCHITECTURES STREQUAL "arm64" AND NOT CMAKE_HOST_SYSTEM_PROCESSOR MATCHES "^(arm64|aarch64)$")
                list(APPEND _sodium_configure_args "--host=aarch64-apple-darwin")
            endif()
        endif()
    endif()

    add_custom_command(
        OUTPUT "${_sodium_lib}"
        COMMAND "${CMAKE_COMMAND}" -E env
            ${_sodium_env}
            "${libsodium_SOURCE_DIR}/configure"
            ${_sodium_configure_args}
        COMMAND "${CMAKE_COMMAND}" -E env
            ${_sodium_env}
            "${_lighthop_make_program}" "-j${_sodium_jobs}"
        COMMAND "${_lighthop_make_program}" install
        WORKING_DIRECTORY "${_sodium_build_dir}"
        COMMENT "Configuring and building static libsodium"
        VERBATIM
    )
    add_custom_target(lighthop_sodium_build DEPENDS "${_sodium_lib}")

    add_library(lighthop_sodium STATIC IMPORTED GLOBAL)
    set_target_properties(lighthop_sodium PROPERTIES
        IMPORTED_LOCATION "${_sodium_lib}"
        INTERFACE_INCLUDE_DIRECTORIES "${_sodium_include_dir}"
        INTERFACE_SYSTEM_INCLUDE_DIRECTORIES "${_sodium_include_dir}"
        INTERFACE_COMPILE_DEFINITIONS "SODIUM_STATIC"
    )
    add_dependencies(lighthop_sodium lighthop_sodium_build)
endif()
