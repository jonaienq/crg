cmake_minimum_required(VERSION 3.25)
project(crg VERSION 0.1.1 LANGUAGES C)

set(CMAKE_C_STANDARD 23)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)

option(CRG_NATIVE_ARCH "Build with -march=native / -mcpu=native" ON)
option(CRG_ENABLE_LTO "Enable Link-Time Optimization in Release" ON)
option(CRG_ENABLE_PCRE2 "Use PCRE2 JIT if installed (lazy dlopen by default)" ON)
option(CRG_STATIC "Build a statically linked executable (static libpcre2-8.a)" OFF)
option(CRG_PGO_GENERATE "Build with PGO profile generation" OFF)
set(CRG_PGO_USE "" CACHE FILEPATH "Path to merged PGO profdata file")
option(CRG_ENABLE_BOLT "Emit ELF relocations (-Wl,--emit-relocs) for LLVM BOLT" OFF)
option(CRG_ENABLE_LINUX_IO_URING "Enable Linux io_uring batched openat+read_fixed+close" OFF)
option(CRG_MACOS_BULK_WALK "Use APFS getattrlistbulk in macOS walker" OFF)

include(CheckCCompilerFlag)

find_package(Threads REQUIRED)

set(CRG_PCRE2_MODE "NONE")
if(CRG_ENABLE_PCRE2)
    find_path(PCRE2_INCLUDE_DIR pcre2.h
        HINTS /opt/homebrew/include /usr/local/include /usr/include)
    if(CRG_STATIC)
        find_library(PCRE2_STATIC_LIBRARY NAMES libpcre2-8.a
            HINTS /opt/homebrew/lib /usr/local/lib /usr/lib /usr/lib64)
        if(PCRE2_INCLUDE_DIR AND PCRE2_STATIC_LIBRARY)
            set(CRG_PCRE2_MODE "STATIC")
            message(STATUS "PCRE2 found (static): ${PCRE2_STATIC_LIBRARY}")
        else()
            message(STATUS "Static libpcre2-8.a not found; falling back to POSIX regex")
        endif()
    else()
        find_library(PCRE2_LIBRARY NAMES pcre2-8
            HINTS /opt/homebrew/lib /usr/local/lib /usr/lib /usr/lib64)
        if(PCRE2_INCLUDE_DIR AND PCRE2_LIBRARY)
            set(CRG_PCRE2_MODE "DLOPEN")
            message(STATUS "PCRE2 found (lazy dlopen): ${PCRE2_LIBRARY}")
        else()
            message(STATUS "PCRE2 not found; falling back to POSIX regex")
        endif()
    endif()
endif()

add_executable(crg
    src/main.c
    src/cli.c
    src/simd.c
    src/pattern.c
    src/ignore.c
    src/output.c
    src/search.c
    src/walk.c
)

target_include_directories(crg PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(crg PRIVATE Threads::Threads)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_compile_definitions(_GNU_SOURCE)
endif()

if(CRG_PCRE2_MODE STREQUAL "STATIC")
    target_compile_definitions(crg PRIVATE
        CRG_HAVE_PCRE2=1
        PCRE2_CODE_UNIT_WIDTH=8
    )
    target_include_directories(crg PRIVATE ${PCRE2_INCLUDE_DIR})
    target_link_libraries(crg PRIVATE ${PCRE2_STATIC_LIBRARY})
elseif(CRG_PCRE2_MODE STREQUAL "DLOPEN")
    target_compile_definitions(crg PRIVATE
        CRG_HAVE_PCRE2=1
        CRG_PCRE2_DLOPEN=1
        CRG_PCRE2_LIB_PATH="${PCRE2_LIBRARY}"
        PCRE2_CODE_UNIT_WIDTH=8
    )
    target_include_directories(crg PRIVATE ${PCRE2_INCLUDE_DIR})
    target_link_libraries(crg PRIVATE ${CMAKE_DL_LIBS})
endif()

if(CRG_STATIC)
    target_link_options(crg PRIVATE -static)
endif()

target_compile_options(crg PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -Wshadow
    -Wstrict-prototypes
    -Wmissing-prototypes
    -Wundef
    $<$<CONFIG:Release>:-O3>
    $<$<CONFIG:Release>:-fno-math-errno>
    $<$<CONFIG:Release>:-fomit-frame-pointer>
)

if(CMAKE_BUILD_TYPE STREQUAL "Release" OR CMAKE_BUILD_TYPE STREQUAL "RelWithDebInfo")
    if(CRG_NATIVE_ARCH)
        if(APPLE AND CMAKE_SYSTEM_PROCESSOR MATCHES "arm64|aarch64")
            target_compile_options(crg PRIVATE -mcpu=native)
        else()
            target_compile_options(crg PRIVATE -march=native)
        endif()
    endif()
    if(CRG_ENABLE_LTO)
        if(CMAKE_C_COMPILER_ID MATCHES "Clang")
            target_compile_options(crg PRIVATE -flto=full)
            target_link_options(crg PRIVATE -flto=full)
        else()
            target_compile_options(crg PRIVATE -flto=auto)
            target_link_options(crg PRIVATE -flto=auto)
        endif()
    endif()
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_compile_options(crg PRIVATE -fvisibility=hidden -ffunction-sections -fdata-sections)
        if(CMAKE_BUILD_TYPE STREQUAL "Release")
            target_link_options(crg PRIVATE -Wl,--gc-sections)
            if(NOT CRG_STATIC AND NOT CMAKE_C_FLAGS MATCHES "-fsanitize")
                set(_crg_saved_req_flags "${CMAKE_REQUIRED_FLAGS}")
                set(CMAKE_REQUIRED_FLAGS "${CMAKE_REQUIRED_FLAGS} -Werror")
                check_c_compiler_flag("-fno-plt" CRG_HAS_FNO_PLT)
                set(CMAKE_REQUIRED_FLAGS "${_crg_saved_req_flags}")
                if(CRG_HAS_FNO_PLT)
                    target_compile_options(crg PRIVATE -fno-plt)
                endif()
            endif()
        endif()
    elseif(APPLE AND CMAKE_BUILD_TYPE STREQUAL "Release")
        target_link_options(crg PRIVATE -Wl,-dead_strip)
    endif()
endif()

if(CRG_PGO_GENERATE)
    if(CMAKE_C_COMPILER_ID MATCHES "Clang")
        target_compile_options(crg PRIVATE -fprofile-instr-generate)
        target_link_options(crg PRIVATE -fprofile-instr-generate)
    else()
        target_compile_options(crg PRIVATE -fprofile-generate)
        target_link_options(crg PRIVATE -fprofile-generate)
    endif()
    target_compile_definitions(crg PRIVATE CRG_PGO_GENERATE=1)
elseif(CRG_PGO_USE)
    if(CMAKE_C_COMPILER_ID MATCHES "Clang")
        target_compile_options(crg PRIVATE -fprofile-instr-use=${CRG_PGO_USE} -Wno-profile-instr-unprofiled -Wno-profile-instr-out-of-date)
        target_link_options(crg PRIVATE -fprofile-instr-use=${CRG_PGO_USE})
    else()
        target_compile_options(crg PRIVATE -fprofile-use=${CRG_PGO_USE} -fprofile-correction)
        target_link_options(crg PRIVATE -fprofile-use=${CRG_PGO_USE})
    endif()
endif()

if(CRG_ENABLE_BOLT)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_compile_definitions(crg PRIVATE CRG_ENABLE_BOLT=1)
        target_link_options(crg PRIVATE -Wl,--emit-relocs -Wl,-q)
    else()
        message(WARNING "CRG_ENABLE_BOLT is only supported on Linux ELF targets; ignoring")
    endif()
endif()

if(CRG_ENABLE_LINUX_IO_URING)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_compile_definitions(crg PRIVATE CRG_ENABLE_LINUX_IO_URING=1)
    else()
        message(WARNING "CRG_ENABLE_LINUX_IO_URING is only supported on Linux; ignoring")
    endif()
endif()

if(CRG_MACOS_BULK_WALK)
    if(APPLE)
        target_compile_definitions(crg PRIVATE CRG_MACOS_BULK_WALK=1)
    else()
        message(WARNING "CRG_MACOS_BULK_WALK is only supported on macOS; ignoring")
    endif()
endif()

enable_testing()
add_executable(crg_tests
    tests/test_unit.c
    src/simd.c
    src/pattern.c
    src/ignore.c
    src/cli.c
    src/output.c
    src/search.c
)
target_include_directories(crg_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(crg_tests PRIVATE Threads::Threads)
target_compile_options(crg_tests PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
if(CRG_PCRE2_MODE STREQUAL "STATIC")
    target_compile_definitions(crg_tests PRIVATE
        CRG_HAVE_PCRE2=1
        PCRE2_CODE_UNIT_WIDTH=8
    )
    target_include_directories(crg_tests PRIVATE ${PCRE2_INCLUDE_DIR})
    target_link_libraries(crg_tests PRIVATE ${PCRE2_STATIC_LIBRARY})
elseif(CRG_PCRE2_MODE STREQUAL "DLOPEN")
    target_compile_definitions(crg_tests PRIVATE
        CRG_HAVE_PCRE2=1
        CRG_PCRE2_DLOPEN=1
        CRG_PCRE2_LIB_PATH="${PCRE2_LIBRARY}"
        PCRE2_CODE_UNIT_WIDTH=8
    )
    target_include_directories(crg_tests PRIVATE ${PCRE2_INCLUDE_DIR})
    target_link_libraries(crg_tests PRIVATE ${CMAKE_DL_LIBS})
endif()
if(CRG_STATIC)
    target_link_options(crg_tests PRIVATE -static)
endif()
add_test(NAME crg_unit_tests COMMAND crg_tests)

find_package(Python3 COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
    add_test(
        NAME crg_integration_tests
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_integration.py $<TARGET_FILE:crg>
    )
endif()
