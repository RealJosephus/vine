cmake_minimum_required(VERSION 3.16)
project(vine VERSION 2.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(MSVC)
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS)
endif()

set(VINE_CORE_SOURCES
    runtime/aes.c
    runtime/pssh.c
    runtime/profile.c
    runtime/cdm.c
    runtime/extract.c
)

if(WIN32)
    list(APPEND VINE_CORE_SOURCES runtime/pe_win32.c)
else()
    list(APPEND VINE_CORE_SOURCES runtime/pe_linux.c)
endif()

add_library(vine SHARED ${VINE_CORE_SOURCES})
target_include_directories(vine PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)
target_compile_definitions(vine PRIVATE VINE_BUILDING_SHARED)
if(WIN32)
    set_target_properties(vine PROPERTIES PREFIX "" OUTPUT_NAME "vine")
else()
    target_compile_options(vine PRIVATE -fvisibility=hidden -Wall -Wextra)
    target_link_libraries(vine PRIVATE pthread)
endif()

add_library(vine_static STATIC ${VINE_CORE_SOURCES})
target_include_directories(vine_static PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)
target_compile_definitions(vine_static PUBLIC VINE_STATIC)
if(NOT WIN32)
    target_compile_options(vine_static PRIVATE -Wall -Wextra)
    target_link_libraries(vine_static PUBLIC pthread)
endif()

add_executable(vine_cli cli/main.c)
set_target_properties(vine_cli PROPERTIES OUTPUT_NAME "vine")
target_link_libraries(vine_cli PRIVATE vine_static)
if(NOT WIN32)
    target_link_options(vine_cli PRIVATE -rdynamic)
endif()

add_executable(test_vine tests/test_vine.c)
target_link_libraries(test_vine PRIVATE vine_static)
if(NOT WIN32)
    target_link_options(test_vine PRIVATE -rdynamic)
endif()
