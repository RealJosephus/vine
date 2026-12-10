cmake_minimum_required(VERSION 3.16)
project(vine VERSION 2.0.0 LANGUAGES C)

option(VINE_EMBED_CDM "Embed vendor/widevinecdm.dll into compiled binaries" ON)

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
    runtime/cdm_embed.c
)

if(WIN32)
    list(APPEND VINE_CORE_SOURCES runtime/pe_win32.c)
else()
    list(APPEND VINE_CORE_SOURCES runtime/pe_linux.c)
endif()

set(VINE_EMBED_RC "")
if(VINE_EMBED_CDM)
    add_compile_definitions(VINE_EMBED_CDM)
    if(MSVC)
        set(VINE_EMBED_RC runtime/cdm_embed.rc)
    else()
        enable_language(ASM)
        list(APPEND VINE_CORE_SOURCES runtime/cdm_embed.S)
    endif()
endif()

add_library(vine SHARED ${VINE_CORE_SOURCES} ${VINE_EMBED_RC})
target_include_directories(vine PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)
target_compile_definitions(vine PRIVATE VINE_BUILDING_SHARED)
if(WIN32)
    set_target_properties(vine PROPERTIES PREFIX "" OUTPUT_NAME "vine")
else()
    target_compile_options(vine PRIVATE -fvisibility=hidden -Wall -Wextra)
    if(VINE_EMBED_CDM)
        target_compile_options(vine PRIVATE "-Wa,-I${CMAKE_CURRENT_SOURCE_DIR}")
    endif()
    target_link_libraries(vine PRIVATE pthread)
endif()

add_library(vine_static STATIC ${VINE_CORE_SOURCES})
target_include_directories(vine_static PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)
target_compile_definitions(vine_static PUBLIC VINE_STATIC)
if(NOT WIN32)
    target_compile_options(vine_static PRIVATE -Wall -Wextra)
    if(VINE_EMBED_CDM)
        target_compile_options(vine_static PRIVATE "-Wa,-I${CMAKE_CURRENT_SOURCE_DIR}")
    endif()
    target_link_libraries(vine_static PUBLIC pthread)
endif()

add_executable(vine_cli cli/main.c ${VINE_EMBED_RC})
set_target_properties(vine_cli PROPERTIES OUTPUT_NAME "vine")
target_link_libraries(vine_cli PRIVATE vine_static)
if(NOT WIN32)
    target_link_options(vine_cli PRIVATE -rdynamic)
endif()

add_executable(test_vine tests/test_vine.c ${VINE_EMBED_RC})
target_link_libraries(test_vine PRIVATE vine_static)
if(NOT WIN32)
    target_link_options(test_vine PRIVATE -rdynamic)
endif()
