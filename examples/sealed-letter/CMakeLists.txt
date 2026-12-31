cmake_minimum_required(VERSION 3.14)
project(SealedLetterUiPlugin LANGUAGES CXX)

if(DEFINED ENV{LOGOS_MODULE_BUILDER_ROOT})
    include($ENV{LOGOS_MODULE_BUILDER_ROOT}/cmake/LogosModule.cmake)
else()
    message(FATAL_ERROR "LogosModule.cmake not found. Set LOGOS_MODULE_BUILDER_ROOT.")
endif()

# The builder builds the backend from the same sources, under another name.
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/metadata.json" METADATA_JSON)
string(JSON MODULE_NAME GET ${METADATA_JSON} name)

logos_module(
    NAME ${MODULE_NAME}
    REP_FILE src/sealed_letter_ui.rep
    SOURCES
        src/sealed_letter_ui_backend.h
        src/sealed_letter_ui_backend.cpp
        src/envelope.h
        src/envelope.cpp
    INCLUDE_DIRS
        src
    LINK_LIBRARIES
        sodium
)
