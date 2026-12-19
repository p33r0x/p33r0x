# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Alexey Shvetsov <alexxyum@gmail.com>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://gnu.org>.

cmake_minimum_required(VERSION 3.28)
project(p33r0x
  VERSION 0.1.0
  DESCRIPTION "P2P e2e-encrypted messenger with GOST crypto and onion routing"
  LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# FHS install destinations (LIBDIR/INCLUDEDIR/LOCALEDIR) for the library,
# headers and locale catalogs.
include(GNUInstallDirs)

# ---------------------------------------------------------------------------
# Custom build types for sanitizers, the gromacs style: CMAKE_BUILD_TYPE=ASAN
# or TSAN selects per-config flag variables (CMAKE_<LANG>_FLAGS_<CONFIG>).
# ---------------------------------------------------------------------------
set(P33R0X_SANITIZER_ASAN_FLAGS
    "-O1 -g -fsanitize=address -fno-omit-frame-pointer" CACHE STRING
    "CXX flags for the ASAN build type" FORCE)
set(P33R0X_SANITIZER_TSAN_FLAGS
    "-O1 -g -fsanitize=thread -fno-omit-frame-pointer" CACHE STRING
    "CXX flags for the TSAN build type" FORCE)
mark_as_advanced(P33R0X_SANITIZER_ASAN_FLAGS P33R0X_SANITIZER_TSAN_FLAGS)

set(CMAKE_CXX_FLAGS_ASAN "${P33R0X_SANITIZER_ASAN_FLAGS}" CACHE STRING "" FORCE)
set(CMAKE_CXX_FLAGS_TSAN "${P33R0X_SANITIZER_TSAN_FLAGS}" CACHE STRING "" FORCE)
set(CMAKE_EXE_LINKER_FLAGS_ASAN "-fsanitize=address" CACHE STRING "" FORCE)
set(CMAKE_SHARED_LINKER_FLAGS_ASAN "-fsanitize=address" CACHE STRING "" FORCE)
set(CMAKE_EXE_LINKER_FLAGS_TSAN "-fsanitize=thread" CACHE STRING "" FORCE)
set(CMAKE_SHARED_LINKER_FLAGS_TSAN "-fsanitize=thread" CACHE STRING "" FORCE)
mark_as_advanced(CMAKE_CXX_FLAGS_ASAN CMAKE_CXX_FLAGS_TSAN
                 CMAKE_EXE_LINKER_FLAGS_ASAN CMAKE_SHARED_LINKER_FLAGS_ASAN
                 CMAKE_EXE_LINKER_FLAGS_TSAN CMAKE_SHARED_LINKER_FLAGS_TSAN)

set(P33R0X_VALID_BUILD_TYPES
    "Debug" "Release" "MinSizeRel" "RelWithDebInfo" "ASAN" "TSAN")
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE "Release"
      CACHE STRING
      "Choose the type of build, options are: ${P33R0X_VALID_BUILD_TYPES}."
      FORCE)
  set_property(CACHE CMAKE_BUILD_TYPE PROPERTY STRINGS
               ${P33R0X_VALID_BUILD_TYPES})
endif()
if(NOT "${CMAKE_BUILD_TYPE}" IN_LIST P33R0X_VALID_BUILD_TYPES)
  message(FATAL_ERROR
          "Unsupported value of -DCMAKE_BUILD_TYPE=${CMAKE_BUILD_TYPE}. "
          "Only ${P33R0X_VALID_BUILD_TYPES} are allowed (case-sensitive)")
endif()

# ---------------------------------------------------------------------------
# clang-tidy (native CMake mechanism: CMAKE_CXX_CLANG_TIDY runs the checker
# as part of every compilation). Config: .clang-tidy in the project root.
# ---------------------------------------------------------------------------
option(P33R0X_ENABLE_CLANG_TIDY
        "Run clang-tidy as part of every compilation"
        OFF)
if(P33R0X_ENABLE_CLANG_TIDY)
  find_program(P33R0X_CLANG_TIDY NAMES clang-tidy REQUIRED)
  set(CMAKE_CXX_CLANG_TIDY "${P33R0X_CLANG_TIDY}")
endif()

option(P33R0X_BUILD_TESTS "Build p33r0x tests" ON)

# Doc-only configure: skip every dependency check and every build target,
# leaving only the Doxygen targets below — the documentation site and quick
# doc checks use it (no OpenSSL/yaml-cpp/spdlog/GTest needed, nothing is
# compiled; tests and NLS are skipped as well).
option(P33R0X_DOCS_ONLY
        "Configure only for the Doxygen documentation (no dependencies, no build targets)"
        OFF)
if(P33R0X_DOCS_ONLY)
  message(STATUS "Doc-only configure: only the 'doc' targets are available")
endif()

if(NOT P33R0X_DOCS_ONLY)
  find_package(OpenSSL REQUIRED)
  # yaml-cpp parses the bootstrap config (YAML); available as
  # dev-libs/yaml-cpp.
  find_package(yaml-cpp REQUIRED)
  # spdlog backs the relayd daemon's logging (console/syslog/file sinks);
  # available as dev-libs/spdlog.
  find_package(spdlog REQUIRED)
endif()

# ---------------------------------------------------------------------------
# NLS (gettext localization). When the tools and libintl are available,
# gettext() translates through the "p33r0x" domain; otherwise it is the
# identity function and the 'po' subdirectory is skipped. The doc-only
# configure skips NLS entirely.
# ---------------------------------------------------------------------------
option(P33R0X_ENABLE_NLS "Enable NLS (gettext) localization" ON)
set(P33R0X_NLS OFF)
if(NOT P33R0X_DOCS_ONLY AND P33R0X_ENABLE_NLS)
  find_program(P33R0X_MSGFMT msgfmt)
  find_program(P33R0X_XGETTEXT xgettext)
  find_program(P33R0X_MSGMERGE msgmerge)
  include(CheckIncludeFileCXX)
  check_include_file_cxx(libintl.h P33R0X_HAVE_LIBINTL_H)
  if(P33R0X_MSGFMT AND P33R0X_XGETTEXT AND P33R0X_MSGMERGE
     AND P33R0X_HAVE_LIBINTL_H)
    set(P33R0X_NLS ON)
    # On glibc gettext lives in libc; elsewhere a separate libintl may be
    # needed to link against.
    include(CheckLibraryExists)
    check_library_exists(intl gettext "" P33R0X_HAVE_LIBINTL)
  else()
    message(STATUS
    "gettext (msgfmt/xgettext/msgmerge) or libintl.h not "
    "found — NLS disabled, gettext() returns the original strings")
  endif()
endif()

if(NOT P33R0X_DOCS_ONLY)
  add_subdirectory(core)
  if(P33R0X_NLS)
    add_subdirectory(po)
  endif()
  add_subdirectory(cli)

  if(P33R0X_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
  endif()
endif()

# ---------------------------------------------------------------------------
# Doxygen documentation — separate `doc` targets (not part of ALL).
# Both languages are built at once: EN (docs/en/html) and RU (docs/ru/html).
#   ENABLED_SECTIONS selects which \if-block to render (RUSSIAN or empty=EN);
#   OUTPUT_LANGUAGE translates Doxygen's boilerplate strings.
# Targets: `doc` (both), `doc-en`, `doc-ru` (individually).
# ---------------------------------------------------------------------------
find_program(P33R0X_DOXYGEN_EXECUTABLE doxygen)
if(P33R0X_DOXYGEN_EXECUTABLE)
  foreach(_lang en ru)
    if(_lang STREQUAL "en")
      set(P33R0X_DOC_LANG "English")
      set(P33R0X_DOX_SECTIONS "")
    else()
      set(P33R0X_DOC_LANG "Russian")
      set(P33R0X_DOX_SECTIONS "RUSSIAN")
    endif()
    set(P33R0X_DOX_DIR ${_lang})
    set(P33R0X_DOC_MAINPAGE ${CMAKE_CURRENT_SOURCE_DIR}/core/mainpage.md)
    configure_file(
      ${CMAKE_CURRENT_SOURCE_DIR}/cmake/Doxyfile.in
      ${CMAKE_CURRENT_BINARY_DIR}/Doxyfile-${_lang} @ONLY)
    add_custom_target(doc-${_lang}
      COMMAND ${CMAKE_COMMAND} -E make_directory
              ${CMAKE_CURRENT_BINARY_DIR}/docs/${_lang}
      COMMAND ${P33R0X_DOXYGEN_EXECUTABLE}
              ${CMAKE_CURRENT_BINARY_DIR}/Doxyfile-${_lang}
      WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
      COMMENT "p33r0x API docs (${P33R0X_DOC_LANG}) -> docs/${_lang}/html"
      VERBATIM)
  endforeach()
  unset(P33R0X_DOC_LANG)
  unset(P33R0X_DOX_SECTIONS)
  unset(P33R0X_DOX_DIR)
  unset(P33R0X_DOC_MAINPAGE)
  add_custom_target(doc DEPENDS doc-en doc-ru)
else()
  message(STATUS "doxygen not found — targets 'doc'/'doc-en'/'doc-ru' disabled")
endif()
