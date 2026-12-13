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

find_package(GTest REQUIRED)
include(GoogleTest)

# ASAN subtlety: LeakSanitizer requires ptrace, which is usually restricted in
# containers — without options the binary fails at startup ("LeakSanitizer has
# encountered a fatal error"), which would also break gtest_discover_tests at
# build time. The options are set inside the binary (__asan_default_options in
# tests/common/test_util.h), so nothing needs to be set here; on the host, leak
# detection is enabled via:
# ASAN_OPTIONS=detect_leaks=1 ./build/asan/tests/test_crypto

add_executable(test_crypto crypto/test_crypto.cpp)
target_link_libraries(test_crypto PRIVATE p33r0x_core GTest::gtest
                      GTest::gtest_main)
target_include_directories(test_crypto PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_crypto)

# test_identity has its own main (a --bench mode for the PBKDF2 benchmark),
# so it links only gtest, without gtest_main.
add_executable(test_identity identity/test_identity.cpp)
target_link_libraries(test_identity PRIVATE p33r0x_core GTest::gtest)
target_include_directories(test_identity PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_identity)

add_executable(test_protocol protocol/test_protocol.cpp)
target_link_libraries(test_protocol PRIVATE p33r0x_core GTest::gtest
                      GTest::gtest_main)
target_include_directories(test_protocol PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_protocol)

add_executable(test_net net/test_net.cpp)
target_link_libraries(test_net PRIVATE p33r0x_core GTest::gtest
                      GTest::gtest_main)
target_include_directories(test_net PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_net)

# i18n: the gettext() fallback works with or without NLS;
# the Russian-catalog test # needs the built po/ directory
# (translations is in ALL).
add_executable(test_i18n i18n/test_i18n.cpp)
target_link_libraries(test_i18n PRIVATE p33r0x_core GTest::gtest
                      GTest::gtest_main)
target_include_directories(test_i18n PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
if(P33R0X_NLS)
  target_compile_definitions(test_i18n PRIVATE
      P33R0X_TEST_PO_DIR="${CMAKE_BINARY_DIR}/po")
endif()
gtest_discover_tests(test_i18n)
