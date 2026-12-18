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

# p33r0x-ctl — the console client (phase 1). Links the shared core library;
# P33R0X_VERSION is baked in for --version. The source stays ctl.cpp.
add_executable(p33r0x-ctl ctl.cpp)
target_link_libraries(p33r0x-ctl PRIVATE p33r0x_core)
target_compile_definitions(p33r0x-ctl
    PRIVATE P33R0X_VERSION="${PROJECT_VERSION}")

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(p33r0x-ctl PRIVATE -Wall -Wextra)
endif()

# FHS installation: the executable goes to the system bindir.
install(TARGETS p33r0x-ctl RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

# p33r0x-seedgen — generate a DNS-seed manifest (hex) for a domain's TXT record.
add_executable(p33r0x-seedgen seedgen.cpp)
target_link_libraries(p33r0x-seedgen PRIVATE p33r0x_core)
target_compile_definitions(p33r0x-seedgen
    PRIVATE P33R0X_VERSION="${PROJECT_VERSION}")

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(p33r0x-seedgen PRIVATE -Wall -Wextra)
endif()

install(TARGETS p33r0x-seedgen RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

# Rendezvous relay daemon (PLAN 5.2 step B): peers register their identity
# fingerprint + observed UDP address and exchange addresses on request.
add_executable(p33r0x-relayd relayd.cpp)
# spdlog: the daemon's logging backend (console/syslog/file sinks); the core
# library stays logging-free (p33r0x::log facade, silent without a handler).
target_link_libraries(p33r0x-relayd PRIVATE p33r0x_core yaml-cpp::yaml-cpp
                      spdlog::spdlog)
target_compile_definitions(p33r0x-relayd
    PRIVATE P33R0X_VERSION="${PROJECT_VERSION}"
            P33R0X_SYSCONFDIR="${CMAKE_INSTALL_FULL_SYSCONFDIR}")

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(p33r0x-relayd PRIVATE -Wall -Wextra)
endif()

install(TARGETS p33r0x-relayd RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

# systemd unit (templated: the binary path is the install one) and the
# default configuration file.
set(P33R0X_SYSTEMD_UNIT_DIR "lib/systemd/system" CACHE STRING
    "systemd unit directory (Gentoo/Debian/Fedora: lib/systemd/system)")
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/../systemd/p33r0x-relayd.service.in
               ${CMAKE_CURRENT_BINARY_DIR}/p33r0x-relayd.service @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/p33r0x-relayd.service
        DESTINATION ${P33R0X_SYSTEMD_UNIT_DIR})
install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/../config/relayd.yaml
        DESTINATION ${CMAKE_INSTALL_SYSCONFDIR}/p33r0x)
