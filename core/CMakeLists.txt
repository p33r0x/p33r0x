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

add_library(p33r0x_core SHARED
    crypto/gost.cpp
    i18n.cpp
    bootstrap/bootstrap.cpp
    bootstrap/dns_seed.cpp
    bootstrap/irc.cpp
    bootstrap/mdns.cpp
    identity/keystore.cpp
    identity/identity.cpp
    identity/device_cert.cpp
    identity/rotation_cert.cpp
    identity/contacts.cpp
    protocol/handshake.cpp
    protocol/session.cpp
    protocol/suite.cpp
    net/tcp.cpp
    net/udp.cpp
    net/udp_reliable.cpp
    net/addr_echo.cpp
    net/nat_probe.cpp
    net/peer_addr.cpp
    net/rendezvous.cpp
    net/dht_transport.cpp
    dht/node_id.cpp
    dht/routing_table.cpp
    dht/record.cpp
    dht/dht_node.cpp
)

target_include_directories(p33r0x_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(p33r0x_core PUBLIC OpenSSL::Crypto)
# yaml-cpp parses the bootstrap config; it stays an implementation detail
# (bootstrap.h exposes no yaml-cpp types), hence PRIVATE.
target_link_libraries(p33r0x_core PRIVATE yaml-cpp::yaml-cpp)
target_compile_features(p33r0x_core PUBLIC cxx_std_20)

# Shared-library versioning: the file is libp33r0x_core.so.<VERSION>,
# the soname is libp33r0x_core.so.<MAJOR> (FHS / distro conventions).
set_target_properties(p33r0x_core PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR})

if(P33R0X_NLS)
    target_compile_definitions(p33r0x_core PUBLIC P33R0X_ENABLE_NLS=1)
    if(P33R0X_HAVE_LIBINTL)
        target_link_libraries(p33r0x_core PUBLIC intl)
    endif()
    # Default catalog directory baked into i18n::init() (install location).
    target_compile_definitions(p33r0x_core PUBLIC
        P33R0X_LOCALEDIR="${CMAKE_INSTALL_FULL_LOCALEDIR}")
endif()

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(p33r0x_core PRIVATE -Wall -Wextra)
endif()

# ---------------------------------------------------------------------------
# FHS installation:
#   library  -> ${CMAKE_INSTALL_LIBDIR}          (lib or lib64)
#   headers  -> ${CMAKE_INSTALL_INCLUDEDIR}/p33r0x
#   pkg-config -> ${CMAKE_INSTALL_LIBDIR}/pkgconfig
# Locale catalogs are installed by po/CMakeLists.txt into
# ${CMAKE_INSTALL_LOCALEDIR}/<lang>/LC_MESSAGES.
# ---------------------------------------------------------------------------
install(TARGETS p33r0x_core
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})

install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/p33r0x
        FILES_MATCHING PATTERN "*.h")

configure_file(${PROJECT_SOURCE_DIR}/cmake/p33r0x-core.pc.in
               ${CMAKE_CURRENT_BINARY_DIR}/p33r0x-core.pc @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/p33r0x-core.pc
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)