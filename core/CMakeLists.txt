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
    log.cpp
    bootstrap/bootstrap.cpp
    bootstrap/dns_seed.cpp
    bootstrap/irc.cpp
    bootstrap/mdns.cpp
    identity/keystore.cpp
    identity/identity.cpp
    identity/device_cert.cpp
    identity/rotation_cert.cpp
    identity/contacts.cpp
    identity/name_service.cpp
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
    onion/onion_crypto.cpp
    onion/onion_packet.cpp
    onion/onion_chain.cpp
    onion/onion_relay.cpp
    onion/onion_descriptor.cpp
    onion/guard_store.cpp
    onion/onion_reply.cpp
    onion/onion_connection.cpp
)

# Include interface: the build tree uses the source dir; the installed
# package uses <includedir>/p33r0x (headers are included without that
# prefix: #include <crypto/gost.h>).
target_include_directories(p33r0x_core PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/p33r0x>)
target_link_libraries(p33r0x_core PUBLIC OpenSSL::Crypto)
# yaml-cpp parses the bootstrap config; it stays an implementation detail
# (bootstrap.h exposes no yaml-cpp types), hence PRIVATE.
target_link_libraries(p33r0x_core PRIVATE yaml-cpp::yaml-cpp)
target_compile_features(p33r0x_core PUBLIC cxx_std_20)

# Shared-library versioning: the file is libp33r0x_core.so.<VERSION>,
# the soname is libp33r0x_core.so.<MAJOR> (FHS / distro conventions).
# EXPORT_NAME: in the CMake export set the target is p33r0x::core (not
# p33r0x::p33r0x_core).
set_target_properties(p33r0x_core PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
    EXPORT_NAME core)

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
#   pkg-config -> ${CMAKE_INSTALL_LIBDIR}/pkgconfig   (non-CMake consumers)
#   CMake package  -> ${CMAKE_INSTALL_LIBDIR}/cmake/p33r0x-core
#                     (find_package(p33r0x-core) -> p33r0x::core)
# Locale catalogs are installed by po/CMakeLists.txt into
# ${CMAKE_INSTALL_LOCALEDIR}/<lang>/LC_MESSAGES.
# ---------------------------------------------------------------------------
include(CMakePackageConfigHelpers)

# The export set carries the library's VERSION/SOVERSION (the soname
# libp33r0x_core.so.<MAJOR> survives into the consumer's link), the public
# include interface and the public link interface (OpenSSL::Crypto, intl).
install(TARGETS p33r0x_core
        EXPORT p33r0x-core-targets
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})

install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/p33r0x
        FILES_MATCHING PATTERN "*.h")

# pkg-config file (for non-CMake consumers: ebuilds, scripts, other build
# systems).
configure_file(${PROJECT_SOURCE_DIR}/cmake/p33r0x-core.pc.in
               ${CMAKE_CURRENT_BINARY_DIR}/p33r0x-core.pc @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/p33r0x-core.pc
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)

# Native CMake package: find_package(p33r0x-core) provides the imported
# target p33r0x::core. The version file allows find_package(p33r0x-core 0.1)
# compatibility checks (SameMajorVersion: the SOVERSION major is the ABI
# boundary — bump PROJECT_VERSION's major on an ABI break).
configure_package_config_file(
    ${PROJECT_SOURCE_DIR}/cmake/p33r0x-coreConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/p33r0x-coreConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/p33r0x-core)
write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/p33r0x-coreConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion)
install(FILES
        ${CMAKE_CURRENT_BINARY_DIR}/p33r0x-coreConfig.cmake
        ${CMAKE_CURRENT_BINARY_DIR}/p33r0x-coreConfigVersion.cmake
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/p33r0x-core)
install(EXPORT p33r0x-core-targets
        FILE p33r0x-coreTargets.cmake
        NAMESPACE p33r0x::
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/p33r0x-core)