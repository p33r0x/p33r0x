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

# Name service (PLAN §4.3, step 8e-1): username validation, the domain-tagged
# record key, the signed publication and the resolution over a local-store DHT.
add_executable(test_name_service identity/test_name_service.cpp)
target_link_libraries(test_name_service PRIVATE p33r0x_core GTest::gtest
                      GTest::gtest_main)
target_include_directories(test_name_service
                      PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_name_service)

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

# UDP datagram layer: loopback send/recv, timeout, ephemeral port, error path.
add_executable(test_udp net/test_udp.cpp)
target_link_libraries(test_udp PRIVATE p33r0x_core GTest::gtest
                      GTest::gtest_main)
target_include_directories(test_udp PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_udp)

# Reliable-UDP core: packet format + the ARQ state machine (crafted packets,
# controlled time; no sockets) + hole punching (loopback connections).
add_executable(test_udp_reliable net/test_udp_reliable.cpp)
target_link_libraries(test_udp_reliable PRIVATE p33r0x_core GTest::gtest
                           GTest::gtest_main)
target_include_directories(test_udp_reliable
                            PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_udp_reliable)

# addr-echo (STUN-like observed-address service) + NAT probe: loopback
# server/client round-trip, malformed handling, cone/symmetric classification.
add_executable(test_addr_echo net/test_addr_echo.cpp)
target_link_libraries(test_addr_echo PRIVATE p33r0x_core GTest::gtest
                      GTest::gtest_main)
target_include_directories(test_addr_echo PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_addr_echo)

# Peer address records in the DHT: value encode/decode, signed publication,
# lookup with signature + expiry checks.
add_executable(test_peer_addr net/test_peer_addr.cpp)
target_link_libraries(test_peer_addr PRIVATE p33r0x_core GTest::gtest
                      GTest::gtest_main)
target_include_directories(test_peer_addr PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_peer_addr)

# Rendezvous relay (PLAN 5.2 step B): message codec + server/client
# integration over loopback (registration, address exchange, heartbeat,
# unregistration, connection cap).
add_executable(test_rendezvous net/test_rendezvous.cpp)
target_link_libraries(test_rendezvous PRIVATE p33r0x_core GTest::gtest
                      GTest::gtest_main)
target_include_directories(test_rendezvous PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_rendezvous)

# DHT foundation: NodeId (Streebog-256, Kademlia metrics) + k-bucket
# routing table. Pure logic, no transport yet (phase 2a).
add_executable(test_dht dht/test_dht.cpp)
target_link_libraries(test_dht PRIVATE p33r0x_core GTest::gtest
                      GTest::gtest_main)
target_include_directories(test_dht PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_dht)

# DHT-over-TCP transport: a real server on loopback driven by a client
# TcpTransport (STORE / FIND_NODE / GET RPCs over real sockets).
add_executable(test_dht_transport net/test_dht_transport.cpp)
target_link_libraries(test_dht_transport PRIVATE p33r0x_core GTest::gtest
                        GTest::gtest_main)
target_include_directories(test_dht_transport PRIVATE
                           ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_dht_transport)

# Onion routing crypto core: layer key derivation (ECDHE -> kdf), shuffle and
# AEAD layer wrapping (the onion phase-3 foundation).
add_executable(test_onion_crypto onion/test_onion_crypto.cpp)
target_link_libraries(test_onion_crypto PRIVATE p33r0x_core GTest::gtest
                        GTest::gtest_main)
target_include_directories(test_onion_crypto PRIVATE
                           ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_onion_crypto)

# Onion packet framing: the wire layer layout, the relay peel, the re-pad to the
# fixed size and the "a hop sees only the next hop" property.
add_executable(test_onion_packet onion/test_onion_packet.cpp)
target_link_libraries(test_onion_packet PRIVATE p33r0x_core GTest::gtest
                        GTest::gtest_main)
target_include_directories(test_onion_packet PRIVATE
                           ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_onion_packet)

# Onion chain construction: the cumulative wrap of a fixed packet from hops and
# the /24-diverse hop selection (each hop sees only the next hop).
add_executable(test_onion_chain onion/test_onion_chain.cpp)
target_link_libraries(test_onion_chain PRIVATE p33r0x_core GTest::gtest
                        GTest::gtest_main)
target_include_directories(test_onion_chain PRIVATE
                           ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_onion_chain)

# Onion-hop relay server: real UDP servers on loopback peel and forward; the
# end-to-end forwarding, "a relay does not see the payload" and silent drops.
add_executable(test_onion_relay onion/test_onion_relay.cpp)
target_link_libraries(test_onion_relay PRIVATE p33r0x_core GTest::gtest
                        GTest::gtest_main)
target_include_directories(test_onion_relay PRIVATE
                           ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_onion_relay)

# Onion descriptor: the recipient's reachability record (ONION.md §10) - wire
# format, signed publication and lookup with signature + expiry checks.
add_executable(test_onion_descriptor onion/test_onion_descriptor.cpp)
target_link_libraries(test_onion_descriptor PRIVATE p33r0x_core GTest::gtest
                        GTest::gtest_main)
target_include_directories(test_onion_descriptor PRIVATE
                           ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_onion_descriptor)

# End-to-end acceptance test 1 (ONION.md §1): a 1-1 chat through the relays only
# - descriptor lookup, onion chain, the recipient receives from the last relay.
add_executable(test_onion_e2e onion/test_onion_e2e.cpp)
target_link_libraries(test_onion_e2e PRIVATE p33r0x_core GTest::gtest
                        GTest::gtest_main)
target_include_directories(test_onion_e2e PRIVATE
                           ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_onion_e2e)

# Guard store (ONION.md §11): the guard state file (round-trip, damaged lines,
# TTL drop) and ensure_guards — /24-diverse selection from onion descriptors
# resolved over the DHT (local store only).
add_executable(test_onion_guard_store onion/test_onion_guard_store.cpp)
target_link_libraries(test_onion_guard_store PRIVATE p33r0x_core GTest::gtest
                           GTest::gtest_main)
target_include_directories(test_onion_guard_store PRIVATE
                           ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_onion_guard_store)

# Reply relay (ONION.md §11, option A): the signed registration codec and the
# return path — the recipient replies to A through a chain whose final hop is
# the reply relay, which routes the envelope by recipient_fp to A.
add_executable(test_onion_reply onion/test_onion_reply.cpp)
target_link_libraries(test_onion_reply PRIVATE p33r0x_core GTest::gtest
                           GTest::gtest_main)
target_include_directories(test_onion_reply PRIVATE
                           ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_onion_reply)

# Onion connection (ONION.md §13, step 8d): the reliable message channel over
# an onion chain — the reused ReliableArq driven from the onion transport;
# reliable in-order bidirectional delivery over loopback.
add_executable(test_onion_connection onion/test_onion_connection.cpp)
target_link_libraries(test_onion_connection PRIVATE p33r0x_core GTest::gtest
                           GTest::gtest_main)
target_include_directories(test_onion_connection PRIVATE
                           ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_onion_connection)

# Onion session with dynamic reply-path discovery (ONION.md §11, step 8e-2a):
# symmetric p2p nodes - A starts the chat by name, B discovers A's route from
# the handshake init (PeerRouteResolver) and replies; bidirectional sealed
# session over onion.
add_executable(test_onion_session onion/test_onion_session.cpp)
target_link_libraries(test_onion_session PRIVATE p33r0x_core GTest::gtest
                           GTest::gtest_main)
target_include_directories(test_onion_session PRIVATE
                           ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_onion_session)

# Bootstrap: config parsing/loading, the source chain, and DhtNode::join.
add_executable(test_bootstrap bootstrap/test_bootstrap.cpp)
target_link_libraries(test_bootstrap PRIVATE p33r0x_core GTest::gtest
                        GTest::gtest_main)
target_include_directories(test_bootstrap PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_bootstrap)

# DNS-seed: manifest parsing (+ staleness), DNS TXT extraction, hex decoding
# (all offline; the res_query fetch is verified against a real domain).
add_executable(test_dns_seed bootstrap/test_dns_seed.cpp)
target_link_libraries(test_dns_seed PRIVATE p33r0x_core GTest::gtest
                        GTest::gtest_main)
target_include_directories(test_dns_seed PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_dns_seed)

# IRC rendezvous: the pure !p33r0x-* message format (offline) and an
# end-to-end irc_discover against a mock IRC bot on loopback (the live path
# needs a real IRC server and is verified on the VPS).
add_executable(test_irc bootstrap/test_irc.cpp)
target_link_libraries(test_irc PRIVATE p33r0x_core GTest::gtest
                        GTest::gtest_main)
target_include_directories(test_irc PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_irc)

# mDNS/LAN beacon: the pure packet format (offline) and end-to-end discover /
# beacon-over-beacon over loopback multicast (the sandbox pins the interface
# to 127.0.0.1; live LAN multicast is verified on a real host).
add_executable(test_mdns bootstrap/test_mdns.cpp)
target_link_libraries(test_mdns PRIVATE p33r0x_core GTest::gtest
                        GTest::gtest_main)
target_include_directories(test_mdns PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_mdns)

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

# Logging facade (log.h/log.cpp): silent by default, handler capture,
# level filtering. Pure logic, no sinks involved.
add_executable(test_log common/test_log.cpp)
target_link_libraries(test_log PRIVATE p33r0x_core GTest::gtest
                      GTest::gtest_main)
target_include_directories(test_log PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
gtest_discover_tests(test_log)
