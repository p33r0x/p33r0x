// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Alexey Shvetsov <alexxyum@gmail.com>
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://gnu.org>.

// Unit tests for the DNS-seed parsing pipeline (offline — no real DNS): the DNS
// TXT extractor, the manifest builder/parser (+ staleness), and hex codec. The
// res_query fetch itself needs a real domain and is verified on the VPS.
// Run: ./test_dns_seed
#include "bootstrap/dns_seed.h"
#include "dht/endpoint.h"
#include "dht/node_id.h"
// test_util.h provides __asan_default_options (detect_leaks=0) so the ASAN
// build's discovery does not abort under ptrace-restricted sandboxes.
#include "common/test_util.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace bootstrap = p33r0x::bootstrap;
namespace dht       = p33r0x::dht;
using testutil::bytes;

namespace
{

using Entries = std::vector<dht::NodeContact>;

// Build a realistic DNS response: one question + one TXT answer whose NAME is a
// compression pointer (0xC0 0x0C) to the question QNAME, so the extractor's
// name-skipping (labels + pointer) is exercised.
std::vector<uint8_t> make_dns_txt_response(const std::vector<std::string>& txt_strings)
{
    std::vector<uint8_t> msg;
    const auto           u16 = [&msg](uint16_t v)
    {
        msg.push_back(static_cast<uint8_t>(v >> 8));
        msg.push_back(static_cast<uint8_t>(v & 0xff));
    };
    const auto u32 = [&msg](uint32_t v)
    {
        for (int i = 3; i >= 0; --i)
            msg.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xff));
    };
    // Header: ID=0, flags=0x8180, QDCOUNT=1, ANCOUNT=1, NSCOUNT=0, ARCOUNT=0.
    u16(0);
    u16(0x8180);
    u16(1);
    u16(1);
    u16(0);
    u16(0);
    // Question QNAME at offset 12: label "seed" + root.
    const std::string label = "seed";
    msg.push_back(static_cast<uint8_t>(label.size()));
    for (const char c : label)
        msg.push_back(static_cast<uint8_t>(c));
    msg.push_back(0);
    u16(16); // QTYPE = TXT
    u16(1);  // QCLASS = IN
    // Answer NAME = compression pointer to offset 12.
    msg.push_back(0xC0);
    msg.push_back(0x0C);
    u16(16); // TYPE = TXT
    u16(1);  // CLASS = IN
    u32(0);  // TTL
    // RDATA: length-prefixed character-strings.
    std::vector<uint8_t> rdata;
    for (const std::string& s : txt_strings)
    {
        rdata.push_back(static_cast<uint8_t>(s.size()));
        rdata.insert(rdata.end(), s.begin(), s.end());
    }
    u16(static_cast<uint16_t>(rdata.size()));
    msg.insert(msg.end(), rdata.begin(), rdata.end());
    return msg;
}

} // namespace

TEST(DnsSeed, ExtractsTxtStrings)
{
    const auto msg    = make_dns_txt_response({ "abc", "def" });
    const auto result = bootstrap::extract_dns_txt(msg);
    ASSERT_EQ(result.size(), 2u);
    EXPECT_EQ(result[0], "abc");
    EXPECT_EQ(result[1], "def");
}

TEST(DnsSeed, ExtractsNothingFromGarbage)
{
    EXPECT_TRUE(bootstrap::extract_dns_txt({}).empty());
    EXPECT_TRUE(bootstrap::extract_dns_txt(std::vector<uint8_t>(5, 0)).empty()); // < 12 bytes
}

TEST(DnsSeed, ParsesManifest)
{
    const dht::NodeId n1      = dht::NodeId::from_data(bytes("seed-node-1"));
    const dht::NodeId n2      = dht::NodeId::from_data(bytes("seed-node-2"));
    const Entries     entries = {
        { n1, dht::Endpoint{ "seed.p33r0x.io", 4200 } },
        { n2, dht::Endpoint{ "10.0.0.5", 5000 } },
    };
    const auto manifest = bootstrap::build_dns_manifest(/*ts=*/1000, /*ttl=*/0, entries);
    const auto contacts = bootstrap::parse_dns_manifest(manifest, /*now_ms=*/1500);
    ASSERT_EQ(contacts.size(), 2u);
    EXPECT_EQ(contacts[0].id, n1);
    EXPECT_EQ(contacts[0].endpoint.host, "seed.p33r0x.io");
    EXPECT_EQ(contacts[0].endpoint.port, 4200);
    EXPECT_EQ(contacts[1].id, n2);
    EXPECT_EQ(contacts[1].endpoint.host, "10.0.0.5");
    EXPECT_EQ(contacts[1].endpoint.port, 5000);
}

TEST(DnsSeed, ManifestStaleness)
{
    const dht::NodeId n1      = dht::NodeId::from_data(bytes("stale"));
    const Entries     entries = { { n1, dht::Endpoint{ "h", 1 } } };
    const auto        manifest =
            bootstrap::build_dns_manifest(/*ts=*/1000, /*ttl=*/1000, entries); // valid until 2000
    EXPECT_EQ(bootstrap::parse_dns_manifest(manifest, 1500).size(), 1u);       // fresh
    EXPECT_TRUE(bootstrap::parse_dns_manifest(manifest, 2000).empty());        // now == deadline
    EXPECT_TRUE(bootstrap::parse_dns_manifest(manifest, 2500).empty());        // stale
}

TEST(DnsSeed, ManifestBadVersionAndTruncation)
{
    const dht::NodeId n1       = dht::NodeId::from_data(bytes("v"));
    const Entries     entries  = { { n1, dht::Endpoint{ "h", 1 } } };
    auto              manifest = bootstrap::build_dns_manifest(1000, 0, entries);
    manifest[0]                = 2; // wrong version
    EXPECT_TRUE(bootstrap::parse_dns_manifest(manifest, 1000).empty());

    const auto full = bootstrap::build_dns_manifest(1000, 0, entries);
    EXPECT_TRUE(bootstrap::parse_dns_manifest(std::span<const uint8_t>(full.data(), full.size() - 5), 1000)
                        .empty());
}

TEST(DnsSeed, ManifestRejectsInvalidHost)
{
    // The manifest is unsigned and the host reaches connect_to()/getaddrinfo():
    // a control character in a contact host rejects the whole manifest
    // (audit M4 model, shared validator).
    const dht::NodeId n        = dht::NodeId::from_data(bytes("seed-bad-host"));
    const Entries     entries  = { { n, dht::Endpoint{ "seed\x1b[0m", 4200 } } };
    const auto        manifest = bootstrap::build_dns_manifest(/*ts=*/1000, /*ttl=*/0, entries);
    EXPECT_TRUE(bootstrap::parse_dns_manifest(manifest, /*now_ms=*/1500).empty());
}

TEST(DnsSeed, HexCodecRoundTrip)
{
    const std::vector<uint8_t> raw{ 0x00, 0x0f, 0x1a, 0xff, 0xa5 };
    const std::string          hex = bootstrap::hex_encode(raw);
    EXPECT_EQ(hex, "000f1affa5");
    EXPECT_EQ(bootstrap::hex_decode(hex), raw);
    EXPECT_TRUE(bootstrap::hex_decode("0").empty());  // odd length
    EXPECT_TRUE(bootstrap::hex_decode("zz").empty()); // non-hex
}

TEST(DnsSeed, ManifestHexRoundTrip)
{
    // build -> hex (as it sits in TXT) -> hex_decode -> parse == contacts.
    const dht::NodeId n1       = dht::NodeId::from_data(bytes("rt"));
    const Entries     entries  = { { n1, dht::Endpoint{ "seed.p33r0x.io", 4200 } } };
    const auto        manifest = bootstrap::build_dns_manifest(1000, 0, entries);
    const std::string hex      = bootstrap::hex_encode(manifest);
    const auto        decoded  = bootstrap::hex_decode(hex);
    const auto        contacts = bootstrap::parse_dns_manifest(decoded, 1000);
    ASSERT_EQ(contacts.size(), 1u);
    EXPECT_EQ(contacts[0].id, n1);
    EXPECT_EQ(contacts[0].endpoint.host, "seed.p33r0x.io");
    EXPECT_EQ(contacts[0].endpoint.port, 4200);
}