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

// Unit tests for the bootstrap layer: YAML config parsing/loading (contacts +
// discovery toggles), the source chain, and DhtNode::join. Run: ./test_bootstrap
#include "bootstrap/bootstrap.h"
#include "dht/dht_node.h"
#include "dht/endpoint.h"
#include "dht/node_id.h"
#include "dht/transport.h"
// test_util.h provides __asan_default_options (detect_leaks=0) so the ASAN
// build's discovery does not abort under ptrace-restricted sandboxes.
#include "common/test_util.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace bootstrap = p33r0x::bootstrap;
namespace dht       = p33r0x::dht;
using testutil::bytes;

namespace
{

// A transport that answers nothing — join() only touches the routing table.
class NullTransport final : public dht::Transport
{
public:
    std::vector<dht::NodeContact> find_nodes(const dht::NodeContact& peer,
                                             const dht::NodeId&      target,
                                             std::size_t             k) override
    {
        (void)peer;
        (void)target;
        (void)k;
        return {};
    }
    bool store(const dht::NodeContact& peer, const dht::Record& record) override
    {
        (void)peer;
        (void)record;
        return false;
    }
    bool get_record(const dht::NodeContact& peer, const dht::NodeId& key, dht::Record& out) override
    {
        (void)peer;
        (void)key;
        (void)out;
        return false;
    }
};

// A valid 64-hex-char node id for config text.
std::string hex_of(const dht::NodeId& id)
{ return id.to_hex(); }

std::filesystem::path temp_config(const std::string& name)
{ return std::filesystem::temp_directory_path() / name; }

} // namespace

TEST(BootstrapConfig, ParsesYamlAndSkipsBadEntries)
{
    const dht::NodeId n1 = dht::NodeId::from_data(bytes("node1"));
    const dht::NodeId n2 = dht::NodeId::from_data(bytes("node2"));
    const std::string text =
            "# bootstrap nodes\n"
            "bootstrap:\n"
            "  - node_id: " +
            hex_of(n1) +
            "\n"
            "    host: 192.168.1.10\n"
            "    port: 4200\n"
            "  - node_id: " +
            hex_of(n2) +
            "\n"
            "    host: localhost\n"
            "    port: 5000\n"
            "  - node_id: tooshort\n" // bad id
            "    host: 1.2.3.4\n"
            "    port: 80\n"
            "  - node_id: " +
            hex_of(n1) +
            "\n"
            "    host: 10.0.0.1\n"
            "    port: 99999\n" // port out of range
            "  - host: 5.6.7.8\n" // missing node_id
            "    port: 80\n"
            "  - just-a-string\n"; // not a map

    const std::vector<dht::NodeContact> contacts = bootstrap::parse_bootstrap_config(text).contacts;
    ASSERT_EQ(contacts.size(), 2u);
    EXPECT_EQ(contacts[0].id, n1);
    EXPECT_EQ(contacts[0].endpoint.host, "192.168.1.10");
    EXPECT_EQ(contacts[0].endpoint.port, 4200);
    EXPECT_EQ(contacts[1].id, n2);
    EXPECT_EQ(contacts[1].endpoint.host, "localhost");
    EXPECT_EQ(contacts[1].endpoint.port, 5000);
}

TEST(BootstrapConfig, ParsesDiscoverySection)
{
    const std::string                text = R"(discovery:
  dns:
    enabled: true
    domain: seed.p33r0x.io
  irc:
    enabled: true
    server: irc.example.org
    port: 6667
    channel: "#p33r0x"
  mdns:
    enabled: false
)";
    const bootstrap::BootstrapConfig cfg  = bootstrap::parse_bootstrap_config(text);
    EXPECT_TRUE(cfg.dns.enabled);
    EXPECT_EQ(cfg.dns.domain, "seed.p33r0x.io");
    EXPECT_TRUE(cfg.irc.enabled);
    EXPECT_EQ(cfg.irc.server, "irc.example.org");
    EXPECT_EQ(cfg.irc.port, 6667);
    EXPECT_EQ(cfg.irc.channel, "#p33r0x");
    EXPECT_FALSE(cfg.mdns.enabled);
    EXPECT_TRUE(cfg.contacts.empty());
}

TEST(BootstrapConfig, ParsesPartialDiscoverySection)
{
    // A discovery section with only some methods present (here: dns only) must
    // parse without throwing on the absent sub-keys (irc/mdns).
    const std::string                text = R"(discovery:
  dns:
    enabled: true
    domain: seed.p33r0x.io
)";
    const bootstrap::BootstrapConfig cfg  = bootstrap::parse_bootstrap_config(text);
    EXPECT_TRUE(cfg.dns.enabled);
    EXPECT_EQ(cfg.dns.domain, "seed.p33r0x.io");
    EXPECT_FALSE(cfg.irc.enabled);  // absent -> default off
    EXPECT_EQ(cfg.irc.port, 6667);  // default port retained
    EXPECT_FALSE(cfg.mdns.enabled); // absent -> default off
}

TEST(BootstrapConfig, DiscoveryDefaultsWhenAbsent)
{
    // No discovery section -> all sources disabled by default.
    const bootstrap::BootstrapConfig cfg = bootstrap::parse_bootstrap_config("bootstrap: []\n");
    EXPECT_FALSE(cfg.dns.enabled);
    EXPECT_FALSE(cfg.irc.enabled);
    EXPECT_FALSE(cfg.mdns.enabled);
    EXPECT_EQ(cfg.irc.port, 6667); // default port retained
}

TEST(BootstrapConfig, MalformedYamlIsEmpty)
{
    // "a: b: c" on one line is invalid YAML (mapping values not allowed here).
    const std::string text = "bootstrap: a: b: c\n";
    EXPECT_TRUE(bootstrap::parse_bootstrap_config(text).contacts.empty());
}

TEST(BootstrapConfig, MissingBootstrapKeyIsEmpty)
{
    EXPECT_TRUE(bootstrap::parse_bootstrap_config("other: 1\n").contacts.empty());
    EXPECT_TRUE(bootstrap::parse_bootstrap_config("").contacts.empty());
    // bootstrap present but not a sequence
    EXPECT_TRUE(bootstrap::parse_bootstrap_config("bootstrap: 42\n").contacts.empty());
}

TEST(BootstrapConfig, LoadsFromFile)
{
    const dht::NodeId           n1   = dht::NodeId::from_data(bytes("file-node"));
    const std::filesystem::path path = temp_config("p33r0x_test_bootstrap_load.yaml");
    {
        std::ofstream out(path);
        out << "bootstrap:\n"
            << "  - node_id: " << hex_of(n1) << "\n"
            << "    host: 127.0.0.1\n"
            << "    port: 7000\n";
    }
    const std::vector<dht::NodeContact> contacts = bootstrap::load_bootstrap_config(path.string()).contacts;
    ASSERT_EQ(contacts.size(), 1u);
    EXPECT_EQ(contacts[0].id, n1);
    EXPECT_EQ(contacts[0].endpoint.host, "127.0.0.1");
    EXPECT_EQ(contacts[0].endpoint.port, 7000);
    std::filesystem::remove(path);
}

TEST(BootstrapConfig, MissingFileIsEmpty)
{
    const std::vector<dht::NodeContact> contacts =
            bootstrap::load_bootstrap_config("/nonexistent/p33r0x_bootstrap.yaml").contacts;
    EXPECT_TRUE(contacts.empty());
}

TEST(BootstrapDiscover, UsesConfigContactsWhenPresent)
{
    const dht::NodeId           n1   = dht::NodeId::from_data(bytes("discover-node"));
    const std::filesystem::path path = temp_config("p33r0x_test_bootstrap_discover.yaml");
    {
        std::ofstream out(path);
        out << "bootstrap:\n"
            << "  - node_id: " << hex_of(n1) << "\n"
            << "    host: 10.1.2.3\n"
            << "    port: 6000\n";
    }
    const bootstrap::BootstrapConfig    cfg      = bootstrap::load_bootstrap_config(path.string());
    const std::vector<dht::NodeContact> contacts = bootstrap::discover(cfg);
    ASSERT_EQ(contacts.size(), 1u);
    EXPECT_EQ(contacts[0].id, n1);
    std::filesystem::remove(path);
}

TEST(BootstrapDiscover, EmptyWhenNoContactsAndNoSourcesEnabled)
{
    // Empty config (no contacts, no source enabled) -> empty.
    EXPECT_TRUE(bootstrap::discover(bootstrap::BootstrapConfig{}).empty());
}

TEST(BootstrapDiscover, SkipsDnsWhenDomainEmpty)
{
    // DNS enabled but no domain -> skipped -> empty (no network call made).
    bootstrap::BootstrapConfig cfg;
    cfg.dns.enabled = true;
    cfg.dns.domain.clear();
    EXPECT_TRUE(bootstrap::discover(cfg).empty());
}

TEST(BootstrapDiscover, PrefersContactsOverDns)
{
    // Contacts present -> used even with DNS enabled (DNS is not consulted).
    const dht::NodeId          n1 = dht::NodeId::from_data(bytes("pref"));
    bootstrap::BootstrapConfig cfg;
    cfg.contacts                                 = { { n1, dht::Endpoint{ "10.9.8.7", 1 } } };
    cfg.dns.enabled                              = true;
    cfg.dns.domain                               = "seed.invalid";
    const std::vector<dht::NodeContact> contacts = bootstrap::discover(cfg);
    ASSERT_EQ(contacts.size(), 1u);
    EXPECT_EQ(contacts[0].id, n1);
}

TEST(DhtNodeJoin, AddsBootstrapContactsAndSkipsLocal)
{
    NullTransport     transport;
    const dht::NodeId local = dht::NodeId::from_data(bytes("local"));
    dht::DhtNode      node(local, transport, 3, nullptr, dht::Endpoint{ "127.0.0.1", 0 });
    const dht::NodeId n1                         = dht::NodeId::from_data(bytes("b1"));
    const dht::NodeId n2                         = dht::NodeId::from_data(bytes("b2"));
    const std::vector<dht::NodeContact> contacts = {
        { n1, dht::Endpoint{ "10.0.0.1", 1 } },
        { n2, dht::Endpoint{ "10.0.0.2", 2 } },
        { local, dht::Endpoint{ "10.0.0.3", 3 } }, // the local ID is skipped
    };

    const std::size_t added = node.join(contacts);
    EXPECT_EQ(added, 2u);
    EXPECT_TRUE(node.routing_table().known(n1));
    EXPECT_TRUE(node.routing_table().known(n2));
    EXPECT_FALSE(node.routing_table().known(local));
    EXPECT_EQ(node.routing_table().size(), 2u);
}