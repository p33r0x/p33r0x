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

#include "bootstrap/bootstrap.h"

#include "bootstrap/dns_seed.h"
#include "bootstrap/irc.h"
#include "bootstrap/mdns.h"

#include <yaml-cpp/yaml.h>

#include <fstream>
#include <sstream>
#include <string>
#include <utility>

namespace p33r0x::bootstrap
{

namespace
{

// Parse a port string: all digits and within 0..65535.
bool parse_port(std::string_view tok, uint16_t& out)
{
    if (tok.empty() || tok.size() > 5)
        return false;
    uint32_t value = 0;
    for (const char c : tok)
    {
        if (c < '0' || c > '9')
            return false;
        value = (value * 10) + static_cast<uint32_t>(c - '0');
    }
    if (value > 65535)
        return false;
    out = static_cast<uint16_t>(value);
    return true;
}

// Safe YAML scalar readers (fall back to `def` when absent / wrong type).
bool read_bool(const YAML::Node& n, bool def)
{
    if (!n.IsDefined() || !n.IsScalar())
        return def;
    try
    {
        return n.as<bool>();
    }
    catch (const YAML::Exception&)
    {
        return def;
    }
}

std::string read_string(const YAML::Node& n, const std::string& def)
{
    if (!n.IsDefined() || !n.IsScalar())
        return def;
    return n.Scalar();
}

// Parse the `bootstrap:` contact list.
std::vector<dht::NodeContact> parse_contacts(const YAML::Node& list)
{
    std::vector<dht::NodeContact> contacts;
    if (!list.IsDefined() || !list.IsSequence())
        return contacts;
    for (const YAML::Node& entry : list)
    {
        if (!entry.IsMap())
            continue;
        const YAML::Node id_node   = entry["node_id"];
        const YAML::Node host_node = entry["host"];
        const YAML::Node port_node = entry["port"];
        if (!id_node.IsDefined() || !host_node.IsDefined() || !port_node.IsDefined())
            continue; // missing field
        if (!id_node.IsScalar() || !host_node.IsScalar() || !port_node.IsScalar())
            continue; // non-scalar field

        dht::NodeId id;
        if (!dht::NodeId::from_hex(id_node.Scalar(), id))
            continue; // malformed node id
        uint16_t port = 0;
        if (!parse_port(port_node.Scalar(), port))
            continue; // malformed port

        dht::NodeContact c;
        c.id            = id;
        c.endpoint.host = host_node.Scalar();
        c.endpoint.port = port;
        contacts.push_back(std::move(c));
    }
    return contacts;
}

// Parse the `discovery:` section (per-method settings).
void parse_discovery(const YAML::Node& disc, BootstrapConfig& cfg)
{
    if (!disc.IsDefined() || !disc.IsMap())
        return;
    const YAML::Node dns = disc["dns"];
    if (dns.IsDefined() && dns.IsMap())
    {
        cfg.dns.enabled = read_bool(dns["enabled"], false);
        cfg.dns.domain  = read_string(dns["domain"], "");
    }
    const YAML::Node irc = disc["irc"];
    if (irc.IsDefined() && irc.IsMap())
    {
        cfg.irc.enabled       = read_bool(irc["enabled"], false);
        cfg.irc.server        = read_string(irc["server"], "");
        cfg.irc.channel       = read_string(irc["channel"], "");
        const YAML::Node port = irc["port"];
        if (port.IsDefined() && port.IsScalar())
        {
            uint16_t p = cfg.irc.port;
            if (parse_port(port.Scalar(), p))
                cfg.irc.port = p;
        }
    }
    const YAML::Node mdns = disc["mdns"];
    if (mdns.IsDefined() && mdns.IsMap())
        cfg.mdns.enabled = read_bool(mdns["enabled"], false);
}

} // namespace

BootstrapConfig parse_bootstrap_config(std::string_view text)
{
    BootstrapConfig cfg;
    YAML::Node      root;
    try
    {
        root = YAML::Load(std::string(text));
    }
    catch (const YAML::Exception&)
    {
        return {}; // malformed YAML
    }
    parse_discovery(root["discovery"], cfg);
    cfg.contacts = parse_contacts(root["bootstrap"]);
    return cfg;
}

BootstrapConfig load_bootstrap_config(std::string_view path)
{
    if (path.empty())
        return {};
    std::ifstream file{ std::string{ path } };
    if (!file.is_open())
        return {};
    std::stringstream buffer;
    buffer << file.rdbuf();
    return parse_bootstrap_config(buffer.str());
}

std::vector<dht::NodeContact> discover(const BootstrapConfig& cfg)
{
    // 1. Local config contact list.
    if (!cfg.contacts.empty())
        return cfg.contacts;
    // 2. DNS seed (when enabled and a domain is set).
    if (cfg.dns.enabled && !cfg.dns.domain.empty())
    {
        std::vector<dht::NodeContact> contacts = fetch_dns_seed(cfg.dns.domain);
        if (!contacts.empty())
            return contacts;
    }
    // 3. IRC rendezvous (when enabled and server + channel are set).
    if (cfg.irc.enabled && !cfg.irc.server.empty() && !cfg.irc.channel.empty())
    {
        std::vector<dht::NodeContact> contacts = irc_discover(cfg.irc);
        if (!contacts.empty())
            return contacts;
    }
    // 4. mDNS (LAN multicast beacon, when enabled).
    if (cfg.mdns.enabled)
    {
        std::vector<dht::NodeContact> contacts = mdns_discover();
        if (!contacts.empty())
            return contacts;
    }
    return {};
}

} // namespace p33r0x::bootstrap
