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

// p33r0x-seedgen — generate a DNS-seed manifest for a domain's TXT record.
//
// Reads bootstrap contacts from a YAML config (the client bootstrap format:
// `bootstrap: [{node_id, host, port}]`) or from stdin, builds the DNS-seed
// manifest, and prints its hex encoding — paste it into the seed domain's TXT
// record (split into <=255-char strings if long).
//
// Usage:
//   p33r0x-seedgen [options] [CONFIG.yaml]
//   p33r0x-seedgen --help | --version
//
// All user-facing strings go through gettext()/i18n::format() (docs/I18N.en.md).

#include "bootstrap/bootstrap.h"
#include "bootstrap/dns_seed.h"
#include "i18n.h"
#include "p33r0x_git_hash.h"

#include <chrono>
#include <cstdint>
#include <iostream>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace bootstrap = p33r0x::bootstrap;
namespace dht       = p33r0x::dht;
namespace i18n      = p33r0x::i18n;

#ifndef P33R0X_VERSION
#    define P33R0X_VERSION "0.0.0" // NOLINT(cppcoreguidelines-macro-usage)
#endif

#ifndef P33R0X_GIT_HASH
#    define P33R0X_GIT_HASH "" // NOLINT(cppcoreguidelines-macro-usage)
#endif

namespace
{

// The version string shown at runtime: "0.1.0 (abc1234)" — the project
// version plus the git identity of the build (empty outside a checkout).
std::string version_string()
{
    if (P33R0X_GIT_HASH[0] == '\0')
        return P33R0X_VERSION;
    return std::string(P33R0X_VERSION) + " (" + P33R0X_GIT_HASH + ")";
}

struct Options
{
    uint64_t    ttl_seconds = 604800; // 7 days
    uint64_t    ts_ms       = 0;      // 0 = now
    std::string config_path;          // empty or "-" = stdin
};

uint64_t now_ms()
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::system_clock::now().time_since_epoch())
                                         .count());
}

uint64_t parse_uint(const std::string& s, const char* opt)
{
    if (s.empty())
        throw std::runtime_error(i18n::format(gettext("invalid {0}: {1}"), opt, s));
    uint64_t v = 0;
    for (const char c : s)
    {
        if (c < '0' || c > '9')
            throw std::runtime_error(i18n::format(gettext("invalid {0}: {1}"), opt, s));
        v = (v * 10) + static_cast<uint64_t>(c - '0');
    }
    return v;
}

Options parse_args(const std::vector<std::string>& args)
{
    Options o;
    for (std::size_t i = 0; i < args.size(); i++)
    {
        const std::string& a     = args[i];
        const auto         value = [&](const char* name) -> std::string
        {
            if (i + 1 >= args.size())
                throw std::runtime_error(i18n::format(gettext("option {0} requires a value"), name));
            return args[++i];
        };
        if (a == "--ttl")
            o.ttl_seconds = parse_uint(value("--ttl"), "--ttl");
        else if (a == "--ts")
            o.ts_ms = parse_uint(value("--ts"), "--ts");
        else if (a.size() > 1 && a[0] == '-')
            throw std::runtime_error(i18n::format(gettext("unknown option: {0}"), a));
        else if (o.config_path.empty())
            o.config_path = a;
        else
            throw std::runtime_error(i18n::format(gettext("unexpected extra argument: {0}"), a));
    }
    return o;
}

std::vector<dht::NodeContact> read_contacts(const Options& o)
{
    if (o.config_path.empty() || o.config_path == "-")
    {
        std::stringstream buffer;
        buffer << std::cin.rdbuf();
        return bootstrap::parse_bootstrap_config(buffer.str()).contacts;
    }
    return bootstrap::load_bootstrap_config(o.config_path).contacts;
}

void print_usage()
{
    std::cout << gettext(
            "Usage:\n"
            "  p33r0x-seedgen [options] [CONFIG.yaml]\n"
            "  p33r0x-seedgen --help | --version\n"
            "\n"
            "Generates a DNS-seed manifest (hex) for the seed domain's TXT record.\n"
            "Contacts are read from CONFIG.yaml (client bootstrap YAML format:\n"
            "'bootstrap: [{node_id, host, port}]') or from stdin when CONFIG.yaml is\n"
            "omitted or '-'. The hex output is pasted into the TXT record (split into\n"
            "<=255-char strings if long).\n"
            "\n"
            "Options:\n"
            "  --ttl SECONDS       manifest validity period (default 604800 = 7 days; 0 = never)\n"
            "  --ts MS             issue time, unix ms (default: now)\n"
            "  --catalog-dir DIR   locale catalog directory (development runs)\n")
              << "\n";
}

} // namespace

int main(int argc, char** argv)
{
    std::vector<std::string> args(argv + 1, argv + argc);

    // --catalog-dir is extracted first: it selects the locale catalogs.
    std::string              catalog_dir;
    std::vector<std::string> rest;
    for (std::size_t i = 0; i < args.size(); i++)
    {
        if (args[i] == "--catalog-dir" && i + 1 < args.size())
            catalog_dir = args[++i];
        else
            rest.push_back(args[i]);
    }
    p33r0x::i18n::init(catalog_dir);

    for (const std::string& a : rest)
    {
        if (a == "--version" || a == "-V")
        {
            std::cout << i18n::format(gettext("p33r0x-seedgen {0}"), version_string()) << "\n";
            return 0;
        }
        if (a == "--help" || a == "-h")
        {
            print_usage();
            return 0;
        }
    }

    try
    {
        const Options                       o        = parse_args(rest);
        const std::vector<dht::NodeContact> contacts = read_contacts(o);
        if (contacts.empty())
            throw std::runtime_error(gettext("no bootstrap contacts found"));
        // Audit L10: the manifest encodes the host length in u8 and the
        // contact count in u16, and ttl_seconds*1000 must not overflow —
        // validate before building so a bad config fails loudly instead of
        // silently corrupting the manifest (clients would reject it).
        if (contacts.size() > 0xffff)
            throw std::runtime_error(gettext("too many bootstrap contacts (max 65535)"));
        for (const dht::NodeContact& c : contacts)
        {
            if (!bootstrap::valid_host_token(c.endpoint.host))
                throw std::runtime_error(
                        gettext("bootstrap host invalid (must be printable ASCII, <= 255 bytes)"));
        }
        if (o.ttl_seconds > std::numeric_limits<uint64_t>::max() / 1000)
            throw std::runtime_error(gettext("--ttl too large"));
        const uint64_t             ts = (o.ts_ms != 0) ? o.ts_ms : now_ms();
        const std::vector<uint8_t> manifest =
                bootstrap::build_dns_manifest(ts, o.ttl_seconds * 1000, contacts);
        std::cout << bootstrap::hex_encode(manifest) << "\n";
        return 0;
    }
    catch (const std::exception& e)
    {
        std::cerr << i18n::format(gettext("error: {0}"), e.what()) << "\n";
        return 1;
    }
}