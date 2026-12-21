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

#include "identity/name_service.h"

#include "crypto/gost.h"

#include <algorithm>
#include <stdexcept>
#include <string>
#include <vector>

namespace p33r0x::identity
{

namespace
{

// The domain tag of the name-record key namespace (the "p33r0x/nodeid/v1"
// pattern: separates key spaces so an identity node_id can never collide with a
// name record's key). PLAN sec. 4.3.
constexpr std::string_view kNameKeyTag = "p33r0x/username/v1";

// The name-record value wire format: name_len(u8) || name || registered_at(u64
// LE). The pub travels in the Record itself; the ttl in its expires_at.
std::vector<uint8_t> encode_name_value(std::string_view name, uint64_t registered_at)
{
    std::vector<uint8_t> out;
    out.reserve(1 + name.size() + 8);
    out.push_back(static_cast<uint8_t>(name.size()));
    out.insert(out.end(), name.begin(), name.end());
    for (int i = 0; i < 8; ++i)
        out.push_back(static_cast<uint8_t>((registered_at >> (8 * i)) & 0xff));
    return out;
}

bool decode_name_value(std::span<const uint8_t> data, std::string& name_out, uint64_t& registered_at_out)
{
    if (data.empty())
        return false;
    const std::size_t name_len = data[0];
    if (data.size() < 1 + name_len + 8)
        return false;
    const auto name_view = data.subspan(1, name_len);
    name_out.assign(name_view.begin(), name_view.end());
    uint64_t registered_at = 0;
    for (int i = 0; i < 8; ++i)
        registered_at |= static_cast<uint64_t>(data[1 + name_len + static_cast<std::size_t>(i)])
                         << (8 * i);
    registered_at_out = registered_at;
    return true;
}

} // namespace

bool valid_username(std::string_view name)
{
    if (name.size() < kUsernameMinLen || name.size() > kUsernameMaxLen)
        return false;
    return std::ranges::all_of(name,
                               [](char c)
                               {
                                   return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                                          || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-';
                               });
}

dht::NodeId name_record_key(std::string_view name)
{
    // streebog-256(tag || name): a domain-tagged key namespace, so a name
    // record's key never collides with an identity node_id.
    std::vector<uint8_t> input;
    input.reserve(kNameKeyTag.size() + name.size());
    input.insert(input.end(), kNameKeyTag.begin(), kNameKeyTag.end());
    input.insert(input.end(), name.begin(), name.end());
    return dht::NodeId::from_data(input);
}

dht::Record make_name_record(const crypto::KeyPair& owner, std::string_view name, uint64_t now_ms, uint64_t ttl_ms)
{
    if (!valid_username(name))
        throw std::invalid_argument("make_name_record: invalid username");
    dht::Record record;
    record.key        = name_record_key(name);
    record.pub        = owner.pub_raw(); // the account's key travels inside the record
    record.value      = encode_name_value(name, now_ms);
    record.expires_at = now_ms + ttl_ms;
    record.sig        = owner.sign(record.signing_payload()); // key||pub||value
    return record;
}

std::optional<crypto::KeyPair> resolve_name(dht::DhtNode& node, std::string_view name, uint64_t now_ms)
{
    const std::optional<dht::Record> found = node.lookup(name_record_key(name));
    if (!found)
        return std::nullopt;
    const dht::Record& record = *found;
    // The signature must be valid under the pub the record carries, the record
    // must not be expired, and the value's name must match the requested one
    // (the key is derived from the name, so this is defense in depth).
    if (!record.verify())
        return std::nullopt;
    if (record.expired(now_ms))
        return std::nullopt;
    std::string value_name;
    uint64_t    registered_at = 0;
    if (!decode_name_value(record.value, value_name, registered_at))
        return std::nullopt;
    if (value_name != name)
        return std::nullopt;
    // verify() passed, so the pub is a well-formed 128-byte public key.
    return crypto::KeyPair::public_from_raw(record.pub);
}

} // namespace p33r0x::identity