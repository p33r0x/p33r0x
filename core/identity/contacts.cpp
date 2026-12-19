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

#include "identity/contacts.h"

#include "crypto/gost.h"
#include "i18n.h"

#include <algorithm>
#include <fstream>
#include <span>

namespace p33r0x::identity
{
namespace
{

constexpr size_t kFingerprintSize = 32;
constexpr size_t kPubRawSize      = 128;

std::string to_hex(std::span<const uint8_t> v)
{
    static constexpr std::string_view H = "0123456789abcdef";
    std::string                       s;
    s.reserve(v.size() * 2);
    for (const uint8_t b : v)
    {
        s.push_back(H[b >> 4]);
        s.push_back(H[b & 15]);
    }
    return s;
}

std::vector<uint8_t> from_hex(std::string_view h)
{
    if (h.size() % 2 != 0)
        return {};
    const auto val = [](const char c) -> int
    {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return 10 + (c - 'a');
        return -1;
    };
    std::vector<uint8_t> out;
    out.reserve(h.size() / 2);
    for (size_t i = 0; i < h.size(); i += 2)
    {
        const int hi = val(h[i]);
        const int lo = val(h[i + 1]);
        if (hi < 0 || lo < 0)
            return {};
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

bool valid_name(std::string_view s)
{
    if (s.empty())
        return false;
    // Audit L2: reject C0 control characters — including ESC (0x1B), the
    // terminal-escape vector — and DEL; the name is printed by the UI. Tab is
    // the field separator, so it is rejected too (it is C0). Bytes >= 0x80 are
    // allowed: they are UTF-8 (Cyrillic etc.), and their continuation bytes
    // overlap the obsolete C1 range, which modern terminals do not interpret
    // (escapes are ESC-based, i.e. C0, blocked above).
    return std::ranges::all_of(s,
                               [](char c)
                               {
                                   const unsigned uc = static_cast<unsigned char>(c);
                                   return uc >= 0x20 && uc != 0x7f;
                               });
}

// Audit L2: the fingerprint must be derived from the public key (the
// suite-bound Streebog-512). A contacts file pairing a victim's fingerprint
// with an attacker's key would otherwise substitute the key on lookup.
bool fingerprint_matches_pub(const std::vector<uint8_t>& fingerprint, const std::vector<uint8_t>& pub_raw)
{
    try
    {
        const crypto::KeyPair pub = crypto::KeyPair::public_from_raw(pub_raw);
        return pub.fingerprint() == fingerprint;
    }
    catch (const crypto::CryptoError&)
    {
        return false; // an unparseable public key
    }
}

} // namespace

std::string fingerprint_to_hex(const std::vector<uint8_t>& fp)
{ return to_hex(fp); }

std::vector<uint8_t> hex_to_fingerprint(std::string_view hex)
{
    auto v = from_hex(hex);
    if (v.size() != kFingerprintSize)
        return {};
    return v;
}

void ContactStore::add(Contact contact)
{
    if (contact.fingerprint.size() != kFingerprintSize)
        throw IdentityError(gettext("contacts: fingerprint must be 32 bytes"));
    if (contact.pub_raw.size() != kPubRawSize)
        throw IdentityError(gettext("contacts: pub_raw must be 128 bytes"));
    if (!valid_name(contact.name))
        throw IdentityError(
                gettext("contacts: invalid name (empty or contains control characters)"));
    if (!fingerprint_matches_pub(contact.fingerprint, contact.pub_raw))
        throw IdentityError(gettext("contacts: fingerprint does not match the public key"));
    for (auto& c : contacts_)
    {
        if (c.fingerprint == contact.fingerprint)
        {
            c = std::move(contact); // replace in place
            return;
        }
    }
    contacts_.push_back(std::move(contact));
}

bool ContactStore::remove(const std::vector<uint8_t>& fingerprint)
{
    const auto it = std::find_if(contacts_.begin(),
                                 contacts_.end(),
                                 [&](const Contact& c) { return c.fingerprint == fingerprint; });
    if (it == contacts_.end())
        return false;
    contacts_.erase(it);
    return true;
}

std::vector<Contact> ContactStore::all() const
{ return contacts_; }

const Contact* ContactStore::find(const std::vector<uint8_t>& fingerprint) const
{
    const auto it = std::find_if(contacts_.begin(),
                                 contacts_.end(),
                                 [&](const Contact& c) { return c.fingerprint == fingerprint; });
    return it != contacts_.end() ? &*it : nullptr;
}

const Contact* ContactStore::find_by_name(std::string_view name) const
{
    const auto it = std::find_if(
            contacts_.begin(), contacts_.end(), [name](const Contact& c) { return c.name == name; });
    return it != contacts_.end() ? &*it : nullptr;
}

bool ContactStore::save(const std::string& path) const
{
    std::ofstream f(path);
    if (!f)
        return false;
    f << "# p33r0x contacts v1\n";
    for (const auto& c : contacts_)
    {
        f << c.name << '\t' << to_hex(c.fingerprint) << '\t' << to_hex(c.pub_raw) << '\n';
    }
    return static_cast<bool>(f);
}

bool ContactStore::load(const std::string& path)
{
    std::ifstream f(path);
    if (!f)
        return false;
    std::vector<Contact> loaded;
    std::string          line;
    size_t               lineno = 0;
    while (std::getline(f, line))
    {
        lineno++;
        if (line.empty() || line[0] == '#')
            continue;
        // split by \t into three fields; extra tabs are an error
        const auto t1 = line.find('\t');
        const auto t2 = (t1 == std::string::npos) ? std::string::npos : line.find('\t', t1 + 1);
        if (t1 == std::string::npos || t2 == std::string::npos
            || line.find('\t', t2 + 1) != std::string::npos)
            throw IdentityError(i18n::format(gettext("contacts: damaged line {0} in {1}"), lineno, path));
        Contact c;
        c.name        = line.substr(0, t1);
        c.fingerprint = from_hex(line.substr(t1 + 1, t2 - t1 - 1));
        c.pub_raw     = from_hex(line.substr(t2 + 1));
        if (!valid_name(c.name))
            throw IdentityError(i18n::format(gettext("contacts: invalid name in line {0}"), lineno));
        if (c.fingerprint.size() != kFingerprintSize || c.pub_raw.size() != kPubRawSize)
            throw IdentityError(i18n::format(gettext("contacts: invalid hex in line {0}"), lineno));
        if (!fingerprint_matches_pub(c.fingerprint, c.pub_raw))
            throw IdentityError(i18n::format(
                    gettext("contacts: fingerprint does not match the public key in line {0}"), lineno));
        loaded.push_back(std::move(c));
    }
    contacts_ = std::move(loaded);
    return true;
}

} // namespace p33r0x::identity