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

#include "identity/identity.h"

#include <utility>

namespace p33r0x::identity
{

Identity Identity::create()
{
    crypto::init();
    return from_key(crypto::KeyPair::generate());
}

Identity Identity::from_key(crypto::KeyPair key)
{
    Identity id;
    id.fingerprint = key.fingerprint();
    id.display     = crypto::format_fingerprint(id.fingerprint);
    id.key         = std::move(key);
    return id;
}

void save_identity(const std::string& path, const Identity& id, std::string_view password, uint32_t iterations)
{ save_key_encrypted(path, id.key, password, iterations); }

Identity load_identity(const std::string& path, std::string_view password)
{ return Identity::from_key(load_key(path, password)); }

} // namespace p33r0x::identity