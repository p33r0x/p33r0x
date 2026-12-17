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

#include "protocol/suite.h"

#include "protocol/protocol.h"

#include <array>

namespace p33r0x::protocol
{
namespace
{

// The suite registry (VERSIONING.en.md §3). A suite is added here when it is
// implemented and passes the test vectors; the ID ranges stay reserved
// until then. Future (hybrid/PQ) suites are NOT pre-specified.
const std::array<SuiteDescriptor, 1> kRegistry = { {
        {
                kSuiteGost512V1,
                "GOST-512-V1",
                kPublicKeySize,   // public_key_size (raw x||y)
                kSigSize,         // signature_size
                64,               // shared_secret_size (ECDH X-coordinate)
                kFingerprintSize, // fingerprint_size
                kTagSize,         // tag_size
                kNonceBaseSize,   // nonce_base_size
                kSessionKeyInfo,  // session_key_info
        },
} };

} // namespace

const SuiteDescriptor* find_suite(SuiteId id)
{
    for (const auto& d : kRegistry)
        if (d.id == id)
            return &d;
    return nullptr;
}

std::vector<SuiteId> supported_suites()
{
    std::vector<SuiteId> out;
    out.reserve(kRegistry.size());
    for (const auto& d : kRegistry)
        out.push_back(d.id);
    return out;
}

} // namespace p33r0x::protocol