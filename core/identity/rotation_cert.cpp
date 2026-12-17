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

#include "identity/rotation_cert.h"

#include <chrono>
#include <utility>

namespace p33r0x::identity
{
namespace
{

constexpr uint8_t kRotVersion = 1;
// ver(1) || old_fp(32) || new_fp(32) || new_suite(2) || new_ikpub(128) ||
// ts(8) = 203; serialized with the 128-byte signature = 331.
constexpr size_t kBodySize = 1 + 32 + 32 + 2 + 128 + 8; // 203
constexpr size_t kSigSize  = 128;

void push_u64_le(std::vector<uint8_t>& v, uint64_t x)
{
    for (int i = 0; i < 8; i++)
        v.push_back(static_cast<uint8_t>(x >> (8 * i)));
}

uint64_t read_u64_le(const uint8_t* p)
{
    uint64_t x = 0;
    for (int i = 7; i >= 0; i--)
        x = (x << 8) | p[i];
    return x;
}

uint64_t now_ms()
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::system_clock::now().time_since_epoch())
                                         .count());
}

} // namespace

std::vector<uint8_t> RotationCert::canonical_body() const
{
    std::vector<uint8_t> body;
    body.reserve(kBodySize);
    body.push_back(ver);
    body.insert(body.end(), old_fp.begin(), old_fp.end());
    body.insert(body.end(), new_fp.begin(), new_fp.end());
    body.push_back(static_cast<uint8_t>(new_suite & 0xff));
    body.push_back(static_cast<uint8_t>((new_suite >> 8) & 0xff));
    body.insert(body.end(), new_ikpub.begin(), new_ikpub.end());
    push_u64_le(body, ts);
    return body;
}

RotationCert create_rotation_cert(const crypto::KeyPair&   old_identity,
                                  std::span<const uint8_t> new_ikpub,
                                  uint16_t                 new_suite,
                                  uint64_t                 ts)
{
    crypto::init();
    RotationCert cert;
    cert.old_fp = old_identity.fingerprint();
    // The new fingerprint is computed under the new suite (VERSIONING.en.md
    // §6.1): the new public key is imported and fingerprinted with new_suite.
    const crypto::KeyPair new_pub = crypto::KeyPair::public_from_raw(new_ikpub);
    cert.new_fp                   = new_pub.fingerprint(new_suite);
    cert.new_suite                = new_suite;
    cert.new_ikpub.assign(new_ikpub.begin(), new_ikpub.end());
    cert.ts      = ts != 0 ? ts : now_ms();
    cert.sig_old = old_identity.sign(cert.canonical_body());
    return cert;
}

bool verify_rotation_cert(const RotationCert& cert, const crypto::KeyPair& old_identity_pub)
{
    crypto::init();
    if (cert.ver != kRotVersion)
        return false;
    if (cert.old_fp.size() != 32)
        return false;
    if (cert.new_fp.size() != 32)
        return false;
    if (cert.new_ikpub.size() != 128)
        return false;
    if (cert.sig_old.size() != kSigSize)
        return false;
    // (1) The old key's signature over the canonical body must verify.
    const auto body = cert.canonical_body();
    if (!old_identity_pub.verify(body, cert.sig_old))
        return false;
    // (2) Self-consistency: new_fp must be the fingerprint of new_ikpub
    // under new_suite (VERSIONING.en.md §6.2).
    crypto::KeyPair new_pub;
    try
    {
        new_pub = crypto::KeyPair::public_from_raw(cert.new_ikpub);
    }
    catch (const crypto::CryptoError&)
    {
        return false;
    }
    return new_pub.fingerprint(cert.new_suite) == cert.new_fp;
}

std::vector<uint8_t> serialize_rotation_cert(const RotationCert& cert)
{
    const auto           body = cert.canonical_body();
    std::vector<uint8_t> out;
    out.reserve(body.size() + cert.sig_old.size());
    out.insert(out.end(), body.begin(), body.end());
    out.insert(out.end(), cert.sig_old.begin(), cert.sig_old.end());
    return out;
}

bool parse_rotation_cert(std::span<const uint8_t> data, RotationCert& out)
{
    constexpr size_t sz = kBodySize + kSigSize; // 331
    if (data.size() != sz)
        return false;
    if (data[0] != kRotVersion)
        return false;

    RotationCert cert;
    cert.ver = data[0];
    cert.old_fp.assign(data.begin() + 1, data.begin() + 1 + 32);
    cert.new_fp.assign(data.begin() + 33, data.begin() + 33 + 32);
    cert.new_suite = static_cast<uint16_t>(data[65]) | (static_cast<uint16_t>(data[66]) << 8);
    cert.new_ikpub.assign(data.begin() + 67, data.begin() + 67 + 128);
    cert.ts = read_u64_le(data.data() + 195);
    cert.sig_old.assign(data.begin() + kBodySize, data.end());
    out = std::move(cert);
    return true;
}

} // namespace p33r0x::identity