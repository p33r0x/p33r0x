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

#include "identity/device_cert.h"

#include <chrono>

namespace p33r0x::identity
{
namespace
{

// Body version 2 (VERSIONING.en.md §5): ver(1) || suite_id(2) || device_pub
// || identity_fp || issued_at. The version bump demonstrates the §2 rule.
constexpr uint8_t kCertVersion = 2;
constexpr size_t  kBodySize    = 1 + 2 + 128 + 32 + 8; // 171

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

std::vector<uint8_t> DeviceCert::canonical_body() const
{
    std::vector<uint8_t> body;
    body.reserve(kBodySize);
    body.push_back(kCertVersion);
    body.push_back(static_cast<uint8_t>(suite & 0xff));
    body.push_back(static_cast<uint8_t>((suite >> 8) & 0xff));
    body.insert(body.end(), device_pub.begin(), device_pub.end());
    body.insert(body.end(), identity_fp.begin(), identity_fp.end());
    push_u64_le(body, issued_at);
    return body;
}

DeviceCert create_device_cert(const crypto::KeyPair& identity, const crypto::KeyPair& device, uint64_t issued_at)
{
    crypto::init();
    DeviceCert cert;
    cert.device_pub  = device.pub_raw();
    cert.suite       = crypto::kSuiteGost512V1;
    cert.identity_fp = identity.fingerprint(cert.suite);
    cert.issued_at   = issued_at != 0 ? issued_at : now_ms();
    const auto body  = cert.canonical_body();
    cert.sig         = identity.sign(body);
    return cert;
}

bool verify_device_cert(const DeviceCert& cert, const crypto::KeyPair& identity_pub)
{
    crypto::init();
    if (cert.device_pub.size() != 128)
        return false;
    if (cert.identity_fp.size() != 32)
        return false;
    if (cert.sig.size() != 128)
        return false;
    // The fingerprint in the certificate must match the fingerprint of the
    // verifying key under the certificate's suite (VERSIONING.en.md §5/§6.1).
    const auto fp = identity_pub.fingerprint(cert.suite);
    if (fp != cert.identity_fp)
        return false;
    const auto body = cert.canonical_body();
    return identity_pub.verify(body, cert.sig);
}

std::vector<uint8_t> serialize_device_cert(const DeviceCert& cert)
{
    const auto           body = cert.canonical_body();
    std::vector<uint8_t> out;
    out.reserve(body.size() + 2 + cert.sig.size());
    out.insert(out.end(), body.begin(), body.end());
    out.push_back(static_cast<uint8_t>(cert.sig.size() & 0xff));
    out.push_back(static_cast<uint8_t>((cert.sig.size() >> 8) & 0xff));
    out.insert(out.end(), cert.sig.begin(), cert.sig.end());
    return out;
}

bool parse_device_cert(std::span<const uint8_t> data, DeviceCert& out)
{
    if (data.size() < kBodySize + 2)
        return false;
    if (data[0] != kCertVersion)
        return false;
    const size_t sig_len =
            static_cast<size_t>(data[kBodySize]) | (static_cast<size_t>(data[kBodySize + 1]) << 8);
    if (sig_len == 0 || data.size() != kBodySize + 2 + sig_len)
        return false;

    // Body layout (kBodySize = 171): ver(1)@0, suite(2)@1, device_pub(128)@3,
    // identity_fp(32)@131, issued_at(8)@163.
    DeviceCert cert;
    cert.suite = static_cast<uint16_t>(data[1]) | (static_cast<uint16_t>(data[2]) << 8);
    cert.device_pub.assign(data.begin() + 3, data.begin() + 3 + 128);
    cert.identity_fp.assign(data.begin() + 131, data.begin() + 131 + 32);
    cert.issued_at = read_u64_le(data.data() + 163);
    cert.sig.assign(data.begin() + kBodySize + 2, data.end());
    out = std::move(cert);
    return true;
}

} // namespace p33r0x::identity