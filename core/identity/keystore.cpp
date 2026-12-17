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

#include "identity/keystore.h"

#include "i18n.h"

#include <array>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>

namespace p33r0x::identity
{
namespace
{

// RAII: wipe a secret buffer on scope exit, exception paths included
// (audit L7). A pointer member keeps the guard free of reference members.
template<typename T>
struct WipeOnExit
{
    T* v;
    ~WipeOnExit() { crypto::secure_zeroize(*v); }
};

constexpr std::string_view kMagic               = "P33R0XKEY\x01"; // 10 bytes
constexpr uint8_t          kKdfIdPbkdf2Streebog = 1;
constexpr size_t           kSaltSize            = 16;
constexpr size_t           kNonceSize           = 16;
constexpr size_t           kHeaderSize = kMagic.size() + 1 + 8 + kSaltSize + kNonceSize; // 51
constexpr size_t           kTagSize    = 32;

std::vector<uint8_t> read_file(const std::string& path)
{
    std::ifstream f(path, std::ios::binary);
    if (!f)
        throw IdentityError(i18n::format(gettext("keystore: cannot open file: {0}"), path));
    return { std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>() };
}

void write_file_private(const std::string& path, const std::vector<uint8_t>& data)
{
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f)
        throw IdentityError(i18n::format(gettext("keystore: cannot write file: {0}"), path));
    f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    f.close();
    if (!f)
        throw IdentityError(i18n::format(gettext("keystore: write error: {0}"), path));
    // The key file is owner-only (silently skipped on filesystems without
    // permission support).
    std::error_code ec;
    std::filesystem::permissions(path,
                                 std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
                                 std::filesystem::perm_options::replace,
                                 ec);
}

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

} // namespace

void save_key_encrypted(const std::string& path, const crypto::KeyPair& kp, std::string_view password, uint32_t iterations)
{
    crypto::init();
    if (iterations == 0)
        throw IdentityError(gettext("keystore: iterations must be > 0"));
    std::string pem = kp.to_priv_pem(); // throws if there is no private key
    // Audit L7: the plaintext PEM and the derived keys are wiped on scope
    // exit (exception paths included).
    const WipeOnExit<std::string> pem_wipe{ &pem };

    const auto salt  = crypto::random_bytes(kSaltSize);
    const auto nonce = crypto::random_bytes(kNonceSize);

    std::vector<uint8_t> header;
    header.reserve(kHeaderSize);
    header.insert(header.end(), kMagic.begin(), kMagic.end());
    header.push_back(kKdfIdPbkdf2Streebog);
    push_u64_le(header, iterations);
    header.insert(header.end(), salt.begin(), salt.end());
    header.insert(header.end(), nonce.begin(), nonce.end());

    std::vector<uint8_t> k = crypto::pbkdf2_streebog(password, salt, iterations, 64);
    const WipeOnExit<std::vector<uint8_t>> k_wipe{ &k };
    std::vector<uint8_t>                   kenc(k.begin(), k.begin() + 32);
    const WipeOnExit<std::vector<uint8_t>> kenc_wipe{ &kenc };
    std::vector<uint8_t>                   kmac(k.begin() + 32, k.end());
    const WipeOnExit<std::vector<uint8_t>> kmac_wipe{ &kmac };

    const std::span<const uint8_t> pem_span{ reinterpret_cast<const uint8_t*>(pem.data()), pem.size() };
    const auto sealed = crypto::aead_seal(kenc, kmac, nonce, header, pem_span);

    std::vector<uint8_t> file;
    file.reserve(header.size() + sealed.size());
    file.insert(file.end(), header.begin(), header.end());
    file.insert(file.end(), sealed.begin(), sealed.end());
    write_file_private(path, file);
}

void save_key_plaintext(const std::string& path, const crypto::KeyPair& kp)
{
    crypto::init();
    std::string pem = kp.to_priv_pem();
    // Audit L7: the plaintext PEM and its copy are wiped on scope exit.
    const WipeOnExit<std::string>          pem_wipe{ &pem };
    std::vector<uint8_t>                   data{ pem.begin(), pem.end() };
    const WipeOnExit<std::vector<uint8_t>> data_wipe{ &data };
    write_file_private(path, data);
}

crypto::KeyPair load_key(const std::string& path, std::string_view password)
{
    crypto::init();
    auto data = read_file(path);

    const bool encrypted = data.size() >= kMagic.size()
                           && std::memcmp(data.data(), kMagic.data(), kMagic.size()) == 0;

    if (!encrypted)
    {
        // plaintext PEM
        return crypto::KeyPair::from_priv_pem({ reinterpret_cast<const char*>(data.data()), data.size() });
    }

    if (data.size() < kHeaderSize + kTagSize)
        throw IdentityError(i18n::format(gettext("keystore: container too short: {0}"), path));
    if (data[kMagic.size()] != kKdfIdPbkdf2Streebog)
        throw IdentityError(i18n::format(gettext("keystore: unknown kdf_id in container: {0}"), path));

    const uint64_t iterations = read_u64_le(data.data() + kMagic.size() + 1);
    if (iterations == 0 || iterations > UINT32_MAX)
        throw IdentityError(i18n::format(gettext("keystore: invalid iteration count: {0}"), path));

    const uint8_t*       salt  = data.data() + kMagic.size() + 1 + 8;
    const uint8_t*       nonce = salt + kSaltSize;
    std::vector<uint8_t> header(data.begin(), data.begin() + kHeaderSize);
    std::vector<uint8_t> sealed(data.begin() + kHeaderSize, data.end());

    std::vector<uint8_t> k = crypto::pbkdf2_streebog(
            password, { salt, kSaltSize }, static_cast<uint32_t>(iterations), 64);
    const WipeOnExit<std::vector<uint8_t>> k_wipe{ &k };
    std::vector<uint8_t>                   kenc(k.begin(), k.begin() + 32);
    const WipeOnExit<std::vector<uint8_t>> kenc_wipe{ &kenc };
    std::vector<uint8_t>                   kmac(k.begin() + 32, k.end());
    const WipeOnExit<std::vector<uint8_t>> kmac_wipe{ &kmac };

    // Wrong password / corruption -> CryptoError from aead_open (tag mismatch).
    std::vector<uint8_t> pem = crypto::aead_open(kenc, kmac, { nonce, kNonceSize }, header, sealed);
    // Audit L7: the decrypted PEM is wiped after from_priv_pem copied it into
    // the EVP_PKEY (the return expression is evaluated before the guards die).
    const WipeOnExit<std::vector<uint8_t>> pem_wipe{ &pem };
    return crypto::KeyPair::from_priv_pem({ reinterpret_cast<const char*>(pem.data()), pem.size() });
}

bool is_encrypted_container(const std::string& path)
{
    std::ifstream f(path, std::ios::binary);
    if (!f)
        return false;
    std::array<char, 10> buf{};
    f.read(buf.data(), static_cast<std::streamsize>(buf.size()));
    return f.gcount() == static_cast<std::streamsize>(buf.size())
           && std::memcmp(buf.data(), kMagic.data(), kMagic.size()) == 0;
}

} // namespace p33r0x::identity