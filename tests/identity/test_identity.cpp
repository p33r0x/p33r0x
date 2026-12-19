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

// Unit tests for core/identity: keystore, Identity, device certificates, contacts.
// GoogleTest. Run: ./test_identity [--bench | --gtest_filter=KeyStore.*]
#include "common/test_util.h"
#include "identity/contacts.h"
#include "identity/device_cert.h"
#include "identity/identity.h"
#include "identity/keystore.h"
#include "identity/rotation_cert.h"

#include <gtest/gtest.h>

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

using namespace p33r0x;
using namespace p33r0x::crypto;
using namespace p33r0x::identity;
using testutil::bytes;

namespace
{

// Temporary directory for files (created once, removed on exit).
struct TmpDir
{
    std::filesystem::path path;
    TmpDir()
    {
        path = std::filesystem::temp_directory_path()
               / ("p33r0x_idtest_"
                  + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        std::filesystem::create_directories(path);
    }
    ~TmpDir()
    {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

TmpDir& tmpdir()
{
    static TmpDir d;
    return d;
}

std::string tmppath(const std::string& name)
{ return (tmpdir().path / name).string(); }

// A small iteration count for test speed (the default is checked in --bench).
constexpr uint32_t kTestIters = 1000;

std::vector<uint8_t> read_file(const std::string& path)
{
    std::ifstream f(path, std::ios::binary);
    return { std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>() };
}

void write_file(const std::string& path, const std::vector<uint8_t>& data)
{
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
}

Contact make_contact(const std::string& name, const Identity& id)
{
    Contact c;
    c.name        = name;
    c.fingerprint = id.fingerprint;
    c.pub_raw     = id.key.pub_raw();
    return c;
}

// --- PBKDF2 ---

TEST(Pbkdf2, Properties)
{
    const auto salt = bytes("0123456789abcdef");
    const auto k1   = pbkdf2_streebog("password1", salt, 100, 64);
    ASSERT_EQ(k1.size(), 64u);
    EXPECT_EQ(pbkdf2_streebog("password1", salt, 100, 64), k1); // determinism
    EXPECT_NE(pbkdf2_streebog("password2", salt, 100, 64), k1); // different password
    EXPECT_NE(pbkdf2_streebog("password1", bytes("fedcba9876543210"), 100, 64), k1);
    EXPECT_NE(pbkdf2_streebog("password1", salt, 101, 64), k1); // different iterations
    EXPECT_EQ(pbkdf2_streebog("password1", salt, 100, 32).size(), 32u);
}

TEST(Pbkdf2, RejectsZeroIterations)
{ EXPECT_THROW(pbkdf2_streebog("password1", bytes("0123456789abcdef"), 0, 64), CryptoError); }

TEST(Pbkdf2, IndependentStructureCheck)
{
    // Independent check of the PBKDF2 structure (2 iterations, by hand):
    // U1 = HMAC(pw, salt||0x00000001); U2 = HMAC(pw, U1); T = U1^U2.
    const std::string pw    = "pw";
    const auto        s2    = bytes("saltsalt1234567"); // 16 bytes
    auto              block = s2;
    block.insert(block.end(), { 0x00, 0x00, 0x00, 0x01 });
    const auto           u1 = hmac_streebog512(bytes(pw), block);
    const auto           u2 = hmac_streebog512(bytes(pw), u1);
    std::vector<uint8_t> t(64);
    for (size_t i = 0; i < 64; i++)
        t[i] = static_cast<uint8_t>(u1[i] ^ u2[i]);
    EXPECT_EQ(pbkdf2_streebog(pw, s2, 2, 64), t);
}

TEST(RandomBytes, Properties)
{
    const auto r1 = crypto::random_bytes(32);
    const auto r2 = crypto::random_bytes(32);
    EXPECT_EQ(r1.size(), 32u);
    EXPECT_EQ(r2.size(), 32u);
    EXPECT_NE(r1, r2); // will practically never collide
    EXPECT_TRUE(crypto::random_bytes(0).empty());
}

// --- keystore ---

TEST(KeyStore, EncryptedRoundtrip)
{
    const auto        id   = Identity::create();
    const std::string path = tmppath("key_enc.bin");
    save_key_encrypted(path, id.key, "секретный пароль", kTestIters);

    const auto loaded = load_key(path, "секретный пароль");
    EXPECT_EQ(loaded.fingerprint(), id.fingerprint); // id.fingerprint is the field
}

TEST(KeyStore, NoPlaintextPemInFile)
{
    const auto        id   = Identity::create();
    const std::string path = tmppath("key_enc_np.bin");
    save_key_encrypted(path, id.key, "pw", kTestIters);
    const auto        raw = read_file(path);
    const std::string content(reinterpret_cast<const char*>(raw.data()), raw.size());
    EXPECT_EQ(content.find("PRIVATE KEY"), std::string::npos);
    EXPECT_GT(raw.size(), 51u + 32u); // header + sealed minimum
}

TEST(KeyStore, WrongPasswordThrows)
{
    const auto        id   = Identity::create();
    const std::string path = tmppath("key_enc_wp.bin");
    save_key_encrypted(path, id.key, "pw", kTestIters);
    EXPECT_THROW(load_key(path, "неверный пароль"), CryptoError);
}

TEST(KeyStore, MissingFileThrows)
{ EXPECT_THROW(load_key(tmppath("no_such_file.bin"), "x"), IdentityError); }

TEST(KeyStore, RejectsExcessiveIterations)
{
    // The iteration count is read from the (untrusted) container and checked
    // BEFORE the AEAD verification: a header patched above the cap must be
    // rejected outright — not hung for hours deriving a key from it (audit).
    const auto        id   = Identity::create();
    const std::string path = tmppath("key_enc_iters.bin");
    save_key_encrypted(path, id.key, "pw", kTestIters);
    auto raw = read_file(path);
    ASSERT_GT(raw.size(), 19u);
    // Patch the u64 LE count at magic(10) + kdf_id(1) to the old wrap value.
    const uint64_t huge = 0xFFFFFFFFull;
    for (int i = 0; i < 8; i++)
        raw[11 + i] = static_cast<uint8_t>((huge >> (8 * i)) & 0xff);
    write_file(path, raw);
    EXPECT_THROW(load_key(path, "pw"), IdentityError);
}

TEST(KeyStore, PlaintextPem)
{
    const auto        id    = Identity::create();
    const std::string ppath = tmppath("key_plain.pem");
    save_key_plaintext(ppath, id.key);
    const auto loaded = load_key(ppath, ""); // the password is ignored
    EXPECT_EQ(loaded.fingerprint(), id.fingerprint);
}

TEST(KeyStore, IsEncryptedContainerDetectsFormat)
{
    const auto id = Identity::create();

    const std::string enc = tmppath("detect_enc.bin");
    save_key_encrypted(enc, id.key, "pw", kTestIters);
    EXPECT_TRUE(is_encrypted_container(enc));

    const std::string plain = tmppath("detect_plain.pem");
    save_key_plaintext(plain, id.key);
    EXPECT_FALSE(is_encrypted_container(plain));

    EXPECT_FALSE(is_encrypted_container(tmppath("detect_missing.bin")));
}

TEST(KeyStore, GarbageThrows)
{
    const std::string gpath = tmppath("garbage.pem");
    write_file(gpath, bytes("это не ключ"));
    EXPECT_THROW(load_key(gpath, "x"), CryptoError);
}

TEST(KeyStore, PublicOnlyCannotSave)
{
    const auto id       = Identity::create();
    const auto pub_only = crypto::KeyPair::public_from_raw(id.key.pub_raw());
    EXPECT_THROW(save_key_encrypted(tmppath("pub.bin"), pub_only, "x", kTestIters), CryptoError);
}

TEST(KeyStore, ZeroIterationsRejected)
{
    const auto id = Identity::create();
    EXPECT_THROW(save_key_encrypted(tmppath("zero.bin"), id.key, "pw", 0), IdentityError);
}

// Helper: save a fresh container, tamper with file bytes, check the throw.
void expect_tamper_throws(const std::string& name, std::vector<uint8_t> (*tamper)(std::vector<uint8_t>))
{
    const auto        id   = Identity::create();
    const std::string path = tmppath(name);
    save_key_encrypted(path, id.key, "pw", kTestIters);
    auto data = read_file(path);
    data      = tamper(std::move(data));
    write_file(path, data);
    EXPECT_THROW(load_key(path, "pw"), CryptoError);
}

TEST(KeyStore, TamperCiphertextOrTag)
{
    expect_tamper_throws("kt_ct.bin",
                         [](std::vector<uint8_t> d)
                         {
                             d.back() ^= 0xff; // tampering in the ciphertext/tag
                             return d;
                         });
}

TEST(KeyStore, TamperHeaderIterations)
{
    expect_tamper_throws("kt_it.bin",
                         [](std::vector<uint8_t> d)
                         {
                             d[11] ^= 0x01; // iterations, LE byte 0 — the aad must catch it
                             return d;
                         });
}

TEST(KeyStore, TamperSalt)
{
    expect_tamper_throws("kt_salt.bin",
                         [](std::vector<uint8_t> d)
                         {
                             d[19] ^= 0x01;
                             return d;
                         });
}

TEST(KeyStore, TamperNonce)
{
    expect_tamper_throws("kt_nonce.bin",
                         [](std::vector<uint8_t> d)
                         {
                             d[35] ^= 0x01;
                             return d;
                         });
}

TEST(KeyStore, Truncated)
{
    expect_tamper_throws("kt_trunc.bin",
                         [](std::vector<uint8_t> d)
                         {
                             d.resize(d.size() - 10);
                             return d;
                         });
}

// --- Identity ---

TEST(Identity, CreateAndFromKey)
{
    const auto id = Identity::create();
    EXPECT_EQ(id.fingerprint.size(), 32u);
    EXPECT_EQ(id.fingerprint, id.key.fingerprint());
    EXPECT_FALSE(id.display.empty());
    // display parses back into the same fingerprint
    std::vector<uint8_t> out(32, 0);
    ASSERT_TRUE(crypto::parse_fingerprint(id.display, out));
    EXPECT_EQ(out, id.fingerprint);

    const auto id2 = Identity::from_key(crypto::KeyPair::generate());
    EXPECT_EQ(id2.fingerprint, id2.key.fingerprint());
    EXPECT_NE(id2.fingerprint, id.fingerprint);
}

TEST(Identity, Persistence)
{
    const auto        id   = Identity::create();
    const std::string path = tmppath("id.bin");
    save_identity(path, id, "pw", kTestIters);
    const auto loaded = load_identity(path, "pw");
    EXPECT_EQ(loaded.fingerprint, id.fingerprint);
    EXPECT_EQ(loaded.display, id.display);
    EXPECT_THROW(load_identity(path, "bad"), CryptoError);
}

// --- device certificates ---

TEST(DeviceCert, CreateAndVerify)
{
    const auto identity = crypto::KeyPair::generate();
    const auto device   = crypto::KeyPair::generate();

    const auto cert = create_device_cert(identity, device, 1234567890ULL);
    EXPECT_EQ(cert.device_pub.size(), 128u);
    EXPECT_EQ(cert.identity_fp.size(), 32u);
    EXPECT_EQ(cert.suite, crypto::kSuiteGost512V1);
    // The fingerprint is bound to the certificate's suite (VERSIONING §6.1).
    EXPECT_EQ(cert.identity_fp, identity.fingerprint(cert.suite));
    EXPECT_EQ(cert.sig.size(), 128u);
    EXPECT_EQ(cert.canonical_body().size(), 171u); // body version 2
    EXPECT_EQ(cert.issued_at, 1234567890ULL);
    EXPECT_TRUE(verify_device_cert(cert, identity));

    // issued_at=0 -> the current time
    const auto cert2 = create_device_cert(identity, device);
    EXPECT_GT(cert2.issued_at, 1600000000000ULL); // after year 2020
}

TEST(DeviceCert, TamperedFieldsRejected)
{
    const auto identity = crypto::KeyPair::generate();
    const auto device   = crypto::KeyPair::generate();
    const auto cert     = create_device_cert(identity, device, 1234567890ULL);

    auto bad = cert;
    bad.device_pub[0] ^= 1; // tampered device_pub
    EXPECT_FALSE(verify_device_cert(bad, identity));

    bad = cert;
    bad.issued_at += 1; // changes the body -> the signature does not verify
    EXPECT_FALSE(verify_device_cert(bad, identity));

    const auto other = crypto::KeyPair::generate();
    EXPECT_FALSE(verify_device_cert(cert, other)); // foreign identity
}

TEST(DeviceCert, SerializeRoundtrip)
{
    const auto identity = crypto::KeyPair::generate();
    const auto device   = crypto::KeyPair::generate();
    const auto cert     = create_device_cert(identity, device, 1234567890ULL);

    const auto ser = serialize_device_cert(cert);
    DeviceCert parsed;
    ASSERT_TRUE(parse_device_cert(ser, parsed));
    EXPECT_EQ(parsed.device_pub, cert.device_pub);
    EXPECT_EQ(parsed.identity_fp, cert.identity_fp);
    EXPECT_EQ(parsed.suite, cert.suite);
    EXPECT_EQ(parsed.issued_at, cert.issued_at);
    EXPECT_EQ(parsed.sig, cert.sig);
    EXPECT_TRUE(verify_device_cert(parsed, identity));
}

TEST(DeviceCert, GarbageRejected)
{
    DeviceCert parsed;
    EXPECT_FALSE(parse_device_cert({}, parsed));
    const std::vector<uint8_t> garbage(300, 0xab);
    EXPECT_FALSE(parse_device_cert(garbage, parsed));

    const auto identity = crypto::KeyPair::generate();
    const auto device   = crypto::KeyPair::generate();
    const auto cert     = create_device_cert(identity, device, 1234567890ULL);
    const auto ser      = serialize_device_cert(cert);
    EXPECT_FALSE(parse_device_cert(std::span<const uint8_t>(ser.data(), ser.size() - 1),
                                   parsed)); // truncation
    auto badver = ser;
    badver[0]   = 1; // wrong (old) version; the current body version is 2
    EXPECT_FALSE(parse_device_cert(badver, parsed));
}

// --- rotation certificates ---

TEST(RotationCert, CreateAndVerify)
{
    const auto old_id    = crypto::KeyPair::generate();
    const auto new_id    = crypto::KeyPair::generate();
    const auto new_suite = crypto::kSuiteGost512V1;

    const auto cert = create_rotation_cert(old_id, new_id.pub_raw(), new_suite, 1234567890ULL);
    EXPECT_EQ(cert.old_fp.size(), 32u);
    EXPECT_EQ(cert.new_fp.size(), 32u);
    EXPECT_EQ(cert.old_fp, old_id.fingerprint());
    // The new fingerprint is bound to new_suite (VERSIONING §6.1).
    EXPECT_EQ(cert.new_fp, new_id.fingerprint(new_suite));
    EXPECT_EQ(cert.new_suite, new_suite);
    EXPECT_EQ(cert.new_ikpub, new_id.pub_raw());
    EXPECT_EQ(cert.sig_old.size(), 128u);
    EXPECT_EQ(cert.canonical_body().size(), 203u);
    EXPECT_EQ(cert.ts, 1234567890ULL);
    EXPECT_TRUE(verify_rotation_cert(cert, old_id));

    // ts=0 -> the current time
    const auto cert2 = create_rotation_cert(old_id, new_id.pub_raw(), new_suite);
    EXPECT_GT(cert2.ts, 1600000000000ULL); // after year 2020
}

TEST(RotationCert, WrongOldKeyRejected)
{
    const auto old_id   = crypto::KeyPair::generate();
    const auto new_id   = crypto::KeyPair::generate();
    const auto cert     = create_rotation_cert(old_id, new_id.pub_raw(), crypto::kSuiteGost512V1);
    const auto stranger = crypto::KeyPair::generate();
    EXPECT_FALSE(verify_rotation_cert(cert, stranger)); // not signed by this key
    EXPECT_TRUE(verify_rotation_cert(cert, old_id));
}

TEST(RotationCert, TamperedFieldsRejected)
{
    const auto old_id = crypto::KeyPair::generate();
    const auto new_id = crypto::KeyPair::generate();
    const auto cert   = create_rotation_cert(old_id, new_id.pub_raw(), crypto::kSuiteGost512V1);

    auto bad = cert;
    bad.new_ikpub[0] ^= 1; // the signature covers new_ikpub -> no longer verifies
    EXPECT_FALSE(verify_rotation_cert(bad, old_id));

    bad = cert;
    bad.ts += 1;
    EXPECT_FALSE(verify_rotation_cert(bad, old_id));

    bad = cert;
    bad.new_fp[0] ^= 1; // inconsistent new_fp
    EXPECT_FALSE(verify_rotation_cert(bad, old_id));
}

TEST(RotationCert, NewFingerprintMismatchRejected)
{
    // A certificate correctly signed by the old key but with an inconsistent
    // new_fp (not the fingerprint of new_ikpub under new_suite) — rejected
    // by the self-consistency check (VERSIONING §6.2) despite the valid sig.
    const auto   old_id = crypto::KeyPair::generate();
    const auto   new_id = crypto::KeyPair::generate();
    RotationCert cert;
    cert.old_fp = old_id.fingerprint();
    cert.new_fp.assign(32, 0xaa); // wrong: not fingerprint(new_ikpub)
    cert.new_suite = crypto::kSuiteGost512V1;
    cert.new_ikpub = new_id.pub_raw();
    cert.ts        = 1234567890ULL;
    cert.sig_old   = old_id.sign(cert.canonical_body());
    ASSERT_TRUE(cert.new_fp != new_id.fingerprint(cert.new_suite)); // inconsistent
    EXPECT_FALSE(verify_rotation_cert(cert, old_id));
}

TEST(RotationCert, SerializeRoundtrip)
{
    const auto old_id = crypto::KeyPair::generate();
    const auto new_id = crypto::KeyPair::generate();
    const auto cert =
            create_rotation_cert(old_id, new_id.pub_raw(), crypto::kSuiteGost512V1, 1234567890ULL);

    const auto   ser = serialize_rotation_cert(cert);
    RotationCert parsed;
    ASSERT_TRUE(parse_rotation_cert(ser, parsed));
    EXPECT_EQ(parsed.ver, cert.ver);
    EXPECT_EQ(parsed.old_fp, cert.old_fp);
    EXPECT_EQ(parsed.new_fp, cert.new_fp);
    EXPECT_EQ(parsed.new_suite, cert.new_suite);
    EXPECT_EQ(parsed.new_ikpub, cert.new_ikpub);
    EXPECT_EQ(parsed.ts, cert.ts);
    EXPECT_EQ(parsed.sig_old, cert.sig_old);
    EXPECT_TRUE(verify_rotation_cert(parsed, old_id));

    // Garbage and truncation
    RotationCert bad;
    EXPECT_FALSE(parse_rotation_cert({}, bad));
    EXPECT_FALSE(parse_rotation_cert(std::vector<uint8_t>(331, 0xab), bad));
    EXPECT_FALSE(parse_rotation_cert(std::span<const uint8_t>(ser.data(), ser.size() - 1), bad));
}

// --- contacts ---

TEST(Contacts, Crud)
{
    ContactStore store;
    const auto   a = Identity::create();
    store.add(make_contact("alice", a));
    EXPECT_EQ(store.size(), 1u);

    // duplicate fingerprint — replaced in place
    store.add(make_contact("alice2", a));
    EXPECT_EQ(store.size(), 1u);
    const Contact* found = store.find(a.fingerprint);
    ASSERT_NE(found, nullptr);
    EXPECT_EQ(found->name, "alice2");

    EXPECT_TRUE(store.remove(a.fingerprint));
    EXPECT_EQ(store.size(), 0u);
    EXPECT_FALSE(store.remove(a.fingerprint));
}

TEST(Contacts, Lookup)
{
    ContactStore store;
    const auto   a = Identity::create();
    const auto   b = Identity::create();
    store.add(make_contact("alice", a));
    store.add(make_contact("bob-ярус", b));
    EXPECT_EQ(store.size(), 2u);

    const Contact* fa = store.find(a.fingerprint);
    ASSERT_NE(fa, nullptr);
    EXPECT_EQ(fa->name, "alice");
    const Contact* fb = store.find_by_name("bob-ярус");
    ASSERT_NE(fb, nullptr);
    EXPECT_EQ(fb->fingerprint, b.fingerprint);
    EXPECT_EQ(store.find(bytes("ff")), nullptr);
    EXPECT_EQ(store.find_by_name("нет-такого"), nullptr);
}

TEST(Contacts, ValidationRejectsBadData)
{
    ContactStore  store;
    const auto    a  = Identity::create();
    const Contact ca = make_contact("alice", a);

    Contact bad = ca;
    bad.name    = "has\ttab";
    EXPECT_THROW(store.add(bad), IdentityError);
    bad      = ca;
    bad.name = "";
    EXPECT_THROW(store.add(bad), IdentityError);
    bad = ca;
    bad.fingerprint.resize(31);
    EXPECT_THROW(store.add(bad), IdentityError);
    bad = ca;
    bad.pub_raw.resize(100);
    EXPECT_THROW(store.add(bad), IdentityError);
    EXPECT_EQ(store.size(), 0u); // nothing was added
}

TEST(Contacts, RejectsFingerprintPubMismatch)
{
    // Audit L2: the fingerprint must be derived from the public key — a
    // contact pairing one identity's fingerprint with another's key is a
    // key-substitution attempt and must be rejected.
    ContactStore store;
    const auto   a = Identity::create();
    const auto   b = Identity::create();
    Contact      mismatched;
    mismatched.name        = "alice";
    mismatched.fingerprint = b.fingerprint;   // b's fingerprint...
    mismatched.pub_raw     = a.key.pub_raw(); // ...with a's key
    EXPECT_THROW(store.add(mismatched), IdentityError);
    EXPECT_EQ(store.size(), 0u);

    // A consistent contact is accepted.
    EXPECT_NO_THROW(store.add(make_contact("bob", b)));
    EXPECT_EQ(store.size(), 1u);
}

TEST(Contacts, Persistence)
{
    ContactStore store;
    const auto   b = Identity::create();
    store.add(make_contact("bob-ярус", b));

    // save/load roundtrip (including a UTF-8 name)
    const std::string path = tmppath("contacts.txt");
    ASSERT_TRUE(store.save(path));
    ContactStore loaded;
    ASSERT_TRUE(loaded.load(path));
    EXPECT_EQ(loaded.size(), 1u);
    const Contact* fb = loaded.find(b.fingerprint);
    ASSERT_NE(fb, nullptr);
    EXPECT_EQ(fb->name, "bob-ярус");
    EXPECT_NE(loaded.find_by_name("bob-ярус"), nullptr);

    // a nonexistent file
    ContactStore fresh;
    EXPECT_FALSE(fresh.load(tmppath("no_contacts.txt")));

    // garbage
    const std::string badpath = tmppath("bad_contacts.txt");
    {
        std::ofstream f(badpath);
        f << "not a contact line\n";
    }
    ContactStore fresh2;
    EXPECT_THROW(fresh2.load(badpath), IdentityError);
}

TEST(Contacts, HexHelpers)
{
    const auto a     = Identity::create();
    const auto hexfp = fingerprint_to_hex(a.fingerprint);
    EXPECT_EQ(hexfp.size(), 64u);
    EXPECT_EQ(hex_to_fingerprint(hexfp), a.fingerprint);
    EXPECT_TRUE(hex_to_fingerprint("zz").empty());
    EXPECT_TRUE(hex_to_fingerprint(hexfp.substr(0, 63)).empty());
}

} // namespace

// The standard main signature (char**) — InitGoogleTest requires exactly it;
// the suppression on main(): misc-const-correctness asks for a const pointee,
// which would break InitGoogleTest(&argc, argv).
int main(int argc, char** argv)
{ // NOLINT(misc-const-correctness)
    if (argc > 1 && std::string(argv[1]) == "--bench")
    {
        // PBKDF2 benchmark: pick kDefaultKdfIterations (target ~100-300 ms).
        const auto salt = bytes("0123456789abcdef");
        for (const uint32_t iters : { 10000u, 50000u, 100000u, 200000u, 500000u })
        {
            const auto t0 = std::chrono::steady_clock::now();
            pbkdf2_streebog("benchmark password", salt, iters, 64);
            const auto t1 = std::chrono::steady_clock::now();
            const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
            std::printf("iters=%7u: %4lld ms\n", iters, static_cast<long long>(ms));
        }
        return 0;
    }
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}