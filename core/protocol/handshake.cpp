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

#include "protocol/handshake.h"

#include "i18n.h"
#include "protocol/suite.h"

#include <string>
#include <string_view>

namespace p33r0x::protocol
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

void validate_init(const HandshakeInitMsg& m)
{
    if (m.ikpub.size() != kPublicKeySize || m.epkpub.size() != kPublicKeySize
        || m.nonce.size() != kNonceSize || m.sig.size() != kSigSize)
        throw ProtocolError(gettext("handshake: wrong hs_init field size"));
    if (m.suites.empty() || m.suites.size() > kMaxSuites)
        throw ProtocolError(gettext("handshake: empty or oversized suite list"));
}

// Append the suite list to a transcript/wire buffer: u8 count || u16 LE id
// each (VERSIONING.en.md §4).
void push_suites(std::vector<uint8_t>& v, const std::vector<uint16_t>& suites)
{
    v.push_back(static_cast<uint8_t>(suites.size()));
    for (const uint16_t id : suites)
    {
        v.push_back(static_cast<uint8_t>(id & 0xff));
        v.push_back(static_cast<uint8_t>((id >> 8) & 0xff));
    }
}

void validate_resp(const HandshakeRespMsg& m)
{
    if (m.ikpub.size() != kPublicKeySize || m.epkpub.size() != kPublicKeySize
        || m.nonce.size() != kNonceSize || m.sig.size() != kSigSize)
        throw ProtocolError(gettext("handshake: wrong hs_resp field size"));
}

// Domain info string of the session-key KDF, taken from the negotiated
// suite (VERSIONING.en.md §3). Points at a string literal (stable storage).
std::span<const uint8_t> session_key_info(SuiteId suite_id)
{
    const SuiteDescriptor* d = find_suite(suite_id);
    const char* info         = (d && d->session_key_info) ? d->session_key_info : kSessionKeyInfo;
    const std::string_view sv{ info };
    return { reinterpret_cast<const uint8_t*>(sv.data()), sv.size() };
}

// HandshakeType -> wire-format byte.
constexpr uint8_t hs_byte(HandshakeType t)
{ return static_cast<uint8_t>(t); }

// Peer public key import with unified errors: any handshake failure
// (invalid key, signature, fingerprint) is a ProtocolError.
crypto::KeyPair import_pub(std::span<const uint8_t> xy)
{
    try
    {
        return crypto::KeyPair::public_from_raw(xy);
    }
    catch (const crypto::CryptoError& e)
    {
        throw ProtocolError(i18n::format(gettext("handshake: invalid peer public key: {0}"), e.what()));
    }
}

// Derive session keys from the secret (x1||x2) and the transcript.
// okm (144 bytes): AB = okm[0:72), BA = okm[72:144).
//   AB: k_enc[0:32) k_mac[32:64) nonce_base[64:72)
//   BA: k_enc[72:104) k_mac[104:136) nonce_base[136:144)
// Initiator: send=AB, recv=BA. Responder: send=BA, recv=AB.
SessionKeys derive_keys(const std::vector<uint8_t>& x1,
                        const std::vector<uint8_t>& x2,
                        const std::vector<uint8_t>& transcript,
                        bool                        responder,
                        SuiteId                     suite_id)
{
    std::vector<uint8_t> secret;
    secret.reserve(x1.size() + x2.size());
    secret.insert(secret.end(), x1.begin(), x1.end());
    secret.insert(secret.end(), x2.begin(), x2.end());
    // Audit L7: the ECDH secret and the derived key material are wiped on
    // scope exit (exception paths included).
    const WipeOnExit<std::vector<uint8_t>> secret_wipe{ &secret };

    std::vector<uint8_t> okm = crypto::kdf(secret, transcript, session_key_info(suite_id), 144);
    const WipeOnExit<std::vector<uint8_t>> okm_wipe{ &okm };

    SessionKeys keys;
    const auto  send_off = responder ? 72 : 0; // BA or AB
    const auto  recv_off = responder ? 0 : 72; // AB or BA
    keys.k_enc.assign(okm.begin() + send_off, okm.begin() + send_off + 32);
    keys.k_mac.assign(okm.begin() + send_off + 32, okm.begin() + send_off + 64);
    keys.nonce_base.assign(okm.begin() + send_off + 64, okm.begin() + send_off + 72);
    keys.k_enc_r.assign(okm.begin() + recv_off, okm.begin() + recv_off + 32);
    keys.k_mac_r.assign(okm.begin() + recv_off + 32, okm.begin() + recv_off + 64);
    keys.nonce_base_r.assign(okm.begin() + recv_off + 64, okm.begin() + recv_off + 72);
    keys.suite = suite_id;
    return keys;
}

} // namespace

SessionKeys::~SessionKeys()
{
    // Audit L7: wipe the key material when the session (or any copy) dies.
    crypto::secure_zeroize(k_enc);
    crypto::secure_zeroize(k_mac);
    crypto::secure_zeroize(nonce_base);
    crypto::secure_zeroize(k_enc_r);
    crypto::secure_zeroize(k_mac_r);
    crypto::secure_zeroize(nonce_base_r);
}

std::vector<uint8_t> transcript_1(const HandshakeInitMsg& init)
{
    std::vector<uint8_t> t;
    t.reserve(1 + 1 + (kPublicKeySize * 2) + kNonceSize + 1 + (init.suites.size() * 2));
    t.push_back(hs_byte(HandshakeType::kHsInit));
    t.push_back(kProtocolVersion);
    t.insert(t.end(), init.ikpub.begin(), init.ikpub.end());
    t.insert(t.end(), init.epkpub.begin(), init.epkpub.end());
    t.insert(t.end(), init.nonce.begin(), init.nonce.end());
    push_suites(t, init.suites); // the suite list is covered by A's signature
    return t;
}

std::vector<uint8_t> transcript_2(const HandshakeInitMsg& init, const HandshakeRespMsg& resp)
{
    std::vector<uint8_t> t = transcript_1(init);
    t.insert(t.end(), init.sig.begin(), init.sig.end()); // sig_A binding
    t.push_back(hs_byte(HandshakeType::kHsResp));
    t.push_back(kProtocolVersion);
    t.insert(t.end(), resp.ikpub.begin(), resp.ikpub.end());
    t.insert(t.end(), resp.epkpub.begin(), resp.epkpub.end());
    t.insert(t.end(), resp.nonce.begin(), resp.nonce.end());
    // The responder's suite choice is covered by B's signature.
    t.push_back(static_cast<uint8_t>(resp.suite & 0xff));
    t.push_back(static_cast<uint8_t>((resp.suite >> 8) & 0xff));
    return t;
}

HandshakeInitMsg create_hs_init(const crypto::KeyPair&       identity,
                                const crypto::KeyPair&       ephemeral,
                                const std::vector<uint16_t>* suites)
{
    crypto::init();
    HandshakeInitMsg m;
    m.ikpub  = identity.pub_raw();
    m.epkpub = ephemeral.pub_raw();
    m.nonce  = crypto::random_bytes(kNonceSize);
    m.suites = suites ? *suites : supported_suites();
    m.sig    = identity.sign(transcript_1(m));
    return m;
}

SessionKeys responder_finish(const HandshakeInitMsg&     init,
                             const crypto::KeyPair&      identity,
                             const crypto::KeyPair&      ephemeral,
                             HandshakeRespMsg&           resp_out,
                             const std::vector<uint8_t>* expected_peer_fp)
{
    crypto::init();
    validate_init(init);
    const crypto::KeyPair a_ik  = import_pub(init.ikpub);
    const crypto::KeyPair a_epk = import_pub(init.epkpub);

    // Initiator authentication: A's signature over transcript_1.
    if (!a_ik.verify(transcript_1(init), init.sig))
        throw ProtocolError(gettext("handshake: initiator signature verification failed"));

    if (expected_peer_fp && init_peer_fingerprint(init) != *expected_peer_fp)
        throw ProtocolError(
                gettext("handshake: initiator fingerprint does not match the expected one"));

    // Suite negotiation: the first suite of A's list that B knows (B's
    // supported set = the registry). Fail-closed if there is no common suite
    // — no implicit fallback to a weaker suite (VERSIONING.en.md §4).
    SuiteId chosen = 0;
    for (const uint16_t id : init.suites)
    {
        if (find_suite(id))
        {
            chosen = id;
            break;
        }
    }
    if (chosen == 0)
        throw ProtocolError(gettext("handshake: no common crypto suite"));

    resp_out.ikpub  = identity.pub_raw();
    resp_out.epkpub = ephemeral.pub_raw();
    resp_out.nonce  = crypto::random_bytes(kNonceSize);
    resp_out.suite  = chosen;
    const auto t2   = transcript_2(init, resp_out);
    resp_out.sig    = identity.sign(t2);

    // X1 = ECDH(B.IKpriv, A.epkpub); X2 = ECDH(B.epkBpriv, A.IKpub)
    std::vector<uint8_t> x1 = identity.ecdh(a_epk);
    std::vector<uint8_t> x2 = ephemeral.ecdh(a_ik);
    // Audit L7: the ECDH secrets are wiped on scope exit (derive_keys copies
    // what it needs into the returned SessionKeys before that happens).
    const WipeOnExit<std::vector<uint8_t>> x1_wipe{ &x1 };
    const WipeOnExit<std::vector<uint8_t>> x2_wipe{ &x2 };
    return derive_keys(x1, x2, t2, /*responder=*/true, chosen);
}

SessionKeys initiator_finish(const HandshakeInitMsg&     init,
                             const HandshakeRespMsg&     resp,
                             const crypto::KeyPair&      identity,
                             const crypto::KeyPair&      ephemeral,
                             const std::vector<uint8_t>* expected_peer_fp)
{
    crypto::init();
    validate_init(init);
    validate_resp(resp);
    const crypto::KeyPair b_ik  = import_pub(resp.ikpub);
    const crypto::KeyPair b_epk = import_pub(resp.epkpub);

    // Responder authentication: B's signature over transcript_2.
    const auto t2 = transcript_2(init, resp);
    if (!b_ik.verify(t2, resp.sig))
        throw ProtocolError(gettext("handshake: responder signature verification failed"));

    // The responder's choice must be a suite A offered (init.suites is
    // covered by A's signature via transcript_1) and must be supported by A.
    // Fail-closed against a downgrade to a suite A did not list.
    if (!find_suite(resp.suite))
        throw ProtocolError(gettext("handshake: responder chose an unknown suite"));
    bool offered = false;
    for (const uint16_t id : init.suites)
        if (id == resp.suite)
        {
            offered = true;
            break;
        }
    if (!offered)
        throw ProtocolError(
                gettext("handshake: responder chose a suite the initiator did not offer"));

    // Fingerprint check against the expected one (MITM protection; see the
    // comment in the .h).
    if (expected_peer_fp && resp_peer_fingerprint(resp) != *expected_peer_fp)
        throw ProtocolError(gettext("handshake: peer fingerprint does not match the expected one"));

    // X1 = ECDH(A.epkApriv, B.IKpub); X2 = ECDH(A.IKpriv, B.epkBpub)
    std::vector<uint8_t> x1 = ephemeral.ecdh(b_ik);
    std::vector<uint8_t> x2 = identity.ecdh(b_epk);
    // Audit L7: the ECDH secrets are wiped on scope exit (derive_keys copies
    // what it needs into the returned SessionKeys before that happens).
    const WipeOnExit<std::vector<uint8_t>> x1_wipe{ &x1 };
    const WipeOnExit<std::vector<uint8_t>> x2_wipe{ &x2 };
    return derive_keys(x1, x2, t2, /*responder=*/false, resp.suite);
}

std::vector<uint8_t> init_peer_fingerprint(const HandshakeInitMsg& m)
{
    const crypto::KeyPair k = crypto::KeyPair::public_from_raw(m.ikpub);
    return k.fingerprint();
}

std::vector<uint8_t> resp_peer_fingerprint(const HandshakeRespMsg& m)
{
    const crypto::KeyPair k = crypto::KeyPair::public_from_raw(m.ikpub);
    return k.fingerprint();
}

std::vector<uint8_t> serialize_init(const HandshakeInitMsg& m)
{
    std::vector<uint8_t> t = transcript_1(m);
    t.insert(t.end(), m.sig.begin(), m.sig.end());
    return t;
}

bool parse_init(std::span<const uint8_t> data, HandshakeInitMsg& out)
{
    // type(1) ver(1) ikpub epkpub nonce(16) | u8 count | u16 LE id * count |
    // sig(128). The suite list has a variable length, so the exact size is
    // known only after the count byte.
    constexpr size_t kPre = 1 + 1 + (kPublicKeySize * 2) + kNonceSize;
    if (data.size() < kPre + 1)
        return false;
    if (data[0] != hs_byte(HandshakeType::kHsInit))
        return false;
    if (data[1] != kProtocolVersion)
        return false;
    const uint8_t count = data[kPre];
    if (count == 0 || count > kMaxSuites)
        return false;
    const size_t expected = kPre + 1 + (static_cast<size_t>(count) * 2) + kSigSize;
    if (data.size() != expected)
        return false;
    // The size is exact now, so every subspan/read below is in bounds.
    size_t     off  = 2;
    const auto take = [&data, &off](size_t n)
    {
        const auto s = data.subspan(off, n);
        off += n;
        return std::vector<uint8_t>(s.begin(), s.end());
    };
    out.ikpub  = take(kPublicKeySize);
    out.epkpub = take(kPublicKeySize);
    out.nonce  = take(kNonceSize);
    off++; // the count byte (already read above)
    out.suites.clear();
    out.suites.reserve(count);
    for (uint8_t i = 0; i < count; i++)
    {
        const uint16_t id =
                static_cast<uint16_t>(data[off]) | (static_cast<uint16_t>(data[off + 1]) << 8);
        off += 2;
        out.suites.push_back(id);
    }
    out.sig = take(kSigSize);
    return true;
}

std::vector<uint8_t> serialize_resp(const HandshakeRespMsg& m)
{
    std::vector<uint8_t> t;
    t.reserve(1 + 1 + (kPublicKeySize * 2) + kNonceSize + 2 + kSigSize);
    t.push_back(hs_byte(HandshakeType::kHsResp));
    t.push_back(kProtocolVersion);
    t.insert(t.end(), m.ikpub.begin(), m.ikpub.end());
    t.insert(t.end(), m.epkpub.begin(), m.epkpub.end());
    t.insert(t.end(), m.nonce.begin(), m.nonce.end());
    t.push_back(static_cast<uint8_t>(m.suite & 0xff));
    t.push_back(static_cast<uint8_t>((m.suite >> 8) & 0xff));
    t.insert(t.end(), m.sig.begin(), m.sig.end());
    return t;
}

bool parse_resp(std::span<const uint8_t> data, HandshakeRespMsg& out)
{
    constexpr size_t sz = 1 + 1 + (kPublicKeySize * 2) + kNonceSize + 2 + kSigSize;
    if (data.size() != sz)
        return false;
    if (data[0] != hs_byte(HandshakeType::kHsResp))
        return false;
    if (data[1] != kProtocolVersion)
        return false;
    size_t     off  = 2;
    const auto take = [&data, &off](size_t n)
    {
        const auto s = data.subspan(off, n);
        off += n;
        return std::vector<uint8_t>(s.begin(), s.end());
    };
    out.ikpub  = take(kPublicKeySize);
    out.epkpub = take(kPublicKeySize);
    out.nonce  = take(kNonceSize);
    out.suite  = static_cast<uint16_t>(data[off]) | (static_cast<uint16_t>(data[off + 1]) << 8);
    off += 2;
    out.sig = take(kSigSize);
    return true;
}

} // namespace p33r0x::protocol