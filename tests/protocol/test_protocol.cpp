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

// Unit tests for core/protocol: handshake, session (envelopes), replay, TTL.
// Run: ./test_protocol [--gtest_filter=Session.*]
#include "common/test_util.h"
#include "protocol/handshake.h"
#include "protocol/session.h"
#include "protocol/suite.h"

#include <gtest/gtest.h>

#include <string>
#include <vector>

using namespace p33r0x;
using namespace p33r0x::crypto;
using namespace p33r0x::protocol;
using testutil::bytes;
using enum p33r0x::protocol::MessageType; // kMsgText etc. without qualification

namespace
{

struct HandshakeResult
{
    crypto::KeyPair  id_a, id_b, epk_a, epk_b;
    HandshakeInitMsg init;
    HandshakeRespMsg resp;
    SessionKeys      keys_a, keys_b;
};

HandshakeResult do_handshake()
{
    HandshakeResult r;
    r.id_a   = crypto::KeyPair::generate();
    r.id_b   = crypto::KeyPair::generate();
    r.epk_a  = crypto::KeyPair::generate();
    r.epk_b  = crypto::KeyPair::generate();
    r.init   = create_hs_init(r.id_a, r.epk_a);
    r.keys_b = responder_finish(r.init, r.id_b, r.epk_b, r.resp);
    r.keys_a = initiator_finish(r.init, r.resp, r.id_a, r.epk_a);
    return r;
}

Session make_sess_a(const HandshakeResult& r)
{ return Session(r.keys_a, r.id_a.fingerprint(), r.id_b.fingerprint()); }
Session make_sess_b(const HandshakeResult& r)
{ return Session(r.keys_b, r.id_b.fingerprint(), r.id_a.fingerprint()); }

} // namespace

TEST(Handshake, KeyAgreement)
{
    const auto r = do_handshake();
    // Initiator: send=AB, recv=BA. Responder: send=BA, recv=AB.
    EXPECT_EQ(r.keys_a.k_enc, r.keys_b.k_enc_r);
    EXPECT_EQ(r.keys_a.k_mac, r.keys_b.k_mac_r);
    EXPECT_EQ(r.keys_a.nonce_base, r.keys_b.nonce_base_r);
    EXPECT_EQ(r.keys_a.k_enc_r, r.keys_b.k_enc);
    EXPECT_EQ(r.keys_a.k_mac_r, r.keys_b.k_mac);
    EXPECT_EQ(r.keys_a.nonce_base_r, r.keys_b.nonce_base);
    // The direction keys differ.
    EXPECT_NE(r.keys_a.k_enc, r.keys_a.k_enc_r);
}

TEST(Handshake, PeerFingerprints)
{
    const auto r = do_handshake();
    EXPECT_EQ(init_peer_fingerprint(r.init), r.id_a.fingerprint());
    EXPECT_EQ(resp_peer_fingerprint(r.resp), r.id_b.fingerprint());
}

TEST(Handshake, TamperedInitRejected)
{
    const auto r    = do_handshake();
    auto       init = r.init; // copy for tampering (r stays const)
    init.epkpub[0] ^= 1;      // tamper with A's ephemeral key
    HandshakeRespMsg resp;
    EXPECT_THROW(responder_finish(init, r.id_b, r.epk_b, resp), ProtocolError);
}

TEST(Handshake, TamperedRespSigRejected)
{
    const auto r    = do_handshake();
    auto       resp = r.resp; // copy for tampering
    resp.sig[0] ^= 1;
    EXPECT_THROW(initiator_finish(r.init, resp, r.id_a, r.epk_a), ProtocolError);
}

TEST(Handshake, MitmRejectedByExpectedFingerprint)
{
    // MITM with a foreign identity: its signature is cryptographically valid
    // for ITS OWN key, so without the fingerprint check the handshake would pass.
    const auto            r    = do_handshake();
    const crypto::KeyPair mitm = crypto::KeyPair::generate();
    HandshakeRespMsg      mitm_resp;
    responder_finish(r.init, mitm, r.epk_b, mitm_resp);
    EXPECT_NE(resp_peer_fingerprint(mitm_resp), r.id_b.fingerprint());
    EXPECT_EQ(resp_peer_fingerprint(mitm_resp), mitm.fingerprint());
    // Without an expected fingerprint the signature is formally valid:
    EXPECT_NO_THROW(initiator_finish(r.init, mitm_resp, r.id_a, r.epk_a));
    // With B's expected fingerprint — rejected (MITM protection):
    const auto b_fp = r.id_b.fingerprint();
    EXPECT_THROW(initiator_finish(r.init, mitm_resp, r.id_a, r.epk_a, &b_fp), ProtocolError);
}

TEST(Handshake, ResponderChecksInitFingerprint)
{
    const auto r = do_handshake();
    // A responder expecting a foreign node's fingerprint rejects the init:
    const crypto::KeyPair stranger = crypto::KeyPair::generate();
    HandshakeRespMsg      resp;
    const auto            stranger_fp = stranger.fingerprint();
    EXPECT_THROW(responder_finish(r.init, r.id_b, r.epk_b, resp, &stranger_fp), ProtocolError);
    // With A's fingerprint — it passes:
    const auto a_fp = r.id_a.fingerprint();
    EXPECT_NO_THROW(responder_finish(r.init, r.id_b, r.epk_b, resp, &a_fp));
}

TEST(Handshake, SerializeRoundtrip)
{
    const auto       r = do_handshake();
    HandshakeInitMsg init2;
    ASSERT_TRUE(parse_init(serialize_init(r.init), init2));
    EXPECT_EQ(init2.ikpub, r.init.ikpub);
    EXPECT_EQ(init2.epkpub, r.init.epkpub);
    EXPECT_EQ(init2.nonce, r.init.nonce);
    EXPECT_EQ(init2.sig, r.init.sig);
    EXPECT_EQ(init2.suites, r.init.suites);

    HandshakeRespMsg resp2;
    ASSERT_TRUE(parse_resp(serialize_resp(r.resp), resp2));
    EXPECT_EQ(resp2.ikpub, r.resp.ikpub);
    EXPECT_EQ(resp2.sig, r.resp.sig);
    EXPECT_EQ(resp2.suite, r.resp.suite);

    // The keys from the parsed messages are the same.
    const auto keys = initiator_finish(init2, resp2, r.id_a, r.epk_a);
    EXPECT_EQ(keys.k_enc, r.keys_a.k_enc);
}

// --- crypto suites (VERSIONING.md §3/§4) ---

TEST(Suite, InitCarriesSupportedSuites)
{
    const auto r = do_handshake();
    EXPECT_EQ(r.init.suites, supported_suites());
    EXPECT_EQ(r.resp.suite, protocol::kSuiteGost512V1);
}

TEST(Suite, NegotiatedSuiteRecorded)
{
    const auto r = do_handshake();
    EXPECT_EQ(r.keys_a.suite, protocol::kSuiteGost512V1);
    EXPECT_EQ(r.keys_b.suite, protocol::kSuiteGost512V1);
    EXPECT_EQ(make_sess_a(r).suite_id(), protocol::kSuiteGost512V1);
    EXPECT_EQ(make_sess_b(r).suite_id(), protocol::kSuiteGost512V1);
}

TEST(Suite, NoCommonSuiteRejected)
{
    // A offers only a suite this build does not know (the PQ-only range is
    // reserved, not implemented) — fail-closed, no implicit fallback.
    const auto                  id_a    = crypto::KeyPair::generate();
    const auto                  epk_a   = crypto::KeyPair::generate();
    const auto                  id_b    = crypto::KeyPair::generate();
    const auto                  epk_b   = crypto::KeyPair::generate();
    const std::vector<uint16_t> foreign = { 0x0200 };
    const auto                  init    = create_hs_init(id_a, epk_a, &foreign);
    HandshakeRespMsg            resp;
    EXPECT_THROW(responder_finish(init, id_b, epk_b, resp), ProtocolError);
}

TEST(Suite, TamperedSuitesListRejected)
{
    // Tampering with the suite list after signing changes transcript_1, so
    // A's signature no longer verifies (the list cannot be swapped in path).
    const auto r    = do_handshake();
    auto       init = r.init;
    init.suites[0] ^= 0x0100;
    HandshakeRespMsg resp;
    EXPECT_THROW(responder_finish(init, r.id_b, r.epk_b, resp), ProtocolError);
}

TEST(Suite, TamperedChosenSuiteRejected)
{
    // Tampering with the responder's choice: B's signature covers
    // transcript_2 (including the suite), so it no longer verifies.
    const auto r    = do_handshake();
    auto       resp = r.resp;
    resp.suite ^= 0x0100;
    EXPECT_THROW(initiator_finish(r.init, resp, r.id_a, r.epk_a), ProtocolError);
}

TEST(Suite, EmptySuiteListRejected)
{
    const auto                  id_a  = crypto::KeyPair::generate();
    const auto                  epk_a = crypto::KeyPair::generate();
    const auto                  id_b  = crypto::KeyPair::generate();
    const auto                  epk_b = crypto::KeyPair::generate();
    const std::vector<uint16_t> empty;
    const auto                  init = create_hs_init(id_a, epk_a, &empty);
    HandshakeRespMsg            resp;
    EXPECT_THROW(responder_finish(init, id_b, epk_b, resp), ProtocolError);
}

TEST(Handshake, ParseGarbageRejected)
{
    HandshakeInitMsg m;
    EXPECT_FALSE(parse_init({}, m));
    EXPECT_FALSE(parse_init(std::vector<uint8_t>(10, 0), m));
    HandshakeRespMsg rm;
    EXPECT_FALSE(parse_resp(std::vector<uint8_t>(10, 0), rm));
}

TEST(Session, TextRoundtrip)
{
    const auto r  = do_handshake();
    Session    sa = make_sess_a(r);
    Session    sb = make_sess_b(r);

    const auto  msg    = bytes("привет, боб!");
    const auto  wire   = sa.seal(kMsgText, 0, msg);
    MessageType type   = kMsgText;
    const auto  opened = sb.open(wire, type);
    EXPECT_EQ(opened, msg);
    EXPECT_EQ(type, kMsgText);
}

TEST(Session, Bidirectional)
{
    const auto r  = do_handshake();
    Session    sa = make_sess_a(r);
    Session    sb = make_sess_b(r);

    MessageType type = kMsgText;
    const auto  m1   = bytes("a->b 1");
    EXPECT_EQ(sb.open(sa.seal(kMsgText, 0, m1), type), m1);
    const auto m2 = bytes("b->a 1");
    EXPECT_EQ(sa.open(sb.seal(kMsgText, 0, m2), type), m2);
    const auto m3 = bytes("a->b 2");
    EXPECT_EQ(sb.open(sa.seal(kMsgText, 0, m3), type), m3);
}

TEST(Session, ReplayRejected)
{
    const auto r  = do_handshake();
    Session    sa = make_sess_a(r);
    Session    sb = make_sess_b(r);

    const auto  wire = sa.seal(kMsgText, 0, bytes("once"));
    MessageType type = kMsgText;
    EXPECT_EQ(sb.open(wire, type), bytes("once"));
    EXPECT_THROW(sb.open(wire, type), ProtocolError); // replay
}

TEST(Session, TamperRejected)
{
    const auto r  = do_handshake();
    Session    sa = make_sess_a(r);
    Session    sb = make_sess_b(r);

    auto wire = sa.seal(kMsgText, 0, bytes("secret"));
    wire.back() ^= 1; // tampering in the tag/ciphertext
    MessageType type = kMsgText;
    EXPECT_THROW(sb.open(wire, type), ProtocolError);
}

TEST(Session, WrongRecipientRejected)
{
    const auto r    = do_handshake();
    Session    sa   = make_sess_a(r);
    const auto wire = sa.seal(kMsgText, 0, bytes("for b only"));

    // A third party C (with valid but foreign keys) tries to open
    // an envelope for B — rejected by recipient_fp.
    const crypto::KeyPair id_c = crypto::KeyPair::generate();
    SessionKeys           dummy;
    dummy.k_enc.assign(32, 0xaa);
    dummy.k_mac.assign(32, 0xbb);
    dummy.nonce_base.assign(8, 0xcc);
    dummy.k_enc_r.assign(32, 0xdd);
    dummy.k_mac_r.assign(32, 0xee);
    dummy.nonce_base_r.assign(8, 0xff);
    Session     sc(dummy, id_c.fingerprint(), r.id_b.fingerprint());
    MessageType type = kMsgText;
    EXPECT_THROW(sc.open(wire, type), ProtocolError);
}

TEST(Session, ExpiredTtlRejected)
{
    const auto r  = do_handshake();
    Session    sa = make_sess_a(r);
    Session    sb = make_sess_b(r);

    const auto  wire = sa.seal(kMsgText, now_ms() - 1000, bytes("old"));
    MessageType type = kMsgText;
    EXPECT_THROW(sb.open(wire, type), ProtocolError);
}

TEST(Session, FutureTtlAccepted)
{
    const auto r  = do_handshake();
    Session    sa = make_sess_a(r);
    Session    sb = make_sess_b(r);

    const auto  wire = sa.seal(kMsgText, now_ms() + 60000, bytes("fresh"));
    MessageType type = kMsgText;
    EXPECT_EQ(sb.open(wire, type), bytes("fresh"));
}

TEST(Session, EmptyBody)
{
    const auto r  = do_handshake();
    Session    sa = make_sess_a(r);
    Session    sb = make_sess_b(r);

    const auto  wire = sa.seal(kMsgReceipt, 0, {});
    MessageType type = kMsgText;
    EXPECT_TRUE(sb.open(wire, type).empty());
    EXPECT_EQ(type, kMsgReceipt);
}

TEST(Session, SeqMonotonic)
{
    const auto r  = do_handshake();
    Session    sa = make_sess_a(r);
    Session    sb = make_sess_b(r);

    MessageType type = kMsgText;
    EXPECT_EQ(sa.seq_send(), 0u); // nothing sent yet
    sa.seal(kMsgText, 0, bytes("1"));
    sa.seal(kMsgText, 0, bytes("2"));
    EXPECT_EQ(sa.seq_send(), 2u);
    const auto w3 = sa.seal(kMsgText, 0, bytes("3"));
    EXPECT_EQ(sb.open(w3, type), bytes("3"));
}