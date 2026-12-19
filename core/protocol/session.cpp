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

#include "protocol/session.h"

#include "i18n.h"

#include <string>
#include <utility>

namespace p33r0x::protocol
{
namespace
{

// Whether a message-type byte belongs to MessageType: protection against
// invalid/foreign types on the wire and casts to out-of-range enum values.
// When adding a new MessageType — add a case here.
bool known_message_type(uint8_t b)
{
    switch (b)
    {
        case static_cast<uint8_t>(MessageType::kMsgText):
        case static_cast<uint8_t>(MessageType::kMsgFileManifest):
        case static_cast<uint8_t>(MessageType::kMsgFileChunk):
        case static_cast<uint8_t>(MessageType::kMsgReceipt): return true;
        default: return false;
    }
}

} // namespace

void Session::validate_keys(const SessionKeys& k)
{
    if (k.k_enc.size() != 32 || k.k_mac.size() != 32 || k.nonce_base.size() != kNonceBaseSize
        || k.k_enc_r.size() != 32 || k.k_mac_r.size() != 32 || k.nonce_base_r.size() != kNonceBaseSize)
        throw ProtocolError(gettext("session: wrong key sizes"));
}

// The keys parameter is a const reference: SessionKeys has a user-declared
// destructor (audit L7 zeroization), so its implicit move constructor is
// suppressed and a by-value parameter would copy twice anyway.
Session::Session(const SessionKeys& keys, std::vector<uint8_t> my_fp, std::vector<uint8_t> peer_fp) :
    keys_(keys), my_fp_(std::move(my_fp)), peer_fp_(std::move(peer_fp))
{
    crypto::init();
    validate_keys(keys_);
    if (my_fp_.size() != kFingerprintSize || peer_fp_.size() != kFingerprintSize)
        throw ProtocolError(gettext("session: fingerprint must be 32 bytes"));
}

std::vector<uint8_t> Session::seal(MessageType type, uint64_t ttl_deadline, std::span<const uint8_t> body)
{
    const uint64_t seq    = seq_send_++;
    const auto     msg_id = crypto::random_bytes(kMsgIdSize);

    // Plaintext part (AAD).
    std::vector<uint8_t> aad;
    aad.reserve(kEnvelopePlainSize);
    aad.push_back(kProtocolVersion);
    aad.push_back(static_cast<uint8_t>(type));
    detail::push_u64_le(aad, ttl_deadline);
    aad.insert(aad.end(), my_fp_.begin(), my_fp_.end());
    aad.insert(aad.end(), peer_fp_.begin(), peer_fp_.end());
    aad.insert(aad.end(), msg_id.begin(), msg_id.end());
    detail::push_u64_le(aad, seq);

    // nonce = nonce_base || seq.
    std::vector<uint8_t> nonce;
    nonce.reserve(kNonceSize);
    nonce.insert(nonce.end(), keys_.nonce_base.begin(), keys_.nonce_base.end());
    detail::push_u64_le(nonce, seq);

    // payload = ratchet_epoch(4 LE, v1=0) || body.
    std::vector<uint8_t> payload;
    payload.reserve(4 + body.size());
    detail::push_u32_le(payload, 0);
    payload.insert(payload.end(), body.begin(), body.end());

    auto sealed = crypto::aead_seal(keys_.k_enc, keys_.k_mac, nonce, aad, payload);

    // wire = aad || ct_len || sealed.
    std::vector<uint8_t> wire;
    wire.reserve(aad.size() + 4 + sealed.size());
    wire.insert(wire.end(), aad.begin(), aad.end());
    detail::push_u32_le(wire, static_cast<uint32_t>(sealed.size() - kTagSize));
    wire.insert(wire.end(), sealed.begin(), sealed.end());
    return wire;
}

std::vector<uint8_t> Session::open(std::span<const uint8_t> wire, MessageType& type_out)
{
    if (wire.size() < kEnvelopePlainSize + 4 + kTagSize)
        throw ProtocolError(gettext("session: envelope too short"));

    const uint8_t* p         = wire.data();
    size_t         off       = 0;
    const uint8_t  version   = p[off++];
    const uint8_t  type_byte = p[off++];
    if (version != kProtocolVersion)
        throw ProtocolError(gettext("session: wrong version"));
    if (!known_message_type(type_byte))
        throw ProtocolError(gettext("session: unknown message type"));
    const uint64_t ttl = detail::read_u64_le(p + off);
    off += 8;
    const std::vector<uint8_t> sender_fp(p + off, p + off + kFingerprintSize);
    off += kFingerprintSize;
    const std::vector<uint8_t> recipient_fp(p + off, p + off + kFingerprintSize);
    off += kFingerprintSize;
    off += kMsgIdSize; // msg_id is part of the AAD, not needed for open
    const uint64_t seq = detail::read_u64_le(p + off);
    off += 8;

    if (recipient_fp != my_fp_)
        throw ProtocolError(gettext("session: message is not for me"));
    if (sender_fp != peer_fp_)
        throw ProtocolError(gettext("session: unexpected sender"));
    if (seq <= seq_recv_max_)
        throw ProtocolError(gettext("session: replay (old seq)"));
    if (ttl != 0 && now_ms() > ttl)
        throw ProtocolError(gettext("session: message expired (TTL)"));

    const uint32_t ct_len = detail::read_u32_le(p + off);
    off += 4;
    // Width-independent bound check (audit): `ct_len > wire.size() - off -
    // kTagSize` avoids the 32-bit wrap of `off + ct_len + kTagSize`. The
    // minimum-size check above guarantees wire.size() >= off + kTagSize here,
    // so the subtraction cannot underflow.
    if (ct_len > wire.size() - off - kTagSize)
        throw ProtocolError(gettext("session: truncated sealed data"));
    const std::vector<uint8_t> sealed(p + off, p + off + ct_len + kTagSize);

    // AAD = the first kEnvelopePlainSize bytes of the wire data.
    const std::vector<uint8_t> aad(wire.begin(), wire.begin() + kEnvelopePlainSize);

    std::vector<uint8_t> nonce;
    nonce.reserve(kNonceSize);
    nonce.insert(nonce.end(), keys_.nonce_base_r.begin(), keys_.nonce_base_r.end());
    detail::push_u64_le(nonce, seq);

    std::vector<uint8_t> payload;
    try
    {
        payload = crypto::aead_open(keys_.k_enc_r, keys_.k_mac_r, nonce, aad, sealed);
    }
    catch (const crypto::CryptoError& e)
    {
        throw ProtocolError(i18n::format(gettext("session: AEAD verification failed: {0}"), e.what()));
    }
    if (payload.size() < 4)
        throw ProtocolError(gettext("session: payload too short"));
    const uint32_t epoch = detail::read_u32_le(payload.data());
    if (epoch != 0)
        throw ProtocolError(gettext("session: unsupported ratchet epoch"));

    seq_recv_max_ = seq;
    type_out      = static_cast<MessageType>(type_byte);
    return std::vector<uint8_t>(payload.begin() + 4, payload.end());
}

} // namespace p33r0x::protocol