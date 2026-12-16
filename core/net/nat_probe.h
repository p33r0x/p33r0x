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

/**
 * \if RUSSIAN
 * \file
 * \brief Зондирование типа NAT по наблюдаемым портам (PLAN §5.2, шаг A).
 *
 * С ОДНОГО локального сокета отправляются запросы addr-echo на ДВА конца
 * (например, два порта одного seed-VPS). Конусный NAT отображает внутренний
 * порт во один и тот же внешний порт для любых получателей; симметричный —
 * во разные. Одинаковый наблюдаемый порт -> Cone (hole punching имеет
 * смысл), разный -> Symmetric (punch обречён, планируем релей/onion).
 * Точная классификация full/restricted/port-restricted не нужна v1: достаточно
 * бинарного вердикта для стратегии.
 * \else
 * \file
 * \brief Probing the NAT type by observed ports (PLAN §5.2, step A).
 *
 * addr-echo requests are sent from ONE local socket to TWO endpoints (e.g.
 * two ports of one seed VPS). A cone NAT maps the internal port to the same
 * external port for any destination; a symmetric one maps it to different
 * ones. The same observed port -> Cone (hole punching makes sense),
 * different -> Symmetric (punching is hopeless, plan a relay/onion). The
 * exact full/restricted/port-restricted classification is not needed for v1:
 * the binary verdict suffices for the strategy.
 * \endif
 */
#ifndef P33R0X_CORE_NET_NAT_PROBE_H
#define P33R0X_CORE_NET_NAT_PROBE_H

#include "net/addr_echo.h"
#include "net/udp.h"

#include <cstdint>
#include <string>

namespace p33r0x::net
{

/**
 * \if RUSSIAN
 * \brief Вердикт зонда: маппинг конусный или симметричный.
 * \else
 * \brief The probe verdict: the mapping is cone-like or symmetric.
 * \endif
 */
enum class NatMapping : uint8_t
{
    /**
     * \if RUSSIAN
     * \brief Не определено: один из запросов не ответил либо ответ повреждён.
     * \else
     * \brief Undetermined: one of the queries got no answer or a malformed
     *        one.
     * \endif
     */
    Unknown,
    /**
     * \if RUSSIAN
     * \brief Конусоподобный: один внешний порт для обоих получателей
     *        (endpoint-independent mapping); punching имеет смысл.
     * \else
     * \brief Cone-like: one external port for both destinations
     *        (endpoint-independent mapping); punching makes sense.
     * \endif
     */
    Cone,
    /**
     * \if RUSSIAN
     * \brief Симметричный: разные внешние порты для разных получателей
     *        (endpoint-dependent mapping); прямой punch, скорее всего, не
     *        сработает.
     * \else
     * \brief Symmetric: different external ports for different destinations
     *        (endpoint-dependent mapping); a direct punch will most likely
     *        fail.
     * \endif
     */
    Symmetric
};

/**
 * \if RUSSIAN
 * \brief Классифицировать по двум наблюдениям с одного локального сокета:
 *        одинаковый наблюдаемый порт -> Cone, разный -> Symmetric. Любое
 *        нулевое наблюдение -> Unknown.
 * \else
 * \brief Classify from two observations taken from one local socket: the
 *        same observed port -> Cone, different -> Symmetric. Any zero
 *        observation -> Unknown.
 * \endif
 */
NatMapping classify_mapping(const ObservedAddr& a, const ObservedAddr& b);

/**
 * \if RUSSIAN
 * \brief Зонд через готовый сокет: запросить оба конца (до timeout_ms каждый)
 *        и классифицировать. Ошибка любого запроса или Unknown-наблюдение ->
 *        NatMapping::Unknown (метод не бросает: сетевые ошибки гасятся).
 * \else
 * \brief Probe through an existing socket: query both endpoints (up to
 *        timeout_ms each) and classify. An error of either query or an
 *        Unknown observation -> NatMapping::Unknown (the method does not
 *        throw: network errors are swallowed).
 * \endif
 */
NatMapping probe_nat_mapping(const UdpSocket&   sock,
                             const std::string& host1,
                             uint16_t           port1,
                             const std::string& host2,
                             uint16_t           port2,
                             uint32_t           timeout_ms);

/**
 * \if RUSSIAN
 * \brief То же, что probe_nat_mapping(sock, ...), но с собственным сокетом
 *        (привязка local_host:local_port; пусто/0 — эфемерный).
 * \else
 * \brief Same as probe_nat_mapping(sock, ...), but with its own socket
 *        (bound to local_host:local_port; empty/0 — ephemeral).
 * \endif
 */
NatMapping probe_nat_mapping(const std::string& local_host,
                             uint16_t           local_port,
                             const std::string& host1,
                             uint16_t           port1,
                             const std::string& host2,
                             uint16_t           port2,
                             uint32_t           timeout_ms);

} // namespace p33r0x::net

#endif // P33R0X_CORE_NET_NAT_PROBE_H