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
 * \brief Типы адресации DHT: Endpoint (где узел) и NodeContact (NodeId + Endpoint).
 *
 * Ядро DHT оперирует идентификаторами (NodeId), но для реальной сети нужно знать
 * и адреса узлов. Endpoint — «host:port» (v1: IPv4-литералы и localhost),
 * NodeContact — пара «идентичность + адрес»; именно контакты таблица
 * маршрутизации хранит и возвращает, а транспорт использует адрес для соединения.
 * \else
 * \file
 * \brief DHT addressing types: Endpoint (where a node is) and NodeContact
 *        (NodeId + Endpoint).
 *
 * The DHT core works with identifiers (NodeId), but a real network also needs
 * node addresses. Endpoint is "host:port" (v1: IPv4 literals and localhost);
 * NodeContact is the "identity + address" pair — the routing table stores and
 * returns contacts, and the transport uses the address to connect.
 * \endif
 */
#ifndef P33R0X_CORE_DHT_ENDPOINT_H
#define P33R0X_CORE_DHT_ENDPOINT_H

#include "dht/node_id.h"

#include <cstdint>
#include <string>

namespace p33r0x::dht
{

/**
 * \if RUSSIAN
 * \brief Сетевой адрес узла: хост + порт.
 *
 * v1: IPv4-литералы и "localhost"; IPv6/DNS — позже. Значение-тип.
 * \else
 * \brief A node's network address: host + port.
 *
 * v1: IPv4 literals and "localhost"; IPv6/DNS later. A value type.
 * \endif
 */
struct Endpoint
{
    /**
     * \if RUSSIAN
     * \brief Хост (IPv4-литерал или "localhost"); пусто — адрес неизвестен.
     * \else
     * \brief The host (an IPv4 literal or "localhost"); empty — address unknown.
     * \endif
     */
    std::string host;
    /**
     * \if RUSSIAN
     * \brief Порт TCP/UDP.
     * \else
     * \brief The TCP/UDP port.
     * \endif
     */
    uint16_t port = 0;

    /**
     * \if RUSSIAN
     * \brief Равенство адресов (хост и порт).
     * \else
     * \brief Address equality (host and port).
     * \endif
     */
    bool operator==(const Endpoint& other) const
    { return host == other.host && port == other.port; }

    /**
     * \if RUSSIAN
     * \brief Текстовое представление "host:port" — для логов/тестов.
     * \else
     * \brief The "host:port" text form — for logs/tests.
     * \endif
     */
    std::string to_string() const { return host + ":" + std::to_string(port); }
};

/**
 * \if RUSSIAN
 * \brief Контакт узла: идентификатор + адрес.
 *
 * Единичка маршрутизации/транспорта: «кто» (NodeId) и «где» (Endpoint).
 * \else
 * \brief A node contact: identifier + address.
 *
 * The unit of routing/transport: "who" (NodeId) and "where" (Endpoint).
 * \endif
 */
struct NodeContact
{
    /**
     * \if RUSSIAN
     * \brief Идентификатор узла.
     * \else
     * \brief The node identifier.
     * \endif
     */
    NodeId id;
    /**
     * \if RUSSIAN
     * \brief Сетевой адрес узла.
     * \else
     * \brief The node's network address.
     * \endif
     */
    Endpoint endpoint;

    /**
     * \if RUSSIAN
     * \brief Равенство контактов (идентичность и адрес).
     * \else
     * \brief Contact equality (identity and address).
     * \endif
     */
    bool operator==(const NodeContact& other) const
    { return id == other.id && endpoint == other.endpoint; }
};

} // namespace p33r0x::dht

#endif // P33R0X_CORE_DHT_ENDPOINT_H