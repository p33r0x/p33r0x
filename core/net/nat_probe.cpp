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

#include "net/nat_probe.h"

#include "net/tcp.h" // NetError

namespace p33r0x::net
{

NatMapping classify_mapping(const ObservedAddr& a, const ObservedAddr& b)
{
    // A zero port means the observation never arrived.
    if (a.port == 0 || b.port == 0)
        return NatMapping::Unknown;
    return a.port == b.port ? NatMapping::Cone : NatMapping::Symmetric;
}

NatMapping probe_nat_mapping(const UdpSocket&   sock,
                             const std::string& host1,
                             uint16_t           port1,
                             const std::string& host2,
                             uint16_t           port2,
                             uint32_t           timeout_ms)
{
    ObservedAddr a{};
    ObservedAddr b{};
    try
    {
        if (!query_observed_addr_on(sock, host1, port1, timeout_ms, a))
            return NatMapping::Unknown; // no answer from the first endpoint
        if (!query_observed_addr_on(sock, host2, port2, timeout_ms, b))
            return NatMapping::Unknown; // no answer from the second endpoint
    }
    catch (const NetError&)
    {
        return NatMapping::Unknown; // a socket error: the verdict is undetermined
    }
    return classify_mapping(a, b);
}

NatMapping probe_nat_mapping(const std::string& local_host,
                             uint16_t           local_port,
                             const std::string& host1,
                             uint16_t           port1,
                             const std::string& host2,
                             uint16_t           port2,
                             uint32_t           timeout_ms)
{
    const UdpSocket sock = UdpSocket::bind(local_host, local_port);
    return probe_nat_mapping(sock, host1, port1, host2, port2, timeout_ms);
}

} // namespace p33r0x::net