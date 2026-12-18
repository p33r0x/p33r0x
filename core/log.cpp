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

#include "log.h"

#include <mutex>
#include <utility>

namespace p33r0x::log
{

namespace
{

// The facade state: a process-wide threshold and handler. The mutex guards
// both; the handler is copied out and called outside the lock (its I/O must
// not serialize the logging threads). A mutable global is inherent to the
// facade pattern.
// NOLINTBEGIN(cppcoreguidelines-avoid-non-const-global-variables)
std::mutex g_mutex;
Level      g_level = Level::Info;
Handler    g_handler;
// NOLINTEND(cppcoreguidelines-avoid-non-const-global-variables)

} // namespace

void set_level(Level l)
{
    const std::lock_guard<std::mutex> lock(g_mutex);
    g_level = l;
}

Level level()
{
    const std::lock_guard<std::mutex> lock(g_mutex);
    return g_level;
}

bool enabled(Level l)
{
    const std::lock_guard<std::mutex> lock(g_mutex);
    // Off is the "drop everything" threshold: nothing passes it.
    return g_handler && g_level != Level::Off && l >= g_level;
}

void set_handler(Handler h)
{
    const std::lock_guard<std::mutex> lock(g_mutex);
    g_handler = std::move(h);
}

void write(Level l, const std::string& msg)
{
    Handler handler;
    {
        const std::lock_guard<std::mutex> lock(g_mutex);
        if (!g_handler || g_level == Level::Off || l < g_level)
            return;
        handler = g_handler;
    }
    handler(l, msg);
}

} // namespace p33r0x::log