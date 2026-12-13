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

// Common p33r0x unit-test helpers (GoogleTest).
#ifndef P33R0X_TESTS_COMMON_TEST_UTIL_H
#define P33R0X_TESTS_COMMON_TEST_UTIL_H

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace testutil
{

inline std::vector<uint8_t> bytes(std::string_view s)
{ return { s.begin(), s.end() }; }

inline std::string hex(std::span<const uint8_t> v)
{
    static constexpr std::string_view H = "0123456789abcdef";
    std::string                       s;
    s.reserve(v.size() * 2);
    for (const uint8_t b : v)
    {
        s.push_back(H[b >> 4]);
        s.push_back(H[b & 15]);
    }
    return s;
}

} // namespace testutil

// LSan (part of ASan) requires ptrace, which is usually restricted in
// containers/sandboxes — without these options the binary fails at startup
// with "LeakSanitizer has encountered a fatal error", which would also
// break gtest_discover_tests when building the ASAN variant. Leak detection
// can be enabled on the host: ASAN_OPTIONS=detect_leaks=1 ...
// (the environment variable takes precedence over __asan_default_options).
// Defined in the header: each test binary currently consists of a single TU;
// if a binary becomes multi-TU, move this to a separate .cpp.
#if defined(__SANITIZE_ADDRESS__)
extern "C" const char* __asan_default_options()
{ return "detect_leaks=0"; }
#endif

#endif // P33R0X_TESTS_COMMON_TEST_UTIL_H