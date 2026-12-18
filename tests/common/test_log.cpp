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

// Logging facade tests: silent by default, handler capture, level filtering.

#include "log.h"
// test_util.h provides __asan_default_options (detect_leaks=0) so the ASAN
// build's discovery does not abort under ptrace-restricted sandboxes.
#include "common/test_util.h"

#include <gtest/gtest.h>

#include <string>
#include <utility>
#include <vector>

namespace
{

using p33r0x::log::Level;

// The facade state is process-wide: save the level and restore it (with an
// empty handler) after each test so the other tests are unaffected.
class TestLog : public ::testing::Test
{
protected:
    void SetUp() override { saved_level_ = p33r0x::log::level(); }

    void TearDown() override
    {
        p33r0x::log::set_handler(nullptr);
        p33r0x::log::set_level(saved_level_);
    }

    Level saved_level_ = Level::Info;
};

TEST_F(TestLog, SilentByDefault)
{
    // No handler installed: nothing passes, writes are dropped (no crash).
    EXPECT_FALSE(p33r0x::log::enabled(Level::Critical));
    p33r0x::log::info("dropped");
    p33r0x::log::write(Level::Error, "dropped");
}

TEST_F(TestLog, CapturesMessages)
{
    std::vector<std::pair<Level, std::string>> got;
    p33r0x::log::set_handler([&got](Level l, const std::string& m) { got.emplace_back(l, m); });
    p33r0x::log::set_level(Level::Trace);
    EXPECT_TRUE(p33r0x::log::enabled(Level::Debug));
    p33r0x::log::info("hello");
    p33r0x::log::error("boom");
    ASSERT_EQ(got.size(), 2u);
    EXPECT_EQ(got[0].first, Level::Info);
    EXPECT_EQ(got[0].second, "hello");
    EXPECT_EQ(got[1].first, Level::Error);
    EXPECT_EQ(got[1].second, "boom");
}

TEST_F(TestLog, FiltersByLevel)
{
    std::vector<Level> got;
    p33r0x::log::set_handler([&got](Level l, const std::string&) { got.push_back(l); });
    p33r0x::log::set_level(Level::Warn);
    EXPECT_FALSE(p33r0x::log::enabled(Level::Debug));
    p33r0x::log::debug("no");
    p33r0x::log::info("no");
    p33r0x::log::warn("yes");
    p33r0x::log::error("yes");
    ASSERT_EQ(got.size(), 2u);
    EXPECT_EQ(got[0], Level::Warn);
    EXPECT_EQ(got[1], Level::Error);
}

TEST_F(TestLog, OffDropsEverything)
{
    int count = 0;
    p33r0x::log::set_handler([&count](Level, const std::string&) { count++; });
    p33r0x::log::set_level(Level::Off);
    p33r0x::log::write(Level::Critical, "x");
    EXPECT_EQ(count, 0);
    EXPECT_FALSE(p33r0x::log::enabled(Level::Critical));
}

} // namespace