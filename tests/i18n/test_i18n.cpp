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

// i18n tests: the gettext() fallback and the real loading of the ru catalog.
// Run: ./test_i18n [--gtest_filter=I18n.*]
#include "i18n.h"
// Included for __asan_default_options (detect_leaks=0): LSan cannot run
// under ptrace-restricted sandboxes and would abort the ASAN build's
// test discovery otherwise.
#include "common/test_util.h"

#include <gtest/gtest.h>

#include <clocale>
#include <cstdlib>
#include <format>
#include <string>

namespace
{

TEST(I18n, FallbackReturnsMsgid)
{
    // A msgid present in no catalog: gettext must return it as-is regardless
    // of the bound domain (and always when NLS is disabled). Order-independent:
    // valid before and after the Russian test binds the domain.
    // EXPECT_STREQ, not EXPECT_EQ: gettext yields char* — EXPECT_EQ would
    // compare pointer addresses instead of the string content.
    EXPECT_STREQ(gettext("p33r0x-i18n-test-untranslated"), "p33r0x-i18n-test-untranslated");
}

#ifdef P33R0X_ENABLE_NLS

TEST(I18n, RussianCatalogLoaded)
{
    // glibc prefers LANGUAGE over the locale — clear it for determinism.
    unsetenv("LANGUAGE");
    if (std::setlocale(LC_ALL, "ru_RU.UTF-8") == nullptr)
        GTEST_SKIP() << "locale ru_RU.UTF-8 is not available";
    p33r0x::i18n::init(P33R0X_TEST_PO_DIR, "ru_RU.UTF-8");

    EXPECT_STREQ(gettext("session: replay (old seq)"), "session: replay (старый seq)");
    EXPECT_STREQ(gettext("connection closed by peer"), "соединение закрыто удалённой стороной");

    // Interpolation via i18n::format (std::vformat — the format string is
    // a runtime translation) on a translated msgid with {0}.
    EXPECT_EQ(p33r0x::i18n::format(gettext("keystore: cannot open file: {0}"), std::string("/tmp/x")),
              "keystore: не удалось открыть файл: /tmp/x");
}

#else

TEST(I18n, RussianCatalogLoaded)
{ GTEST_SKIP() << "NLS disabled"; }

#endif

} // namespace