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

#include "i18n.h"

#include <clocale>

#ifdef P33R0X_ENABLE_NLS
#    include <libintl.h>
#endif

namespace p33r0x::i18n
{
namespace
{
// The single text domain of the project.
constexpr const char* kDomain = "p33r0x";
} // namespace

void init(const std::string& locale_dir, const std::string& locale)
{
#ifdef P33R0X_ENABLE_NLS
    // An empty locale means "take it from the environment (LC_ALL/LANG)".
    // A failure (locale not installed) is fine: gettext then falls back to
    // the English msgids — the designed graceful degradation.
    (void)std::setlocale(LC_ALL, locale.empty() ? "" : locale.c_str());
#    ifdef P33R0X_LOCALEDIR
    const std::string dir = locale_dir.empty() ? std::string(P33R0X_LOCALEDIR) : locale_dir;
#    else
    const std::string dir = locale_dir;
#    endif
    // An empty dir keeps the libc default (/usr/share/locale & co.).
    bindtextdomain(kDomain, dir.empty() ? nullptr : dir.c_str());
    // Always hand out UTF-8 regardless of the locale codeset.
    bind_textdomain_codeset(kDomain, "UTF-8");
    textdomain(kDomain);
#else
    (void)locale_dir;
    (void)locale;
#endif
}

} // namespace p33r0x::i18n