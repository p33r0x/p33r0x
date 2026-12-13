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
 * \brief Локализация (gettext/NLS).
 *
 * Тонкая обёртка над libintl. Перевод строки — вызовом gettext("msgid"):
 * при включённом NLS это настоящий gettext из libintl (домен "p33r0x"),
 * при выключенном — тождественная макрос-замена, возвращающая msgid.
 * i18n::init() настраивает локаль и привязку каталога; i18n::format()
 * подставляет аргументы в переведённую строку.
 *
 * Приложение (CLI/демон/GUI) один раз при старте вызывает i18n::init().
 * msgid — английские строки; переводы живут в po/&lt;lang&gt;.po.
 * \else
 * \file
 * \brief Localization (gettext/NLS).
 *
 * A thin wrapper over libintl. Strings are translated with gettext("msgid"):
 * with NLS enabled this is the real gettext from libintl (the "p33r0x"
 * domain), with NLS disabled an identity macro returning the msgid.
 * i18n::init() sets up the locale and the catalog binding; i18n::format()
 * substitutes arguments into the translated string.
 *
 * An application (CLI/daemon/GUI) calls i18n::init() once at startup.
 * msgids are English strings; the translations live in po/&lt;lang&gt;.po.
 * \endif
 */
#ifndef P33R0X_CORE_I18N_H
#define P33R0X_CORE_I18N_H

#include <format>
#include <string>

#ifdef P33R0X_ENABLE_NLS
#    include <libintl.h>
#endif

namespace p33r0x::i18n
{

/**
 * \if RUSSIAN
 * \brief Инициализация локализации: локаль, привязка и выбор домена.
 *
 * Вызывается один раз при старте приложения.
 * \param locale_dir каталог, содержащий &lt;lang&gt;/LC_MESSAGES/p33r0x.mo;
 *        пусто — встроенный по умолчанию (каталог установки) либо
 *        системный по умолчанию.
 * \param locale     например "ru_RU.UTF-8"; пусто — брать из окружения
 *        (LC_ALL/LANG). Несуществующая локаль не критична: gettext
 *        вернёт английские msgid (штатная деградация).
 * При отключённом NLS — no-op.
 * \else
 * \brief Initialize localization: locale, domain binding and selection.
 *
 * Called once at application startup.
 * \param locale_dir directory containing &lt;lang&gt;/LC_MESSAGES/p33r0x.mo;
 *        empty — the compiled-in default (the install locale directory)
 *        or the system default.
 * \param locale     e.g. "ru_RU.UTF-8"; empty — take it from the
 *        environment (LC_ALL/LANG). A missing locale is not fatal: gettext
 *        then returns the English msgids (the designed graceful
 *        degradation).
 * A no-op when NLS is disabled.
 * \endif
 */
void init(const std::string& locale_dir = "", const std::string& locale = "");

/**
 * \if RUSSIAN
 * \brief Форматирование переведённого сообщения: подстановка позиционных
 * аргументов ({0}, {1}, ...) в результат gettext(msgid).
 *
 * Использует std::vformat: строка формата берётся в рантайме (перевод),
 * поэтому compile-time проверенный std::format здесь неприменим.
 * Переводы обязаны сохранять плейсхолдеры {N}.
 * \else
 * \brief Format a translated message: substitute positional arguments
 * ({0}, {1}, ...) into the gettext(msgid) result.
 *
 * Uses std::vformat: the format string comes from runtime (a translation),
 * so the compile-time-checked std::format is not applicable here.
 * Translations must preserve the {N} placeholders.
 * \endif
 */
template<typename... Args>
// NOLINTNEXTLINE(cppcoreguidelines-missing-std-forward)
std::string format(const char* msgid, Args&&... args)
{
    // Named parameters are lvalues on purpose: libstdc++'s make_format_args
    // takes lvalue references (_Args&...), so std::forward'ing rvalues here
    // would not compile. The temporaries live until the end of the full
    // expression, which covers the vformat call.
    return std::vformat(msgid, std::make_format_args(args...));
}

} // namespace p33r0x::i18n

#ifdef P33R0X_ENABLE_NLS
// With NLS enabled the code calls the real gettext() from libintl — a
// default xgettext keyword, so no wrapper macro is needed.
/**
 * \if RUSSIAN
 * \brief Пометить строку для извлечения в .pot без перевода на месте
 * (gettext_noop): на рантайме возвращается как есть.
 * \else
 * \brief Mark a string for .pot extraction without translating it in
 * place (gettext_noop): returned as-is at runtime.
 * \endif
 */
#    define N_(msgid) gettext_noop(msgid) // NOLINT(cppcoreguidelines-macro-usage)
#else
/**
 * \if RUSSIAN
 * \brief Тождественная замена (NLS отключён): возвращается msgid.
 * \else
 * \brief Identity replacement (NLS disabled): the msgid is returned.
 * \endif
 */
// A macro is required: the call sites must compile to the identity without
// libintl present. libintl.h cannot be included in this configuration, so
// there is no declaration clash.
#    define gettext(msgid) (msgid) // NOLINT(cppcoreguidelines-macro-usage)
/**
 * \if RUSSIAN
 * \brief Тождественная замена (NLS отключён): возвращается msgid.
 * \else
 * \brief Identity replacement (NLS disabled): the msgid is returned.
 * \endif
 */
#    define N_(msgid) (msgid)      // NOLINT(cppcoreguidelines-macro-usage)
#endif

#endif // P33R0X_CORE_I18N_H