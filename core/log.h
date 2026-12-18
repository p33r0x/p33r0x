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
 * \brief Логирующий фасад: уровни, обработчик, порог.
 *
 * Лёгкий фасад для операционной телеметрии (входящие соединения, события
 * DHT). Ядро не знает о конкретных лог-библиотеках: компоненты шлют
 * сообщения через log::info()/debug()/..., а обработчик — его ставит
 * приложение (например, p33r0x-relayd со стоками spdlog) — выводит их.
 * По умолчанию обработчика нет, и ядро молчит: клиенты и тесты не
 * получают логов. Сообщения — телеметрия на английском, через gettext
 * не переводятся.
 * \else
 * \file
 * \brief The logging facade: levels, handler, threshold.
 *
 * A light facade for operational telemetry (incoming connections, DHT
 * events). The core knows nothing about concrete logging libraries:
 * components send messages through log::info()/debug()/..., and the
 * handler — installed by the application (e.g. p33r0x-relayd with spdlog
 * sinks) — outputs them. By default there is no handler and the core
 * stays silent: clients and tests get no logs. Messages are plain-English
 * telemetry, not gettext-translated.
 * \endif
 */
#ifndef P33R0X_CORE_LOG_H
#define P33R0X_CORE_LOG_H

#include <cstdint>
#include <functional>
#include <string>

namespace p33r0x::log
{

/**
 * \if RUSSIAN
 * \brief Уровни важности сообщений: важность растёт с номером, Off —
 *        полная тишина. Порог (set_level) — минимальный уровень, который
 *        проходит; порог Off не пропускает ничего.
 * \else
 * \brief Message severities: severity grows with the number, Off means
 *        total silence. The threshold (set_level) is the minimum level that
 *        passes; the Off threshold passes nothing.
 * \endif
 */
enum class Level : std::uint8_t
{
    /** \if RUSSIAN Ничего не писать. \else Write nothing. \endif */
    Off = 0,
    /** \if RUSSIAN Мелкая трассировка. \else Fine-grained tracing. \endif */
    Trace = 1,
    /** \if RUSSIAN Отладочные подробности. \else Debug detail. \endif */
    Debug = 2,
    /** \if RUSSIAN Обычные события работы. \else Normal operational events. \endif */
    Info = 3,
    /** \if RUSSIAN Подозрительная ситуация. \else A suspicious situation. \endif */
    Warn = 4,
    /** \if RUSSIAN Ошибка. \else An error. \endif */
    Error = 5,
    /** \if RUSSIAN Критическая ошибка. \else A critical error. \endif */
    Critical = 6
};

/**
 * \if RUSSIAN
 * \brief Приёмник сообщений: вызывается с сообщением и его уровнем.
 *        Должен быть потокобезопасным (сообщения шлют разные потоки
 *        демона); вызывается вне внутренней блокировки фасада.
 * \else
 * \brief The message sink: called with a message and its level. Must be
 *        thread-safe (the daemon's threads log concurrently); it is called
 *        outside the facade's internal lock.
 * \endif
 */
using Handler = std::function<void(Level, const std::string&)>;

/**
 * \if RUSSIAN
 * \brief Установить порог: сообщения ниже уровня отбрасываются.
 *        По умолчанию — Info.
 * \else
 * \brief Set the threshold: messages below the level are dropped.
 *        The default is Info.
 * \endif
 */
void set_level(Level l);

/**
 * \if RUSSIAN \brief Текущий порог. \else The current threshold. \endif
 */
Level level();

/**
 * \if RUSSIAN
 * \brief Принимается ли сообщение данного уровня (порог пройден, порог не
 *        Off И обработчик установлен). Проверять перед сборкой текста.
 * \else
 * \brief Whether a message of this level passes (the threshold is met, the
 *        threshold is not Off, AND a handler is installed). Check before
 *        building the message text.
 * \endif
 */
bool enabled(Level l);

/**
 * \if RUSSIAN
 * \brief Установить обработчик (пустой Handler — выключить вывод).
 *        Ставится один раз до запуска потоков; менять на ходу не следует.
 * \else
 * \brief Install the handler (an empty Handler disables output). Set once
 *        before starting threads; do not change it while running.
 * \endif
 */
void set_handler(Handler h);

/**
 * \if RUSSIAN
 * \brief Записать сообщение (при пройденном пороге и установленном
 *        обработчике). Строки-обёртки: error/warn/info/debug/trace.
 * \else
 * \brief Write a message (when the threshold passes and a handler is
 *        installed). String wrappers: error/warn/info/debug/trace.
 * \endif
 */
void write(Level l, const std::string& msg);

/** \if RUSSIAN \brief Записать уровня Error. \else Write at Error level. \endif */
inline void error(const std::string& msg)
{ write(Level::Error, msg); }
/** \if RUSSIAN \brief Записать уровня Warn. \else Write at Warn level. \endif */
inline void warn(const std::string& msg)
{ write(Level::Warn, msg); }
/** \if RUSSIAN \brief Записать уровня Info. \else Write at Info level. \endif */
inline void info(const std::string& msg)
{ write(Level::Info, msg); }
/** \if RUSSIAN \brief Записать уровня Debug. \else Write at Debug level. \endif */
inline void debug(const std::string& msg)
{ write(Level::Debug, msg); }
/** \if RUSSIAN \brief Записать уровня Trace. \else Write at Trace level. \endif */
inline void trace(const std::string& msg)
{ write(Level::Trace, msg); }

} // namespace p33r0x::log

#endif // P33R0X_CORE_LOG_H