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
 * \brief IRC-rendezvous: формат сообщений `!p33r0x-*` и клиент обнаружения.
 *
 * Вспомогательный механизм обнаружения пиров (PLAN §5.8): публичный IRC-канал
 * как низкоинфраструктурный «каталог». Узел присылает боту анонс
 * `!p33r0x-seed`, клиент запрашивает список `!p33r0x-list`, бот отвечает
 * строками `!p33r0x-peer` и маркером `!p33r0x-end`. Формат сообщений — чистые
 * функции (парсятся/собираются без сети), поэтому проверяются юнит-тестами.
 *
 * Анонсы и ответы **не подписываются**: обнаружение доставляет лишь
 * кандидатов, доверие узлу устанавливается сверкой отпечатка в handshake
 * (§3.4/§5.8). Ответ бота уходит личным сообщением запрашившему, чтобы список
 * не светился в канале (канал видит лишь факт обращения).
 *
 * `IrcConnection` — строчный IRC-клиент поверх TcpConnection (IRC — протокол
 * строк CRLF, а не фреймов); `irc_discover` — вход в оверлей через бота.
 * \else
 * \file
 * \brief The IRC rendezvous: the `!p33r0x-*` message format and the discovery
 *        client.
 *
 * An auxiliary peer-discovery mechanism (PLAN §5.8): a public IRC channel as a
 * low-infrastructure "catalog". A node sends the bot an announcement
 * `!p33r0x-seed`, a client queries the list with `!p33r0x-list`, the bot answers
 * with `!p33r0x-peer` lines and an `!p33r0x-end` marker. The message format is
 * pure functions (parsed/built without a network), so they are unit-tested.
 *
 * Announcements and answers carry **no signature**: discovery delivers only
 * candidates, trust in a node is established by fingerprint verification in the
 * handshake (§3.4/§5.8). The bot's answer goes as a private message to the
 * requester so the list is not exposed in the channel (the channel sees only
 * that a query happened).
 *
 * `IrcConnection` is a line-based IRC client over TcpConnection (IRC is a CRLF
 * line protocol, not framing); `irc_discover` joins the overlay via the bot.
 * \endif
 */
#ifndef P33R0X_CORE_BOOTSTRAP_IRC_H
#define P33R0X_CORE_BOOTSTRAP_IRC_H

#include "bootstrap/bootstrap.h"
#include "dht/endpoint.h"
#include "dht/node_id.h"
#include "net/tcp.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace p33r0x::bootstrap
{

/**
 * \if RUSSIAN
 * \brief Кап собранных контактов в irc_discover: вредоносный/скомпрометированный
 *        бот-сервер не должен заставить клиента аккумулировать неограниченное
 *        число контактов (аудит L6). Дубликаты по node_id отбрасываются.
 * \else
 * \brief The cap of collected contacts in irc_discover: a malicious or
 *        compromised bot server must not make the client accumulate an
 *        unbounded number of contacts (audit L6). Duplicates by node id are
 *        dropped.
 * \endif
 */
inline constexpr std::size_t kMaxDiscoveredContacts = 10240;

/**
 * \if RUSSIAN
 * \brief Префикс команды анонса узла боту: `!p33r0x-seed <hex64> <ts> <host> <port>`.
 * \else
 * \brief The node-announcement command prefix sent to the bot:
 *        `!p33r0x-seed <hex64> <ts> <host> <port>`.
 * \endif
 */
inline constexpr std::string_view kSeedCmd = "!p33r0x-seed";

/**
 * \if RUSSIAN
 * \brief Префикс запроса списка пиров: `!p33r0x-list`.
 * \else
 * \brief The peer-list query prefix: `!p33r0x-list`.
 * \endif
 */
inline constexpr std::string_view kListCmd = "!p33r0x-list";

/**
 * \if RUSSIAN
 * \brief Префикс строки ответа бота с пиром: `!p33r0x-peer <hex64> <host> <port>`.
 * \else
 * \brief The bot's answer line carrying a peer:
 *        `!p33r0x-peer <hex64> <host> <port>`.
 * \endif
 */
inline constexpr std::string_view kPeerCmd = "!p33r0x-peer";

/**
 * \if RUSSIAN
 * \brief Префикс маркера конца списка: `!p33r0x-end <count>`.
 * \else
 * \brief The end-of-list marker prefix: `!p33r0x-end <count>`.
 * \endif
 */
inline constexpr std::string_view kEndCmd = "!p33r0x-end";

/**
 * \if RUSSIAN
 * \brief Разобрать текст анонса `!p33r0x-seed <hex64> <ts_ms> <host> <port>`.
 *
 * Успех (true) и контакт в `out` — если формат верен и анонс не устарел:
 * устаревание при `max_age_ms != 0 && ts_ms <= now_ms && now_ms - ts_ms >=
 * max_age_ms` (будущий `ts_ms` приравнивается к свежему — лояльность к расхождению
 * часов). Ложь при любом расхождении формата; `out` не меняется.
 * \else
 * \brief Parse an announcement text
 *        `!p33r0x-seed <hex64> <ts_ms> <host> <port>`.
 *
 * Success (true) with the contact in `out` when the format is valid and the
 * announcement is not stale: staleness when
 * `max_age_ms != 0 && ts_ms <= now_ms && now_ms - ts_ms >= max_age_ms` (a future
 * `ts_ms` counts as fresh — leniency toward clock skew). False on any format
 * mismatch; `out` is left unchanged.
 * \endif
 */
bool parse_announcement(std::string_view body, uint64_t now_ms, uint64_t max_age_ms, dht::NodeContact& out);

/**
 * \if RUSSIAN
 * \brief Собрать текст анонса `!p33r0x-seed <hex64> <ts_ms> <host> <port>`
 *        (зеркало parse_announcement).
 * \else
 * \brief Build an announcement text `!p33r0x-seed <hex64> <ts_ms> <host> <port>`
 *        (mirror of parse_announcement).
 * \endif
 */
std::string format_announcement(const dht::NodeContact& contact, uint64_t ts_ms);

/**
 * \if RUSSIAN
 * \brief Разобрать строку ответа бота `!p33r0x-peer <hex64> <host> <port>`.
 *
 * Успех (true) и контакт в `out` — если формат верен; ложь иначе (`out` не
 * меняется).
 * \else
 * \brief Parse a bot answer line `!p33r0x-peer <hex64> <host> <port>`.
 *
 * Success (true) with the contact in `out` when the format is valid; false
 * otherwise (`out` is left unchanged).
 * \endif
 */
bool parse_peer(std::string_view body, dht::NodeContact& out);

/**
 * \if RUSSIAN
 * \brief Собрать строку ответа бота `!p33r0x-peer <hex64> <host> <port>`
 *        (зеркало parse_peer).
 * \else
 * \brief Build a bot answer line `!p33r0x-peer <hex64> <host> <port>` (mirror
 *        of parse_peer).
 * \endif
 */
std::string format_peer(const dht::NodeContact& contact);

/**
 * \if RUSSIAN
 * \brief Разобрать маркер конца списка `!p33r0x-end <count>`. Успех (true) и
 *        число записей в `out` — если формат верен; ложь иначе.
 * \else
 * \brief Parse the end-of-list marker `!p33r0x-end <count>`. Success (true) with
 *        the record count in `out` when the format is valid; false otherwise.
 * \endif
 */
bool parse_list_end(std::string_view body, uint64_t& out);

/**
 * \if RUSSIAN
 * \brief Собрать маркер конца списка `!p33r0x-end <count>` (зеркало
 *        parse_list_end).
 * \else
 * \brief Build the end-of-list marker `!p33r0x-end <count>` (mirror of
 *        parse_list_end).
 * \endif
 */
std::string format_list_end(uint64_t count);

/**
 * \if RUSSIAN
 * \brief Является ли текст запросом списка `!p33r0x-list` (первый токен совпадает).
 * \else
 * \brief Whether the text is the list query `!p33r0x-list` (the first token
 *        matches).
 * \endif
 */
bool is_list_query(std::string_view body);

/**
 * \if RUSSIAN
 * \brief Извлечь из IRC-строки последний параметр (тело сообщения, после " :").
 *
 * Пусто, если тела нет (строка без " :"). Для PRIVMSG/NOTICE это текст после
 * первого " :"; двоеточия внутри аргументов (например IPv6-хост) не мешают.
 * \else
 * \brief Extract the last parameter (the message body, after " :") from an IRC
 *        line.
 *
 * Empty when there is no body (a line without " :"). For PRIVMSG/NOTICE this is
 * the text after the first " :"; colons inside arguments (e.g. an IPv6 host) do
 * not interfere.
 * \endif
 */
std::string extract_irc_body(std::string_view line);

/**
 * \if RUSSIAN
 * \brief Строчный IRC-клиент поверх TcpConnection (протокол строк CRLF).
 *
 * владеет TcpConnection; send_line дописывает CRLF, recv_line читает одну строку
 * (без CRLF) и возвращает false на EOF/ошибке/таймауте. answer_ping отвечает
 * PONG на входящий PING (иначе сервер отключит соединение). Move-only.
 * \else
 * \brief A line-based IRC client over TcpConnection (the CRLF line protocol).
 *
 * Owns a TcpConnection; send_line appends CRLF, recv_line reads one line (without
 * CRLF) and returns false on EOF/error/timeout. answer_ping replies PONG to an
 * incoming PING (otherwise the server disconnects). Move-only.
 * \endif
 */
class IrcConnection
{
public:
    /**
     * \if RUSSIAN
     * \brief Подключиться к host:port. Бросает NetError при неудаче.
     * \else
     * \brief Connect to host:port. Throws NetError on failure.
     * \endif
     */
    static IrcConnection connect_to(const std::string& host, uint16_t port);

    /**
     * \if RUSSIAN
     * \brief Обёртка вокруг готового TcpConnection (перемещает владение).
     * \else
     * \brief Wrap an existing TcpConnection (takes ownership by move).
     * \endif
     */
    explicit IrcConnection(net::TcpConnection conn);

    /**
     * \if RUSSIAN
     * \brief Перемещение.
     * \else
     * \brief Move.
     * \endif
     */
    IrcConnection(IrcConnection&& other) noexcept;

    /**
     * \if RUSSIAN
     * \brief Перемещающее присваивание.
     * \else
     * \brief Move assignment.
     * \endif
     */
    IrcConnection& operator=(IrcConnection&& other) noexcept;

    /**
     * \if RUSSIAN
     * \brief Копирование запрещено (владеет сокетом).
     * \else
     * \brief Copying is disabled (owns the socket).
     * \endif
     */
    IrcConnection(const IrcConnection&) = delete;
    /**
     * \if RUSSIAN
     * \brief Копирование запрещено.
     * \else
     * \brief Copying is disabled.
     * \endif
     */
    IrcConnection& operator=(const IrcConnection&) = delete;

    /**
     * \if RUSSIAN
     * \brief Отправить одну IRC-строку (дописывая CRLF). Бросает NetError на
     *        ошибке отправки.
     * \else
     * \brief Send one IRC line (appending CRLF). Throws NetError on a send error.
     * \endif
     */
    void send_line(std::string_view line) const;

    /**
     * \if RUSSIAN
     * \brief Прочитать одну строку (без завершающего CRLF) в `out`. Возвращает
     *        false на EOF/ошибке/таймауте; при неудаче `out` не меняется.
     * \else
     * \brief Read one line (without the trailing CRLF) into `out`. Returns false
     *        on EOF/error/timeout; `out` is left unchanged on failure.
     * \endif
     */
    bool recv_line(std::string& out);

    /**
     * \if RUSSIAN
     * \brief Таймауты отправки/приёма в мс (0 — без таймаута).
     * \else
     * \brief Send/receive timeouts in ms (0 = no timeout).
     * \endif
     */
    void set_timeouts(int send_ms, int recv_ms) const;

    /**
     * \if RUSSIAN
     * \brief Если строка — PING, отправить PONG (эхо токена). Токен с CR/LF/NUL
     *        заменяется фиксированным: crafted-PING от враждебного сервера (или
     *        MITM на чистом TCP) не должен порождать лишние IRC-строки от нашего
     *        имени (аудит). Возвращает true, если это был PING.
     * \else
     * \brief If the line is a PING, send a PONG (echoing the token). A token
     *        carrying CR/LF/NUL is replaced by the fixed one: a crafted PING
     *        from a hostile server (or a MITM on plain TCP) must not spawn
     *        extra IRC lines under our identity (audit). Returns true when it
     *        was a PING.
     * \endif
     */
    bool answer_ping(const std::string& line) const;

    /**
     * \if RUSSIAN
     * \brief Дескриптор сокета (-1 если закрыто).
     * \else
     * \brief The socket descriptor (-1 if closed).
     * \endif
     */
    int fd() const { return conn_.fd(); }

private:
    /**
     * \if RUSSIAN
     * \brief TCP-соединение (владеет сокетом).
     * \else
     * \brief The TCP connection (owns the socket).
     * \endif
     */
    net::TcpConnection conn_;
    /**
     * \if RUSSIAN
     * \brief Накопленные байты ещё не прочитанной строки (буфер recv_line).
     * \else
     * \brief Bytes accumulated for the not-yet-read line (the recv_line buffer).
     * \endif
     */
    std::string buffer_;
};

/**
 * \if RUSSIAN
 * \brief Найти контакты бутстрапа через IRC-rendezvous: подключиться, войти в
 *        канал, запросить список у бота и собрать строки `!p33r0x-peer` до
 *        `!p33r0x-end` или таймаута.
 *
 * Пустой список при выключенном источнике, пустых server/channel, любой ошибке
 * сети (функция не бросает). Ответ бота читается из общих строк соединения.
 * \else
 * \brief Discover bootstrap contacts via the IRC rendezvous: connect, join the
 *        channel, query the bot for the list, and collect `!p33r0x-peer` lines
 *        until `!p33r0x-end` or a timeout.
 *
 * An empty list when the source is disabled, server/channel are empty, or on any
 * network error (the function does not throw). The bot's answer is read from the
 * connection's general line stream.
 * \endif
 */
std::vector<dht::NodeContact> irc_discover(const IrcDiscovery& cfg);

} // namespace p33r0x::bootstrap

#endif // P33R0X_CORE_BOOTSTRAP_IRC_H