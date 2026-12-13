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
 * \brief Локальная книга контактов.
 *
 * Contact (имя + отпечаток + публичный ключ), ContactStore (текстовый
 * формат файла) и hex-представления отпечатков.
 * \else
 * \file
 * \brief The local contact book.
 *
 * Contact (name + fingerprint + public key), ContactStore (text file
 * format) and fingerprint hex representations.
 * \endif
 */
#ifndef P33R0X_CORE_IDENTITY_CONTACTS_H
#define P33R0X_CORE_IDENTITY_CONTACTS_H

#include "identity/error.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace p33r0x::identity
{

/**
 * \if RUSSIAN
 * \brief Контакт: имя + отпечаток + публичный ключ.
 * \else
 * \brief A contact: name + fingerprint + public key.
 * \endif
 */
struct Contact
{
    /**
     * \if RUSSIAN
     * \brief Человекочитаемое имя (позже — из сервиса имён).
     * \else
     * \brief Human-readable name (later from a name service).
     * \endif
     */
    std::string name;
    /**
     * \if RUSSIAN
     * \brief Отпечаток: 32 байта.
     * \else
     * \brief Fingerprint: 32 bytes.
     * \endif
     */
    std::vector<uint8_t> fingerprint;
    /**
     * \if RUSSIAN
     * \brief Публичный ключ: 128 байт raw x||y.
     * \else
     * \brief Public key: 128 bytes raw x||y.
     * \endif
     */
    std::vector<uint8_t> pub_raw;
};

/**
 * \if RUSSIAN
 * \brief Локальная книга контактов.
 *
 * Текстовый файл, по одному контакту в строке:
 *   имя \\t отпечаток-hex \\t pub-hex
 * Пустые строки и строки на '#' игнорируются. В имени запрещены табуляция,
 * перевод строки и CR.
 * \else
 * \brief A local contact book.
 *
 * A text file, one contact per line:
 *   name \\t fingerprint-hex \\t pub-hex
 * Empty lines and lines starting with '#' are ignored. The name must not
 * contain tab, newline or CR.
 * \endif
 */
class ContactStore
{
public:
    /**
     * \if RUSSIAN
     * \brief Загрузить из файла; false — если файла нет.
     *
     * Бросает IdentityError на повреждённых данных.
     * \else
     * \brief Load from a file; false if the file does not exist.
     *
     * Throws IdentityError on corrupted data.
     * \endif
     */
    bool load(const std::string& path);

    /**
     * \if RUSSIAN
     * \brief Сохранить в файл (перезаписав существующий).
     * \else
     * \brief Save to a file (overwriting any existing one).
     * \endif
     */
    bool save(const std::string& path) const;

    /**
     * \if RUSSIAN
     * \brief Добавить или заменить контакт по отпечатку.
     *
     * Бросает IdentityError на некорректных данных.
     * \else
     * \brief Add or replace a contact by fingerprint.
     *
     * Throws IdentityError on invalid data.
     * \endif
     */
    void add(Contact contact);

    /**
     * \if RUSSIAN
     * \brief Удалить контакт по отпечатку; true — если он был найден.
     * \else
     * \brief Remove a contact by fingerprint; true if it was found.
     * \endif
     */
    bool remove(const std::vector<uint8_t>& fingerprint);

    /** \if RUSSIAN \brief Все контакты. \else \brief All contacts. \endif */
    std::vector<Contact> all() const;

    /**
     * \if RUSSIAN
     * \brief Найти по отпечатку; nullptr — если нет.
     * \else
     * \brief Find by fingerprint; nullptr if absent.
     * \endif
     */
    const Contact* find(const std::vector<uint8_t>& fingerprint) const;

    /**
     * \if RUSSIAN
     * \brief Найти по имени; nullptr — если нет.
     * \else
     * \brief Find by name; nullptr if absent.
     * \endif
     */
    const Contact* find_by_name(std::string_view name) const;

    /** \if RUSSIAN \brief Число контактов. \else \brief Number of contacts. \endif */
    std::size_t size() const { return contacts_.size(); }

private:
    /**
     * \if RUSSIAN
     * \brief Контакты в порядке вставки.
     * \else
     * \brief Contacts in insertion order.
     * \endif
     */
    std::vector<Contact> contacts_;
};

/**
 * \if RUSSIAN
 * \brief Отпечаток -> hex (64 символа нижнего регистра).
 * \else
 * \brief Fingerprint -> hex (64 lowercase characters).
 * \endif
 */
std::string fingerprint_to_hex(const std::vector<uint8_t>& fp);

/**
 * \if RUSSIAN
 * \brief hex -> отпечаток. Пустой вектор при ошибке.
 * \else
 * \brief hex -> fingerprint. Empty vector on error.
 * \endif
 */
std::vector<uint8_t> hex_to_fingerprint(std::string_view hex);

} // namespace p33r0x::identity

#endif // P33R0X_CORE_IDENTITY_CONTACTS_H