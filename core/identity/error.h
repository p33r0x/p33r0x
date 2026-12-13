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
 * \brief Ошибки слоя identity.
 *
 * IdentityError (ввод-вывод, формат, некорректные данные); криптоошибки
 * остаются p33r0x::crypto::CryptoError.
 * \else
 * \file
 * \brief Identity-layer errors.
 *
 * IdentityError (I/O, format, invalid data); crypto errors remain
 * p33r0x::crypto::CryptoError.
 * \endif
 */
#ifndef P33R0X_CORE_IDENTITY_ERROR_H
#define P33R0X_CORE_IDENTITY_ERROR_H

#include <stdexcept>
#include <string>

namespace p33r0x::identity
{

/**
 * \if RUSSIAN
 * \brief Ошибка слоя identity.
 *
 * Ошибки ввода-вывода, формата контейнера, некорректные данные.
 * Криптоошибки пробрасываются как p33r0x::crypto::CryptoError.
 * \else
 * \brief An identity-layer error.
 *
 * I/O errors, container format problems, invalid data.
 * Crypto errors are propagated as p33r0x::crypto::CryptoError.
 * \endif
 */
class IdentityError : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

} // namespace p33r0x::identity

#endif // P33R0X_CORE_IDENTITY_ERROR_H