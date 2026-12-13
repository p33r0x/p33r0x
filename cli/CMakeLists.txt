# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Alexey Shvetsov <alexxyum@gmail.com>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://gnu.org>.

# p2pctl — the console client (phase 1). Links the shared core library;
# P33R0X_VERSION is baked in for --version.
add_executable(p2pctl p2pctl.cpp)
target_link_libraries(p2pctl PRIVATE p33r0x_core)
target_compile_definitions(p2pctl PRIVATE P33R0X_VERSION="${PROJECT_VERSION}")

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(p2pctl PRIVATE -Wall -Wextra)
endif()

# FHS installation: the executable goes to the system bindir.
install(TARGETS p2pctl RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})