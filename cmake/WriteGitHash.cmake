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

# Write the git build identity into a generated header. Run in script mode
# (-P) from cli/CMakeLists.txt on every build; the header is rewritten only
# when the identity changes, so the binaries rebuild only on new commits.
#   -DGIT=<the git executable or *-NOTFOUND>
#   -DSRC=<the source directory (a git checkout)>
#   -DOUT=<the header path>
# The identity is "git describe --always --dirty": the short hash (or the tag
# when the commit is tagged), "-dirty" marks uncommitted changes. Empty when
# git or the checkout is missing (tarball builds).

set(identity "")
if(GIT AND NOT GIT MATCHES "NOTFOUND" AND EXISTS "${SRC}/.git")
    execute_process(COMMAND "${GIT}" describe --always --dirty
                    WORKING_DIRECTORY "${SRC}"
                    OUTPUT_VARIABLE identity
                    OUTPUT_STRIP_TRAILING_WHITESPACE
                    ERROR_QUIET
                    RESULT_VARIABLE rc)
    if(NOT rc EQUAL 0)
        set(identity "")
    endif()
endif()

# string(CONCAT), not set(): a multi-argument set() would build a list and
# "${expected}" would join the lines with ';' — stray characters before every
# preprocessor directive.
string(CONCAT expected
    "#ifndef P33R0X_GIT_HASH_H\n"
    "#define P33R0X_GIT_HASH_H\n"
    "#define P33R0X_GIT_HASH \"${identity}\"\n"
    "#endif // P33R0X_GIT_HASH_H\n")
set(current "")
if(EXISTS "${OUT}")
    file(READ "${OUT}" current)
endif()
if(NOT current STREQUAL expected)
    file(WRITE "${OUT}" "${expected}")
endif()