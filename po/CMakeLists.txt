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

# gettext translations for p33r0x.
#
# Targets:
#   pot          — regenerate p33r0x.pot from the core/ and cli/ sources
#                  (gettext()/N_());
#   translations — (in ALL) compile every po/<lang>.po into
#                  <build>/po/<lang>/LC_MESSAGES/p33r0x.mo and install it
#                  into the locale directory;
#   po-merge     — update every po/<lang>.po against the fresh template.
#
# Workflow: add gettext("...") in the code -> build target `pot` -> build
# target `po-merge` -> translate the new entries in po/<lang>.po -> build.

include(GNUInstallDirs)

set(P33R0X_POT ${CMAKE_CURRENT_SOURCE_DIR}/p33r0x.pot)

file(GLOB_RECURSE P33R0X_I18N_SOURCES CONFIGURE_DEPENDS
     ${CMAKE_SOURCE_DIR}/core/*.cpp
     ${CMAKE_SOURCE_DIR}/core/*.h
     ${CMAKE_SOURCE_DIR}/cli/*.cpp)

add_custom_command(
  OUTPUT ${P33R0X_POT}
  COMMAND ${P33R0X_XGETTEXT}
          --from-code=UTF-8
          --language=C++
          --keyword=gettext
          --keyword=N_
          --package-name=p33r0x
          --package-version=${PROJECT_VERSION}
          --copyright-holder="Alexey Shvetsov"
          -o ${P33R0X_POT}
          ${P33R0X_I18N_SOURCES}
  DEPENDS ${P33R0X_I18N_SOURCES}
  VERBATIM
  COMMENT "xgettext: regenerating p33r0x.pot")

add_custom_target(pot DEPENDS ${P33R0X_POT})

# --- compile and install the catalogs ---------------------------------------
file(GLOB P33R0X_PO_FILES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/*.po)
set(P33R0X_MO_FILES "")
set(P33R0X_MERGE_COMMANDS "")

foreach(po_file ${P33R0X_PO_FILES})
  get_filename_component(lang ${po_file} NAME_WE)
  set(mo_file ${CMAKE_CURRENT_BINARY_DIR}/${lang}/LC_MESSAGES/p33r0x.mo)
  add_custom_command(
    OUTPUT ${mo_file}
    COMMAND ${CMAKE_COMMAND} -E make_directory
            ${CMAKE_CURRENT_BINARY_DIR}/${lang}/LC_MESSAGES
    COMMAND ${P33R0X_MSGFMT} -o ${mo_file} ${po_file}
    DEPENDS ${po_file}
    VERBATIM
    COMMENT "msgfmt: ${lang}.po -> ${lang}/LC_MESSAGES/p33r0x.mo")
  list(APPEND P33R0X_MO_FILES ${mo_file})
  install(FILES ${mo_file}
          DESTINATION ${CMAKE_INSTALL_LOCALEDIR}/${lang}/LC_MESSAGES)
  list(APPEND P33R0X_MERGE_COMMANDS
       COMMAND ${P33R0X_MSGMERGE} --update ${po_file} ${P33R0X_POT})
endforeach()

if(P33R0X_MO_FILES)
  add_custom_target(translations ALL DEPENDS ${P33R0X_MO_FILES})
else()
  add_custom_target(translations)
endif()

add_custom_target(po-merge ${P33R0X_MERGE_COMMANDS} DEPENDS pot)