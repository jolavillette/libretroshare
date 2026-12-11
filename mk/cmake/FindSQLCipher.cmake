## ------------------------------------------------------------------------- ##
 # mk/cmake/FindSQLCipher.cmake
 # This file is part of libRetroShare.
 #
 # Copyright (C) 2026      David Bears <dbear4q@gmail.com>
 #
 # SPDX-License-Identifier: AGPL-3.0-or-later
 #
 # This program is free software: you can redistribute it and/or modify
 # it under the terms of the GNU Affero General Public License as
 # published by the Free Software Foundation, either version 3 of the
 # License, or (at your option) any later version.
 #
 # This program is distributed in the hope that it will be useful,
 # but WITHOUT ANY WARRANTY; without even the implied warranty of
 # MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 # GNU Affero General Public License for more details.
 #
 # You should have received a copy of the GNU Affero General Public License
 # along with this program.  If not, see <https://www.gnu.org/licenses/>.
## ------------------------------------------------------------------------- ##

# 3.7 : if(VERSION_GREATER_EQUAL)
# 3.7 : pkg_check_modules(IMPORTED_TARGET)
# 3.11: add_library(ALIAS <IMPORTED GLOBAL>)
# 3.13: pkg_check_modules(GLOBAL)
cmake_minimum_required(VERSION 3.13...4.4)

# HANDLE_VERSION_RANGE needs 3.19, and nothing here passes a version range.
unset(HANDLE_VERSION_RANGE)
if(CMAKE_VERSION VERSION_GREATER_EQUAL 3.19)
	set(HANDLE_VERSION_RANGE HANDLE_VERSION_RANGE)
endif()

# The Android and iOS toolchains build SQLCipher themselves and install
# libsqlcipher.a with sqlcipher/sqlite3.h, without a sqlcipher.pc (the way
# master's CMake looks for it): look for the library and the header directly.
macro(rs_find_sqlcipher_files)
  find_library(SQLCipher_LIBRARY sqlcipher)
  find_path(SQLCipher_INCLUDE_DIR "sqlcipher/sqlite3.h"
    PATH_SUFFIXES "include" "includes")
  if(SQLCipher_LIBRARY AND SQLCipher_INCLUDE_DIR)
    set(SQLCipher_FOUND TRUE)
    if(NOT TARGET SQLCipher::SQLCipher)
      add_library(SQLCipher::SQLCipher UNKNOWN IMPORTED GLOBAL)
      set_target_properties(SQLCipher::SQLCipher PROPERTIES
        IMPORTED_LOCATION "${SQLCipher_LIBRARY}"
        INTERFACE_INCLUDE_DIRECTORIES "${SQLCipher_INCLUDE_DIR}/sqlcipher")
    endif()
  endif()
endmacro()

# Cross-compiling, the files of the target's root path come first: pkg-config
# could hand over the build machine's sqlcipher.pc (Homebrew's on a Mac building
# for iOS), whose headers belong to the host.
if(CMAKE_CROSSCOMPILING)
  rs_find_sqlcipher_files()
endif()

if(NOT SQLCipher_FOUND)
  find_package(PkgConfig)
  if(PkgConfig_FOUND)
    # GLOBAL so the ALIAS below is legal before 3.18.
    pkg_check_modules(SQLCipher IMPORTED_TARGET GLOBAL sqlcipher)
  endif()
endif()

if(NOT SQLCipher_FOUND)
  rs_find_sqlcipher_files()
endif()

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(SQLCipher
  REQUIRED_VARS SQLCipher_FOUND
  VERSION_VAR SQLCipher_VERSION
  ${HANDLE_VERSION_RANGE}
)

if(SQLCipher_FOUND AND NOT TARGET SQLCipher::SQLCipher)
  add_library(SQLCipher::SQLCipher ALIAS PkgConfig::SQLCipher)
endif()
