## ------------------------------------------------------------------------- ##
 # mk/cmake/fetch_provider_packages/Fetchsam3.cmake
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

# 3.14: FetchContent_MakeAvailable()
cmake_minimum_required(VERSION 3.14...4.4)

set(FETCH_sam3_GIT_TAG "" CACHE STRING
	"git tag to use for fetching sam3"
)
mark_as_advanced(FETCH_sam3_GIT_TAG)
if(NOT FETCH_sam3_GIT_TAG)
	# A commit, not a branch: everybody builds the same sources, and git does
	# not go back to the network once they are there.
	# combo-ncs of our libsam3 fork: the content of its combo branch (upstream
	# libsam3 and our libsam3 fixes), as the usual combo builds take it. Moved
	# when that combo moves (ns-ncs-refresh.sh stops while it is behind).
	set(FETCH_sam3_GIT_TAG
		c4be49d6b94d678ef8ec26ef85826d83140d5faf
	)
endif()

set(FETCH_sam3_SOURCE_DIR "" CACHE PATH
	"local libsam3 sources to build instead of fetching them"
)
if(FETCH_sam3_SOURCE_DIR)
	set(rs_sam3_dir "${FETCH_sam3_SOURCE_DIR}")
else()
	include(FetchContent)
	FetchContent_Declare(sam3
		GIT_REPOSITORY "https://github.com/jolavillette/libsam3.git"
		GIT_TAG ${FETCH_sam3_GIT_TAG}
		GIT_PROGRESS TRUE
	)
	# libsam3 has no CMakeLists.txt: this only brings its sources
	FetchContent_MakeAvailable(sam3)
	set(rs_sam3_dir "${sam3_SOURCE_DIR}")
endif()

# libsam3 is a C file, compiled into libretroshare itself with the flags of
# its toolchain (sysroot, architecture, deployment target, Android target), as
# master's CMake does. Built by libsam3's own Makefile they only got the host's
# compiler: on iOS the library came out for macOS and the app did not link.
if(NOT TARGET sam3::libsam3)
	if(NOT TARGET retroshare)
		message(FATAL_ERROR "Fetchsam3: libsam3 is built into the retroshare target, which does not exist here")
	endif()
	add_library(sam3::libsam3 INTERFACE IMPORTED GLOBAL)
	set_target_properties(sam3::libsam3 PROPERTIES
		INTERFACE_INCLUDE_DIRECTORIES
			"${rs_sam3_dir}/src/libsam3;${rs_sam3_dir}/src/libsam3a"
	)
	if(WIN32)
		set_property(TARGET sam3::libsam3 APPEND PROPERTY
			INTERFACE_LINK_LIBRARIES ws2_32)
	endif()
	# libsam3.c only: RetroShare does not use the asynchronous libsam3a, and both
	# files define TickCount() on macOS, which an archive hid and a link of the
	# two objects into one library refuses.
	set(rs_sam3_sources
		"${rs_sam3_dir}/src/libsam3/libsam3.c"
	)
	target_sources(retroshare PRIVATE ${rs_sam3_sources})
	# libsam3's Makefile builds with -std=gnu99
	set_source_files_properties(${rs_sam3_sources} PROPERTIES
		COMPILE_OPTIONS "-std=gnu99")
endif()
set(sam3_FOUND TRUE)
