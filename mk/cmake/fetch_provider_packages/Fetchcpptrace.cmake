## ------------------------------------------------------------------------- ##
 # mk/cmake/fetch_provider_packages/Fetchcpptrace.cmake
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

# 3.11: FetchContent
# 3.14: FetchContent_MakeAvailable()
cmake_minimum_required(VERSION 3.14...4.4)

set(FETCH_cpptrace_GIT_TAG "" CACHE STRING
	"git tag to use for fetching cpptrace"
)
mark_as_advanced(FETCH_cpptrace_GIT_TAG)
if(NOT FETCH_cpptrace_GIT_TAG)
	# A commit, not a branch: everybody builds the same sources, and git does
	# not go back to the network once they are there.
	# Tag v0.3.1, the version RetroShare master fetches.
	set(FETCH_cpptrace_GIT_TAG
		e1f91f18774d04d05bfbd1b37306b87573b4a99c
	)
endif()

include(FetchContent)
FetchContent_Declare(cpptrace
	GIT_REPOSITORY https://github.com/jeremy-rifkin/cpptrace.git
	GIT_TAG ${FETCH_cpptrace_GIT_TAG}
	GIT_PROGRESS TRUE
	EXCLUDE_FROM_ALL
)
# Always link cpptrace (and the libdwarf it fetches) statically into
# libretroshare. Both default to BUILD_SHARED_LIBS, which is ON when
# libretroshare itself is shared (Windows): they then come out as DLLs that
# nothing deploys next to the executable, and it refuses to start.
set(fetch_cpptrace_build_shared_libs ${BUILD_SHARED_LIBS})
set(BUILD_SHARED_LIBS OFF)
set(CPPTRACE_BUILD_SHARED OFF CACHE BOOL "cpptrace as a static library" FORCE)
FetchContent_MakeAvailable(cpptrace)
set(BUILD_SHARED_LIBS ${fetch_cpptrace_build_shared_libs})
unset(fetch_cpptrace_build_shared_libs)
set(cpptrace_FOUND TRUE)
