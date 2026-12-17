## ------------------------------------------------------------------------- ##
 # mk/cmake/fetch_provider_packages/Fetchrnp.cmake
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

include(FetchContent)

set(FETCH_rnp_GIT_TAG "" CACHE STRING
	"git tag to use for fetching rnp"
)
mark_as_advanced(FETCH_rnp_GIT_TAG)
if(NOT FETCH_rnp_GIT_TAG)
	# A commit, not a branch: everybody builds the same sources, and git does
	# not go back to the network once they are there.
	# RetroShare's librnp submodule.
	set(FETCH_rnp_GIT_TAG
		62f0f4ed46849f76f1e9220221c51fc7f9d4da18
	)
endif()

FetchContent_Declare(rnp
	GIT_REPOSITORY "https://github.com/rnpgp/rnp.git"
	GIT_TAG ${FETCH_rnp_GIT_TAG}
	GIT_PROGRESS TRUE
	EXCLUDE_FROM_ALL
)
# rnp's test suite is not needed here, and configuring it downloads googletest.
set(fetch_rnp_build_testing ${BUILD_TESTING})
set(BUILD_TESTING OFF)
# rnp's man pages are not needed here either. Left on "Auto", rnp builds them
# when asciidoctor is installed, and its rule for them refuses sources that are
# outside the top-level source directory, which is where a build directory of
# its own puts the fetched rnp. ENABLE_DOC is a cache entry of rnp: created
# here first, and shadowed by a variable in case an older value is in the cache.
set(ENABLE_DOC Off CACHE STRING "rnp: build its documentation")
set(ENABLE_DOC Off)
## RFC 9580 (v6 keys) is not used by RetroShare. rnp turns it on by default
## (rnp bec6f958) with OpenSSL 3 or Botan 3.6 and newer, and off with an older
## Botan; keep it off so every platform builds the same rnp.
set(ENABLE_CRYPTO_REFRESH OFF CACHE BOOL "Disable librnp RFC 9580 support" FORCE)
## Post-quantum algorithms are not used either. rnp turns them on by default
## (rnp bfccc49b) with Botan 3.10 and newer or OpenSSL 3.5 and newer; same reason.
set(ENABLE_PQC Off CACHE STRING "Disable librnp post-quantum support" FORCE)
FetchContent_MakeAvailable(rnp)
unset(ENABLE_DOC)
set(BUILD_TESTING ${fetch_rnp_build_testing})
unset(fetch_rnp_build_testing)
set(rnp_FOUND TRUE)

add_library(rnp::librnp ALIAS librnp)
