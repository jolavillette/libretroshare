#!/bin/bash
#
# Builds the libretroshare core for the iOS application
# Copyright (C) 2026  Retroshare Team <contact@retroshare.cc>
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
# along with this program.  If not, see <http://www.gnu.org/licenses/>.
#
# SPDX-FileCopyrightText: Retroshare Team <contact@retroshare.cc>
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Runs on a Mac with Apple silicon, Xcode and Homebrew (cmake, ninja, doxygen,
# pkg-config, python3). It builds the dependencies the iOS SDK does not ship
# (OpenSSL, SQLCipher, Botan, json-c, the asio headers), then libretroshare
# from this checkout (its CMake fetches the other dependencies), and packs them
# into one static library, with the C header the application calls:
#
#   $RS_IOS_CORE_DIR/include/rsios.h
#   $RS_IOS_CORE_DIR/<platform>/libretroshare-core.a
#
# The application links that folder as ios/RetroShareCore (see
# ios/Flutter/RetroShare.xcconfig in the mobile application).
#
#   misc/iOS/build-ios-core.sh [all|deps|lib|package|openssl|sqlcipher|botan|jsonc|asio]   default: all
#
# Environment:
#   IOS_PLATFORM      simulator (default) or device (arm64 only: no simulator on Intel Macs)
#   IOS_MIN           deployment target (default 14.0, what the application's plugins need)
#   RS_IOS_BUILD_DIR  work folder: downloads, dependencies, build (default ~/rs-ios-build)
#   RS_IOS_CORE_DIR   output folder (default ~/rs-ios-core)
#   JOBS              compile jobs (default: the number of cores); a failed build
#                     step is tried again with one job less, down to one (memory)
#   KEEP_GOING=1      lib step: do not stop at the first failing file
#   RECONFIGURE=0     lib step: keep the previous CMake configuration
#
# "all" builds everything; afterwards "lib" then "package" rebuild the core alone
# and reuse the dependencies of that platform.
#
set -euo pipefail

IOS_PLATFORM="${IOS_PLATFORM:-simulator}"
IOS_MIN="${IOS_MIN:-14.0}"
JOBS="${JOBS:-$(sysctl -n hw.ncpu)}"

SRC="$(cd "$(dirname "$0")/../.." && pwd)"
BUILD_DIR="${RS_IOS_BUILD_DIR:-$HOME/rs-ios-build}"
WORK="$BUILD_DIR/downloads"
PREFIX="$BUILD_DIR/deps-${IOS_PLATFORM}-arm64"
LIB_BUILD="$BUILD_DIR/libretroshare-${IOS_PLATFORM}"
OUT="${RS_IOS_CORE_DIR:-$HOME/rs-ios-core}"

OPENSSL_VERSION="3.5.9"
OPENSSL_SHA256="603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a"
SQLCIPHER_VERSION="4.20.0"
SQLCIPHER_SHA256="38705f51b61ac0636a5fd064f9a77fafabc7227b2aa2513f1b14c8bb1102affc"
BOTAN_VERSION="2.19.5"
BOTAN_SHA256="dfeea0e0a6f26d6724c4af01da9a7b88487adb2d81ba7c72fcaf52db522c9ad4"
JSONC_REPO="https://github.com/json-c/json-c.git"
JSONC_VERSION="json-c-0.18-20240915"
ASIO_REPO="https://github.com/chriskohlhoff/asio.git"
ASIO_VERSION="asio-1-30-2"

case "$IOS_PLATFORM" in
simulator)
	SDK_NAME="iphonesimulator"
	OPENSSL_TARGET="iossimulator-arm64-xcrun"
	MIN_FLAG="-mios-simulator-version-min=${IOS_MIN}"
	;;
device)
	SDK_NAME="iphoneos"
	OPENSSL_TARGET="ios64-xcrun"
	MIN_FLAG="-miphoneos-version-min=${IOS_MIN}"
	;;
*) echo "IOS_PLATFORM must be simulator or device" >&2; exit 1 ;;
esac

[ -d /opt/homebrew/bin ] && export PATH="/opt/homebrew/bin:$PATH"
SDK_PATH="$(xcrun --sdk "$SDK_NAME" --show-sdk-path)"
ARCH_FLAGS="-arch arm64 -isysroot ${SDK_PATH} ${MIN_FLAG}"

mkdir -p "$WORK" "$PREFIX"

say() { echo; echo "=== $* ==="; }

# Runs a build command at -j$JOBS and, on failure, again at one job less, down
# to -j1 (make and ninja resume where they stopped). @J@ in the arguments is
# replaced by the current job count.
with_jobs_fallback()
{
	local j a
	local -a args
	for (( j=JOBS; j>=1; j-- )); do
		args=()
		for a in "$@"; do args+=("${a//@J@/$j}"); done
		echo ">>> ${args[*]}  ($(date +%H:%M:%S))"
		"${args[@]}" && return 0
		echo "!! failed at -j$j" >&2
	done
	return 1
}

verified_download()
{
	local file="$1" sha="$2" url="$3"
	[ -f "$file" ] || curl -L --fail -o "$file" "$url"
	echo "$sha  $file" | shasum -a 256 -c -
}

git_source_get()
{
	local dir="$1" repo="$2" ref="$3"
	if [ ! -d "$dir/.git" ]; then
		rm -rf "$dir"
		git clone --depth 1 --branch "$ref" "$repo" "$dir"
	fi
	git -C "$dir" describe --tags --always
}

# CMAKE_MACOSX_BUNDLE: on iOS CMake makes every executable an app bundle, and
# librnp's install rules for its command line tools have no BUNDLE DESTINATION.
# Those tools are not built anyway: the lib step builds the retroshare target.
ios_cmake()
{
	cmake -G Ninja \
		-DCMAKE_SYSTEM_NAME=iOS \
		-DCMAKE_OSX_SYSROOT="$SDK_NAME" \
		-DCMAKE_OSX_ARCHITECTURES=arm64 \
		-DCMAKE_OSX_DEPLOYMENT_TARGET="$IOS_MIN" \
		-DCMAKE_FIND_ROOT_PATH="$PREFIX" \
		-DCMAKE_PREFIX_PATH="$PREFIX" \
		-DCMAKE_INSTALL_PREFIX="$PREFIX" \
		-DCMAKE_BUILD_TYPE=Release \
		-DCMAKE_MACOSX_BUNDLE=OFF \
		"$@"
}

build_openssl()
{
	say "OpenSSL ${OPENSSL_VERSION} (${OPENSSL_TARGET})"
	cd "$WORK"
	local dir="openssl-${OPENSSL_VERSION}"
	verified_download "$dir.tar.gz" "$OPENSSL_SHA256" \
		"https://www.openssl.org/source/$dir.tar.gz"
	rm -rf "$dir-${IOS_PLATFORM}"
	mkdir "$dir-${IOS_PLATFORM}"
	tar -xf "$dir.tar.gz" -C "$dir-${IOS_PLATFORM}" --strip-components 1
	cd "$dir-${IOS_PLATFORM}"
	# no-shared, no-module: as on Android, the legacy provider is built into
	# libcrypto.a.
	./Configure "$OPENSSL_TARGET" "$MIN_FLAG" \
		no-shared no-module no-tests no-docs no-apps \
		--prefix="$PREFIX" --libdir=lib --openssldir="$PREFIX/etc/ssl"
	with_jobs_fallback make -j@J@
	make install_sw
	ls -l "$PREFIX/lib/libcrypto.a" "$PREFIX/lib/libssl.a"
}

# SQLCipher's own tools turn its source tree into the single file sqlite3.c;
# they run on the Mac, with the Mac's compiler. Only sqlite3.c is compiled for
# iOS. Installed the way libretroshare looks for it: libsqlcipher.a and
# sqlcipher/sqlite3.h. Same version and options as the Android toolchain
# (misc/Android/prepare-toolchain-clang.sh).
build_sqlcipher()
{
	say "SQLCipher ${SQLCIPHER_VERSION}"
	[ -f "$PREFIX/lib/libcrypto.a" ] || { echo "OpenSSL first: $PREFIX/lib/libcrypto.a is missing" >&2; exit 1; }
	cd "$WORK"
	local dir="sqlcipher-${SQLCIPHER_VERSION}"
	verified_download "$dir.tar.gz" "$SQLCIPHER_SHA256" \
		"https://github.com/sqlcipher/sqlcipher/archive/v${SQLCIPHER_VERSION}.tar.gz"
	rm -rf "$dir-${IOS_PLATFORM}"
	mkdir "$dir-${IOS_PLATFORM}"
	tar -xf "$dir.tar.gz" -C "$dir-${IOS_PLATFORM}" --strip-components 1
	cd "$dir-${IOS_PLATFORM}"
	./configure
	make sqlite3.c
	# shellcheck disable=SC2086
	xcrun --sdk "$SDK_NAME" clang $ARCH_FLAGS -c -O2 -DNDEBUG \
		-DSQLITE_HAS_CODEC -DSQLITE_TEMP_STORE=2 \
		-DSQLITE_EXTRA_INIT=sqlcipher_extra_init \
		-DSQLITE_EXTRA_SHUTDOWN=sqlcipher_extra_shutdown \
		-DSQLCIPHER_CRYPTO_OPENSSL \
		-DSQLITE_THREADSAFE=1 -DHAVE_USLEEP=1 \
		-DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_FTS3_PARENTHESIS \
		-DSQLITE_OMIT_LOAD_EXTENSION \
		-I"$PREFIX/include" \
		-o sqlite3.o sqlite3.c
	rm -f libsqlcipher.a
	xcrun --sdk "$SDK_NAME" ar rcs libsqlcipher.a sqlite3.o
	mkdir -p "$PREFIX/lib" "$PREFIX/include/sqlcipher"
	cp libsqlcipher.a "$PREFIX/lib/"
	cp sqlite3.h "$PREFIX/include/sqlcipher/"
	ls -l "$PREFIX/lib/libsqlcipher.a" "$PREFIX/include/sqlcipher/sqlite3.h"
}

build_botan()
{
	say "Botan ${BOTAN_VERSION}"
	cd "$WORK"
	local dir="Botan-${BOTAN_VERSION}"
	verified_download "$dir.tar.xz" "$BOTAN_SHA256" \
		"https://botan.randombit.net/releases/$dir.tar.xz"
	rm -rf "$dir-${IOS_PLATFORM}"
	mkdir "$dir-${IOS_PLATFORM}"
	tar -xf "$dir.tar.xz" -C "$dir-${IOS_PLATFORM}" --strip-components 1
	cd "$dir-${IOS_PLATFORM}"
	python3 ./configure.py --os=ios --cpu=arm64 --cc=clang \
		--cc-abi-flags="$ARCH_FLAGS" \
		--disable-shared-library --without-documentation \
		--build-targets=static \
		--prefix="$PREFIX"
	with_jobs_fallback make -j@J@
	make install
	ls -l "$PREFIX"/lib/libbotan-2.a
}

build_jsonc()
{
	say "json-c ${JSONC_VERSION}"
	cd "$WORK"
	git_source_get json-c "$JSONC_REPO" "$JSONC_VERSION"
	rm -rf "json-c-build-${IOS_PLATFORM}"
	ios_cmake -S json-c -B "json-c-build-${IOS_PLATFORM}" \
		-DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF -DDISABLE_WERROR=ON \
		-DDISABLE_EXTRA_LIBS=ON -DBUILD_APPS=OFF
	with_jobs_fallback cmake --build "json-c-build-${IOS_PLATFORM}" -j@J@
	cmake --install "json-c-build-${IOS_PLATFORM}"
}

build_asio()
{
	say "asio ${ASIO_VERSION} (headers)"
	cd "$WORK"
	git_source_get asio "$ASIO_REPO" "$ASIO_VERSION"
	mkdir -p "$PREFIX/include"
	cp -R asio/asio/include/asio asio/asio/include/asio.hpp "$PREFIX/include/"
	ls "$PREFIX/include/asio.hpp"
}

build_lib()
{
	say "libretroshare ($SRC, $(git -C "$SRC" describe --tags --always 2>/dev/null || echo 'no git'))"
	[ -f "$SRC/src/rs_ios/rsios.h" ] || { echo "$SRC has no src/rs_ios: these sources have no iOS entry points" >&2; exit 1; }
	local keep=""
	[ "${KEEP_GOING:-0}" = "1" ] && keep="-k 0"
	[ "${RECONFIGURE:-1}" = "1" ] && rm -rf "$LIB_BUILD"
	ios_cmake -S "$SRC" -B "$LIB_BUILD" \
		-DRS_LIBRETROSHARE_STATIC=ON \
		-DRS_WARN_DEPRECATED=OFF -DRS_WARN_LESS=ON \
		-DRS_RNPLIB=ON \
		-DRS_JSON_API=ON \
		-DRS_SQLCIPHER=ON \
		-DRS_DH_PRIME_INIT_CHECK=OFF \
		-DRS_MINIUPNPC=OFF \
		-DRS_BRODCAST_DISCOVERY=ON
	# shellcheck disable=SC2086
	with_jobs_fallback cmake --build "$LIB_BUILD" --target retroshare -j@J@ -- $keep
	find "$LIB_BUILD" -name "*.a" -exec ls -l {} +
}

# One static library per platform holding the core and everything it needs
# that the SDK does not ship, plus the C header: what the application links.
build_package()
{
	say "package (${IOS_PLATFORM}) in $OUT"
	mkdir -p "$OUT/include" "$OUT/${IOS_PLATFORM}"
	cp "$SRC/src/rs_ios/rsios.h" "$OUT/include/"
	# A dependency is built in its usual folder, or under _deps/<name>-build when
	# the library fetches it with FetchContent. libsam3 is a separate archive only
	# when it is built as an external project; otherwise it is inside
	# libretroshare.a.
	pick() { if [ -f "$LIB_BUILD/$1" ] || [ ! -f "$LIB_BUILD/_deps/$2" ]; then echo "$LIB_BUILD/$1"; else echo "$LIB_BUILD/_deps/$2"; fi; }
	local sam3=()
	[ -f "$LIB_BUILD/sam3_external-prefix/src/sam3_external/libsam3.a" ] && sam3=("$LIB_BUILD/sam3_external-prefix/src/sam3_external/libsam3.a")
	libtool -static -o "$OUT/${IOS_PLATFORM}/libretroshare-core.a" \
		"$LIB_BUILD/libretroshare.a" \
		"$(pick bitdht/libbitdht.a bitdht-build/libbitdht.a)" \
		"$(pick librnp/src/lib/librnp.a rnp-build/src/lib/librnp.a)" \
		"$(pick librnp/src/libsexpp/libsexpp.a rnp-build/src/libsexpp/libsexpp.a)" \
		"$(pick restbed/librestbed.a restbed-build/librestbed.a)" \
		"$(pick udp-discovery-cpp/libudp-discovery.a udp-discovery-cpp-build/libudp-discovery.a)" \
		${sam3[@]+"${sam3[@]}"} \
		"$PREFIX/lib/libbotan-2.a" "$PREFIX/lib/libjson-c.a" \
		"$PREFIX/lib/libsqlcipher.a" \
		"$PREFIX/lib/libssl.a" "$PREFIX/lib/libcrypto.a" 2>&1 | grep -v "has no symbols" || true
	ls -l "$OUT/${IOS_PLATFORM}/libretroshare-core.a" "$OUT/include/rsios.h"
}

step="${1:-all}"
case "$step" in
openssl)   build_openssl ;;
sqlcipher) build_sqlcipher ;;
botan)     build_botan ;;
jsonc)     build_jsonc ;;
asio)      build_asio ;;
deps)      build_openssl; build_sqlcipher; build_botan; build_jsonc; build_asio ;;
lib)       build_lib ;;
package)   build_package ;;
all)       build_openssl; build_sqlcipher; build_botan; build_jsonc; build_asio; build_lib; build_package ;;
*) echo "unknown step $step" >&2; exit 1 ;;
esac
