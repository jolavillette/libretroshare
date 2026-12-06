#!/bin/bash

# Script to prepare RetroShare Android package building toolchain
#
# Copyright (C) 2016-2026  Gioacchino Mazzurco <gio@retroshare.cc>
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the
# Free Software Foundation, version 3.
#
# This program is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
# FITNESS FOR A PARTICULAR PURPOSE.
# See the GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License along
# with this program. If not, see <https://www.gnu.org/licenses/>
#
# SPDX-FileCopyrightText: Retroshare Team <contact@retroshare.cc>
# SPDX-License-Identifier: AGPL-3.0-only

## In theory if something goes unexpected fail early to detect and debug easier,
## in practice this is unreliable once `while` loop and functions are involved
## so do not forget to do proper error handling
set -o errexit
set -o errtrace

## Define default value for variable, take two arguments, $1 variable name,
## $2 default variable value, if the variable is not already define define it
## with default value.
function define_default_value()
{
	VAR_NAME="${1}"
	DEFAULT_VALUE="${2}"

	[ -z "${!VAR_NAME}" ] && export ${VAR_NAME}="${DEFAULT_VALUE}" || true
}

## You are supposed to provide the following variables according to your system setup
define_default_value ANDROID_SDK_PATH "/opt/android-sdk/"
define_default_value ANDROID_NDK_ARCH "arm64"
define_default_value ANDROID_PLATFORM_VER "21"
define_default_value NATIVE_LIBS_TOOLCHAIN_PATH "${HOME}/Builds/android-toolchains/retroshare-android-${ANDROID_PLATFORM_VER}-${ANDROID_NDK_ARCH}/"
define_default_value HOST_NUM_CPU $(nproc)

define_default_value ANDROID_CMD_TOOLS_VERSION "8092744"
define_default_value ANDROID_CMD_TOOLS_SHA256 d71f75333d79c9c6ef5c39d3456c6c58c613de30e6a751ea0dbd433e8f8b9cbf
define_default_value ANDROID_SDK_VERSION "29.0.3"
define_default_value ANDROID_NDK_VERSION "29.0.14206865"
define_default_value ANDROID_NDK_PATH "${ANDROID_SDK_PATH}/ndk/${ANDROID_NDK_VERSION}/"

define_default_value BZIP2_SOURCE_VERSION "1.0.8"
define_default_value BZIP2_SOURCE_SHA256 ab5a03176ee106d3f0fa90e381da478ddae405918153cca248e682cd0c4a2269

# 3.5 is the long-term support series (supported until 2030-04-08).
define_default_value OPENSSL_SOURCE_VERSION "3.5.9"
define_default_value OPENSSL_SOURCE_SHA256 603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a

define_default_value SQLITE_SOURCE_YEAR "2026"
define_default_value SQLITE_SOURCE_VERSION "3530200"
define_default_value SQLITE_SOURCE_SHA256 588ad51949419a56ebe81fe56193d510c559eb94c9a57748387860b5d3069316

define_default_value SQLCIPHER_SOURCE_VERSION "4.20.0"
define_default_value SQLCIPHER_SOURCE_SHA256 38705f51b61ac0636a5fd064f9a77fafabc7227b2aa2513f1b14c8bb1102affc

define_default_value LIBUPNP_SOURCE_VERSION "1.8.4"
define_default_value LIBUPNP_SOURCE_SHA256 976c3e4555604cdd8391ed2f359c08c9dead3b6bf131c24ce78e64d6669af2ed

## TODO: Report that 4.8 doesn't compile for Android and test newer versions
define_default_value RESTBED_SOURCE_REPO "https://github.com/Corvusoft/restbed.git"
define_default_value RESTBED_SOURCE_VERSION f74f9329dac82e662c1d570b7cd72c192b729eb4

define_default_value UDP_DISCOVERY_CPP_SOURCE "https://github.com/truvorskameikin/udp-discovery-cpp.git"
define_default_value UDP_DISCOVERY_CPP_VERSION "develop"

define_default_value XAPIAN_SOURCE_VERSION "1.4.29"
define_default_value XAPIAN_SOURCE_SHA256 c55c9bc8613ad3ec2c218eafca088c218ab7cddcba7ef08f3af0e542f4e521bc

define_default_value RAPIDJSON_SOURCE_REPO https://github.com/Tencent/rapidjson.git
# Not the commit of RetroShare's supportlibs/rapidjson submodule: that one is
# 1.1.0 (2016), whose GenericStringRef::operator= assigns a const member,
# which the NDK's clang rejects. A commit of its master instead.
define_default_value RAPIDJSON_SOURCE_VERSION 297637bc0a0f00dc504dbc1a47ebdaa577f8ae19

define_default_value MINIUPNPC_SOURCE_VERSION "2.1.20190625"
define_default_value MINIUPNPC_SOURCE_SHA256 8723f5d7fd7970de23635547700878cd29a5c2bb708b5e5475b2d1d2510317fb

# zlib and libpng versions walks toghether
define_default_value ZLIB_SOURCE_VERSION "1.3.2"
define_default_value ZLIB_SOURCE_SHA256 d7a0654783a4da529d1bb793b7ad9c3318020af77667bcae35f95d0e42a792f3

define_default_value LIBPNG_SOURCE_VERSION "1.6.58"
define_default_value LIBPNG_SOURCE_SHA256 28eb403f51f0f7405249132cecfe82ea5c0ef97f1b32c5a65828814ae0d34775

define_default_value LIBJPEG_SOURCE_VERSION "9e"
define_default_value LIBJPEG_SOURCE_SHA256 4077d6a6a75aeb01884f708919d25934c93305e49f7e3f36db9129320e6f4f3d

define_default_value TIFF_SOURCE_VERSION "4.7.1"
define_default_value TIFF_SOURCE_SHA256 b92017489bdc1db3a4c97191aa4b75366673cb746de0dce5d7a749d5954681ba

define_default_value CIMG_SOURCE_VERSION "3.7.6"
define_default_value CIMG_SOURCE_SHA256 ff1711da822b2b5f3bb68eed7c9b6b6c9391a7865ef6e34cf3e05659834ff0f3

#define_default_value PHASH_SOURCE_REPO "https://github.com/RetroShare/pHash.git"
define_default_value PHASH_SOURCE_REPO "https://github.com/aetilius/pHash.git"
# No release and no RetroShare submodule to follow: a commit of its master.
define_default_value PHASH_SOURCE_VERSION e5bdad184f88c6d0e43f188c634b5e2e10ab7779

define_default_value MVPTREE_SOURCE_REPO "https://github.com/starkdg/mvptree.git"
define_default_value MVPTREE_SOURCE_VERSION origin/master

define_default_value BOTAN_SOURCE_VERSION "2.19.5"
define_default_value BOTAN_SOURCE_SHA256 dfeea0e0a6f26d6724c4af01da9a7b88487adb2d81ba7c72fcaf52db522c9ad4

define_default_value JSONC_SOURCE_REPO "https://github.com/json-c/json-c.git"
define_default_value JSONC_SOURCE_VERSION "json-c-0.18-20240915"

define_default_value LIBRNP_SOURCE_REPO "https://github.com/rnpgp/rnp.git"
# Same commit as RetroShare's supportlibs/librnp submodule, so Android runs the
# rnp every desktop build runs. Move both together.
define_default_value LIBRNP_SOURCE_VERSION db6ec5ae32de2de551dfb512f8c18e4d5eb7603e

define_default_value REPORT_DIR "$(pwd)/$(basename ${NATIVE_LIBS_TOOLCHAIN_PATH})_build_report/"

define_default_value RS_SRC_DIR "$(realpath $(dirname $BASH_SOURCE)/../../)"
define_default_value RS_EXTRA_CMAKE_OPTS ""

# Debug or Release we should give support at least at those two builds type
define_default_value TOOLCHAIN_BUILD_TYPE Release

cArch=""
eABI=""
compilerTriple=""

case "${ANDROID_NDK_ARCH}" in
"arm")
	echo "ANDROID_NDK_ARCH=${ANDROID_NDK_ARCH} not supported anymore EOL"
	exit 1
	;;
"arm64")
	cArch="aarch64"
	eABI=""
	compilerTriple="aarch64-linux-android"
	;;
"x86")
	echo "ANDROID_NDK_ARCH=${ANDROID_NDK_ARCH} not supported yet"
	exit 1
	cArch="i686"
	eABI=""
	compilerTriple="??"
	;;
"x86_64")
	echo "ANDROID_NDK_ARCH=${ANDROID_NDK_ARCH} not supported yet"
	exit 1
	cArch="??"
	eABI=""
	compilerTriple="??"
esac

export SYSROOT="${NATIVE_LIBS_TOOLCHAIN_PATH}/sysroot/"
export PREFIX="${SYSROOT}/usr/"
export CC="${NATIVE_LIBS_TOOLCHAIN_PATH}/bin/${compilerTriple}${ANDROID_PLATFORM_VER}-clang"
export CXX="${NATIVE_LIBS_TOOLCHAIN_PATH}/bin/${compilerTriple}${ANDROID_PLATFORM_VER}-clang++"
export AR="${NATIVE_LIBS_TOOLCHAIN_PATH}/bin/llvm-ar"
export RANLIB="${NATIVE_LIBS_TOOLCHAIN_PATH}/bin/llvm-ranlib"
# More interesting GNU Make variables at http://www.gnu.org/software/make/manual/make.html#Implicit-Variables

# Used to instruct cmake to explicitely ignore host libraries
export HOST_IGNORE_PREFIX="/usr/"

## $1 filename, $2 sha256 hash
function check_sha256()
{
	echo ${2} "${1}" | sha256sum -c &> /dev/null
}

## $1 filename
gentoo_disturl()
{
	local base="https://distfiles.gentoo.org/distfiles"
	local file="${1}"
	local dir="$(printf '%s' "$file" | b2sum | cut -c1-2)"
	printf '%s/%s/%s\n' "$base" "$dir" "$file"
}

## $1 filename, $2 sha256 hash, $3 url
function verified_download()
{
	FILENAME="$1"
	SHA256="$2"
	URL="$3"

	check_sha256 "${FILENAME}" "${SHA256}" ||
	{
		rm -rf "${FILENAME}"

		wget -O "${FILENAME}" "$URL" ||
		{
			mRet=$?
			echo "Failed downloading ${FILENAME} from $URL"
			return $mRet
		}

		check_sha256 "${FILENAME}" "${SHA256}" ||
		{
			mRet=$?
			echo "SHA256 mismatch for ${FILENAME} from ${URL} expected sha256 ${SHA256} got $(sha256sum ${FILENAME} | awk '{print $1}')"
			return $mRet
		}
	}

	return 0
}

# This function is the result of reading and testing many many stuff be very
# careful editing it
function andro_cmake()
{
# Using android.toolchain.cmake as documented here
# https://developer.android.com/ndk/guides/cmake seens to break more things then
# it fixes :-\

	cmakeProc=""
	case "${ANDROID_NDK_ARCH}" in
	"arm64")
		cmakeProc="aarch64"
	;;
	"x86")
		cmakeProc="i686"
	;;
	"x86_64")
		cmakeProc="x86_64"
	;;
	*)
		echo "Unhandled NDK architecture ${ANDROID_NDK_ARCH}"
		return 1
	;;
	esac

	_hi="$HOST_IGNORE_PREFIX"

	cmakeBuildType=""
	[ "$TOOLCHAIN_BUILD_TYPE" == "" ] ||
		cmakeBuildType="-DCMAKE_BUILD_TYPE=$TOOLCHAIN_BUILD_TYPE"

	cmakeOptimizationsOpt=""
	cmakeDebugOptions=""
	case "$TOOLCHAIN_BUILD_TYPE" in
	"Release"|"RelWithDebInfo")
		cmakeOptimizationsOpt="-DCMAKE_INTERPROCEDURAL_OPTIMIZATION=ON"
		cmakeDebugOptions="-DRS_SPLIT_DEBUG=ON"
		;;
	esac

	# FindPkgConfig adds the sysroot to PKG_CONFIG_PATH (from CMAKE_PREFIX_PATH),
	# but pkg-config still falls back on the host's default directories, and a
	# PKG_CONFIG_PATH set on the host is searched before the sysroot: either way
	# pkg_check_modules could hand a host library to a cross build.
	PKG_CONFIG_PATH="" \
	PKG_CONFIG_LIBDIR="${PREFIX}/lib/pkgconfig" \
	cmake \
		$cmakeBuildType $cmakeCompileOptions $cmakeDebugOptions \
		-DCMAKE_C_COMPILER_AR=$AR \
		-DCMAKE_C_COMPILER_RANLIB=$RANLIB \
		-DCMAKE_SYSTEM_PROCESSOR=$cmakeProc \
		-DCMAKE_POSITION_INDEPENDENT_CODE=ON \
		-DCMAKE_PREFIX_PATH="${PREFIX}" \
		-DCMAKE_SYSTEM_PREFIX_PATH="${PREFIX}" \
		-DCMAKE_INCLUDE_PATH="${PREFIX}/include" \
		-DCMAKE_SYSTEM_INCLUDE_PATH="${PREFIX}/include" \
		-DCMAKE_LIBRARY_PATH="${PREFIX}/lib" \
		-DCMAKE_SYSTEM_LIBRARY_PATH="${PREFIX}/lib" \
		-DCMAKE_INSTALL_PREFIX="${PREFIX}" \
		-DCMAKE_IGNORE_PATH="$_hi/include;$_hi/lib;$_hi/lib64" \
		$@

	# It is probably ok to do not touch CMAKE_PROGRAM_PATH and
	# CMAKE_SYSTEM_PROGRAM_PATH
}

function git_source_get()
{
	sourceDir="$1" ; shift #$1
	sourceRepo="$1"  ; shift  #$2
	sourceVersion="$1"  ; shift  #$3
	# extra paramethers are treated as submodules

	[ -d "$sourceDir" ] &&
	{
		pushd "$sourceDir"
		actUrl="$(git remote get-url origin)"
		[ "$actUrl" != "$sourceRepo" ] && rm -rf "${sourceDir}"
		popd
	} || true

	[ -d $sourceDir ] || git clone "$sourceRepo" "$sourceDir"
	pushd $sourceDir
	
	git fetch --all || return $?
	git reset --hard ${sourceVersion} || return $?

	while [ "$1" != "" ] ; do
		git submodule update --init "$1" || return $?
		pushd "$1"                       || return $?
		git reset --hard                 || return $?
		shift
		popd
	done

	popd
}

declare -A TASK_REGISTER

function task_register()
{
	TASK_REGISTER[$1]=true
}

function task_unregister()
{
	# we may simply wipe them but we could benefit from keeping track of
	# unregistered tasks too
	TASK_REGISTER[$1]=false
}

function task_logfile()
{
	echo "$REPORT_DIR/$1.log"
}

function task_run()
{
	mTask="$1" ; shift

	[ "${TASK_REGISTER[$mTask]}" != "true" ] &&
	{
		echo "Attempt to run not registered task $mTask $@"
		return 1
	}

	logFile="$(task_logfile $mTask)"
	if [ -f "$logFile" ] ; then
		echo "Task $mTask already run more details at $logFile"
	else
		date | tee > "$logFile"
		$mTask $@ |& tee --append "$logFile"
		mRetval="${PIPESTATUS[0]}"
		echo "Task $mTask return ${mRetval} more details at $logFile"
		date | tee --append "$logFile"
		return ${mRetval}
	fi
}

function task_zap()
{
	rm -f "$(task_logfile $1)"
}

task_register install_android_sdk
install_android_sdk()
{
# old SDK manager has been deprecated use new cmdline-tools as per
# https://stackoverflow.com/a/65782803
# https://developer.android.com/studio#command-tools

	tFile="commandlinetools-linux-${ANDROID_CMD_TOOLS_VERSION}_latest.zip"

	verified_download "${tFile}" "${ANDROID_CMD_TOOLS_SHA256}" \
		"https://dl.google.com/android/repository/${tFile}" || return $?

	unzip "${tFile}"  || return $?
	rm -rf "$ANDROID_SDK_PATH"
	CMD_TOOLS_DIR="$ANDROID_SDK_PATH/cmdline-tools/latest/"
	mkdir -p "$CMD_TOOLS_DIR"
	rm -rf "$CMD_TOOLS_DIR"
	mv --verbose cmdline-tools/ "$CMD_TOOLS_DIR"

	ANDROID_SDK_MANAGER="$CMD_TOOLS_DIR/bin/sdkmanager --sdk_root=$ANDROID_SDK_PATH"

	# Install Android SDK
	yes | $ANDROID_SDK_MANAGER --licenses && \
		$ANDROID_SDK_MANAGER --update
	$ANDROID_SDK_MANAGER "platforms;android-$ANDROID_PLATFORM_VER"
	$ANDROID_SDK_MANAGER "build-tools;$ANDROID_SDK_VERSION"
	$ANDROID_SDK_MANAGER "ndk;$ANDROID_NDK_VERSION"
}

## More information available at https://android.googlesource.com/platform/ndk/+/ics-mr0/docs/STANDALONE-TOOLCHAIN.html
task_register bootstrap_toolchain
bootstrap_toolchain()
{
	NDK_TC="${ANDROID_NDK_PATH}/toolchains/llvm/prebuilt/linux-x86_64"

	rm -rf "${NATIVE_LIBS_TOOLCHAIN_PATH}"
	cp --archive --verbose \
		"${NDK_TC}" "${NATIVE_LIBS_TOOLCHAIN_PATH}"  || return $?

	mkdir -p "${SYSROOT}/usr/lib" "${SYSROOT}/usr/include"  || return $?
}

## More information available at retroshare://file?name=Android%20Native%20Development%20Kit%20Cookbook.pdf&size=29214468&hash=0123361c1b14366ce36118e82b90faf7c7b1b136
task_register build_bzlib
build_bzlib()
{
	B_dir="bzip2-${BZIP2_SOURCE_VERSION}"
	D_file="$B_dir.tar.gz"

	rm -rf $B_dir
	verified_download $B_dir.tar.gz $BZIP2_SOURCE_SHA256 \
		$(gentoo_disturl "${D_file}") || return $?

	tar -xf $D_file || return $?
	pushd $B_dir || return $?
	sed -i "/^CC=.*/d" Makefile || return $?
	sed -i "/^AR=.*/d" Makefile || return $?
	sed -i "/^RANLIB=.*/d" Makefile || return $?
	sed -i "/^LDFLAGS=.*/d" Makefile || return $?
	sed -i "s/^all: libbz2.a bzip2 bzip2recover test/all: libbz2.a bzip2 bzip2recover/" Makefile \
		|| return $?
	make -j${HOST_NUM_CPU} || return $?
	make install PREFIX=${PREFIX} || return $?
#	sed -i "/^CC=.*/d" Makefile-libbz2_so
#	make -f Makefile-libbz2_so -j${HOST_NUM_CPU}
#	cp libbz2.so.1.0.6 ${SYSROOT}/usr/lib/libbz2.so
	popd
}

## More information available at http://doc.qt.io/qt-5/opensslsupport.html
## The following article might be interesting for future updates
## https://proandroiddev.com/tutorial-compile-openssl-to-1-1-1-for-android-application-87137968fee
task_register build_openssl
build_openssl()
{
	B_dir="openssl-${OPENSSL_SOURCE_VERSION}"
	rm -rf $B_dir

	verified_download $B_dir.tar.gz $OPENSSL_SOURCE_SHA256 \
		https://www.openssl.org/source/$B_dir.tar.gz || return $?

	tar -xf $B_dir.tar.gz || return $?
	pushd $B_dir
## We link openssl statically to avoid android silently sneaking in his own
## version of libssl.so (we noticed this because it had some missing symbol
## that made RS crash), the crash in some android version is only one of the
## possible problems the fact that android insert his own binary libssl.so pose
## non neglegible security concerns.
	local oTarget
	case "${ANDROID_NDK_ARCH}" in
	arm64)  oTarget="android-arm64" ;;
	arm)    oTarget="android-arm" ;;
	x86)    oTarget="android-x86" ;;
	x86_64) oTarget="android-x86_64" ;;
	*) echo "build_openssl: unsupported ANDROID_NDK_ARCH=${ANDROID_NDK_ARCH}" ; return 1 ;;
	esac

	# OpenSSL's android-* targets enable its assembly (ARMv8 crypto
	# extensions on arm64); a linux-generic target is plain C. They locate the
	# NDK through ANDROID_NDK_ROOT and want the NDK's own clang first in PATH:
	# they pick <triple><api>-clang from there, so the CC exported above is
	# not used. make needs the same PATH.
	# no-shared: static only, see above.
	# no-module: the legacy provider (CAST5, IDEA, RIPEMD160) is built into
	# libcrypto.a instead of a legacy.so nobody would ship in the APK; rnp
	# needs it to read secret keys protected with CAST5, as old RetroShare
	# profiles are.
	(
		export ANDROID_NDK_ROOT="${ANDROID_NDK_PATH}"
		export PATH="${ANDROID_NDK_PATH}/toolchains/llvm/prebuilt/linux-x86_64/bin:${PATH}"
		./Configure ${oTarget} -D__ANDROID_API__=${ANDROID_PLATFORM_VER} \
			no-shared no-module no-tests no-docs -fPIC \
			--prefix="${PREFIX}" --libdir=lib \
			--openssldir="${SYSROOT}/etc/ssl" || exit $?
		make -j${HOST_NUM_CPU} || exit $?
		make install_sw || exit $?
	) || return $?
	popd
}

task_register build_sqlite
build_sqlite()
{
	B_dir="sqlite-autoconf-${SQLITE_SOURCE_VERSION}"
	rm -rf $B_dir

	verified_download $B_dir.tar.gz $SQLITE_SOURCE_SHA256 \
		https://www.sqlite.org/${SQLITE_SOURCE_YEAR}/$B_dir.tar.gz || return $?

	tar -xf $B_dir.tar.gz || return $?
	pushd $B_dir || return $?
	./configure --prefix="${PREFIX}" --host=${cArch}-linux || return $?
	make -j${HOST_NUM_CPU} || return $?
	make install || return $?
	rm -f ${PREFIX}/lib/libsqlite3.so*
	popd

	ls -al "${PREFIX}/include/sqlite3.h" || return $?
	ls -al "${PREFIX}/lib/libsqlite3.a"  || return $?
}

task_register build_sqlcipher
build_sqlcipher()
{
	task_run build_openssl || return $?

	B_dir="sqlcipher-${SQLCIPHER_SOURCE_VERSION}"
	rm -rf $B_dir

	T_file="${B_dir}.tar.gz"

	verified_download $T_file $SQLCIPHER_SOURCE_SHA256 \
		https://github.com/sqlcipher/sqlcipher/archive/v${SQLCIPHER_SOURCE_VERSION}.tar.gz \
		|| return $?

	tar -xf $T_file || return $?
	pushd $B_dir || return $?

## SQLCipher's own tools turn its source tree into the single file sqlite3.c.
## They run on the build machine, so that step uses the host compiler, without
## the Android one this script exports. Only sqlite3.c is compiled for Android.
	env -u CC -u CXX -u AR -u RANLIB ./configure || return $?
	env -u CC -u CXX -u AR -u RANLIB make sqlite3.c || return $?

## SQLITE_HAS_CODEC, SQLITE_TEMP_STORE and the two SQLITE_EXTRA_* are what
## SQLCipher requires, with OpenSSL as its cryptographic provider.
## FTS4 as in the SQLite build it replaces. No run time loadable extensions.
	"${CC}" -c -O2 -fPIC -DNDEBUG \
		-DSQLITE_HAS_CODEC -DSQLITE_TEMP_STORE=2 \
		-DSQLITE_EXTRA_INIT=sqlcipher_extra_init \
		-DSQLITE_EXTRA_SHUTDOWN=sqlcipher_extra_shutdown \
		-DSQLCIPHER_CRYPTO_OPENSSL \
		-DSQLITE_THREADSAFE=1 -DHAVE_USLEEP=1 \
		-DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_FTS3_PARENTHESIS \
		-DSQLITE_OMIT_LOAD_EXTENSION \
		-I"${PREFIX}/include" \
		-o sqlite3.o sqlite3.c || return $?
	rm -f libsqlcipher.a
	"${AR}" rcs libsqlcipher.a sqlite3.o || return $?

## Installed the way libretroshare looks for it: libsqlcipher.a and
## sqlcipher/sqlite3.h, apart from a plain SQLite in the same prefix.
	mkdir -p "${PREFIX}/lib" "${PREFIX}/include/sqlcipher" || return $?
	cp libsqlcipher.a "${PREFIX}/lib/" || return $?
	cp sqlite3.h "${PREFIX}/include/sqlcipher/" || return $?
	popd

	ls -al "${PREFIX}/include/sqlcipher/sqlite3.h" || return $?
	ls -al "${PREFIX}/lib/libsqlcipher.a"          || return $?
}

task_register build_libupnp
build_libupnp()
{
	B_dir="pupnp-release-${LIBUPNP_SOURCE_VERSION}"
	B_ext=".tar.gz"
	B_file="${B_dir}${B_ext}"
	rm -rf $B_dir

	verified_download $B_file $LIBUPNP_SOURCE_SHA256 \
		https://github.com/mrjimenez/pupnp/archive/release-${LIBUPNP_SOURCE_VERSION}${B_ext} \
		|| return $?

	tar -xf $B_file || return $?
	pushd $B_dir || return $?
	./bootstrap || return $?
## libupnp must be configured as static library because if not the linker will
## look for libthreadutils.so.6 at runtime that cannot be packaged on android
## as it supports only libname.so format for libraries, thus resulting in a
## crash at startup.
	./configure --with-pic --enable-static --disable-shared --disable-samples \
		--disable-largefile \
		--prefix="${PREFIX}" --host=${cArch}-linux \
		|| return $?
	make -j${HOST_NUM_CPU} || return $?
	make install || return $?
	popd
}

task_register build_rapidjson
build_rapidjson()
{
	S_dir="rapidjson"
	git_source_get "$S_dir" \
		"$RAPIDJSON_SOURCE_REPO" "${RAPIDJSON_SOURCE_VERSION}" || return $?
	cp -r "${S_dir}/include/rapidjson/" "${PREFIX}/include/rapidjson" || return $?
}

task_register build_restbed
build_restbed()
{
	S_dir="restbed"
	B_dir="${S_dir}-build"
	git_source_get "$S_dir" "$RESTBED_SOURCE_REPO" "${RESTBED_SOURCE_VERSION}" \
		"dependency/asio" "dependency/catch" || return $?

	# With a worker limit (RS_JSONAPI_SERVICE_THREADS), Service::start() waits
	# for the workers by polling them every 5 ms as long as the service runs,
	# 200 wake-ups per second. The wait ends as soon as the worker does,
	# whatever the period: make it a long one.
	restbedService="${S_dir}/source/corvusoft/restbed/service.cpp"
	sed -i 's/milliseconds(5)/milliseconds(60000)/' "$restbedService" || return $?
	grep -q 'milliseconds(60000)' "$restbedService" || return $?

	rm -rf "$B_dir"; mkdir "$B_dir"
	pushd "$B_dir"

	# Temporary fix for restbed cmake error,
	# need update or/and upstream proper fix
	# -DCMAKE_POLICY_VERSION_MINIMUM=3.5
	andro_cmake -DBUILD_TESTS=OFF -DBUILD_SSL=OFF \
		-DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
		-B. -H../${S_dir} || return $?
	make -j${HOST_NUM_CPU} || return $?
	make install || return $?
	popd
}

task_register build_udp-discovery-cpp
build_udp-discovery-cpp()
{
	S_dir="udp-discovery-cpp"
	git_source_get "$S_dir" \
		"$UDP_DISCOVERY_CPP_SOURCE" "$UDP_DISCOVERY_CPP_VERSION" || return $?

	B_dir="udp-discovery-cpp-build"
	rm -rf ${B_dir};
	mkdir ${B_dir} || return $?
	pushd ${B_dir} || return $?
	andro_cmake -B. -H../$S_dir || return $?
	make -j${HOST_NUM_CPU} || return $?
	cp libudp-discovery.a "${PREFIX}/lib/" || return $?
	cp ../$S_dir/*.hpp "${PREFIX}/include/" || return $?
	popd
}

task_register build_xapian
build_xapian()
{
	B_dir="xapian-core-${XAPIAN_SOURCE_VERSION}"
	D_file="$B_dir.tar.xz"
	verified_download $D_file $XAPIAN_SOURCE_SHA256 \
		https://oligarchy.co.uk/xapian/${XAPIAN_SOURCE_VERSION}/$D_file || return $?
	rm -rf $B_dir
	tar -xf $D_file || return $?
	pushd $B_dir || return $?
	B_endiannes_detection_failure_workaround="ac_cv_c_bigendian=no"
	B_large_file=""
	[ "${ANDROID_PLATFORM_VER}" -ge "24" ] || B_large_file="--disable-largefile"
	./configure ${B_endiannes_detection_failure_workaround} ${B_large_file} \
		--with-pic \
		--disable-backend-inmemory --disable-backend-remote \
		--disable--backend-chert --enable-backend-glass \
		--host=${cArch}-linux --enable-static --disable-shared \
		--prefix="${PREFIX}" --with-sysroot="${SYSROOT}" || return $?
	make -j${HOST_NUM_CPU} || return $?
	make install || return $?

	# TODO: Fix upstream Xapian CMake package to find static library
	sed -i 's/libxapian.so/libxapian.a/g' \
		"${SYSROOT}/usr/lib/cmake/xapian/xapian-config.cmake" || return $?
	popd
}

task_register build_miniupnpc
build_miniupnpc()
{
	S_dir="miniupnpc-${MINIUPNPC_SOURCE_VERSION}"
	B_dir="miniupnpc-${MINIUPNPC_SOURCE_VERSION}-build"
	D_file="$S_dir.tar.gz"
	verified_download $D_file $MINIUPNPC_SOURCE_SHA256 \
		http://miniupnp.free.fr/files/${D_file} || return $?
	rm -rf $S_dir $B_dir
	tar -xf $D_file || return $?
	mkdir $B_dir || return $?
	pushd $B_dir
	andro_cmake \
		-DUPNPC_BUILD_STATIC=TRUE \
		-DUPNPC_BUILD_SHARED=FALSE \
		-DUPNPC_BUILD_TESTS=FALSE \
		-DUPNPC_BUILD_SAMPLE=FALSE \
		-B. -S../$S_dir || return $?
	make -j${HOST_NUM_CPU} || return $?
	make install || return $?
	popd
}

task_register build_zlib
build_zlib()
{
	S_dir="zlib-${ZLIB_SOURCE_VERSION}"
	B_dir="zlib-${ZLIB_SOURCE_VERSION}-build"
	D_file="$S_dir.tar.xz"
	verified_download $D_file $ZLIB_SOURCE_SHA256 \
		$(gentoo_disturl "${D_file}") || return $?
	rm -rf $S_dir $B_dir
	tar -xf $D_file || return $?
	mkdir $B_dir || return $?
	pushd $B_dir || return $?
	andro_cmake -B. -S../$S_dir || return $?
	make -j${HOST_NUM_CPU} || return $?
	make install || return $?
	# zlib's config package ties ZLIB::ZLIB to the libz.so deleted below and
	# exports the static one as ZLIB::ZLIBSTATIC, so config mode can never
	# satisfy find_package(ZLIB) here. Drop it: the FindZLIB module can.
	rm -fv ${PREFIX}/lib/libz.so*
	rm -rfv ${PREFIX}/lib/cmake/zlib
	popd
}

task_register build_libpng
build_libpng()
{
	task_run build_zlib || return $?

	S_dir="libpng-${LIBPNG_SOURCE_VERSION}"
	B_dir="libpng-${LIBPNG_SOURCE_VERSION}-build"
	D_file="$S_dir.tar.xz"
	verified_download $D_file $LIBPNG_SOURCE_SHA256 \
		$(gentoo_disturl "${D_file}") || return $?
	rm -rf $S_dir $B_dir
	tar -xf $D_file || return $?

	# libm is part of bionic on android
	sed -i -e 's/find_library(M_LIBRARY m)/set(M_LIBRARY "")/' \
		$S_dir/CMakeLists.txt || return $?
	
	# Disable hardware acceleration as they are problematic for Android
	# compilation and are not supported by all phones, it is necessary to fiddle
	# with CMakeLists.txt as libpng 1.6.37 passing it as cmake options seems not
	# working properly
	# https://github.com/imagemin/optipng-bin/issues/97
	# https://github.com/opencv/opencv/issues/7600
	echo "add_definitions(-DPNG_ARM_NEON_OPT=0)" >> $S_dir/CMakeLists.txt

	mkdir $B_dir
	pushd $B_dir

	HW_OPT="OFF"
#	[ "$ANDROID_PLATFORM_VER" -ge "22" ] && HW_OPT="ON"

	andro_cmake \
		-DPNG_SHARED=OFF \
		-DPNG_STATIC=ON \
		-DPNG_TESTS=OFF \
		-DPNG_HARDWARE_OPTIMIZATIONS=$HW_OPT \
		-DCMAKE_VERBOSE_MAKEFILE:BOOL=ON \
		-B. -S../$S_dir || return $?
	make -j${HOST_NUM_CPU} || return $?
	make install || return $?
	popd
}

task_register build_libjpeg
build_libjpeg()
{
	S_dir="jpeg-${LIBJPEG_SOURCE_VERSION}"
	D_file="jpegsrc.v${LIBJPEG_SOURCE_VERSION}.tar.gz"
	verified_download $D_file $LIBJPEG_SOURCE_SHA256 \
		https://www.ijg.org/files/$D_file || return $?
	rm -rf $S_dir
	tar -xf $D_file || return $?
	pushd $S_dir
	./configure --with-pic --prefix="${PREFIX}" --host=${cArch}-linux || return $?
	make -j${HOST_NUM_CPU} || return $?
	make install || return $?
	rm -f ${PREFIX}/lib/libjpeg.so*
	popd
}

task_register build_tiff
build_tiff()
{
	S_dir="tiff-${TIFF_SOURCE_VERSION}"
	B_dir="${S_dir}-build"
	D_file="tiff-${TIFF_SOURCE_VERSION}.tar.xz"

	verified_download $D_file $TIFF_SOURCE_SHA256 \
		https://download.osgeo.org/libtiff/${D_file} || return $?

	rm -rf $S_dir $B_dir
	tar -xf $D_file || return $?
	mkdir $B_dir

	# Disable tools building, not needed for retroshare, and depending on some
	# OpenGL headers not available on Android
	echo "" > $S_dir/tools/CMakeLists.txt

	# Disable tests building, not needed for retroshare, and causing linker
	# errors
	echo "" > $S_dir/test/CMakeLists.txt
	
	# Disable extra tools building, not needed for retroshare, and causing
	# linker errors
	echo "" > $S_dir/contrib/CMakeLists.txt
	
	# Disable more unneded stuff 
	echo "" > $S_dir/build/CMakeLists.txt
	echo "" > $S_dir/html/CMakeLists.txt
	echo "" > $S_dir/man/CMakeLists.txt
	echo "" > $S_dir/port/CMakeLists.txt

	pushd $B_dir
	#TODO: build dependecies to support more formats
	# tiff cmake/FindCMath.cmake looks for pow(3) first without any library
	# then with whatever find_library(NAMES m) returned. On Android pow lives
	# in libm, and libm is under the API level directory of the NDK sysroot,
	# which andro_cmake does not put in CMAKE_LIBRARY_PATH, so find_library
	# comes back empty, the second check links without -lm just like the first
	# one and configure aborts with
	#   Could NOT find CMath (missing: CMath_pow)
	# Give it the library explicitly instead of widening the search path for
	# every dependency.
	andro_cmake \
		-DBUILD_SHARED_LIBS=OFF \
		-Dlibdeflate=OFF -Djbig=OFF -Dlzma=OFF -Dzstd=OFF -Dwebp=OFF \
		-Djpeg12=OFF \
		-Dcxx=OFF \
		-DCMath_LIBRARY="${SYSROOT}/usr/lib/${compilerTriple}/${ANDROID_PLATFORM_VER}/libm.so" \
		-B. -S../$S_dir    || return $?
	make -j${HOST_NUM_CPU} || return $?
	make install           || return $?
	popd
}

task_register build_cimg
build_cimg()
{
	task_run build_libpng  || return $?
	task_run build_libjpeg || return $?
	task_run build_tiff    || return $?

	S_dir="CImg-${CIMG_SOURCE_VERSION}"
	D_file="CImg_${CIMG_SOURCE_VERSION}.zip"

	verified_download $D_file $CIMG_SOURCE_SHA256 \
		https://cimg.eu/files/${D_file} || return $?

	unzip -o $D_file || return $?

	cp --archive --verbose "$S_dir/CImg.h" "$PREFIX/include/" || return $?
}

task_register build_phash
build_phash()
{
	task_run build_cimg || return $?

	S_dir="pHash"
	B_dir="${S_dir}-build"

	git_source_get "$S_dir" "$PHASH_SOURCE_REPO" "${PHASH_SOURCE_VERSION}" \
		 || return $?

	rm -rf $B_dir;
	mkdir $B_dir || return $?
	pushd $B_dir || return $?
	andro_cmake -DPHASH_DYNAMIC=OFF -DPHASH_STATIC=ON  -B. -H../pHash || return $?
	make -j${HOST_NUM_CPU} || return $?
	make install || return $?
	popd
}

task_register build_mvptree
build_mvptree()
{
	S_dir="mvptree"
	B_dir="${S_dir}-build"

	git_source_get "$S_dir" "$MVPTREE_SOURCE_REPO" "${MVPTREE_SOURCE_VERSION}" \
		 || return $?
	rm -rf $B_dir
	mkdir $B_dir || return $?
	pushd $B_dir || return $?
	andro_cmake -B. -H../${S_dir} || return $?
	make -j${HOST_NUM_CPU} || return $?
	make install || return $?
	popd
}

task_register build_jsonc
build_jsonc()
{
	S_dir="json-c"
	B_dir="${S_dir}-build"

	git_source_get "$S_dir" "$JSONC_SOURCE_REPO" \
		"${JSONC_SOURCE_VERSION}" || return $?

	rm -rf "$B_dir"; mkdir "$B_dir"
	pushd "$B_dir" || return $?
	andro_cmake \
		-DBUILD_SHARED_LIBS=OFF \
		-DBUILD_TESTING=OFF \
		-DDISABLE_WERROR=ON \
		-DDISABLE_EXTRA_LIBS=ON \
		-DBUILD_APPS=OFF \
		-B. -S../${S_dir} || return $?
	make -j${HOST_NUM_CPU} || return $?
	make install || return $?
	popd
}

task_register build_librnp
build_librnp()
{
	task_run build_zlib     || return $?
	task_run build_bzlib    || return $?
	task_run build_openssl  || return $?
	task_run build_jsonc    || return $?

	S_dir="librnp"
	B_dir="${S_dir}-build"

	git_source_get "$S_dir" "$LIBRNP_SOURCE_REPO" \
		"${LIBRNP_SOURCE_VERSION}" "src/libsexpp" || return $?

	# rnp validates a protected secret key again each time it decrypts it for
	# use (a decryption, a signature), and its OpenSSL backend does it with
	# EVP_PKEY_pairwise_check(), whose primality tests of p and q take 0.6 s for
	# a 4096-bit RSA key on a phone: at each login, the node's SSL password being
	# a PGP-encrypted file, and at each PGP signature. The patch, rnp pull
	# request 2624, keeps that check's comparisons of the secret fields with the
	# public ones (n = p * q, e * d = 1 mod lcm(p - 1, q - 1), u * p = 1 mod q),
	# which catch a key whose public fields were altered, and drops the
	# primality tests. Skipped when the checkout already has it.
	grep -q secret_matches_public "${S_dir}/src/lib/crypto/rsa_ossl.cpp" ||
	git -C "${S_dir}" apply - <<'EOF' || return $?
--- a/src/lib/crypto/rsa_ossl.cpp
+++ b/src/lib/crypto/rsa_ossl.cpp
@@ -255,10 +255,196 @@ init_context(const Key &key, bool secret)
 }
 #endif
 
+#if !defined(RNP_FIPS_MODE) || !defined(CRYPTO_BACKEND_OPENSSL3)
+/* Checks the relations between the secret and public fields of an RSA key: e is
+ * odd and above 1, p and q are above 1, n = p * q, e * d = 1 mod lcm(p - 1, q - 1)
+ * and, if u is given, u < q and u * p = 1 mod q. These are the relations
+ * RSA_check_key_ex() checks on n, e, d, p, q and the coefficient, without its
+ * primality tests of p and q, which take most of the time of a validation. A
+ * secret key is validated each time it is decrypted for use. Values derived from
+ * p and q are only reduced, with no gcd. */
+static bool
+secret_relations_hold(const BIGNUM *n,
+                      const BIGNUM *e,
+                      const BIGNUM *d,
+                      const BIGNUM *p,
+                      const BIGNUM *q,
+                      const BIGNUM *u)
+{
+    rnp::ossl::BNCtx ctx(BN_CTX_new());
+    if (!ctx) {
+        /* LCOV_EXCL_START */
+        RNP_LOG("Allocation failed.");
+        return false;
+        /* LCOV_EXCL_END */
+    }
+    struct Frame {
+        BN_CTX *ctx;
+        explicit Frame(BN_CTX *c) : ctx(c)
+        {
+            BN_CTX_start(ctx);
+        }
+        ~Frame()
+        {
+            BN_CTX_end(ctx);
+        }
+    } frame(ctx.get());
+    auto t = BN_CTX_get(ctx.get());
+    auto p1 = BN_CTX_get(ctx.get());
+    auto q1 = BN_CTX_get(ctx.get());
+    /* once BN_CTX_get() fails, the next calls fail too */
+    if (!q1) {
+        /* LCOV_EXCL_START */
+        RNP_LOG("Allocation failed.");
+        return false;
+        /* LCOV_EXCL_END */
+    }
+    if (!BN_is_odd(e) || BN_is_one(e)) {
+        RNP_LOG("Invalid RSA exponent.");
+        return false;
+    }
+    if ((BN_cmp(p, BN_value_one()) <= 0) || (BN_cmp(q, BN_value_one()) <= 0)) {
+        RNP_LOG("Invalid RSA factors.");
+        return false;
+    }
+    if (!BN_mul(t, p, q, ctx.get()) || !BN_sub(p1, p, BN_value_one()) ||
+        !BN_sub(q1, q, BN_value_one())) {
+        /* LCOV_EXCL_START */
+        RNP_LOG("Computation failed.");
+        return false;
+        /* LCOV_EXCL_END */
+    }
+    if (BN_cmp(t, n)) {
+        RNP_LOG("n does not equal p * q.");
+        return false;
+    }
+    /* e * d = 1 mod lcm(p - 1, q - 1) if and only if e * d = 1 mod p - 1 and
+     * mod q - 1. A modulus of 1 is skipped, unless the lcm itself is 1: rejected,
+     * as RSA_check_key_ex() does (the residue is 0, never 1). */
+    if (BN_is_one(p1) && BN_is_one(q1)) {
+        RNP_LOG("d is not the inverse of e.");
+        return false;
+    }
+    BN_set_flags(p1, BN_FLG_CONSTTIME);
+    BN_set_flags(q1, BN_FLG_CONSTTIME);
+    for (auto m : {p1, q1}) {
+        if (BN_is_one(m)) {
+            continue;
+        }
+        if (!BN_mod_mul(t, d, e, m, ctx.get())) {
+            /* LCOV_EXCL_START */
+            RNP_LOG("Computation failed.");
+            return false;
+            /* LCOV_EXCL_END */
+        }
+        if (!BN_is_one(t)) {
+            RNP_LOG("d is not the inverse of e.");
+            return false;
+        }
+    }
+    if (!u) {
+        return true;
+    }
+    /* u < q, checked as u mod q = u, so that a valid key compares equal values */
+    if (!BN_nnmod(t, u, q, ctx.get())) {
+        /* LCOV_EXCL_START */
+        RNP_LOG("Computation failed.");
+        return false;
+        /* LCOV_EXCL_END */
+    }
+    if (BN_cmp(t, u)) {
+        RNP_LOG("u is not the inverse of p mod q.");
+        return false;
+    }
+    if (!BN_mod_mul(t, u, p, q, ctx.get())) {
+        /* LCOV_EXCL_START */
+        RNP_LOG("Computation failed.");
+        return false;
+        /* LCOV_EXCL_END */
+    }
+    if (!BN_is_one(t)) {
+        RNP_LOG("u is not the inverse of p mod q.");
+        return false;
+    }
+    return true;
+}
+
+static void
+wipe_bn(rnp::bn &val)
+{
+    if (val.get()) {
+        BN_clear(val.get());
+    }
+}
+
+static bool
+secret_matches_public(const Key &key)
+{
+#if defined(CRYPTO_BACKEND_OPENSSL3)
+    /* u is the CRT coefficient of OpenSSL 3. OpenSSL 1.1.1 and LibreSSL get no CRT
+     * parameters from rnp and do not use it. */
+    const pgp::mpi *coef = &key.u;
+#else
+    const pgp::mpi *coef = nullptr;
+#endif
+    rnp::bn n(key.n);
+    rnp::bn e(key.e);
+    rnp::bn d(key.d);
+    rnp::bn p(key.p);
+    rnp::bn q(key.q);
+    rnp::bn u(coef);
+    bool    res = false;
+    if (n && e && d && p && q && (u || !coef)) {
+        BN_set_flags(d.get(), BN_FLG_CONSTTIME);
+        BN_set_flags(p.get(), BN_FLG_CONSTTIME);
+        BN_set_flags(q.get(), BN_FLG_CONSTTIME);
+        if (u) {
+            BN_set_flags(u.get(), BN_FLG_CONSTTIME);
+        }
+        res = secret_relations_hold(n.get(), e.get(), d.get(), p.get(), q.get(), u.get());
+    } else {
+        RNP_LOG("Allocation failed."); // LCOV_EXCL_LINE
+    }
+    wipe_bn(d);
+    wipe_bn(p);
+    wipe_bn(q);
+    wipe_bn(u);
+    return res;
+}
+#endif
+
+#if defined(CRYPTO_BACKEND_OPENSSL3) && !defined(RNP_FIPS_MODE)
+/* Whether the provider that serves RSA keys is the one that serves them under
+ * fips=yes, that is a FIPS provider, which validates the key pair itself
+ * (SP 800-56B). If RSA keys cannot be fetched, the provider path reports the
+ * error. */
+static bool
+provider_validates_rsa()
+{
+    EVP_KEYMGMT *any = EVP_KEYMGMT_fetch(nullptr, "RSA", nullptr);
+    if (!any) {
+        return true; // LCOV_EXCL_LINE
+    }
+    /* without a FIPS provider this fetch fails: keep its error off the queue */
+    ERR_set_mark();
+    EVP_KEYMGMT *fips = EVP_KEYMGMT_fetch(nullptr, "RSA", "fips=yes");
+    ERR_pop_to_mark();
+    bool res = fips && (EVP_KEYMGMT_get0_provider(any) == EVP_KEYMGMT_get0_provider(fips));
+    EVP_KEYMGMT_free(fips);
+    EVP_KEYMGMT_free(any);
+    return res;
+}
+#endif
+
 rnp_result_t
 Key::validate(rnp::RNG &rng, bool secret) const noexcept
 {
 #if defined(CRYPTO_BACKEND_OPENSSL3)
+#if !defined(RNP_FIPS_MODE)
+    if (secret && !provider_validates_rsa()) {
+        return secret_matches_public(*this) ? RNP_SUCCESS : RNP_ERROR_GENERIC;
+    }
+#endif
     auto ctx = init_context(*this, secret);
     if (!ctx) {
         /* LCOV_EXCL_START */
@@ -273,25 +459,7 @@ Key::validate(rnp::RNG &rng, bool secret) const noexcept
     return res > 0 ? RNP_SUCCESS : RNP_ERROR_GENERIC;
 #else
     if (secret) {
-        auto ctx = init_context(*this, secret);
-        if (!ctx) {
-            /* LCOV_EXCL_START */
-            RNP_LOG("Failed to init context: %s", rnp::ossl::latest_err());
-            return RNP_ERROR_GENERIC;
-            /* LCOV_EXCL_END */
-        }
-#if defined(LIBRESSL_VERSION_NUMBER)
-        /* EVP_PKEY_check is OpenSSL-internal and not exposed by LibreSSL
-         * or BoringSSL; on those backends we accept the secret key as-is.
-         * Higher-level sanity checks run in the caller. */
-        return RNP_SUCCESS;
-#else
-        int res = EVP_PKEY_check(ctx.get());
-        if (res <= 0) {
-            RNP_LOG("Key validation error: %s", rnp::ossl::latest_err()); // LCOV_EXCL_LINE
-        }
-        return res > 0 ? RNP_SUCCESS : RNP_ERROR_GENERIC;
-#endif
+        return secret_matches_public(*this) ? RNP_SUCCESS : RNP_ERROR_GENERIC;
     }
 
     /* OpenSSL 1.1.1 doesn't have RSA public key check function, so let's do some checks */
EOF

	# Patch FindOpenSSLFeatures.cmake to support cross-compilation via
	# CMAKE_CROSSCOMPILING_EMULATOR (e.g. qemu-user-static).
	# 1. Prepend emulator to FOF before the feature detection foreach loop
	# 2. Forward CMAKE_CROSSCOMPILING_EMULATOR to the fossl sub-build via MKF
	# 3. Add -static linking via MKF so the binary doesn't need the Android
	#    dynamic linker which is unavailable on the host even via qemu
	# 4. Remove quotes around FOF so CMake expands the list correctly
	#
	# Skip the patch when the checkout already handles the emulator on its own:
	# rnp got this upstream (rnpgp/rnp 0a0672af, merged 2026-07-31), after the
	# pinned LIBRNP_SOURCE_VERSION; on an rnp that has it, patching on top of it
	# prepends the emulator twice and the probe becomes
	# "qemu-aarch64 /usr/bin/qemu-aarch64 build/findopensslfeatures", which
	# fails with "Invalid ELF image for this architecture".
	# TODO: drop the whole block once no supported rnp version needs it
	#
	grep -q CMAKE_CROSSCOMPILING_EMULATOR \
		"${S_dir}/cmake/Modules/FindOpenSSLFeatures.cmake" ||
	{
	sed -i '/foreach(feature "hashes"/i\
if(CMAKE_CROSSCOMPILING_EMULATOR)\
  set(FOF ${CMAKE_CROSSCOMPILING_EMULATOR} ${FOF})\
endif()
' "${S_dir}/cmake/Modules/FindOpenSSLFeatures.cmake"

	sed -i '/endif(CMAKE_GENERATOR_TOOLSET)/a\
\
if(CMAKE_CROSSCOMPILING_EMULATOR)\
  set(MKF ${MKF} "-DCMAKE_CROSSCOMPILING_EMULATOR=${CMAKE_CROSSCOMPILING_EMULATOR}")\
  set(MKF ${MKF} "-DCMAKE_EXE_LINKER_FLAGS=-static")\
endif(CMAKE_CROSSCOMPILING_EMULATOR)' \
		"${S_dir}/cmake/Modules/FindOpenSSLFeatures.cmake"

	sed -i 's|COMMAND "${FOF}" "${feature}"|COMMAND ${FOF} "${feature}"|' \
		"${S_dir}/cmake/Modules/FindOpenSSLFeatures.cmake"
	}

	# The feature probe is linked statically, and OpenSSL's libcrypto.a
	# pulls in dso_dlfcn.o which references dlopen/dlsym/dlclose/dlerror.
	# CMake's FindOpenSSL does not put ${CMAKE_DL_LIBS} in the OpenSSL::Crypto
	# interface here, so nothing provides them and the link dies with
	#
	#   ld.lld: error: undefined symbol: dlopen
	#   >>> referenced by dso_dlfcn.c
	#   >>>               dso_dlfcn.o:(dlfcn_load) in archive .../libcrypto.a
	#
	# The NDK ships a static libdl.a defining those symbols, so link it
	# explicitly, as a linked library rather than CMAKE_EXE_LINKER_FLAGS so
	# it is ordered after libcrypto.a for linkers that resolve archives in a
	# single pass (lld does not care, GNU ld does).
	# Fixed upstream by rnpgp/rnp#2473 (merged 2026-08-31, in no release yet:
	# v0.18.1 still needs this patch). Skip it when the checkout already links
	# ${CMAKE_DL_LIBS} into the probe, as origin/main does, instead of adding
	# a second dl on top.
	# TODO: drop it once no supported rnp version needs it
	grep -q CMAKE_DL_LIBS \
		"${S_dir}/cmake/Modules/FindOpenSSLFeatures.cmake" ||
	sed -i \
		's|(findopensslfeatures PRIVATE OpenSSL::Crypto)|(findopensslfeatures PRIVATE OpenSSL::Crypto dl)|' \
		"${S_dir}/cmake/Modules/FindOpenSSLFeatures.cmake"

	rm -rf "$B_dir"; mkdir "$B_dir"
	pushd "$B_dir" || return $?
	# CRYPTO_BACKEND use openssl on which we already depends instead of default
	# botan keep the binary and dependency tree smaller
	# CMAKE_CROSSCOMPILING_EMULATOR needed because rnp CMake needs to run some
	# binaries to query openssl features
	# ENABLE_CRYPTO_REFRESH off: RFC 9580 (v6 keys) is not used by RetroShare,
	# and the desktop builds rnp without it too
	andro_cmake \
		-DBUILD_TESTING=OFF \
		-DDOWNLOAD_GTEST=OFF \
		-DBUILD_SHARED_LIBS=OFF \
		-DENABLE_DOC=OFF \
		-DENABLE_CRYPTO_REFRESH=OFF \
		-DCRYPTO_BACKEND=openssl \
		-DCMAKE_CROSSCOMPILING_EMULATOR="/usr/bin/qemu-${cArch}" \
		-B. -S../${S_dir} || return $?
	make -j${HOST_NUM_CPU} || return $?
	make install || return $?
	popd
}

task_register build_libretroshare
build_libretroshare()
{
	task_run build_zlib      || return $?
	task_run build_bzlib     || return $?
	task_run build_openssl   || return $?
	task_run build_librnp    || return $?
	task_run build_sqlcipher || return $?
	task_run build_rapidjson || return $?
	task_run build_restbed   || return $?
	task_run build_xapian    || return $?
	task_run build_miniupnpc || return $?
	task_run build_phash     || return $?

	S_dir="$RS_SRC_DIR"
	B_dir="libretroshare-build"

	rm -rf $B_dir
	mkdir $B_dir || return $?
	pushd $B_dir || return $?
	andro_cmake -B. -H${S_dir} \
		-D RS_ANDROID=ON -D RS_WARN_DEPRECATED=OFF -D RS_WARN_LESS=ON \
		-D RS_LIBRETROSHARE_STATIC=OFF -D RS_LIBRETROSHARE_SHARED=ON \
		-D RS_BRODCAST_DISCOVERY=ON -D RS_EXPORT_JNI_ONLOAD=ON \
		-D RS_SQLCIPHER=ON -D RS_DH_PRIME_INIT_CHECK=OFF \
		-D RS_FORUM_DEEP_INDEX=ON -D RS_JSON_API=ON \
		-D RS_WEBUI=ON \
		-D RS_LIBRETROSHARE_STANDALONE_INSTALL=ON \
		$RS_EXTRA_CMAKE_OPTS || return $?
	make -j${HOST_NUM_CPU} || return $?
	make install || return $?
	popd
}

task_register get_native_libs_toolchain_path
get_native_libs_toolchain_path()
{
	echo ${NATIVE_LIBS_TOOLCHAIN_PATH}
}

task_register build_default_toolchain
build_default_toolchain()
{
	task_run bootstrap_toolchain || return $?
	task_run build_libretroshare || return $?
	task_run get_native_libs_toolchain_path || return $?
}

if [ "$1" == "" ]; then
	rm -rf "$REPORT_DIR"
	mkdir -p "$REPORT_DIR"
	cat "$0" > "$REPORT_DIR/build_script"
	env > "$REPORT_DIR/build_env"
	build_default_toolchain || exit $?
else
	# do not delete report directory in this case so we can reuse material
	# produced by previous run, like deduplicated includes
	mkdir -p "$REPORT_DIR"
	while [ "$1" != "" ] ; do
		task_zap $1
		task_run $1 || exit $?
		shift
	done
fi
