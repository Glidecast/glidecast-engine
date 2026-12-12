#!/bin/zsh
# Cross-compile UxPlay's dependencies (OpenSSL libcrypto, libplist) as static libs for the TV.
# Output: deps/<abi>/{include,lib}
set -euo pipefail

ABI=${ABI:-armeabi-v7a}            # Chromecast with Google TV userspace is 32-bit ARM
API=29
NDK=${ANDROID_NDK:-/opt/homebrew/share/android-commandlinetools/ndk/27.2.12479018}
TC=$NDK/toolchains/llvm/prebuilt/darwin-x86_64
OPENSSL_VER=3.5.10
PLIST_VER=2.8.1

ROOT=${0:A:h}
SRC=$ROOT/deps/src
OUT=$ROOT/deps/$ABI
mkdir -p $SRC $OUT
export PATH=$TC/bin:$PATH

case $ABI in
  armeabi-v7a) TRIPLE=armv7a-linux-androideabi; OSSL_TARGET=android-arm ;;
  arm64-v8a)   TRIPLE=aarch64-linux-android;    OSSL_TARGET=android-arm64 ;;
esac

# ---------------- OpenSSL (libcrypto only) ----------------
if [[ ! -f $OUT/lib/libcrypto.a ]]; then
  cd $SRC
  [[ -d openssl-$OPENSSL_VER ]] || curl -fsSL https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VER/openssl-$OPENSSL_VER.tar.gz | tar xz
  cd openssl-$OPENSSL_VER
  make clean >/dev/null 2>&1 || true
  # Neutral built-in paths (OpenSSL stores its install folders in the library; they are unused on
  # Android): install into a staging folder instead of baking the build machine's paths in.
  ANDROID_NDK_ROOT=$NDK ./Configure $OSSL_TARGET -D__ANDROID_API__=$API \
      no-shared no-tests no-apps no-docs no-engine no-dso no-ui-console \
      --prefix=/usr/local --openssldir=/usr/local/ssl --libdir=lib >/dev/null
  make -j8 build_libs >/dev/null
  rm -rf $SRC/stage && make install_dev DESTDIR=$SRC/stage >/dev/null
  mkdir -p $OUT && cp -R $SRC/stage/usr/local/include $SRC/stage/usr/local/lib $OUT/
  echo "OpenSSL $OPENSSL_VER -> $OUT/lib/libcrypto.a"
fi

# ---------------- libplist ----------------
if [[ ! -f $OUT/lib/libplist-2.0.a ]]; then
  cd $SRC
  [[ -d libplist-$PLIST_VER ]] || curl -fsSL https://github.com/libimobiledevice/libplist/releases/download/$PLIST_VER/libplist-$PLIST_VER.tar.bz2 | tar xj
  cd libplist-$PLIST_VER
  make distclean >/dev/null 2>&1 || true
  CC=$TC/bin/${TRIPLE}${API}-clang CXX=$TC/bin/${TRIPLE}${API}-clang++ \
  AR=$TC/bin/llvm-ar RANLIB=$TC/bin/llvm-ranlib STRIP=$TC/bin/llvm-strip \
  ./configure --host=$TRIPLE --prefix=$OUT --enable-static --disable-shared \
      --without-cython --without-tests --without-tools >/dev/null
  make -j8 >/dev/null
  make install >/dev/null
  echo "libplist $PLIST_VER -> $OUT/lib/libplist-2.0.a"
fi

ls -la $OUT/lib/*.a
