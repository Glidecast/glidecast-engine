#!/bin/zsh
# Builds the Glidecast engine for Android: out/<abi>/libglidecast_engine.so
# Needs: Android NDK 27.2.12479018, CMake 3.22+, Ninja; runs on macOS (see build-deps.sh for the host).
#   ANDROID_NDK=/path/to/ndk ./build.sh            # both ABIs
#   ABIS="arm64-v8a" ./build.sh                    # one ABI
set -euo pipefail
cd "${0:A:h}"
NDK=${ANDROID_NDK:-/opt/homebrew/share/android-commandlinetools/ndk/27.2.12479018}
ABIS=(${=ABIS:-armeabi-v7a arm64-v8a})
for abi in $ABIS; do
  ABI=$abi ANDROID_NDK=$NDK ./build-deps.sh >/dev/null
  cmake -S . -B build/$abi -G Ninja -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_TOOLCHAIN_FILE=$NDK/build/cmake/android.toolchain.cmake \
        -DANDROID_ABI=$abi -DANDROID_PLATFORM=android-29 >/dev/null
  cmake --build build/$abi >/dev/null
  mkdir -p out/$abi
  $NDK/toolchains/llvm/prebuilt/darwin-x86_64/bin/llvm-strip --strip-unneeded \
        -o out/$abi/libglidecast_engine.so build/$abi/libglidecast_engine.so
  echo "out/$abi/libglidecast_engine.so"
done
