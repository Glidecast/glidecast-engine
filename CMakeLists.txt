cmake_minimum_required(VERSION 3.22)
project(glidecast_engine C)

# Glidecast engine: the AirPlay protocol (based on UxPlay) as a standalone Android executable.
# Built with the Android NDK; see build.sh. Dependencies (OpenSSL libcrypto, libplist) are built
# as static libraries by build-deps.sh into deps/<abi>.

set(EN ${CMAKE_CURRENT_SOURCE_DIR}/src)
set(UX ${EN}/uxplay)
set(DEPS ${CMAKE_CURRENT_SOURCE_DIR}/deps/${ANDROID_ABI})

file(GLOB UX_SRC ${UX}/*.c)
file(GLOB PLAYFAIR_SRC ${UX}/playfair/*.c)
file(GLOB FAIRPLAY2_SRC ${UX}/fairplay_v2/*.c)
file(GLOB LLHTTP_SRC ${UX}/llhttp/*.c)
set(PAIRAP_SRC ${UX}/pair_ap/pair.c ${UX}/pair_ap/pair_homekit.c ${UX}/pair_ap/pair-tlv.c)

add_executable(glidecast_engine
    ${UX_SRC} ${PLAYFAIR_SRC} ${FAIRPLAY2_SRC} ${LLHTTP_SRC} ${PAIRAP_SRC}
    ${EN}/dnssd_android.c
    ${EN}/engine_main.c)
set_target_properties(glidecast_engine PROPERTIES OUTPUT_NAME "libglidecast_engine.so" PREFIX "" SUFFIX "")

target_include_directories(glidecast_engine PRIVATE
    ${EN} ${UX} ${UX}/playfair ${UX}/fairplay_v2 ${UX}/llhttp ${DEPS}/include)

target_compile_definitions(glidecast_engine PRIVATE
    STANDALONE __STDC_CONSTANT_MACROS __STDC_LIMIT_MACROS TARGET_POSIX _LINUX
    _REENTRANT _GNU_SOURCE NOHOLD PLIST_210 PLIST_230
    CONFIG_OPENSSL=1)

target_compile_options(glidecast_engine PRIVATE -O2 -fPIE -ffunction-sections -fdata-sections
    -Wno-unused-parameter -Wno-unused-variable -Wno-sign-compare -Wno-deprecated-declarations)

target_link_libraries(glidecast_engine ${DEPS}/lib/libplist-2.0.a ${DEPS}/lib/libcrypto.a log)
# no build ID: it hashes the unstripped build (with the build machine's paths), so without it
# anyone building this source gets the same bytes as the shipped engine
target_link_options(glidecast_engine PRIVATE -pie -Wl,--gc-sections -Wl,--build-id=none)
