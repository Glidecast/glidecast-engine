# Glidecast engine

The AirPlay receiver program used by the Glidecast app for Android TV. Licensed under GPL-3.0
(see LICENSE and NOTICE.md).

Build (macOS host, Android NDK 27.2.12479018, CMake, Ninja):

    ./build.sh

Output: `out/<abi>/libglidecast_engine.so`. The program takes one argument, a Unix socket path,
and exchanges the messages defined in `src/proto.h` with one client on that socket.
