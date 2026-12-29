#!/bin/sh
# Build sentinel.sys without the WDK: LLVM-MinGW clang + lld-link against
# MinGW's ntddk headers, ReactOS fltmgr.h (driver/fltmgr.h) and generated
# import libraries for FLTMGR.SYS / fwpkclnt.sys.
#
# Requires: ~/wintoolchain (llvm-mingw). Override with WINTOOLCHAIN=...
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
WT=${WINTOOLCHAIN:-$HOME/wintoolchain}
INC=$WT/generic-w64-mingw32/include
LIB=$WT/x86_64-w64-mingw32/lib
CLANG=$WT/bin/clang
LLD=$WT/bin/lld-link
LLVM_AR=$WT/bin/llvm-ar
mkdir -p "$HERE/build"

# MinGW gcc-ar names are lib<name>.a; driver build tools expect those paths.
[ -f "$HERE/build/libfltKernel.a" ] || \
  $WT/bin/llvm-dlltool -m i386:x86-64 -d "$HERE/build/fltmgr.def" -l "$HERE/build/libfltKernel.a"
[ -f "$HERE/build/libfwpkclnt.a" ] || \
  $WT/bin/llvm-dlltool -m i386:x86-64 -d "$HERE/build/fwpkclnt.def" -l "$HERE/build/libfwpkclnt.a"

$CLANG --target=x86_64-w64-mingw32 -std=c11 -Wall -Wno-unused-parameter \
  -Wno-deprecated-declarations -fno-builtin -fno-stack-protector \
  -mno-stack-arg-probe -mno-sse -mno-sse2 -mno-mmx \
  -I"$HERE" -I"$INC" -I"$INC/ddk" \
  -c "$HERE/sentinel.c" -o "$HERE/build/sentinel.o"

$LLD /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /NODEFAULTLIB \
  /OUT:"$HERE/build/sentinel.sys" \
  "$HERE/build/sentinel.o" "$LIB/libntoskrnl.a" \
  "$HERE/build/libfltKernel.a" "$HERE/build/libfwpkclnt.a"

echo "BUILT: $HERE/build/sentinel.sys"
ls -la "$HERE/build/sentinel.sys"
