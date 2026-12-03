#!/usr/bin/env bash
set -eu
GCC="${GCC:-gcc}"
cd "$(dirname "$0")"
"$GCC" -O3 -Wall -Wextra -shared -o df_accel.dll df_accel.c -Wl,--enable-auto-import -static-libgcc
"$GCC" -O3 -Wall -Wextra -o df_launch.exe df_launch.c -static-libgcc
ls -la df_accel.dll df_launch.exe
