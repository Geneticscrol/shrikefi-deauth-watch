#!/bin/sh
# Host tests for the detection core. No ESP-IDF required.
set -e
cd "$(dirname "$0")"
CC=${CC:-cc}
FLAGS="-std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer -I../../components/watch_core/include"
CORE="../../components/watch_core/detect.c ../../components/watch_core/frame.c ../../components/watch_core/config.c ../../components/watch_core/format.c ../../components/watch_core/history.c"
$CC $FLAGS -o test_detect test_detect.c $CORE
$CC $FLAGS -o test_frame test_frame.c $CORE
$CC $FLAGS -o test_config test_config.c $CORE
$CC $FLAGS -o test_format test_format.c $CORE
./test_detect
./test_frame
./test_config
./test_format
