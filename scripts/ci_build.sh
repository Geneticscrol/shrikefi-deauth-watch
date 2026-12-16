#!/bin/sh
# Build the ESP32-S3 firmware and a merged image flashed at offset 0x0.
# Run from the repo root in a shell where idf.py is already on PATH.
set -e
cd "$(dirname "$0")/.."
idf.py set-target esp32s3
idf.py build
idf.py merge-bin -o shrikefi-deauth-watch.bin
mkdir -p dist
cp build/shrikefi-deauth-watch.bin dist/shrikefi-deauth-watch.bin
cp build/shrikefi_deauth_watch.bin dist/shrikefi-deauth-watch-app.bin
cp build/bootloader/bootloader.bin dist/bootloader.bin
cp build/partition_table/partition-table.bin dist/partition-table.bin
cat > dist/flash_layout.txt << 'EOF'
shrikefi-deauth-watch.bin       0x0      Merged image. Flash this one file at offset 0. shrikefi-webflasher should use this asset.
bootloader.bin                  0x0      Bootloader only. Do not flash this together with the merged image.
partition-table.bin             0x8000   Partition table only.
shrikefi-deauth-watch-app.bin   0x10000  Application only.

Chip: esp32s3
Flash: 8MB, DIO, 80MHz
The merged file is the bootloader, the partition table and the app, with gaps filled so a write at 0x0 lands each piece at the offset above.
EOF
python3 - << 'PY'
import sys
data = open("dist/shrikefi-deauth-watch.bin", "rb").read()
app = open("dist/shrikefi-deauth-watch-app.bin", "rb").read()
if data[0] != 0xE9:
    sys.exit("merged image does not start with the ESP image header")
if data[0x8000:0x8002] != b"\xaa\x50":
    sys.exit("partition table is not at 0x8000 in the merged image")
if data[0x10000] != 0xE9:
    sys.exit("application is not at 0x10000 in the merged image")
if data[0x10000:0x10000 + len(app)] != app:
    sys.exit("application bytes in the merged image do not match the app bin")
if (app[3] >> 4) != 3:
    sys.exit("app flash-size nibble is %d, expected 8MB (3)" % (app[3] >> 4))
magic = b"\x32\x54\xcd\xab"
idx = app.find(magic)
if idx < 0 or idx + 48 > len(app):
    sys.exit("app description magic not found")
ver = app[idx + 16:idx + 48].split(b"\x00", 1)[0]
if ver != b"0.2.0":
    sys.exit("app version is %r, expected 0.2.0" % (ver,))
print("merged %d bytes, app at 0x10000 (%d bytes), version %s, flash 8MB" % (len(data), len(app), ver.decode()))
PY
