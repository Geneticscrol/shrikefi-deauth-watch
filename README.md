# shrikefi-deauth-watch

This is my Vicharak fellowship project. It is a passive 2.4 GHz Wi-Fi monitor for the Shrike-Fi board. It listens for deauth floods, disassoc floods, and a network name that shows up from more than one access point, then blinks the onboard LED and sends a BLE notification you can read in nRF Connect.

It does not join a network. It does not start an access point. It does not send beacons, probes, deauth, disassoc, or any other frame.

The radio is an ESP32-S3. The firmware is ESP-IDF v5.5.1, the same major version as [Cloakshrike](https://github.com/Geneticscrol/cloakshrike). The LED pin matches Cloakshrike and [shrikefi-ble-tag](https://github.com/Geneticscrol/shrikefi-ble-tag).

## It only receives

`main/sniffer.c` puts the Wi-Fi driver in null mode (`WIFI_MODE_NULL`, the same mode the ESP-IDF simple sniffer example uses) and registers a promiscuous receive callback. Null mode does not start a station or an access point, and this project never starts a scan, so it should not send probe requests either.

There is no call to the raw 802.11 transmit function `esp_wifi_80211_tx`, and no access-point mode, anywhere under `main/` or `components/`. `scripts/check_rx_only.sh` fails CI if one of those shows up. The header `main/rx_only.h` is included by the radio code so the rule sits next to the driver calls.

I have not confirmed silence with a second sniffer. The CI job builds the binary and runs the host tests. It does not watch the air. If you have another adapter, that is a useful thing to check on your own bench, and it is not something this README walks through.

BLE advertising is transmit, in the Bluetooth sense. That is how the phone finds the board. The Wi-Fi radio path above is the one that stays receive-only. Wi-Fi and BLE share the antenna, so while your phone is connected the sniffer misses some frames. Hopping still runs.

## Hardware

| Item | Value |
| --- | --- |
| Board | Vicharak Shrike-Fi |
| Chip | ESP32-S3, 240 MHz |
| Flash | 4 MB, DIO, 80 MHz |
| LED | GPIO21, active high |
| Console | USB Serial/JTAG on the native USB-C port, VID `303A` PID `1001` |
| Radio | 2.4 GHz only. No 5 GHz. |

The image header is 4 MB. On an 8 MB chip the boot log warns that the detected size is larger than the header, then keeps using 4 MB. The image still starts. That is what an 8 MB bench board did with this header size.

The country setting is India, channels 1 to 13, because that is where this board is from. The hop list still decides which of those channels are used. Default is 1, 6 and 11.

GPIO 8, 9, 10, 11, 12 and 13 go to the FPGA. This firmware does not drive them.

The other USB-C port is a USB-UART bridge. Logs from this build come out of the native USB port, not that bridge. Plug into the port that shows up as "USB JTAG/serial debug unit".

## Build

You need ESP-IDF v5.5.1 (any 5.5.x should match the `idf: ">=5.5"` line) with the `esp32s3` toolchain.

```sh
mkdir -p ~/esp && cd ~/esp
git clone -b v5.5.1 --recursive https://github.com/espressif/esp-idf.git
cd esp-idf
./install.sh esp32s3
. ./export.sh
```

From this repo, in that same shell:

```sh
idf.py set-target esp32s3
idf.py build
```

`set-target` once per clone is enough. It writes `sdkconfig` from `sdkconfig.defaults`. `sdkconfig` is gitignored. Change a saved default in `main/Kconfig.projbuild` or `sdkconfig.defaults`, then delete `sdkconfig` (or run `idf.py fullclean`) before the next build.

The app binary is `build/shrikefi_deauth_watch.bin`. The file the web flasher wants is the merged image, built with:

```sh
idf.py merge-bin -o shrikefi-deauth-watch.bin
```

That writes `build/shrikefi-deauth-watch.bin`. It is the bootloader, the partition table, and the app in one file.

## Flash

```sh
idf.py -p PORT flash monitor
```

`PORT` is `/dev/ttyACM0` on Linux, a `cu.usbmodem` device on macOS, or a COM port on Windows. Leave the monitor with Ctrl+].

`idf.py flash` writes three pieces:

| File | Offset |
| --- | --- |
| bootloader | `0x0` |
| partition table | `0x8000` |
| app (`shrikefi_deauth_watch.bin`) | `0x10000` |

NVS is not erased by a normal flash, so a config you saved over BLE survives a reflash. `idf.py erase-flash` wipes it.

A merged image is flashed by itself at offset `0x0`. Do not also flash the bootloader on top of it.

```sh
python -m esptool --chip esp32s3 -p PORT -b 460800 write_flash --flash_mode dio --flash_freq 80m --flash_size 4MB 0x0 build/shrikefi-deauth-watch.bin
```

### Release asset for shrikefi-webflasher

When a `v*` tag is pushed (after this workflow is on `main`), GitHub Actions attaches these files to the release:

| Asset | Flash offset |
| --- | --- |
| `shrikefi-deauth-watch.bin` | `0x0` (merged image, this is the one the web flasher should use) |
| `bootloader.bin` | `0x0` (bootloader only, not together with the merged image) |
| `partition-table.bin` | `0x8000` |
| `shrikefi-deauth-watch-app.bin` | `0x10000` |
| `flash_layout.txt` | notes for the same offsets |

Chip settings for that image: esp32s3, 4 MB flash, DIO, 80 MHz.

## Configure

`idf.py menuconfig`, then the Deauth Watch menu.

| Setting | Default | What it does |
| --- | --- | --- |
| Channel list | `1,6,11` | Channels to hop. 1 to 13, no duplicates. |
| Dwell | 250 ms | Time on each channel. |
| Flood threshold | 10 | Deauth frames, or disassoc frames, inside one window. Counted separately, per BSSID and channel. |
| Window | 5000 ms | When the window expires the count starts over. |
| Cooldown | 15000 ms | Same target stays quiet this long after an alert. |
| LED fast blink | 3000 ms | Fast blink, then the LED stays on for the cooldown. |
| Twin BSSIDs | 2 | Same SSID from this many BSSIDs that are not allowlisted. |
| Allowlist | empty | See below. |
| BLE name | `ShrikeFi-Watch` | Truncated to 20 characters on the air. |
| BLE passkey | `123456` | Placeholder. Change it before you use a board. See Pairing. |

A longer channel list means less time on each channel, so a short burst is easier to miss. If you know your AP is on channel 6, a list of just `6` will see more of it.

The allowlist string looks like this:

```text
MyWifi=aa:bb:cc:dd:ee:ff,11:22:33:44:55:66;Other=02:00:00:00:00:01
```

Up to 8 SSIDs, 4 MAC addresses each, 180 characters. SSIDs cannot contain `=`, `;`, or a comma. An empty allowlist turns off the rogue-BSSID check. The "same name, several BSSIDs" check still runs. If you have a mesh or a repeater, list every real BSSID or your own network looks like a twin.

You can change the same knobs from the phone after it has paired. Write a JSON object to the config characteristic (details below). A write changes RAM immediately. Add `"save":1` (or `true`) to keep it in NVS across reboot. `{"reset":1}` drops the saved copy and goes back to the menuconfig defaults. `reset` wins if you send other fields in the same object. A write from a phone that has not paired is rejected.

One BLE write is small (240 bytes). Set the allowlist in its own write if you are also changing the channel list.

Changing the threshold, window, cooldown, or twin minimum restarts the flood counters. The allowlist and the channel list do not.

## BLE

The board advertises as `ShrikeFi-Watch` (or whatever name you set). One primary service, three characteristics. Anyone in BLE range can connect and read the alerts, and the alerts contain SSIDs and BSSIDs, so do not run it somewhere you would rather keep those names private. Reading or writing the config characteristic needs pairing. Alert and status do not.

| Characteristic | UUID | Access |
| --- | --- | --- |
| Service | `8a1c0001-4e57-4b21-9c30-5f1a2b3c4d5e` | |
| Alert | `8a1c0002-4e57-4b21-9c30-5f1a2b3c4d5e` | read, notify, no pairing |
| Status | `8a1c0003-4e57-4b21-9c30-5f1a2b3c4d5e` | read, no pairing |
| Config | `8a1c0004-4e57-4b21-9c30-5f1a2b3c4d5e` | read and write, encrypted and authenticated |

The service UUID is also in the scan response. The name is in the advertising packet.

Alert notify (and a read of the same characteristic, which returns the last alert, or `{}` if there has not been one):

```json
{"type":"deauth_flood","channel":6,"bssid":"aa:bb:cc:dd:ee:ff","ssid":"Lab","count":10,"rssi":-55,"uptime":3}
```

`type` is one of `deauth_flood`, `disassoc_flood`, `evil_twin`, `rogue_bssid`.

- `deauth_flood` and `disassoc_flood`: `count` is how many frames of that kind were seen for this BSSID on this channel inside the window. `ssid` is filled in when a beacon or probe response for that BSSID was already seen, otherwise it is empty. Deauth frames themselves do not carry an SSID.
- `evil_twin`: the same SSID from at least `twin_min` BSSIDs that are not on the allowlist. `count` is how many of those BSSIDs are remembered (up to 8). `bssid` is the one that tripped it.
- `rogue_bssid`: the SSID is on the allowlist and this BSSID is not. `count` is 1.

`channel` is the channel the frame was received on. `rssi` is that frame. `uptime` is seconds since boot.

A hidden SSID (length zero) is ignored for the twin and rogue checks. Lots of networks hide the name, and they are not the same network.

Status read:

```json
{"mode":"monitor","channel":6,"deauth":3,"disassoc":1,"beacons":80,"probes":2,"alerts":4,"dropped":0,"uptime":42,"version":"0.1.0","led":"idle"}
```

`mode` is always `monitor`. `led` is `idle`, `alert`, or `cooldown`. `dropped` counts management frames that did not fit in the receive queue. `beacons` and `probes` are frames seen, not unique APs.

Config read, and the shape of a write:

```json
{"threshold":10,"window_ms":5000,"dwell_ms":250,"cooldown_ms":15000,"hold_ms":3000,"twin_min":2,"channels":"1,6,11","allow":""}
```

A write can send one field. Unknown keys are ignored. A value outside the menuconfig range is rejected and nothing changes. nRF Connect should be set to a text write, not a byte array. Use a write with response when you want to see the error code. A write without response is still rejected, but the phone may not show the ATT error.

Android usually raises the ATT MTU after connect. The alert JSON is about 120 to 180 bytes, so subscribe after the connection settles. If a notify looks cut off, disconnect, connect again, and check the serial log for the `mtu` line. This build asks for 256.

## Pairing

Alert and status stay open, so you can watch the board without typing anything. The config characteristic is the one that changes detection and holds the allowlist, so both the read and the write need an encrypted, authenticated link.

The board has no screen and no keyboard. It advertises IO capability DisplayOnly and uses LE Secure Connections with man-in-the-middle protection and bonding. Legacy pairing is turned off. When the phone starts pairing, the board injects the passkey from menuconfig and the phone is the keyboard. You type the six digits there.

The default passkey is `123456`. That number is a placeholder so the project builds. Change it before you rely on a board. `sdkconfig` is gitignored. Do not commit a passkey you actually use.

Change it with `idf.py menuconfig`, under Deauth Watch, BLE pairing passkey. Save, rebuild, and flash. A phone that already bonded keeps the old keys until you clear the bond. The new passkey is asked the next time a phone pairs.

The serial log prints the passkey once when BLE starts (`BLE passkey is ......`) and again when pairing starts (`pairing: type passkey ......`). That log line is how you see the number. The board does not print it on a display.

On the OnePlus 11, in nRF Connect:

1. Connect to `ShrikeFi-Watch`.
2. Read Status. That works with no pairing.
3. Before pairing, write the config characteristic with a response (the write button, not the write-without-response button). The value must not change. The error should be Insufficient Authentication (`0x05`) if this phone has never bonded, or Insufficient Encryption (`0x0f`) if a bond exists but the link is not encrypted yet.
4. Android should then ask you to pair. If it does not, open the nRF Connect menu for the connection and choose Bond. Type the six digits from the serial log.
5. The serial log should then say `link encrypted=1 authenticated=1 bonded=1`. Write the config again. A small object such as `{"dwell_ms":300}` should stick. Read the characteristic back to confirm.

A normal reboot keeps the bond. The next connection from that phone encrypts with the stored keys and does not ask for the passkey again. `idf.py erase-flash` wipes the bonds and the saved watch config together.

Clear the bond on the phone: Settings, Bluetooth, the gear next to `ShrikeFi-Watch`, Forget. Disconnect in nRF Connect as well.

Clear the bond on the board: hold the BOOT button and tap reset, or hold BOOT while you plug in the USB cable. Let go after the serial log says `BOOT held, BLE bonds erased`. That deletes the `nimble_bond` namespace only. The watch settings you saved over BLE stay. Clear the phone too, or it will try the old keys.

If the phone starts pairing again while a bond is still stored, the board drops that one bond and asks for the passkey. The new pairing still needs the passkey. If a retry gets stuck, clear both sides and pair once more.

## LED

GPIO21, active high.

| State | Pattern |
| --- | --- |
| idle | 60 ms on, then off until 2 seconds have passed |
| alert | 80 ms on, 80 ms off, for the hold time (default 3 s) |
| cooldown | solid on for the rest of the cooldown (default 15 s) |

A new alert during cooldown starts the fast blink again.

## Serial log

`idf.py -p PORT monitor`. A normal boot includes:

```text
watch: ShrikeFi deauth watch 0.1.0
watch: receive only: promiscuous sniff, the radio does not transmit
watch: service 8a1c0001-4e57-4b21-9c30-5f1a2b3c4d5e
watch: alert 8a1c0002-4e57-4b21-9c30-5f1a2b3c4d5e
watch: status 8a1c0003-4e57-4b21-9c30-5f1a2b3c4d5e
watch: config 8a1c0004-4e57-4b21-9c30-5f1a2b3c4d5e
```

Every 10 seconds:

```text
watch: listening ch=6 deauth=0 disassoc=0 beacons=12 probes=1 alerts=0 led=idle
```

An alert:

```text
watch: alert evil_twin ch=6 bssid=02:10:20:30:40:02 ssid=Lab count=2 rssi=-50
```

Wi-Fi driver logs are turned down to warnings so this is readable.

## Host tests

The detection rules, the frame parser, the config JSON, and the alert JSON are plain C. They run on the PC:

```sh
test/host/run.sh
```

That needs `gcc` or `clang` (`cc` on `PATH`). It builds with `-Wall -Wextra -Werror` and AddressSanitizer. No board and no ESP-IDF. CI runs the same script.

`scripts/check_rx_only.sh` is the transmit-symbol check. CI runs that too.

## GitHub Actions

`.github/workflows/firmware.yml` does three jobs:

- `test` on pull requests and on pushes to `main`: host tests and the receive-only check.
- `build` on the same events: ESP-IDF v5.5.1 in Docker, `idf.py build`, merge the image, upload `shrikefi-deauth-watch.bin` plus the separate bins and `flash_layout.txt` as an artifact.
- `release` only when a `v*` tag is pushed: attach those files to the GitHub Release. The asset name the web flasher should use is `shrikefi-deauth-watch.bin`, flashed at offset `0x0`.

The release job is part of the workflow file. It runs after that file is on `main` and you push a tag such as `v0.1.0`. A pull request does not create a release.

## Try it with nRF Connect on a OnePlus 11

1. Flash the board and open the serial monitor. Wait until you see the receive-only line.
2. Install nRF Connect (Nordic Semiconductor) from the Play Store on the OnePlus 11.
3. Allow the Bluetooth permission. If Android also asks for location, allow it for the test. On some versions the scan stays empty without it.
4. Open Scanner and look for `ShrikeFi-Watch`. Connect.
5. Open the service `8a1c0001-4e57-4b21-9c30-5f1a2b3c4d5e`.
6. On Status (`...0003`), tap the read button. You should get the status JSON, with `mode` equal to `monitor` and `version` equal to `0.1.0`.
7. On Alert (`...0002`), tap the notify subscribe button (the one with several arrows). Leave it on.
8. Use a second phone, or another access point you own, as the extra AP. The OnePlus is busy running nRF Connect, so it is a poor choice for the hotspot in the same test.

Evil twin, on your own gear: set the second phone's hotspot SSID to the same name as your own router, for a minute, near the board. Within a few hop cycles the serial log and the notify should show `evil_twin`. Turn the hotspot off when you are done.

Rogue BSSID: put your router's real BSSID in the allowlist (it is on the sticker, or in the router's admin page) for that same SSID, save it, then start your own hotspot with the same SSID. That save is a config write, so pair first. The Pairing section has the OnePlus steps. The hotspot's BSSID is not on the list, so the type should be `rogue_bssid`.

If both of your own access points share a name on purpose (a mesh, a repeater), list every BSSID. Otherwise the board will keep alerting, which is what it is supposed to do when it cannot tell them apart.

A busy room can also trip the flood counter. Raise the threshold if idle alerts show up and you were not running a test.

## Test only on your own network

This board hears every management frame the radio can decode, including networks that are not yours. That is how a passive monitor works. It is still your job to point it at something you are allowed to watch.

- Use your own router and your own phones for the demo photos and the video.
- Do not aim it at a neighbor, a campus network you do not administer, or a shop, and do not publish a log that names those networks.
- Do not add a transmit path. The CI check is there so a later edit that injects frames fails the build. Please leave it that way.
- This README does not describe how to generate deauth or disassoc frames. If your lab already has a controlled test on an AP you own, the board's job is to count those frames and alert once the threshold is crossed. Do not run that test against a network you do not own.
- The BLE notifications are not encrypted. They include SSIDs and BSSIDs. Disconnect the phone when you are done, or power the board down.

Shot list for the submission video and photos: [docs/demo-checklist.md](docs/demo-checklist.md).

## What is not proven on a board yet

CI compiles this for ESP32-S3 and runs the host tests. I have not flashed a Shrike-Fi from this repo in CI, and there is no on-air capture checked in. The first flash, the LED, the BLE notify on the OnePlus 11, and a real beacon from your own AP are still bench tests. So are the pairing prompt in nRF Connect, a config write rejected before pairing, and a bond that is still there after a reboot. Expect to fix a pin or a log line if the hardware disagrees with Cloakshrike's notes. The detection counts themselves are what `test/host/run.sh` covers.
