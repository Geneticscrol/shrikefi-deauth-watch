# shrikefi-deauth-watch

This is my Vicharak fellowship project, firmware 0.2.0. It is a passive 2.4 GHz Wi-Fi monitor for the Shrike-Fi board. It listens for deauth floods, disassoc floods, a burst of new beacon names, one access point answering probes for several names, and a network name that shows up from more than one access point. It blinks the onboard LED and sends a BLE notification you can read in nRF Connect, or in the web dashboard that sits next to the flasher.

It does not join a network. It does not start an access point. It does not send beacons, probes, deauth, disassoc, or any other frame.

The radio is an ESP32-S3. The firmware is ESP-IDF v5.5.1, the same major version as [Cloakshrike](https://github.com/Geneticscrol/cloakshrike). The LED pin matches Cloakshrike and [shrikefi-ble-tag](https://github.com/Geneticscrol/shrikefi-ble-tag).

## It only receives

`main/sniffer.c` puts the Wi-Fi driver in null mode (`WIFI_MODE_NULL`, the same mode the ESP-IDF simple sniffer example uses) and registers a promiscuous receive callback. Null mode does not start a station or an access point, and this project never starts a scan, so it should not send probe requests either.

There is no call to the raw 802.11 transmit function `esp_wifi_80211_tx`, no access-point mode, no station mode, and no scan start, anywhere under `main/` or `components/`. `scripts/check_rx_only.sh` fails CI if one of those shows up. The header `main/rx_only.h` is included by the radio code so the rule sits next to the driver calls.

I have not confirmed silence with a second sniffer. The CI job builds the binary and runs the host tests. It does not watch the air. If you have another adapter, that is a useful thing to check on your own bench, and it is not something this README walks through.

BLE advertising is transmit, in the Bluetooth sense. That is how the phone finds the board. The Wi-Fi radio path above is the one that stays receive-only. Wi-Fi and BLE share the antenna, so while your phone is connected the sniffer misses some frames. Hopping still runs.

## Screenshots

These come from a real board on 16 Dec 2026, running 0.2.0 on a Windows laptop. The passkey is blanked out.

Boot log. It says receive only and lists the BLE UUIDs.

![Serial log at boot](docs/images/01-boot.png)

The serial CLI: `help` and `status`.

![Serial CLI help and status](docs/images/02-cli-status.png)

`config get` and the saved alert history.

![Config and saved alerts](docs/images/03-config-alerts.png)

A laptop that is not paired can read status, but config and history reads and config writes come back with Insufficient Authentication.

![BLE access checks without pairing](docs/images/04-ble-unpaired.png)

## Hardware

| Item | Value |
| --- | --- |
| Board | Vicharak Shrike-Fi |
| Chip | ESP32-S3, 240 MHz |
| Flash | 8 MB, DIO, 80 MHz |
| LED | GPIO21, active high |
| Console | USB Serial/JTAG on the native USB-C port, VID `303A` PID `1001` |
| Radio | 2.4 GHz only. No 5 GHz. |

The country setting is India, channels 1 to 13, because that is where this board is from. The hop list still decides which of those channels are used. Default is 1, 6 and 11.

The flash header is 8 MB because the board that was flashed reports 8 MB. A 4 MB header made the boot log warn that the chip was larger, then keep using 4 MB. A 4 MB part will not boot this image: the header is larger than the chip, and the ROM stops. The partition table is unchanged and still fits in the first 3 MB.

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
python -m esptool --chip esp32s3 -p PORT -b 460800 write_flash --flash_mode dio --flash_freq 80m --flash_size 8MB 0x0 build/shrikefi-deauth-watch.bin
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

Chip settings for that image: esp32s3, 8 MB flash, DIO, 80 MHz.

## Configure

`idf.py menuconfig`, then the Deauth Watch menu.

| Setting | Default | What it does |
| --- | --- | --- |
| Channel list | `1,6,11` | Channels to hop. 1 to 13, no duplicates. |
| Dwell | 250 ms | Time on each channel. |
| Deauth threshold | 10 | Deauth frames for one BSSID on one channel. |
| Deauth window | 5000 ms | When the window expires the deauth count starts over. |
| Disassoc threshold | 10 | Same idea, counted on its own. |
| Disassoc window | 5000 ms | Separate from the deauth window. |
| Beacon flood | 8 new pairs in 10000 ms | A BSSID and SSID together, the first time that pair is seen, after a 30 second warm-up on that channel. A normal access point beaconing about ten times a second does not count again. |
| Probe responses | 3 SSIDs in 10000 ms | One BSSID answering probes for this many different names. A normal access point answers for one name. |
| Cooldown | 15000 ms | Same target stays quiet this long after an alert. |
| LED hold | 3000 ms | The alert pattern runs, then the LED stays on for the cooldown. |
| Twin BSSIDs | 2 | Same visible SSID from this many physical access points that were not already in the room during the first 30 seconds after boot. |
| Allowlist | empty | See below. |
| BLE name | `ShrikeFi-Watch` | Truncated to 20 characters on the air. |
| Fixed BLE passkey | off | Leave this off. Each board makes its own passkey. See Pairing. |

A longer channel list means less time on each channel, so a short burst is easier to miss. If you know your AP is on channel 6, a list of just `6` will see more of it.

The allowlist string looks like this:

```text
MyWifi=aa:bb:cc:dd:ee:ff,11:22:33:44:55:66;Other=02:00:00:00:00:01
```

Up to 8 SSIDs, 4 MAC addresses each, 180 characters. SSIDs cannot contain `=`, `;`, or a comma. An empty allowlist turns off the rogue-BSSID check. The "same name, several access points" check still runs.

One radio often advertises more than one address. Those count as one access point when they differ only in the first octet or the locally administered bit, when the last five octets match, or when the last three octets match and only the low nibble of the last octet differs. A virtual interface on your own router is that case. An empty or hidden name is not a second access point.

For the first 30 seconds after boot, access points that are already on the air are remembered and do not raise a twin alert. An access point that shows up later, with a name you already heard and an address that is not the same radio, does. A mesh node or a repeater that is on when you power the board is learned with the room. One that joins later still alerts unless its address matches an allowlisted radio for that name. A virtual address of a radio you already listed counts as that radio, so you do not have to list every virtual address.

You can change the same knobs from the phone after it has paired, or from the serial CLI. A write that the board accepts is stored in NVS and is still there after reboot. `{"reset":1}` drops the saved copy and goes back to the menuconfig defaults. `reset` wins if you send other fields in the same object. It does not wipe the passkey or the alert history. A write from a phone that has not paired is rejected.

The old `"save":1` field is still accepted. It does not change anything, because every accepted write is saved. If one object contains both `threshold` and `deauth_threshold`, the later key wins for the deauth counter. `threshold` and `window_ms` still set both the deauth and the disassoc counters, so an older phone write keeps working.

One BLE write is small (240 bytes). Set the allowlist in its own write if you are also changing the channel list.

Changing a threshold, a window, the cooldown, or the twin minimum clears the in-window counters. Names already learned stay learned, so saving a setting does not make the room look new. Changing the channel list clears the beacon table and the twin memory, because the board is about to hear a different set of radios. Changing only the dwell does not. The 30 second warm-up and the 30 second learn window are compiled in. They are not menu items.

## BLE

The board advertises as `ShrikeFi-Watch` (or whatever name you set). One primary service, four characteristics. JSON on the wire is schema 2. That is the `"schema":2` field. Anyone in BLE range can connect and read the alerts, and the alerts contain SSIDs and BSSIDs, so do not run it somewhere you would rather keep those names private. Alert and status stay open. Config and alert history need a paired link, because history is the same names again.

| Characteristic | UUID | Access |
| --- | --- | --- |
| Service | `8a1c0001-4e57-4b21-9c30-5f1a2b3c4d5e` | |
| Alert | `8a1c0002-4e57-4b21-9c30-5f1a2b3c4d5e` | read, notify, no pairing |
| Status | `8a1c0003-4e57-4b21-9c30-5f1a2b3c4d5e` | read, no pairing |
| Config | `8a1c0004-4e57-4b21-9c30-5f1a2b3c4d5e` | read and write, encrypted and authenticated |
| History | `8a1c0005-4e57-4b21-9c30-5f1a2b3c4d5e` | read, encrypted and authenticated |

The service UUID is also in the scan response. The name is in the advertising packet.

Alert notify (and a read of the same characteristic, which returns the last alert, or `{}` if there has not been one):

```json
{"schema":2,"type":"deauth_flood","channel":6,"bssid":"aa:bb:cc:dd:ee:ff","ssid":"Lab","count":10,"rssi":-55,"uptime":3,"boot":4}
```

`type` is one of `deauth_flood`, `disassoc_flood`, `evil_twin`, `rogue_bssid`, `beacon_flood`, `probe_spoof`.

- `deauth_flood` and `disassoc_flood`: `count` is how many frames of that kind were seen for this BSSID on this channel inside the window. `ssid` is filled in when a beacon or probe response for that BSSID was already seen, otherwise it is empty. Deauth frames themselves do not carry an SSID.
- `evil_twin`: the same visible SSID from at least `twin_min` physical access points, and the one that tripped it was not in the room during the first 30 seconds after boot. `count` is how many of those access points are not on the allowlist (up to 8). `bssid` is the one that tripped it. `confidence` is `high` or `low`. High means this radio is open and another one stored for the same name is protected, or the other way around, or its RSSI is at least 20 dB away from every other radio already stored for that name. A loud router and a weak neighbour do not make every later radio high by themselves. Low still alerts. Other alert types do not have `confidence`.
- `rogue_bssid`: the SSID is on the allowlist and this access point is not the same radio as a listed address. `count` is 1.
- `beacon_flood`: this many BSSID and SSID pairs were seen for the first time, inside the beacon window, after that channel's 30 second warm-up. `count` is how many new pairs. A repeat of a pair already in the table does not count. The table holds 64 pairs. When it is full, a further pair is not counted, because dropping an old one would make that old one look new the next time it beacons.
- `probe_spoof`: one BSSID sent probe responses for several different SSIDs inside the probe window. `count` is how many names. An empty SSID does not count. This is the pattern where one radio answers as if it were many networks.

`channel` is the channel the frame was received on. `rssi` is that frame. `uptime` is seconds since this boot. `boot` is a counter stored in flash, starting at 1, so an alert from an earlier power cycle is not this one. `alerts clear` wipes the history and keeps the counter.

A hidden SSID (length zero) is ignored for the twin and rogue checks. Lots of networks hide the name, and they are not the same network.

Status read:

```json
{"schema":2,"mode":"monitor","channel":6,"deauth":3,"disassoc":1,"beacons":80,"probes":2,"alerts":4,"dropped":0,"uptime":42,"version":"0.2.0","led":"idle","channels":[{"ch":6,"deauth":3,"disassoc":1,"beacons":80,"probes":2,"rssi":-62}]}
```

`mode` is always `monitor`. `led` is `idle`, `cooldown`, or the alert type name while that pattern is running. `dropped` counts management frames that did not fit in the receive queue. `beacons` and `probes` are frames seen, not unique APs. `channels` lists only channels that have seen traffic. `rssi` there is the last frame on that channel.

Config read, and the shape of a write:

```json
{"schema":2,"threshold":10,"deauth_threshold":10,"deauth_window_ms":5000,"window_ms":5000,"disassoc_threshold":10,"disassoc_window_ms":5000,"beacon_threshold":8,"beacon_window_ms":10000,"probe_threshold":3,"probe_window_ms":10000,"dwell_ms":250,"cooldown_ms":15000,"hold_ms":3000,"twin_min":2,"channels":"1,6,11","allow":""}
```

A write can send one field. Unknown keys are ignored. A value outside the menuconfig range is rejected and nothing changes. nRF Connect should be set to a text write, not a byte array. Use a write with response when you want to see the error code. A write without response is still rejected, but the phone may not show the ATT error.

History read, newest alert first, up to 32:

```json
{"schema":2,"alerts":[{"schema":2,"type":"deauth_flood","channel":6,"bssid":"aa:bb:cc:dd:ee:ff","ssid":"Lab","count":10,"rssi":-55,"uptime":3,"boot":4}]}
```

The ring lives in RAM and is also written to NVS, so a reboot still has it. A BLE read is capped. If the phone cannot be given every alert, the object ends with `"truncated":1` and the newest ones are the ones that fit. The serial command `alerts` prints the full ring. `alerts clear` wipes RAM and the stored copy.

Android usually raises the ATT MTU after connect. The alert JSON is about 140 to 200 bytes, so subscribe after the connection settles. If a notify looks cut off, disconnect, connect again, and check the serial log for the `mtu` line. This build asks for 256.

## Pairing

Alert and status stay open, so you can watch the board without typing anything. The config characteristic is the one that changes detection and holds the allowlist, so both the read and the write need an encrypted, authenticated link.

The board has no screen and no keyboard. It advertises IO capability DisplayOnly and uses LE Secure Connections with man-in-the-middle protection and bonding. Legacy pairing is turned off. When the phone starts pairing, the board injects its passkey and the phone is the keyboard. You type the six digits there.

A release build does not share a passkey. On first boot the board draws a number with `esp_random`, stores it in NVS under `watch_sec`, and prints it on every later boot (`BLE passkey is ......`). Pairing prints it again (`pairing: type passkey ......`). The board does not print it on a display. `passkey` on the serial CLI prints it. `passkey regen` stores a new one. Phones that already bonded keep working until you run `bonds clear` or hold BOOT at reset.

There is a menuconfig switch, "Use a fixed BLE passkey (dev builds only)". Leave it off for anything you hand to someone else. When it is on, every board flashed with that `sdkconfig` uses the same number, and the placeholder in that menu is `123456`. `sdkconfig` is gitignored. Do not commit a passkey you actually use, and do not ship a release with the switch on. `passkey regen` refuses while the switch is on.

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
| deauth_flood | 80 ms on, 80 ms off |
| disassoc_flood | 80 ms on, 240 ms off |
| beacon_flood | three short flashes (40 ms on, 40 ms off), then off until 640 ms have passed |
| probe_spoof | 200 ms on, 200 ms off |
| evil_twin | 400 ms on, 100 ms off |
| rogue_bssid | 100 ms on, 100 ms off, 100 ms on, then off until 800 ms have passed |
| cooldown | solid on for the rest of the cooldown (default 15 s) |

The alert pattern runs for the hold time (default 3 s). A new alert during cooldown starts that type's pattern again. The status `led` field uses the same name. I have not filmed these on a board. The timings are what `main/led.c` waits on.

## Serial log

`idf.py -p PORT monitor`. A normal boot includes:

```text
watch: ShrikeFi deauth watch 0.2.0
watch: BLE passkey is 042817
watch: receive only: promiscuous sniff, the radio does not transmit
watch: service 8a1c0001-4e57-4b21-9c30-5f1a2b3c4d5e
watch: alert 8a1c0002-4e57-4b21-9c30-5f1a2b3c4d5e
watch: status 8a1c0003-4e57-4b21-9c30-5f1a2b3c4d5e
watch: config 8a1c0004-4e57-4b21-9c30-5f1a2b3c4d5e
watch: history 8a1c0005-4e57-4b21-9c30-5f1a2b3c4d5e
cli: serial CLI ready, type help
```

The passkey in that example is not a real one. Yours will be different, and you should cover it in a photo.

## Serial CLI

The same USB Serial/JTAG port also has a prompt, `watch> `. The 10 second status line still prints, so it will land in the middle of what you are typing. Press enter and the line you typed is still taken. Commands:

| Command | What it does |
| --- | --- |
| `help` | Lists the commands. |
| `status` | Prints the status JSON. |
| `config get` | Prints the config JSON. |
| `config set key=value` | Changes one field and saves it. Example: `config set dwell_ms=300`. |
| `alerts` | Prints the last 32 alerts, newest first. |
| `alerts clear` | Wipes that ring, including the copy in NVS. |
| `passkey` | Prints the six digits. |
| `passkey regen` | Stores a new random passkey. Refuses if the dev fixed-passkey switch is on. |
| `bonds clear` | Forgets paired phones. The phone has to pair again. |
| `reboot` | Restarts the board. |

Every 10 seconds:

```text
watch: listening ch=6 deauth=0 disassoc=0 beacons=12 probes=1 alerts=0 led=idle
```

An alert:

```text
watch: alert evil_twin ch=6 bssid=02:10:20:30:40:02 ssid=Lab count=2 rssi=-50 boot=4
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
6. On Status (`...0003`), tap the read button. You should get the status JSON, with `schema` equal to `2`, `mode` equal to `monitor`, and `version` equal to `0.2.0`.
7. On Alert (`...0002`), tap the notify subscribe button (the one with several arrows). Leave it on.
8. Use a second phone, or another access point you own, as the extra AP. The OnePlus is busy running nRF Connect, so it is a poor choice for the hotspot in the same test.

Evil twin, on your own gear: boot the board with only your own router on, and wait about 30 seconds so that router is learned. Then set the second phone's hotspot SSID to the same name, for a minute, near the board. Within a few hop cycles the serial log and the notify should show `evil_twin`. If the hotspot is already on at boot, it is learned with the room and does not alert. Turn the hotspot off when you are done.

Rogue BSSID: put your router's real BSSID in the allowlist (it is on the sticker, or in the router's admin page) for that same SSID, save it, then start your own hotspot with the same SSID. That save is a config write, so pair first. The Pairing section has the OnePlus steps. The hotspot's BSSID is not on the list, so the type should be `rogue_bssid`.

If both of your own access points share a name on purpose (a mesh, a repeater) and both are on at boot, they are learned and stay quiet. One that appears later still alerts. A virtual address of your router, the kind that only flips the first octet or the low nibble of the last octet, is the same radio and does not alert.

A quiet room should not raise `beacon_flood`. The counter is new BSSID and SSID pairs after the warm-up, not beacons per second. A burst of access points that were not there before still alerts.

The web page that shows the same JSON in a browser is `dashboard.html` in [shrikefi-webflasher](https://github.com/Geneticscrol/shrikefi-webflasher). It uses Web Bluetooth. I have not connected it to a phone or a board from this repo. The page's own tests only check that it parses the schema 2 JSON.

## Test only on your own network

This board hears every management frame the radio can decode, including networks that are not yours. That is how a passive monitor works. It is still your job to point it at something you are allowed to watch.

- Use your own router and your own phones for the demo photos and the video.
- Do not aim it at a neighbor, a campus network you do not administer, or a shop, and do not publish a log that names those networks.
- Do not add a transmit path. The CI check is there so a later edit that injects frames fails the build. Please leave it that way.
- This README does not describe how to generate deauth or disassoc frames. If your lab already has a controlled test on an AP you own, the board's job is to count those frames and alert once the threshold is crossed. Do not run that test against a network you do not own.
- The BLE notifications are not encrypted. They include SSIDs and BSSIDs. Disconnect the phone when you are done, or power the board down.

Shot list for the submission video and photos: [docs/demo-checklist.md](docs/demo-checklist.md).

## What is not proven on a board yet

CI compiles this for ESP32-S3 and runs the host tests. I have not flashed a Shrike-Fi from this repo in CI, and there is no on-air capture checked in. Still a bench test: the first flash, each LED pattern, the BLE notify on the OnePlus 11, a real beacon from your own AP, the pairing prompt, a config write rejected before pairing, a bond that is still there after a reboot, the random passkey printed at boot, `passkey regen`, `bonds clear`, the serial CLI, config that is still there after reboot without sending `"save":1`, the history characteristic, and the web dashboard. Expect to fix a pin or a log line if the hardware disagrees with Cloakshrike's notes. The detection counts themselves are what `test/host/run.sh` covers.
