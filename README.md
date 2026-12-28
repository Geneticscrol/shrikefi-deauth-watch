# shrikefi-deauth-watch

Firmware 0.2.0 for the Vicharak fellowship. It is a passive 2.4 GHz Wi-Fi monitor for the Vicharak Shrike-Fi board (ESP32-S3). It listens for management frames that look like a Wi-Fi attack on a network I am allowed to watch, then blinks the onboard LED and sends a BLE notification a phone can read.

It does not join a network, start an access point, or send any Wi-Fi frame. The point of the project is a small board that can sit in a room and say when something noisy is happening, without becoming another radio on the air.

ESP-IDF v5.5.1. The LED pin matches [Cloakshrike](https://github.com/Geneticscrol/cloakshrike) and [shrikefi-ble-tag](https://github.com/Geneticscrol/shrikefi-ble-tag).

- [It only receives](#it-only-receives)
- [What 0.2.0 does](#what-020-does)
- [Screenshots](#screenshots)
- [Hardware](#hardware)
- [Quick start](#quick-start)
- [Build from source](#build-from-source)
- [Configure](#configure)
- [BLE](#ble)
- [Pairing](#pairing)
- [Serial CLI](#serial-cli)
- [LED](#led)
- [How detection works](#how-detection-works)
- [Host tests and CI](#host-tests-and-ci)
- [Release](#release)
- [Bench results](#bench-results)
- [Limitations](#limitations)
- [Test only on networks you own](#test-only-on-networks-you-own)
- [License](#license)

## It only receives

`main/sniffer.c` puts the Wi-Fi driver in null mode (`WIFI_MODE_NULL`) and registers a promiscuous callback for management frames only. Null mode does not start a station or an access point. This project does not start a scan.

`scripts/check_rx_only.sh` fails CI if `main/` or `components/` calls `esp_wifi_80211_tx`, `esp_wifi_internal_tx`, `esp_wifi_scan_start`, or switches the driver to station or access-point mode. `main/rx_only.h` sits next to the radio code for the same rule.

BLE advertising is transmit, in the Bluetooth sense. That is how a phone finds the board. The Wi-Fi path above stays receive-only. Wi-Fi and BLE share the antenna, so a connected phone makes the sniffer miss some frames. Hopping still runs.

I have not confirmed silence with a second sniffer. CI builds the binary and runs the host tests. It does not watch the air.

## What 0.2.0 does

- Deauth flood: many deauth frames for one BSSID on one channel.
- Disassoc flood: the same idea, counted on its own.
- Beacon flood: many BSSID and SSID pairs seen for the first time, after a warm-up. A normal access point beaconing about ten times a second does not count again.
- Probe-response spoofing: one BSSID answering with several different names.
- Evil twin: the same visible SSID from more than one physical access point, after the room has been learned.
- Rogue BSSID: an allowlisted name from an access point that is not the radio you listed.
- Per-channel counts in the status JSON (deauth, disassoc, beacons, probes, last RSSI) for channels that have seen traffic.
- A ring of the last 32 alerts, in RAM and in NVS, so a reboot still has them.
- Config saved in NVS when a write is accepted.
- A random passkey per board, stored in NVS and printed at boot.
- LE Secure Connections pairing and bonding. Config and history need that link. Alert and status stay open.
- A serial CLI on the USB Serial/JTAG port.
- A different LED pattern for each alert type.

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
| BOOT | GPIO0, held at reset to erase BLE bonds |
| Console | USB Serial/JTAG on the native USB-C port, VID `303A` PID `1001` |
| Radio | 2.4 GHz only. Channels 1 to 13. No 5 GHz. |

The country setting is India (`IN`), channels 1 to 13, because that is where this board is from. The hop list still decides which of those channels are used. Default is 1, 6 and 11, 250 ms each.

The image header is 8 MB because the board that was flashed reports 8 MB. A 4 MB header made the boot log warn that the chip was larger, then keep using 4 MB. A 4 MB part will not boot this image: the header is larger than the chip, and the ROM stops. The partition table is unchanged. The factory app partition is 3 MB at `0x10000`, so it still fits.

GPIO 8, 9, 10, 11, 12 and 13 go to the FPGA. This firmware does not drive them.

The other USB-C port is a USB-UART bridge. Logs and the CLI come out of the native USB port, the one that shows up as "USB JTAG/serial debug unit". On the Windows laptop used for the bench, that port was COM3.

## Quick start

[Release v0.2.0](https://github.com/Geneticscrol/shrikefi-deauth-watch/releases/tag/v0.2.0) is on `main` and publishes five assets, including the merged image `shrikefi-deauth-watch.bin`. That file is the bootloader, the partition table, and the app. Flash it by itself at offset `0x0`.

```sh
python -m esptool --chip esp32s3 -p COM3 -b 460800 write_flash --flash_mode dio --flash_freq 80m --flash_size 8MB 0x0 shrikefi-deauth-watch.bin
```

Use your own serial port in place of `COM3`. Chip settings: esp32s3, 8 MB flash, DIO, 80 MHz.

The same merged file is what the web flasher takes. The page is [shrikefi-webflasher](https://geneticscrol.github.io/shrikefi-webflasher/), with a `shrikefi-deauth-watch` preset for `v0.2.0`. You can flash from there in Chrome or Edge, or with esptool as above.

The browser dashboard that talks to the board over Web Bluetooth is [dashboard.html](https://geneticscrol.github.io/shrikefi-webflasher/dashboard.html). Status and alerts work without pairing. History needs a paired link. I have not connected that page to a board yet. See [Limitations](#limitations).

Open a serial monitor on the same port, read the boot log, and cover the passkey if you take a photo. The prompt is `watch> `.

## Build from source

You need ESP-IDF v5.5.1 (any 5.5.x should match the `idf: ">=5.5"` line in `main/idf_component.yml`) with the `esp32s3` toolchain.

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
idf.py -p PORT flash monitor
```

`set-target` once per clone is enough. It writes `sdkconfig` from `sdkconfig.defaults`. `sdkconfig` is gitignored. If you change `sdkconfig.defaults` or `main/Kconfig.projbuild`, delete `sdkconfig` (or run `idf.py fullclean`) before the next build, or the old header stays.

`PORT` is `/dev/ttyACM0` on Linux, a `cu.usbmodem` device on macOS, or a COM port on Windows. Leave the monitor with Ctrl+].

`idf.py flash` writes three pieces. A normal flash does not erase NVS, so a saved config survives a reflash. `idf.py erase-flash` wipes NVS, including the passkey, the bonds, the saved config, and the alert history.

| File | Offset |
| --- | --- |
| bootloader | `0x0` |
| partition table | `0x8000` |
| app (`build/shrikefi_deauth_watch.bin`) | `0x10000` |

The merged image for the flasher is:

```sh
idf.py merge-bin -o shrikefi-deauth-watch.bin
```

That writes `build/shrikefi-deauth-watch.bin`. Flash that one file at `0x0`. Do not also flash the bootloader on top of it.

`scripts/ci_build.sh` does the same build in CI and checks that the app version string is `0.2.0` and the flash-size field is 8 MB. The last local build of this firmware was 923888 bytes, with 2225936 bytes free in the 3 MB factory partition.

## Configure

`idf.py menuconfig`, then the Deauth Watch menu. A value you later change from the CLI or from a paired phone is stored in NVS and wins over the menu default until you send `reset`.

| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Channel list | `1,6,11` | 1 to 13, no duplicates | Channels to hop. |
| Dwell | 250 ms | 50 to 5000 | Time on each channel. |
| Deauth threshold | 10 | 2 to 500 | Deauth frames for one BSSID on one channel. |
| Deauth window | 5000 ms | 200 to 60000 | When it expires, that deauth count starts over. |
| Disassoc threshold | 10 | 2 to 500 | Counted separately from deauth. |
| Disassoc window | 5000 ms | 200 to 60000 | Separate from the deauth window. |
| Beacon flood | 8 new pairs | 2 to 16 | New BSSID and SSID pairs inside the beacon window, after the warm-up. |
| Beacon window | 10000 ms | 200 to 60000 | Window for those new pairs. |
| Probe responses | 3 SSIDs | 2 to 8 | Names from one BSSID. |
| Probe window | 10000 ms | 200 to 60000 | Window for those names. |
| Cooldown | 15000 ms | 1000 to 300000 | That target stays quiet this long after an alert. |
| LED hold | 3000 ms | 200 to 30000 | Fast pattern, then the LED stays on for the cooldown. |
| Twin BSSIDs | 2 | 2 to 8 | Physical access points on one visible SSID. |
| Allowlist | empty | 8 names, 4 addresses, 180 characters | See below. |
| BLE name | `ShrikeFi-Watch` | 20 characters on the air | Shown in the scanner. |
| Fixed BLE passkey | off | | Leave this off. |

The 30 second beacon warm-up and the 30 second twin learn window are compiled in (`WATCH_BEACON_WARMUP_MS` and `WATCH_TWIN_LEARN_MS`). They are not menu items.

A longer channel list means less time on each channel, so a short burst is easier to miss. If you know the access point is on channel 6, a list of just `6` sees more of it.

From the serial prompt, `config set` changes one field and saves it:

```text
config set dwell_ms=300
config set channels=6
config set allow=Lab=aa:bb:cc:dd:ee:01
```

`allow` is the allowlist. The same string in menuconfig or in a BLE config write looks like this:

```text
Lab=aa:bb:cc:dd:ee:ff,11:22:33:44:55:66;Other=02:00:00:00:00:01
```

Up to 8 SSIDs, 4 MAC addresses each, 180 characters. SSIDs cannot contain `=`, `;`, or a comma. An empty allowlist turns off the rogue-BSSID check. The twin check still runs.

One radio often advertises more than one address. Those count as one access point when they differ only in the first octet or the locally administered bit, when the last five octets match, or when the last three octets match and only the low nibble of the last octet differs. A virtual interface on a home router is that case. You do not have to list every virtual address. An empty or hidden name is not a second access point.

`{"reset":1}` (or a config write with `reset`) drops the saved copy and goes back to the menuconfig defaults. `reset` wins if the same object has other fields. It does not wipe the passkey or the alert history. The old `"save":1` field is still accepted and does not change anything, because every accepted write is already saved.

`threshold` and `window_ms` still set both the deauth and the disassoc counters, so an older phone write keeps working. If one object contains both `threshold` and `deauth_threshold`, the later key wins for the deauth counter. Unknown keys are ignored. A value outside the range is rejected and nothing changes.

One BLE write is small (240 bytes). Set the allowlist in its own write if you are also changing the channel list.

Changing a threshold, a window, the cooldown, or the twin minimum clears the in-window counters. Names already learned stay learned, so saving a setting does not make the room look new. Changing the channel list clears the beacon table and the twin memory. Changing only the dwell does not.

## BLE

The board advertises as `ShrikeFi-Watch`, or the name you set. One primary service, four characteristics. JSON on the wire is schema 2 (`"schema":2`).

Anyone in BLE range can connect and read alerts. Alerts contain SSIDs and BSSIDs, so do not run the board somewhere you would rather keep those names private. Alert and status stay open. Config and history need an encrypted and authenticated link, because history is the same names again.

| Characteristic | UUID | Access |
| --- | --- | --- |
| Service | `8a1c0001-4e57-4b21-9c30-5f1a2b3c4d5e` | |
| Alert | `8a1c0002-4e57-4b21-9c30-5f1a2b3c4d5e` | read, notify, no pairing |
| Status | `8a1c0003-4e57-4b21-9c30-5f1a2b3c4d5e` | read, no pairing |
| Config | `8a1c0004-4e57-4b21-9c30-5f1a2b3c4d5e` | read and write, encrypted and authenticated |
| History | `8a1c0005-4e57-4b21-9c30-5f1a2b3c4d5e` | read, encrypted and authenticated |

The service UUID is also in the scan response. The name is in the advertising packet. This build asks for an ATT MTU of 256. The serial log prints `mtu` when the phone updates it.

Alert notify, and a read of the same characteristic (the last alert, or `{}` if there has not been one):

```json
{"schema":2,"type":"deauth_flood","channel":6,"bssid":"aa:bb:cc:dd:ee:ff","ssid":"Lab","count":10,"rssi":-55,"uptime":3,"boot":4}
```

`type` is one of `deauth_flood`, `disassoc_flood`, `beacon_flood`, `probe_spoof`, `evil_twin`, `rogue_bssid`.

`channel` is the channel the frame was received on. `rssi` is that frame. `uptime` is seconds since this boot. `boot` starts at 1 and is stored in flash, so an alert from an earlier power cycle has a different number. `alerts clear` wipes the history and keeps the counter. History saved by the 0.2.0 build from before the `boot` field still loads. Those alerts show `boot` 0.

An `evil_twin` alert also has `"confidence":"low"` or `"confidence":"high"`. The other types do not.

Status read:

```json
{"schema":2,"mode":"monitor","channel":6,"deauth":3,"disassoc":1,"beacons":80,"probes":2,"alerts":4,"dropped":0,"uptime":42,"version":"0.2.0","led":"idle","channels":[{"ch":6,"deauth":3,"disassoc":1,"beacons":80,"probes":2,"rssi":-62}]}
```

`mode` is always `monitor`. `version` is `0.2.0`. `led` is `idle`, `cooldown`, or the alert type name while that pattern is running. `dropped` counts management frames that did not fit in the receive queue of 32. `beacons` and `probes` are frames seen, not unique access points. `channels` lists only channels that have seen traffic. `rssi` there is the last frame on that channel.

Config read, and the shape of a write:

```json
{"schema":2,"threshold":10,"deauth_threshold":10,"deauth_window_ms":5000,"window_ms":5000,"disassoc_threshold":10,"disassoc_window_ms":5000,"beacon_threshold":8,"beacon_window_ms":10000,"probe_threshold":3,"probe_window_ms":10000,"dwell_ms":250,"cooldown_ms":15000,"hold_ms":3000,"twin_min":2,"channels":"1,6,11","allow":""}
```

A write can send one field. nRF Connect should be set to a text write, not a byte array. Use a write with response when you want to see the error code. A write without response is still rejected, but the phone may not show the ATT error.

History read, newest alert first, up to 32:

```json
{"schema":2,"alerts":[{"schema":2,"type":"deauth_flood","channel":6,"bssid":"aa:bb:cc:dd:ee:ff","ssid":"Lab","count":10,"rssi":-55,"uptime":3,"boot":4}]}
```

A BLE read is capped. If every alert does not fit, the object ends with `"truncated":1` and the newest ones are the ones that fit. The serial command `alerts` prints the full ring, up to 8192 bytes.

Android usually raises the MTU after connect. An alert is about 140 to 220 bytes once `boot` is included, and a bit more for `confidence`. Subscribe after the connection settles. If a notify looks cut off, disconnect, connect again, and check the serial log for the `mtu` line.

The live browser dashboard is [dashboard.html](https://geneticscrol.github.io/shrikefi-webflasher/dashboard.html). It parses this schema 2 JSON over Web Bluetooth. Status and alerts stay open. History needs pairing. I have not connected that page to this board yet.

## Pairing

Alert and status stay open. Config and history need an encrypted, authenticated link.

The board has no screen and no keyboard. It uses LE Secure Connections, man-in-the-middle protection, and bonding. Legacy pairing is off. IO capability is DisplayOnly: the phone is the keyboard, and the board injects the passkey.

A release build does not share a passkey. On first boot the board draws a number from 0 to 999999 with `esp_random`, stores it in NVS under the namespace `watch_sec` and the key `pkey`, and prints it on every later boot (`BLE passkey is ......`). Pairing prints it again (`pairing: type passkey ......`). `passkey` on the serial CLI prints the six digits. `passkey regen` stores a new one. Phones that already bonded keep working until you run `bonds clear` or hold BOOT at reset.

There is a menuconfig switch, "Use a fixed BLE passkey (dev builds only)". Leave it off. When it is on, every board flashed with that `sdkconfig` uses the number in the menu under it. The placeholder there is `123456`. `passkey regen` refuses while the switch is on. `sdkconfig` is gitignored. Do not ship a release with the switch on.

On a phone, in nRF Connect:

1. Connect to `ShrikeFi-Watch`.
2. Read Status (`...0003`). That works with no pairing.
3. Before pairing, a config read, a history read, or a config write with response should fail. On the bench, an unpaired config write came back Insufficient Authentication (`0x05`). A phone that already has a bond but has not encrypted the link yet can report Insufficient Encryption (`0x0f`) instead.
4. If Android does not ask to pair, open the nRF Connect menu for the connection and choose Bond. Type the six digits from the serial log. Cover them in a photo.
5. The serial log should then say `link encrypted=1 authenticated=1 bonded=1`. A small write such as `{"dwell_ms":300}` should stick. Read config back to confirm.

A normal reboot keeps the bond. The next connection from that phone encrypts with the stored keys and does not ask for the passkey again. `idf.py erase-flash` wipes the bonds, the passkey, the saved config, and the history together.

Clear the bond on the phone: Settings, Bluetooth, the gear next to `ShrikeFi-Watch`, Forget. Disconnect in nRF Connect as well.

Clear the bond on the board: hold the BOOT button and tap reset, or hold BOOT while you plug in USB. Let go after the serial log says `BOOT held, BLE bonds erased`. That deletes the `nimble_bond` namespace only. The watch settings you saved stay. Clear the phone too, or it will try the old keys.

If the phone starts pairing again while a bond is still stored, the board drops that one bond and asks for the passkey. The new pairing still needs the passkey. If a retry gets stuck, clear both sides and pair once more.

A paired config write from a phone has not been done on this board yet. The unpaired rejection has. See [Bench results](#bench-results).

## Serial CLI

The same USB Serial/JTAG port has the prompt `watch> `. The 10 second status line still prints, so it can land in the middle of what you are typing. Press enter and the line you typed is still taken.

| Command | What it does |
| --- | --- |
| `help` | Lists the commands. |
| `status` | Prints the status JSON. |
| `config get` | Prints the config JSON. |
| `config set key=value` | Changes one field and saves it. |
| `alerts` | Prints the last 32 alerts, newest first. |
| `alerts clear` | Wipes that ring in RAM and in NVS. The boot counter stays. |
| `passkey` | Prints the six digits. |
| `passkey regen` | Stores a new random passkey. Refuses if the dev switch is on. Old phones stay bonded until `bonds clear`. |
| `bonds clear` | Forgets paired phones. |
| `reboot` | Restarts the board. |

Every 10 seconds:

```text
watch: listening ch=6 deauth=0 disassoc=0 beacons=12 probes=1 alerts=0 led=idle
```

An alert:

```text
watch: alert deauth_flood ch=1 bssid=aa:bb:cc:dd:ee:ff ssid= count=10 rssi=-40 boot=2
```

A normal boot includes `ShrikeFi deauth watch 0.2.0`, `receive only: promiscuous sniff, the radio does not transmit`, a `boot` count, the passkey line, and the five UUIDs. The ESP-IDF `app_init` line should also say `0.2.0`. Wi-Fi driver logs are turned down to warnings.

## LED

GPIO21, active high. The timings are what `main/led.c` waits on. I have not filmed them on a board.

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

The alert pattern runs for the hold time (default 3 s). A new alert during cooldown starts that type's pattern again. The status `led` field uses the same name.

## How detection works

The radio hops the channel list. On each channel it counts management frames: deauth, disassoc, beacon, and probe response. Data frames are not collected. The receive queue holds 32 parsed frames. Anything that does not fit increments `dropped`.

Deauth and disassoc are counted per BSSID and channel, in a sliding window. A normal disconnect is a few frames. The default is 10 frames in 5 seconds. The two counters are separate, so a mix of both does not add together. Up to 24 of these buckets are remembered. The oldest is reused when that table is full. `ssid` on a flood alert is filled in when a beacon or probe response for that BSSID was already seen. The frames themselves do not carry an SSID.

Beacon flood does not count beacons per second. A normal access point beacons about ten times a second, and that used to look like an attack when the detector was counting repeats, or counting every BSSID it could see in a short window. It now counts a BSSID and SSID pair the first time that exact pair is seen. Each channel waits 30 seconds after boot, or after the channel list changes, while the baseline fills. During that warm-up, beacon flood is suppressed. The baseline holds 64 pairs. When it is full, a further pair is not counted, because dropping an old one would make that old one look new the next time it beacons. The default alert is 8 new pairs inside 10 seconds, after the warm-up. Hopping every 250 ms is not a channel-list change. Saving a threshold does not wipe the baseline.

Probe-response spoofing is one BSSID sending probe responses for several different SSIDs inside the probe window. The default is 3 names in 10 seconds. An empty SSID does not count. A normal access point answers for one name. The board remembers 8 of these BSSIDs, and 8 names on each.

Evil twin is the same visible SSID from more than one physical access point. Addresses count as one radio when they differ only in the first octet or the locally administered bit, when the last five octets match, or when the last three octets match and only the low nibble of the last octet differs. That is the usual shape of a multi-BSSID virtual interface on one router. A hidden or empty SSID is ignored. For the first 30 seconds after the first named beacon, access points already on the air are remembered and do not alert. An access point that shows up later, with a name already in the room and an address that is not the same radio, does. The default is 2 physical access points, and only the ones that are not on the allowlist are counted. Up to 8 are stored per name, and up to 16 names. A full list is not rotated, for the same reason as the beacon table.

`confidence` is only on `evil_twin`. `high` means the new radio is open and one already stored for that name is protected, or the other way around, or its RSSI is at least 20 dB from every other radio already stored for that name. Protected here means an RSN element, a WPA vendor element, or the privacy bit in the beacon capability field. `low` still alerts. A loud router and a weak neighbour do not by themselves make every later radio `high`.

Rogue BSSID is immediate, including during the learn window. The SSID is on the allowlist and this address is not the same radio as a listed one. `count` is 1. If that same frame would also be a twin, the rogue alert is the one that is sent, and the twin can follow on a later frame once the rogue cooldown is running.

A mesh node or a repeater that is already on at boot is learned with the room. One that joins later still alerts unless its address matches an allowlisted radio for that name.

To see a twin on gear you own: boot with only your own router on, wait about 30 seconds, then start a second access point you own with the same SSID, near the board. If that second radio is already on at boot, it is learned and does not alert. Turn it off when you are done. For a rogue alert, put the router's real BSSID in `allow` for that SSID, pair first if you write it over BLE, then start your own second access point with the same name.

A quiet room should not raise `beacon_flood`. A burst of access points that were not there before still can.

## Host tests and CI

The detection rules, the frame parser, the config JSON, and the alert JSON are plain C:

```sh
CC=gcc test/host/run.sh
```

`CC` defaults to `cc`. The flags are `-Wall -Wextra -Werror` plus AddressSanitizer. No board and no ESP-IDF. The cases include one access point beaconing at 10 Hz for 30 seconds, a multi-BSSID router that must not look like a twin, a burst of 20 new pairs that must alert, and a late same-SSID access point with a different address that must alert.

`scripts/check_rx_only.sh` is the transmit-symbol check.

`.github/workflows/firmware.yml` has three jobs:

- `test` on pull requests and on pushes to `main`: the receive-only check and `test/host/run.sh`.
- `build` on the same events: ESP-IDF v5.5.1 in Docker, `scripts/ci_build.sh`, and an artifact named `shrikefi-deauth-watch`.
- `release` only when a `v*` tag is pushed: attach the files below to the GitHub Release. A pull request skips this job.

## Release

[v0.2.0](https://github.com/Geneticscrol/shrikefi-deauth-watch/releases/tag/v0.2.0) is already on `main` and publishes these five assets:

| Asset | Flash offset |
| --- | --- |
| `shrikefi-deauth-watch.bin` | `0x0` (merged image) |
| `bootloader.bin` | `0x0` (bootloader only, not together with the merged image) |
| `partition-table.bin` | `0x8000` |
| `shrikefi-deauth-watch-app.bin` | `0x10000` |
| `flash_layout.txt` | the same offsets, and the 8 MB DIO 80 MHz settings |

A later release works the same way: merge to `main` first so the workflow file is there, then push a `v*` tag. The release job attaches the files above.

## Bench results

16 Dec 2026. A real ESP32-S3 with 8 MB of flash, on Windows, serial port COM3.

On the first 0.2.0 image, these passed: boot, a random passkey printed at boot, the serial CLI, status, history still there after a reboot, BLE status readable without pairing, and alert notifications. A config read, a history read, and an unpaired config write were all rejected with Insufficient Authentication.

That same image raised false `beacon_flood` and `evil_twin` alerts on ordinary access points and on a multi-BSSID home router, with no attack running.

After commit `628c1d5`, a 2 minute soak in the same room had zero beacon-flood alerts and zero evil-twin alerts, and it caught one real `deauth_flood` on channel 1.

Still not tested on this board: a paired config write from a phone, and the LED patterns. I have not checked the air with a second sniffer, and I have not opened the [browser dashboard](https://geneticscrol.github.io/shrikefi-webflasher/dashboard.html) against this board.

## Limitations

- 2.4 GHz only. A 5 GHz network is invisible.
- Only management frames. A problem that shows up only in data frames is invisible.
- The hop list is a sample. A burst on a channel the radio has left can be missed. A longer list makes that worse.
- Beacon flood and evil twin stay quiet for 30 seconds after boot, on purpose. An attack that is already in the room at power-on can be learned as normal.
- The beacon baseline stops at 64 pairs. Past that, new names are not counted.
- Confidence is a label on the twin alert. A `low` twin still notifies.
- BLE notifications are not encrypted. They include SSIDs and BSSIDs.
- A connected phone shares the antenna with the sniffer, so some frames are missed.
- The image header is 8 MB. A 4 MB module will not boot it.
- LED patterns, a paired phone config write, a second-sniffer check, and the [browser dashboard](https://geneticscrol.github.io/shrikefi-webflasher/dashboard.html) are not proven on hardware. The shot list for a later video is [docs/demo-checklist.md](docs/demo-checklist.md).

## Test only on networks you own

This board hears every management frame the radio can decode, including networks that are not yours. That is how a passive monitor works. It is still your job to point it at something you are allowed to watch.

Use your own router and your own phones for photos, video, and any test that expects an alert. Do not aim it at a neighbour, a campus network you do not administer, or a shop, and do not publish a log that names those networks.

Do not add a transmit path. The CI check is there so a later edit that injects frames fails the build.

This README does not describe how to generate deauth or disassoc frames. If a lab already has a controlled test on an access point you own, the board's job is to count those frames and alert once the threshold is crossed.

Disconnect the phone when you are done, or power the board down. The notifications are readable by anyone in BLE range.

## License

MIT. Copyright (c) 2026 Saksham Sud. The full text is [LICENSE](LICENSE).
