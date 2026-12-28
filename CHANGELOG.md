# Changelog

The version string in the firmware is `WATCH_FW_VERSION` in `components/watch_core/include/watch_core.h`. Tag [`v0.2.0`](https://github.com/Geneticscrol/shrikefi-deauth-watch/releases/tag/v0.2.0) is published on `main` with the five release assets. A later `v*` tag on `main` attaches a new release the same way. See the README.

## 0.2.0

- Each board draws its own BLE passkey with `esp_random` on first boot and stores it. A menuconfig switch can force one shared passkey for a dev build. That switch is off by default. The placeholder behind it is `123456`.
- Disassoc flood, beacon flood, and probe-response spoofing each have their own threshold and window. Deauth flood, evil twin, and rogue BSSID stay.
- Config writes are saved in NVS. The last 32 alerts are kept in RAM and in NVS. History is a BLE read that needs pairing. Alert and status stay open. JSON schema is 2.
- USB Serial/JTAG CLI: `help`, `status`, `config get`, `config set`, `alerts`, `alerts clear`, `passkey`, `passkey regen`, `bonds clear`, `reboot`.
- The LED pattern depends on the alert type.
- Beacon flood counts a BSSID and SSID pair once, after a 30 second warm-up on that channel. A full table of 64 pairs is not treated as new. Evil twin treats a router's virtual addresses as one radio, ignores a hidden SSID, and learns the room for 30 seconds after boot. An `evil_twin` alert has `confidence`. Every alert JSON has `boot`.
- The flash image header is 8 MB.

## 0.1.0

- First receive-only build for the Shrike-Fi ESP32-S3. Null mode, promiscuous management frames, no station, no access point, no scan.
- Deauth flood, evil twin, and rogue BSSID, with a BLE alert notify, a status read, and a config read and write.
- LE Secure Connections pairing with a passkey from menuconfig. The placeholder in that tree is `123456`.
- One LED pattern for any alert, then a solid cooldown.
- Host tests and the receive-only CI check. The image header in that tree is 4 MB.
