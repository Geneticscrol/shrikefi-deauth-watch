# Demo shots

Use this list when you film the submission. Shoot on your own router and your own phones. If a neighbor's network name shows up in the serial log, crop it or wait until the line has scrolled off before you record.

Firmware [`v0.2.0`](https://github.com/Geneticscrol/shrikefi-deauth-watch/releases/tag/v0.2.0) is already published. The web flasher is at [shrikefi-webflasher](https://geneticscrol.github.io/shrikefi-webflasher/) with the `shrikefi-deauth-watch` preset. The Web Bluetooth dashboard is [dashboard.html](https://geneticscrol.github.io/shrikefi-webflasher/dashboard.html). That dashboard has not been verified against a board yet.

Do not describe or show a way to generate deauth frames in the video. If you already have a lab setup that does that on your own AP, you can film the board's reaction (the log line, the notify, the LED). Leave the other machine out of the explanation.

## Photos

- [ ] Board close-up on a desk, both USB-C ports visible, the user LED visible. A ruler or a coin in frame is enough to show scale.
- [ ] USB cable in the native USB port (the one that enumerates as USB JTAG/serial, VID 303A).
- [ ] `idf.py menuconfig` open on the Deauth Watch menu, so the channel list, threshold, window, and allowlist are readable.
- [ ] Serial log at boot. The lines should include `receive only: promiscuous sniff, the radio does not transmit`, firmware `0.2.0` (the `app_init` line `App version` should say `0.2.0` as well), a `boot` count, and the five UUIDs. Cover the passkey digits. There should be no flash-size warning about a header smaller than the chip.
- [ ] Serial log of a periodic `listening ch=` line while the board is idle, so channel hopping is visible across two or three lines.
- [ ] Serial log of one `alert` line. Prefer an `evil_twin` or `rogue_bssid` from your own hotspot test, because that does not need extra equipment.
- [ ] nRF Connect scanner on the OnePlus 11, with `ShrikeFi-Watch` in the list.
- [ ] nRF Connect connected, status characteristic expanded, JSON readable (`schema` 2, `mode`, `channel`, counters, `uptime`, `version` 0.2.0, and `channels` if any traffic was seen).
- [ ] nRF Connect with notify turned on for the alert characteristic, and one JSON notify visible (`type`, `channel`, `bssid`, `ssid`, `count`, `rssi`, `uptime`, `boot`). An `evil_twin` notify also has `confidence`.
- [ ] Optional: the config characteristic after a paired write, and the value read back, so it is obvious the threshold or channel list changed.
- [ ] nRF Connect showing a rejected config write before pairing. The error should read Insufficient Authentication or Insufficient Encryption, and the value should be unchanged.
- [ ] The Android pairing dialog on the OnePlus 11, with the passkey field visible. If you changed the passkey away from the placeholder, cover the digits.
- [ ] Serial log after pairing: `link encrypted=1 authenticated=1 bonded=1`.
- [ ] After a reboot, nRF Connect writing config again without a new passkey prompt, so the bond is still there.
- [ ] After a reboot, a config change you made (dwell, or one detector threshold) is still the value you set. You should not have had to send `"save":1`.
- [ ] History characteristic (`...0005`) read after pairing, with one alert you already saw. Before pairing, the read should be rejected.
- [ ] Serial CLI: `help`, `status`, `config set dwell_ms=300`, `alerts`, `passkey`. Cover the digits. Do not film `passkey regen` unless you are ready to pair again.
- [ ] GitHub Actions run for this repo, test job and build job both green.
- [ ] [Release v0.2.0](https://github.com/Geneticscrol/shrikefi-deauth-watch/releases/tag/v0.2.0) with all five assets visible (`shrikefi-deauth-watch.bin`, `shrikefi-deauth-watch-app.bin`, `bootloader.bin`, `partition-table.bin`, `flash_layout.txt`).
- [ ] Optional: the [browser dashboard](https://geneticscrol.github.io/shrikefi-webflasher/dashboard.html) connected in Chrome or Edge, with status JSON visible. Cover the passkey if the pairing dialog appears. This path has not been verified on hardware yet.

## Short video clips

- [ ] LED idle: one short flash, then off for about two seconds. Say that this is the listening state.
- [ ] LED alert: the pattern for that type (see the README table) for about three seconds, then solid on (cooldown). One clip can cover both if you leave it running. If you can catch two types, film them separately so the patterns are not the same clip.
- [ ] Phone: scan, connect, read status, subscribe to alert. Wait about 30 seconds after boot so the router you already have is learned, then bring up a second access point you own with the same SSID. Keep the notify JSON in frame when it arrives.
- [ ] Serial monitor in the same window of time as the notify, so the log line and the phone match.

## What a good clip shows

- The board is only plugged in for power and the serial log. It is not joined to the Wi-Fi network.
- The alert names your own SSID, not a network you do not control.
- The LED pattern changes when the alert line appears, and goes solid afterwards.
- The JSON on the phone has the fields listed in the README.

## What to leave out

- Any tool, command, or website used to transmit deauth, disassoc, or forged beacon frames.
- A shot of someone else's network name, if you can avoid it.
- A claim that the radio was checked with a second sniffer. This repo's CI builds the firmware and runs the host tests. It does not watch the air.
