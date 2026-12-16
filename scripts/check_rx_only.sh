#!/bin/sh
# Fail if firmware sources grow a transmit path or an access-point mode.
# The names searched for here are the ones the firmware must not call.
set -e
cd "$(dirname "$0")/.."
if grep -RInE --include='*.c' --include='*.h' \
    'esp_wifi_80211_tx|esp_wifi_internal_tx|WIFI_MODE_AP[^A-Z_]|esp_wifi_scan_start|WIFI_MODE_STA[^A-Z_]' \
    main components
then
    echo "receive-only check failed"
    exit 1
fi
echo "receive-only check ok"
