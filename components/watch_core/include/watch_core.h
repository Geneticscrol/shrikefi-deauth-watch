#pragma once

#include <stddef.h>
#include <stdint.h>

/* Portable detection core. No ESP-IDF types, so the host tests can compile it. */

#define WATCH_FW_VERSION "0.2.0"
#define WATCH_JSON_SCHEMA 2
#define WATCH_HISTORY_MAX 32
/* NVS blob: version byte, count, then 50-byte records. Older blobs
 * (a count byte and 48-byte records, no boot field) still load. */
#define WATCH_HISTORY_BLOB_MAX (2 + WATCH_HISTORY_MAX * 50)

#define WATCH_SSID_MAX 32
#define WATCH_CHANNELS_MAX 13
#define WATCH_CHANNEL_SPEC_MAX 48
#define WATCH_ALLOW_SPEC_MAX 180
#define WATCH_ALLOW_MAX 8
#define WATCH_ALLOW_BSSIDS 4
#define WATCH_BSSIDS_PER_SSID 8

#define WATCH_THRESHOLD_MIN 2
#define WATCH_THRESHOLD_MAX 500
#define WATCH_WINDOW_MIN_MS 200
#define WATCH_WINDOW_MAX_MS 60000
#define WATCH_DWELL_MIN_MS 50
#define WATCH_DWELL_MAX_MS 5000
#define WATCH_COOLDOWN_MIN_MS 1000
#define WATCH_COOLDOWN_MAX_MS 300000
#define WATCH_HOLD_MIN_MS 200
#define WATCH_HOLD_MAX_MS 30000
#define WATCH_TWIN_MIN_BSSIDS 2
#define WATCH_TWIN_MAX_BSSIDS 8
#define WATCH_BEACON_THRESHOLD_MAX 16
#define WATCH_PROBE_THRESHOLD_MAX 8
/* Per channel, after boot or a channel-list change, beacon names seen
 * in this window fill the baseline and do not count as a flood. */
#define WATCH_BEACON_WARMUP_MS 30000
#define WATCH_BEACON_BASELINE 64
/* Same-SSID BSSIDs seen in this window after boot are the room's own
 * access points. A twin is one that shows up after the window. */
#define WATCH_TWIN_LEARN_MS 30000
#define WATCH_TWIN_RSSI_JUMP 20

/* GATT UUIDs, 128-bit, standard string form.
 * Service  8a1c0001-4e57-4b21-9c30-5f1a2b3c4d5e
 * Alert    8a1c0002-4e57-4b21-9c30-5f1a2b3c4d5e  (read, notify)
 * Status   8a1c0003-4e57-4b21-9c30-5f1a2b3c4d5e  (read)
 * Config   8a1c0004-4e57-4b21-9c30-5f1a2b3c4d5e  (read, write, encrypted)
 * History  8a1c0005-4e57-4b21-9c30-5f1a2b3c4d5e  (read, encrypted)
 */
#define WATCH_UUID_SERVICE "8a1c0001-4e57-4b21-9c30-5f1a2b3c4d5e"
#define WATCH_UUID_ALERT "8a1c0002-4e57-4b21-9c30-5f1a2b3c4d5e"
#define WATCH_UUID_STATUS "8a1c0003-4e57-4b21-9c30-5f1a2b3c4d5e"
#define WATCH_UUID_CONFIG "8a1c0004-4e57-4b21-9c30-5f1a2b3c4d5e"
#define WATCH_UUID_HISTORY "8a1c0005-4e57-4b21-9c30-5f1a2b3c4d5e"

typedef struct {
    uint16_t flood_threshold;
    uint32_t window_ms;
    uint32_t cooldown_ms;
    uint8_t twin_min_bssids;
    uint16_t disassoc_threshold;
    uint32_t disassoc_window_ms;
    uint16_t beacon_threshold;
    uint32_t beacon_window_ms;
    uint16_t probe_threshold;
    uint32_t probe_window_ms;
} watch_limits_t;

typedef enum {
    WATCH_ALERT_NONE = 0,
    WATCH_ALERT_DEAUTH_FLOOD = 1,
    WATCH_ALERT_DISASSOC_FLOOD = 2,
    WATCH_ALERT_EVIL_TWIN = 3,
    WATCH_ALERT_ROGUE_BSSID = 4,
    WATCH_ALERT_BEACON_FLOOD = 5,
    WATCH_ALERT_PROBE_SPOOF = 6,
} watch_alert_type_t;

typedef enum {
    WATCH_FRAME_DEAUTH = 1,
    WATCH_FRAME_DISASSOC = 2,
    WATCH_FRAME_BEACON = 3,
    WATCH_FRAME_PROBE_RESP = 4,
} watch_frame_kind_t;

#define WATCH_SEC_UNKNOWN 0
#define WATCH_SEC_OPEN 1
#define WATCH_SEC_PROTECTED 2

#define WATCH_CONF_NONE 0
#define WATCH_CONF_LOW 1
#define WATCH_CONF_HIGH 2

typedef struct {
    watch_alert_type_t type;
    uint8_t channel;
    uint8_t bssid[6];
    uint8_t ssid_len;
    char ssid[WATCH_SSID_MAX + 1];
    uint16_t count;
    int8_t rssi;
    uint16_t boot;
    uint8_t confidence;
} watch_alert_t;

typedef struct {
    watch_frame_kind_t kind;
    uint8_t bssid[6];
    uint8_t ssid_len;
    char ssid[WATCH_SSID_MAX + 1];
    int has_ssid;
    uint8_t security;
} watch_parsed_t;

typedef struct watch_detect watch_detect_t;

watch_detect_t *watch_detect_create(const watch_limits_t *limits);
void watch_detect_destroy(watch_detect_t *det);
void watch_detect_set_limits(watch_detect_t *det, const watch_limits_t *limits);

/* spec is "SSID=aa:bb:cc:dd:ee:ff,11:22:33:44:55:66;Other=...".
 * An empty string clears the list. Returns 0 on success.
 * On failure the previous list is left as it was. err may be NULL. */
int watch_detect_set_allowlist(watch_detect_t *det, const char *spec, char *err, size_t err_len);
int watch_allowlist_valid(const char *spec, char *err, size_t err_len);

/* Returns 1 and fills alert, or 0 when the frame is counted but quiet.
 * ssid may be NULL when ssid_len is 0. security is WATCH_SEC_*. */
int watch_detect_observe(watch_detect_t *det, uint32_t now_ms, watch_frame_kind_t kind,
                         uint8_t channel, const uint8_t bssid[6], const char *ssid,
                         uint8_t ssid_len, int8_t rssi, uint8_t security, watch_alert_t *alert);

/* Drops the learned access points. Call this when the channel list changes
 * so the next dwell fills the baseline again instead of alerting. */
void watch_detect_note_channels_changed(watch_detect_t *det);

/* Returns 1 when mpdu is a beacon, probe response, deauth, or disassoc
 * with a usable BSSID. len is the MPDU length without the FCS. */
int watch_frame_parse(const uint8_t *mpdu, size_t len, watch_parsed_t *out);

/* "1,6,11" -> channel numbers. Duplicates and values outside 1..13 fail. */
int watch_channels_parse(const char *spec, uint8_t *out, size_t cap, size_t *n_out);

typedef struct {
    int has_threshold;
    uint16_t threshold;
    int has_disassoc_threshold;
    uint16_t disassoc_threshold;
    int has_beacon_threshold;
    uint16_t beacon_threshold;
    int has_probe_threshold;
    uint16_t probe_threshold;
    int has_window_ms;
    uint32_t window_ms;
    int has_disassoc_window_ms;
    uint32_t disassoc_window_ms;
    int has_beacon_window_ms;
    uint32_t beacon_window_ms;
    int has_probe_window_ms;
    uint32_t probe_window_ms;
    int has_dwell_ms;
    uint32_t dwell_ms;
    int has_cooldown_ms;
    uint32_t cooldown_ms;
    int has_hold_ms;
    uint32_t hold_ms;
    int has_twin_min;
    uint8_t twin_min;
    int has_channels;
    char channels[WATCH_CHANNEL_SPEC_MAX + 1];
    int has_allow;
    char allow[WATCH_ALLOW_SPEC_MAX + 1];
    int save;
    int reset;
} watch_cfg_patch_t;

/* One flat JSON object. Unknown keys are ignored. A bad value fails the
 * whole object and leaves *out zeroed. err may be NULL. */
int watch_cfg_parse(const char *json, watch_cfg_patch_t *out, char *err, size_t err_len);

const char *watch_alert_type_name(watch_alert_type_t type);

int watch_alert_format(const watch_alert_t *alert, uint32_t uptime_s, char *dst, size_t dst_len);

typedef struct {
    uint8_t channel;
    uint32_t deauth;
    uint32_t disassoc;
    uint32_t beacons;
    uint32_t probes;
    int8_t rssi;
} watch_chan_t;

typedef struct {
    uint8_t channel;
    uint32_t deauth;
    uint32_t disassoc;
    uint32_t beacons;
    uint32_t probes;
    uint32_t alerts;
    uint32_t dropped;
    uint32_t uptime_s;
    const char *version;
    const char *led;
    const watch_chan_t *chans;
    size_t n_chans;
} watch_status_t;

int watch_status_format(const watch_status_t *status, char *dst, size_t dst_len);

typedef struct {
    uint16_t threshold;
    uint32_t window_ms;
    uint16_t disassoc_threshold;
    uint32_t disassoc_window_ms;
    uint16_t beacon_threshold;
    uint32_t beacon_window_ms;
    uint16_t probe_threshold;
    uint32_t probe_window_ms;
    uint32_t dwell_ms;
    uint32_t cooldown_ms;
    uint32_t hold_ms;
    uint8_t twin_min;
    const char *channels;
    const char *allow;
} watch_config_view_t;

typedef struct {
    watch_alert_t alert;
    uint32_t uptime_s;
} watch_hist_item_t;

typedef struct {
    watch_hist_item_t items[WATCH_HISTORY_MAX];
    uint8_t next;
    uint8_t count;
} watch_history_t;

void watch_history_clear(watch_history_t *hist);
void watch_history_push(watch_history_t *hist, const watch_alert_t *alert, uint32_t uptime_s);
/* Newest first. Sets *truncated when the buffer could not hold every alert. */
int watch_history_format(const watch_history_t *hist, char *dst, size_t dst_len, int *truncated);
/* Oldest first, 48 bytes each, after a one-byte count. Returns bytes written. */
size_t watch_history_export(const watch_history_t *hist, uint8_t *dst, size_t dst_len);
int watch_history_import(watch_history_t *hist, const uint8_t *src, size_t len);

int watch_config_format(const watch_config_view_t *cfg, char *dst, size_t dst_len);

void watch_format_bssid(const uint8_t mac[6], char out[18]);
