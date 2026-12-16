#include "runtime.h"

#include "ble_svc.h"
#include "led.h"
#include "rx_only.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "sdkconfig.h"

static const char *TAG = "watch";

typedef struct {
    watch_limits_t limits;
    uint32_t dwell_ms;
    uint32_t hold_ms;
    char channels[WATCH_CHANNEL_SPEC_MAX + 1];
    char allow[WATCH_ALLOW_SPEC_MAX + 1];
} runtime_cfg_t;

static SemaphoreHandle_t s_mu;
static watch_detect_t *s_det;
static runtime_cfg_t s_cfg;
static runtime_cfg_t s_kconfig;
static char s_last_alert[384];
static uint32_t s_deauth;
static uint32_t s_disassoc;
static uint32_t s_beacons;
static uint32_t s_probes;
static uint32_t s_alerts;
static int64_t s_boot_us;
static watch_history_t s_hist;
static watch_chan_t s_chans[13];
static uint32_t s_passkey;
static int s_passkey_fixed;
static uint16_t s_boot;
static char s_channels_applied[WATCH_CHANNEL_SPEC_MAX + 1];

static uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

static uint32_t uptime_s(void)
{
    return (uint32_t)((esp_timer_get_time() - s_boot_us) / 1000000);
}

static int hop_from_spec(const char *spec, uint8_t *channels, size_t *n_out)
{
    return watch_channels_parse(spec, channels, WATCH_CHANNELS_MAX, n_out);
}

static void remember_channels(const char *spec)
{
    if (spec == NULL) {
        spec = "";
    }
    if (s_channels_applied[0] != '\0' && strcmp(s_channels_applied, spec) != 0 && s_det != NULL) {
        watch_detect_note_channels_changed(s_det);
        ESP_LOGI(TAG, "channel list changed, beacon and twin baselines cleared");
    }
    snprintf(s_channels_applied, sizeof(s_channels_applied), "%s", spec);
}

static void apply_hop_locked(void)
{
    uint8_t channels[WATCH_CHANNELS_MAX];
    size_t n = 0;
    if (hop_from_spec(s_cfg.channels, channels, &n) != 0) {
        return;
    }
    remember_channels(s_cfg.channels);
    sniffer_set_hop(channels, n, s_cfg.dwell_ms);
}

static void load_kconfig(runtime_cfg_t *cfg)
{
    uint8_t channels[WATCH_CHANNELS_MAX];
    size_t n = 0;
    char err[64];

    memset(cfg, 0, sizeof(*cfg));
    cfg->limits.flood_threshold = CONFIG_DEAUTH_WATCH_FLOOD_THRESHOLD;
    cfg->limits.window_ms = CONFIG_DEAUTH_WATCH_WINDOW_MS;
    cfg->limits.disassoc_threshold = CONFIG_DEAUTH_WATCH_DISASSOC_THRESHOLD;
    cfg->limits.disassoc_window_ms = CONFIG_DEAUTH_WATCH_DISASSOC_WINDOW_MS;
    cfg->limits.beacon_threshold = CONFIG_DEAUTH_WATCH_BEACON_THRESHOLD;
    cfg->limits.beacon_window_ms = CONFIG_DEAUTH_WATCH_BEACON_WINDOW_MS;
    cfg->limits.probe_threshold = CONFIG_DEAUTH_WATCH_PROBE_THRESHOLD;
    cfg->limits.probe_window_ms = CONFIG_DEAUTH_WATCH_PROBE_WINDOW_MS;
    cfg->limits.cooldown_ms = CONFIG_DEAUTH_WATCH_COOLDOWN_MS;
    cfg->limits.twin_min_bssids = CONFIG_DEAUTH_WATCH_TWIN_MIN_BSSIDS;
    cfg->dwell_ms = CONFIG_DEAUTH_WATCH_DWELL_MS;
    cfg->hold_ms = CONFIG_DEAUTH_WATCH_ALERT_HOLD_MS;
    snprintf(cfg->channels, sizeof(cfg->channels), "%s", CONFIG_DEAUTH_WATCH_CHANNELS);
    if (hop_from_spec(cfg->channels, channels, &n) != 0) {
        ESP_LOGW(TAG, "menuconfig channel list is unusable, using 1,6,11");
        snprintf(cfg->channels, sizeof(cfg->channels), "1,6,11");
    }
    err[0] = '\0';
    if (watch_allowlist_valid(CONFIG_DEAUTH_WATCH_ALLOWLIST, err, sizeof(err)) != 0) {
        ESP_LOGW(TAG, "menuconfig allowlist ignored: %s", err[0] ? err : "bad allowlist");
    } else if (strlen(CONFIG_DEAUTH_WATCH_ALLOWLIST) <= WATCH_ALLOW_SPEC_MAX) {
        snprintf(cfg->allow, sizeof(cfg->allow), "%s", CONFIG_DEAUTH_WATCH_ALLOWLIST);
    } else {
        ESP_LOGW(TAG, "menuconfig allowlist is longer than %d characters, ignored", WATCH_ALLOW_SPEC_MAX);
    }
}

static void nvs_load(runtime_cfg_t *cfg)
{
    nvs_handle_t h;
    uint16_t u16;
    uint32_t u32;
    uint8_t u8;
    char ch[WATCH_CHANNEL_SPEC_MAX + 1];
    char allow[WATCH_ALLOW_SPEC_MAX + 1];
    size_t len;
    uint8_t channels[WATCH_CHANNELS_MAX];
    size_t n = 0;
    char err[64];

    if (nvs_open("watch", NVS_READONLY, &h) != ESP_OK) {
        return;
    }
    if (nvs_get_u16(h, "thr", &u16) == ESP_OK && u16 >= WATCH_THRESHOLD_MIN && u16 <= WATCH_THRESHOLD_MAX) {
        cfg->limits.flood_threshold = u16;
    }
    if (nvs_get_u32(h, "win", &u32) == ESP_OK && u32 >= WATCH_WINDOW_MIN_MS && u32 <= WATCH_WINDOW_MAX_MS) {
        cfg->limits.window_ms = u32;
    }
    if (nvs_get_u16(h, "dthr", &u16) == ESP_OK && u16 >= WATCH_THRESHOLD_MIN && u16 <= WATCH_THRESHOLD_MAX) {
        cfg->limits.disassoc_threshold = u16;
    }
    if (nvs_get_u32(h, "dwin", &u32) == ESP_OK && u32 >= WATCH_WINDOW_MIN_MS && u32 <= WATCH_WINDOW_MAX_MS) {
        cfg->limits.disassoc_window_ms = u32;
    }
    if (nvs_get_u16(h, "bthr", &u16) == ESP_OK && u16 >= WATCH_THRESHOLD_MIN && u16 <= WATCH_BEACON_THRESHOLD_MAX) {
        cfg->limits.beacon_threshold = u16;
    }
    if (nvs_get_u32(h, "bwin", &u32) == ESP_OK && u32 >= WATCH_WINDOW_MIN_MS && u32 <= WATCH_WINDOW_MAX_MS) {
        cfg->limits.beacon_window_ms = u32;
    }
    if (nvs_get_u16(h, "pthr", &u16) == ESP_OK && u16 >= WATCH_THRESHOLD_MIN && u16 <= WATCH_PROBE_THRESHOLD_MAX) {
        cfg->limits.probe_threshold = u16;
    }
    if (nvs_get_u32(h, "pwin", &u32) == ESP_OK && u32 >= WATCH_WINDOW_MIN_MS && u32 <= WATCH_WINDOW_MAX_MS) {
        cfg->limits.probe_window_ms = u32;
    }
    if (nvs_get_u32(h, "dwell", &u32) == ESP_OK && u32 >= WATCH_DWELL_MIN_MS && u32 <= WATCH_DWELL_MAX_MS) {
        cfg->dwell_ms = u32;
    }
    if (nvs_get_u32(h, "cool", &u32) == ESP_OK && u32 >= WATCH_COOLDOWN_MIN_MS && u32 <= WATCH_COOLDOWN_MAX_MS) {
        cfg->limits.cooldown_ms = u32;
    }
    if (nvs_get_u32(h, "hold", &u32) == ESP_OK && u32 >= WATCH_HOLD_MIN_MS && u32 <= WATCH_HOLD_MAX_MS) {
        cfg->hold_ms = u32;
    }
    if (nvs_get_u8(h, "twin", &u8) == ESP_OK && u8 >= WATCH_TWIN_MIN_BSSIDS && u8 <= WATCH_TWIN_MAX_BSSIDS) {
        cfg->limits.twin_min_bssids = u8;
    }
    len = sizeof(ch);
    if (nvs_get_str(h, "ch", ch, &len) == ESP_OK && hop_from_spec(ch, channels, &n) == 0) {
        snprintf(cfg->channels, sizeof(cfg->channels), "%s", ch);
    }
    len = sizeof(allow);
    err[0] = '\0';
    if (nvs_get_str(h, "allow", allow, &len) == ESP_OK &&
        watch_allowlist_valid(allow, err, sizeof(err)) == 0) {
        snprintf(cfg->allow, sizeof(cfg->allow), "%s", allow);
    }
    nvs_close(h);
    ESP_LOGI(TAG, "loaded saved config from nvs");
}

static int nvs_store(const runtime_cfg_t *cfg)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open("watch", NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return -1;
    }
    err = nvs_set_u16(h, "thr", cfg->limits.flood_threshold);
    if (err == ESP_OK) {
        err = nvs_set_u32(h, "win", cfg->limits.window_ms);
    }
    if (err == ESP_OK) {
        err = nvs_set_u16(h, "dthr", cfg->limits.disassoc_threshold);
    }
    if (err == ESP_OK) {
        err = nvs_set_u32(h, "dwin", cfg->limits.disassoc_window_ms);
    }
    if (err == ESP_OK) {
        err = nvs_set_u16(h, "bthr", cfg->limits.beacon_threshold);
    }
    if (err == ESP_OK) {
        err = nvs_set_u32(h, "bwin", cfg->limits.beacon_window_ms);
    }
    if (err == ESP_OK) {
        err = nvs_set_u16(h, "pthr", cfg->limits.probe_threshold);
    }
    if (err == ESP_OK) {
        err = nvs_set_u32(h, "pwin", cfg->limits.probe_window_ms);
    }
    if (err == ESP_OK) {
        err = nvs_set_u32(h, "dwell", cfg->dwell_ms);
    }
    if (err == ESP_OK) {
        err = nvs_set_u32(h, "cool", cfg->limits.cooldown_ms);
    }
    if (err == ESP_OK) {
        err = nvs_set_u32(h, "hold", cfg->hold_ms);
    }
    if (err == ESP_OK) {
        err = nvs_set_u8(h, "twin", cfg->limits.twin_min_bssids);
    }
    if (err == ESP_OK) {
        err = nvs_set_str(h, "ch", cfg->channels);
    }
    if (err == ESP_OK) {
        err = nvs_set_str(h, "allow", cfg->allow);
    }
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return err == ESP_OK ? 0 : -1;
}

static void nvs_clear(void)
{
    nvs_handle_t h;
    if (nvs_open("watch", NVS_READWRITE, &h) != ESP_OK) {
        return;
    }
    nvs_erase_all(h);
    nvs_commit(h);
    nvs_close(h);
}

static void history_load(void)
{
    nvs_handle_t h;
    uint8_t blob[WATCH_HISTORY_BLOB_MAX];
    size_t len = sizeof(blob);
    watch_history_clear(&s_hist);
    if (nvs_open("watch_hist", NVS_READONLY, &h) != ESP_OK) {
        return;
    }
    if (nvs_get_blob(h, "log", blob, &len) == ESP_OK) {
        watch_history_import(&s_hist, blob, len);
    }
    nvs_close(h);
}

static uint8_t s_hist_blob[WATCH_HISTORY_BLOB_MAX];

static void history_store(size_t n)
{
    nvs_handle_t h;
    if (n == 0 || nvs_open("watch_hist", NVS_READWRITE, &h) != ESP_OK) {
        return;
    }
    nvs_set_blob(h, "log", s_hist_blob, n);
    nvs_commit(h);
    nvs_close(h);
}

static void note_channel(uint8_t channel, watch_frame_kind_t kind, int8_t rssi)
{
    watch_chan_t *c;
    if (channel < 1 || channel > 13) {
        return;
    }
    c = &s_chans[channel - 1];
    c->channel = channel;
    c->rssi = rssi;
    switch (kind) {
    case WATCH_FRAME_DEAUTH:
        c->deauth++;
        break;
    case WATCH_FRAME_DISASSOC:
        c->disassoc++;
        break;
    case WATCH_FRAME_BEACON:
        c->beacons++;
        break;
    case WATCH_FRAME_PROBE_RESP:
        c->probes++;
        break;
    default:
        break;
    }
}

static void load_boot(void)
{
    nvs_handle_t h;
    uint32_t n = 0;
    if (nvs_open("watch_hist", NVS_READWRITE, &h) != ESP_OK) {
        s_boot = 1;
        ESP_LOGW(TAG, "boot counter not stored, using 1");
        return;
    }
    if (nvs_get_u32(h, "boot", &n) != ESP_OK) {
        n = 0;
    }
    if (n < 0xffffu) {
        n++;
    }
    s_boot = (uint16_t)n;
    nvs_set_u32(h, "boot", n);
    nvs_commit(h);
    nvs_close(h);
    ESP_LOGI(TAG, "boot %" PRIu32, n);
}

static void load_passkey(void)
{
    nvs_handle_t h;
    uint32_t key = 0;
    esp_err_t err;
#if CONFIG_DEAUTH_WATCH_DEV_FIXED_PASSKEY
    s_passkey_fixed = 1;
    s_passkey = (uint32_t)CONFIG_DEAUTH_WATCH_BLE_PASSKEY;
    ESP_LOGW(TAG, "dev build: BLE passkey is fixed by menuconfig");
#else
    s_passkey_fixed = 0;
    err = nvs_open("watch_sec", NVS_READONLY, &h);
    if (err == ESP_OK && nvs_get_u32(h, "pkey", &key) == ESP_OK && key <= 999999) {
        s_passkey = key;
        nvs_close(h);
    } else {
        if (err == ESP_OK) {
            nvs_close(h);
        }
        s_passkey = esp_random() % 1000000u;
        if (nvs_open("watch_sec", NVS_READWRITE, &h) == ESP_OK) {
            nvs_set_u32(h, "pkey", s_passkey);
            nvs_commit(h);
            nvs_close(h);
        }
        ESP_LOGI(TAG, "new BLE passkey stored");
    }
#endif
    ESP_LOGI(TAG, "BLE passkey is %06" PRIu32, s_passkey);
}

static void push_detect_locked(void)
{
    char err[64];
    watch_detect_set_limits(s_det, &s_cfg.limits);
    err[0] = '\0';
    if (watch_detect_set_allowlist(s_det, s_cfg.allow, err, sizeof(err)) != 0) {
        ESP_LOGW(TAG, "allowlist not applied: %s", err[0] ? err : "bad allowlist");
    }
}

const char *runtime_ble_name(void)
{
    return CONFIG_DEAUTH_WATCH_BLE_NAME;
}

void runtime_init(void)
{
    s_boot_us = esp_timer_get_time();
    s_mu = xSemaphoreCreateMutex();
    load_kconfig(&s_kconfig);
    s_cfg = s_kconfig;
    nvs_load(&s_cfg);
    s_det = watch_detect_create(&s_cfg.limits);
    history_load();
    load_boot();
    load_passkey();
    snprintf(s_last_alert, sizeof(s_last_alert), "{\"schema\":2}");
    if (s_det != NULL) {
        push_detect_locked();
    }
    led_init();
}

void runtime_start_radio(void)
{
    uint8_t channels[WATCH_CHANNELS_MAX];
    size_t n = 0;
    if (hop_from_spec(s_cfg.channels, channels, &n) != 0) {
        channels[0] = 1;
        channels[1] = 6;
        channels[2] = 11;
        n = 3;
    }
    remember_channels(s_cfg.channels);
    ESP_ERROR_CHECK(sniffer_start(channels, n, s_cfg.dwell_ms, runtime_on_frame, NULL));
}

void runtime_on_frame(const sniffer_frame_t *frame, void *ctx)
{
    watch_alert_t alert;
    char json[sizeof(s_last_alert)];
    uint32_t now;
    uint32_t hold;
    uint32_t cool;
    int hit = 0;
    size_t hist_n = 0;
    char bssid[18];

    (void)ctx;
    if (frame == NULL || s_det == NULL) {
        return;
    }
    switch (frame->kind) {
    case WATCH_FRAME_DEAUTH:
    case WATCH_FRAME_DISASSOC:
    case WATCH_FRAME_BEACON:
    case WATCH_FRAME_PROBE_RESP:
        break;
    default:
        return;
    }

    now = now_ms();
    xSemaphoreTake(s_mu, portMAX_DELAY);
    switch (frame->kind) {
    case WATCH_FRAME_DEAUTH:
        s_deauth++;
        break;
    case WATCH_FRAME_DISASSOC:
        s_disassoc++;
        break;
    case WATCH_FRAME_BEACON:
        s_beacons++;
        break;
    case WATCH_FRAME_PROBE_RESP:
        s_probes++;
        break;
    default:
        break;
    }
    note_channel(frame->channel, frame->kind, frame->rssi);
    hit = watch_detect_observe(s_det, now, frame->kind, frame->channel, frame->bssid,
                               frame->ssid, frame->ssid_len, frame->rssi, frame->security, &alert);
    if (hit == 1) {
        s_alerts++;
        alert.boot = s_boot;
        if (watch_alert_format(&alert, uptime_s(), s_last_alert, sizeof(s_last_alert)) < 0) {
            snprintf(s_last_alert, sizeof(s_last_alert), "{}");
        }
        memcpy(json, s_last_alert, sizeof(json));
        hold = s_cfg.hold_ms;
        cool = s_cfg.limits.cooldown_ms;
        watch_history_push(&s_hist, &alert, uptime_s());
        hist_n = watch_history_export(&s_hist, s_hist_blob, sizeof(s_hist_blob));
    }
    xSemaphoreGive(s_mu);
    if (hit != 1) {
        return;
    }
    history_store(hist_n);
    led_note_alert(now, hold, cool, alert.type);
    watch_format_bssid(alert.bssid, bssid);
    ESP_LOGW(TAG, "alert %s ch=%u bssid=%s ssid=%s count=%u rssi=%d boot=%u",
             watch_alert_type_name(alert.type), alert.channel, bssid,
             alert.ssid_len > 0 ? alert.ssid : "", alert.count, (int)alert.rssi,
             (unsigned)alert.boot);
    if (ble_svc_notify(json) != 0) {
        ESP_LOGI(TAG, "alert logged, no BLE subscriber");
    }
}

int runtime_write_status(char *dst, size_t dst_len, void *ctx)
{
    watch_status_t st;
    watch_chan_t seen[13];
    size_t nseen = 0;
    int i;
    int n;
    (void)ctx;
    memset(&st, 0, sizeof(st));
    memset(seen, 0, sizeof(seen));
    xSemaphoreTake(s_mu, portMAX_DELAY);
    st.channel = sniffer_channel();
    st.deauth = s_deauth;
    st.disassoc = s_disassoc;
    st.beacons = s_beacons;
    st.probes = s_probes;
    st.alerts = s_alerts;
    st.dropped = sniffer_dropped();
    st.uptime_s = uptime_s();
    st.version = WATCH_FW_VERSION;
    st.led = led_state_name();
    for (i = 0; i < 13; i++) {
        if (s_chans[i].channel != 0) {
            seen[nseen++] = s_chans[i];
        }
    }
    st.chans = seen;
    st.n_chans = nseen;
    n = watch_status_format(&st, dst, dst_len);
    xSemaphoreGive(s_mu);
    return n;
}

int runtime_write_alert(char *dst, size_t dst_len, void *ctx)
{
    int n;
    (void)ctx;
    xSemaphoreTake(s_mu, portMAX_DELAY);
    n = snprintf(dst, dst_len, "%s", s_last_alert);
    xSemaphoreGive(s_mu);
    if (n < 0 || (size_t)n >= dst_len) {
        return -1;
    }
    return n;
}

int runtime_write_config(char *dst, size_t dst_len, void *ctx)
{
    watch_config_view_t view;
    int n;
    (void)ctx;
    xSemaphoreTake(s_mu, portMAX_DELAY);
    view.threshold = s_cfg.limits.flood_threshold;
    view.window_ms = s_cfg.limits.window_ms;
    view.disassoc_threshold = s_cfg.limits.disassoc_threshold;
    view.disassoc_window_ms = s_cfg.limits.disassoc_window_ms;
    view.beacon_threshold = s_cfg.limits.beacon_threshold;
    view.beacon_window_ms = s_cfg.limits.beacon_window_ms;
    view.probe_threshold = s_cfg.limits.probe_threshold;
    view.probe_window_ms = s_cfg.limits.probe_window_ms;
    view.dwell_ms = s_cfg.dwell_ms;
    view.cooldown_ms = s_cfg.limits.cooldown_ms;
    view.hold_ms = s_cfg.hold_ms;
    view.twin_min = s_cfg.limits.twin_min_bssids;
    view.channels = s_cfg.channels;
    view.allow = s_cfg.allow;
    n = watch_config_format(&view, dst, dst_len);
    xSemaphoreGive(s_mu);
    return n;
}

int runtime_apply_json(const char *json, char *err, size_t err_len, void *ctx)
{
    watch_cfg_patch_t patch;
    int limits_changed = 0;
    (void)ctx;

    if (watch_cfg_parse(json, &patch, err, err_len) != 0) {
        return -1;
    }
    xSemaphoreTake(s_mu, portMAX_DELAY);
    if (patch.reset) {
        s_cfg = s_kconfig;
        push_detect_locked();
        apply_hop_locked();
        xSemaphoreGive(s_mu);
        nvs_clear();
        ESP_LOGI(TAG, "config reset to menuconfig defaults");
        return 0;
    }
    {
        runtime_cfg_t next = s_cfg;
        char allow_err[64];
        if (patch.has_threshold) {
            next.limits.flood_threshold = patch.threshold;
            limits_changed = 1;
        }
        if (patch.has_disassoc_threshold) {
            next.limits.disassoc_threshold = patch.disassoc_threshold;
            limits_changed = 1;
        }
        if (patch.has_beacon_threshold) {
            next.limits.beacon_threshold = patch.beacon_threshold;
            limits_changed = 1;
        }
        if (patch.has_probe_threshold) {
            next.limits.probe_threshold = patch.probe_threshold;
            limits_changed = 1;
        }
        if (patch.has_window_ms) {
            next.limits.window_ms = patch.window_ms;
            limits_changed = 1;
        }
        if (patch.has_disassoc_window_ms) {
            next.limits.disassoc_window_ms = patch.disassoc_window_ms;
            limits_changed = 1;
        }
        if (patch.has_beacon_window_ms) {
            next.limits.beacon_window_ms = patch.beacon_window_ms;
            limits_changed = 1;
        }
        if (patch.has_probe_window_ms) {
            next.limits.probe_window_ms = patch.probe_window_ms;
            limits_changed = 1;
        }
        if (patch.has_cooldown_ms) {
            next.limits.cooldown_ms = patch.cooldown_ms;
            limits_changed = 1;
        }
        if (patch.has_twin_min) {
            next.limits.twin_min_bssids = patch.twin_min;
            limits_changed = 1;
        }
        if (patch.has_dwell_ms) {
            next.dwell_ms = patch.dwell_ms;
        }
        if (patch.has_hold_ms) {
            next.hold_ms = patch.hold_ms;
        }
        if (patch.has_channels) {
            snprintf(next.channels, sizeof(next.channels), "%s", patch.channels);
        }
        if (patch.has_allow) {
            allow_err[0] = '\0';
            if (watch_allowlist_valid(patch.allow, allow_err, sizeof(allow_err)) != 0) {
                xSemaphoreGive(s_mu);
                if (err != NULL && err_len > 0) {
                    snprintf(err, err_len, "%s", allow_err[0] ? allow_err : "bad allowlist");
                }
                return -1;
            }
            snprintf(next.allow, sizeof(next.allow), "%s", patch.allow);
        }
        s_cfg = next;
        if (limits_changed) {
            watch_detect_set_limits(s_det, &s_cfg.limits);
        }
        if (limits_changed || patch.has_allow) {
            allow_err[0] = '\0';
            if (watch_detect_set_allowlist(s_det, s_cfg.allow, allow_err, sizeof(allow_err)) != 0) {
                xSemaphoreGive(s_mu);
                if (err != NULL && err_len > 0) {
                    snprintf(err, err_len, "%s", allow_err[0] ? allow_err : "bad allowlist");
                }
                return -1;
            }
        }
        apply_hop_locked();
    }
    {
        runtime_cfg_t snap = s_cfg;
        xSemaphoreGive(s_mu);
        if (nvs_store(&snap) != 0) {
            if (err != NULL && err_len > 0) {
                snprintf(err, err_len, "nvs save failed");
            }
            return -1;
        }
        ESP_LOGI(TAG, "config saved");
        return 0;
    }
}

int runtime_write_history(char *dst, size_t dst_len, void *ctx)
{
    int n;
    (void)ctx;
    xSemaphoreTake(s_mu, portMAX_DELAY);
    n = watch_history_format(&s_hist, dst, dst_len, NULL);
    xSemaphoreGive(s_mu);
    return n;
}

void runtime_alerts_clear(void)
{
    nvs_handle_t h;
    xSemaphoreTake(s_mu, portMAX_DELAY);
    watch_history_clear(&s_hist);
    xSemaphoreGive(s_mu);
    if (nvs_open("watch_hist", NVS_READWRITE, &h) == ESP_OK) {
        nvs_erase_all(h);
        nvs_set_u32(h, "boot", s_boot);
        nvs_commit(h);
        nvs_close(h);
    }
    ESP_LOGI(TAG, "alert history cleared");
}

uint32_t runtime_passkey(void)
{
    return s_passkey;
}

int runtime_passkey_regen(char *err, size_t err_len)
{
    nvs_handle_t h;
    if (s_passkey_fixed) {
        if (err != NULL && err_len > 0) {
            snprintf(err, err_len, "passkey is fixed in menuconfig");
        }
        return -1;
    }
    s_passkey = esp_random() % 1000000u;
    if (nvs_open("watch_sec", NVS_READWRITE, &h) != ESP_OK) {
        if (err != NULL && err_len > 0) {
            snprintf(err, err_len, "nvs save failed");
        }
        return -1;
    }
    nvs_set_u32(h, "pkey", s_passkey);
    nvs_commit(h);
    nvs_close(h);
    ESP_LOGI(TAG, "BLE passkey is %06" PRIu32, s_passkey);
    return 0;
}

int runtime_config_set_kv(const char *kv, char *err, size_t err_len)
{
    const char *eq;
    char key[32];
    char json[WATCH_ALLOW_SPEC_MAX + 80];
    size_t klen;
    int string_value;
    if (kv == NULL) {
        if (err != NULL && err_len > 0) {
            snprintf(err, err_len, "missing key=value");
        }
        return -1;
    }
    eq = strchr(kv, '=');
    if (eq == NULL || eq == kv) {
        if (err != NULL && err_len > 0) {
            snprintf(err, err_len, "use key=value");
        }
        return -1;
    }
    klen = (size_t)(eq - kv);
    if (klen == 0 || klen >= sizeof(key)) {
        if (err != NULL && err_len > 0) {
            snprintf(err, err_len, "bad key");
        }
        return -1;
    }
    memcpy(key, kv, klen);
    key[klen] = '\0';
    string_value = strcmp(key, "channels") == 0 || strcmp(key, "allow") == 0;
    if (string_value) {
        if (strchr(eq + 1, '"') != NULL) {
            if (err != NULL && err_len > 0) {
                snprintf(err, err_len, "quotes are not allowed in this value");
            }
            return -1;
        }
        snprintf(json, sizeof(json), "{\"%s\":\"%s\"}", key, eq + 1);
    } else {
        snprintf(json, sizeof(json), "{\"%s\":%s}", key, eq + 1);
    }
    return runtime_apply_json(json, err, err_len, NULL);
}

static void status_task(void *arg)
{
    (void)arg;
    while (1) {
        uint32_t deauth;
        uint32_t disassoc;
        uint32_t beacons;
        uint32_t probes;
        uint32_t alerts;
        vTaskDelay(pdMS_TO_TICKS(10000));
        xSemaphoreTake(s_mu, portMAX_DELAY);
        deauth = s_deauth;
        disassoc = s_disassoc;
        beacons = s_beacons;
        probes = s_probes;
        alerts = s_alerts;
        xSemaphoreGive(s_mu);
        ESP_LOGI(TAG, "listening ch=%u deauth=%" PRIu32 " disassoc=%" PRIu32 " beacons=%" PRIu32 " probes=%" PRIu32 " alerts=%" PRIu32 " led=%s",
                 sniffer_channel(), deauth, disassoc, beacons, probes, alerts, led_state_name());
    }
}

void runtime_start_status_log(void)
{
    xTaskCreate(status_task, "stat", 3072, NULL, 2, NULL);
}
