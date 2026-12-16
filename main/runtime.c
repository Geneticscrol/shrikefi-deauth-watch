#include "runtime.h"

#include "ble_svc.h"
#include "led.h"
#include "rx_only.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "esp_log.h"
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

static void apply_hop_locked(void)
{
    uint8_t channels[WATCH_CHANNELS_MAX];
    size_t n = 0;
    if (hop_from_spec(s_cfg.channels, channels, &n) != 0) {
        return;
    }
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
    snprintf(s_last_alert, sizeof(s_last_alert), "{}");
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
    hit = watch_detect_observe(s_det, now, frame->kind, frame->channel, frame->bssid,
                               frame->ssid, frame->ssid_len, frame->rssi, &alert);
    if (hit == 1) {
        s_alerts++;
        if (watch_alert_format(&alert, uptime_s(), s_last_alert, sizeof(s_last_alert)) < 0) {
            snprintf(s_last_alert, sizeof(s_last_alert), "{}");
        }
        memcpy(json, s_last_alert, sizeof(json));
        hold = s_cfg.hold_ms;
        cool = s_cfg.limits.cooldown_ms;
    }
    xSemaphoreGive(s_mu);
    if (hit != 1) {
        return;
    }
    led_note_alert(now, hold, cool);
    watch_format_bssid(alert.bssid, bssid);
    ESP_LOGW(TAG, "alert %s ch=%u bssid=%s ssid=%s count=%u rssi=%d",
             watch_alert_type_name(alert.type), alert.channel, bssid,
             alert.ssid_len > 0 ? alert.ssid : "", alert.count, (int)alert.rssi);
    if (ble_svc_notify(json) != 0) {
        ESP_LOGI(TAG, "alert logged, no BLE subscriber");
    }
}

int runtime_write_status(char *dst, size_t dst_len, void *ctx)
{
    watch_status_t st;
    int n;
    (void)ctx;
    memset(&st, 0, sizeof(st));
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
    int save = 0;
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
        if (patch.has_window_ms) {
            next.limits.window_ms = patch.window_ms;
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
    save = patch.save;
    if (save) {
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
    xSemaphoreGive(s_mu);
    return 0;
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
