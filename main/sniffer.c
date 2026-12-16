#include "sniffer.h"

#include "rx_only.h"

#include <string.h>

#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

/* This file only receives. Null mode does not bring up a station or an
 * access point, and nothing here starts a scan. The promiscuous callback
 * is an RX hook. Frame injection does not belong in this file.
 */

static const char *TAG = "sniffer";

#define SNIFF_QUEUE_LEN 32
#define SNIFF_FCS_LEN 4

typedef struct {
    uint8_t channels[WATCH_CHANNELS_MAX];
    size_t n;
    uint32_t dwell_ms;
} hop_cfg_t;

static QueueHandle_t s_queue;
static SemaphoreHandle_t s_hop_mu;
static hop_cfg_t s_hop;
static sniffer_frame_fn s_fn;
static void *s_fn_ctx;
static volatile uint8_t s_channel;
static uint32_t s_dropped;

uint8_t sniffer_channel(void)
{
    return __atomic_load_n(&s_channel, __ATOMIC_RELAXED);
}

uint32_t sniffer_dropped(void)
{
    return __atomic_load_n(&s_dropped, __ATOMIC_RELAXED);
}

static void note_drop(void)
{
    __atomic_fetch_add(&s_dropped, 1, __ATOMIC_RELAXED);
}

static void wifi_rx(void *buf, wifi_promiscuous_pkt_type_t type)
{
    const wifi_promiscuous_pkt_t *pkt;
    watch_parsed_t parsed;
    sniffer_frame_t ev;
    uint32_t len;
    uint8_t radio_ch;

    if (type != WIFI_PKT_MGMT || buf == NULL) {
        return;
    }
    pkt = (const wifi_promiscuous_pkt_t *)buf;
    /* The IDF simple_sniffer example treats a non-zero rx_state as an error
     * and treats sig_len as including the 4-byte FCS on a good frame. */
    if (pkt->rx_ctrl.rx_state != 0) {
        return;
    }
    len = pkt->rx_ctrl.sig_len;
    if (len <= SNIFF_FCS_LEN) {
        return;
    }
    len -= SNIFF_FCS_LEN;
    if (len > 512) {
        len = 512;
    }
    if (!watch_frame_parse(pkt->payload, len, &parsed)) {
        return;
    }
    memset(&ev, 0, sizeof(ev));
    ev.kind = parsed.kind;
    memcpy(ev.bssid, parsed.bssid, 6);
    ev.ssid_len = parsed.ssid_len;
    if (parsed.ssid_len > 0) {
        memcpy(ev.ssid, parsed.ssid, parsed.ssid_len);
    }
    radio_ch = (uint8_t)pkt->rx_ctrl.channel;
    if (radio_ch < 1 || radio_ch > 13) {
        radio_ch = sniffer_channel();
    }
    ev.channel = radio_ch;
    ev.rssi = (int8_t)pkt->rx_ctrl.rssi;
    ev.security = parsed.security;
    if (xQueueSend(s_queue, &ev, 0) != pdTRUE) {
        note_drop();
    }
}

static void worker_task(void *arg)
{
    sniffer_frame_t ev;
    (void)arg;
    while (1) {
        if (xQueueReceive(s_queue, &ev, portMAX_DELAY) == pdTRUE && s_fn != NULL) {
            s_fn(&ev, s_fn_ctx);
        }
    }
}

static void hop_task(void *arg)
{
    size_t index = 0;
    (void)arg;
    while (1) {
        hop_cfg_t cfg;
        esp_err_t err;
        xSemaphoreTake(s_hop_mu, portMAX_DELAY);
        cfg = s_hop;
        xSemaphoreGive(s_hop_mu);
        if (cfg.n == 0) {
            vTaskDelay(pdMS_TO_TICKS(200));
            continue;
        }
        if (index >= cfg.n) {
            index = 0;
        }
        err = esp_wifi_set_channel(cfg.channels[index], WIFI_SECOND_CHAN_NONE);
        if (err == ESP_OK) {
            __atomic_store_n(&s_channel, cfg.channels[index], __ATOMIC_RELAXED);
        } else {
            ESP_LOGW(TAG, "channel %u not set: %s", cfg.channels[index], esp_err_to_name(err));
        }
        index++;
        vTaskDelay(pdMS_TO_TICKS(cfg.dwell_ms));
    }
}

void sniffer_set_hop(const uint8_t *channels, size_t n, uint32_t dwell_ms)
{
    hop_cfg_t cfg;
    size_t i;
    if (s_hop_mu == NULL || channels == NULL || n == 0 || n > WATCH_CHANNELS_MAX) {
        return;
    }
    if (dwell_ms < WATCH_DWELL_MIN_MS) {
        dwell_ms = WATCH_DWELL_MIN_MS;
    }
    memset(&cfg, 0, sizeof(cfg));
    cfg.n = n;
    cfg.dwell_ms = dwell_ms;
    for (i = 0; i < n; i++) {
        cfg.channels[i] = channels[i];
    }
    xSemaphoreTake(s_hop_mu, portMAX_DELAY);
    s_hop = cfg;
    xSemaphoreGive(s_hop_mu);
}

esp_err_t sniffer_start(const uint8_t *channels, size_t n, uint32_t dwell_ms,
                        sniffer_frame_fn fn, void *ctx)
{
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    wifi_country_t country;
    wifi_promiscuous_filter_t filt = {.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT};
    wifi_promiscuous_filter_t ctrl = {.filter_mask = 0};
    esp_err_t err;

    if (channels == NULL || n == 0 || fn == NULL) {
        return ESP_ERR_INVALID_ARG;
    }

    s_fn = fn;
    s_fn_ctx = ctx;
    s_hop_mu = xSemaphoreCreateMutex();
    s_queue = xQueueCreate(SNIFF_QUEUE_LEN, sizeof(sniffer_frame_t));
    if (s_hop_mu == NULL || s_queue == NULL) {
        return ESP_ERR_NO_MEM;
    }
    sniffer_set_hop(channels, n, dwell_ms);
    __atomic_store_n(&s_channel, channels[0], __ATOMIC_RELAXED);

    err = esp_netif_init();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        return err;
    }
    err = esp_event_loop_create_default();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        return err;
    }
    err = esp_wifi_init(&cfg);
    if (err != ESP_OK) {
        return err;
    }
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
    /* Null mode: no station, no access point, no scan. Receive path only. */
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_NULL));

    memset(&country, 0, sizeof(country));
    memcpy(country.cc, "IN", 2);
    country.schan = 1;
    country.nchan = 13;
    country.max_tx_power = 80;
    country.policy = WIFI_COUNTRY_POLICY_MANUAL;
    ESP_ERROR_CHECK(esp_wifi_set_country(&country));

    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous_filter(&filt));
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous_ctrl_filter(&ctrl));
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous_rx_cb(wifi_rx));
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous(true));
    ESP_ERROR_CHECK(esp_wifi_set_channel(channels[0], WIFI_SECOND_CHAN_NONE));

    if (xTaskCreate(worker_task, "sniff", 4096, NULL, 5, NULL) != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    if (xTaskCreate(hop_task, "hop", 3072, NULL, 4, NULL) != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    ESP_LOGI(TAG, "promiscuous receive on, hop starts at channel %u", channels[0]);
    return ESP_OK;
}
