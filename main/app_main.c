#include "ble_svc.h"
#include "cli.h"
#include "runtime.h"
#include "rx_only.h"

#include "esp_log.h"
#include "nvs_flash.h"
#include "watch_core.h"

static const char *TAG = "watch";

static void nvs_init(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
}

void app_main(void)
{
    ble_svc_cbs_t cbs = {
        .read_status = runtime_write_status,
        .read_alert = runtime_write_alert,
        .read_config = runtime_write_config,
        .read_history = runtime_write_history,
        .write_config = runtime_apply_json,
        .ctx = NULL,
    };

    esp_log_level_set("wifi", ESP_LOG_WARN);
    nvs_init();
    runtime_init();

    ESP_LOGI(TAG, "ShrikeFi deauth watch %s", WATCH_FW_VERSION);
    ESP_LOGI(TAG, "receive only: promiscuous sniff, the radio does not transmit");

    runtime_start_radio();
    if (ble_svc_start(runtime_ble_name(), &cbs) != 0) {
        ESP_LOGE(TAG, "BLE did not start; serial alerts still work");
    }
    runtime_start_status_log();
    ESP_LOGI(TAG, "service %s", WATCH_UUID_SERVICE);
    ESP_LOGI(TAG, "alert %s", WATCH_UUID_ALERT);
    ESP_LOGI(TAG, "status %s", WATCH_UUID_STATUS);
    ESP_LOGI(TAG, "config %s", WATCH_UUID_CONFIG);
    ESP_LOGI(TAG, "history %s", WATCH_UUID_HISTORY);
    cli_start();
}
