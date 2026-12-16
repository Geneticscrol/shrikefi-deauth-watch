idf_component_register(
    SRCS "app_main.c" "sniffer.c" "led.c" "ble_svc.c" "runtime.c" "cli.c"
    INCLUDE_DIRS "."
    REQUIRES nvs_flash esp_wifi esp_event esp_netif esp_timer esp_driver_gpio bt console watch_core
)
