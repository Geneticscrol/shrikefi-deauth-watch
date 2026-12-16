#pragma once

#include "watch_core.h"

#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

typedef struct {
    watch_frame_kind_t kind;
    uint8_t channel;
    int8_t rssi;
    uint8_t bssid[6];
    uint8_t ssid_len;
    char ssid[WATCH_SSID_MAX + 1];
    uint8_t security;
} sniffer_frame_t;

typedef void (*sniffer_frame_fn)(const sniffer_frame_t *frame, void *ctx);

/* Starts null-mode Wi-Fi and promiscuous receive. channels has n entries, 1..13. */
esp_err_t sniffer_start(const uint8_t *channels, size_t n, uint32_t dwell_ms,
                        sniffer_frame_fn fn, void *ctx);

/* Replaces the hop list. Safe to call from another task after sniffer_start. */
void sniffer_set_hop(const uint8_t *channels, size_t n, uint32_t dwell_ms);

uint8_t sniffer_channel(void);
uint32_t sniffer_dropped(void);
