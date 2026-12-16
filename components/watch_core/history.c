#include "watch_core.h"

#include <stdio.h>
#include <string.h>

void watch_history_clear(watch_history_t *hist)
{
    if (hist == NULL) {
        return;
    }
    memset(hist, 0, sizeof(*hist));
}

void watch_history_push(watch_history_t *hist, const watch_alert_t *alert, uint32_t uptime_s)
{
    watch_hist_item_t *slot;
    if (hist == NULL || alert == NULL) {
        return;
    }
    slot = &hist->items[hist->next];
    slot->alert = *alert;
    slot->uptime_s = uptime_s;
    hist->next = (uint8_t)((hist->next + 1) % WATCH_HISTORY_MAX);
    if (hist->count < WATCH_HISTORY_MAX) {
        hist->count++;
    }
}

static void put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
    p[2] = (uint8_t)((v >> 16) & 0xff);
    p[3] = (uint8_t)((v >> 24) & 0xff);
}

static uint16_t get_u16(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t get_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

#define HIST_REC 50
#define HIST_REC_V1 48
#define HIST_MAGIC 0xB2

static void write_rec(uint8_t *p, const watch_hist_item_t *item)
{
    memset(p, 0, HIST_REC);
    p[0] = (uint8_t)item->alert.type;
    p[1] = item->alert.channel;
    memcpy(p + 2, item->alert.bssid, 6);
    p[8] = item->alert.ssid_len;
    if (item->alert.ssid_len > 0) {
        uint8_t n = item->alert.ssid_len;
        if (n > WATCH_SSID_MAX) {
            n = WATCH_SSID_MAX;
        }
        memcpy(p + 9, item->alert.ssid, n);
    }
    put_u16(p + 41, item->alert.count);
    p[43] = (uint8_t)item->alert.rssi;
    put_u32(p + 44, item->uptime_s);
    put_u16(p + 48, item->alert.boot);
}

static void read_rec(const uint8_t *p, watch_hist_item_t *item)
{
    uint8_t n;
    memset(item, 0, sizeof(*item));
    item->alert.type = (watch_alert_type_t)p[0];
    item->alert.channel = p[1];
    memcpy(item->alert.bssid, p + 2, 6);
    n = p[8];
    if (n > WATCH_SSID_MAX) {
        n = WATCH_SSID_MAX;
    }
    item->alert.ssid_len = n;
    if (n > 0) {
        memcpy(item->alert.ssid, p + 9, n);
    }
    item->alert.ssid[n] = '\0';
    item->alert.count = get_u16(p + 41);
    item->alert.rssi = (int8_t)p[43];
    item->uptime_s = get_u32(p + 44);
    item->alert.boot = get_u16(p + 48);
}

size_t watch_history_export(const watch_history_t *hist, uint8_t *dst, size_t dst_len)
{
    uint8_t count;
    uint8_t i;
    uint8_t start;
    if (hist == NULL || dst == NULL || dst_len < 2) {
        return 0;
    }
    count = hist->count;
    if ((size_t)(2 + (size_t)count * HIST_REC) > dst_len) {
        return 0;
    }
    dst[0] = HIST_MAGIC;
    dst[1] = count;
    if (count == 0) {
        return 2;
    }
    start = (uint8_t)((hist->next + WATCH_HISTORY_MAX - count) % WATCH_HISTORY_MAX);
    for (i = 0; i < count; i++) {
        uint8_t idx = (uint8_t)((start + i) % WATCH_HISTORY_MAX);
        write_rec(dst + 2 + (size_t)i * HIST_REC, &hist->items[idx]);
    }
    return 2 + (size_t)count * HIST_REC;
}

static int import_records(watch_history_t *hist, const uint8_t *src, uint8_t count, size_t rec, int has_boot)
{
    uint8_t i;
    watch_history_clear(hist);
    for (i = 0; i < count; i++) {
        watch_hist_item_t item;
        uint8_t raw[HIST_REC];
        memset(raw, 0, sizeof(raw));
        memcpy(raw, src + (size_t)i * rec, rec);
        read_rec(raw, &item);
        if (!has_boot) {
            item.alert.boot = 0;
        }
        watch_history_push(hist, &item.alert, item.uptime_s);
    }
    return 0;
}

int watch_history_import(watch_history_t *hist, const uint8_t *src, size_t len)
{
    uint8_t count;
    if (hist == NULL || src == NULL || len < 1) {
        return -1;
    }
    if (src[0] == HIST_MAGIC) {
        if (len < 2) {
            return -1;
        }
        count = src[1];
        if (count > WATCH_HISTORY_MAX || len < 2 + (size_t)count * HIST_REC) {
            return -1;
        }
        return import_records(hist, src + 2, count, HIST_REC, 1);
    }
    count = src[0];
    if (count > WATCH_HISTORY_MAX || len < 1 + (size_t)count * HIST_REC_V1) {
        return -1;
    }
    return import_records(hist, src + 1, count, HIST_REC_V1, 0);
}

int watch_history_format(const watch_history_t *hist, char *dst, size_t dst_len, int *truncated)
{
    char item[320];
    size_t used;
    int i;
    int wrote = 0;
    int cut = 0;
    if (truncated != NULL) {
        *truncated = 0;
    }
    if (hist == NULL || dst == NULL || dst_len < 32) {
        return -1;
    }
    used = (size_t)snprintf(dst, dst_len, "{\"schema\":%d,\"alerts\":[", WATCH_JSON_SCHEMA);
    if (used >= dst_len) {
        return -1;
    }
    for (i = 0; i < hist->count; i++) {
        uint8_t idx = (uint8_t)((hist->next + WATCH_HISTORY_MAX - 1 - i) % WATCH_HISTORY_MAX);
        const watch_hist_item_t *slot = &hist->items[idx];
        int n = watch_alert_format(&slot->alert, slot->uptime_s, item, sizeof(item));
        size_t need;
        if (n < 0) {
            continue;
        }
        need = (size_t)n + (wrote > 0 ? 1 : 0) + 2;
        if (used + need >= dst_len) {
            cut = 1;
            break;
        }
        if (wrote > 0) {
            dst[used++] = ',';
        }
        memcpy(dst + used, item, (size_t)n);
        used += (size_t)n;
        wrote++;
    }
    if (cut) {
        const char *tail = "],\"truncated\":1}";
        if (used + strlen(tail) >= dst_len) {
            return -1;
        }
        memcpy(dst + used, tail, strlen(tail) + 1);
        if (truncated != NULL) {
            *truncated = 1;
        }
        return (int)(used + strlen(tail));
    }
    if (used + 2 >= dst_len) {
        return -1;
    }
    dst[used++] = ']';
    dst[used++] = '}';
    dst[used] = '\0';
    return (int)used;
}
