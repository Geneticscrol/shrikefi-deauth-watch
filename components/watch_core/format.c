#include "watch_core.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

void watch_format_bssid(const uint8_t mac[6], char out[18])
{
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

const char *watch_alert_type_name(watch_alert_type_t type)
{
    switch (type) {
    case WATCH_ALERT_NONE:
        return "none";
    case WATCH_ALERT_DEAUTH_FLOOD:
        return "deauth_flood";
    case WATCH_ALERT_DISASSOC_FLOOD:
        return "disassoc_flood";
    case WATCH_ALERT_EVIL_TWIN:
        return "evil_twin";
    case WATCH_ALERT_ROGUE_BSSID:
        return "rogue_bssid";
    default: {
        watch_alert_type_t unexpected = type;
        (void)unexpected;
        return "unknown";
    }
    }
}

static int append_escaped(char *dst, size_t dst_len, size_t *used, const char *src)
{
    const unsigned char *p = (const unsigned char *)(src != NULL ? src : "");
    while (*p != 0) {
        char tmp[8];
        size_t n;
        unsigned char c = *p++;
        if (c == '"' || c == '\\') {
            tmp[0] = '\\';
            tmp[1] = (char)c;
            n = 2;
        } else if (c < 0x20 || c >= 0x7f) {
            snprintf(tmp, sizeof(tmp), "\\u%04x", c);
            n = 6;
        } else {
            tmp[0] = (char)c;
            n = 1;
        }
        if (*used + n >= dst_len) {
            return -1;
        }
        memcpy(dst + *used, tmp, n);
        *used += n;
    }
    return 0;
}

static int finish(char *dst, size_t dst_len, size_t used)
{
    if (used >= dst_len) {
        return -1;
    }
    dst[used] = '\0';
    return (int)used;
}

int watch_alert_format(const watch_alert_t *alert, uint32_t uptime_s, char *dst, size_t dst_len)
{
    char bssid[18];
    char prefix[96];
    char suffix[48];
    size_t used;
    int n;
    const char *type_name;

    if (alert == NULL || dst == NULL || dst_len == 0) {
        return -1;
    }
    if (alert->type == WATCH_ALERT_NONE) {
        return -1;
    }
    type_name = watch_alert_type_name(alert->type);
    watch_format_bssid(alert->bssid, bssid);
    n = snprintf(prefix, sizeof(prefix),
                 "{\"type\":\"%s\",\"channel\":%u,\"bssid\":\"%s\",\"ssid\":\"",
                 type_name, alert->channel, bssid);
    if (n < 0 || (size_t)n >= sizeof(prefix)) {
        return -1;
    }
    n = snprintf(suffix, sizeof(suffix), "\",\"count\":%u,\"rssi\":%d,\"uptime\":%" PRIu32 "}",
                 alert->count, (int)alert->rssi, uptime_s);
    if (n < 0 || (size_t)n >= sizeof(suffix)) {
        return -1;
    }
    used = strlen(prefix);
    if (used >= dst_len) {
        return -1;
    }
    memcpy(dst, prefix, used);
    if (append_escaped(dst, dst_len, &used, alert->ssid) != 0) {
        return -1;
    }
    if (used + strlen(suffix) >= dst_len) {
        return -1;
    }
    memcpy(dst + used, suffix, strlen(suffix));
    used += strlen(suffix);
    return finish(dst, dst_len, used);
}

int watch_status_format(const watch_status_t *status, char *dst, size_t dst_len)
{
    char body[320];
    size_t used = 0;
    int n;

    if (status == NULL || dst == NULL || status->version == NULL || status->led == NULL) {
        return -1;
    }
    n = snprintf(body, sizeof(body),
                 "{\"mode\":\"monitor\",\"channel\":%u,\"deauth\":%" PRIu32 ",\"disassoc\":%" PRIu32 ","
                 "\"beacons\":%" PRIu32 ",\"probes\":%" PRIu32 ",\"alerts\":%" PRIu32 ",\"dropped\":%" PRIu32 ",\"uptime\":%" PRIu32 ","
                 "\"version\":\"",
                 status->channel, status->deauth, status->disassoc, status->beacons,
                 status->probes, status->alerts, status->dropped, status->uptime_s);
    if (n < 0 || (size_t)n >= sizeof(body)) {
        return -1;
    }
    used = (size_t)n;
    if (append_escaped(body, sizeof(body), &used, status->version) != 0) {
        return -1;
    }
    if (used + 9 >= sizeof(body)) {
        return -1;
    }
    memcpy(body + used, "\",\"led\":\"", 9);
    used += 9;
    if (append_escaped(body, sizeof(body), &used, status->led) != 0) {
        return -1;
    }
    if (used + 2 >= sizeof(body)) {
        return -1;
    }
    body[used++] = '"';
    body[used++] = '}';
    if (used >= dst_len) {
        return -1;
    }
    memcpy(dst, body, used);
    return finish(dst, dst_len, used);
}

int watch_config_format(const watch_config_view_t *cfg, char *dst, size_t dst_len)
{
    char body[512];
    size_t used;
    int n;

    if (cfg == NULL || dst == NULL || cfg->channels == NULL || cfg->allow == NULL) {
        return -1;
    }
    n = snprintf(body, sizeof(body),
                 "{\"threshold\":%u,\"window_ms\":%" PRIu32 ",\"dwell_ms\":%" PRIu32 ",\"cooldown_ms\":%" PRIu32 ","
                 "\"hold_ms\":%" PRIu32 ",\"twin_min\":%u,\"channels\":\"",
                 cfg->threshold, cfg->window_ms, cfg->dwell_ms, cfg->cooldown_ms,
                 cfg->hold_ms, cfg->twin_min);
    if (n < 0 || (size_t)n >= sizeof(body)) {
        return -1;
    }
    used = (size_t)n;
    if (append_escaped(body, sizeof(body), &used, cfg->channels) != 0) {
        return -1;
    }
    if (used + 11 >= sizeof(body)) {
        return -1;
    }
    memcpy(body + used, "\",\"allow\":\"", 11);
    used += 11;
    if (append_escaped(body, sizeof(body), &used, cfg->allow) != 0) {
        return -1;
    }
    if (used + 2 >= sizeof(body)) {
        return -1;
    }
    body[used++] = '"';
    body[used++] = '}';
    if (used >= dst_len) {
        return -1;
    }
    memcpy(dst, body, used);
    return finish(dst, dst_len, used);
}
