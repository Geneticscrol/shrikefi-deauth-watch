#include "watch_core.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void set_err(char *err, size_t err_len, const char *msg)
{
    if (err != NULL && err_len > 0) {
        snprintf(err, err_len, "%s", msg);
    }
}

static const char *skip_ws(const char *p)
{
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') {
        p++;
    }
    return p;
}

static int parse_string(const char **pp, char *dst, size_t dst_len)
{
    const char *p = *pp;
    size_t n = 0;
    if (*p != '"') {
        return -1;
    }
    p++;
    while (*p != '\0' && *p != '"') {
        char c = *p++;
        if (c == '\\') {
            if (*p == '"' || *p == '\\' || *p == '/') {
                c = *p++;
            } else if (*p == 'n') {
                c = '\n';
                p++;
            } else {
                return -1;
            }
        }
        if (n + 1 >= dst_len) {
            return -1;
        }
        dst[n++] = c;
    }
    if (*p != '"') {
        return -1;
    }
    dst[n] = '\0';
    *pp = p + 1;
    return 0;
}

static int parse_uint(const char **pp, unsigned long *out)
{
    const char *p = *pp;
    char *end = NULL;
    unsigned long v;
    if (*p == '-' || *p == '+') {
        return -1;
    }
    if (!isdigit((unsigned char)*p)) {
        return -1;
    }
    v = strtoul(p, &end, 10);
    if (end == p) {
        return -1;
    }
    *pp = end;
    *out = v;
    return 0;
}

static int parse_bool(const char **pp, int *out)
{
    const char *p = *pp;
    if (strncmp(p, "true", 4) == 0) {
        *pp = p + 4;
        *out = 1;
        return 0;
    }
    if (strncmp(p, "false", 5) == 0) {
        *pp = p + 5;
        *out = 0;
        return 0;
    }
    return -1;
}

static int in_range(unsigned long v, unsigned long lo, unsigned long hi)
{
    return v >= lo && v <= hi;
}

int watch_channels_parse(const char *spec, uint8_t *out, size_t cap, size_t *n_out)
{
    const char *p;
    size_t n = 0;
    if (spec == NULL || out == NULL || n_out == NULL) {
        return -1;
    }
    p = spec;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (*p == '\0') {
        return -1;
    }
    while (*p != '\0') {
        unsigned long v;
        char *end = NULL;
        size_t i;
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        if (!isdigit((unsigned char)*p)) {
            return -1;
        }
        v = strtoul(p, &end, 10);
        if (end == p || v < 1 || v > 13) {
            return -1;
        }
        p = end;
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        for (i = 0; i < n; i++) {
            if (out[i] == (uint8_t)v) {
                return -1;
            }
        }
        if (n >= cap || n >= WATCH_CHANNELS_MAX) {
            return -1;
        }
        out[n++] = (uint8_t)v;
        if (*p == ',') {
            p++;
            if (*p == '\0') {
                return -1;
            }
            continue;
        }
        if (*p != '\0') {
            return -1;
        }
    }
    if (n == 0) {
        return -1;
    }
    *n_out = n;
    return 0;
}

static int apply_number(watch_cfg_patch_t *out, const char *key, unsigned long v, char *err, size_t err_len)
{
    if (strcmp(key, "threshold") == 0 || strcmp(key, "deauth_threshold") == 0) {
        if (!in_range(v, WATCH_THRESHOLD_MIN, WATCH_THRESHOLD_MAX)) {
            set_err(err, err_len, "threshold out of range");
            return -1;
        }
        out->has_threshold = 1;
        out->threshold = (uint16_t)v;
        if (strcmp(key, "threshold") == 0) {
            out->has_disassoc_threshold = 1;
            out->disassoc_threshold = (uint16_t)v;
        }
        return 0;
    }
    if (strcmp(key, "disassoc_threshold") == 0 || strcmp(key, "beacon_threshold") == 0 ||
        strcmp(key, "probe_threshold") == 0) {
        unsigned long max = WATCH_THRESHOLD_MAX;
        if (strcmp(key, "beacon_threshold") == 0) {
            max = WATCH_BEACON_THRESHOLD_MAX;
        }
        if (strcmp(key, "probe_threshold") == 0) {
            max = WATCH_PROBE_THRESHOLD_MAX;
        }
        if (!in_range(v, WATCH_THRESHOLD_MIN, max)) {
            set_err(err, err_len, "threshold out of range");
            return -1;
        }
        if (strcmp(key, "disassoc_threshold") == 0) {
            out->has_disassoc_threshold = 1;
            out->disassoc_threshold = (uint16_t)v;
        } else if (strcmp(key, "beacon_threshold") == 0) {
            out->has_beacon_threshold = 1;
            out->beacon_threshold = (uint16_t)v;
        } else {
            out->has_probe_threshold = 1;
            out->probe_threshold = (uint16_t)v;
        }
        return 0;
    }
    if (strcmp(key, "window_ms") == 0 || strcmp(key, "deauth_window_ms") == 0) {
        if (!in_range(v, WATCH_WINDOW_MIN_MS, WATCH_WINDOW_MAX_MS)) {
            set_err(err, err_len, "window_ms out of range");
            return -1;
        }
        out->has_window_ms = 1;
        out->window_ms = (uint32_t)v;
        if (strcmp(key, "window_ms") == 0) {
            out->has_disassoc_window_ms = 1;
            out->disassoc_window_ms = (uint32_t)v;
        }
        return 0;
    }
    if (strcmp(key, "disassoc_window_ms") == 0 || strcmp(key, "beacon_window_ms") == 0 ||
        strcmp(key, "probe_window_ms") == 0) {
        if (!in_range(v, WATCH_WINDOW_MIN_MS, WATCH_WINDOW_MAX_MS)) {
            set_err(err, err_len, "window_ms out of range");
            return -1;
        }
        if (strcmp(key, "disassoc_window_ms") == 0) {
            out->has_disassoc_window_ms = 1;
            out->disassoc_window_ms = (uint32_t)v;
        } else if (strcmp(key, "beacon_window_ms") == 0) {
            out->has_beacon_window_ms = 1;
            out->beacon_window_ms = (uint32_t)v;
        } else {
            out->has_probe_window_ms = 1;
            out->probe_window_ms = (uint32_t)v;
        }
        return 0;
    }
    if (strcmp(key, "dwell_ms") == 0) {
        if (!in_range(v, WATCH_DWELL_MIN_MS, WATCH_DWELL_MAX_MS)) {
            set_err(err, err_len, "dwell_ms out of range");
            return -1;
        }
        out->has_dwell_ms = 1;
        out->dwell_ms = (uint32_t)v;
        return 0;
    }
    if (strcmp(key, "cooldown_ms") == 0) {
        if (!in_range(v, WATCH_COOLDOWN_MIN_MS, WATCH_COOLDOWN_MAX_MS)) {
            set_err(err, err_len, "cooldown_ms out of range");
            return -1;
        }
        out->has_cooldown_ms = 1;
        out->cooldown_ms = (uint32_t)v;
        return 0;
    }
    if (strcmp(key, "hold_ms") == 0) {
        if (!in_range(v, WATCH_HOLD_MIN_MS, WATCH_HOLD_MAX_MS)) {
            set_err(err, err_len, "hold_ms out of range");
            return -1;
        }
        out->has_hold_ms = 1;
        out->hold_ms = (uint32_t)v;
        return 0;
    }
    if (strcmp(key, "twin_min") == 0) {
        if (!in_range(v, WATCH_TWIN_MIN_BSSIDS, WATCH_TWIN_MAX_BSSIDS)) {
            set_err(err, err_len, "twin_min out of range");
            return -1;
        }
        out->has_twin_min = 1;
        out->twin_min = (uint8_t)v;
        return 0;
    }
    if (strcmp(key, "save") == 0 || strcmp(key, "reset") == 0) {
        if (v > 1) {
            set_err(err, err_len, "save and reset are 0 or 1");
            return -1;
        }
        if (strcmp(key, "save") == 0) {
            out->save = (int)v;
        } else {
            out->reset = (int)v;
        }
        return 0;
    }
    /* Unknown numeric keys are ignored so a newer phone build can talk to this firmware. */
    return 0;
}

static int apply_string(watch_cfg_patch_t *out, const char *key, const char *val, char *err, size_t err_len)
{
    if (strcmp(key, "channels") == 0) {
        uint8_t ch[WATCH_CHANNELS_MAX];
        size_t n = 0;
        if (strlen(val) > WATCH_CHANNEL_SPEC_MAX || watch_channels_parse(val, ch, WATCH_CHANNELS_MAX, &n) != 0) {
            set_err(err, err_len, "bad channel list");
            return -1;
        }
        out->has_channels = 1;
        memcpy(out->channels, val, strlen(val) + 1);
        return 0;
    }
    if (strcmp(key, "allow") == 0) {
        size_t allow_len = strlen(val);
        if (allow_len > WATCH_ALLOW_SPEC_MAX) {
            set_err(err, err_len, "allowlist too long");
            return -1;
        }
        if (watch_allowlist_valid(val, err, err_len) != 0) {
            if (err != NULL && err_len > 0 && err[0] == '\0') {
                set_err(err, err_len, "bad allowlist");
            }
            return -1;
        }
        out->has_allow = 1;
        memcpy(out->allow, val, allow_len + 1);
        return 0;
    }
    if (strcmp(key, "threshold") == 0 || strcmp(key, "deauth_threshold") == 0 ||
        strcmp(key, "disassoc_threshold") == 0 || strcmp(key, "beacon_threshold") == 0 ||
        strcmp(key, "probe_threshold") == 0 || strcmp(key, "window_ms") == 0 ||
        strcmp(key, "deauth_window_ms") == 0 || strcmp(key, "disassoc_window_ms") == 0 ||
        strcmp(key, "beacon_window_ms") == 0 || strcmp(key, "probe_window_ms") == 0 ||
        strcmp(key, "dwell_ms") == 0 || strcmp(key, "cooldown_ms") == 0 || strcmp(key, "hold_ms") == 0 ||
        strcmp(key, "twin_min") == 0 || strcmp(key, "save") == 0 || strcmp(key, "reset") == 0) {
        set_err(err, err_len, "wrong type for key");
        return -1;
    }
    return 0;
}

static int apply_bool(watch_cfg_patch_t *out, const char *key, int v, char *err, size_t err_len)
{
    if (strcmp(key, "save") == 0) {
        out->save = v;
        return 0;
    }
    if (strcmp(key, "reset") == 0) {
        out->reset = v;
        return 0;
    }
    if (strcmp(key, "threshold") == 0 || strcmp(key, "deauth_threshold") == 0 ||
        strcmp(key, "disassoc_threshold") == 0 || strcmp(key, "beacon_threshold") == 0 ||
        strcmp(key, "probe_threshold") == 0 || strcmp(key, "window_ms") == 0 ||
        strcmp(key, "deauth_window_ms") == 0 || strcmp(key, "disassoc_window_ms") == 0 ||
        strcmp(key, "beacon_window_ms") == 0 || strcmp(key, "probe_window_ms") == 0 ||
        strcmp(key, "dwell_ms") == 0 || strcmp(key, "cooldown_ms") == 0 || strcmp(key, "hold_ms") == 0 ||
        strcmp(key, "twin_min") == 0 || strcmp(key, "channels") == 0 || strcmp(key, "allow") == 0) {
        set_err(err, err_len, "wrong type for key");
        return -1;
    }
    return 0;
}

int watch_cfg_parse(const char *json, watch_cfg_patch_t *out, char *err, size_t err_len)
{
    const char *p;
    if (out == NULL) {
        set_err(err, err_len, "no output");
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (json == NULL) {
        set_err(err, err_len, "empty config");
        return -1;
    }
    p = skip_ws(json);
    if (*p != '{') {
        set_err(err, err_len, "config must be a JSON object");
        return -1;
    }
    p = skip_ws(p + 1);
    if (*p == '}') {
        return 0;
    }
    while (*p != '\0') {
        char key[32];
        if (parse_string(&p, key, sizeof(key)) != 0) {
            memset(out, 0, sizeof(*out));
            set_err(err, err_len, "bad config key");
            return -1;
        }
        p = skip_ws(p);
        if (*p != ':') {
            memset(out, 0, sizeof(*out));
            set_err(err, err_len, "expected :");
            return -1;
        }
        p = skip_ws(p + 1);
        if (*p == '"') {
            char val[WATCH_ALLOW_SPEC_MAX + 1];
            if (parse_string(&p, val, sizeof(val)) != 0 ||
                apply_string(out, key, val, err, err_len) != 0) {
                memset(out, 0, sizeof(*out));
                if (err != NULL && err_len > 0 && err[0] == '\0') {
                    set_err(err, err_len, "bad string value");
                }
                return -1;
            }
        } else if (*p == 't' || *p == 'f') {
            int b = 0;
            if (parse_bool(&p, &b) != 0 || apply_bool(out, key, b, err, err_len) != 0) {
                memset(out, 0, sizeof(*out));
                if (err != NULL && err_len > 0 && err[0] == '\0') {
                    set_err(err, err_len, "bad boolean");
                }
                return -1;
            }
        } else if (isdigit((unsigned char)*p)) {
            unsigned long v = 0;
            if (parse_uint(&p, &v) != 0 || apply_number(out, key, v, err, err_len) != 0) {
                memset(out, 0, sizeof(*out));
                if (err != NULL && err_len > 0 && err[0] == '\0') {
                    set_err(err, err_len, "bad number");
                }
                return -1;
            }
        } else {
            memset(out, 0, sizeof(*out));
            set_err(err, err_len, "bad config value");
            return -1;
        }
        p = skip_ws(p);
        if (*p == ',') {
            p = skip_ws(p + 1);
            if (*p == '}') {
                memset(out, 0, sizeof(*out));
                set_err(err, err_len, "trailing comma");
                return -1;
            }
            continue;
        }
        if (*p == '}') {
            return 0;
        }
        memset(out, 0, sizeof(*out));
        set_err(err, err_len, "expected , or }");
        return -1;
    }
    memset(out, 0, sizeof(*out));
    set_err(err, err_len, "unterminated config");
    return -1;
}
