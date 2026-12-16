#include "watch_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FLOOD_BUCKETS 24
#define SSID_TRACKS 16
#define BEACON_SEEN 16
#define PROBE_BUCKETS 8
#define PROBE_SSIDS 8

typedef struct {
    uint8_t bssid[6];
    uint8_t channel;
    uint8_t used;
    uint16_t deauth_count;
    uint16_t disassoc_count;
    int deauth_open;
    int disassoc_open;
    uint32_t deauth_window;
    uint32_t disassoc_window;
    uint32_t deauth_until;
    uint32_t disassoc_until;
    uint32_t last_ms;
} flood_bucket_t;

typedef struct {
    uint8_t used;
    uint8_t ssid_len;
    char ssid[WATCH_SSID_MAX + 1];
    uint8_t bssids[WATCH_BSSIDS_PER_SSID][6];
    uint8_t n_bssids;
    uint32_t twin_until;
    uint32_t rogue_until[WATCH_BSSIDS_PER_SSID];
    uint32_t last_ms;
} ssid_track_t;

typedef struct {
    uint8_t ssid_len;
    char ssid[WATCH_SSID_MAX + 1];
    uint8_t bssids[WATCH_ALLOW_BSSIDS][6];
    uint8_t n_bssids;
} allow_entry_t;

typedef struct {
    uint8_t used;
    uint8_t channel;
    uint8_t bssid[6];
    uint32_t ms;
} beacon_bssid_t;

typedef struct {
    uint8_t used;
    uint8_t channel;
    uint8_t bssid[6];
    uint8_t ssid_len;
    char ssid[WATCH_SSID_MAX + 1];
    uint32_t ms;
} beacon_ssid_t;

typedef struct {
    uint8_t used;
    uint8_t bssid[6];
    uint8_t n;
    uint8_t ssid_len[PROBE_SSIDS];
    char ssid[PROBE_SSIDS][WATCH_SSID_MAX + 1];
    uint32_t window_ms;
    int open;
    uint32_t until;
    uint32_t last_ms;
} probe_bucket_t;

struct watch_detect {
    watch_limits_t limits;
    flood_bucket_t floods[FLOOD_BUCKETS];
    ssid_track_t tracks[SSID_TRACKS];
    allow_entry_t allow[WATCH_ALLOW_MAX];
    uint8_t n_allow;
    beacon_bssid_t beacon_bssids[BEACON_SEEN];
    beacon_ssid_t beacon_ssids[BEACON_SEEN];
    uint32_t beacon_until;
    probe_bucket_t probes[PROBE_BUCKETS];
};

static void set_err(char *err, size_t err_len, const char *msg)
{
    if (err != NULL && err_len > 0) {
        snprintf(err, err_len, "%s", msg);
    }
}

static int cooling(uint32_t now, uint32_t until)
{
    return until != 0 && (int32_t)(until - now) > 0;
}

static int mac_eq(const uint8_t *a, const uint8_t *b)
{
    return memcmp(a, b, 6) == 0;
}

static int mac_unusable(const uint8_t mac[6])
{
    uint8_t acc = 0;
    int i;
    for (i = 0; i < 6; i++) {
        acc |= mac[i];
    }
    return acc == 0 || (mac[0] & 0x01) != 0;
}

static void clamp_limits(watch_limits_t *limits)
{
    if (limits->flood_threshold < WATCH_THRESHOLD_MIN) {
        limits->flood_threshold = WATCH_THRESHOLD_MIN;
    }
    if (limits->window_ms < 1) {
        limits->window_ms = 1;
    }
    if (limits->disassoc_threshold == 0) {
        limits->disassoc_threshold = limits->flood_threshold;
    }
    if (limits->disassoc_window_ms == 0) {
        limits->disassoc_window_ms = limits->window_ms;
    }
    if (limits->beacon_threshold < WATCH_THRESHOLD_MIN) {
        limits->beacon_threshold = 8;
    }
    if (limits->beacon_threshold > WATCH_BEACON_THRESHOLD_MAX) {
        limits->beacon_threshold = WATCH_BEACON_THRESHOLD_MAX;
    }
    if (limits->beacon_window_ms < WATCH_WINDOW_MIN_MS) {
        limits->beacon_window_ms = 10000;
    }
    if (limits->probe_threshold < WATCH_THRESHOLD_MIN) {
        limits->probe_threshold = 3;
    }
    if (limits->probe_threshold > WATCH_PROBE_THRESHOLD_MAX) {
        limits->probe_threshold = WATCH_PROBE_THRESHOLD_MAX;
    }
    if (limits->probe_window_ms < WATCH_WINDOW_MIN_MS) {
        limits->probe_window_ms = 10000;
    }
    if (limits->twin_min_bssids < WATCH_TWIN_MIN_BSSIDS) {
        limits->twin_min_bssids = WATCH_TWIN_MIN_BSSIDS;
    }
    if (limits->twin_min_bssids > WATCH_BSSIDS_PER_SSID) {
        limits->twin_min_bssids = WATCH_BSSIDS_PER_SSID;
    }
}

watch_detect_t *watch_detect_create(const watch_limits_t *limits)
{
    watch_detect_t *det = calloc(1, sizeof(*det));
    if (det == NULL) {
        return NULL;
    }
    if (limits != NULL) {
        det->limits = *limits;
    } else {
        det->limits.flood_threshold = 10;
        det->limits.window_ms = 5000;
        det->limits.cooldown_ms = 15000;
        det->limits.twin_min_bssids = 2;
        det->limits.disassoc_threshold = 10;
        det->limits.disassoc_window_ms = 5000;
        det->limits.beacon_threshold = 8;
        det->limits.beacon_window_ms = 10000;
        det->limits.probe_threshold = 3;
        det->limits.probe_window_ms = 10000;
    }
    clamp_limits(&det->limits);
    return det;
}

void watch_detect_destroy(watch_detect_t *det)
{
    free(det);
}

void watch_detect_set_limits(watch_detect_t *det, const watch_limits_t *limits)
{
    if (det == NULL || limits == NULL) {
        return;
    }
    det->limits = *limits;
    clamp_limits(&det->limits);
    memset(det->floods, 0, sizeof(det->floods));
    memset(det->beacon_bssids, 0, sizeof(det->beacon_bssids));
    memset(det->beacon_ssids, 0, sizeof(det->beacon_ssids));
    det->beacon_until = 0;
    memset(det->probes, 0, sizeof(det->probes));
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int parse_mac(const char *s, const char *end, uint8_t mac[6], const char **next)
{
    int i;
    if ((size_t)(end - s) < 17) {
        return -1;
    }
    for (i = 0; i < 6; i++) {
        int hi = hex_nibble(s[0]);
        int lo = hex_nibble(s[1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        mac[i] = (uint8_t)((hi << 4) | lo);
        s += 2;
        if (i < 5) {
            if (*s != ':' && *s != '-') {
                return -1;
            }
            s++;
        }
    }
    *next = s;
    return 0;
}

static const char *trim_left(const char *s, const char *end)
{
    while (s < end && (*s == ' ' || *s == '\t')) {
        s++;
    }
    return s;
}

static const char *trim_right(const char *s, const char *end)
{
    while (end > s && (end[-1] == ' ' || end[-1] == '\t')) {
        end--;
    }
    return end;
}

static int ssid_char_ok(char c)
{
    return c != '=' && c != ';' && c != ',' && c != '\0';
}

static int parse_allow_spec(const char *spec, allow_entry_t *out, uint8_t *n_out, char *err, size_t err_len)
{
    const char *p;
    uint8_t n = 0;

    if (spec == NULL) {
        set_err(err, err_len, "allowlist missing");
        return -1;
    }
    p = spec;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (*p == '\0') {
        *n_out = 0;
        return 0;
    }
    while (*p != '\0') {
        const char *semi = strchr(p, ';');
        const char *entry_end = semi != NULL ? semi : p + strlen(p);
        const char *left = trim_left(p, entry_end);
        const char *right = trim_right(left, entry_end);
        const char *eq = NULL;
        const char *scan;
        const char *ssid_e;
        const char *cursor;
        allow_entry_t entry;
        size_t ssid_len;
        int i;

        if (left == right) {
            set_err(err, err_len, "empty allowlist entry");
            return -1;
        }
        if (n >= WATCH_ALLOW_MAX) {
            set_err(err, err_len, "too many allowlist ssids");
            return -1;
        }
        for (scan = left; scan < right; scan++) {
            if (*scan == '=') {
                eq = scan;
                break;
            }
        }
        if (eq == NULL) {
            set_err(err, err_len, "allowlist entry needs SSID=mac");
            return -1;
        }
        ssid_e = trim_right(left, eq);
        ssid_len = (size_t)(ssid_e - left);
        if (ssid_len == 0 || ssid_len > WATCH_SSID_MAX) {
            set_err(err, err_len, "bad allowlist ssid");
            return -1;
        }
        memset(&entry, 0, sizeof(entry));
        for (i = 0; i < (int)ssid_len; i++) {
            if (!ssid_char_ok(left[i])) {
                set_err(err, err_len, "ssid cannot contain = ; or comma");
                return -1;
            }
            entry.ssid[i] = left[i];
        }
        entry.ssid_len = (uint8_t)ssid_len;
        for (i = 0; i < n; i++) {
            if (out[i].ssid_len == entry.ssid_len && memcmp(out[i].ssid, entry.ssid, ssid_len) == 0) {
                set_err(err, err_len, "duplicate allowlist ssid");
                return -1;
            }
        }
        cursor = eq + 1;
        while (cursor < entry_end) {
            const char *comma = cursor;
            const char *ms;
            const char *me;
            const char *after = NULL;
            uint8_t mac[6];
            int dup = 0;
            while (comma < entry_end && *comma != ',') {
                comma++;
            }
            ms = trim_left(cursor, comma);
            me = trim_right(ms, comma);
            if (ms == me) {
                set_err(err, err_len, "empty mac in allowlist");
                return -1;
            }
            if (parse_mac(ms, me, mac, &after) != 0 || after != me) {
                set_err(err, err_len, "bad allowlist mac");
                return -1;
            }
            if (mac_unusable(mac)) {
                set_err(err, err_len, "allowlist mac must be a unicast address");
                return -1;
            }
            for (i = 0; i < entry.n_bssids; i++) {
                if (mac_eq(entry.bssids[i], mac)) {
                    dup = 1;
                }
            }
            if (!dup) {
                if (entry.n_bssids >= WATCH_ALLOW_BSSIDS) {
                    set_err(err, err_len, "too many macs for one ssid");
                    return -1;
                }
                memcpy(entry.bssids[entry.n_bssids], mac, 6);
                entry.n_bssids++;
            }
            cursor = comma < entry_end ? comma + 1 : entry_end;
        }
        if (entry.n_bssids == 0) {
            set_err(err, err_len, "allowlist ssid needs a mac");
            return -1;
        }
        out[n++] = entry;
        if (semi == NULL) {
            break;
        }
        p = semi + 1;
    }
    *n_out = n;
    return 0;
}

int watch_allowlist_valid(const char *spec, char *err, size_t err_len)
{
    allow_entry_t tmp[WATCH_ALLOW_MAX];
    uint8_t n = 0;
    return parse_allow_spec(spec, tmp, &n, err, err_len);
}

int watch_detect_set_allowlist(watch_detect_t *det, const char *spec, char *err, size_t err_len)
{
    allow_entry_t tmp[WATCH_ALLOW_MAX];
    uint8_t n = 0;
    if (det == NULL) {
        set_err(err, err_len, "no detector");
        return -1;
    }
    if (parse_allow_spec(spec, tmp, &n, err, err_len) != 0) {
        return -1;
    }
    memset(det->allow, 0, sizeof(det->allow));
    if (n > 0) {
        memcpy(det->allow, tmp, n * sizeof(tmp[0]));
    }
    det->n_allow = n;
    return 0;
}

static const allow_entry_t *find_allow(const watch_detect_t *det, const char *ssid, uint8_t ssid_len)
{
    uint8_t i;
    for (i = 0; i < det->n_allow; i++) {
        if (det->allow[i].ssid_len == ssid_len &&
            memcmp(det->allow[i].ssid, ssid, ssid_len) == 0) {
            return &det->allow[i];
        }
    }
    return NULL;
}

static int allow_has_mac(const allow_entry_t *entry, const uint8_t mac[6])
{
    uint8_t i;
    for (i = 0; i < entry->n_bssids; i++) {
        if (mac_eq(entry->bssids[i], mac)) {
            return 1;
        }
    }
    return 0;
}

static flood_bucket_t *flood_slot(watch_detect_t *det, const uint8_t bssid[6], uint8_t channel, uint32_t now)
{
    int i;
    int free_i = -1;
    int oldest = 0;
    for (i = 0; i < FLOOD_BUCKETS; i++) {
        flood_bucket_t *b = &det->floods[i];
        if (b->used && b->channel == channel && mac_eq(b->bssid, bssid)) {
            b->last_ms = now;
            return b;
        }
        if (!b->used && free_i < 0) {
            free_i = i;
        }
        if (b->used && det->floods[i].last_ms < det->floods[oldest].last_ms) {
            oldest = i;
        }
    }
    if (free_i < 0) {
        free_i = oldest;
        memset(&det->floods[free_i], 0, sizeof(det->floods[free_i]));
    }
    det->floods[free_i].used = 1;
    det->floods[free_i].channel = channel;
    memcpy(det->floods[free_i].bssid, bssid, 6);
    det->floods[free_i].last_ms = now;
    return &det->floods[free_i];
}

static void fill_known_ssid(const watch_detect_t *det, const uint8_t bssid[6], watch_alert_t *alert)
{
    int i;
    for (i = 0; i < SSID_TRACKS; i++) {
        uint8_t k;
        if (!det->tracks[i].used) {
            continue;
        }
        for (k = 0; k < det->tracks[i].n_bssids; k++) {
            if (mac_eq(det->tracks[i].bssids[k], bssid)) {
                alert->ssid_len = det->tracks[i].ssid_len;
                memcpy(alert->ssid, det->tracks[i].ssid, det->tracks[i].ssid_len);
                alert->ssid[alert->ssid_len] = '\0';
                return;
            }
        }
    }
}

static int note_flood(watch_detect_t *det, flood_bucket_t *b, uint32_t now, int is_deauth,
                      int8_t rssi, watch_alert_t *alert)
{
    uint16_t *count = is_deauth ? &b->deauth_count : &b->disassoc_count;
    int *open = is_deauth ? &b->deauth_open : &b->disassoc_open;
    uint32_t *window = is_deauth ? &b->deauth_window : &b->disassoc_window;
    uint32_t *until = is_deauth ? &b->deauth_until : &b->disassoc_until;

    uint16_t threshold = is_deauth ? det->limits.flood_threshold : det->limits.disassoc_threshold;
    uint32_t window_ms = is_deauth ? det->limits.window_ms : det->limits.disassoc_window_ms;

    if (cooling(now, *until)) {
        return 0;
    }
    if (!*open || (uint32_t)(now - *window) >= window_ms) {
        *open = 1;
        *window = now;
        *count = 0;
    }
    if (*count < 0xffff) {
        (*count)++;
    }
    if (*count < threshold) {
        return 0;
    }
    memset(alert, 0, sizeof(*alert));
    alert->type = is_deauth ? WATCH_ALERT_DEAUTH_FLOOD : WATCH_ALERT_DISASSOC_FLOOD;
    alert->channel = b->channel;
    memcpy(alert->bssid, b->bssid, 6);
    alert->count = *count;
    alert->rssi = rssi;
    fill_known_ssid(det, b->bssid, alert);
    *count = 0;
    *open = 0;
    *until = now + det->limits.cooldown_ms;
    return 1;
}

static ssid_track_t *track_slot(watch_detect_t *det, const char *ssid, uint8_t ssid_len, uint32_t now)
{
    int i;
    int free_i = -1;
    int oldest = 0;
    for (i = 0; i < SSID_TRACKS; i++) {
        ssid_track_t *t = &det->tracks[i];
        if (t->used && t->ssid_len == ssid_len && memcmp(t->ssid, ssid, ssid_len) == 0) {
            t->last_ms = now;
            return t;
        }
        if (!t->used && free_i < 0) {
            free_i = i;
        }
        if (t->used && det->tracks[i].last_ms < det->tracks[oldest].last_ms) {
            oldest = i;
        }
    }
    if (free_i < 0) {
        free_i = oldest;
        memset(&det->tracks[free_i], 0, sizeof(det->tracks[free_i]));
    }
    det->tracks[free_i].used = 1;
    det->tracks[free_i].ssid_len = ssid_len;
    memcpy(det->tracks[free_i].ssid, ssid, ssid_len);
    det->tracks[free_i].ssid[ssid_len] = '\0';
    det->tracks[free_i].last_ms = now;
    return &det->tracks[free_i];
}

static int track_add_bssid(ssid_track_t *t, const uint8_t bssid[6])
{
    uint8_t i;
    for (i = 0; i < t->n_bssids; i++) {
        if (mac_eq(t->bssids[i], bssid)) {
            return (int)i;
        }
    }
    if (t->n_bssids >= WATCH_BSSIDS_PER_SSID) {
        memmove(t->bssids[0], t->bssids[1], (WATCH_BSSIDS_PER_SSID - 1) * 6);
        memmove(t->rogue_until, t->rogue_until + 1, (WATCH_BSSIDS_PER_SSID - 1) * sizeof(uint32_t));
        t->n_bssids = WATCH_BSSIDS_PER_SSID - 1;
    }
    memcpy(t->bssids[t->n_bssids], bssid, 6);
    t->rogue_until[t->n_bssids] = 0;
    i = t->n_bssids;
    t->n_bssids++;
    return (int)i;
}

static int unknown_count(const watch_detect_t *det, const ssid_track_t *t, const allow_entry_t *allow)
{
    int n = 0;
    uint8_t i;
    for (i = 0; i < t->n_bssids; i++) {
        if (allow == NULL || !allow_has_mac(allow, t->bssids[i])) {
            n++;
        }
    }
    (void)det;
    return n;
}

static int note_ap(watch_detect_t *det, uint32_t now, uint8_t channel, const uint8_t bssid[6],
                   const char *ssid, uint8_t ssid_len, int8_t rssi, watch_alert_t *alert)
{
    const allow_entry_t *allow;
    ssid_track_t *track;
    int index;
    int unknowns;

    if (ssid_len == 0 || ssid == NULL) {
        return 0;
    }
    track = track_slot(det, ssid, ssid_len, now);
    index = track_add_bssid(track, bssid);
    allow = find_allow(det, ssid, ssid_len);
    if (allow != NULL && !allow_has_mac(allow, bssid)) {
        if (!cooling(now, track->rogue_until[index])) {
            memset(alert, 0, sizeof(*alert));
            alert->type = WATCH_ALERT_ROGUE_BSSID;
            alert->channel = channel;
            memcpy(alert->bssid, bssid, 6);
            alert->ssid_len = ssid_len;
            memcpy(alert->ssid, ssid, ssid_len);
            alert->ssid[ssid_len] = '\0';
            alert->count = 1;
            alert->rssi = rssi;
            track->rogue_until[index] = now + det->limits.cooldown_ms;
            return 1;
        }
    }
    unknowns = unknown_count(det, track, allow);
    if (unknowns >= det->limits.twin_min_bssids && !cooling(now, track->twin_until)) {
        memset(alert, 0, sizeof(*alert));
        alert->type = WATCH_ALERT_EVIL_TWIN;
        alert->channel = channel;
        memcpy(alert->bssid, bssid, 6);
        alert->ssid_len = ssid_len;
        memcpy(alert->ssid, ssid, ssid_len);
        alert->ssid[ssid_len] = '\0';
        alert->count = (uint16_t)unknowns;
        alert->rssi = rssi;
        track->twin_until = now + det->limits.cooldown_ms;
        return 1;
    }
    return 0;
}

static int ssid_eq(const char *a, uint8_t a_len, const char *b, uint8_t b_len)
{
    return a_len == b_len && (a_len == 0 || memcmp(a, b, a_len) == 0);
}

static void fill_alert(watch_alert_t *alert, watch_alert_type_t type, uint8_t channel,
                       const uint8_t bssid[6], const char *ssid, uint8_t ssid_len,
                       uint16_t count, int8_t rssi)
{
    memset(alert, 0, sizeof(*alert));
    alert->type = type;
    alert->channel = channel;
    memcpy(alert->bssid, bssid, 6);
    if (ssid != NULL && ssid_len > 0) {
        if (ssid_len > WATCH_SSID_MAX) {
            ssid_len = WATCH_SSID_MAX;
        }
        alert->ssid_len = ssid_len;
        memcpy(alert->ssid, ssid, ssid_len);
        alert->ssid[ssid_len] = '\0';
    }
    alert->count = count;
    alert->rssi = rssi;
}

static int note_beacon_flood(watch_detect_t *det, uint32_t now, uint8_t channel, const uint8_t bssid[6],
                             const char *ssid, uint8_t ssid_len, int8_t rssi, watch_alert_t *alert)
{
    uint32_t win = det->limits.beacon_window_ms;
    int i;
    int nb = 0;
    int ns = 0;
    int have_b = 0;
    int have_s = 0;

    if (cooling(now, det->beacon_until)) {
        return 0;
    }
    for (i = 0; i < BEACON_SEEN; i++) {
        beacon_bssid_t *b = &det->beacon_bssids[i];
        if (b->used && (uint32_t)(now - b->ms) >= win) {
            b->used = 0;
        }
    }
    for (i = 0; i < BEACON_SEEN; i++) {
        beacon_ssid_t *s = &det->beacon_ssids[i];
        if (s->used && (uint32_t)(now - s->ms) >= win) {
            s->used = 0;
        }
    }
    for (i = 0; i < BEACON_SEEN; i++) {
        beacon_bssid_t *b = &det->beacon_bssids[i];
        if (b->used && mac_eq(b->bssid, bssid)) {
            b->ms = now;
            b->channel = channel;
            have_b = 1;
            break;
        }
    }
    if (!have_b) {
        int slot = -1;
        uint32_t oldest = 0xffffffffu;
        int oldest_i = 0;
        for (i = 0; i < BEACON_SEEN; i++) {
            if (!det->beacon_bssids[i].used) {
                slot = i;
                break;
            }
            if (det->beacon_bssids[i].ms < oldest) {
                oldest = det->beacon_bssids[i].ms;
                oldest_i = i;
            }
        }
        if (slot < 0) {
            slot = oldest_i;
        }
        memset(&det->beacon_bssids[slot], 0, sizeof(det->beacon_bssids[slot]));
        det->beacon_bssids[slot].used = 1;
        det->beacon_bssids[slot].channel = channel;
        memcpy(det->beacon_bssids[slot].bssid, bssid, 6);
        det->beacon_bssids[slot].ms = now;
    }
    if (ssid_len > 0 && ssid != NULL) {
        for (i = 0; i < BEACON_SEEN; i++) {
            beacon_ssid_t *s = &det->beacon_ssids[i];
            if (s->used && ssid_eq(s->ssid, s->ssid_len, ssid, ssid_len)) {
                s->ms = now;
                s->channel = channel;
                memcpy(s->bssid, bssid, 6);
                have_s = 1;
                break;
            }
        }
        if (!have_s) {
            int slot = -1;
            uint32_t oldest = 0xffffffffu;
            int oldest_i = 0;
            for (i = 0; i < BEACON_SEEN; i++) {
                if (!det->beacon_ssids[i].used) {
                    slot = i;
                    break;
                }
                if (det->beacon_ssids[i].ms < oldest) {
                    oldest = det->beacon_ssids[i].ms;
                    oldest_i = i;
                }
            }
            if (slot < 0) {
                slot = oldest_i;
            }
            memset(&det->beacon_ssids[slot], 0, sizeof(det->beacon_ssids[slot]));
            det->beacon_ssids[slot].used = 1;
            det->beacon_ssids[slot].channel = channel;
            memcpy(det->beacon_ssids[slot].bssid, bssid, 6);
            det->beacon_ssids[slot].ssid_len = ssid_len;
            memcpy(det->beacon_ssids[slot].ssid, ssid, ssid_len);
            det->beacon_ssids[slot].ssid[ssid_len] = '\0';
            det->beacon_ssids[slot].ms = now;
        }
    }
    for (i = 0; i < BEACON_SEEN; i++) {
        if (det->beacon_bssids[i].used) {
            nb++;
        }
        if (det->beacon_ssids[i].used) {
            ns++;
        }
    }
    if (nb < det->limits.beacon_threshold && ns < det->limits.beacon_threshold) {
        return 0;
    }
    fill_alert(alert, WATCH_ALERT_BEACON_FLOOD, channel, bssid, ssid, ssid_len,
               (uint16_t)(nb > ns ? nb : ns), rssi);
    memset(det->beacon_bssids, 0, sizeof(det->beacon_bssids));
    memset(det->beacon_ssids, 0, sizeof(det->beacon_ssids));
    det->beacon_until = now + det->limits.cooldown_ms;
    return 1;
}

static probe_bucket_t *probe_slot(watch_detect_t *det, const uint8_t bssid[6], uint32_t now)
{
    int i;
    int free_i = -1;
    int oldest = 0;
    for (i = 0; i < PROBE_BUCKETS; i++) {
        probe_bucket_t *b = &det->probes[i];
        if (b->used && mac_eq(b->bssid, bssid)) {
            b->last_ms = now;
            return b;
        }
        if (!b->used && free_i < 0) {
            free_i = i;
        }
        if (b->used && det->probes[i].last_ms < det->probes[oldest].last_ms) {
            oldest = i;
        }
    }
    if (free_i < 0) {
        free_i = oldest;
        memset(&det->probes[free_i], 0, sizeof(det->probes[free_i]));
    }
    det->probes[free_i].used = 1;
    memcpy(det->probes[free_i].bssid, bssid, 6);
    det->probes[free_i].last_ms = now;
    return &det->probes[free_i];
}

static int note_probe_spoof(watch_detect_t *det, uint32_t now, uint8_t channel, const uint8_t bssid[6],
                            const char *ssid, uint8_t ssid_len, int8_t rssi, watch_alert_t *alert)
{
    probe_bucket_t *b;
    int i;

    if (ssid == NULL || ssid_len == 0) {
        return 0;
    }
    b = probe_slot(det, bssid, now);
    if (cooling(now, b->until)) {
        return 0;
    }
    if (!b->open || (uint32_t)(now - b->window_ms) >= det->limits.probe_window_ms) {
        b->open = 1;
        b->window_ms = now;
        b->n = 0;
    }
    for (i = 0; i < b->n; i++) {
        if (ssid_eq(b->ssid[i], b->ssid_len[i], ssid, ssid_len)) {
            return 0;
        }
    }
    if (b->n < PROBE_SSIDS) {
        b->ssid_len[b->n] = ssid_len;
        memcpy(b->ssid[b->n], ssid, ssid_len);
        b->ssid[b->n][ssid_len] = '\0';
        b->n++;
    }
    if (b->n < det->limits.probe_threshold) {
        return 0;
    }
    fill_alert(alert, WATCH_ALERT_PROBE_SPOOF, channel, bssid, ssid, ssid_len, b->n, rssi);
    b->n = 0;
    b->open = 0;
    b->until = now + det->limits.cooldown_ms;
    return 1;
}

int watch_detect_observe(watch_detect_t *det, uint32_t now_ms, watch_frame_kind_t kind,
                         uint8_t channel, const uint8_t bssid[6], const char *ssid,
                         uint8_t ssid_len, int8_t rssi, watch_alert_t *alert)
{
    flood_bucket_t *bucket;
    int named = 0;

    if (det == NULL || bssid == NULL || alert == NULL) {
        return 0;
    }
    if (channel < 1 || channel > 13 || mac_unusable(bssid)) {
        return 0;
    }
    if (ssid_len > WATCH_SSID_MAX) {
        return 0;
    }
    if (ssid == NULL) {
        ssid_len = 0;
    }

    switch (kind) {
    case WATCH_FRAME_DEAUTH:
    case WATCH_FRAME_DISASSOC:
        bucket = flood_slot(det, bssid, channel, now_ms);
        return note_flood(det, bucket, now_ms, kind == WATCH_FRAME_DEAUTH, rssi, alert);
    case WATCH_FRAME_BEACON:
        named = note_ap(det, now_ms, channel, bssid, ssid, ssid_len, rssi, alert);
        if (note_beacon_flood(det, now_ms, channel, bssid, ssid, ssid_len, rssi, alert) == 1) {
            return 1;
        }
        return named;
    case WATCH_FRAME_PROBE_RESP:
        named = note_ap(det, now_ms, channel, bssid, ssid, ssid_len, rssi, alert);
        if (note_probe_spoof(det, now_ms, channel, bssid, ssid, ssid_len, rssi, alert) == 1) {
            return 1;
        }
        return named;
    default:
        return 0;
    }
}
