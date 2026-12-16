#include "watch_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FLOOD_BUCKETS 24
#define SSID_TRACKS 16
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
    int8_t rssi[WATCH_BSSIDS_PER_SSID];
    uint8_t security[WATCH_BSSIDS_PER_SSID];
    uint8_t n_bssids;
    int twin_ready;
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
    uint8_t bssid[6];
    uint8_t ssid_len;
    char ssid[WATCH_SSID_MAX + 1];
} beacon_pair_t;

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
    beacon_pair_t beacon_base[WATCH_BEACON_BASELINE];
    uint32_t beacon_warmup_until[13];
    uint32_t beacon_new_window;
    uint16_t beacon_new_count;
    int beacon_new_open;
    uint32_t beacon_until;
    int learn_started;
    uint32_t learn_until;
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

/* One physical radio often advertises several BSSIDs. These count as
 * one AP: the locally administered bit or the whole first octet differs
 * (the last five octets match), or the last three octets match and only
 * the low nibble of the last octet differs. The last check includes the
 * first two. */
static int same_ap(const uint8_t *a, const uint8_t *b)
{
    if (a[3] == b[3] && a[4] == b[4] && (a[5] & 0xf0) == (b[5] & 0xf0)) {
        return 1;
    }
    return 0;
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
    det->beacon_new_open = 0;
    det->beacon_new_count = 0;
    det->beacon_until = 0;
    memset(det->probes, 0, sizeof(det->probes));
}

void watch_detect_note_channels_changed(watch_detect_t *det)
{
    if (det == NULL) {
        return;
    }
    memset(det->tracks, 0, sizeof(det->tracks));
    memset(det->beacon_base, 0, sizeof(det->beacon_base));
    memset(det->beacon_warmup_until, 0, sizeof(det->beacon_warmup_until));
    det->beacon_new_open = 0;
    det->beacon_new_count = 0;
    det->beacon_until = 0;
    det->learn_started = 0;
    det->learn_until = 0;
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
        if (same_ap(entry->bssids[i], mac)) {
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
            if (same_ap(det->tracks[i].bssids[k], bssid)) {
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

static int track_remember(ssid_track_t *t, const uint8_t bssid[6], int8_t rssi, uint8_t security, int *added)
{
    uint8_t i;
    *added = 0;
    for (i = 0; i < t->n_bssids; i++) {
        if (same_ap(t->bssids[i], bssid)) {
            if (rssi > t->rssi[i]) {
                t->rssi[i] = rssi;
            }
            if (t->security[i] == WATCH_SEC_UNKNOWN && security != WATCH_SEC_UNKNOWN) {
                t->security[i] = security;
            }
            return (int)i;
        }
    }
    if (t->n_bssids >= WATCH_BSSIDS_PER_SSID) {
        /* Dropping an old BSSID to store this one would make a known
         * radio look new. Leave the list as it is. */
        return -1;
    }
    memcpy(t->bssids[t->n_bssids], bssid, 6);
    t->rssi[t->n_bssids] = rssi;
    t->security[t->n_bssids] = security;
    t->rogue_until[t->n_bssids] = 0;
    i = t->n_bssids;
    t->n_bssids++;
    *added = 1;
    return (int)i;
}

static uint8_t twin_confidence(const ssid_track_t *t, int index)
{
    uint8_t i;
    int high = 0;
    int nearest = 0;
    int saw = 0;
    if (index < 0) {
        return WATCH_CONF_LOW;
    }
    for (i = 0; i < t->n_bssids; i++) {
        int delta;
        if ((int)i == index) {
            continue;
        }
        if (t->security[i] != WATCH_SEC_UNKNOWN && t->security[index] != WATCH_SEC_UNKNOWN &&
            t->security[i] != t->security[index]) {
            high = 1;
        }
        delta = (int)t->rssi[i] - (int)t->rssi[index];
        if (delta < 0) {
            delta = -delta;
        }
        if (!saw || delta < nearest) {
            nearest = delta;
            saw = 1;
        }
    }
    /* A loud router and a weak neighbour already span more than 20 dB.
     * The new radio has to be far from both of them, not just from one. */
    if (saw && nearest >= WATCH_TWIN_RSSI_JUMP) {
        high = 1;
    }
    return high ? WATCH_CONF_HIGH : WATCH_CONF_LOW;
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

static int learning(watch_detect_t *det, uint32_t now)
{
    if (!det->learn_started) {
        det->learn_started = 1;
        det->learn_until = now + WATCH_TWIN_LEARN_MS;
    }
    return (int32_t)(det->learn_until - now) > 0;
}

static int note_ap(watch_detect_t *det, uint32_t now, uint8_t channel, const uint8_t bssid[6],
                   const char *ssid, uint8_t ssid_len, int8_t rssi, uint8_t security, watch_alert_t *alert)
{
    const allow_entry_t *allow;
    ssid_track_t *track;
    int index;
    int added = 0;
    int unknowns;
    int in_learn;
    int want_twin;
    uint32_t cool;

    if (ssid_len == 0 || ssid == NULL) {
        return 0;
    }
    in_learn = learning(det, now);
    track = track_slot(det, ssid, ssid_len, now);
    index = track_remember(track, bssid, rssi, security, &added);
    allow = find_allow(det, ssid, ssid_len);
    unknowns = unknown_count(det, track, allow);
    want_twin = !in_learn && added && index >= 0 && unknowns >= det->limits.twin_min_bssids;
    if (want_twin) {
        track->twin_ready = 1;
    }
    if (allow != NULL && index >= 0 && !allow_has_mac(allow, bssid)) {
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
    if (in_learn || index < 0) {
        return 0;
    }
    if ((want_twin || track->twin_ready) && !cooling(now, track->twin_until)) {
        cool = det->limits.cooldown_ms;
        memset(alert, 0, sizeof(*alert));
        alert->type = WATCH_ALERT_EVIL_TWIN;
        alert->channel = channel;
        memcpy(alert->bssid, bssid, 6);
        alert->ssid_len = ssid_len;
        memcpy(alert->ssid, ssid, ssid_len);
        alert->ssid[ssid_len] = '\0';
        alert->count = (uint16_t)unknowns;
        alert->rssi = rssi;
        alert->confidence = twin_confidence(track, index);
        track->twin_ready = 0;
        track->twin_until = now + cool;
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

static int beacon_pair_known(const watch_detect_t *det, const uint8_t bssid[6], const char *ssid, uint8_t ssid_len)
{
    int i;
    for (i = 0; i < WATCH_BEACON_BASELINE; i++) {
        const beacon_pair_t *p = &det->beacon_base[i];
        if (p->used && mac_eq(p->bssid, bssid) && ssid_eq(p->ssid, p->ssid_len, ssid, ssid_len)) {
            return 1;
        }
    }
    return 0;
}

static int beacon_pair_insert(watch_detect_t *det, const uint8_t bssid[6], const char *ssid, uint8_t ssid_len)
{
    int i;
    for (i = 0; i < WATCH_BEACON_BASELINE; i++) {
        if (!det->beacon_base[i].used) {
            beacon_pair_t *p = &det->beacon_base[i];
            p->used = 1;
            memcpy(p->bssid, bssid, 6);
            if (ssid != NULL && ssid_len > 0) {
                p->ssid_len = ssid_len;
                memcpy(p->ssid, ssid, ssid_len);
                p->ssid[ssid_len] = '\0';
            }
            return 1;
        }
    }
    /* The table is full. Evicting a known pair to store this one would
     * make the next sight of the evicted pair look new, so this sight
     * is not new either. */
    return 0;
}

static int note_beacon_flood(watch_detect_t *det, uint32_t now, uint8_t channel, const uint8_t bssid[6],
                             const char *ssid, uint8_t ssid_len, int8_t rssi, watch_alert_t *alert)
{
    uint32_t win = det->limits.beacon_window_ms;
    uint32_t *warm;
    int inserted;

    if (channel < 1 || channel > 13) {
        return 0;
    }
    if (ssid == NULL) {
        ssid_len = 0;
    }
    if (ssid_len > WATCH_SSID_MAX) {
        ssid_len = WATCH_SSID_MAX;
    }
    warm = &det->beacon_warmup_until[channel - 1];
    if (*warm == 0) {
        *warm = now + WATCH_BEACON_WARMUP_MS;
    }
    if (beacon_pair_known(det, bssid, ssid, ssid_len)) {
        return 0;
    }
    inserted = beacon_pair_insert(det, bssid, ssid, ssid_len);
    if (!inserted) {
        return 0;
    }
    if ((int32_t)(*warm - now) > 0 || cooling(now, det->beacon_until)) {
        return 0;
    }
    if (!det->beacon_new_open || (uint32_t)(now - det->beacon_new_window) >= win) {
        det->beacon_new_open = 1;
        det->beacon_new_window = now;
        det->beacon_new_count = 0;
    }
    if (det->beacon_new_count < 0xffff) {
        det->beacon_new_count++;
    }
    if (det->beacon_new_count < det->limits.beacon_threshold) {
        return 0;
    }
    fill_alert(alert, WATCH_ALERT_BEACON_FLOOD, channel, bssid, ssid, ssid_len, det->beacon_new_count, rssi);
    det->beacon_new_count = 0;
    det->beacon_new_open = 0;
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
                         uint8_t ssid_len, int8_t rssi, uint8_t security, watch_alert_t *alert)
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
        named = note_ap(det, now_ms, channel, bssid, ssid, ssid_len, rssi, security, alert);
        if (note_beacon_flood(det, now_ms, channel, bssid, ssid, ssid_len, rssi, alert) == 1) {
            return 1;
        }
        return named;
    case WATCH_FRAME_PROBE_RESP:
        named = note_ap(det, now_ms, channel, bssid, ssid, ssid_len, rssi, security, alert);
        if (note_probe_spoof(det, now_ms, channel, bssid, ssid, ssid_len, rssi, alert) == 1) {
            return 1;
        }
        return named;
    default:
        return 0;
    }
}
