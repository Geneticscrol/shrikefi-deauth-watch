#include "watch_core.h"

#include <stdio.h>
#include <string.h>

static int g_checks;
static int g_fails;

#define CHECK(cond)                                                          \
    do {                                                                     \
        g_checks++;                                                          \
        if (!(cond)) {                                                       \
            printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #cond);             \
            g_fails++;                                                       \
        }                                                                    \
    } while (0)

static watch_limits_t limits(uint16_t thr, uint32_t window, uint32_t cool, uint8_t twin)
{
    watch_limits_t l;
    memset(&l, 0, sizeof(l));
    l.flood_threshold = thr;
    l.window_ms = window;
    l.cooldown_ms = cool;
    l.twin_min_bssids = twin;
    return l;
}

static void mac_at(uint8_t m[6], uint8_t n)
{
    m[0] = 0x02;
    m[1] = 0x10;
    m[2] = 0x20;
    m[3] = 0x30;
    m[4] = 0x40;
    m[5] = n;
}

static int observe_flood(watch_detect_t *d, uint32_t now, watch_frame_kind_t kind,
                         uint8_t channel, uint8_t n, watch_alert_t *alert)
{
    uint8_t m[6];
    mac_at(m, n);
    return watch_detect_observe(d, now, kind, channel, m, NULL, 0, -40, alert);
}

static int observe_ap(watch_detect_t *d, uint32_t now, uint8_t channel, uint8_t n,
                      const char *ssid, watch_alert_t *alert)
{
    uint8_t m[6];
    mac_at(m, n);
    return watch_detect_observe(d, now, WATCH_FRAME_BEACON, channel, m, ssid,
                                (uint8_t)strlen(ssid), -50, alert);
}

static void test_flood_threshold_window_and_cooldown(void)
{
    watch_limits_t l = limits(3, 1000, 5000, 2);
    watch_detect_t *d = watch_detect_create(&l);
    watch_alert_t a;
    CHECK(d != NULL);
    CHECK(observe_flood(d, 0, WATCH_FRAME_DEAUTH, 6, 1, &a) == 0);
    CHECK(observe_flood(d, 400, WATCH_FRAME_DEAUTH, 6, 1, &a) == 0);
    CHECK(observe_flood(d, 999, WATCH_FRAME_DEAUTH, 6, 1, &a) == 1);
    CHECK(a.type == WATCH_ALERT_DEAUTH_FLOOD);
    CHECK(a.count == 3);
    CHECK(a.channel == 6);
    CHECK(a.rssi == -40);
    CHECK(observe_flood(d, 1000, WATCH_FRAME_DEAUTH, 6, 1, &a) == 0);
    CHECK(observe_flood(d, 5998, WATCH_FRAME_DEAUTH, 6, 1, &a) == 0);
    CHECK(observe_flood(d, 5999, WATCH_FRAME_DEAUTH, 6, 1, &a) == 0);
    CHECK(observe_flood(d, 6100, WATCH_FRAME_DEAUTH, 6, 1, &a) == 0);
    CHECK(observe_flood(d, 6200, WATCH_FRAME_DEAUTH, 6, 1, &a) == 1);
    watch_detect_destroy(d);
}

static void test_window_resets_before_threshold(void)
{
    watch_limits_t l = limits(3, 1000, 5000, 2);
    watch_detect_t *d = watch_detect_create(&l);
    watch_alert_t a;
    CHECK(observe_flood(d, 0, WATCH_FRAME_DEAUTH, 1, 1, &a) == 0);
    CHECK(observe_flood(d, 500, WATCH_FRAME_DEAUTH, 1, 1, &a) == 0);
    CHECK(observe_flood(d, 1000, WATCH_FRAME_DEAUTH, 1, 1, &a) == 0);
    CHECK(observe_flood(d, 1500, WATCH_FRAME_DEAUTH, 1, 1, &a) == 0);
    CHECK(observe_flood(d, 1999, WATCH_FRAME_DEAUTH, 1, 1, &a) == 1);
    watch_detect_destroy(d);
}

static void test_channels_and_kinds_are_separate(void)
{
    watch_limits_t l = limits(2, 5000, 1000, 2);
    watch_detect_t *d = watch_detect_create(&l);
    watch_alert_t a;
    CHECK(observe_flood(d, 0, WATCH_FRAME_DEAUTH, 1, 1, &a) == 0);
    CHECK(observe_flood(d, 10, WATCH_FRAME_DEAUTH, 6, 1, &a) == 0);
    CHECK(observe_flood(d, 20, WATCH_FRAME_DISASSOC, 1, 1, &a) == 0);
    CHECK(observe_flood(d, 30, WATCH_FRAME_DEAUTH, 1, 1, &a) == 1);
    CHECK(a.type == WATCH_ALERT_DEAUTH_FLOOD);
    CHECK(a.channel == 1);
    CHECK(observe_flood(d, 40, WATCH_FRAME_DISASSOC, 1, 1, &a) == 1);
    CHECK(a.type == WATCH_ALERT_DISASSOC_FLOOD);
    watch_detect_destroy(d);
}

static void test_time_wrap(void)
{
    watch_limits_t l = limits(2, 100, 1000, 2);
    watch_detect_t *d = watch_detect_create(&l);
    watch_alert_t a;
    CHECK(observe_flood(d, 0xfffffff0u, WATCH_FRAME_DEAUTH, 11, 4, &a) == 0);
    CHECK(observe_flood(d, 0x10u, WATCH_FRAME_DEAUTH, 11, 4, &a) == 1);
    watch_detect_destroy(d);
}

static void test_ssid_remembered_on_deauth(void)
{
    watch_limits_t l = limits(2, 5000, 1000, 2);
    watch_detect_t *d = watch_detect_create(&l);
    watch_alert_t a;
    CHECK(observe_ap(d, 0, 6, 7, "Lab", &a) == 0);
    CHECK(observe_flood(d, 10, WATCH_FRAME_DEAUTH, 6, 7, &a) == 0);
    CHECK(observe_flood(d, 20, WATCH_FRAME_DEAUTH, 6, 7, &a) == 1);
    CHECK(a.ssid_len == 3);
    CHECK(strcmp(a.ssid, "Lab") == 0);
    watch_detect_destroy(d);
}

static void test_evil_twin_and_hidden(void)
{
    watch_limits_t l = limits(10, 5000, 1000, 2);
    watch_detect_t *d = watch_detect_create(&l);
    watch_alert_t a;
    CHECK(observe_ap(d, 0, 1, 1, "Lab", &a) == 0);
    CHECK(observe_ap(d, 10, 6, 1, "Lab", &a) == 0);
    CHECK(observe_ap(d, 20, 6, 2, "Lab", &a) == 1);
    CHECK(a.type == WATCH_ALERT_EVIL_TWIN);
    CHECK(a.count == 2);
    CHECK(strcmp(a.ssid, "Lab") == 0);
    CHECK(observe_ap(d, 30, 11, 3, "Lab", &a) == 0);
    CHECK(observe_ap(d, 2000, 11, 3, "Lab", &a) == 1);
    CHECK(observe_ap(d, 0, 1, 9, "", &a) == 0);
    CHECK(observe_ap(d, 10, 1, 10, "", &a) == 0);
    watch_detect_destroy(d);
}

static void test_allowlist_rogue_and_mesh(void)
{
    watch_limits_t l = limits(10, 5000, 5000, 2);
    watch_detect_t *d = watch_detect_create(&l);
    watch_alert_t a;
    char err[64];
    CHECK(watch_detect_set_allowlist(d, "Lab=02:10:20:30:40:01,02:10:20:30:40:02", err, sizeof(err)) == 0);
    CHECK(observe_ap(d, 0, 6, 1, "Lab", &a) == 0);
    CHECK(observe_ap(d, 10, 6, 2, "Lab", &a) == 0);
    CHECK(observe_ap(d, 20, 11, 3, "Lab", &a) == 1);
    CHECK(a.type == WATCH_ALERT_ROGUE_BSSID);
    CHECK(a.bssid[5] == 3);
    CHECK(observe_ap(d, 30, 11, 4, "Lab", &a) == 1);
    CHECK(a.type == WATCH_ALERT_ROGUE_BSSID);
    CHECK(observe_ap(d, 40, 11, 4, "Lab", &a) == 1);
    CHECK(a.type == WATCH_ALERT_EVIL_TWIN);
    CHECK(a.count == 2);
    watch_detect_destroy(d);
}

static void test_bad_allowlist_keeps_the_old_one(void)
{
    watch_limits_t l = limits(10, 5000, 1000, 2);
    watch_detect_t *d = watch_detect_create(&l);
    watch_alert_t a;
    CHECK(watch_detect_set_allowlist(d, "Lab=02:10:20:30:40:01", NULL, 0) == 0);
    CHECK(watch_detect_set_allowlist(d, "nope", NULL, 0) != 0);
    CHECK(observe_ap(d, 0, 1, 1, "Lab", &a) == 0);
    CHECK(observe_ap(d, 10, 1, 8, "Lab", &a) == 1);
    CHECK(a.type == WATCH_ALERT_ROGUE_BSSID);
    watch_detect_destroy(d);
}

static void test_allowlist_parse_details(void)
{
    char err[64];
    CHECK(watch_allowlist_valid("", err, sizeof(err)) == 0);
    CHECK(watch_allowlist_valid("  Lab = AA:BB:CC:DD:EE:01 ", err, sizeof(err)) == 0);
    CHECK(watch_allowlist_valid("Lab=aa-bb-cc-dd-ee-01", err, sizeof(err)) == 0);
    CHECK(watch_allowlist_valid("Lab=02:10:20:30:40:01;Other=02:10:20:30:40:02", err, sizeof(err)) == 0);
    CHECK(watch_allowlist_valid("Lab=02:10:20:30:40:01,02:10:20:30:40:01", err, sizeof(err)) == 0);
    CHECK(watch_allowlist_valid("Lab=ff:ff:ff:ff:ff:ff", err, sizeof(err)) != 0);
    CHECK(watch_allowlist_valid("Lab=", err, sizeof(err)) != 0);
    CHECK(watch_allowlist_valid("Lab=02:10:20:30:40:01,02:10:20:30:40:02,02:10:20:30:40:03,02:10:20:30:40:04,02:10:20:30:40:05",
                                err, sizeof(err)) != 0);
    CHECK(watch_allowlist_valid("Lab=02:10:20:30:40:01;Lab=02:10:20:30:40:02", err, sizeof(err)) != 0);
}

static void test_clearing_allowlist(void)
{
    watch_limits_t l = limits(10, 5000, 10000, 2);
    watch_detect_t *d = watch_detect_create(&l);
    watch_alert_t a;
    CHECK(watch_detect_set_allowlist(d, "Lab=02:10:20:30:40:01", NULL, 0) == 0);
    CHECK(observe_ap(d, 0, 1, 2, "Lab", &a) == 1);
    CHECK(a.type == WATCH_ALERT_ROGUE_BSSID);
    CHECK(watch_detect_set_allowlist(d, "", NULL, 0) == 0);
    CHECK(observe_ap(d, 10, 1, 3, "Lab", &a) == 1);
    CHECK(a.type == WATCH_ALERT_EVIL_TWIN);
    watch_detect_destroy(d);
}

static void test_ignored_frames(void)
{
    watch_limits_t l = limits(2, 5000, 1000, 2);
    watch_detect_t *d = watch_detect_create(&l);
    watch_alert_t a;
    uint8_t bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    uint8_t zero[6] = {0};
    uint8_t ok[6];
    mac_at(ok, 1);
    CHECK(watch_detect_observe(d, 0, WATCH_FRAME_DEAUTH, 0, ok, NULL, 0, -1, &a) == 0);
    CHECK(watch_detect_observe(d, 0, WATCH_FRAME_DEAUTH, 6, bcast, NULL, 0, -1, &a) == 0);
    CHECK(watch_detect_observe(d, 0, WATCH_FRAME_DEAUTH, 6, zero, NULL, 0, -1, &a) == 0);
    watch_detect_destroy(d);
}

static void test_bucket_replacement(void)
{
    watch_limits_t l = limits(2, 60000, 60000, 2);
    watch_detect_t *d = watch_detect_create(&l);
    watch_alert_t a;
    int i;
    for (i = 0; i < 24; i++) {
        CHECK(observe_flood(d, (uint32_t)i, WATCH_FRAME_DEAUTH, 1, (uint8_t)i, &a) == 0);
    }
    CHECK(observe_flood(d, 100, WATCH_FRAME_DEAUTH, 1, 200, &a) == 0);
    CHECK(observe_flood(d, 110, WATCH_FRAME_DEAUTH, 1, 200, &a) == 1);
    watch_detect_destroy(d);
}

static int observe_probe(watch_detect_t *d, uint32_t now, uint8_t n, const char *ssid, watch_alert_t *alert)
{
    uint8_t m[6];
    mac_at(m, n);
    return watch_detect_observe(d, now, WATCH_FRAME_PROBE_RESP, 6, m, ssid, (uint8_t)strlen(ssid), -45, alert);
}

static void test_disassoc_has_its_own_window(void)
{
    watch_limits_t l = limits(10, 1000, 5000, 2);
    watch_detect_t *d;
    watch_alert_t a;
    l.disassoc_threshold = 2;
    l.disassoc_window_ms = 400;
    d = watch_detect_create(&l);
    CHECK(observe_flood(d, 0, WATCH_FRAME_DEAUTH, 6, 1, &a) == 0);
    CHECK(observe_flood(d, 10, WATCH_FRAME_DEAUTH, 6, 1, &a) == 0);
    CHECK(observe_flood(d, 20, WATCH_FRAME_DISASSOC, 6, 1, &a) == 0);
    CHECK(observe_flood(d, 30, WATCH_FRAME_DISASSOC, 6, 1, &a) == 1);
    CHECK(a.type == WATCH_ALERT_DISASSOC_FLOOD);
    CHECK(a.count == 2);
    CHECK(observe_flood(d, 500, WATCH_FRAME_DISASSOC, 6, 1, &a) == 0);
    watch_detect_destroy(d);
}

static void test_beacon_flood_counts_new_names(void)
{
    watch_limits_t l = limits(10, 5000, 1000, 2);
    watch_detect_t *d;
    watch_alert_t a;
    l.beacon_threshold = 3;
    l.beacon_window_ms = 1000;
    d = watch_detect_create(&l);
    CHECK(observe_ap(d, 0, 6, 1, "One", &a) == 0);
    CHECK(observe_ap(d, 10, 6, 1, "One", &a) == 0);
    CHECK(observe_ap(d, 20, 6, 2, "Two", &a) == 0);
    CHECK(observe_ap(d, 30, 6, 3, "Three", &a) == 1);
    CHECK(a.type == WATCH_ALERT_BEACON_FLOOD);
    CHECK(a.count == 3);
    CHECK(observe_ap(d, 40, 6, 4, "Four", &a) == 0);
    CHECK(observe_ap(d, 2000, 6, 5, "Five", &a) == 0);
    CHECK(observe_ap(d, 2010, 6, 6, "Six", &a) == 0);
    CHECK(observe_ap(d, 2020, 6, 7, "Seven", &a) == 1);
    watch_detect_destroy(d);
}

static void test_probe_spoof_one_bssid_many_ssids(void)
{
    watch_limits_t l = limits(10, 5000, 1000, 2);
    watch_detect_t *d;
    watch_alert_t a;
    l.probe_threshold = 3;
    l.probe_window_ms = 1000;
    d = watch_detect_create(&l);
    CHECK(observe_probe(d, 0, 4, "Alpha", &a) == 0);
    CHECK(observe_probe(d, 10, 4, "Alpha", &a) == 0);
    CHECK(observe_probe(d, 20, 4, "", &a) == 0);
    CHECK(observe_probe(d, 30, 4, "Beta", &a) == 0);
    CHECK(observe_probe(d, 40, 4, "Gamma", &a) == 1);
    CHECK(a.type == WATCH_ALERT_PROBE_SPOOF);
    CHECK(a.count == 3);
    CHECK(a.bssid[5] == 4);
    CHECK(observe_probe(d, 50, 4, "Delta", &a) == 0);
    CHECK(observe_probe(d, 60, 9, "Other", &a) == 0);
    watch_detect_destroy(d);
}

static void test_set_limits_restarts_the_count(void)
{
    watch_limits_t l = limits(10, 5000, 1000, 2);
    watch_detect_t *d = watch_detect_create(&l);
    watch_alert_t a;
    int i;
    for (i = 0; i < 9; i++) {
        CHECK(observe_flood(d, (uint32_t)i, WATCH_FRAME_DEAUTH, 6, 1, &a) == 0);
    }
    watch_detect_set_limits(d, &l);
    for (i = 0; i < 9; i++) {
        CHECK(observe_flood(d, 100u + (uint32_t)i, WATCH_FRAME_DEAUTH, 6, 1, &a) == 0);
    }
    CHECK(observe_flood(d, 200, WATCH_FRAME_DEAUTH, 6, 1, &a) == 1);
    watch_detect_destroy(d);
}

int main(void)
{
    test_flood_threshold_window_and_cooldown();
    test_window_resets_before_threshold();
    test_channels_and_kinds_are_separate();
    test_time_wrap();
    test_ssid_remembered_on_deauth();
    test_evil_twin_and_hidden();
    test_allowlist_rogue_and_mesh();
    test_bad_allowlist_keeps_the_old_one();
    test_allowlist_parse_details();
    test_clearing_allowlist();
    test_ignored_frames();
    test_bucket_replacement();
    test_set_limits_restarts_the_count();
    test_disassoc_has_its_own_window();
    test_beacon_flood_counts_new_names();
    test_probe_spoof_one_bssid_many_ssids();
    printf("detect: %d checks, %d failed\n", g_checks, g_fails);
    return g_fails == 0 ? 0 : 1;
}
