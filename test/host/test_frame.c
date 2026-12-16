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

static void put_mac(uint8_t *p, uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint8_t e, uint8_t f)
{
    p[0] = a;
    p[1] = b;
    p[2] = c;
    p[3] = d;
    p[4] = e;
    p[5] = f;
}

static void test_deauth_uses_addr3(void)
{
    uint8_t frm[26];
    watch_parsed_t p;
    memset(frm, 0, sizeof(frm));
    frm[0] = 0xc0;
    put_mac(frm + 4, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff);
    put_mac(frm + 10, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55);
    put_mac(frm + 16, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55);
    CHECK(watch_frame_parse(frm, sizeof(frm), &p) == 1);
    CHECK(p.kind == WATCH_FRAME_DEAUTH);
    CHECK(p.bssid[5] == 0x55);
    CHECK(p.has_ssid == 0);
}

static void test_broadcast_addr3_falls_back_to_addr2(void)
{
    uint8_t frm[26];
    watch_parsed_t p;
    memset(frm, 0, sizeof(frm));
    frm[0] = 0xa0;
    put_mac(frm + 4, 0x02, 0x01, 0x02, 0x03, 0x04, 0x05);
    put_mac(frm + 10, 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01);
    put_mac(frm + 16, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff);
    CHECK(watch_frame_parse(frm, sizeof(frm), &p) == 1);
    CHECK(p.kind == WATCH_FRAME_DISASSOC);
    CHECK(p.bssid[0] == 0x02);
    CHECK(p.bssid[5] == 0x01);
}

static void test_beacon_ssid(void)
{
    uint8_t frm[64];
    watch_parsed_t p;
    memset(frm, 0, sizeof(frm));
    frm[0] = 0x80;
    put_mac(frm + 4, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff);
    put_mac(frm + 10, 0x02, 0x10, 0x20, 0x30, 0x40, 0x50);
    put_mac(frm + 16, 0x02, 0x10, 0x20, 0x30, 0x40, 0x50);
    frm[36] = 0;
    frm[37] = 3;
    frm[38] = 'L';
    frm[39] = 'a';
    frm[40] = 'b';
    CHECK(watch_frame_parse(frm, 41, &p) == 1);
    CHECK(p.kind == WATCH_FRAME_BEACON);
    CHECK(p.has_ssid == 1);
    CHECK(p.ssid_len == 3);
    CHECK(strcmp(p.ssid, "Lab") == 0);
    CHECK(p.security == WATCH_SEC_OPEN);
}

static void test_beacon_rsn_is_protected(void)
{
    uint8_t frm[48];
    watch_parsed_t p;
    memset(frm, 0, sizeof(frm));
    frm[0] = 0x80;
    frm[34] = 0x11;
    put_mac(frm + 16, 0x02, 0x10, 0x20, 0x30, 0x40, 0x60);
    frm[36] = 0;
    frm[37] = 3;
    memcpy(frm + 38, "Lab", 3);
    frm[41] = 48;
    frm[42] = 2;
    frm[43] = 0x01;
    frm[44] = 0x00;
    CHECK(watch_frame_parse(frm, 45, &p) == 1);
    CHECK(p.ssid_len == 3);
    CHECK(p.security == WATCH_SEC_PROTECTED);
}

static void test_probe_response_and_truncated_ie(void)
{
    uint8_t frm[40];
    watch_parsed_t p;
    memset(frm, 0, sizeof(frm));
    frm[0] = 0x50;
    put_mac(frm + 10, 0x02, 0x10, 0x20, 0x30, 0x40, 0x51);
    put_mac(frm + 16, 0x02, 0x10, 0x20, 0x30, 0x40, 0x51);
    frm[36] = 0;
    frm[37] = 10;
    CHECK(watch_frame_parse(frm, sizeof(frm), &p) == 1);
    CHECK(p.kind == WATCH_FRAME_PROBE_RESP);
    CHECK(p.has_ssid == 0);
}

static void test_protected_beacon_hides_ssid(void)
{
    uint8_t frm[41];
    watch_parsed_t p;
    memset(frm, 0, sizeof(frm));
    frm[0] = 0x80;
    frm[1] = 0x40;
    put_mac(frm + 10, 0x02, 0x10, 0x20, 0x30, 0x40, 0x52);
    put_mac(frm + 16, 0x02, 0x10, 0x20, 0x30, 0x40, 0x52);
    frm[36] = 0;
    frm[37] = 3;
    memcpy(frm + 38, "Lab", 3);
    CHECK(watch_frame_parse(frm, sizeof(frm), &p) == 1);
    CHECK(p.has_ssid == 0);
}

static void test_rejects(void)
{
    uint8_t frm[24];
    watch_parsed_t p;
    uint8_t shortf[8] = {0};
    memset(frm, 0, sizeof(frm));
    frm[0] = 0x08;
    put_mac(frm + 16, 0x02, 0x10, 0x20, 0x30, 0x40, 0x53);
    CHECK(watch_frame_parse(frm, sizeof(frm), &p) == 0);
    CHECK(watch_frame_parse(shortf, sizeof(shortf), &p) == 0);
    frm[0] = 0xc0;
    put_mac(frm + 10, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff);
    put_mac(frm + 16, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff);
    CHECK(watch_frame_parse(frm, sizeof(frm), &p) == 0);
}

static void test_parsed_deauth_reaches_the_detector(void)
{
    uint8_t frm[26];
    watch_parsed_t p;
    watch_limits_t l;
    watch_detect_t *d;
    watch_alert_t a;
    int i;
    memset(frm, 0, sizeof(frm));
    frm[0] = 0xc0;
    put_mac(frm + 10, 0x02, 0x10, 0x20, 0x30, 0x40, 0x09);
    put_mac(frm + 16, 0x02, 0x10, 0x20, 0x30, 0x40, 0x09);
    CHECK(watch_frame_parse(frm, sizeof(frm), &p) == 1);
    l.flood_threshold = 4;
    l.window_ms = 1000;
    l.cooldown_ms = 1000;
    l.twin_min_bssids = 2;
    d = watch_detect_create(&l);
    for (i = 0; i < 3; i++) {
        CHECK(watch_detect_observe(d, (uint32_t)i * 10, p.kind, 6, p.bssid, p.ssid, p.ssid_len, -60, 0, &a) == 0);
    }
    CHECK(watch_detect_observe(d, 40, p.kind, 6, p.bssid, p.ssid, p.ssid_len, -60, 0, &a) == 1);
    CHECK(a.type == WATCH_ALERT_DEAUTH_FLOOD);
    CHECK(a.count == 4);
    watch_detect_destroy(d);
}

int main(void)
{
    test_deauth_uses_addr3();
    test_broadcast_addr3_falls_back_to_addr2();
    test_beacon_ssid();
    test_beacon_rsn_is_protected();
    test_probe_response_and_truncated_ie();
    test_protected_beacon_hides_ssid();
    test_rejects();
    test_parsed_deauth_reaches_the_detector();
    printf("frame: %d checks, %d failed\n", g_checks, g_fails);
    return g_fails == 0 ? 0 : 1;
}
