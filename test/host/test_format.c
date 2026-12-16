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

static void test_alert_json(void)
{
    watch_alert_t a;
    char buf[256];
    const char *expect =
        "{\"schema\":2,\"type\":\"deauth_flood\",\"channel\":6,\"bssid\":\"aa:bb:cc:dd:ee:ff\","
        "\"ssid\":\"Lab\",\"count\":10,\"rssi\":-55,\"uptime\":3,\"boot\":0}";
    memset(&a, 0, sizeof(a));
    a.type = WATCH_ALERT_DEAUTH_FLOOD;
    a.channel = 6;
    a.bssid[0] = 0xaa;
    a.bssid[1] = 0xbb;
    a.bssid[2] = 0xcc;
    a.bssid[3] = 0xdd;
    a.bssid[4] = 0xee;
    a.bssid[5] = 0xff;
    memcpy(a.ssid, "Lab", 3);
    a.ssid_len = 3;
    a.count = 10;
    a.rssi = -55;
    CHECK(watch_alert_format(&a, 3, buf, sizeof(buf)) > 0);
    CHECK(strcmp(buf, expect) == 0);

    memcpy(a.ssid, "a\"b", 3);
    a.ssid[3] = '\0';
    a.ssid_len = 3;
    CHECK(watch_alert_format(&a, 3, buf, sizeof(buf)) > 0);
    CHECK(strstr(buf, "\"ssid\":\"a\\\"b\"") != NULL);

    a.ssid[0] = (char)0x80;
    a.ssid[1] = '\0';
    a.ssid_len = 1;
    CHECK(watch_alert_format(&a, 1, buf, sizeof(buf)) > 0);
    CHECK(strstr(buf, "\\u0080") != NULL);

    a.type = WATCH_ALERT_EVIL_TWIN;
    memcpy(a.ssid, "Lab", 4);
    a.ssid_len = 3;
    CHECK(watch_alert_format(&a, 1, buf, sizeof(buf)) > 0);
    CHECK(strstr(buf, "\"type\":\"evil_twin\"") != NULL);
    CHECK(strstr(buf, "\"confidence\":\"low\"") != NULL);
    a.confidence = WATCH_CONF_HIGH;
    CHECK(watch_alert_format(&a, 1, buf, sizeof(buf)) > 0);
    CHECK(strstr(buf, "\"confidence\":\"high\"") != NULL);
    a.type = WATCH_ALERT_ROGUE_BSSID;
    CHECK(watch_alert_format(&a, 1, buf, sizeof(buf)) > 0);
    CHECK(strstr(buf, "\"type\":\"rogue_bssid\"") != NULL);
    a.type = WATCH_ALERT_DISASSOC_FLOOD;
    CHECK(watch_alert_format(&a, 1, buf, sizeof(buf)) > 0);
    CHECK(strstr(buf, "\"type\":\"disassoc_flood\"") != NULL);
    a.type = WATCH_ALERT_NONE;
    CHECK(watch_alert_format(&a, 1, buf, sizeof(buf)) < 0);
}

static void test_status_and_config_json(void)
{
    watch_status_t st;
    watch_config_view_t cfg;
    char buf[800];
    memset(&st, 0, sizeof(st));
    st.channel = 6;
    st.deauth = 3;
    st.disassoc = 1;
    st.beacons = 80;
    st.probes = 2;
    st.alerts = 4;
    st.dropped = 0;
    st.uptime_s = 42;
    st.version = "0.2.0";
    st.led = "idle";
    CHECK(watch_status_format(&st, buf, sizeof(buf)) > 0);
    CHECK(strcmp(buf,
                 "{\"schema\":2,\"mode\":\"monitor\",\"channel\":6,\"deauth\":3,\"disassoc\":1,"
                 "\"beacons\":80,\"probes\":2,\"alerts\":4,\"dropped\":0,\"uptime\":42,"
                 "\"version\":\"0.2.0\",\"led\":\"idle\",\"channels\":[]}") == 0);

    memset(&cfg, 0, sizeof(cfg));
    cfg.threshold = 10;
    cfg.window_ms = 5000;
    cfg.dwell_ms = 250;
    cfg.cooldown_ms = 15000;
    cfg.hold_ms = 3000;
    cfg.twin_min = 2;
    cfg.channels = "1,6,11";
    cfg.allow = "";
    CHECK(watch_config_format(&cfg, buf, sizeof(buf)) > 0);
    CHECK(strstr(buf, "\"threshold\":10") != NULL);
    CHECK(strstr(buf, "\"channels\":\"1,6,11\"") != NULL);
    CHECK(strstr(buf, "\"allow\":\"\"") != NULL);
    cfg.allow = "a\"b";
    CHECK(watch_config_format(&cfg, buf, sizeof(buf)) > 0);
    CHECK(strstr(buf, "\"allow\":\"a\\\"b\"") != NULL);
    CHECK(strstr(buf, "\"schema\":2") != NULL);
    CHECK(strstr(buf, "\"beacon_threshold\":") != NULL);
}

static void test_history_ring(void)
{
    watch_history_t hist;
    watch_alert_t a;
    uint8_t blob[2 + 32 * 50];
    char json[8192];
    int truncated = 0;
    int i;
    size_t n;
    watch_history_clear(&hist);
    memset(&a, 0, sizeof(a));
    a.type = WATCH_ALERT_DEAUTH_FLOOD;
    a.channel = 1;
    a.bssid[5] = 1;
    memcpy(a.ssid, "Lab", 3);
    a.ssid_len = 3;
    a.boot = 4;
    for (i = 0; i < 34; i++) {
        a.count = (uint16_t)i;
        a.rssi = (int8_t)(-30 - (i % 20));
        watch_history_push(&hist, &a, (uint32_t)i);
    }
    CHECK(hist.count == 32);
    n = watch_history_export(&hist, blob, sizeof(blob));
    CHECK(n == 2 + 32 * 50);
    CHECK(blob[0] == 0xB2);
    CHECK(blob[1] == 32);
    watch_history_clear(&hist);
    CHECK(watch_history_import(&hist, blob, n) == 0);
    CHECK(hist.count == 32);
    CHECK(watch_history_format(&hist, json, sizeof(json), &truncated) > 0);
    CHECK(truncated == 0);
    CHECK(strstr(json, "\"schema\":2") != NULL);
    CHECK(strstr(json, "\"alerts\":[{\"schema\":2") == json + (sizeof("{\"schema\":2,\"alerts\":[") - 1) ||
          strstr(json, "\"count\":33") < strstr(json, "\"count\":32"));
    CHECK(strstr(json, "\"count\":33") != NULL);
    CHECK(strstr(json, "\"boot\":4") != NULL);
    CHECK(watch_history_format(&hist, json, 700, &truncated) > 0);
    CHECK(truncated == 1);
    {
        uint8_t old[1 + 48];
        memset(old, 0, sizeof(old));
        old[0] = 1;
        old[1] = WATCH_ALERT_DEAUTH_FLOOD;
        old[2] = 6;
        watch_history_clear(&hist);
        CHECK(watch_history_import(&hist, old, sizeof(old)) == 0);
        CHECK(watch_history_format(&hist, json, sizeof(json), &truncated) > 0);
        CHECK(strstr(json, "\"boot\":0") != NULL);
    }
}

int main(void)
{
    test_alert_json();
    test_status_and_config_json();
    test_history_ring();
    printf("format: %d checks, %d failed\n", g_checks, g_fails);
    return g_fails == 0 ? 0 : 1;
}
