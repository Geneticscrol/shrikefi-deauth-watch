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

static void test_partial_object(void)
{
    watch_cfg_patch_t p;
    char err[64];
    CHECK(watch_cfg_parse("{\"threshold\":4,\"channels\":\"1, 6, 11\",\"save\":true}", &p, err, sizeof(err)) == 0);
    CHECK(p.has_threshold == 1);
    CHECK(p.threshold == 4);
    CHECK(p.has_channels == 1);
    CHECK(strcmp(p.channels, "1, 6, 11") == 0);
    CHECK(p.save == 1);
    CHECK(p.has_window_ms == 0);
    CHECK(p.reset == 0);
}

static void test_ranges_and_types(void)
{
    watch_cfg_patch_t p;
    char err[64];
    CHECK(watch_cfg_parse("{\"threshold\":1}", &p, err, sizeof(err)) != 0);
    CHECK(p.has_threshold == 0);
    CHECK(watch_cfg_parse("{\"window_ms\":50}", &p, err, sizeof(err)) != 0);
    CHECK(watch_cfg_parse("{\"dwell_ms\":5001}", &p, err, sizeof(err)) != 0);
    CHECK(watch_cfg_parse("{\"twin_min\":1}", &p, err, sizeof(err)) != 0);
    CHECK(watch_cfg_parse("{\"threshold\":\"4\"}", &p, err, sizeof(err)) != 0);
    CHECK(watch_cfg_parse("{\"channels\":\"1,1\"}", &p, err, sizeof(err)) != 0);
    CHECK(watch_cfg_parse("{\"channels\":\"14\"}", &p, err, sizeof(err)) != 0);
    CHECK(watch_cfg_parse("{\"channels\":\"1,,6\"}", &p, err, sizeof(err)) != 0);
    CHECK(watch_cfg_parse("{\"save\":false,\"reset\":1}", &p, err, sizeof(err)) == 0);
    CHECK(p.save == 0);
    CHECK(p.reset == 1);
    CHECK(watch_cfg_parse("{}", &p, err, sizeof(err)) == 0);
    CHECK(watch_cfg_parse("{", &p, err, sizeof(err)) != 0);
    CHECK(watch_cfg_parse("{\"threshold\":4,}", &p, err, sizeof(err)) != 0);
    CHECK(watch_cfg_parse("{\"beacon_threshold\":17}", &p, err, sizeof(err)) != 0);
    CHECK(watch_cfg_parse("{\"probe_threshold\":2,\"probe_window_ms\":1000}", &p, err, sizeof(err)) == 0);
    CHECK(p.has_probe_threshold == 1);
    CHECK(p.probe_threshold == 2);
    CHECK(p.probe_window_ms == 1000);
    CHECK(watch_cfg_parse("{\"deauth_threshold\":6}", &p, err, sizeof(err)) == 0);
    CHECK(p.has_threshold == 1);
    CHECK(p.threshold == 6);
    CHECK(p.has_disassoc_threshold == 0);
    CHECK(watch_cfg_parse("{\"nope\":3,\"hold_ms\":500}", &p, err, sizeof(err)) == 0);
    CHECK(p.has_hold_ms == 1);
    CHECK(p.hold_ms == 500);
}

static void test_allow_field(void)
{
    watch_cfg_patch_t p;
    char err[64];
    CHECK(watch_cfg_parse("{\"allow\":\"Home=aa:bb:cc:dd:ee:ff\"}", &p, err, sizeof(err)) == 0);
    CHECK(p.has_allow == 1);
    CHECK(strcmp(p.allow, "Home=aa:bb:cc:dd:ee:ff") == 0);
    CHECK(watch_cfg_parse("{\"allow\":\"\"}", &p, err, sizeof(err)) == 0);
    CHECK(p.has_allow == 1);
    CHECK(p.allow[0] == '\0');
    CHECK(watch_cfg_parse("{\"allow\":\"nope\"}", &p, err, sizeof(err)) != 0);
    CHECK(p.has_allow == 0);
}

static void test_channel_helper(void)
{
    uint8_t ch[13];
    size_t n = 0;
    CHECK(watch_channels_parse("1,6,11", ch, 13, &n) == 0);
    CHECK(n == 3);
    CHECK(ch[0] == 1 && ch[1] == 6 && ch[2] == 11);
    CHECK(watch_channels_parse("", ch, 13, &n) != 0);
    CHECK(watch_channels_parse("1,2,3,4,5,6,7,8,9,10,11,12,13", ch, 13, &n) == 0);
    CHECK(n == 13);
}

int main(void)
{
    test_partial_object();
    test_ranges_and_types();
    test_allow_field();
    test_channel_helper();
    printf("config: %d checks, %d failed\n", g_checks, g_fails);
    return g_fails == 0 ? 0 : 1;
}
