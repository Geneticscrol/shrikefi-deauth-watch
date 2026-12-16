#include "watch_core.h"

#include <string.h>

static int mac_unusable(const uint8_t mac[6])
{
    uint8_t acc = 0;
    int i;
    for (i = 0; i < 6; i++) {
        acc |= mac[i];
    }
    if (acc == 0) {
        return 1;
    }
    /* Broadcast and multicast are not a single AP. */
    if ((mac[0] & 0x01) != 0) {
        return 1;
    }
    return 0;
}

static void copy_bssid(watch_parsed_t *out, const uint8_t *addr2, const uint8_t *addr3)
{
    if (!mac_unusable(addr3)) {
        memcpy(out->bssid, addr3, 6);
        return;
    }
    memcpy(out->bssid, addr2, 6);
}

static void read_ssid(const uint8_t *mpdu, size_t len, watch_parsed_t *out)
{
    size_t i;
    if (len < 36) {
        return;
    }
    /* Protected management frames are not readable here. */
    if ((mpdu[1] & 0x40) != 0) {
        return;
    }
    i = 36;
    while (i + 2 <= len) {
        uint8_t id = mpdu[i];
        uint8_t elen = mpdu[i + 1];
        if ((size_t)i + 2u + elen > len) {
            return;
        }
        if (id == 0) {
            if (elen <= WATCH_SSID_MAX) {
                memcpy(out->ssid, mpdu + i + 2, elen);
                out->ssid[elen] = '\0';
                out->ssid_len = elen;
                out->has_ssid = 1;
            }
            return;
        }
        i += 2u + elen;
    }
}

int watch_frame_parse(const uint8_t *mpdu, size_t len, watch_parsed_t *out)
{
    uint8_t type;
    uint8_t subtype;
    watch_frame_kind_t kind;

    if (out == NULL) {
        return 0;
    }
    memset(out, 0, sizeof(*out));
    if (mpdu == NULL || len < 24) {
        return 0;
    }

    type = (uint8_t)((mpdu[0] >> 2) & 0x03);
    subtype = (uint8_t)((mpdu[0] >> 4) & 0x0f);
    if (type != 0) {
        return 0;
    }

    switch (subtype) {
    case 0x8:
        kind = WATCH_FRAME_BEACON;
        break;
    case 0x5:
        kind = WATCH_FRAME_PROBE_RESP;
        break;
    case 0xC:
        kind = WATCH_FRAME_DEAUTH;
        break;
    case 0xA:
        kind = WATCH_FRAME_DISASSOC;
        break;
    default:
        return 0;
    }

    copy_bssid(out, mpdu + 10, mpdu + 16);
    if (mac_unusable(out->bssid)) {
        memset(out, 0, sizeof(*out));
        return 0;
    }
    out->kind = kind;
    if (kind == WATCH_FRAME_BEACON || kind == WATCH_FRAME_PROBE_RESP) {
        read_ssid(mpdu, len, out);
    }
    return 1;
}
