#pragma once

#include <stddef.h>

typedef struct {
    int (*read_status)(char *dst, size_t dst_len, void *ctx);
    int (*read_alert)(char *dst, size_t dst_len, void *ctx);
    int (*read_config)(char *dst, size_t dst_len, void *ctx);
    int (*read_history)(char *dst, size_t dst_len, void *ctx);
    int (*write_config)(const char *json, char *err, size_t err_len, void *ctx);
    void *ctx;
} ble_svc_cbs_t;

/* name is the GAP name, truncated to 20 characters. Advertising starts
 * when the NimBLE host syncs. Returns 0 on success. */
int ble_svc_start(const char *name, const ble_svc_cbs_t *cbs);

/* Sends a notify if a phone has subscribed. Returns 0 when it was queued. */
int ble_svc_notify(const char *json);

/* Drops stored bonds. The phone has to pair again. */
void ble_svc_clear_bonds(void);
