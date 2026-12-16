#pragma once

#include "sniffer.h"

#include <stddef.h>

void runtime_init(void);
void runtime_start_radio(void);
void runtime_start_status_log(void);
void runtime_on_frame(const sniffer_frame_t *frame, void *ctx);

int runtime_write_status(char *dst, size_t dst_len, void *ctx);
int runtime_write_alert(char *dst, size_t dst_len, void *ctx);
int runtime_write_config(char *dst, size_t dst_len, void *ctx);
int runtime_write_history(char *dst, size_t dst_len, void *ctx);
int runtime_apply_json(const char *json, char *err, size_t err_len, void *ctx);
int runtime_config_set_kv(const char *kv, char *err, size_t err_len);
void runtime_alerts_clear(void);

uint32_t runtime_passkey(void);
int runtime_passkey_regen(char *err, size_t err_len);

const char *runtime_ble_name(void);
