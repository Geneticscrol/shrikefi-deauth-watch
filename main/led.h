#pragma once

#include <stdint.h>

void led_init(void);
void led_note_alert(uint32_t now_ms, uint32_t hold_ms, uint32_t cooldown_ms);
const char *led_state_name(void);
