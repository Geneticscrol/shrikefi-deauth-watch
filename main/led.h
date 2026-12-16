#pragma once

#include <stdint.h>

void led_init(void);
/* type is a watch_alert_type_t value. The LED pattern follows that type
 * until the hold time ends, then stays on through the cooldown. */
void led_note_alert(uint32_t now_ms, uint32_t hold_ms, uint32_t cooldown_ms, uint8_t type);
const char *led_state_name(void);
