#include "led.h"

#include "watch_core.h"

#include "driver/gpio.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

/* Shrike-Fi user LED. GPIO21, active high, same pin Cloakshrike and the
 * BLE tag use. FPGA pins (GPIO 8, 9, 10, 11, 12, 13) are not touched.
 */
#define LED_GPIO GPIO_NUM_21

static uint32_t s_alert_until;
static uint32_t s_cool_until;
static uint32_t s_alert_type;

static uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

static int still_before(uint32_t now, uint32_t deadline)
{
    return (int32_t)(deadline - now) > 0;
}

const char *led_state_name(void)
{
    uint32_t now = now_ms();
    uint32_t alert_until = __atomic_load_n(&s_alert_until, __ATOMIC_RELAXED);
    uint32_t cool_until = __atomic_load_n(&s_cool_until, __ATOMIC_RELAXED);
    if (still_before(now, alert_until)) {
        uint32_t type = __atomic_load_n(&s_alert_type, __ATOMIC_RELAXED);
        return watch_alert_type_name((watch_alert_type_t)type);
    }
    if (still_before(now, cool_until)) {
        return "cooldown";
    }
    return "idle";
}

void led_note_alert(uint32_t now_ms_value, uint32_t hold_ms, uint32_t cooldown_ms, uint8_t type)
{
    __atomic_store_n(&s_alert_type, (uint32_t)type, __ATOMIC_RELAXED);
    __atomic_store_n(&s_alert_until, now_ms_value + hold_ms, __ATOMIC_RELAXED);
    __atomic_store_n(&s_cool_until, now_ms_value + hold_ms + cooldown_ms, __ATOMIC_RELAXED);
}

/* phase is milliseconds since boot. Patterns repeat. */
static int pattern_on(uint8_t type, uint32_t phase)
{
    uint32_t t;
    switch ((watch_alert_type_t)type) {
    case WATCH_ALERT_DISASSOC_FLOOD:
        return (phase % 320u) < 80u;
    case WATCH_ALERT_BEACON_FLOOD:
        /* Three short flashes, then a gap. Period is 640 ms. */
        t = phase % 640u;
        return t < 40u || (t >= 80u && t < 120u) || (t >= 160u && t < 200u);
    case WATCH_ALERT_PROBE_SPOOF:
        return (phase % 400u) < 200u;
    case WATCH_ALERT_EVIL_TWIN:
        return (phase % 500u) < 400u;
    case WATCH_ALERT_ROGUE_BSSID:
        /* Two taps, then a longer gap. Period is 800 ms. */
        t = phase % 800u;
        return t < 100u || (t >= 200u && t < 300u);
    case WATCH_ALERT_DEAUTH_FLOOD:
    default:
        return (phase % 160u) < 80u;
    }
}

static void led_task(void *arg)
{
    (void)arg;
    while (1) {
        uint32_t now = now_ms();
        uint32_t alert_until = __atomic_load_n(&s_alert_until, __ATOMIC_RELAXED);
        uint32_t cool_until = __atomic_load_n(&s_cool_until, __ATOMIC_RELAXED);
        int on = 0;
        if (still_before(now, alert_until)) {
            uint32_t type = __atomic_load_n(&s_alert_type, __ATOMIC_RELAXED);
            on = pattern_on((uint8_t)type, now);
        } else if (still_before(now, cool_until)) {
            on = 1;
        } else {
            on = (now % 2000u) < 60u;
        }
        gpio_set_level(LED_GPIO, on ? 1 : 0);
        vTaskDelay(pdMS_TO_TICKS(20));
    }
}

void led_init(void)
{
    gpio_config_t io = {
        .pin_bit_mask = 1ULL << LED_GPIO,
        .mode = GPIO_MODE_OUTPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    gpio_config(&io);
    gpio_set_level(LED_GPIO, 0);
    xTaskCreate(led_task, "led", 2048, NULL, 3, NULL);
}
