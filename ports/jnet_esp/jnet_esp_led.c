#include "jnet_esp_led.h"

#include <stdint.h>
#include <string.h>

#include "driver/rmt_tx.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"

#include "led_strip_encoder.h"

#define LED_RESOLUTION_HZ 10000000u
#define LED_TASK_MS       50u
#define LED_PULSE_MS      80u

static const char *TAG = "jnet-led";
static rmt_channel_handle_t g_chan;
static rmt_encoder_handle_t g_encoder;
static volatile jnet_esp_led_state g_state = JNET_ESP_LED_OFF;
static volatile int g_pulse_tx;
static volatile int64_t g_pulse_until_us;
static volatile int g_brightness = CONFIG_JNET_ESP_LED_BRIGHTNESS;
static uint8_t g_pixels[3];

static uint8_t led_scale(uint8_t value)
{
    return (uint8_t)(((unsigned)value * (unsigned)g_brightness) / 100u);
}

static void led_write(uint8_t r, uint8_t g, uint8_t b)
{
    rmt_transmit_config_t tx = {
        .loop_count = 0,
    };

    if (g_chan == NULL || g_encoder == NULL) {
        return;
    }
    /* WS2812B is GRB. Keep the whole strip at the configured brightness. */
    g_pixels[0] = led_scale(g);
    g_pixels[1] = led_scale(r);
    g_pixels[2] = led_scale(b);
    if (rmt_transmit(g_chan, g_encoder, g_pixels, sizeof(g_pixels), &tx) ==
        ESP_OK) {
        (void)rmt_tx_wait_all_done(g_chan, 100);
    }
}

static void led_task(void *arg)
{
    int64_t last_blink = 0;
    int on = 0;

    (void)arg;
    for (;;) {
        int64_t now = esp_timer_get_time();
        jnet_esp_led_state state = g_state;
        uint8_t r = 0;
        uint8_t g = 0;
        uint8_t b = 0;
        /* If the attach task ever stops beating (a deadlock in the stack,
         * a stuck socket call) reboot instead of becoming a brick until the
         * next USB flash. Grace period covers boot and the first connect. */
        if (now > 30000000LL) {
            extern volatile uint32_t g_jnet_attach_heartbeat_ms;
            uint32_t hb = g_jnet_attach_heartbeat_ms;

            if (hb != 0 && (uint32_t)(now / 1000) - hb > 60000u) {
                ESP_LOGE(TAG, "attach task stalled for >60s, restarting");
                esp_restart();
            }
        }

        if (now < g_pulse_until_us) {
            if (g_pulse_tx) {
                r = 0;
                g = 0;
                b = 255;
            } else {
                r = 0;
                g = 255;
                b = 0;
            }
        } else {
            switch (state) {
            case JNET_ESP_LED_WIFI_CONNECTING:
                if (now - last_blink >= 500000) {
                    on = !on;
                    last_blink = now;
                }
                r = 255;
                g = on ? 128 : 0;
                break;
            case JNET_ESP_LED_WIFI_OK:
                r = 0;
                g = 40;
                break;
            case JNET_ESP_LED_ATTACHED:
                r = 0;
                g = 40;
                b = 120;
                break;
            case JNET_ESP_LED_ERROR:
                r = 180;
                break;
            case JNET_ESP_LED_OFF:
            default:
                break;
            }
        }
        led_write(r, g, b);
        vTaskDelay(pdMS_TO_TICKS(LED_TASK_MS));
    }
}

void jnet_esp_led_init(void)
{
#if CONFIG_JNET_ESP_LED_ENABLED
    rmt_tx_channel_config_t chan = {
        .clk_src = RMT_CLK_SRC_DEFAULT,
        .gpio_num = CONFIG_JNET_ESP_LED_GPIO,
        .mem_block_symbols = 64,
        .resolution_hz = LED_RESOLUTION_HZ,
        .trans_queue_depth = 4,
    };
    led_strip_encoder_config_t enc = {
        .resolution = LED_RESOLUTION_HZ,
    };

    if (rmt_new_tx_channel(&chan, &g_chan) != ESP_OK ||
        rmt_new_led_strip_encoder(&enc, &g_encoder) != ESP_OK ||
        rmt_enable(g_chan) != ESP_OK) {
        ESP_LOGE(TAG, "RGB LED init failed");
        g_chan = NULL;
        g_encoder = NULL;
        return;
    }
    (void)xTaskCreate(led_task, "jnet_led", 3072, NULL, 2, NULL);
#endif
}

void jnet_esp_led_set(jnet_esp_led_state state)
{
    g_state = state;
}

void jnet_esp_led_pulse(int tx)
{
    g_pulse_tx = tx != 0;
    g_pulse_until_us = esp_timer_get_time() + LED_PULSE_MS * 1000;
}

void jnet_esp_led_set_brightness(int percent)
{
    if (percent < 1) {
        percent = 1;
    } else if (percent > 100) {
        percent = 100;
    }
    g_brightness = percent;
}
