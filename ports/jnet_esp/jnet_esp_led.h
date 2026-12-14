#ifndef JNET_ESP_LED_H
#define JNET_ESP_LED_H

#ifdef __cplusplus
extern "C" {
#endif

typedef enum jnet_esp_led_state {
    JNET_ESP_LED_OFF = 0,
    JNET_ESP_LED_WIFI_CONNECTING,
    JNET_ESP_LED_WIFI_OK,
    JNET_ESP_LED_ATTACHED,
    JNET_ESP_LED_ERROR
} jnet_esp_led_state;

void jnet_esp_led_init(void);
void jnet_esp_led_set(jnet_esp_led_state state);
void jnet_esp_led_pulse(int tx);

#ifdef __cplusplus
}
#endif

#endif /* JNET_ESP_LED_H */
