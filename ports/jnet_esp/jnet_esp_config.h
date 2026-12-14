#ifndef JNET_ESP_CONFIG_H
#define JNET_ESP_CONFIG_H

#include <stdint.h>

#define JNET_ESP_SSID_MAX     33
#define JNET_ESP_PASSWORD_MAX 65
#define JNET_ESP_HOST_MAX     64
#define JNET_ESP_SOCKS_AUTH_MAX 64

/* Runtime settings. The compile-time Kconfig values are the defaults; the
 * console writes an override into NVS, so a board can be re-pointed without
 * rebuilding the firmware. */
typedef struct jnet_esp_settings {
    char ssid[JNET_ESP_SSID_MAX];
    char password[JNET_ESP_PASSWORD_MAX];
    char peer_host[JNET_ESP_HOST_MAX];
    char ntp_server[JNET_ESP_HOST_MAX];
    char socks_user[JNET_ESP_SOCKS_AUTH_MAX];
    char socks_password[JNET_ESP_SOCKS_AUTH_MAX];
    uint16_t peer_port;
    uint16_t socks_port;
    uint8_t led_brightness;
    uint8_t allow_inbound;
    uint8_t allow_tcp;
} jnet_esp_settings;

/* Loads once from NVS (falling back to Kconfig) and returns the cache. */
const jnet_esp_settings *jnet_esp_settings_get(void);

/* Persists the settings and refreshes the cache. Returns 0 on success. */
int jnet_esp_settings_save(const jnet_esp_settings *settings);

#endif /* JNET_ESP_CONFIG_H */
