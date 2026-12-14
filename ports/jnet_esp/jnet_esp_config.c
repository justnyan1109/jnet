#include "jnet_esp_config.h"

#include <stdio.h>
#include <string.h>

#include "esp_log.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "sdkconfig.h"

#define CFG_NAMESPACE "jnet_cfg"

static const char *TAG = "jnet-esp-cfg";
static jnet_esp_settings g_settings;
static int g_loaded;

static void settings_defaults(jnet_esp_settings *s)
{
    memset(s, 0, sizeof(*s));
    snprintf(s->ssid, sizeof(s->ssid), "%s", CONFIG_JNET_ESP_WIFI_SSID);
    snprintf(s->password, sizeof(s->password), "%s",
             CONFIG_JNET_ESP_WIFI_PASSWORD);
    snprintf(s->peer_host, sizeof(s->peer_host), "%s",
             CONFIG_JNET_ESP_PEER_HOST);
    snprintf(s->ntp_server, sizeof(s->ntp_server), "%s",
             CONFIG_JNET_ESP_SNTP_SERVER);
    snprintf(s->socks_user, sizeof(s->socks_user), "%s",
             CONFIG_JNET_ESP_SOCKS_USER);
    snprintf(s->socks_password, sizeof(s->socks_password), "%s",
             CONFIG_JNET_ESP_SOCKS_PASSWORD);
    s->peer_port = CONFIG_JNET_ESP_PEER_PORT;
    s->socks_port = CONFIG_JNET_ESP_SOCKS_PORT;
    s->led_brightness = CONFIG_JNET_ESP_LED_BRIGHTNESS;
    s->allow_inbound = CONFIG_JNET_ESP_ALLOW_INBOUND ? 1 : 0;
    s->allow_tcp = CONFIG_JNET_ESP_ALLOW_TCP ? 1 : 0;
}

static void load_string(nvs_handle_t nvs, const char *key, char *dst,
                        size_t cap)
{
    char tmp[JNET_ESP_PASSWORD_MAX];
    size_t len = sizeof(tmp);

    if (cap > sizeof(tmp)) {
        return;
    }
    if (nvs_get_str(nvs, key, tmp, &len) == ESP_OK) {
        snprintf(dst, cap, "%s", tmp);
    }
}

static void settings_load(jnet_esp_settings *s)
{
    nvs_handle_t nvs;
    uint16_t port;
    uint8_t byte;

    settings_defaults(s);
    if (nvs_open(CFG_NAMESPACE, NVS_READONLY, &nvs) != ESP_OK) {
        return;
    }
    load_string(nvs, "ssid", s->ssid, sizeof(s->ssid));
    load_string(nvs, "pass", s->password, sizeof(s->password));
    load_string(nvs, "peer", s->peer_host, sizeof(s->peer_host));
    load_string(nvs, "ntp", s->ntp_server, sizeof(s->ntp_server));
    load_string(nvs, "suser", s->socks_user, sizeof(s->socks_user));
    load_string(nvs, "spass", s->socks_password, sizeof(s->socks_password));
    if (nvs_get_u16(nvs, "port", &port) == ESP_OK && port != 0) {
        s->peer_port = port;
    }
    if (nvs_get_u16(nvs, "socks", &port) == ESP_OK) {
        s->socks_port = port;
    }
    if (nvs_get_u8(nvs, "bright", &byte) == ESP_OK && byte >= 1 &&
        byte <= 100) {
        s->led_brightness = byte;
    }
    if (nvs_get_u8(nvs, "inbound", &byte) == ESP_OK) {
        s->allow_inbound = byte != 0;
    }
    if (nvs_get_u8(nvs, "tcp", &byte) == ESP_OK) {
        s->allow_tcp = byte != 0;
    }
    nvs_close(nvs);
}

const jnet_esp_settings *jnet_esp_settings_get(void)
{
    if (!g_loaded) {
        settings_load(&g_settings);
        g_loaded = 1;
    }
    return &g_settings;
}

int jnet_esp_settings_save(const jnet_esp_settings *settings)
{
    nvs_handle_t nvs;
    esp_err_t err;

    if (settings == NULL) {
        return -1;
    }
    err = nvs_open(CFG_NAMESPACE, NVS_READWRITE, &nvs);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "nvs open failed: %s", esp_err_to_name(err));
        return -1;
    }
    err = nvs_set_str(nvs, "ssid", settings->ssid);
    if (err == ESP_OK) {
        err = nvs_set_str(nvs, "pass", settings->password);
    }
    if (err == ESP_OK) {
        err = nvs_set_str(nvs, "peer", settings->peer_host);
    }
    if (err == ESP_OK) {
        err = nvs_set_str(nvs, "ntp", settings->ntp_server);
    }
    if (err == ESP_OK) {
        err = nvs_set_str(nvs, "suser", settings->socks_user);
    }
    if (err == ESP_OK) {
        err = nvs_set_str(nvs, "spass", settings->socks_password);
    }
    if (err == ESP_OK) {
        err = nvs_set_u16(nvs, "port", settings->peer_port);
    }
    if (err == ESP_OK) {
        err = nvs_set_u16(nvs, "socks", settings->socks_port);
    }
    if (err == ESP_OK) {
        err = nvs_set_u8(nvs, "bright", settings->led_brightness);
    }
    if (err == ESP_OK) {
        err = nvs_set_u8(nvs, "inbound", settings->allow_inbound);
    }
    if (err == ESP_OK) {
        err = nvs_set_u8(nvs, "tcp", settings->allow_tcp);
    }
    if (err == ESP_OK) {
        err = nvs_commit(nvs);
    }
    nvs_close(nvs);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "nvs save failed: %s", esp_err_to_name(err));
        return -1;
    }
    g_settings = *settings;
    g_loaded = 1;
    return 0;
}
