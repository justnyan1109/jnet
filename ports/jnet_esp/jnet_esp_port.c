#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_netif_ip_addr.h"
#include "esp_netif_sntp.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "sdkconfig.h"

#include "jnet_esp.h"
#include "jnet_esp_config.h"
#include "jnet_esp_led.h"

#define WIFI_CONNECTED_BIT BIT0

static const char *TAG = "jnet-esp";
static EventGroupHandle_t g_wifi_events;
static int g_netif_ready;
static int g_sntp_started;
static volatile int g_wifi_connected;

typedef struct stored_identity {
    uint16_t sig_alg;
    uint16_t pq_alg;
    uint8_t sig_pk_len;
    uint8_t sig_sk_len;
    uint8_t sig_pk[32];
    uint8_t sig_sk[96];
} stored_identity;

static void wifi_event(void *ctx, esp_event_base_t base, int32_t id,
                       void *data)
{
    (void)ctx;
    (void)data;
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        (void)esp_wifi_connect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        g_wifi_connected = 0;
        (void)esp_wifi_connect();
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        const ip_event_got_ip_t *event = (const ip_event_got_ip_t *)data;

        ESP_LOGI(TAG, "Wi-Fi connected, ip " IPSTR,
                 IP2STR(&event->ip_info.ip));
        g_wifi_connected = 1;
        jnet_esp_led_set(JNET_ESP_LED_WIFI_OK);
        xEventGroupSetBits(g_wifi_events, WIFI_CONNECTED_BIT);
        /* The companion relays interactive traffic; modem sleep adds
         * latency and caps throughput. */
        (void)esp_wifi_set_ps(WIFI_PS_NONE);
        /* Grants carry Unix timestamps; sync the clock once we are online. */
        (void)jnet_esp_sntp_start(jnet_esp_settings_get()->ntp_server);
    }
}

int jnet_esp_netif_start(void)
{
    esp_err_t err;

    if (g_netif_ready) {
        return 0;
    }
    err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES ||
        err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        (void)nvs_flash_erase();
        err = nvs_flash_init();
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "nvs init failed: %s", esp_err_to_name(err));
        return -1;
    }
    err = esp_netif_init();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        ESP_LOGE(TAG, "netif init failed: %s", esp_err_to_name(err));
        return -1;
    }
    err = esp_event_loop_create_default();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        ESP_LOGE(TAG, "event loop init failed: %s", esp_err_to_name(err));
        return -1;
    }
    g_netif_ready = 1;
    return 0;
}

int jnet_esp_sntp_start(const char *server)
{
    esp_sntp_config_t cfg;
    esp_err_t err;

    if (server == NULL || server[0] == 0) {
        return -1;
    }
    cfg = (esp_sntp_config_t)ESP_NETIF_SNTP_DEFAULT_CONFIG(server);
    if (g_sntp_started) {
        esp_netif_sntp_deinit();
        g_sntp_started = 0;
    }
    err = esp_netif_sntp_init(&cfg);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "SNTP init failed: %s", esp_err_to_name(err));
        return -1;
    }
    g_sntp_started = 1;
    ESP_LOGI(TAG, "SNTP started (%s)", server);
    return 0;
}

int jnet_esp_wifi_start(void)
{
    wifi_config_t wifi = {0};
    const jnet_esp_settings *cfg = jnet_esp_settings_get();
    esp_netif_t *netif;
    size_t ssid_len;
    size_t password_len;

    jnet_esp_led_set(JNET_ESP_LED_WIFI_CONNECTING);
    if (jnet_esp_netif_start() != 0) {
        jnet_esp_led_set(JNET_ESP_LED_ERROR);
        return 0;
    }
    if (cfg->ssid[0] == 0) {
        ESP_LOGW(TAG, "Wi-Fi SSID is empty");
        jnet_esp_led_set(JNET_ESP_LED_ERROR);
        return 0;
    }
    netif = esp_netif_create_default_wifi_sta();
    if (netif == NULL) {
        ESP_LOGE(TAG, "Wi-Fi netif create failed");
        jnet_esp_led_set(JNET_ESP_LED_ERROR);
        return 0;
    }
    g_wifi_events = xEventGroupCreate();
    {
        wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
        ESP_ERROR_CHECK(esp_wifi_init(&init));
    }
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                                               wifi_event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                                               wifi_event, NULL));
    ssid_len = strlen(cfg->ssid);
    if (ssid_len >= sizeof(wifi.sta.ssid)) {
        ssid_len = sizeof(wifi.sta.ssid) - 1;
    }
    memcpy(wifi.sta.ssid, cfg->ssid, ssid_len);
    password_len = strlen(cfg->password);
    if (password_len >= sizeof(wifi.sta.password)) {
        password_len = sizeof(wifi.sta.password) - 1;
    }
    memcpy(wifi.sta.password, cfg->password, password_len);
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi));
    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_LOGI(TAG, "Wi-Fi connecting to %s", cfg->ssid);
    {
        EventBits_t bits = xEventGroupWaitBits(
            g_wifi_events, WIFI_CONNECTED_BIT, pdFALSE, pdTRUE,
            pdMS_TO_TICKS(30000));

        if ((bits & WIFI_CONNECTED_BIT) == 0) {
            ESP_LOGE(TAG, "Wi-Fi connect timeout");
            jnet_esp_led_set(JNET_ESP_LED_ERROR);
            return 0;
        }
    }
    return 1;
}

int jnet_esp_wifi_connected(void)
{
    return g_wifi_connected;
}

jnet_status jnet_esp_identity_load(jnet_identity *identity)
{
    nvs_handle_t nvs;
    stored_identity stored;
    size_t len = sizeof(stored);
    esp_err_t err;

    if (identity == NULL) {
        return JNET_ERR_INVALID;
    }
    err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES ||
        err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        (void)nvs_flash_erase();
        err = nvs_flash_init();
    }
    if (err != ESP_OK) {
        return JNET_ERR_IO;
    }
    err = nvs_open("jnet", NVS_READWRITE, &nvs);
    if (err != ESP_OK) {
        return JNET_ERR_IO;
    }
    err = nvs_get_blob(nvs, "attach_id", &stored, &len);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        jnet_identity_config cfg = jnet_identity_config_classic();

        if (jnet_identity_generate(identity, &cfg) != JNET_OK) {
            nvs_close(nvs);
            return JNET_ERR_IO;
        }
        memset(&stored, 0, sizeof(stored));
        stored.sig_alg = (uint16_t)identity->sig_alg;
        stored.pq_alg = (uint16_t)identity->pq_sig_alg;
        stored.sig_pk_len = (uint8_t)identity->sig_pk_len;
        stored.sig_sk_len = (uint8_t)identity->sig_sk_len;
        memcpy(stored.sig_pk, identity->sig_pk, identity->sig_pk_len);
        memcpy(stored.sig_sk, identity->sig_sk, identity->sig_sk_len);
        (void)nvs_set_blob(nvs, "attach_id", &stored, sizeof(stored));
        (void)nvs_commit(nvs);
        nvs_close(nvs);
        return JNET_OK;
    }
    if (err != ESP_OK || len != sizeof(stored) ||
        stored.sig_pk_len > sizeof(identity->sig_pk) ||
        stored.sig_sk_len > sizeof(identity->sig_sk)) {
        nvs_close(nvs);
        return JNET_ERR_IO;
    }
    memset(identity, 0, sizeof(*identity));
    identity->sig_alg = (jnet_alg)stored.sig_alg;
    identity->pq_sig_alg = (jnet_alg)stored.pq_alg;
    identity->sig_pk_len = stored.sig_pk_len;
    identity->sig_sk_len = stored.sig_sk_len;
    memcpy(identity->sig_pk, stored.sig_pk, stored.sig_pk_len);
    memcpy(identity->sig_sk, stored.sig_sk, stored.sig_sk_len);
    nvs_close(nvs);
    return jnet_identity_recompute_id(identity);
}
