#include <jnet/jnet.h>

#include <string.h>
#include <time.h>

#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"

#include "jnet_esp.h"
#include "jnet_esp_config.h"
#include "jnet_esp_console.h"
#include "jnet_esp_grants.h"
#include "jnet_esp_led.h"
#include "jnet_esp_socks.h"

#define ESP_MAX_RELAYS 4

static const char *TAG = "jnet-esp-attach";

typedef struct esp_attach {
    jnet_reactor *reactor;
    jnet_io *io;
    jnet_identity identity;
    jnet_tcp_conn *conn;
    jnet_attach *attach;
    jnet_attach_socket *relays[ESP_MAX_RELAYS];
    uint32_t tx_frames;
    uint32_t rx_frames;
    uint32_t connects;
    uint32_t loops;
    jnet_time_ms last_loop_ms;
} esp_attach;

static esp_attach g_esp;
/* Monotonic ms timestamp of the last attach loop iteration; watched by the
 * LED task which reboots the board if the task stops beating. */
volatile uint32_t g_jnet_attach_heartbeat_ms;

static jnet_status attach_conn_open(esp_attach *st, jnet_socket sock);

static int attach_connect_step(esp_attach *st, jnet_socket *pending,
                               jnet_time_ms *deadline, jnet_time_ms now)
{
    const jnet_esp_settings *cfg = jnet_esp_settings_get();

    if (*pending == JNET_SOCKET_INVALID) {
        jnet_socket sock = jnet_socket_create_tcp();
        jnet_status status;

        if (sock == JNET_SOCKET_INVALID) {
            return -1;
        }
        if (jnet_socket_set_nonblock(sock, 1) != JNET_OK) {
            jnet_socket_close(sock);
            return -1;
        }
        status = jnet_socket_connect_start(sock, cfg->peer_host,
                                           cfg->peer_port);
        if (status == JNET_OK) {
            return attach_conn_open(st, sock) == JNET_OK ? 1 : -1;
        }
        if (status == JNET_ERR_AGAIN) {
            *pending = sock;
            *deadline = now + 5000;
            return 0;
        }
        jnet_socket_close(sock);
        return -1;
    }
    {
        jnet_status status = jnet_socket_connect_finish(*pending);

        if (status == JNET_OK) {
            jnet_socket sock = *pending;

            *pending = JNET_SOCKET_INVALID;
            return attach_conn_open(st, sock) == JNET_OK ? 1 : -1;
        }
        if (status == JNET_ERR_AGAIN && now < *deadline) {
            return 0;
        }
        jnet_socket_close(*pending);
        *pending = JNET_SOCKET_INVALID;
        return -1;
    }
}

static jnet_status attach_send(void *ctx, const uint8_t *data, size_t len)
{
    esp_attach *st = (esp_attach *)ctx;

    if (st->conn == NULL) {
        return JNET_ERR_AGAIN;
    }
    jnet_esp_led_pulse(1);
    if ((++st->tx_frames & 63u) == 0) {
        ESP_LOGI(TAG, "tx_frames=%lu rx_frames=%lu",
                 (unsigned long)st->tx_frames,
                 (unsigned long)st->rx_frames);
    }
    return jnet_tcp_conn_send(st->conn, data, len);
}

static int attach_open(void *ctx, jnet_attach_stream *stream, const char *host,
                       uint16_t port, const jnet_attach_grant *grant)
{
    esp_attach *st = (esp_attach *)ctx;
    const jnet_esp_settings *cfg = jnet_esp_settings_get();
    jnet_attach_socket *relay = NULL;
    size_t i;

    if (!cfg->allow_inbound || !cfg->allow_tcp) {
        ESP_LOGW(TAG, "inbound %s:%u rejected by config", host,
                 (unsigned)port);
        return 0;
    }
    /* Grants use Unix epoch milliseconds; refuse before SNTP has run so a
     * board with a 1970 clock cannot accept stale or confusing timestamps. */
    if (time(NULL) < 1700000000) {
        ESP_LOGW(TAG, "inbound %s:%u rejected: clock not synced", host,
                 (unsigned)port);
        return 0;
    }
    if (grant == NULL ||
        jnet_attach_grant_verify(grant,
                                 (jnet_time_ms)time(NULL) * 1000u,
                                 60000u) != JNET_OK) {
        ESP_LOGW(TAG, "inbound %s:%u rejected: missing/invalid grant", host,
                 (unsigned)port);
        return 0;
    }
    /* A valid signature alone proves nothing: the grant is self-signed.
     * Bind it to this exact target and require an allowlisted issuer. */
    if (strcmp(grant->target, host) != 0 || grant->port != port) {
        ESP_LOGW(TAG, "inbound %s:%u rejected: grant target mismatch", host,
                 (unsigned)port);
        return 0;
    }
    if (!jnet_esp_grants_allowed(grant->subject_pk)) {
        ESP_LOGW(TAG, "inbound %s:%u rejected: issuer not allowlisted", host,
                 (unsigned)port);
        return 0;
    }
    if (jnet_esp_grants_replay(grant->subject_pk, grant->nonce,
                               grant->timestamp_ms)) {
        ESP_LOGW(TAG, "inbound %s:%u rejected: replayed grant", host,
                 (unsigned)port);
        return 0;
    }
    if (jnet_attach_socket_dial(stream, host, port, &relay) != JNET_OK) {
        ESP_LOGW(TAG, "inbound %s:%u dial failed", host, (unsigned)port);
        return 0;
    }
    for (i = 0; i < ESP_MAX_RELAYS; ++i) {
        if (st->relays[i] == NULL) {
            st->relays[i] = relay;
            ESP_LOGI(TAG, "inbound %s:%u ok", host, (unsigned)port);
            return 1;
        }
    }
    jnet_attach_socket_destroy(relay);
    return 0;
}

static void attach_message(void *ctx, const jnet_node_id *peer,
                           const uint8_t *data, size_t len)
{
    esp_attach *st = (esp_attach *)ctx;

    (void)peer;
    jnet_esp_led_pulse(0);
    if ((++st->rx_frames & 63u) == 0) {
        ESP_LOGI(TAG, "rx_frames=%lu tx_frames=%lu",
                 (unsigned long)st->rx_frames,
                 (unsigned long)st->tx_frames);
    }
    if (st->attach != NULL) {
        jnet_attach_input(st->attach, data, len);
    }
}

static void attach_state(void *ctx, const jnet_node_id *peer, int established)
{
    esp_attach *st = (esp_attach *)ctx;
    jnet_attach_config cfg;

    (void)peer;
    if (!established || st->attach != NULL) {
        return;
    }
    cfg = jnet_attach_config_default();
    cfg.send = attach_send;
    cfg.ctx = st;
    cfg.on_open = attach_open;
    cfg.initiator = 1;
    cfg.require_grant = 1;
    if (jnet_attach_create(&cfg, &st->attach) != JNET_OK) {
        ESP_LOGE(TAG, "attach create failed");
        return;
    }
    jnet_esp_led_set(JNET_ESP_LED_ATTACHED);
    ESP_LOGI(TAG, "attachment established");
}

static void attach_close(void *ctx, const jnet_node_id *peer, int error)
{
    esp_attach *st = (esp_attach *)ctx;
    size_t i;

    (void)peer;
    (void)error;
    for (i = 0; i < ESP_MAX_RELAYS; ++i) {
        jnet_attach_socket_destroy(st->relays[i]);
        st->relays[i] = NULL;
    }
    jnet_esp_socks_link_down();
    jnet_attach_destroy(st->attach);
    st->attach = NULL;
    st->conn = NULL;
    jnet_esp_led_set(error ? JNET_ESP_LED_ERROR : JNET_ESP_LED_WIFI_OK);
    ESP_LOGW(TAG, "attachment closed (error=%d)", error);
}

static jnet_status attach_conn_open(esp_attach *st, jnet_socket sock)
{
    jnet_tcp_conn_config ccfg;
    jnet_tcp_conn *conn = NULL;
    const jnet_esp_settings *cfg = jnet_esp_settings_get();

    if (jnet_socket_set_nonblock(sock, 1) != JNET_OK) {
        jnet_socket_close(sock);
        return JNET_ERR_IO;
    }
    (void)jnet_socket_set_nodelay(sock, 1);
    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.reactor = st->reactor;
    ccfg.io = NULL;
    ccfg.use_readiness = 1;
    ccfg.identity = &st->identity;
    ccfg.initiator = 1;
    ccfg.kem_alg = JNET_ALG_KEM_X25519;
    ccfg.on_message = attach_message;
    ccfg.on_state = attach_state;
    ccfg.on_close = attach_close;
    ccfg.ctx = st;
    if (jnet_tcp_conn_create(&ccfg, sock, &conn) != JNET_OK) {
        jnet_socket_close(sock);
        return JNET_ERR_IO;
    }
    st->conn = conn;
    st->connects++;
    ESP_LOGI(TAG, "connecting to %s:%u", cfg->peer_host,
             (unsigned)cfg->peer_port);
    return JNET_OK;
}

static void attach_task(void *arg)
{
    esp_attach *st = (esp_attach *)arg;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    const jnet_esp_settings *cfg;
    jnet_time_ms now;
    size_t i;

    jnet_esp_led_init();
    if (jnet_esp_netif_start() != 0) {
        ESP_LOGE(TAG, "netif init failed");
        jnet_esp_led_set(JNET_ESP_LED_ERROR);
    }
    jnet_esp_console_start();
    cfg = jnet_esp_settings_get();
    jnet_esp_led_set_brightness(cfg->led_brightness);
    if (jnet_esp_wifi_start() == 0) {
        ESP_LOGW(TAG, "starting without Wi-Fi, will keep retrying");
    }
    jnet_esp_socks_start(cfg->socks_port);
    if (jnet_net_init() != JNET_OK || jnet_crypto_init() != JNET_OK ||
        jnet_esp_identity_load(&st->identity) != JNET_OK) {
        ESP_LOGE(TAG, "init/identity failed");
        jnet_esp_led_set(JNET_ESP_LED_ERROR);
        vTaskDelete(NULL);
        return;
    }
    if (jnet_reactor_create(&rcfg, &st->reactor) != JNET_OK ||
        jnet_io_create("poll", &st->io) != JNET_OK) {
        ESP_LOGE(TAG, "reactor/io failed");
        jnet_esp_led_set(JNET_ESP_LED_ERROR);
        vTaskDelete(NULL);
        return;
    }
    if (cfg->peer_host[0] == 0) {
        ESP_LOGE(TAG, "peer host is empty");
        jnet_esp_led_set(JNET_ESP_LED_ERROR);
        vTaskDelete(NULL);
        return;
    }
    {
        jnet_socket pending = JNET_SOCKET_INVALID;
        jnet_time_ms connect_deadline = 0;
        jnet_time_ms retry_at = 0;
        jnet_time_ms next_keepalive = 0;

        for (;;) {
            int step;

            now = (jnet_time_ms)(esp_timer_get_time() / 1000);
            g_jnet_attach_heartbeat_ms = (uint32_t)now;
            st->loops++;
            st->last_loop_ms = now;

            if (st->conn == NULL && now >= retry_at) {
                step = attach_connect_step(st, &pending, &connect_deadline,
                                           now);
                if (step < 0) {
                    retry_at = now + 2000;
                    ESP_LOGW(TAG, "peer %s:%u unreachable, retrying",
                             cfg->peer_host, (unsigned)cfg->peer_port);
                    jnet_esp_led_set(jnet_esp_wifi_connected()
                                         ? JNET_ESP_LED_WIFI_CONNECTING
                                         : JNET_ESP_LED_ERROR);
                } else if (step > 0) {
                    retry_at = 0;
                    next_keepalive = now + 30000;
                }
            }
            (void)jnet_reactor_run_once(st->reactor, 2);
            now = (jnet_time_ms)(esp_timer_get_time() / 1000);
            if (st->attach != NULL) {
                jnet_attach_tick(st->attach, now);
            }
            for (i = 0; i < ESP_MAX_RELAYS; ++i) {
                if (st->relays[i] == NULL) {
                    continue;
                }
                jnet_attach_socket_tick(st->relays[i], now);
                if (jnet_attach_socket_done(st->relays[i])) {
                    jnet_attach_socket_destroy(st->relays[i]);
                    st->relays[i] = NULL;
                }
            }
            jnet_esp_socks_tick(st->attach, now);
            if (st->conn != NULL && now >= next_keepalive) {
                (void)jnet_tcp_conn_keepalive(st->conn);
                next_keepalive = now + 30000;
            }
            vTaskDelay(pdMS_TO_TICKS(1));
        }
    }
}

void jnet_esp_attach_stats(jnet_esp_stats *out)
{
    jnet_time_ms age = 0;

    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (g_esp.last_loop_ms != 0) {
        jnet_time_ms now = (jnet_time_ms)(esp_timer_get_time() / 1000);
        age = now > g_esp.last_loop_ms ? (jnet_time_ms)(now - g_esp.last_loop_ms)
                                       : 0;
    }
    out->tx_frames = g_esp.tx_frames;
    out->rx_frames = g_esp.rx_frames;
    out->connects = g_esp.connects;
    out->loops = g_esp.loops;
    out->last_loop_age_ms = (uint32_t)age;
    out->attached = g_esp.attach != NULL ? 1u : 0u;
}

void jnet_esp_attach_start(void)
{
    memset(&g_esp, 0, sizeof(g_esp));
    (void)xTaskCreate(attach_task, "jnet_attach", 65536, &g_esp, 5, NULL);
}
