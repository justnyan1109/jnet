#include "jnet_esp_socks.h"

#include <stdio.h>
#include <string.h>

#include <jnet/attach.h>
#include <jnet/attach_socket.h>
#include <jnet/net.h>
#include <jnet/status.h>

#include "esp_log.h"

#include "jnet_esp_config.h"

#define SOCKS_CLIENTS 4
#define SOCKS_RELAYS  4
#define SOCKS_BUF     520
#define SOCKS_TIMEOUT_MS 10000u

#define SOCKS_STAGE_GREETING   0
#define SOCKS_STAGE_AUTH       1
#define SOCKS_STAGE_REQUEST    2
#define SOCKS_STAGE_CONNECTING 3
#define SOCKS_STAGE_REPLY      4

/* What to do once the current reply is fully written. */
#define SOCKS_NEXT_REQUEST 0
#define SOCKS_NEXT_AUTH    1
#define SOCKS_NEXT_ADOPT   2

typedef struct socks_client {
    jnet_socket sock;
    int stage;
    uint8_t buf[SOCKS_BUF];
    size_t len;
    uint8_t reply[10];
    size_t reply_len;
    size_t reply_off;
    int reply_close;
    int reply_next;
    jnet_attach_stream *stream;
    jnet_time_ms deadline;
} socks_client;

static const char *TAG = "jnet-socks";
static jnet_socket g_listener = JNET_SOCKET_INVALID;
static socks_client g_clients[SOCKS_CLIENTS];
static jnet_attach_socket *g_relays[SOCKS_RELAYS];
static int g_initialized;

static void ensure_init(void)
{
    size_t i;

    if (g_initialized) {
        return;
    }
    for (i = 0; i < SOCKS_CLIENTS; ++i) {
        g_clients[i].sock = JNET_SOCKET_INVALID;
    }
    g_initialized = 1;
}

static void client_reset(socks_client *c)
{
    if (c->sock != JNET_SOCKET_INVALID) {
        jnet_socket_close(c->sock);
    }
    if (c->stream != NULL) {
        /* Tell the peer the stream is gone so it reaps its relay too. */
        (void)jnet_attach_close(c->stream);
        jnet_attach_stream_free(c->stream);
    }
    memset(c, 0, sizeof(*c));
    c->sock = JNET_SOCKET_INVALID;
}

static void client_fail(socks_client *c, uint8_t code)
{
    c->reply[0] = 5;
    c->reply[1] = code;
    c->reply[2] = 0;
    c->reply[3] = 1;
    memset(c->reply + 4, 0, 6);
    c->reply_len = 10;
    c->reply_off = 0;
    c->reply_close = 1;
    c->reply_next = SOCKS_NEXT_REQUEST;
    c->stage = SOCKS_STAGE_REPLY;
    c->deadline = 0;
}

static int relay_slot(void)
{
    size_t i;

    for (i = 0; i < SOCKS_RELAYS; ++i) {
        if (g_relays[i] == NULL) {
            return (int)i;
        }
    }
    return -1;
}

static void adopt_client(socks_client *c)
{
    jnet_attach_socket_config cfg = jnet_attach_socket_config_default();
    jnet_attach_socket *relay = NULL;
    int slot = relay_slot();

    if (slot < 0 || c->stream == NULL) {
        client_fail(c, 1);
        return;
    }
    cfg.attach = c->stream;
    cfg.socket = c->sock;
    if (jnet_attach_socket_adopt(&cfg, &relay) != JNET_OK) {
        client_fail(c, 1);
        return;
    }
    c->stream = NULL;
    c->sock = JNET_SOCKET_INVALID;
    g_relays[slot] = relay;
    memset(c, 0, sizeof(*c));
    c->sock = JNET_SOCKET_INVALID;
}

static void process_greeting(socks_client *c)
{
    size_t methods;
    const jnet_esp_settings *cfg = jnet_esp_settings_get();
    int need_auth = cfg->socks_user[0] != 0;
    uint8_t method = need_auth ? 0x02 : 0x00;

    if (c->len < 2) {
        return;
    }
    if (c->buf[0] != 5) {
        client_fail(c, 1);
        return;
    }
    methods = c->buf[1];
    if (c->len < 2 + methods) {
        return;
    }
    if (methods == 0 || memchr(c->buf + 2, method, methods) == NULL) {
        c->buf[0] = 5;
        c->buf[1] = 0xFF;
        memcpy(c->reply, c->buf, 2);
        c->reply_len = 2;
        c->reply_off = 0;
        c->reply_close = 1;
        c->reply_next = SOCKS_NEXT_REQUEST;
        c->stage = SOCKS_STAGE_REPLY;
        return;
    }
    c->reply[0] = 5;
    c->reply[1] = method;
    c->reply_len = 2;
    c->reply_off = 0;
    c->reply_close = 0;
    c->reply_next = need_auth ? SOCKS_NEXT_AUTH : SOCKS_NEXT_REQUEST;
    c->stage = SOCKS_STAGE_REPLY;
    /* The next message may already sit after the greeting. */
    c->len -= 2 + methods;
    memmove(c->buf, c->buf + 2 + methods, c->len);
}

/* RFC 1929 username/password sub-negotiation. */
static void process_auth(socks_client *c)
{
    const jnet_esp_settings *cfg = jnet_esp_settings_get();
    size_t ulen;
    size_t plen;
    const uint8_t *user;
    const uint8_t *pass;
    size_t i;
    uint8_t diff = 0;

    if (c->len < 2) {
        return;
    }
    if (c->buf[0] != 1) {
        c->reply[0] = 1;
        c->reply[1] = 1;
        c->reply_len = 2;
        c->reply_off = 0;
        c->reply_close = 1;
        c->reply_next = SOCKS_NEXT_REQUEST;
        c->stage = SOCKS_STAGE_REPLY;
        return;
    }
    ulen = c->buf[1];
    if (c->len < 2 + ulen + 1u) {
        return;
    }
    plen = c->buf[2 + ulen];
    if (c->len < 2 + ulen + 1u + plen) {
        return;
    }
    user = c->buf + 2;
    pass = c->buf + 2 + ulen + 1u;
    diff = (uint8_t)(ulen ^ strlen(cfg->socks_user));
    diff |= (uint8_t)(plen ^ strlen(cfg->socks_password));
    for (i = 0; i < ulen; ++i) {
        uint8_t expected = i < strlen(cfg->socks_user)
                               ? (uint8_t)cfg->socks_user[i]
                               : 0;
        diff |= (uint8_t)(user[i] ^ expected);
    }
    for (i = 0; i < plen; ++i) {
        uint8_t expected = i < strlen(cfg->socks_password)
                               ? (uint8_t)cfg->socks_password[i]
                               : 0;
        diff |= (uint8_t)(pass[i] ^ expected);
    }
    c->reply[0] = 1;
    c->reply[1] = diff == 0 ? 0 : 1;
    c->reply_len = 2;
    c->reply_off = 0;
    c->reply_close = diff != 0;
    c->reply_next = SOCKS_NEXT_REQUEST;
    c->stage = SOCKS_STAGE_REPLY;
    if (diff == 0) {
        c->len -= 2 + ulen + 1u + plen;
        memmove(c->buf, c->buf + 2 + ulen + 1u + plen, c->len);
    }
}

static void process_request(socks_client *c, jnet_attach *attach,
                            jnet_time_ms now_ms)
{
    char host[JNET_ATTACH_TARGET_MAX + 1];
    uint16_t port;
    jnet_attach_stream *stream = NULL;
    jnet_status status;

    if (c->len < 4) {
        return;
    }
    if (c->buf[0] != 5) {
        client_fail(c, 1);
        return;
    }
    if (c->buf[1] != 1) {
        client_fail(c, 7);
        return;
    }
    if (c->buf[3] == 1) {
        if (c->len < 10) {
            return;
        }
        snprintf(host, sizeof(host), "%u.%u.%u.%u", c->buf[4], c->buf[5],
                 c->buf[6], c->buf[7]);
        port = (uint16_t)((c->buf[8] << 8) | c->buf[9]);
    } else if (c->buf[3] == 3) {
        size_t name_len;

        if (c->len < 5) {
            return;
        }
        name_len = c->buf[4];
        if (name_len == 0 || name_len > JNET_ATTACH_TARGET_MAX) {
            client_fail(c, 8);
            return;
        }
        if (c->len < 5 + name_len + 2u) {
            return;
        }
        memcpy(host, c->buf + 5, name_len);
        host[name_len] = '\0';
        port = (uint16_t)((c->buf[5 + name_len] << 8) |
                          c->buf[6 + name_len]);
    } else {
        /* IPv6 is not supported by the jnet socket layer. */
        client_fail(c, 8);
        return;
    }
    if (port == 0) {
        client_fail(c, 1);
        return;
    }
    if (attach == NULL) {
        client_fail(c, 3);
        return;
    }
    status = jnet_attach_open(attach, host, port, NULL, &stream);
    if (status != JNET_OK) {
        ESP_LOGW(TAG, "open %s:%u failed: %d", host, (unsigned)port,
                 (int)status);
        client_fail(c, 1);
        return;
    }
    c->stream = stream;
    c->len = 0;
    c->stage = SOCKS_STAGE_CONNECTING;
    c->deadline = now_ms + SOCKS_TIMEOUT_MS;
    ESP_LOGI(TAG, "opening %s:%u", host, (unsigned)port);
}

static void pump_reply(socks_client *c, jnet_attach *attach,
                       jnet_time_ms now_ms)
{
    size_t written = 0;
    jnet_status status;

    if (c->reply_off >= c->reply_len) {
        if (c->reply_close) {
            client_reset(c);
        } else if (c->reply_next == SOCKS_NEXT_ADOPT) {
            adopt_client(c);
        } else if (c->reply_next == SOCKS_NEXT_AUTH) {
            c->stage = SOCKS_STAGE_AUTH;
            if (c->len >= 2) {
                process_auth(c);
            }
        } else {
            c->stage = SOCKS_STAGE_REQUEST;
            /* The CONNECT request may have arrived with the greeting. */
            if (c->len >= 4) {
                process_request(c, attach, now_ms);
            }
        }
        return;
    }
    status = jnet_socket_write(c->sock, c->reply + c->reply_off,
                               c->reply_len - c->reply_off, &written);
    if (status == JNET_ERR_AGAIN) {
        return;
    }
    if (status != JNET_OK || written == 0) {
        client_reset(c);
        return;
    }
    c->reply_off += written;
}

static void tick_client(socks_client *c, jnet_attach *attach,
                        jnet_time_ms now_ms)
{
    size_t got = 0;
    jnet_status status;

    if (c->sock == JNET_SOCKET_INVALID) {
        return;
    }
    if (c->stage == SOCKS_STAGE_REPLY) {
        pump_reply(c, attach, now_ms);
        return;
    }
    if (c->stage == SOCKS_STAGE_CONNECTING) {
        jnet_attach_stream_state state =
            jnet_attach_stream_get_state(c->stream);

        if (state == JNET_ATTACH_OPEN) {
            if (relay_slot() < 0) {
                /* No relay capacity: fail before the success reply so the
                 * client never sees a success followed by an error. */
                client_fail(c, 1);
                return;
            }
            c->reply[0] = 5;
            c->reply[1] = 0;
            c->reply[2] = 0;
            c->reply[3] = 1;
            memset(c->reply + 4, 0, 6);
            c->reply_len = 10;
            c->reply_off = 0;
            c->reply_close = 0;
            c->reply_next = SOCKS_NEXT_ADOPT;
            c->stage = SOCKS_STAGE_REPLY;
            return;
        }
        if (state == JNET_ATTACH_CLOSED || state == JNET_ATTACH_RESET ||
            (c->deadline != 0 && now_ms >= c->deadline)) {
            client_fail(c, 5);
            return;
        }
        return;
    }
    if (c->len >= sizeof(c->buf)) {
        client_fail(c, 1);
        return;
    }
    status = jnet_socket_read(c->sock, c->buf + c->len,
                              sizeof(c->buf) - c->len, &got);
    if (status == JNET_ERR_AGAIN) {
        return;
    }
    if (status != JNET_OK || got == 0) {
        client_reset(c);
        return;
    }
    c->len += got;
    if (c->stage == SOCKS_STAGE_GREETING) {
        process_greeting(c);
    } else if (c->stage == SOCKS_STAGE_AUTH) {
        process_auth(c);
    } else {
        process_request(c, attach, now_ms);
    }
}

void jnet_esp_socks_start(uint16_t port)
{
    uint16_t bound = 0;
    jnet_status status;

    ensure_init();
    jnet_esp_socks_stop();
    if (port == 0) {
        return;
    }
    g_listener = jnet_socket_create_tcp();
    if (g_listener == JNET_SOCKET_INVALID) {
        ESP_LOGE(TAG, "socket create failed");
        return;
    }
    status = jnet_socket_bind_any(g_listener, port, &bound);
    if (status != JNET_OK || jnet_socket_listen(g_listener, 4) != JNET_OK ||
        jnet_socket_set_nonblock(g_listener, 1) != JNET_OK) {
        ESP_LOGE(TAG, "listen on %u failed", (unsigned)port);
        jnet_socket_close(g_listener);
        g_listener = JNET_SOCKET_INVALID;
        return;
    }
    ESP_LOGI(TAG, "SOCKS5 listening on %u", (unsigned)bound);
}

int jnet_esp_socks_active(void)
{
    return g_listener != JNET_SOCKET_INVALID;
}

size_t jnet_esp_socks_relays(void)
{
    size_t i;
    size_t n = 0;

    for (i = 0; i < SOCKS_RELAYS; ++i) {
        if (g_relays[i] != NULL) {
            ++n;
        }
    }
    return n;
}

size_t jnet_esp_socks_clients(void)
{
    size_t i;
    size_t n = 0;

    for (i = 0; i < SOCKS_CLIENTS; ++i) {
        if (g_clients[i].sock != JNET_SOCKET_INVALID) {
            ++n;
        }
    }
    return n;
}

void jnet_esp_socks_stop(void)
{
    size_t i;

    ensure_init();
    if (g_listener != JNET_SOCKET_INVALID) {
        jnet_socket_close(g_listener);
        g_listener = JNET_SOCKET_INVALID;
    }
    for (i = 0; i < SOCKS_CLIENTS; ++i) {
        if (g_clients[i].sock != JNET_SOCKET_INVALID) {
            client_reset(&g_clients[i]);
        }
    }
    for (i = 0; i < SOCKS_RELAYS; ++i) {
        if (g_relays[i] != NULL) {
            jnet_attach_socket_destroy(g_relays[i]);
            g_relays[i] = NULL;
        }
    }
}

void jnet_esp_socks_link_down(void)
{
    size_t i;

    ensure_init();
    for (i = 0; i < SOCKS_CLIENTS; ++i) {
        if (g_clients[i].sock != JNET_SOCKET_INVALID) {
            if (g_clients[i].stream != NULL) {
                jnet_attach_stream_free(g_clients[i].stream);
                g_clients[i].stream = NULL;
            }
            if (g_clients[i].stage == SOCKS_STAGE_CONNECTING) {
                client_fail(&g_clients[i], 3);
            } else {
                client_reset(&g_clients[i]);
            }
        }
    }
    for (i = 0; i < SOCKS_RELAYS; ++i) {
        if (g_relays[i] != NULL) {
            jnet_attach_socket_destroy(g_relays[i]);
            g_relays[i] = NULL;
        }
    }
}

void jnet_esp_socks_tick(jnet_attach *attach, jnet_time_ms now_ms)
{
    size_t i;

    ensure_init();
    if (g_listener != JNET_SOCKET_INVALID) {
        /* One accept per tick: a blocking listener must not stall the
         * attach task before the accepted client is serviced. */
        jnet_socket fd = JNET_SOCKET_INVALID;

        if (jnet_socket_accept(g_listener, &fd) == JNET_OK &&
            fd != JNET_SOCKET_INVALID) {
            if (jnet_socket_set_nonblock(fd, 1) != JNET_OK) {
                ESP_LOGW(TAG, "client nonblock failed");
            }
            (void)jnet_socket_set_nodelay(fd, 1);
            for (i = 0; i < SOCKS_CLIENTS; ++i) {
                if (g_clients[i].sock == JNET_SOCKET_INVALID) {
                    g_clients[i].sock = fd;
                    g_clients[i].stage = SOCKS_STAGE_GREETING;
                    g_clients[i].len = 0;
                    g_clients[i].deadline = now_ms + SOCKS_TIMEOUT_MS;
                    fd = JNET_SOCKET_INVALID;
                    ESP_LOGI(TAG, "client connected");
                    break;
                }
            }
            if (fd != JNET_SOCKET_INVALID) {
                jnet_socket_close(fd);
            }
        }
    }
    for (i = 0; i < SOCKS_CLIENTS; ++i) {
        socks_client *c = &g_clients[i];

        if (c->sock == JNET_SOCKET_INVALID) {
            continue;
        }
        tick_client(c, attach, now_ms);
    }
    for (i = 0; i < SOCKS_RELAYS; ++i) {
        if (g_relays[i] == NULL) {
            continue;
        }
        jnet_attach_socket_tick(g_relays[i], now_ms);
        if (jnet_attach_socket_done(g_relays[i])) {
            ESP_LOGI(TAG, "relay %u done", (unsigned)i);
            jnet_attach_socket_destroy(g_relays[i]);
            g_relays[i] = NULL;
        }
    }
}
