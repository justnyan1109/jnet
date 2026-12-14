#include <jnet/attach_socket.h>

#include <stdlib.h>
#include <string.h>

#define AS_BUF 1200u

struct jnet_attach_socket {
    jnet_attach_stream *attach;
    jnet_socket sock;
    int connecting;
    int connected;
    int sock_closed;
    int attach_closed;
    unsigned closed_ticks;
    uint8_t to_sock[AS_BUF];
    size_t to_sock_len;
    uint8_t to_attach[AS_BUF];
    size_t to_attach_len;
};

jnet_attach_socket_config jnet_attach_socket_config_default(void)
{
    jnet_attach_socket_config config;

    memset(&config, 0, sizeof(config));
    config.struct_size = (uint32_t)sizeof(config);
    config.socket = JNET_SOCKET_INVALID;
    return config;
}

static jnet_attach_socket *relay_alloc(jnet_attach_stream *attach)
{
    jnet_attach_socket *relay;

    if (attach == NULL) {
        return NULL;
    }
    relay = (jnet_attach_socket *)calloc(1, sizeof(*relay));
    if (relay == NULL) {
        return NULL;
    }
    relay->attach = attach;
    relay->sock = JNET_SOCKET_INVALID;
    return relay;
}

jnet_status jnet_attach_socket_adopt(const jnet_attach_socket_config *config,
                                     jnet_attach_socket **out)
{
    jnet_attach_socket *relay;

    if (config == NULL || out == NULL || config->attach == NULL ||
        config->socket == JNET_SOCKET_INVALID ||
        (config->struct_size != 0 &&
         config->struct_size != (uint32_t)sizeof(*config))) {
        return JNET_ERR_INVALID;
    }
    *out = NULL;
    relay = relay_alloc(config->attach);
    if (relay == NULL) {
        return JNET_ERR_NOMEM;
    }
    relay->sock = config->socket;
    relay->connected = 1;
    *out = relay;
    return JNET_OK;
}

jnet_status jnet_attach_socket_dial(jnet_attach_stream *attach,
                                    const char *host, uint16_t port,
                                    jnet_attach_socket **out)
{
    jnet_attach_socket *relay;
    jnet_status status;

    if (attach == NULL || host == NULL || host[0] == '\0' || port == 0 ||
        out == NULL) {
        return JNET_ERR_INVALID;
    }
    *out = NULL;
    relay = relay_alloc(attach);
    if (relay == NULL) {
        return JNET_ERR_NOMEM;
    }
    relay->sock = jnet_socket_create_tcp();
    if (relay->sock == JNET_SOCKET_INVALID) {
        free(relay);
        return JNET_ERR_IO;
    }
    if (jnet_socket_set_nonblock(relay->sock, 1) != JNET_OK) {
        jnet_socket_close(relay->sock);
        free(relay);
        return JNET_ERR_IO;
    }
    status = jnet_socket_connect_start(relay->sock, host, port);
    if (status == JNET_OK) {
        relay->connected = 1;
    } else if (status == JNET_ERR_AGAIN) {
        relay->connecting = 1;
    } else {
        jnet_socket_close(relay->sock);
        free(relay);
        return status;
    }
    *out = relay;
    return JNET_OK;
}

static void close_socket(jnet_attach_socket *relay)
{
    if (!relay->sock_closed) {
        if (relay->sock != JNET_SOCKET_INVALID) {
            jnet_socket_close(relay->sock);
            relay->sock = JNET_SOCKET_INVALID;
        }
        relay->sock_closed = 1;
    }
}

void jnet_attach_socket_tick(jnet_attach_socket *relay, jnet_time_ms now_ms)
{
    uint8_t buf[AS_BUF];
    size_t got;
    size_t sent;

    (void)now_ms;
    if (relay == NULL) {
        return;
    }
    if (relay->sock_closed) {
        ++relay->closed_ticks;
    }
    if (relay->connecting) {
        jnet_status status = jnet_socket_connect_finish(relay->sock);

        if (status == JNET_OK) {
            relay->connecting = 0;
            relay->connected = 1;
        } else if (status != JNET_ERR_AGAIN) {
            close_socket(relay);
            relay->attach_closed = 1;
            (void)jnet_attach_close(relay->attach);
            return;
        }
    }
    if (!relay->connected || relay->sock_closed) {
        return;
    }
    if (relay->to_sock_len != 0) {
        sent = 0;
        if (jnet_socket_write(relay->sock, relay->to_sock,
                              relay->to_sock_len, &sent) == JNET_OK &&
            sent != 0) {
            memmove(relay->to_sock, relay->to_sock + sent,
                    relay->to_sock_len - sent);
            relay->to_sock_len -= sent;
        }
    }
    if (relay->to_attach_len != 0) {
        sent = 0;
        if (jnet_attach_send(relay->attach, relay->to_attach,
                             relay->to_attach_len, &sent) == JNET_OK &&
            sent != 0) {
            memmove(relay->to_attach, relay->to_attach + sent,
                    relay->to_attach_len - sent);
            relay->to_attach_len -= sent;
        }
    }
    if (relay->to_sock_len == 0) {
        unsigned k;

        for (k = 0; k < 16u; ++k) {
            jnet_status status;

            got = 0;
            if (jnet_attach_recv(relay->attach, buf, sizeof(buf), &got) !=
                JNET_OK) {
                if (jnet_attach_stream_get_state(relay->attach) ==
                        JNET_ATTACH_CLOSED ||
                    jnet_attach_stream_get_state(relay->attach) ==
                        JNET_ATTACH_RESET) {
                    relay->attach_closed = 1;
                }
                break;
            }
            sent = 0;
            status = jnet_socket_write(relay->sock, buf, got, &sent);
            if (status != JNET_OK || sent < got) {
                if (status != JNET_OK) {
                    sent = 0;
                }
                memcpy(relay->to_sock, buf + sent, got - sent);
                relay->to_sock_len = got - sent;
                break;
            }
        }
    }
    if (relay->to_attach_len == 0) {
        unsigned k;

        for (k = 0; k < 16u; ++k) {
            got = 0;
            if (jnet_socket_read(relay->sock, buf, sizeof(buf), &got) !=
                JNET_OK) {
                break;
            }
            if (got == 0) {
                close_socket(relay);
                break;
            }
            sent = 0;
            if (jnet_attach_send(relay->attach, buf, got, &sent) != JNET_OK ||
                sent < got) {
                if (sent > got) {
                    sent = got;
                }
                memcpy(relay->to_attach, buf + sent, got - sent);
                relay->to_attach_len = got - sent;
                break;
            }
        }
    }
    if (jnet_attach_stream_get_state(relay->attach) == JNET_ATTACH_CLOSED ||
        jnet_attach_stream_get_state(relay->attach) == JNET_ATTACH_RESET) {
        relay->attach_closed = 1;
    }
    if (relay->attach_closed && relay->to_sock_len == 0) {
        close_socket(relay);
    }
    if (relay->sock_closed) {
        (void)jnet_attach_close(relay->attach);
    }
}

int jnet_attach_socket_done(const jnet_attach_socket *relay)
{
    if (relay == NULL) {
        return 1;
    }
    if (!relay->sock_closed) {
        return 0;
    }
    if (relay->attach_closed) {
        return relay->to_sock_len == 0 && relay->to_attach_len == 0;
    }
    /* The client is gone but the peer has not confirmed CLOSE (for example
     * it is still draining a full window). Do not hold the relay slot
     * forever; the stream was already closed locally. */
    return relay->closed_ticks >= 100u;
}

void jnet_attach_socket_destroy(jnet_attach_socket *relay)
{
    if (relay == NULL) {
        return;
    }
    close_socket(relay);
    jnet_attach_stream_free(relay->attach);
    free(relay);
}
