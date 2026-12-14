#include <jnet/attach_bridge.h>

#include <stdlib.h>
#include <string.h>

struct jnet_attach_bridge {
    jnet_attach_stream *attach;
    jnet_node_stream *stream;
    uint8_t header[JNET_ATTACH_BRIDGE_HEADER_MAX];
    size_t header_len;
    size_t header_off;
    uint8_t to_stream[JNET_ATTACH_BRIDGE_BUF];
    size_t to_stream_len;
    uint8_t to_attach[JNET_ATTACH_BRIDGE_BUF];
    size_t to_attach_len;
    int attach_eof;
    int stream_eof;
    int stream_closed;
    int attach_closed;
};

jnet_attach_bridge_config jnet_attach_bridge_config_default(void)
{
    jnet_attach_bridge_config config;

    memset(&config, 0, sizeof(config));
    config.struct_size = (uint32_t)sizeof(config);
    return config;
}

jnet_status jnet_attach_bridge_create(
    const jnet_attach_bridge_config *config, jnet_attach_bridge **out)
{
    jnet_attach_bridge *bridge;

    if (config == NULL || out == NULL || config->attach == NULL ||
        config->stream == NULL ||
        config->header_len > JNET_ATTACH_BRIDGE_HEADER_MAX ||
        (config->struct_size != 0 &&
         config->struct_size != (uint32_t)sizeof(*config))) {
        return JNET_ERR_INVALID;
    }
    *out = NULL;
    bridge = (jnet_attach_bridge *)calloc(1, sizeof(*bridge));
    if (bridge == NULL) {
        return JNET_ERR_NOMEM;
    }
    bridge->attach = config->attach;
    bridge->stream = config->stream;
    bridge->header_len = config->header_len;
    if (config->header_len != 0) {
        memcpy(bridge->header, config->header, config->header_len);
    }
    *out = bridge;
    return JNET_OK;
}

static int stream_open(const jnet_attach_bridge *bridge)
{
    return jnet_node_stream_get_state(bridge->stream) ==
           JNET_NODE_STREAM_OPEN;
}

static void close_both(jnet_attach_bridge *bridge)
{
    if (!bridge->stream_closed) {
        (void)jnet_node_stream_close(bridge->stream);
        bridge->stream_closed = 1;
    }
    if (!bridge->attach_closed) {
        (void)jnet_attach_close(bridge->attach);
        bridge->attach_closed = 1;
    }
}

void jnet_attach_bridge_tick(jnet_attach_bridge *bridge, jnet_time_ms now_ms)
{
    uint8_t buf[JNET_ATTACH_BRIDGE_BUF];
    size_t got;
    size_t sent;

    (void)now_ms;
    if (bridge == NULL) {
        return;
    }
    if (stream_open(bridge) && bridge->header_off < bridge->header_len) {
        sent = 0;
        if (jnet_node_stream_send(bridge->stream,
                                  bridge->header + bridge->header_off,
                                  bridge->header_len - bridge->header_off,
                                  &sent) == JNET_OK) {
            bridge->header_off += sent;
        }
    }

    if (bridge->to_stream_len != 0 && stream_open(bridge)) {
        sent = 0;
        if (jnet_node_stream_send(bridge->stream, bridge->to_stream,
                                  bridge->to_stream_len, &sent) == JNET_OK &&
            sent != 0) {
            memmove(bridge->to_stream, bridge->to_stream + sent,
                    bridge->to_stream_len - sent);
            bridge->to_stream_len -= sent;
        }
    }

    if (bridge->to_attach_len != 0) {
        sent = 0;
        if (jnet_attach_send(bridge->attach, bridge->to_attach,
                             bridge->to_attach_len, &sent) == JNET_OK &&
            sent != 0) {
            memmove(bridge->to_attach, bridge->to_attach + sent,
                    bridge->to_attach_len - sent);
            bridge->to_attach_len -= sent;
        }
    }

    if (!bridge->attach_eof && bridge->to_stream_len == 0 &&
        stream_open(bridge)) {
        got = 0;
        if (jnet_attach_recv(bridge->attach, buf, sizeof(buf), &got) ==
            JNET_OK) {
            jnet_status status;

            sent = 0;
            status = jnet_node_stream_send(bridge->stream, buf, got, &sent);
            if (status != JNET_OK || sent < got) {
                if (status != JNET_OK) {
                    sent = 0;
                }
                memcpy(bridge->to_stream, buf + sent, got - sent);
                bridge->to_stream_len = got - sent;
            }
        } else if (jnet_attach_stream_get_state(bridge->attach) ==
                       JNET_ATTACH_CLOSED ||
                   jnet_attach_stream_get_state(bridge->attach) ==
                       JNET_ATTACH_RESET) {
            bridge->attach_eof = 1;
        }
    }

    if (!bridge->stream_eof && bridge->to_attach_len == 0) {
        got = 0;
        if (jnet_node_stream_recv(bridge->stream, buf, sizeof(buf), &got) ==
            JNET_OK) {
            jnet_status status;

            sent = 0;
            status = jnet_attach_send(bridge->attach, buf, got, &sent);
            if (status != JNET_OK || sent < got) {
                if (status != JNET_OK) {
                    sent = 0;
                }
                memcpy(bridge->to_attach, buf + sent, got - sent);
                bridge->to_attach_len = got - sent;
            }
        } else if (jnet_node_stream_get_state(bridge->stream) ==
                       JNET_NODE_STREAM_CLOSED ||
                   jnet_node_stream_get_state(bridge->stream) ==
                       JNET_NODE_STREAM_RESET) {
            bridge->stream_eof = 1;
        }
    }

    if (bridge->header_off >= bridge->header_len &&
        bridge->to_attach_len == 0 && bridge->attach_eof) {
        if (!bridge->stream_closed) {
            (void)jnet_node_stream_close(bridge->stream);
            bridge->stream_closed = 1;
        }
    }
    if (bridge->to_stream_len == 0 && bridge->stream_eof) {
        if (!bridge->attach_closed) {
            (void)jnet_attach_close(bridge->attach);
            bridge->attach_closed = 1;
        }
    }
}

int jnet_attach_bridge_done(const jnet_attach_bridge *bridge)
{
    if (bridge == NULL) {
        return 1;
    }
    return bridge->attach_eof && bridge->stream_eof &&
           bridge->to_stream_len == 0 && bridge->to_attach_len == 0;
}

void jnet_attach_bridge_destroy(jnet_attach_bridge *bridge)
{
    if (bridge != NULL) {
        close_both(bridge);
        free(bridge);
    }
}
