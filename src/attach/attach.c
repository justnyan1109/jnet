#include <jnet/attach.h>

#include <stdlib.h>
#include <string.h>

#define ATTACH_MAGIC0 'J'
#define ATTACH_MAGIC1 'A'
#define ATTACH_MAGIC2 'T'
#define ATTACH_MAGIC3 '1'

#define ATTACH_OPEN      1u
#define ATTACH_OPEN_OK   2u
#define ATTACH_OPEN_ERR  3u
#define ATTACH_DATA      4u
#define ATTACH_WINDOW    5u
#define ATTACH_CLOSE     6u
#define ATTACH_RESET     7u

struct jnet_attach {
    jnet_attach_config cfg;
    uint32_t next_id;
    jnet_time_ms now_ms;
    jnet_attach_stream *streams[JNET_ATTACH_MAX_STREAMS];
};

struct jnet_attach_stream {
    jnet_attach *owner;
    uint32_t id;
    jnet_attach_stream_state state;
    char host[JNET_ATTACH_TARGET_MAX + 1u];
    uint16_t port;
    int incoming;
    int local_closed;
    int peer_closed;
    int open_sent;
    int open_ok_sent;
    int close_sent;
    int reset_sent;
    uint32_t tx_window;
    size_t tx_len;
    size_t tx_off;
    uint8_t tx[JNET_ATTACH_TX_BYTES];
    uint32_t rx_window;
    size_t rx_len;
    uint8_t rx[JNET_ATTACH_RX_BYTES];
    uint32_t window_pending;
    jnet_time_ms last_rx_ms;
};

static void put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void put_u64(uint8_t *p, uint64_t v)
{
    size_t i;

    for (i = 0; i < 8; ++i) {
        p[i] = (uint8_t)(v >> (56u - i * 8u));
    }
}

static uint16_t get_u16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t get_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static uint64_t get_u64(const uint8_t *p)
{
    uint64_t v = 0;
    size_t i;

    for (i = 0; i < 8; ++i) {
        v = (v << 8) | p[i];
    }
    return v;
}

static jnet_attach_stream *attach_find(jnet_attach *attach, uint32_t id)
{
    size_t i;

    for (i = 0; i < JNET_ATTACH_MAX_STREAMS; ++i) {
        if (attach->streams[i] != NULL &&
            attach->streams[i]->id == id) {
            return attach->streams[i];
        }
    }
    return NULL;
}

static void attach_stream_destroy(jnet_attach_stream *stream)
{
    size_t i;

    if (stream == NULL) {
        return;
    }
    for (i = 0; i < JNET_ATTACH_MAX_STREAMS; ++i) {
        if (stream->owner->streams[i] == stream) {
            stream->owner->streams[i] = NULL;
            break;
        }
    }
    free(stream);
}

static jnet_status attach_send_frame(jnet_attach *attach, uint8_t type,
                                     uint16_t flags, uint32_t id,
                                     const uint8_t *payload, size_t len)
{
    uint8_t frame[JNET_ATTACH_MAX_FRAME];
    size_t total = JNET_ATTACH_HEADER + len;

    if (total > attach->cfg.max_frame ||
        total > sizeof(frame) ||
        len > 0xffffu) {
        return JNET_ERR_LIMIT;
    }
    frame[0] = ATTACH_MAGIC0;
    frame[1] = ATTACH_MAGIC1;
    frame[2] = ATTACH_MAGIC2;
    frame[3] = ATTACH_MAGIC3;
    frame[4] = JNET_ATTACH_VERSION;
    frame[5] = type;
    put_u16(frame + 6, flags);
    put_u32(frame + 8, id);
    put_u16(frame + 12, (uint16_t)len);
    if (len != 0 && payload != NULL) {
        memcpy(frame + JNET_ATTACH_HEADER, payload, len);
    }
    return attach->cfg.send(attach->cfg.ctx, frame, total);
}

static size_t attach_strlen(const char *text, size_t max);

static int attach_write_grant(uint8_t *out, size_t cap, size_t *used,
                              const jnet_attach_grant *grant)
{
    size_t pos = *used;
    size_t target_len;

    if (grant == NULL || grant->subject_pk_len > JNET_ATTACH_PK_MAX ||
        grant->signature_len > JNET_ATTACH_SIG_MAX) {
        return 0;
    }
    target_len = attach_strlen(grant->target, JNET_ATTACH_TARGET_MAX);
    if (target_len > JNET_ATTACH_TARGET_MAX ||
        pos + 1u + grant->subject_pk_len + 8u + 1u + target_len + 2u + 8u +
                8u + 1u + grant->signature_len >
            cap) {
        return 0;
    }
    out[pos++] = (uint8_t)grant->subject_pk_len;
    memcpy(out + pos, grant->subject_pk, grant->subject_pk_len);
    pos += grant->subject_pk_len;
    put_u64(out + pos, grant->exit_id);
    pos += 8u;
    out[pos++] = (uint8_t)target_len;
    memcpy(out + pos, grant->target, target_len);
    pos += target_len;
    put_u16(out + pos, grant->port);
    pos += 2u;
    put_u64(out + pos, grant->nonce);
    pos += 8u;
    put_u64(out + pos, grant->timestamp_ms);
    pos += 8u;
    out[pos++] = (uint8_t)grant->signature_len;
    memcpy(out + pos, grant->signature, grant->signature_len);
    pos += grant->signature_len;
    *used = pos;
    return 1;
}

static int attach_read_grant(const uint8_t *in, size_t len, size_t *used,
                             jnet_attach_grant *grant)
{
    size_t pos = *used;
    size_t pk_len;
    size_t target_len;
    size_t sig_len;

    if (grant == NULL || pos >= len) {
        return 0;
    }
    memset(grant, 0, sizeof(*grant));
    pk_len = in[pos++];
    if (pk_len == 0 || pk_len > JNET_ATTACH_PK_MAX ||
        pos + pk_len + 8u + 1u > len) {
        return 0;
    }
    memcpy(grant->subject_pk, in + pos, pk_len);
    grant->subject_pk_len = pk_len;
    pos += pk_len;
    grant->exit_id = get_u64(in + pos);
    pos += 8u;
    target_len = in[pos++];
    if (target_len > JNET_ATTACH_TARGET_MAX ||
        pos + target_len + 2u + 8u + 8u + 1u > len) {
        return 0;
    }
    memcpy(grant->target, in + pos, target_len);
    grant->target[target_len] = '\0';
    pos += target_len;
    grant->port = get_u16(in + pos);
    pos += 2u;
    grant->nonce = get_u64(in + pos);
    pos += 8u;
    grant->timestamp_ms = get_u64(in + pos);
    pos += 8u;
    sig_len = in[pos++];
    if (sig_len == 0 || sig_len > JNET_ATTACH_SIG_MAX ||
        pos + sig_len > len) {
        return 0;
    }
    memcpy(grant->signature, in + pos, sig_len);
    grant->signature_len = sig_len;
    *used = pos + sig_len;
    return 1;
}

jnet_status jnet_attach_grant_encode(const jnet_attach_grant *grant,
                                     uint8_t *out, size_t cap,
                                     size_t *out_len)
{
    size_t used = 0;

    if (grant == NULL || out == NULL || out_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (!attach_write_grant(out, cap, &used, grant)) {
        return JNET_ERR_LIMIT;
    }
    *out_len = used;
    return JNET_OK;
}

jnet_status jnet_attach_grant_decode(jnet_attach_grant *grant,
                                     const uint8_t *in, size_t len,
                                     size_t *used)
{
    size_t pos = 0;

    if (grant == NULL || in == NULL || len == 0 || used == NULL) {
        return JNET_ERR_INVALID;
    }
    if (!attach_read_grant(in, len, &pos, grant)) {
        return JNET_ERR_PROTOCOL;
    }
    *used = pos;
    return JNET_OK;
}

static size_t attach_strlen(const char *text, size_t max)
{
    size_t len = 0;

    while (len <= max && text[len] != '\0') {
        ++len;
    }
    return len;
}

static jnet_status attach_send_open(jnet_attach_stream *stream,
                                    const jnet_attach_grant *grant)
{
    uint8_t payload[JNET_ATTACH_MAX_FRAME - JNET_ATTACH_HEADER];
    size_t used = 0;
    size_t host_len = strlen(stream->host);

    if (host_len > JNET_ATTACH_TARGET_MAX) {
        return JNET_ERR_LIMIT;
    }
    payload[used++] = (uint8_t)host_len;
    memcpy(payload + used, stream->host, host_len);
    used += host_len;
    put_u16(payload + used, stream->port);
    used += 2u;
    put_u32(payload + used, JNET_ATTACH_WINDOW);
    used += 4u;
    payload[used++] = grant != NULL ? 1u : 0u;
    if (grant != NULL &&
        !attach_write_grant(payload, sizeof(payload), &used, grant)) {
        return JNET_ERR_LIMIT;
    }
    return attach_send_frame(stream->owner, ATTACH_OPEN, 0, stream->id,
                             payload, used);
}

static void attach_send_window(jnet_attach_stream *stream)
{
    uint8_t payload[4];
    uint32_t credit = stream->window_pending;

    if (credit == 0 || stream->state == JNET_ATTACH_RESET ||
        stream->state == JNET_ATTACH_CLOSED) {
        return;
    }
    put_u32(payload, credit);
    if (attach_send_frame(stream->owner, ATTACH_WINDOW, 0, stream->id,
                          payload, sizeof(payload)) == JNET_OK) {
        stream->window_pending = 0;
    }
}

static void attach_send_close(jnet_attach_stream *stream)
{
    if (stream->close_sent || stream->state == JNET_ATTACH_RESET) {
        return;
    }
    if (attach_send_frame(stream->owner, ATTACH_CLOSE, 0, stream->id, NULL,
                          0) == JNET_OK) {
        stream->close_sent = 1;
    }
}

static void attach_send_reset(jnet_attach_stream *stream)
{
    if (stream->reset_sent || stream->state == JNET_ATTACH_RESET) {
        return;
    }
    if (attach_send_frame(stream->owner, ATTACH_RESET, 0, stream->id, NULL,
                          0) == JNET_OK) {
        stream->reset_sent = 1;
        stream->state = JNET_ATTACH_RESET;
    }
}

static void attach_flush(jnet_attach_stream *stream)
{
    size_t frame_cap;
    size_t off;

    if (stream->state != JNET_ATTACH_OPEN || stream->tx_off >= stream->tx_len) {
        if (stream->tx_off >= stream->tx_len && stream->local_closed) {
            attach_send_close(stream);
        }
        return;
    }
    frame_cap = stream->owner->cfg.max_frame - JNET_ATTACH_HEADER;
    off = stream->tx_off;
    while (off < stream->tx_len && stream->tx_window != 0) {
        size_t chunk = stream->tx_len - off;
        jnet_status status;

        if (chunk > frame_cap) {
            chunk = frame_cap;
        }
        if (chunk > stream->tx_window) {
            chunk = stream->tx_window;
        }
        status = attach_send_frame(stream->owner, ATTACH_DATA, 0, stream->id,
                                   stream->tx + off, chunk);
        if (status != JNET_OK) {
            break;
        }
        off += chunk;
        stream->tx_window -= (uint32_t)chunk;
    }
    stream->tx_off = off;
    if (stream->tx_off == stream->tx_len) {
        stream->tx_off = 0;
        stream->tx_len = 0;
        if (stream->local_closed) {
            attach_send_close(stream);
        }
    } else if (stream->tx_off != 0) {
        size_t left = stream->tx_len - stream->tx_off;

        memmove(stream->tx, stream->tx + stream->tx_off, left);
        stream->tx_len = left;
        stream->tx_off = 0;
    }
}

static jnet_status attach_accept_open(jnet_attach *attach, uint32_t id,
                                      const uint8_t *payload, size_t len)
{
    jnet_attach_stream *stream = NULL;
    char host[JNET_ATTACH_TARGET_MAX + 1u];
    size_t host_len;
    size_t pos = 0;
    uint16_t port;
    uint32_t window;
    int has_grant;
    jnet_attach_grant grant;
    size_t i;

    memset(&grant, 0, sizeof(grant));
    if (len < 1u + 1u + 2u + 4u + 1u) {
        return JNET_ERR_PROTOCOL;
    }
    host_len = payload[pos++];
    if (host_len == 0 || host_len > JNET_ATTACH_TARGET_MAX ||
        pos + host_len + 2u + 4u + 1u > len) {
        return JNET_ERR_PROTOCOL;
    }
    memcpy(host, payload + pos, host_len);
    host[host_len] = '\0';
    pos += host_len;
    port = get_u16(payload + pos);
    pos += 2u;
    window = get_u32(payload + pos);
    pos += 4u;
    has_grant = payload[pos++];
    if (port == 0 || window == 0) {
        return JNET_ERR_PROTOCOL;
    }
    if (has_grant) {
        if (!attach_read_grant(payload, len, &pos, &grant) || pos != len) {
            return JNET_ERR_PROTOCOL;
        }
    } else if (pos != len) {
        return JNET_ERR_PROTOCOL;
    }
    if (has_grant &&
        (grant.port != port || strcmp(grant.target, host) != 0)) {
        (void)attach_send_frame(attach, ATTACH_OPEN_ERR, 0, id, NULL, 0);
        return JNET_ERR_AUTH;
    }
    if (attach->cfg.require_grant && !has_grant) {
        (void)attach_send_frame(attach, ATTACH_OPEN_ERR, 0, id, NULL, 0);
        return JNET_ERR_AUTH;
    }
    for (i = 0; i < JNET_ATTACH_MAX_STREAMS; ++i) {
        if (attach->streams[i] == NULL) {
            stream = (jnet_attach_stream *)calloc(1, sizeof(*stream));
            if (stream == NULL) {
                return JNET_ERR_NOMEM;
            }
            attach->streams[i] = stream;
            break;
        }
    }
    if (stream == NULL) {
        (void)attach_send_frame(attach, ATTACH_OPEN_ERR, 0, id, NULL, 0);
        return JNET_ERR_FULL;
    }
    stream->owner = attach;
    stream->id = id;
    stream->state = JNET_ATTACH_OPEN;
    stream->incoming = 1;
    stream->port = port;
    memcpy(stream->host, host, host_len + 1u);
    stream->tx_window = window;
    stream->rx_window = JNET_ATTACH_WINDOW;
    stream->last_rx_ms = attach->now_ms;
    if (attach->cfg.on_open == NULL ||
        !attach->cfg.on_open(attach->cfg.ctx, stream, stream->host, port,
                             has_grant ? &grant : NULL)) {
        (void)attach_send_frame(attach, ATTACH_OPEN_ERR, 0, id, NULL, 0);
        attach_stream_destroy(stream);
        return JNET_ERR_AUTH;
    }
    {
        uint8_t ok_payload[4];

        put_u32(ok_payload, stream->rx_window);
        if (attach_send_frame(attach, ATTACH_OPEN_OK, 0, id, ok_payload,
                              sizeof(ok_payload)) != JNET_OK) {
            stream->state = JNET_ATTACH_RESET;
            return JNET_ERR_AGAIN;
        }
    }
    stream->open_ok_sent = 1;
    return JNET_OK;
}

static void attach_handle_frame(jnet_attach *attach, uint8_t type,
                                uint32_t id, const uint8_t *payload,
                                size_t len)
{
    jnet_attach_stream *stream = attach_find(attach, id);

    if (type == ATTACH_OPEN) {
        if (stream == NULL) {
            (void)attach_accept_open(attach, id, payload, len);
        }
        return;
    }
    if (stream == NULL) {
        return;
    }
    if (attach->now_ms != 0) {
        stream->last_rx_ms = attach->now_ms;
    }
    switch (type) {
    case ATTACH_OPEN_OK:
        if (stream->state == JNET_ATTACH_OPENING) {
            stream->state = JNET_ATTACH_OPEN;
            stream->tx_window = len >= 4u ? get_u32(payload) : 0u;
            stream->open_ok_sent = 1;
        }
        break;
    case ATTACH_OPEN_ERR:
        stream->state = JNET_ATTACH_RESET;
        break;
    case ATTACH_DATA:
        if ((stream->state == JNET_ATTACH_OPEN ||
             stream->state == JNET_ATTACH_CLOSED) &&
            len <= stream->rx_window &&
            stream->rx_len + len <= sizeof(stream->rx)) {
            memcpy(stream->rx + stream->rx_len, payload, len);
            stream->rx_len += len;
            stream->rx_window -= (uint32_t)len;
        } else if (len != 0) {
            attach_send_reset(stream);
        }
        break;
    case ATTACH_WINDOW:
        if (len >= 4u) {
            uint32_t credit = get_u32(payload);

            if (UINT32_MAX - stream->tx_window < credit) {
                stream->tx_window = UINT32_MAX;
            } else {
                stream->tx_window += credit;
            }
        }
        break;
    case ATTACH_CLOSE:
        stream->peer_closed = 1;
        if (stream->rx_len == 0) {
            stream->state = JNET_ATTACH_CLOSED;
        }
        break;
    case ATTACH_RESET:
        stream->state = JNET_ATTACH_RESET;
        break;
    default:
        break;
    }
}

jnet_attach_config jnet_attach_config_default(void)
{
    jnet_attach_config config;

    memset(&config, 0, sizeof(config));
    config.struct_size = (uint32_t)sizeof(config);
    config.max_frame = JNET_ATTACH_MAX_FRAME;
    return config;
}

jnet_status jnet_attach_create(const jnet_attach_config *config,
                               jnet_attach **out)
{
    jnet_attach *attach;

    if (config == NULL || out == NULL || config->send == NULL ||
        (config->struct_size != 0 &&
         config->struct_size != (uint32_t)sizeof(*config))) {
        return JNET_ERR_INVALID;
    }
    *out = NULL;
    attach = (jnet_attach *)calloc(1, sizeof(*attach));
    if (attach == NULL) {
        return JNET_ERR_NOMEM;
    }
    attach->cfg = *config;
    if (attach->cfg.max_frame == 0 ||
        attach->cfg.max_frame > JNET_ATTACH_MAX_FRAME) {
        attach->cfg.max_frame = JNET_ATTACH_MAX_FRAME;
    }
    if (attach->cfg.max_frame <= JNET_ATTACH_HEADER + 1u) {
        free(attach);
        return JNET_ERR_INVALID;
    }
    attach->next_id = attach->cfg.initiator ? 1u : 2u;
    *out = attach;
    return JNET_OK;
}

void jnet_attach_destroy(jnet_attach *attach)
{
    size_t i;

    if (attach == NULL) {
        return;
    }
    for (i = 0; i < JNET_ATTACH_MAX_STREAMS; ++i) {
        attach_stream_destroy(attach->streams[i]);
    }
    free(attach);
}

void jnet_attach_input(jnet_attach *attach, const uint8_t *data, size_t len)
{
    size_t pos = 0;

    if (attach == NULL || data == NULL) {
        return;
    }
    while (pos + JNET_ATTACH_HEADER <= len) {
        const uint8_t *frame = data + pos;
        size_t payload_len;

        if (frame[0] != ATTACH_MAGIC0 || frame[1] != ATTACH_MAGIC1 ||
            frame[2] != ATTACH_MAGIC2 || frame[3] != ATTACH_MAGIC3 ||
            frame[4] != JNET_ATTACH_VERSION) {
            return;
        }
        payload_len = get_u16(frame + 12);
        if (pos + JNET_ATTACH_HEADER + payload_len > len) {
            return;
        }
        attach_handle_frame(attach, frame[5], get_u32(frame + 8),
                            frame + JNET_ATTACH_HEADER, payload_len);
        pos += JNET_ATTACH_HEADER + payload_len;
    }
}

void jnet_attach_tick(jnet_attach *attach, jnet_time_ms now_ms)
{
    size_t i;

    if (attach == NULL) {
        return;
    }
    attach->now_ms = now_ms;
    for (i = 0; i < JNET_ATTACH_MAX_STREAMS; ++i) {
        jnet_attach_stream *stream = attach->streams[i];

        if (stream == NULL) {
            continue;
        }
        if (stream->state != JNET_ATTACH_OPEN &&
            stream->state != JNET_ATTACH_OPENING) {
            continue;
        }
        if (stream->last_rx_ms == 0) {
            stream->last_rx_ms = now_ms;
        } else if (now_ms >= stream->last_rx_ms &&
                   now_ms - stream->last_rx_ms >= JNET_ATTACH_IDLE_MS) {
            (void)attach_send_frame(attach, ATTACH_RESET, 0, stream->id,
                                    NULL, 0);
            stream->reset_sent = 1;
            stream->state = JNET_ATTACH_RESET;
            continue;
        }
        if (stream->state == JNET_ATTACH_OPEN) {
            if (stream->window_pending != 0) {
                attach_send_window(stream);
            }
            attach_flush(stream);
        }
    }
}

jnet_status jnet_attach_open(jnet_attach *attach, const char *host,
                             uint16_t port, const jnet_attach_grant *grant,
                             jnet_attach_stream **out)
{
    jnet_attach_stream *stream = NULL;
    size_t i;
    jnet_status status;

    if (attach == NULL || host == NULL || host[0] == '\0' || port == 0 ||
        out == NULL ||
        attach_strlen(host, JNET_ATTACH_TARGET_MAX) > JNET_ATTACH_TARGET_MAX) {
        return JNET_ERR_INVALID;
    }
    *out = NULL;
    for (i = 0; i < JNET_ATTACH_MAX_STREAMS; ++i) {
        if (attach->streams[i] == NULL) {
            stream = (jnet_attach_stream *)calloc(1, sizeof(*stream));
            if (stream == NULL) {
                return JNET_ERR_NOMEM;
            }
            attach->streams[i] = stream;
            break;
        }
    }
    if (stream == NULL) {
        return JNET_ERR_FULL;
    }
    stream->owner = attach;
    stream->id = attach->next_id;
    attach->next_id += 2u;
    if (attach->next_id < 2u) {
        attach->next_id = attach->cfg.initiator ? 1u : 2u;
    }
    stream->state = JNET_ATTACH_OPENING;
    stream->port = port;
    stream->last_rx_ms = attach->now_ms;
    memcpy(stream->host, host, attach_strlen(host, JNET_ATTACH_TARGET_MAX) + 1u);
    stream->rx_window = JNET_ATTACH_WINDOW;
    status = attach_send_open(stream, grant);
    if (status != JNET_OK) {
        attach_stream_destroy(stream);
        return status;
    }
    stream->open_sent = 1;
    *out = stream;
    return JNET_OK;
}

jnet_status jnet_attach_send(jnet_attach_stream *stream, const uint8_t *data,
                             size_t len, size_t *sent)
{
    size_t space;

    if (sent != NULL) {
        *sent = 0;
    }
    if (stream == NULL || (data == NULL && len != 0)) {
        return JNET_ERR_INVALID;
    }
    if (stream->state == JNET_ATTACH_RESET ||
        stream->state == JNET_ATTACH_CLOSED) {
        return JNET_ERR_NOT_FOUND;
    }
    if (stream->local_closed) {
        return JNET_ERR_INVALID;
    }
    if (stream->tx_len == 0) {
        stream->tx_off = 0;
    }
    space = sizeof(stream->tx) - stream->tx_len;
    if (len > space) {
        len = space;
    }
    if (len == 0) {
        return JNET_ERR_AGAIN;
    }
    memcpy(stream->tx + stream->tx_len, data, len);
    stream->tx_len += len;
    if (stream->owner->now_ms != 0) {
        stream->last_rx_ms = stream->owner->now_ms;
    }
    if (sent != NULL) {
        *sent = len;
    }
    return JNET_OK;
}

jnet_status jnet_attach_recv(jnet_attach_stream *stream, uint8_t *data,
                             size_t cap, size_t *got)
{
    size_t n;

    if (got != NULL) {
        *got = 0;
    }
    if (stream == NULL || data == NULL || cap == 0) {
        return JNET_ERR_INVALID;
    }
    if (stream->rx_len == 0) {
        return stream->state == JNET_ATTACH_CLOSED ? JNET_ERR_NOT_FOUND
                                                   : JNET_ERR_AGAIN;
    }
    n = stream->rx_len < cap ? stream->rx_len : cap;
    memcpy(data, stream->rx, n);
    memmove(stream->rx, stream->rx + n, stream->rx_len - n);
    stream->rx_len -= n;
    stream->rx_window += (uint32_t)n;
    stream->window_pending += (uint32_t)n;
    if (stream->peer_closed && stream->rx_len == 0) {
        stream->state = JNET_ATTACH_CLOSED;
    }
    if (stream->owner->now_ms != 0) {
        stream->last_rx_ms = stream->owner->now_ms;
    }
    if (got != NULL) {
        *got = n;
    }
    return JNET_OK;
}

jnet_status jnet_attach_close(jnet_attach_stream *stream)
{
    if (stream == NULL) {
        return JNET_ERR_INVALID;
    }
    if (stream->state == JNET_ATTACH_OPENING) {
        attach_send_reset(stream);
        stream->state = JNET_ATTACH_RESET;
        return JNET_OK;
    }
    if (stream->state != JNET_ATTACH_OPEN &&
        stream->state != JNET_ATTACH_CLOSED) {
        return JNET_ERR_INVALID;
    }
    stream->local_closed = 1;
    if (stream->tx_len == 0) {
        attach_send_close(stream);
    }
    return JNET_OK;
}

void jnet_attach_stream_free(jnet_attach_stream *stream)
{
    if (stream == NULL) {
        return;
    }
    if (stream->state == JNET_ATTACH_OPEN) {
        if (stream->local_closed) {
            attach_send_close(stream);
        } else {
            attach_send_reset(stream);
        }
    }
    attach_stream_destroy(stream);
}

jnet_attach_stream_state jnet_attach_stream_get_state(
    const jnet_attach_stream *stream)
{
    return stream != NULL ? stream->state : JNET_ATTACH_RESET;
}

const char *jnet_attach_stream_host(const jnet_attach_stream *stream)
{
    return stream != NULL ? stream->host : NULL;
}

uint16_t jnet_attach_stream_port(const jnet_attach_stream *stream)
{
    return stream != NULL ? stream->port : 0;
}

static int grant_canonical(const jnet_attach_grant *grant, uint8_t *out,
                           size_t cap, size_t *out_len)
{
    size_t target_len = attach_strlen(grant->target, JNET_ATTACH_TARGET_MAX);
    size_t used = 0;

    if (target_len > JNET_ATTACH_TARGET_MAX ||
        8u + 1u + target_len + 2u + 8u + 8u > cap) {
        return 0;
    }
    put_u64(out + used, grant->exit_id);
    used += 8u;
    out[used++] = (uint8_t)target_len;
    memcpy(out + used, grant->target, target_len);
    used += target_len;
    put_u16(out + used, grant->port);
    used += 2u;
    put_u64(out + used, grant->nonce);
    used += 8u;
    put_u64(out + used, grant->timestamp_ms);
    used += 8u;
    *out_len = used;
    return 1;
}

jnet_status jnet_attach_grant_sign(jnet_attach_grant *grant,
                                   const jnet_identity *identity,
                                   uint64_t exit_id, const char *target,
                                   uint16_t port, uint64_t nonce,
                                   jnet_time_ms now_ms)
{
    uint8_t canonical[256];
    size_t canonical_len = 0;
    size_t sig_len;
    size_t target_len;

    if (grant == NULL || identity == NULL || target == NULL || port == 0 ||
        identity->sig_alg != JNET_ALG_SIG_ED25519 ||
        identity->sig_pk_len > JNET_ATTACH_PK_MAX) {
        return JNET_ERR_INVALID;
    }
    target_len = attach_strlen(target, JNET_ATTACH_TARGET_MAX);
    if (target_len == 0 || target_len > JNET_ATTACH_TARGET_MAX) {
        return JNET_ERR_LIMIT;
    }
    memset(grant, 0, sizeof(*grant));
    memcpy(grant->subject_pk, identity->sig_pk, identity->sig_pk_len);
    grant->subject_pk_len = identity->sig_pk_len;
    grant->exit_id = exit_id;
    memcpy(grant->target, target, target_len);
    grant->target[target_len] = '\0';
    grant->port = port;
    grant->nonce = nonce;
    grant->timestamp_ms = now_ms;
    if (!grant_canonical(grant, canonical, sizeof(canonical), &canonical_len)) {
        return JNET_ERR_LIMIT;
    }
    sig_len = sizeof(grant->signature);
    if (jnet_crypto_sign(JNET_ALG_SIG_ED25519, identity->sig_sk,
                         identity->sig_sk_len, canonical, canonical_len,
                         grant->signature, &sig_len) != JNET_OK) {
        return JNET_ERR_AUTH;
    }
    grant->signature_len = sig_len;
    return JNET_OK;
}

jnet_status jnet_attach_grant_verify(const jnet_attach_grant *grant,
                                     jnet_time_ms now_ms,
                                     jnet_time_ms max_age_ms)
{
    uint8_t canonical[256];
    size_t canonical_len = 0;

    if (grant == NULL ||
        grant->subject_pk_len != 32u ||
        grant->signature_len != 64u ||
        grant->port == 0 ||
        grant->target[0] == '\0' ||
        attach_strlen(grant->target, JNET_ATTACH_TARGET_MAX) >
            JNET_ATTACH_TARGET_MAX) {
        return JNET_ERR_INVALID;
    }
    if (grant->timestamp_ms > now_ms + 60000u ||
        (max_age_ms != 0 && now_ms > grant->timestamp_ms &&
         now_ms - grant->timestamp_ms > max_age_ms)) {
        return JNET_ERR_AUTH;
    }
    if (!grant_canonical(grant, canonical, sizeof(canonical), &canonical_len)) {
        return JNET_ERR_LIMIT;
    }
    return jnet_crypto_verify(JNET_ALG_SIG_ED25519, grant->subject_pk,
                              grant->subject_pk_len, canonical, canonical_len,
                              grant->signature, grant->signature_len);
}
