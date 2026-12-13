#include "jnet/wire.h"

#include <string.h>

void jnet_wire_writer_init(jnet_wire_writer *w, uint8_t *buf, size_t cap)
{
    if (w == NULL) {
        return;
    }
    w->buf = buf;
    w->cap = cap;
    w->len = 0;
    w->ok = (buf != NULL || cap == 0);
}

void jnet_wire_reader_init(jnet_wire_reader *r, const uint8_t *buf, size_t len)
{
    if (r == NULL) {
        return;
    }
    r->buf = buf;
    r->len = len;
    r->pos = 0;
    r->ok = (buf != NULL || len == 0);
}

jnet_status jnet_wire_put_u8(jnet_wire_writer *w, uint8_t v)
{
    if (w == NULL) {
        return JNET_ERR_INVALID;
    }
    if (!w->ok || w->len >= w->cap) {
        w->ok = 0;
        return JNET_ERR_LIMIT;
    }
    w->buf[w->len++] = v;
    return JNET_OK;
}

jnet_status jnet_wire_put_bytes(jnet_wire_writer *w, const void *data,
                                size_t len)
{
    if (w == NULL || (data == NULL && len != 0)) {
        return JNET_ERR_INVALID;
    }
    if (!w->ok || w->len > w->cap || len > w->cap - w->len) {
        w->ok = 0;
        return JNET_ERR_LIMIT;
    }
    if (len != 0) {
        memcpy(w->buf + w->len, data, len);
    }
    w->len += len;
    return JNET_OK;
}

jnet_status jnet_wire_put_u16(jnet_wire_writer *w, uint16_t v)
{
    uint8_t b[2];
    b[0] = (uint8_t)v;
    b[1] = (uint8_t)(v >> 8);
    return jnet_wire_put_bytes(w, b, sizeof(b));
}

jnet_status jnet_wire_put_u32(jnet_wire_writer *w, uint32_t v)
{
    uint8_t b[4];
    b[0] = (uint8_t)v;
    b[1] = (uint8_t)(v >> 8);
    b[2] = (uint8_t)(v >> 16);
    b[3] = (uint8_t)(v >> 24);
    return jnet_wire_put_bytes(w, b, sizeof(b));
}

jnet_status jnet_wire_put_u64(jnet_wire_writer *w, uint64_t v)
{
    uint8_t b[8];
    size_t i;
    for (i = 0; i < sizeof(b); ++i) {
        b[i] = (uint8_t)(v >> (i * 8));
    }
    return jnet_wire_put_bytes(w, b, sizeof(b));
}

jnet_status jnet_wire_put_varint(jnet_wire_writer *w, uint64_t v)
{
    if (w == NULL) {
        return JNET_ERR_INVALID;
    }
    do {
        uint8_t byte = (uint8_t)(v & 0x7Fu);
        v >>= 7;
        if (v != 0) {
            byte |= 0x80u;
        }
        if (jnet_wire_put_u8(w, byte) != JNET_OK) {
            return JNET_ERR_LIMIT;
        }
    } while (v != 0);
    return JNET_OK;
}

jnet_status jnet_wire_put_tlv(jnet_wire_writer *w, uint64_t type,
                              const void *value, size_t len)
{
    jnet_status status;

    if (w == NULL || (value == NULL && len != 0)) {
        return JNET_ERR_INVALID;
    }
    status = jnet_wire_put_varint(w, type);
    if (status != JNET_OK) {
        return status;
    }
    status = jnet_wire_put_varint(w, (uint64_t)len);
    if (status != JNET_OK) {
        return status;
    }
    return jnet_wire_put_bytes(w, value, len);
}

jnet_status jnet_wire_get_bytes(jnet_wire_reader *r, size_t len,
                                const uint8_t **out)
{
    const uint8_t *p;

    if (r == NULL || out == NULL || (r->buf == NULL && r->len != 0)) {
        return JNET_ERR_INVALID;
    }
    if (!r->ok || r->pos > r->len || len > r->len - r->pos) {
        r->ok = 0;
        return JNET_ERR_PROTOCOL;
    }
    p = r->buf + r->pos;
    r->pos += len;
    *out = p;
    return JNET_OK;
}

jnet_status jnet_wire_get_u8(jnet_wire_reader *r, uint8_t *v)
{
    const uint8_t *p;
    jnet_status status = jnet_wire_get_bytes(r, 1, &p);
    if (status != JNET_OK) {
        return status;
    }
    *v = p[0];
    return JNET_OK;
}

jnet_status jnet_wire_get_u16(jnet_wire_reader *r, uint16_t *v)
{
    const uint8_t *p;
    jnet_status status = jnet_wire_get_bytes(r, 2, &p);
    if (status != JNET_OK) {
        return status;
    }
    *v = (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
    return JNET_OK;
}

jnet_status jnet_wire_get_u32(jnet_wire_reader *r, uint32_t *v)
{
    const uint8_t *p;
    jnet_status status = jnet_wire_get_bytes(r, 4, &p);
    if (status != JNET_OK) {
        return status;
    }
    *v = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    return JNET_OK;
}

jnet_status jnet_wire_get_u64(jnet_wire_reader *r, uint64_t *v)
{
    const uint8_t *p;
    uint64_t value = 0;
    size_t i;
    jnet_status status = jnet_wire_get_bytes(r, 8, &p);
    if (status != JNET_OK) {
        return status;
    }
    for (i = 0; i < 8; ++i) {
        value |= (uint64_t)p[i] << (i * 8);
    }
    *v = value;
    return JNET_OK;
}

jnet_status jnet_wire_get_varint(jnet_wire_reader *r, uint64_t *v)
{
    uint64_t value = 0;
    unsigned int shift = 0;
    unsigned int i;

    if (r == NULL || v == NULL) {
        return JNET_ERR_INVALID;
    }
    for (i = 0; i < JNET_WIRE_MAX_VARINT; ++i) {
        uint8_t byte;
        jnet_status status = jnet_wire_get_u8(r, &byte);
        if (status != JNET_OK) {
            return JNET_ERR_PROTOCOL;
        }
        if (i == JNET_WIRE_MAX_VARINT - 1) {
            if ((byte & 0xFEu) != 0) {
                r->ok = 0;
                return JNET_ERR_PROTOCOL;
            }
        }
        value |= (uint64_t)(byte & 0x7Fu) << shift;
        if ((byte & 0x80u) == 0) {
            if (i != 0 && byte == 0) {
                r->ok = 0;
                return JNET_ERR_PROTOCOL;
            }
            *v = value;
            return JNET_OK;
        }
        shift += 7;
    }
    r->ok = 0;
    return JNET_ERR_PROTOCOL;
}

jnet_status jnet_wire_get_tlv(jnet_wire_reader *r, uint64_t *type,
                              const uint8_t **value, size_t *len)
{
    uint64_t t;
    uint64_t l;
    jnet_status status;

    if (r == NULL || type == NULL || value == NULL || len == NULL) {
        return JNET_ERR_INVALID;
    }
    status = jnet_wire_get_varint(r, &t);
    if (status != JNET_OK) {
        return status;
    }
    status = jnet_wire_get_varint(r, &l);
    if (status != JNET_OK || l > (uint64_t)SIZE_MAX) {
        return JNET_ERR_PROTOCOL;
    }
    status = jnet_wire_get_bytes(r, (size_t)l, value);
    if (status != JNET_OK) {
        return status;
    }
    *type = t;
    *len = (size_t)l;
    return JNET_OK;
}

jnet_status jnet_wire_frame_encode(uint8_t type, uint16_t flags,
                                   const uint8_t *body, size_t body_len,
                                   uint8_t *out, size_t *out_len)
{
    jnet_wire_writer w;
    jnet_wire_writer vw;
    uint8_t varint[JNET_WIRE_MAX_VARINT];
    size_t header_len;

    if (out == NULL || out_len == NULL ||
        (body == NULL && body_len != 0) ||
        body_len > JNET_WIRE_MAX_FRAME) {
        return JNET_ERR_INVALID;
    }
    if (*out_len < 6 + JNET_WIRE_MAX_VARINT + body_len) {
        *out_len = 6 + JNET_WIRE_MAX_VARINT + body_len;
        return JNET_ERR_LIMIT;
    }

    out[0] = JNET_WIRE_MAGIC0;
    out[1] = JNET_WIRE_MAGIC1;
    out[2] = (uint8_t)JNET_WIRE_VERSION;
    out[3] = type;
    out[4] = (uint8_t)flags;
    out[5] = (uint8_t)(flags >> 8);
    header_len = 6;

    jnet_wire_writer_init(&vw, varint, sizeof(varint));
    if (jnet_wire_put_varint(&vw, (uint64_t)body_len) != JNET_OK) {
        return JNET_ERR_LIMIT;
    }
    memcpy(out + header_len, varint, vw.len);
    header_len += vw.len;

    jnet_wire_writer_init(&w, out + header_len, *out_len - header_len);
    if (jnet_wire_put_bytes(&w, body, body_len) != JNET_OK) {
        return JNET_ERR_LIMIT;
    }
    *out_len = header_len + w.len;
    return JNET_OK;
}

jnet_status jnet_wire_frame_decode(const uint8_t *in, size_t in_len,
                                   uint8_t *type, uint16_t *flags,
                                   const uint8_t **body, size_t *body_len,
                                   size_t *consumed)
{
    jnet_wire_reader r;
    uint64_t len64;
    size_t header_len;
    jnet_status status;

    if (in == NULL || type == NULL || flags == NULL ||
        body == NULL || body_len == NULL || consumed == NULL) {
        return JNET_ERR_INVALID;
    }
    if (in_len < 7 || in[0] != JNET_WIRE_MAGIC0 || in[1] != JNET_WIRE_MAGIC1 ||
        in[2] != JNET_WIRE_VERSION) {
        return JNET_ERR_PROTOCOL;
    }
    *type = in[3];
    *flags = (uint16_t)((uint16_t)in[4] | ((uint16_t)in[5] << 8));

    jnet_wire_reader_init(&r, in + 6, in_len - 6);
    status = jnet_wire_get_varint(&r, &len64);
    if (status != JNET_OK || len64 > JNET_WIRE_MAX_FRAME ||
        len64 > (uint64_t)SIZE_MAX) {
        return JNET_ERR_PROTOCOL;
    }
    header_len = 6 + r.pos;
    if ((uint64_t)header_len + len64 > (uint64_t)in_len) {
        return JNET_ERR_PROTOCOL;
    }
    *body = in + header_len;
    *body_len = (size_t)len64;
    *consumed = header_len + (size_t)len64;
    return JNET_OK;
}

jnet_status jnet_wire_frame_need(const uint8_t *in, size_t in_len,
                                 size_t *frame_len)
{
    uint64_t body_len = 0;
    size_t pos;
    unsigned int shift = 0;
    unsigned int i;

    if (in == NULL || frame_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (in_len >= 1 && in[0] != JNET_WIRE_MAGIC0) {
        return JNET_ERR_PROTOCOL;
    }
    if (in_len >= 2 && in[1] != JNET_WIRE_MAGIC1) {
        return JNET_ERR_PROTOCOL;
    }
    if (in_len >= 3 && in[2] != JNET_WIRE_VERSION) {
        return JNET_ERR_PROTOCOL;
    }
    if (in_len < 6) {
        return JNET_ERR_AGAIN;
    }
    pos = 6;
    for (i = 0; i < JNET_WIRE_MAX_VARINT; ++i) {
        uint8_t byte;
        if (pos >= in_len) {
            return JNET_ERR_AGAIN;
        }
        byte = in[pos++];
        if (i == JNET_WIRE_MAX_VARINT - 1 && (byte & 0xFEu) != 0) {
            return JNET_ERR_PROTOCOL;
        }
        body_len |= (uint64_t)(byte & 0x7Fu) << shift;
        if ((byte & 0x80u) == 0) {
            if (i != 0 && byte == 0) {
                return JNET_ERR_PROTOCOL;
            }
            if (body_len > JNET_WIRE_MAX_FRAME ||
                body_len > (uint64_t)SIZE_MAX - pos) {
                return JNET_ERR_PROTOCOL;
            }
            *frame_len = pos + (size_t)body_len;
            return JNET_OK;
        }
        shift += 7;
    }
    return JNET_ERR_PROTOCOL;
}
