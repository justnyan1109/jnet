#include <jnet/exit.h>

#include <string.h>

static void put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static uint16_t get_u16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static size_t bounded_strlen(const char *text)
{
    size_t len = 0;

    while (len <= JNET_EXIT_TARGET_MAX && text[len] != '\0') {
        ++len;
    }
    return len;
}

jnet_status jnet_exit_encode(const jnet_exit_request *request, uint8_t *out,
                             size_t cap, size_t *out_len)
{
    size_t len;
    size_t target_len;

    if (request == NULL || out == NULL || out_len == NULL ||
        request->port == 0 || request->target[0] == '\0') {
        return JNET_ERR_INVALID;
    }
    target_len = bounded_strlen(request->target);
    if (target_len > JNET_EXIT_TARGET_MAX ||
        JNET_EXIT_HEADER + target_len > cap) {
        return JNET_ERR_LIMIT;
    }
    out[0] = 'J';
    out[1] = 'E';
    out[2] = 'X';
    out[3] = '1';
    out[4] = JNET_EXIT_VERSION;
    out[5] = request->has_grant ? 1u : 0u;
    out[6] = (uint8_t)target_len;
    out[7] = 0;
    memcpy(out + JNET_EXIT_HEADER, request->target, target_len);
    len = JNET_EXIT_HEADER + target_len;
    if (len + 2u > cap) {
        return JNET_ERR_LIMIT;
    }
    put_u16(out + len, request->port);
    len += 2u;
    if (request->has_grant) {
        size_t grant_len = 0;
        jnet_status status;

        status = jnet_attach_grant_encode(&request->grant, out + len,
                                          cap - len, &grant_len);
        if (status != JNET_OK) {
            return status;
        }
        len += grant_len;
    }
    *out_len = len;
    return JNET_OK;
}

jnet_status jnet_exit_decode(const uint8_t *in, size_t len,
                             jnet_exit_request *request, size_t *used)
{
    size_t pos;
    size_t target_len;

    if (in == NULL || len < JNET_EXIT_HEADER || request == NULL ||
        used == NULL) {
        return JNET_ERR_INVALID;
    }
    if (in[0] != 'J' || in[1] != 'E' || in[2] != 'X' || in[3] != '1' ||
        in[4] != JNET_EXIT_VERSION) {
        return JNET_ERR_PROTOCOL;
    }
    memset(request, 0, sizeof(*request));
    request->has_grant = in[5] != 0;
    target_len = in[6];
    if (target_len == 0 || target_len > JNET_EXIT_TARGET_MAX ||
        JNET_EXIT_HEADER + target_len + 2u > len) {
        return JNET_ERR_PROTOCOL;
    }
    memcpy(request->target, in + JNET_EXIT_HEADER, target_len);
    request->target[target_len] = '\0';
    pos = JNET_EXIT_HEADER + target_len;
    request->port = get_u16(in + pos);
    pos += 2u;
    if (request->port == 0) {
        return JNET_ERR_PROTOCOL;
    }
    if (request->has_grant) {
        size_t grant_len = 0;
        jnet_status status;

        status = jnet_attach_grant_decode(&request->grant, in + pos,
                                          len - pos, &grant_len);
        if (status != JNET_OK) {
            return status;
        }
        pos += grant_len;
    }
    *used = pos;
    return JNET_OK;
}
