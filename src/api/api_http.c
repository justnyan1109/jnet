#include "api_internal.h"

#include <jnet/crypto.h>

#include <jnet/address.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void api_id_hex(const jnet_node_id *id, char out[65])
{
    static const char hex[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        out[i * 2u] = hex[id->bytes[i] >> 4];
        out[i * 2u + 1u] = hex[id->bytes[i] & 0x0fu];
    }
    out[JNET_NODE_ID_SIZE * 2u] = '\0';
}

void api_id_ipv6(const jnet_node_id *id, char out[64])
{
    uint8_t addr[16];

    out[0] = '\0';
    if (jnet_address_ipv6(id, addr) == JNET_OK) {
        (void)jnet_address_ipv6_format(addr, out, 64);
    }
}

int api_append(char *buf, size_t cap, size_t *used, const char *fmt, ...)
{
    va_list ap;
    int n;

    if (*used >= cap) {
        return 0;
    }
    va_start(ap, fmt);
    n = vsnprintf(buf + *used, cap - *used, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= cap - *used) {
        return 0;
    }
    *used += (size_t)n;
    return 1;
}

void api_conn_forget(jnet_api *api, api_conn *conn)
{
    if (conn->handle != 0) {
        (void)jnet_reactor_remove(api->reactor, conn->handle);
    }
    if (conn->fd != JNET_SOCKET_INVALID) {
        jnet_socket_close(conn->fd);
    }
    jnet_secure_zero(conn->req, sizeof(conn->req));
    jnet_secure_zero(conn->resp, sizeof(conn->resp));
    memset(conn, 0, sizeof(*conn));
    conn->fd = JNET_SOCKET_INVALID;
}

static int api_ascii_ieq(const char *a, const char *b, size_t n)
{
    size_t i;

    for (i = 0; i < n; ++i) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];

        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb) {
            return 0;
        }
    }
    return 1;
}

/* Return the trimmed value of the first matching HTTP header. */
const char *api_header(const char *req, const char *name, size_t *len_out)
{
    const char *line;
    const char *end;
    size_t name_len;

    if (len_out != NULL) {
        *len_out = 0;
    }
    if (req == NULL || name == NULL || name[0] == '\0') {
        return NULL;
    }
    name_len = strlen(name);
    line = strstr(req, "\r\n");
    if (line == NULL) {
        return NULL;
    }
    line += 2;
    while (*line != '\0') {
        end = strstr(line, "\r\n");
        if (end == NULL || end == line) {
            return NULL;
        }
        if ((size_t)(end - line) > name_len && line[name_len] == ':' &&
            api_ascii_ieq(line, name, name_len)) {
            const char *value = line + name_len + 1;
            const char *trim;

            while (value < end && (*value == ' ' || *value == '\t')) {
                ++value;
            }
            trim = end;
            while (trim > value &&
                   (trim[-1] == ' ' || trim[-1] == '\t')) {
                --trim;
            }
            if (len_out != NULL) {
                *len_out = (size_t)(trim - value);
            }
            return value;
        }
        line = end + 2;
    }
    return NULL;
}

static int api_host_header_loopback(const char *host, size_t len)
{
    static const char v4[] = "127.0.0.1";
    size_t host_len = len;

    if (len == 0) {
        return 0;
    }
    if (len >= 9u && memcmp(host, "localhost", 9u) == 0) {
        host_len = 9u;
    } else if (len >= sizeof(v4) - 1u &&
               memcmp(host, v4, sizeof(v4) - 1u) == 0) {
        host_len = sizeof(v4) - 1u;
    } else if (len >= 5u && memcmp(host, "[::1]", 5u) == 0) {
        host_len = 5u;
    } else {
        return 0;
    }
    if (host_len == len) {
        return 1;
    }
    if (host[host_len] != ':' || host_len + 1u >= len) {
        return 0;
    }
    for (size_t i = host_len + 1u; i < len; ++i) {
        if (host[i] < '0' || host[i] > '9') {
            return 0;
        }
    }
    return 1;
}

static int api_origin_host_allowed(const char *host, size_t len)
{
    unsigned a = 0;
    unsigned b = 0;
    unsigned c = 0;
    unsigned d = 0;
    size_t i = 0;

    if (api_host_header_loopback(host, len)) {
        return 1;
    }
    while (i < len && host[i] >= '0' && host[i] <= '9') {
        a = a * 10u + (unsigned)(host[i] - '0');
        ++i;
    }
    if (i >= len || host[i] != '.') {
        return 0;
    }
    ++i;
    while (i < len && host[i] >= '0' && host[i] <= '9') {
        b = b * 10u + (unsigned)(host[i] - '0');
        ++i;
    }
    if (i >= len || host[i] != '.') {
        return 0;
    }
    ++i;
    while (i < len && host[i] >= '0' && host[i] <= '9') {
        c = c * 10u + (unsigned)(host[i] - '0');
        ++i;
    }
    if (i >= len || host[i] != '.') {
        return 0;
    }
    ++i;
    while (i < len && host[i] >= '0' && host[i] <= '9') {
        d = d * 10u + (unsigned)(host[i] - '0');
        ++i;
    }
    if (i < len) {
        if (host[i] != ':') {
            return 0;
        }
        ++i;
        if (i >= len) {
            return 0;
        }
        for (; i < len; ++i) {
            if (host[i] < '0' || host[i] > '9') {
                return 0;
            }
        }
    }
    if (a > 255u || b > 255u || c > 255u || d > 255u) {
        return 0;
    }
    return a == 127u || a == 10u || (a == 192u && b == 168u) ||
           (a == 172u && b >= 16u && b <= 31u);
}

int api_origin_allowed(const char *req)
{
    const char *p;
    const char *host;
    size_t len;
    size_t host_len;

    p = api_header(req, "Origin", &len);
    if (p == NULL) {
        return 1; /* non-browser client: curl, jnetctl, tests */
    }
    if (len == 0) {
        return 0;
    }
    if (len > 7u && strncmp(p, "http://", 7) == 0) {
        host = p + 7;
        host_len = len - 7u;
    } else if (len > 8u && strncmp(p, "https://", 8) == 0) {
        host = p + 8;
        host_len = len - 8u;
    } else {
        return 0;
    }
    return api_origin_host_allowed(host, host_len);
}

int api_host_allowed(const char *req)
{
    size_t len = 0;
    const char *host = api_header(req, "Host", &len);

    return host != NULL && api_host_header_loopback(host, len);
}

int api_content_type_json(const char *req)
{
    size_t len = 0;
    const char *value = api_header(req, "Content-Type", &len);

    if (value == NULL || len < 16u ||
        !api_ascii_ieq(value, "application/json", 16u)) {
        return 0;
    }
    return len == 16u || value[16] == ';' || value[16] == ' ' ||
           value[16] == '\t';
}

void api_reply_type(api_conn *conn, int code, const char *reason,
                           const char *content_type, const char *body)
{
    const char *cors = api_origin_allowed(conn->req)
                           ? "Access-Control-Allow-Origin: *\r\n"
                           : "";
    int n = snprintf(conn->resp, sizeof(conn->resp),
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: %s\r\n"
                     "Content-Length: %zu\r\n"
                     "%s"
                     "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
                     "Access-Control-Allow-Headers: Content-Type, Authorization\r\n"
                     "Connection: close\r\n"
                     "\r\n"
                     "%s",
                     code, reason, content_type, strlen(body), cors, body);

    if (n < 0 || (size_t)n >= sizeof(conn->resp)) {
        static const char fallback[] =
            "{\"ok\":false,\"error\":\"response too large\"}";
        n = snprintf(conn->resp, sizeof(conn->resp),
                     "HTTP/1.1 500 Internal Server Error\r\n"
                     "Content-Type: application/json\r\n"
                     "Content-Length: %zu\r\n"
                     "%s"
                     "Connection: close\r\n\r\n"
                     "%s",
                     strlen(fallback), cors, fallback);
    }
    conn->resp_len = n > 0 ? (size_t)n : 0;
    conn->resp_off = 0;
    conn->replied = 1;
}

void api_reply(api_conn *conn, int code, const char *reason,
                      const char *body)
{
    api_reply_type(conn, code, reason, "application/json", body);
}

int api_token_ok(const jnet_api *api, const char *req)
{
    const char *p;
    size_t len;
    size_t token_len;
    size_t i;
    unsigned char diff = 0;

    if (api->token[0] == '\0') {
        return 1;
    }
    p = api_header(req, "Authorization", &len);
    if (p == NULL || len < 7u || api_ascii_ieq(p, "Bearer ", 7u) == 0) {
        return 0;
    }
    p += 7;
    len -= 7u;
    token_len = strlen(api->token);
    if (len != token_len) {
        return 0;
    }
    for (i = 0; i < len; ++i) {
        diff |= (unsigned char)(p[i] ^ api->token[i]);
    }
    return diff == 0;
}

int api_content_length(const char *req, size_t *out)
{
    const char *p;
    size_t len = 0;
    size_t value = 0;
    size_t i;

    if (out == NULL) {
        return 0;
    }
    *out = 0;
    p = api_header(req, "Content-Length", &len);
    if (p == NULL) {
        return 1;
    }
    if (len == 0) {
        return 0;
    }
    for (i = 0; i < len; ++i) {
        if (p[i] < '0' || p[i] > '9') {
            return 0;
        }
        if (value > (SIZE_MAX - (size_t)(p[i] - '0')) / 10u) {
            return 0;
        }
        value = value * 10u + (size_t)(p[i] - '0');
    }
    *out = value;
    return 1;
}

int api_parse_id(const char *text, jnet_node_id *id)
{
    size_t i;

    if (text == NULL || strlen(text) != 64u) {
        return 0;
    }
    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        int hi;
        int lo;
        int a = text[i * 2u];
        int b = text[i * 2u + 1u];

        hi = a >= '0' && a <= '9' ? a - '0'
             : a >= 'a' && a <= 'f' ? a - 'a' + 10
             : a >= 'A' && a <= 'F' ? a - 'A' + 10
                                    : -1;
        lo = b >= '0' && b <= '9' ? b - '0'
             : b >= 'a' && b <= 'f' ? b - 'a' + 10
             : b >= 'A' && b <= 'F' ? b - 'A' + 10
                                    : -1;
        if (hi < 0 || lo < 0) {
            return 0;
        }
        id->bytes[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}
