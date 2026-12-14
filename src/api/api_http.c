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

static int api_origin_allowed(const char *req)
{
    const char *p;
    const char *host;
    char origin[160];
    size_t len;
    unsigned a = 0;
    unsigned b = 0;
    unsigned c = 0;
    unsigned d = 0;

    p = strstr(req != NULL ? req : "", "\r\nOrigin: ");
    if (p == NULL) {
        p = strstr(req != NULL ? req : "", "\r\norigin: ");
    }
    if (p == NULL) {
        return 1; /* non-browser client: curl, jnetctl, tests */
    }
    p += 10;
    len = strcspn(p, "\r\n");
    if (len == 0 || len >= sizeof(origin)) {
        return 0;
    }
    memcpy(origin, p, len);
    origin[len] = '\0';
    if (strncmp(origin, "http://", 7) == 0) {
        host = origin + 7;
    } else if (strncmp(origin, "https://", 8) == 0) {
        host = origin + 8;
    } else {
        return 0;
    }
    if ((strncmp(host, "127.0.0.1", 9) == 0 ||
         strncmp(host, "localhost", 9) == 0) &&
        (host[9] == ':' || host[9] == '\0')) {
        return 1;
    }
    if (strncmp(host, "[::1]", 5) == 0 &&
        (host[5] == ':' || host[5] == '\0')) {
        return 1;
    }
    if (sscanf(host, "%u.%u.%u.%u", &a, &b, &c, &d) == 4) {
        if (a == 127 || a == 10 ||
            (a == 192 && b == 168) ||
            (a == 172 && b >= 16 && b <= 31)) {
            return 1;
        }
    }
    return 0;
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
    const char *end;
    size_t len;
    size_t token_len;
    size_t i;
    unsigned char diff = 0;

    if (api->token[0] == '\0') {
        return 1;
    }
    p = strstr(req, "\r\nAuthorization:");
    if (p == NULL) {
        p = strstr(req, "\r\nauthorization:");
    }
    if (p == NULL) {
        return 0;
    }
    p += strlen("\r\nAuthorization:");
    while (*p == ' ' || *p == '\t') {
        ++p;
    }
    if (strncmp(p, "Bearer ", 7) != 0) {
        return 0;
    }
    p += 7;
    end = strstr(p, "\r\n");
    len = end != NULL ? (size_t)(end - p) : strlen(p);
    token_len = strlen(api->token);
    if (len != token_len) {
        return 0;
    }
    for (i = 0; i < len; ++i) {
        diff |= (unsigned char)(p[i] ^ api->token[i]);
    }
    return diff == 0;
}

size_t api_content_length(const char *req)
{
    const char *p = strstr(req, "Content-Length:");

    if (p == NULL) {
        p = strstr(req, "content-length:");
    }
    if (p == NULL) {
        return 0;
    }
    p += strlen("Content-Length:");
    while (*p == ' ' || *p == '\t') {
        ++p;
    }
    return (size_t)strtoul(p, NULL, 10);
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
