#include "jnet/stun.h"

#include <stdio.h>
#include <string.h>

#include "jnet/crypto.h"
#include "jnet/net.h"
#include "jnet/reactor.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <time.h>
#endif

#define STUN_MAGIC 0x2112A442u
#define STUN_BINDING_REQUEST 0x0001u
#define STUN_BINDING_RESPONSE 0x0101u
#define STUN_ATTR_MAPPED 0x0001u
#define STUN_ATTR_XOR_MAPPED 0x0020u

static jnet_time_ms stun_now_ms(void)
{
#ifdef _WIN32
    return (jnet_time_ms)GetTickCount64();
#else
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (jnet_time_ms)ts.tv_sec * 1000u +
           (jnet_time_ms)(ts.tv_nsec / 1000000);
#endif
}

static uint16_t stun_rd16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t stun_rd32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static void stun_wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void stun_format_ipv4(uint32_t address, char *ip, size_t cap)
{
    (void)snprintf(ip, cap, "%u.%u.%u.%u", (unsigned)(address >> 24),
                   (unsigned)((address >> 16) & 0xFFu),
                   (unsigned)((address >> 8) & 0xFFu),
                   (unsigned)(address & 0xFFu));
}

jnet_status jnet_stun_parse(const uint8_t *data, size_t len,
                            const uint8_t transaction[12], char *ip,
                            size_t ip_cap, uint16_t *mapped_port)
{
    size_t msg_len;
    size_t pos;
    int have_legacy = 0;
    uint16_t legacy_port = 0;
    uint32_t legacy_addr = 0;

    if (data == NULL || transaction == NULL || ip == NULL ||
        mapped_port == NULL || ip_cap < 16u || len < 20u) {
        return JNET_ERR_INVALID;
    }
    if (stun_rd16(data) != STUN_BINDING_RESPONSE ||
        stun_rd32(data + 4) != STUN_MAGIC ||
        memcmp(data + 8, transaction, 12) != 0) {
        return JNET_ERR_PROTOCOL;
    }
    msg_len = stun_rd16(data + 2);
    if (msg_len + 20u != len) {
        return JNET_ERR_PROTOCOL;
    }
    pos = 20;
    while (pos + 4u <= len) {
        uint16_t type = stun_rd16(data + pos);
        uint16_t alen = stun_rd16(data + pos + 2u);
        size_t next = pos + 4u + ((alen + 3u) & ~3u);

        if (pos + 4u + alen > len) {
            return JNET_ERR_PROTOCOL;
        }
        if (type == STUN_ATTR_XOR_MAPPED && alen >= 8u &&
            data[pos + 4u + 1u] == 1u) {
            uint16_t port = (uint16_t)(stun_rd16(data + pos + 6u) ^ 0x2112u);
            uint32_t addr = stun_rd32(data + pos + 8u) ^ STUN_MAGIC;

            *mapped_port = port;
            stun_format_ipv4(addr, ip, ip_cap);
            return JNET_OK;
        }
        if (type == STUN_ATTR_MAPPED && alen >= 8u &&
            data[pos + 4u + 1u] == 1u) {
            have_legacy = 1;
            legacy_port = stun_rd16(data + pos + 6u);
            legacy_addr = stun_rd32(data + pos + 8u);
        }
        pos = next;
    }
    if (have_legacy) {
        *mapped_port = legacy_port;
        stun_format_ipv4(legacy_addr, ip, ip_cap);
        return JNET_OK;
    }
    return JNET_ERR_NOT_FOUND;
}

typedef struct stun_query_ctx {
    int done;
    jnet_status status;
    uint8_t transaction[12];
    char *ip;
    size_t ip_cap;
    uint16_t *mapped_port;
    const char *server_ip;
    uint16_t server_port;
    jnet_socket socket_fd;
} stun_query_ctx;

static void stun_read_cb(void *ctx, jnet_reactor_handle handle, int events)
{
    stun_query_ctx *q = (stun_query_ctx *)ctx;
    uint8_t buffer[2048];
    char source[64];
    uint16_t source_port = 0;
    size_t len = 0;

    (void)handle;
    if (events & JNET_REACTOR_ERROR) {
        q->status = JNET_ERR_IO;
        q->done = 1;
        return;
    }
    if (!(events & JNET_REACTOR_READ)) {
        return;
    }
    while (!q->done) {
        jnet_status status = jnet_socket_recvfrom_addr(
            q->socket_fd, buffer, sizeof(buffer), &len, source, sizeof(source),
            &source_port);
        if (status != JNET_OK) {
            return;
        }
        if (source_port != q->server_port ||
            strcmp(source, q->server_ip) != 0) {
            continue;
        }
        q->status = jnet_stun_parse(buffer, len, q->transaction, q->ip,
                                    q->ip_cap, q->mapped_port);
        q->done = 1;
    }
}

static jnet_status stun_resolve_ipv4(const char *server, char *ip,
                                     size_t ip_cap)
{
    struct addrinfo hints;
    struct addrinfo *result = NULL;
    const struct sockaddr_in *addr;
    int rc;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    rc = getaddrinfo(server, NULL, &hints, &result);
    if (rc != 0 || result == NULL ||
        result->ai_addrlen < sizeof(struct sockaddr_in)) {
        if (result != NULL) {
            freeaddrinfo(result);
        }
        return JNET_ERR_NOT_FOUND;
    }
    addr = (const struct sockaddr_in *)(const void *)result->ai_addr;
    if (inet_ntop(AF_INET, &addr->sin_addr, ip, (socklen_t)ip_cap) == NULL) {
        freeaddrinfo(result);
        return JNET_ERR_IO;
    }
    freeaddrinfo(result);
    return JNET_OK;
}

jnet_status jnet_stun_query(const char *server, uint16_t port,
                            jnet_time_ms timeout_ms, char *ip, size_t ip_cap,
                            uint16_t *mapped_port)
{
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_reactor *reactor = NULL;
    jnet_socket socket_fd = JNET_SOCKET_INVALID;
    jnet_reactor_handle handle = 0;
    stun_query_ctx q;
    uint8_t request[20];
    char resolved[64];
    uint16_t bound = 0;
    jnet_time_ms deadline;
    jnet_status status;

    if (server == NULL || port == 0 || ip == NULL || mapped_port == NULL ||
        ip_cap < 16u) {
        return JNET_ERR_INVALID;
    }
    if (jnet_net_init() != JNET_OK) {
        return JNET_ERR_IO;
    }
    status = stun_resolve_ipv4(server, resolved, sizeof(resolved));
    if (status != JNET_OK) {
        return status;
    }
    memset(&q, 0, sizeof(q));
    q.ip = ip;
    q.ip_cap = ip_cap;
    q.mapped_port = mapped_port;
    q.server_ip = resolved;
    q.server_port = port;
    if (jnet_crypto_random(q.transaction, sizeof(q.transaction)) != JNET_OK) {
        return JNET_ERR_IO;
    }
    request[0] = 0;
    request[1] = (uint8_t)STUN_BINDING_REQUEST;
    request[2] = 0;
    request[3] = 0;
    stun_wr32(request + 4, STUN_MAGIC);
    memcpy(request + 8, q.transaction, sizeof(q.transaction));

    socket_fd = jnet_socket_create_udp();
    if (socket_fd == JNET_SOCKET_INVALID) {
        return JNET_ERR_IO;
    }
    q.socket_fd = socket_fd;
    if (jnet_socket_set_nonblock(socket_fd, 1) != JNET_OK ||
        jnet_socket_bind_any(socket_fd, 0, &bound) != JNET_OK ||
        jnet_socket_sendto(socket_fd, request, sizeof(request), resolved,
                           port) != JNET_OK) {
        jnet_socket_close(socket_fd);
        return JNET_ERR_IO;
    }
    if (jnet_reactor_create(&rcfg, &reactor) != JNET_OK) {
        jnet_socket_close(socket_fd);
        return JNET_ERR_NOMEM;
    }
    if (jnet_reactor_add(reactor, socket_fd, JNET_REACTOR_READ, stun_read_cb,
                         &q, &handle) != JNET_OK) {
        jnet_reactor_destroy(reactor);
        jnet_socket_close(socket_fd);
        return JNET_ERR_IO;
    }
    deadline = stun_now_ms() + (timeout_ms != 0 ? timeout_ms : 1000u);
    while (!q.done && stun_now_ms() < deadline) {
        (void)jnet_reactor_run_once(reactor, 50);
    }
    if (!q.done) {
        status = JNET_ERR_TIMEOUT;
    } else {
        status = q.status;
    }
    (void)jnet_reactor_remove(reactor, handle);
    jnet_reactor_destroy(reactor);
    jnet_socket_close(socket_fd);
    return status;
}
