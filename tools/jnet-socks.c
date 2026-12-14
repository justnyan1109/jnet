/*
 * Minimal SOCKS5-over-jnet proxy.
 *
 * Client mode listens for SOCKS5 CONNECT requests, opens a multiplexed JPRX
 * stream to an exit node over a jnet E2E session, and relays bytes. Exit mode
 * accepts JPRX streams from jnet peers, connects to the requested TCP target
 * and relays bytes back.
 *
 * This is an MVP for real-network tests: no SOCKS auth, CONNECT only, IPv4 /
 * IPv6 / domain targets, stop-and-wait per stream. It is not a production
 * proxy and the exit policy is "allow everything" by design.
 */

#ifndef _WIN32
#define _GNU_SOURCE
#endif

#include <jnet/jnet.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "cli_parse.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET js_sock;
#define JS_INVALID INVALID_SOCKET
#define js_close closesocket
#else
#include <sys/select.h>
#include <sys/socket.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <errno.h>
typedef int js_sock;
#define JS_INVALID (-1)
#define js_close close
#endif

#define JS_MAX_STREAMS 8
#define JS_MAX_FRAME 1200
#define JS_DATA_CHUNK 1024
#define JS_OUTBOX 64
#define JS_RETRY_MS 1000
#define JS_RETRIES 12

#define JS_MAGIC0 'J'
#define JS_MAGIC1 'P'
#define JS_MAGIC2 'R'
#define JS_MAGIC3 'X'
#define JS_VERSION 1u
#define JS_HEADER 14u

enum js_type {
    JS_CONNECT = 1,
    JS_CONNECT_OK = 2,
    JS_CONNECT_ERR = 3,
    JS_DATA = 4,
    JS_ACK = 5,
    JS_CLOSE = 6
};

typedef struct js_stream {
    int used;
    uint16_t id;
    js_sock fd;
    jnet_node_id peer;
    int established;
    int closing;
    int send_pending;
    uint32_t send_seq;
    uint8_t send_buf[JS_DATA_CHUNK];
    size_t send_len;
    jnet_time_ms send_at;
    unsigned retries;
    uint32_t recv_expected;
} js_stream;

typedef struct js_frame {
    int used;
    jnet_node_id dst;
    uint8_t data[JS_MAX_FRAME];
    size_t len;
} js_frame;

typedef struct js_state {
    jnet_node *node;
    jnet_reactor *reactor;
    jnet_io *io;
    js_sock listen_fd;
    int exit_mode;
    jnet_node_id exit_id;
    jnet_node_id self;
    js_stream streams[JS_MAX_STREAMS];
    js_frame outbox[JS_OUTBOX];
    size_t out_head;
    size_t out_tail;
    size_t out_count;
    uint16_t next_stream;
} js_state;

static jnet_time_ms js_now(void)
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

static void js_put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void js_put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint16_t js_get_u16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t js_get_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void js_print_id(const jnet_node_id *id, char out[65])
{
    static const char hex[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        out[i * 2u] = hex[id->bytes[i] >> 4];
        out[i * 2u + 1u] = hex[id->bytes[i] & 0x0fu];
    }
    out[JNET_NODE_ID_SIZE * 2u] = '\0';
}

static int js_parse_id(const char *text, jnet_node_id *id)
{
    size_t i;

    if (text == NULL || strlen(text) != JNET_NODE_ID_SIZE * 2u) {
        return 0;
    }
    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        int hi;
        int lo;
        char a = text[i * 2u];
        char b = text[i * 2u + 1u];

        if (a >= '0' && a <= '9') {
            hi = a - '0';
        } else if (a >= 'a' && a <= 'f') {
            hi = a - 'a' + 10;
        } else if (a >= 'A' && a <= 'F') {
            hi = a - 'A' + 10;
        } else {
            return 0;
        }
        if (b >= '0' && b <= '9') {
            lo = b - '0';
        } else if (b >= 'a' && b <= 'f') {
            lo = b - 'a' + 10;
        } else if (b >= 'A' && b <= 'F') {
            lo = b - 'A' + 10;
        } else {
            return 0;
        }
        id->bytes[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static int js_recv_exact(js_sock fd, uint8_t *buf, size_t len)
{
    size_t off = 0;

    while (off < len) {
        int n = (int)recv(fd, (char *)buf + off, (int)(len - off), 0);

        if (n <= 0) {
            return 0;
        }
        off += (size_t)n;
    }
    return 1;
}

static int js_send_all(js_sock fd, const uint8_t *buf, size_t len)
{
    size_t off = 0;

    while (off < len) {
        int n = (int)send(fd, (const char *)buf + off, (int)(len - off), 0);

        if (n <= 0) {
            return 0;
        }
        off += (size_t)n;
    }
    return 1;
}

static void js_socks_reply(js_sock fd, int ok)
{
    uint8_t reply[10];

    memset(reply, 0, sizeof(reply));
    reply[0] = 5;
    reply[1] = ok ? 0 : 5;
    reply[3] = 1; /* IPv4 0.0.0.0:0 */
    (void)js_send_all(fd, reply, sizeof(reply));
}

static js_stream *js_stream_new(js_state *st, const jnet_node_id *peer,
                                uint16_t id, js_sock fd, int established)
{
    size_t i;

    for (i = 0; i < JS_MAX_STREAMS; ++i) {
        js_stream *s = &st->streams[i];

        if (!s->used) {
            memset(s, 0, sizeof(*s));
            s->used = 1;
            s->id = id;
            s->peer = *peer;
            s->fd = fd;
            s->established = established;
            return s;
        }
    }
    return NULL;
}

static js_stream *js_stream_find(js_state *st, const jnet_node_id *peer,
                                 uint16_t id)
{
    size_t i;

    for (i = 0; i < JS_MAX_STREAMS; ++i) {
        js_stream *s = &st->streams[i];

        if (!s->used || s->id != id) {
            continue;
        }
        if (st->exit_mode &&
            !jnet_node_id_equal(&s->peer, peer)) {
            continue;
        }
        return s;
    }
    return NULL;
}

static void js_stream_free(js_stream *s)
{
    if (!s->used) {
        return;
    }
    if (s->fd != JS_INVALID) {
        js_close(s->fd);
    }
    memset(s, 0, sizeof(*s));
    s->fd = JS_INVALID;
}

static int js_queue(js_state *st, const jnet_node_id *dst,
                    const uint8_t *data, size_t len)
{
    js_frame *f;

    if (len > JS_MAX_FRAME || st->out_count >= JS_OUTBOX) {
        return 0;
    }
    f = &st->outbox[st->out_tail];
    memset(f, 0, sizeof(*f));
    f->used = 1;
    f->dst = *dst;
    memcpy(f->data, data, len);
    f->len = len;
    st->out_tail = (st->out_tail + 1u) % JS_OUTBOX;
    ++st->out_count;
    return 1;
}

static void js_queue_frame(js_state *st, const jnet_node_id *dst,
                           uint8_t type, uint16_t stream, uint32_t seq,
                           const uint8_t *payload, size_t payload_len)
{
    uint8_t frame[JS_MAX_FRAME];
    size_t len = JS_HEADER + payload_len;

    if (len > sizeof(frame) || payload_len > 0xffffu) {
        return;
    }
    frame[0] = JS_MAGIC0;
    frame[1] = JS_MAGIC1;
    frame[2] = JS_MAGIC2;
    frame[3] = JS_MAGIC3;
    frame[4] = JS_VERSION;
    frame[5] = type;
    js_put_u16(frame + 6, stream);
    js_put_u32(frame + 8, seq);
    js_put_u16(frame + 12, (uint16_t)payload_len);
    if (payload_len != 0) {
        memcpy(frame + JS_HEADER, payload, payload_len);
    }
    (void)js_queue(st, dst, frame, len);
}

static void js_drain_outbox(js_state *st)
{
    while (st->out_count != 0) {
        js_frame *f = &st->outbox[st->out_head];

        if (!f->used) {
            st->out_head = (st->out_head + 1u) % JS_OUTBOX;
            --st->out_count;
            continue;
        }
        {
            jnet_status status = jnet_node_send(st->node, &f->dst,
                                                f->data, f->len);

            if (status == JNET_ERR_FULL || status == JNET_ERR_AGAIN) {
                return;
            }
        }
        memset(f, 0, sizeof(*f));
        st->out_head = (st->out_head + 1u) % JS_OUTBOX;
        --st->out_count;
    }
}

static js_sock js_connect_target(const char *host, uint16_t port)
{
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    struct addrinfo *p;
    char service[8];
    js_sock fd = JS_INVALID;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(service, sizeof(service), "%u", (unsigned)port);
    if (getaddrinfo(host, service, &hints, &res) != 0 || res == NULL) {
        return JS_INVALID;
    }
    for (p = res; p != NULL; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd == JS_INVALID) {
            continue;
        }
        if (connect(fd, p->ai_addr, (int)p->ai_addrlen) == 0) {
            break;
        }
        js_close(fd);
        fd = JS_INVALID;
    }
    freeaddrinfo(res);
#ifdef TCP_NODELAY
    if (fd != JS_INVALID) {
        int one = 1;

        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY,
                         (const char *)&one, sizeof(one));
    }
#endif
    return fd;
}

static void js_handle_connect(js_state *st, const jnet_node_id *peer,
                              uint16_t id, const uint8_t *payload,
                              size_t payload_len)
{
    char host[256];
    uint16_t port;
    js_sock fd;
    js_stream *s;

    if (payload_len < 3u || payload[0] == 0 ||
        payload_len != (size_t)payload[0] + 3u) {
        js_queue_frame(st, peer, JS_CONNECT_ERR, id, 0, NULL, 0);
        return;
    }
    memcpy(host, payload + 1u, payload[0]);
    host[payload[0]] = '\0';
    port = js_get_u16(payload + 1u + payload[0]);
    fd = js_connect_target(host, port);
    if (fd == JS_INVALID) {
        printf("exit connect %s:%u failed\n", host, (unsigned)port);
        js_queue_frame(st, peer, JS_CONNECT_ERR, id, 0, NULL, 0);
        return;
    }
    s = js_stream_new(st, peer, id, fd, 1);
    if (s == NULL) {
        js_close(fd);
        js_queue_frame(st, peer, JS_CONNECT_ERR, id, 0, NULL, 0);
        return;
    }
    printf("exit stream=%u %s:%u ok\n", (unsigned)id, host, (unsigned)port);
    js_queue_frame(st, peer, JS_CONNECT_OK, id, 0, NULL, 0);
}

static void js_handle_frame(js_state *st, const jnet_node_id *peer,
                            const uint8_t *data, size_t len)
{
    uint8_t type;
    uint16_t id;
    uint32_t seq;
    uint16_t plen;
    const uint8_t *payload;
    js_stream *s;

    if (len < JS_HEADER || data[0] != JS_MAGIC0 || data[1] != JS_MAGIC1 ||
        data[2] != JS_MAGIC2 || data[3] != JS_MAGIC3 ||
        data[4] != JS_VERSION) {
        return;
    }
    type = data[5];
    id = js_get_u16(data + 6);
    seq = js_get_u32(data + 8);
    plen = js_get_u16(data + 12);
    if ((size_t)plen + JS_HEADER != len) {
        return;
    }
    payload = data + JS_HEADER;

    if (type == JS_CONNECT) {
        if (st->exit_mode) {
            js_handle_connect(st, peer, id, payload, plen);
        }
        return;
    }
    s = js_stream_find(st, peer, id);
    if (s == NULL) {
        return;
    }
    switch (type) {
    case JS_CONNECT_OK:
        if (!st->exit_mode && !s->established) {
            s->established = 1;
            js_socks_reply(s->fd, 1);
            printf("socks stream=%u connected\n", (unsigned)id);
        }
        break;
    case JS_CONNECT_ERR:
        if (!st->exit_mode && !s->established) {
            js_socks_reply(s->fd, 0);
            js_stream_free(s);
            printf("socks stream=%u refused\n", (unsigned)id);
        }
        break;
    case JS_DATA:
        if (s->established && seq == s->recv_expected) {
            if (!js_send_all(s->fd, payload, plen)) {
                js_queue_frame(st, &s->peer, JS_CLOSE, id, 0, NULL, 0);
                js_stream_free(s);
                break;
            }
            ++s->recv_expected;
        }
        js_queue_frame(st, &s->peer, JS_ACK, id, s->recv_expected, NULL, 0);
        break;
    case JS_ACK:
        if (s->send_pending && seq == s->send_seq) {
            s->send_pending = 0;
            s->retries = 0;
        }
        break;
    case JS_CLOSE:
        js_stream_free(s);
        break;
    default:
        break;
    }
}

static void js_on_session_message(void *ctx, const jnet_node_id *peer,
                                  const uint8_t *data, size_t len)
{
    js_state *st = (js_state *)ctx;

    js_handle_frame(st, peer, data, len);
}

static void js_on_message(void *ctx, const jnet_node_id *src,
                          const jnet_node_id *dst, const uint8_t *data,
                          size_t len)
{
    (void)ctx;
    (void)src;
    (void)dst;
    (void)data;
    (void)len;
}

static void js_accept(js_state *st)
{
    js_sock fd = accept(st->listen_fd, NULL, NULL);
    uint8_t head[4];
    uint8_t methods[255];
    uint8_t nmethods;
    uint8_t req[4];
    char host[256];
    uint16_t port = 0;
    js_stream *s;
    uint8_t connect_payload[260];
    size_t connect_len;
    size_t host_len;

    if (fd == JS_INVALID) {
        return;
    }
    if (!js_recv_exact(fd, head, 2) || head[0] != 5) {
        js_close(fd);
        return;
    }
    nmethods = head[1];
    if (nmethods == 0 || !js_recv_exact(fd, methods, nmethods)) {
        js_close(fd);
        return;
    }
    {
        size_t i;
        int noauth = 0;

        for (i = 0; i < nmethods; ++i) {
            if (methods[i] == 0) {
                noauth = 1;
            }
        }
        if (!noauth) {
            uint8_t no[] = {5, 0xff};
            (void)js_send_all(fd, no, sizeof(no));
            js_close(fd);
            return;
        }
    }
    {
        uint8_t ok[] = {5, 0};
        if (!js_send_all(fd, ok, sizeof(ok))) {
            js_close(fd);
            return;
        }
    }
    if (!js_recv_exact(fd, req, 4) || req[0] != 5 || req[1] != 1) {
        js_close(fd);
        return;
    }
    if (req[3] == 1) {
        uint8_t addr[4];

        if (!js_recv_exact(fd, addr, 4) ||
            inet_ntop(AF_INET, addr, host, sizeof(host)) == NULL) {
            js_close(fd);
            return;
        }
    } else if (req[3] == 3) {
        uint8_t n;

        if (!js_recv_exact(fd, &n, 1) || n == 0 ||
            !js_recv_exact(fd, (uint8_t *)host, n)) {
            js_close(fd);
            return;
        }
        host[n] = '\0';
    } else if (req[3] == 4) {
        uint8_t addr[16];

        if (!js_recv_exact(fd, addr, 16) ||
            inet_ntop(AF_INET6, addr, host, sizeof(host)) == NULL) {
            js_close(fd);
            return;
        }
    } else {
        js_close(fd);
        return;
    }
    {
        uint8_t p[2];

        if (!js_recv_exact(fd, p, 2)) {
            js_close(fd);
            return;
        }
        port = js_get_u16(p);
    }
    host_len = strlen(host);
    if (host_len > 255u) {
        js_close(fd);
        return;
    }
    connect_payload[0] = (uint8_t)host_len;
    memcpy(connect_payload + 1u, host, host_len);
    js_put_u16(connect_payload + 1u + host_len, port);
    connect_len = host_len + 3u;

    s = js_stream_new(st, &st->exit_id, st->next_stream++, fd, 0);
    if (s == NULL || s->id == 0) {
        js_socks_reply(fd, 0);
        if (s != NULL) {
            js_stream_free(s);
        } else {
            js_close(fd);
        }
        return;
    }
    printf("socks stream=%u %s:%u\n", (unsigned)s->id, host,
           (unsigned)port);
    js_queue_frame(st, &st->exit_id, JS_CONNECT, s->id, 0,
                   connect_payload, connect_len);
}

static void js_pump_stream(js_state *st, js_stream *s)
{
    uint8_t buf[JS_DATA_CHUNK];
    int n;

    if (!s->used || !s->established || s->send_pending || s->closing) {
        return;
    }
    n = (int)recv(s->fd, (char *)buf, (int)sizeof(buf), 0);
    if (n <= 0) {
        js_queue_frame(st, &s->peer, JS_CLOSE, s->id, 0, NULL, 0);
        s->closing = 1;
        js_stream_free(s);
        return;
    }
    memcpy(s->send_buf, buf, (size_t)n);
    s->send_len = (size_t)n;
    s->send_at = js_now();
    s->send_pending = 1;
    ++s->retries;
    js_queue_frame(st, &s->peer, JS_DATA, s->id, s->send_seq,
                   s->send_buf, s->send_len);
    ++s->send_seq;
}

static void js_retry(js_state *st, jnet_time_ms now)
{
    size_t i;

    for (i = 0; i < JS_MAX_STREAMS; ++i) {
        js_stream *s = &st->streams[i];

        if (!s->used || !s->send_pending) {
            continue;
        }
        if (now >= s->send_at && now - s->send_at < JS_RETRY_MS) {
            continue;
        }
        if (s->retries >= JS_RETRIES) {
            js_queue_frame(st, &s->peer, JS_CLOSE, s->id, 0, NULL, 0);
            js_stream_free(s);
            continue;
        }
        s->send_at = now;
        ++s->retries;
        js_queue_frame(st, &s->peer, JS_DATA, s->id, s->send_seq - 1u,
                       s->send_buf, s->send_len);
    }
}

static int js_parse_hostport(const char *text, char *host, size_t host_cap,
                             uint16_t *port)
{
    const char *colon;
    size_t n;

    if (text == NULL) {
        return 0;
    }
    colon = strrchr(text, ':');
    if (colon == NULL || colon == text) {
        return 0;
    }
    n = (size_t)(colon - text);
    if (n + 1u > host_cap) {
        return 0;
    }
    memcpy(host, text, n);
    host[n] = '\0';
    *port = cli_u16("host:port", colon + 1, 1, 65535);
    return *port != 0;
}

static void js_usage(const char *argv0)
{
    fprintf(stderr, "usage: %s --connect HOST:PORT (--exit | "
                    "--exit HEX64 --socks-listen HOST:PORT) [options]\n",
            argv0);
    fprintf(stderr, "  --connect HOST:PORT    bootstrap jnet peer\n");
    fprintf(stderr, "  --exit                 run as exit node\n");
    fprintf(stderr, "  --exit HEX64           exit node id (client mode)\n");
    fprintf(stderr, "  --socks-listen HOST:PORT  local SOCKS5 listener\n");
    fprintf(stderr, "  --seconds N            run time, default 60\n");
}

int main(int argc, char **argv)
{
    js_state st;
    jnet_identity identity;
    jnet_identity_config idcfg;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_node_config ncfg;
    jnet_node_peer_config peer;
    char peer_host[256];
    uint16_t peer_port = 0;
    uint16_t listen_port = 0;
    char listen_host[256];
    char exit_text[65];
    int have_peer = 0;
    int have_listen = 0;
    int seconds = 60;
    int i;
    jnet_time_ms start;
    jnet_time_ms now;

    setvbuf(stdout, NULL, _IONBF, 0);
    memset(&st, 0, sizeof(st));
    st.listen_fd = JS_INVALID;
    st.next_stream = 1;
    memset(&peer, 0, sizeof(peer));
    exit_text[0] = '\0';

    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--connect") == 0 && i + 1 < argc) {
            if (!js_parse_hostport(argv[++i], peer_host,
                                   sizeof(peer_host), &peer_port)) {
                js_usage(argv[0]);
                return 2;
            }
            have_peer = 1;
        } else if (strcmp(argv[i], "--exit") == 0) {
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                snprintf(exit_text, sizeof(exit_text), "%s", argv[++i]);
            } else {
                st.exit_mode = 1;
            }
        } else if (strcmp(argv[i], "--socks-listen") == 0 &&
                   i + 1 < argc) {
            if (!js_parse_hostport(argv[++i], listen_host,
                                   sizeof(listen_host), &listen_port)) {
                js_usage(argv[0]);
                return 2;
            }
            have_listen = 1;
        } else if (strcmp(argv[i], "--seconds") == 0 &&
                   i + 1 < argc) {
            seconds = cli_int("--seconds", argv[++i], 0, 31536000);
        } else {
            js_usage(argv[0]);
            return 2;
        }
    }
    if (!have_peer || (!st.exit_mode && (!have_listen || exit_text[0] == '\0'))) {
        js_usage(argv[0]);
        return 2;
    }
    if (seconds <= 0) {
        seconds = 60;
    }
    if (!st.exit_mode) {
        if (!js_parse_id(exit_text, &st.exit_id)) {
            fprintf(stderr, "bad exit id\n");
            return 2;
        }
    }

    if (jnet_net_init() != JNET_OK || jnet_crypto_init() != JNET_OK) {
        fprintf(stderr, "jnet init failed\n");
        return 1;
    }
    idcfg = jnet_identity_config_default();
    if (jnet_identity_generate(&identity, &idcfg) != JNET_OK) {
        fprintf(stderr, "identity failed\n");
        return 1;
    }
    st.self = identity.id;
    {
        char hex[65];

        js_print_id(&st.self, hex);
        printf("node=%s\n", hex);
        fflush(stdout);
    }

    if (jnet_reactor_create(&rcfg, &st.reactor) != JNET_OK) {
        fprintf(stderr, "reactor failed\n");
        return 1;
    }
    if (jnet_io_create("iocp", &st.io) != JNET_OK) {
        (void)jnet_io_create("poll", &st.io);
    }
    ncfg = jnet_node_config_default(&identity);
    ncfg.reactor = st.reactor;
    ncfg.io = st.io;
    ncfg.initial_peers = &peer;
    ncfg.initial_peer_count = 1;
    ncfg.on_message = js_on_message;
    ncfg.on_session_message = js_on_session_message;
    ncfg.ctx = &st;
    peer.host = peer_host;
    peer.port = peer_port;
    if (jnet_node_create(&ncfg, &st.node) != JNET_OK) {
        fprintf(stderr, "node create failed\n");
        return 1;
    }
    if (!st.exit_mode) {
        if (jnet_node_session_open(st.node, &st.exit_id) != JNET_OK) {
            /* It may fail before routing converges; jnet_node_send retries. */
        }
        st.listen_fd = socket(AF_INET, SOCK_STREAM, 0);
        if (st.listen_fd == JS_INVALID) {
            fprintf(stderr, "socket failed\n");
            return 1;
        }
        {
            struct sockaddr_in addr;
            int one = 1;

            memset(&addr, 0, sizeof(addr));
            addr.sin_family = AF_INET;
            addr.sin_port = htons(listen_port);
            if (inet_pton(AF_INET, listen_host, &addr.sin_addr) != 1) {
                addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            }
            (void)setsockopt(st.listen_fd, SOL_SOCKET, SO_REUSEADDR,
                             (const char *)&one, sizeof(one));
            if (bind(st.listen_fd, (struct sockaddr *)&addr,
                     sizeof(addr)) != 0 ||
                listen(st.listen_fd, 16) != 0) {
                fprintf(stderr, "socks listen failed\n");
                return 1;
            }
        }
        printf("socks=127.0.0.1:%u\n", (unsigned)listen_port);
    } else {
        printf("exit=1\n");
    }
    fflush(stdout);

    start = js_now();
    while ((now = js_now()) - start < (jnet_time_ms)seconds * 1000u) {
        jnet_node_tick(st.node, now);
        (void)jnet_reactor_run_once(st.reactor, 5);
        js_drain_outbox(&st);
        if (!st.exit_mode) {
            fd_set rfds;
            int maxfd = -1;
            struct timeval tv;
            size_t k;
            int ready;

            FD_ZERO(&rfds);
            FD_SET(st.listen_fd, &rfds);
            maxfd = (int)st.listen_fd;
            for (k = 0; k < JS_MAX_STREAMS; ++k) {
                js_stream *s = &st.streams[k];

                if (s->used && s->established && !s->send_pending &&
                    !s->closing && s->fd != JS_INVALID) {
                    FD_SET(s->fd, &rfds);
                    if ((int)s->fd > maxfd) {
                        maxfd = (int)s->fd;
                    }
                }
            }
            tv.tv_sec = 0;
            tv.tv_usec = 0;
            ready = select(maxfd + 1, &rfds, NULL, NULL, &tv);
            if (ready > 0) {
                if (FD_ISSET(st.listen_fd, &rfds)) {
                    js_accept(&st);
                }
                for (k = 0; k < JS_MAX_STREAMS; ++k) {
                    js_stream *s = &st.streams[k];

                    if (s->used && s->fd != JS_INVALID &&
                        FD_ISSET(s->fd, &rfds)) {
                        js_pump_stream(&st, s);
                    }
                }
            }
        } else {
            fd_set rfds;
            int maxfd = -1;
            struct timeval tv;
            size_t k;
            int ready;

            FD_ZERO(&rfds);
            for (k = 0; k < JS_MAX_STREAMS; ++k) {
                js_stream *s = &st.streams[k];

                if (s->used && s->established && !s->send_pending &&
                    !s->closing && s->fd != JS_INVALID) {
                    FD_SET(s->fd, &rfds);
                    if ((int)s->fd > maxfd) {
                        maxfd = (int)s->fd;
                    }
                }
            }
            if (maxfd >= 0) {
                tv.tv_sec = 0;
                tv.tv_usec = 0;
                ready = select(maxfd + 1, &rfds, NULL, NULL, &tv);
                if (ready > 0) {
                    for (k = 0; k < JS_MAX_STREAMS; ++k) {
                        js_stream *s = &st.streams[k];

                        if (s->used && s->fd != JS_INVALID &&
                            FD_ISSET(s->fd, &rfds)) {
                            js_pump_stream(&st, s);
                        }
                    }
                }
            }
        }
        js_retry(&st, now);
    }

    for (i = 0; i < (int)JS_MAX_STREAMS; ++i) {
        js_stream_free(&st.streams[i]);
    }
    if (st.listen_fd != JS_INVALID) {
        js_close(st.listen_fd);
    }
    jnet_node_destroy(st.node);
    jnet_io_destroy(st.io);
    jnet_reactor_destroy(st.reactor);
    jnet_identity_clear(&identity);
    jnet_net_cleanup();
    return 0;
}
