#include "socks.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "jnet/address.h"
#include "jnet/profile.h"

#include "lwip/ip6_addr.h"
#include "lwip/pbuf.h"
#include "lwip/sys.h"
#include "lwip/tcp.h"
#include "lwip/priv/tcp_priv.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET sk_sock;
#define SK_INVALID INVALID_SOCKET
#define sk_close closesocket
#define sk_wouldblock() (WSAGetLastError() == WSAEWOULDBLOCK)
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int sk_sock;
#define SK_INVALID (-1)
#define sk_close close
#define sk_wouldblock() (errno == EAGAIN || errno == EWOULDBLOCK)
#endif

#define SOCKS_MAX_CONNS 32
#define SOCKS_C2S (64 * 1024)
/* Must cover the advertised lwIP receive window, since bytes are only
 * credited back after they have been written to the local socket. */
#define SOCKS_S2C (640 * 1024)
#define SOCKS_HDR 262
#define SOCKS_HANDSHAKE_TIMEOUT_MS 30000u

enum {
    SK_GREETING = 1,
    SK_REQUEST = 2,
    SK_CONNECTING = 3,
    SK_OPEN = 4
};

typedef struct sk_conn {
    int used;
    int dead;
    sk_sock fd;
    int stage;
    uint8_t hdr[SOCKS_HDR];
    size_t hdr_len;
    uint8_t target[16];
    uint16_t tport;
    struct tcp_pcb *pcb;
    uint8_t c2s[SOCKS_C2S];
    size_t c2s_len;
    size_t c2s_off;
    uint8_t *s2c;
    size_t s2c_len;
    size_t s2c_off;
    size_t s2c_unacked;
    int local_eof;
    int local_shut;
    int remote_eof;
    uint32_t opened_ms;
} sk_conn;

struct jnet_socks {
    jnet_netstack *ns;
    sk_sock listen_fd;
    sk_conn conns[SOCKS_MAX_CONNS];
};

static void sk_set_nonblock(sk_sock fd)
{
#ifdef _WIN32
    u_long on = 1;

    (void)ioctlsocket(fd, FIONBIO, &on);
#else
    int flags = fcntl(fd, F_GETFL, 0);

    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
#endif
}

#ifndef TCP_NODELAY
#define TCP_NODELAY 0x0001
#endif

static void sk_set_nodelay(sk_sock fd)
{
    int one = 1;

    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one,
                     sizeof(one));
}

static int sk_send_all(sk_sock fd, const uint8_t *buf, size_t len)
{
    size_t off = 0;

    while (off < len) {
        int n = (int)send(fd, (const char *)(buf + off), (int)(len - off), 0);

        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n < 0 && sk_wouldblock()) {
            return 0; /* partial */
        }
        return -1;
    }
    return 1;
}

static void sk_reply(sk_conn *c, uint8_t code)
{
    uint8_t reply[10] = { 5, code, 0, 1, 0, 0, 0, 0, 0, 0 };

    (void)sk_send_all(c->fd, reply, sizeof(reply));
}

static void sk_close_conn(jnet_socks *s, sk_conn *c)
{
    (void)s;
    if (!c->used) {
        return;
    }
    if (c->pcb != NULL) {
        tcp_arg(c->pcb, NULL);
        tcp_recv(c->pcb, NULL);
        tcp_sent(c->pcb, NULL);
        tcp_err(c->pcb, NULL);
        tcp_poll(c->pcb, NULL, 0);
        if (tcp_close(c->pcb) != ERR_OK) {
            tcp_abort(c->pcb);
        }
        c->pcb = NULL;
    }
    if (c->fd != SK_INVALID) {
        sk_close(c->fd);
    }
    free(c->s2c);
    memset(c, 0, sizeof(*c));
    c->fd = SK_INVALID;
}

static void sk_flush_c2s(sk_conn *c)
{
    if (c->pcb == NULL) {
        return;
    }
    while (c->c2s_off < c->c2s_len) {
        u16_t space = tcp_sndbuf(c->pcb);
        size_t n;
        err_t err;

        if (space == 0) {
            break;
        }
        n = c->c2s_len - c->c2s_off;
        if (n > space) {
            n = space;
        }
        err = tcp_write(c->pcb, c->c2s + c->c2s_off, (u16_t)n,
                        TCP_WRITE_FLAG_COPY);
        if (err == ERR_MEM) {
            break;
        }
        if (err != ERR_OK) {
            c->dead = 1;
            return;
        }
        c->c2s_off += n;
        (void)tcp_output(c->pcb);
    }
    if (c->c2s_off == c->c2s_len) {
        c->c2s_off = 0;
        c->c2s_len = 0;
    }
    if (c->local_eof && !c->local_shut && c->pcb != NULL &&
        c->c2s_len == 0) {
        (void)tcp_shutdown(c->pcb, 0, 1);
        c->local_shut = 1;
    }
}

static void sk_credit_raw(sk_conn *c, size_t credited)
{
    size_t credit = credited;

    if (c->pcb == NULL) {
        return;
    }
    while (credit != 0) {
        u16_t chunk = credit > 0xffffu ? 0xffffu : (u16_t)credit;

        tcp_recved(c->pcb, chunk);
        credit -= chunk;
    }
}

static void sk_credit(sk_conn *c, size_t credited)
{
    size_t credit = credited;

    if (c->pcb == NULL) {
        return;
    }
    if (credit > c->s2c_unacked) {
        credit = c->s2c_unacked;
    }
    c->s2c_unacked -= credit;
    sk_credit_raw(c, credit);
}

static void sk_flush_s2c(sk_conn *c)
{
    size_t credited = 0;

    while (c->s2c_off < c->s2c_len) {
        uint64_t t0 = JNET_PROF_T0();
        int n = (int)send(c->fd, (const char *)(c->s2c + c->s2c_off),
                          (int)(c->s2c_len - c->s2c_off), 0);

        JNET_PROF_TIME(JNET_PROF_SOCKS_IO, t0);
        if (n > 0) {
            JNET_PROF_ADD(JNET_PROF_SOCKS_IO, 1, (uint64_t)n);
            c->s2c_off += (size_t)n;
            credited += (size_t)n;
            continue;
        }
        if (n < 0 && sk_wouldblock()) {
            break;
        }
        c->dead = 1;
        break;
    }
    /*
     * Only now that bytes have actually left the relay do we credit them
     * back to the lwIP receive window. Crediting on receipt lets the sender
     * outrun the local socket and overflow the relay buffer.
     */
    if (credited != 0) {
        sk_credit(c, credited);
    }
    if (c->s2c_off == c->s2c_len) {
        c->s2c_off = 0;
        c->s2c_len = 0;
    }
    if (c->remote_eof && c->s2c_len == 0) {
        c->dead = 1;
    }
}

static void sk_pump_local(sk_conn *c)
{
    for (;;) {
        uint64_t t0;
        int n;

        if (c->local_eof || c->c2s_len >= sizeof(c->c2s)) {
            break;
        }
        t0 = JNET_PROF_T0();
        n = (int)recv(c->fd, (char *)(c->c2s + c->c2s_len),
                      (int)(sizeof(c->c2s) - c->c2s_len), 0);
        JNET_PROF_TIME(JNET_PROF_SOCKS_IO, t0);
        if (n > 0) {
            JNET_PROF_ADD(JNET_PROF_SOCKS_IO, 1, (uint64_t)n);
            c->c2s_len += (size_t)n;
            continue;
        }
        if (n == 0) {
            c->local_eof = 1;
            break;
        }
        if (sk_wouldblock()) {
            break;
        }
        c->dead = 1;
        return;
    }
    sk_flush_c2s(c);
}

static void sk_s2c_compact(sk_conn *c)
{
    if (c->s2c_off != 0) {
        size_t remain = c->s2c_len - c->s2c_off;

        memmove(c->s2c, c->s2c + c->s2c_off, remain);
        c->s2c_off = 0;
        c->s2c_len = remain;
    }
}

static err_t sk_cb_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p,
                        err_t err)
{
    sk_conn *c = (sk_conn *)arg;

    if (c == NULL || !c->used) {
        if (p != NULL) {
            pbuf_free(p);
        }
        return ERR_OK;
    }
    if (err != ERR_OK) {
        if (p != NULL) {
            pbuf_free(p);
        }
        c->dead = 1;
        return ERR_OK;
    }
    if (p == NULL) {
        c->remote_eof = 1;
        if (c->s2c_len == 0) {
            c->dead = 1;
        }
        return ERR_OK;
    }
    if (c->s2c == NULL) {
        JNET_PROF_ADD(JNET_PROF_SOCKS_DROP, 1, p->tot_len);
        pbuf_free(p);
        c->dead = 1;
        return ERR_OK;
    }
    /*
     * Fast path: when nothing is buffered and the pbuf is contiguous (the
     * usual case for PBUF_RAM input), write it straight to the local socket
     * and skip the pbuf -> s2c copy.
     */
    if (c->s2c_len == 0 && p->len == p->tot_len && p->tot_len != 0) {
        size_t off = 0;
        int failed = 0;

        while (off < p->tot_len) {
            uint64_t t0 = JNET_PROF_T0();
            int n = (int)send(c->fd, (const char *)p->payload + off,
                              (int)(p->tot_len - off), 0);

            JNET_PROF_TIME(JNET_PROF_SOCKS_IO, t0);
            if (n > 0) {
                JNET_PROF_ADD(JNET_PROF_SOCKS_IO, 1, (uint64_t)n);
                off += (size_t)n;
                continue;
            }
            if (n < 0 && sk_wouldblock()) {
                break;
            }
            failed = 1;
            break;
        }
        if (!failed && off < p->tot_len) {
            size_t rem = p->tot_len - off;

            memcpy(c->s2c, (const uint8_t *)p->payload + off, rem);
            c->s2c_len = rem;
            c->s2c_off = 0;
            c->s2c_unacked = rem;
        }
        sk_credit_raw(c, off);
        pbuf_free(p);
        if (failed) {
            c->dead = 1;
        }
        tcp_ack_now(pcb);
        (void)tcp_output(pcb);
        return ERR_OK;
    }
    if (c->s2c_len + p->tot_len > SOCKS_S2C) {
        sk_s2c_compact(c);
    }
    if (c->s2c_len + p->tot_len > SOCKS_S2C) {
        JNET_PROF_ADD(JNET_PROF_SOCKS_DROP, 1, p->tot_len);
        pbuf_free(p);
        c->dead = 1;
        return ERR_OK;
    }
    (void)pbuf_copy_partial(p, c->s2c + c->s2c_len, p->tot_len, 0);
    c->s2c_len += p->tot_len;
    c->s2c_unacked += p->tot_len;
    pbuf_free(p);
    sk_flush_s2c(c);
    /*
     * Deliver an ACK for every received segment instead of lwIP's delayed ACK.
     * Over a high-latency overlay the delayed ACK inflates the sender's RTT
     * estimate and keeps its congestion window small.
     */
    tcp_ack_now(pcb);
    (void)tcp_output(pcb);
    return ERR_OK;
}

static err_t sk_cb_sent(void *arg, struct tcp_pcb *pcb, u16_t len)
{
    sk_conn *c = (sk_conn *)arg;

    (void)pcb;
    (void)len;
    if (c != NULL && c->used) {
        sk_flush_c2s(c);
    }
    return ERR_OK;
}

static void sk_cb_err(void *arg, err_t err)
{
    sk_conn *c = (sk_conn *)arg;

    (void)err;
    if (c != NULL) {
        if (c->stage == SK_CONNECTING) {
            sk_reply(c, 5); /* connection refused */
        }
        c->pcb = NULL;
        c->dead = 1;
    }
}

static err_t sk_cb_poll(void *arg, struct tcp_pcb *pcb)
{
    sk_conn *c = (sk_conn *)arg;

    (void)pcb;
    if (c != NULL && c->used) {
        sk_flush_c2s(c);
    }
    return ERR_OK;
}

static err_t sk_cb_connected(void *arg, struct tcp_pcb *pcb, err_t err)
{
    sk_conn *c = (sk_conn *)arg;

    (void)pcb;
    if (c == NULL || !c->used) {
        return ERR_OK;
    }
    if (err != ERR_OK) {
        if (c->stage == SK_CONNECTING) {
            sk_reply(c, 5); /* connection refused */
        }
        c->dead = 1;
        return ERR_OK;
    }
    c->stage = SK_OPEN;
    sk_reply(c, 0);
    sk_flush_c2s(c);
    return ERR_OK;
}

static int sk_parse_hex_id(const char *text, size_t len, jnet_node_id *id)
{
    size_t i;

    if (len != JNET_NODE_ID_SIZE * 2u) {
        return 0;
    }
    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        int hi;
        int lo;

        if (text[i * 2u] >= '0' && text[i * 2u] <= '9') hi = text[i * 2u] - '0';
        else if (text[i * 2u] >= 'a' && text[i * 2u] <= 'f') hi = text[i * 2u] - 'a' + 10;
        else if (text[i * 2u] >= 'A' && text[i * 2u] <= 'F') hi = text[i * 2u] - 'A' + 10;
        else return 0;
        if (text[i * 2u + 1u] >= '0' && text[i * 2u + 1u] <= '9') lo = text[i * 2u + 1u] - '0';
        else if (text[i * 2u + 1u] >= 'a' && text[i * 2u + 1u] <= 'f') lo = text[i * 2u + 1u] - 'a' + 10;
        else if (text[i * 2u + 1u] >= 'A' && text[i * 2u + 1u] <= 'F') lo = text[i * 2u + 1u] - 'A' + 10;
        else return 0;
        id->bytes[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static int sk_resolve(jnet_socks *s, const uint8_t *host, size_t hlen,
                      uint8_t out[16])
{
    static const char suffix[] = ".pk.jnet";
    size_t suffix_len = sizeof(suffix) - 1u;
    jnet_node_id id;

    if (hlen > suffix_len &&
        memcmp(host + hlen - suffix_len, suffix, suffix_len) == 0) {
        hlen -= suffix_len;
    }
    if (!sk_parse_hex_id((const char *)host, hlen, &id)) {
        return 0;
    }
    if (jnet_address_ipv6(&id, out) != JNET_OK) {
        return 0;
    }
    return jnet_netstack_map(s->ns, out, &id) == JNET_OK;
}

static void sk_start_connect(jnet_socks *s, sk_conn *c)
{
    struct tcp_pcb *pcb;
    ip6_addr_t addr;
    err_t err;

    if (jnet_netstack_node_for(s->ns, c->target) == NULL) {
        sk_reply(c, 4); /* host unreachable / not mapped */
        c->dead = 1;
        return;
    }
    pcb = tcp_new_ip6();
    if (pcb == NULL) {
        sk_reply(c, 1);
        c->dead = 1;
        return;
    }
    tcp_arg(pcb, c);
    tcp_recv(pcb, sk_cb_recv);
    tcp_sent(pcb, sk_cb_sent);
    tcp_err(pcb, sk_cb_err);
    tcp_poll(pcb, sk_cb_poll, 4);
    memset(&addr, 0, sizeof(addr));
    memcpy(addr.addr, c->target, 16);
    err = tcp_connect(pcb, &addr, c->tport, sk_cb_connected);
    if (err != ERR_OK) {
        tcp_arg(pcb, NULL);
        tcp_abort(pcb);
        sk_reply(c, 4);
        c->dead = 1;
        return;
    }
    c->pcb = pcb;
    c->stage = SK_CONNECTING;
}

static void sk_handle(jnet_socks *s, sk_conn *c)
{
    if (c->stage == SK_GREETING) {
        int n;

        while (c->hdr_len < sizeof(c->hdr)) {
            n = recv(c->fd, (char *)(c->hdr + c->hdr_len),
                     (int)(sizeof(c->hdr) - c->hdr_len), 0);
            if (n > 0) {
                c->hdr_len += (size_t)n;
                continue;
            }
            if (n == 0) {
                c->dead = 1;
                return;
            }
            if (sk_wouldblock()) {
                break;
            }
            c->dead = 1;
            return;
        }
        if (c->hdr_len < 2u) {
            return;
        }
        if (c->hdr[0] != 5u || c->hdr[1] == 0u) {
            c->dead = 1;
            return;
        }
        if (c->hdr_len < 2u + c->hdr[1]) {
            return;
        }
        if (sk_send_all(c->fd, (const uint8_t *)"\x05\x00", 2) < 0) {
            c->dead = 1;
            return;
        }
        c->hdr_len = 0;
        c->stage = SK_REQUEST;
        return;
    }
    if (c->stage == SK_REQUEST) {
        int n;

        while (c->hdr_len < sizeof(c->hdr)) {
            n = recv(c->fd, (char *)(c->hdr + c->hdr_len),
                     (int)(sizeof(c->hdr) - c->hdr_len), 0);
            if (n > 0) {
                c->hdr_len += (size_t)n;
                continue;
            }
            if (n == 0) {
                c->dead = 1;
                return;
            }
            if (sk_wouldblock()) {
                break;
            }
            c->dead = 1;
            return;
        }
        if (c->hdr_len < 4u || c->hdr[0] != 5u || c->hdr[1] != 1u) {
            if (c->hdr_len >= 4u) {
                sk_reply(c, 7); /* command not supported */
                c->dead = 1;
            }
            return;
        }
        {
            uint8_t atyp = c->hdr[3];
            size_t need = 0;
            uint16_t port;

            if (atyp == 1u) {
                need = 4u + 4u + 2u;
            } else if (atyp == 4u) {
                need = 4u + 16u + 2u;
            } else if (atyp == 3u) {
                if (c->hdr_len < 5u) {
                    return;
                }
                need = 4u + 1u + c->hdr[4] + 2u;
            } else {
                sk_reply(c, 8);
                c->dead = 1;
                return;
            }
            if (c->hdr_len < need) {
                return;
            }
            if (atyp == 3u) {
                if (!sk_resolve(s, c->hdr + 5, c->hdr[4], c->target)) {
                    sk_reply(c, 4);
                    c->dead = 1;
                    return;
                }
                port = (uint16_t)(((uint16_t)c->hdr[5 + c->hdr[4]] << 8) |
                                  c->hdr[6 + c->hdr[4]]);
            } else if (atyp == 4u) {
                memcpy(c->target, c->hdr + 4, 16);
                port = (uint16_t)(((uint16_t)c->hdr[20] << 8) | c->hdr[21]);
            } else {
                sk_reply(c, 8); /* IPv4 targets are not supported here */
                c->dead = 1;
                return;
            }
            c->tport = port;
            c->hdr_len = 0;
            sk_start_connect(s, c);
        }
        return;
    }
    if (c->stage == SK_CONNECTING || c->stage == SK_OPEN) {
        sk_pump_local(c);
        sk_flush_s2c(c);
    }
}

static void sk_accept(jnet_socks *s)
{
    for (;;) {
        sk_sock fd = accept(s->listen_fd, NULL, NULL);
        size_t i;

        if (fd == SK_INVALID) {
            return;
        }
        sk_set_nonblock(fd);
        sk_set_nodelay(fd);
        for (i = 0; i < SOCKS_MAX_CONNS; ++i) {
            sk_conn *c = &s->conns[i];

            if (!c->used) {
                memset(c, 0, sizeof(*c));
                c->s2c = (uint8_t *)malloc(SOCKS_S2C);
                if (c->s2c == NULL) {
                    break;
                }
                c->used = 1;
                c->fd = fd;
                c->stage = SK_GREETING;
                c->opened_ms = sys_now();
                fd = SK_INVALID;
                break;
            }
        }
        if (fd != SK_INVALID) {
            sk_close(fd);
        }
    }
}

jnet_socks *jnet_socks_create(jnet_netstack *ns, const char *host,
                              uint16_t port)
{
    jnet_socks *s;
    struct sockaddr_in addr;
    sk_sock fd;
    int one = 1;

    if (ns == NULL) {
        return NULL;
    }
    s = (jnet_socks *)calloc(1, sizeof(*s));
    if (s == NULL) {
        return NULL;
    }
    s->ns = ns;
    s->listen_fd = SK_INVALID;
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == SK_INVALID) {
        free(s);
        return NULL;
    }
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one,
                     sizeof(one));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (host != NULL && strcmp(host, "0.0.0.0") == 0) {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    }
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, 16) != 0) {
        sk_close(fd);
        free(s);
        return NULL;
    }
    sk_set_nonblock(fd);
    s->listen_fd = fd;
    for (size_t i = 0; i < SOCKS_MAX_CONNS; ++i) {
        s->conns[i].fd = SK_INVALID;
    }
    return s;
}

void jnet_socks_poll(jnet_socks *s)
{
    size_t i;
    uint32_t now;

    if (s == NULL) {
        return;
    }
    sk_accept(s);
    now = sys_now();
    for (i = 0; i < SOCKS_MAX_CONNS; ++i) {
        sk_conn *c = &s->conns[i];

        if (!c->used) {
            continue;
        }
        if (!c->dead && c->stage != SK_OPEN &&
            (uint32_t)(now - c->opened_ms) > SOCKS_HANDSHAKE_TIMEOUT_MS) {
            if (c->stage == SK_CONNECTING) {
                sk_reply(c, 5);
            }
            c->dead = 1;
        }
        if (!c->dead) {
            sk_handle(s, c);
        }
        if (c->dead) {
            sk_close_conn(s, c);
        }
    }
}

void jnet_socks_destroy(jnet_socks *s)
{
    size_t i;

    if (s == NULL) {
        return;
    }
    for (i = 0; i < SOCKS_MAX_CONNS; ++i) {
        if (s->conns[i].used) {
            sk_close_conn(s, &s->conns[i]);
        }
    }
    if (s->listen_fd != SK_INVALID) {
        sk_close(s->listen_fd);
    }
    free(s);
}
