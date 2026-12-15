/*
 * jnet-attach: companion-peer gateway for an ESP/classic attachment.
 *
 * One full jnet node (normal identity) plus a classic attachment listener:
 *
 *   ESP --JATTACH--> this peer --jnet--> remote peers/exit
 *   remote jnet stream --JEXIT--> this peer --JATTACH--> ESP --TCP--> LAN
 *
 * For the first host prototype, ESP->peer requests are dialed as local TCP
 * targets (the peer acts as the exit). Remote jnet->LAN requests carry a
 * signed JEXIT grant which is forwarded to the ESP for verification.
 */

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
#include <mmsystem.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#define AT_MAX_STREAMS 8
#define AT_MAX_BRIDGES 8
#define AT_BUF 1200u
#define AT_HEADER_MAX 512u

typedef struct tcp_relay tcp_relay;
typedef struct jnet_in jnet_in;

typedef struct attach_gateway {
    jnet_node *node;
    jnet_reactor *reactor;
    jnet_io *io;
    jnet_tcp_listener *listener;
    jnet_tcp_conn *conn;
    jnet_attach *attach;
    jnet_identity attach_id;
    int attach_ready;
    int allow_tcp;

    jnet_in *incoming[AT_MAX_STREAMS];
    jnet_attach_bridge *bridges[AT_MAX_BRIDGES];
    tcp_relay *relays[AT_MAX_STREAMS];
} attach_gateway;

struct jnet_in {
    jnet_node_stream *stream;
    jnet_attach_bridge *bridge;
    uint8_t header[AT_HEADER_MAX];
    size_t header_len;
    int ready;
};

struct tcp_relay {
    jnet_attach_stream *stream;
    jnet_socket sock;
    int connecting;
    int connected;
    int closed;
    uint8_t to_sock[AT_BUF];
    size_t to_sock_len;
    uint8_t to_attach[AT_BUF];
    size_t to_attach_len;
};

static jnet_time_ms at_now(void)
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

static void usage(const char *argv0)
{
    fprintf(stderr,
            "usage: %s [--listen PORT] [--attach-listen PORT] [--connect H:P]\n"
            "          [--allow-tcp] [--attach-bind-any] [--bind-any]\n"
            "          [--discover|--no-discover] [--seconds N]\n",
            argv0);
    fprintf(stderr,
            "  --listen PORT         jnet node listen port (0 = ephemeral)\n");
    fprintf(stderr,
            "  --attach-listen PORT  classic attachment TCP port (default 7610)\n");
    fprintf(stderr,
            "  --attach-bind-any     bind the attachment listener on all interfaces\n");
    fprintf(stderr,
            "  --bind-any            bind the jnet node listener on all interfaces\n");
    fprintf(stderr,
            "  --discover            announce and discover LAN peers (UDP %u)\n",
            (unsigned)JNET_DISCOVERY_PORT);
    fprintf(stderr,
            "  --no-discover         disable LAN discovery/broadcast\n");
    fprintf(stderr,
            "  --connect HOST:PORT   bootstrap mesh peer (repeatable)\n");
    fprintf(stderr,
            "  --allow-tcp           allow ESP->peer TCP targets (lab only)\n");
    fprintf(stderr,
            "  --seconds N           run time, 0 = forever\n");
}

static int parse_hostport(const char *text, char *host, size_t cap,
                          uint16_t *port)
{
    const char *colon = strrchr(text, ':');

    if (colon == NULL || colon == text || (size_t)(colon - text) >= cap) {
        return 0;
    }
    memcpy(host, text, (size_t)(colon - text));
    host[colon - text] = '\0';
    *port = cli_u16("connect port", colon + 1, 1, 65535);
    return 1;
}

static void id_hex(const jnet_node_id *id, char out[65])
{
    static const char hex[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        out[i * 2u] = hex[id->bytes[i] >> 4];
        out[i * 2u + 1u] = hex[id->bytes[i] & 0x0fu];
    }
    out[64] = '\0';
}

static jnet_attach_bridge *add_bridge(attach_gateway *gw,
                                      jnet_attach_stream *as,
                                      jnet_node_stream *js)
{
    jnet_attach_bridge_config cfg = jnet_attach_bridge_config_default();
    jnet_attach_bridge *bridge = NULL;
    size_t i;

    cfg.attach = as;
    cfg.stream = js;
    if (jnet_attach_bridge_create(&cfg, &bridge) != JNET_OK) {
        return NULL;
    }
    for (i = 0; i < AT_MAX_BRIDGES; ++i) {
        if (gw->bridges[i] == NULL) {
            gw->bridges[i] = bridge;
            return bridge;
        }
    }
    jnet_attach_bridge_destroy(bridge);
    return NULL;
}

static int open_attach_to_esp(attach_gateway *gw, const jnet_exit_request *req,
                              jnet_in *in)
{
    jnet_attach_stream *as = NULL;

    if (!gw->attach_ready || gw->attach == NULL) {
        return 0;
    }
    if (jnet_attach_open(gw->attach, req->target, req->port,
                         req->has_grant ? &req->grant : NULL, &as) != JNET_OK) {
        return 0;
    }
    in->bridge = add_bridge(gw, as, in->stream);
    if (in->bridge == NULL) {
        jnet_attach_stream_free(as);
        return 0;
    }
    return 1;
}

static void on_node_stream(void *ctx, const jnet_node_id *peer,
                           jnet_node_stream *stream)
{
    attach_gateway *gw = (attach_gateway *)ctx;
    size_t i;

    (void)peer;
    for (i = 0; i < AT_MAX_STREAMS; ++i) {
        if (gw->incoming[i] == NULL) {
            jnet_in *in = (jnet_in *)calloc(1, sizeof(*in));

            if (in == NULL) {
                break;
            }
            in->stream = stream;
            gw->incoming[i] = in;
            if (jnet_node_stream_accept(stream) != JNET_OK) {
                free(in);
                gw->incoming[i] = NULL;
            }
            return;
        }
    }
    (void)jnet_node_stream_reject(stream);
}

static int resolve_ipv4(const char *host, char *out, size_t cap)
{
    struct in_addr addr;
    struct addrinfo hints;
    struct addrinfo *res = NULL;

    if (inet_pton(AF_INET, host, &addr) == 1) {
        snprintf(out, cap, "%s", host);
        return 0;
    }
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, NULL, &hints, &res) != 0 || res == NULL) {
        return -1;
    }
    if (getnameinfo(res->ai_addr, res->ai_addrlen, out, (socklen_t)cap, NULL, 0,
                    NI_NUMERICHOST) != 0) {
        freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);
    return 0;
}

static tcp_relay *relay_new(attach_gateway *gw, jnet_attach_stream *as,
                            const char *host, uint16_t port)
{
    tcp_relay *relay;
    jnet_status status;
    char ip[64];

    if (!gw->allow_tcp) {
        return NULL;
    }
    if (resolve_ipv4(host, ip, sizeof(ip)) != 0) {
        return NULL;
    }
    relay = (tcp_relay *)calloc(1, sizeof(*relay));
    if (relay == NULL) {
        return NULL;
    }
    relay->sock = jnet_socket_create_tcp();
    relay->stream = as;
    if (relay->sock == JNET_SOCKET_INVALID) {
        free(relay);
        return NULL;
    }
    if (jnet_socket_set_nonblock(relay->sock, 1) != JNET_OK) {
        jnet_socket_close(relay->sock);
        free(relay);
        return NULL;
    }
    (void)jnet_socket_set_nodelay(relay->sock, 1);
    status = jnet_socket_connect_start(relay->sock, ip, port);
    if (status == JNET_OK) {
        relay->connected = 1;
    } else if (status == JNET_ERR_AGAIN) {
        relay->connecting = 1;
    } else {
        jnet_socket_close(relay->sock);
        free(relay);
        return NULL;
    }
    return relay;
}

static int on_esp_open(void *ctx, jnet_attach_stream *stream, const char *host,
                       uint16_t port, const jnet_attach_grant *grant)
{
    attach_gateway *gw = (attach_gateway *)ctx;
    tcp_relay *relay;
    size_t i;

    (void)grant;
    relay = relay_new(gw, stream, host, port);
    if (relay == NULL) {
        printf("attach open %s:%u rejected (tcp disabled or connect)\n", host,
               (unsigned)port);
        fflush(stdout);
        return 0;
    }
    for (i = 0; i < AT_MAX_STREAMS; ++i) {
        if (gw->relays[i] == NULL) {
            gw->relays[i] = relay;
            printf("attach open %s:%u -> local tcp\n", host, (unsigned)port);
            fflush(stdout);
            return 1;
        }
    }
    jnet_socket_close(relay->sock);
    free(relay);
    return 0;
}

static jnet_status on_attach_send(void *ctx, const uint8_t *data, size_t len)
{
    attach_gateway *gw = (attach_gateway *)ctx;

    if (gw->conn == NULL) {
        return JNET_ERR_AGAIN;
    }
    return jnet_tcp_conn_send(gw->conn, data, len);
}

static void on_attach_message(void *ctx, const jnet_node_id *peer,
                              const uint8_t *data, size_t len)
{
    attach_gateway *gw = (attach_gateway *)ctx;

    (void)peer;
    if (gw->attach != NULL) {
        jnet_attach_input(gw->attach, data, len);
    }
}

static void on_attach_state(void *ctx, const jnet_node_id *peer,
                            int established)
{
    attach_gateway *gw = (attach_gateway *)ctx;
    jnet_attach_config cfg;

    (void)peer;
    if (!established) {
        printf("attach link state: down\n");
        fflush(stdout);
        return;
    }
    if (gw->attach != NULL) {
        return;
    }
    cfg = jnet_attach_config_default();
    cfg.send = on_attach_send;
    cfg.ctx = gw;
    cfg.on_open = on_esp_open;
    cfg.initiator = 0;
    if (jnet_attach_create(&cfg, &gw->attach) != JNET_OK) {
        return;
    }
    gw->attach_ready = 1;
    printf("attachment link established\n");
    fflush(stdout);
}

static void drop_incoming(attach_gateway *gw, size_t idx)
{
    jnet_in *in = gw->incoming[idx];
    size_t i;

    if (in == NULL) {
        return;
    }
    if (in->bridge != NULL) {
        for (i = 0; i < AT_MAX_BRIDGES; ++i) {
            if (gw->bridges[i] == in->bridge) {
                gw->bridges[i] = NULL;
                break;
            }
        }
        jnet_attach_bridge_destroy(in->bridge);
        in->bridge = NULL;
    }
    jnet_node_stream_free(in->stream);
    free(in);
    gw->incoming[idx] = NULL;
}

static void detach_gateway(attach_gateway *gw)
{
    size_t i;

    gw->attach_ready = 0;
    for (i = 0; i < AT_MAX_STREAMS; ++i) {
        if (gw->relays[i] != NULL) {
            jnet_socket_close(gw->relays[i]->sock);
            jnet_attach_stream_free(gw->relays[i]->stream);
            free(gw->relays[i]);
            gw->relays[i] = NULL;
        }
        drop_incoming(gw, i);
    }
    if (gw->attach != NULL) {
        jnet_attach_destroy(gw->attach);
        gw->attach = NULL;
    }
}

static void on_attach_close(void *ctx, const jnet_node_id *peer, int error)
{
    attach_gateway *gw = (attach_gateway *)ctx;

    (void)peer;
    detach_gateway(gw);
    /* jnet_tcp destroys the connection after this callback returns. */
    gw->conn = NULL;
    printf("attach link closed (error=%d)\n", error);
    fflush(stdout);
}

static void on_accept(void *ctx, jnet_socket socket)
{
    attach_gateway *gw = (attach_gateway *)ctx;
    jnet_tcp_conn_config cfg;

    if (gw->conn != NULL) {
        /* The ESP reconnects after a reboot long before its stale socket
         * times out, so the newest connection wins the single attach slot. */
        jnet_tcp_conn_destroy(gw->conn);
        gw->conn = NULL;
        detach_gateway(gw);
        printf("replacing stale attach link\n");
        fflush(stdout);
    }
    memset(&cfg, 0, sizeof(cfg));
    cfg.reactor = gw->reactor;
    cfg.io = gw->io;
    cfg.identity = &gw->attach_id;
    cfg.initiator = 0;
    cfg.kem_alg = JNET_ALG_KEM_X25519;
    cfg.on_message = on_attach_message;
    cfg.on_state = on_attach_state;
    cfg.on_close = on_attach_close;
    cfg.ctx = gw;
    if (jnet_tcp_conn_create(&cfg, socket, &gw->conn) != JNET_OK) {
        printf("attach conn create failed\n");
        fflush(stdout);
        jnet_socket_close(socket);
        return;
    }
}

static void tick_incoming(attach_gateway *gw)
{
    size_t i;

    for (i = 0; i < AT_MAX_STREAMS; ++i) {
        jnet_in *in = gw->incoming[i];
        size_t got = 0;
        size_t cap;
        jnet_exit_request req;
        size_t used = 0;
        jnet_status status;

        if (in == NULL || in->ready) {
            continue;
        }
        /* Read the target/grant header byte by byte so payload that follows
         * the header stays queued for the bridge. */
        cap = in->header_len < AT_HEADER_MAX ? 1u : 0u;
        if (cap > 0 &&
            jnet_node_stream_recv(in->stream, in->header + in->header_len,
                                  cap, &got) == JNET_OK) {
            in->header_len += got;
        }
        if (in->header_len < JNET_EXIT_HEADER) {
            continue;
        }
        status = jnet_exit_decode(in->header, in->header_len, &req, &used);
        if (status != JNET_OK && in->header_len < AT_HEADER_MAX) {
            /* The grant is variable-length; keep reading until the header
             * either decodes or reaches the bounded maximum. */
            continue;
        }
        if (status != JNET_OK || used > in->header_len) {
            fprintf(stderr, "bad JEXIT request\n");
            jnet_node_stream_reject(in->stream);
            drop_incoming(gw, i);
            continue;
        }
        if (!open_attach_to_esp(gw, &req, in)) {
            fprintf(stderr, "JEXIT %s:%u rejected: no attachment\n",
                    req.target, (unsigned)req.port);
            jnet_node_stream_reject(in->stream);
            drop_incoming(gw, i);
            continue;
        }
        in->ready = 1;
    }
}

static void tick_relays(attach_gateway *gw)
{
    size_t i;

    for (i = 0; i < AT_MAX_STREAMS; ++i) {
        tcp_relay *relay = gw->relays[i];
        uint8_t buf[AT_BUF];
        size_t got = 0;
        size_t sent = 0;

        if (relay == NULL) {
            continue;
        }
        if (relay->connecting) {
            jnet_status status = jnet_socket_connect_finish(relay->sock);

            if (status == JNET_OK) {
                relay->connecting = 0;
                relay->connected = 1;
            } else if (status != JNET_ERR_AGAIN) {
                relay->closed = 1;
            }
        }
        if (!relay->connected || relay->closed) {
            if (relay->closed) {
                jnet_socket_close(relay->sock);
                /* Tell the ESP the stream is gone, otherwise its relay slot
                 * never sees CLOSED and leaks after every session. */
                (void)jnet_attach_close(relay->stream);
                jnet_attach_stream_free(relay->stream);
                free(relay);
                gw->relays[i] = NULL;
            }
            continue;
        }
        if (relay->to_sock_len != 0) {
            unsigned k;

            for (k = 0; k < 16u && relay->to_sock_len != 0; ++k) {
                sent = 0;
                if (jnet_socket_write(relay->sock, relay->to_sock,
                                      relay->to_sock_len, &sent) != JNET_OK ||
                    sent == 0) {
                    break;
                }
                memmove(relay->to_sock, relay->to_sock + sent,
                        relay->to_sock_len - sent);
                relay->to_sock_len -= sent;
            }
        }
        if (relay->to_attach_len != 0) {
            unsigned k;

            for (k = 0; k < 16u && relay->to_attach_len != 0; ++k) {
                sent = 0;
                if (jnet_attach_send(relay->stream, relay->to_attach,
                                     relay->to_attach_len, &sent) != JNET_OK ||
                    sent == 0) {
                    break;
                }
                memmove(relay->to_attach, relay->to_attach + sent,
                        relay->to_attach_len - sent);
                relay->to_attach_len -= sent;
            }
        }
        if (relay->to_sock_len == 0) {
            unsigned k;

            for (k = 0; k < 16u && relay->to_sock_len == 0; ++k) {
                got = 0;
                if (jnet_attach_recv(relay->stream, buf, sizeof(buf), &got) !=
                    JNET_OK) {
                    break;
                }
                sent = 0;
                if (jnet_socket_write(relay->sock, buf, got, &sent) != JNET_OK ||
                    sent < got) {
                    if (sent > got) {
                        sent = got;
                    }
                    memcpy(relay->to_sock, buf + sent, got - sent);
                    relay->to_sock_len = got - sent;
                    break;
                }
            }
        }
        if (relay->to_attach_len == 0) {
            unsigned k;

            for (k = 0; k < 16u && relay->to_attach_len == 0; ++k) {
                got = 0;
                if (jnet_socket_read(relay->sock, buf, sizeof(buf), &got) !=
                    JNET_OK) {
                    break;
                }
                if (got == 0) {
                    relay->closed = 1;
                    break;
                }
                sent = 0;
                if (jnet_attach_send(relay->stream, buf, got, &sent) !=
                        JNET_OK ||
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
        if (jnet_attach_stream_get_state(relay->stream) == JNET_ATTACH_CLOSED ||
            jnet_attach_stream_get_state(relay->stream) == JNET_ATTACH_RESET) {
            relay->closed = 1;
        }
    }
}

static void tick_incoming_cleanup(attach_gateway *gw)
{
    size_t i;

    for (i = 0; i < AT_MAX_STREAMS; ++i) {
        jnet_in *in = gw->incoming[i];

        if (in == NULL) {
            continue;
        }
        if (jnet_node_stream_get_state(in->stream) ==
                JNET_NODE_STREAM_CLOSED ||
            jnet_node_stream_get_state(in->stream) ==
                JNET_NODE_STREAM_RESET) {
            drop_incoming(gw, i);
        }
    }
}

static void tick_bridges(attach_gateway *gw)
{
    size_t i;

    for (i = 0; i < AT_MAX_BRIDGES; ++i) {
        jnet_attach_bridge *bridge = gw->bridges[i];

        if (bridge == NULL) {
            continue;
        }
        jnet_attach_bridge_tick(bridge, at_now());
        if (jnet_attach_bridge_done(bridge)) {
            size_t j;

            for (j = 0; j < AT_MAX_STREAMS; ++j) {
                if (gw->incoming[j] != NULL &&
                    gw->incoming[j]->bridge == bridge) {
                    gw->incoming[j]->bridge = NULL;
                }
            }
            jnet_attach_bridge_destroy(bridge);
            gw->bridges[i] = NULL;
        }
    }
}

static void on_discovered_peer(void *ctx, const jnet_discovery_peer *peer)
{
    attach_gateway *gw = (attach_gateway *)ctx;
    size_t i;
    size_t count;

    if (peer->type != JNET_DISCOVERY_TYPE_FULL || peer->port == 0) {
        return;
    }
    count = jnet_node_peer_stats_count(gw->node);
    for (i = 0; i < count; ++i) {
        jnet_node_peer_stats stats;

        if (jnet_node_peer_stats_get(gw->node, i, &stats) == JNET_OK &&
            memcmp(stats.id.bytes, peer->id.bytes, JNET_NODE_ID_SIZE) == 0) {
            return;
        }
    }
    printf("discovered peer %s:%u, connecting\n", peer->ip,
           (unsigned)peer->port);
    fflush(stdout);
    if (jnet_node_connect(gw->node, peer->ip, peer->port) == JNET_OK) {
        printf("connected to discovered peer %s:%u (attach=%s)\n", peer->ip,
               (unsigned)peer->port,
               peer->attach_port != 0 ? "yes" : "no");
    } else {
        fprintf(stderr, "connect to discovered peer %s:%u failed\n", peer->ip,
                (unsigned)peer->port);
    }
    fflush(stdout);
}

int main(int argc, char **argv)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity_config attach_idcfg = jnet_identity_config_classic();
    jnet_identity mesh_id;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_node_config ncfg;
    jnet_tcp_listener_config lcfg;
    jnet_discovery_config dcfg;
    jnet_discovery *disc = NULL;
    attach_gateway gw;
    uint16_t listen_port = 0;
    uint16_t attach_port = 7610;
    int attach_bind_any = 0;
    int bind_any = 0;
    int discover = 0;
    int seconds = 0;
    char *peer_hosts[16];
    uint16_t peer_ports[16];
    size_t peer_count = 0;
    size_t i;
    jnet_time_ms start;
    int rc = 1;

    memset(&gw, 0, sizeof(gw));
    memset(&mesh_id, 0, sizeof(mesh_id));

    for (i = 1; i < (size_t)argc; ++i) {
        if (strcmp(argv[i], "--listen") == 0 && i + 1 < (size_t)argc) {
            listen_port = cli_u16("--listen", argv[++i], 0, 65535);
        } else if (strcmp(argv[i], "--attach-listen") == 0 &&
                   i + 1 < (size_t)argc) {
            attach_port = cli_u16("--attach-listen", argv[++i], 1, 65535);
        } else if (strcmp(argv[i], "--attach-bind-any") == 0) {
            attach_bind_any = 1;
        } else if (strcmp(argv[i], "--bind-any") == 0) {
            bind_any = 1;
        } else if (strcmp(argv[i], "--discover") == 0) {
            discover = 1;
        } else if (strcmp(argv[i], "--no-discover") == 0) {
            discover = 0;
        } else if (strcmp(argv[i], "--connect") == 0 &&
                   i + 1 < (size_t)argc) {
            char host[256];
            uint16_t port = 0;

            if (peer_count >= 16 ||
                !parse_hostport(argv[++i], host, sizeof(host), &port)) {
                usage(argv[0]);
                return 2;
            }
            peer_hosts[peer_count] =
                (char *)malloc(strlen(host) + 1u);
            if (peer_hosts[peer_count] == NULL) {
                return 1;
            }
            memcpy(peer_hosts[peer_count], host, strlen(host) + 1u);
            peer_ports[peer_count] = port;
            ++peer_count;
        } else if (strcmp(argv[i], "--allow-tcp") == 0) {
            gw.allow_tcp = 1;
        } else if (strcmp(argv[i], "--seconds") == 0 &&
                   i + 1 < (size_t)argc) {
            seconds = cli_int("--seconds", argv[++i], 0, 31536000);
        } else if (strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    if (jnet_net_init() != JNET_OK || jnet_crypto_init() != JNET_OK) {
        return 1;
    }
    if (jnet_identity_generate(&mesh_id, &idcfg) != JNET_OK ||
        jnet_identity_generate(&gw.attach_id, &attach_idcfg) != JNET_OK) {
        goto done;
    }
    if (jnet_reactor_create(&rcfg, &gw.reactor) != JNET_OK ||
        jnet_io_create("poll", &gw.io) != JNET_OK) {
        goto done;
    }
    ncfg = jnet_node_config_default(&mesh_id);
    ncfg.bind_any = (uint8_t)bind_any;
    ncfg.reactor = gw.reactor;
    ncfg.io = gw.io;
    ncfg.on_stream_open = on_node_stream;
    ncfg.ctx = &gw;
    if (jnet_node_create(&ncfg, &gw.node) != JNET_OK) {
        goto done;
    }
    if (jnet_node_listen(gw.node, listen_port, &listen_port) != JNET_OK) {
        goto done;
    }
    for (i = 0; i < peer_count; ++i) {
        if (jnet_node_connect(gw.node, peer_hosts[i], peer_ports[i]) !=
            JNET_OK) {
            goto done;
        }
    }

    memset(&lcfg, 0, sizeof(lcfg));
    lcfg.reactor = gw.reactor;
    lcfg.io = gw.io;
    lcfg.port = attach_port;
    lcfg.backlog = 4;
    lcfg.bind_any = attach_bind_any;
    lcfg.on_accept = on_accept;
    lcfg.ctx = &gw;
    if (jnet_tcp_listen_config(&lcfg, &gw.listener, &attach_port) != JNET_OK) {
        goto done;
    }
    if (discover) {
        dcfg = jnet_discovery_config_default(jnet_node_local_id(gw.node),
                                             listen_port);
        dcfg.attach_port = attach_bind_any ? attach_port : 0;
        dcfg.type = JNET_DISCOVERY_TYPE_FULL;
        dcfg.on_peer = on_discovered_peer;
        dcfg.ctx = &gw;
        if (jnet_discovery_create(&dcfg, &disc) != JNET_OK) {
            fprintf(stderr, "discovery init failed\n");
            goto done;
        }
        printf("discovery=on udp=%u\n", (unsigned)JNET_DISCOVERY_PORT);
        fflush(stdout);
    }

    {
        char node_hex[65];

        id_hex(jnet_node_local_id(gw.node), node_hex);
        printf("node=%s listen=%u\n", node_hex, (unsigned)listen_port);
    }
    printf("attach=%s:%u classic\n",
           attach_bind_any ? "0.0.0.0" : "127.0.0.1",
           (unsigned)attach_port);
    fflush(stdout);
    if (gw.allow_tcp) {
        printf("warning: --allow-tcp enabled, ESP can request local TCP "
               "targets\n");
    }

    start = at_now();
#ifdef _WIN32
    /* poll() timeouts are rounded up to the system timer tick (15.6 ms) by
     * default, which caps the relay at one 1200-byte frame per tick. */
    (void)timeBeginPeriod(1);
#endif
    for (;;) {
        jnet_time_ms now = at_now();

        (void)jnet_node_tick(gw.node, now);
        if (disc != NULL) {
            jnet_discovery_tick(disc, now);
        }
        (void)jnet_reactor_run_once(gw.reactor, 5);
        if (gw.attach != NULL) {
            jnet_attach_tick(gw.attach, now);
        }
        tick_incoming(&gw);
        tick_relays(&gw);
        tick_bridges(&gw);
        tick_incoming_cleanup(&gw);
        if (seconds != 0 && now - start >= (jnet_time_ms)seconds * 1000u) {
            break;
        }
    }
    rc = 0;

done:
#ifdef _WIN32
    (void)timeEndPeriod(1);
#endif
    jnet_discovery_destroy(disc);
    for (i = 0; i < AT_MAX_STREAMS; ++i) {
        if (gw.relays[i] != NULL) {
            jnet_socket_close(gw.relays[i]->sock);
            free(gw.relays[i]);
        }
        if (gw.incoming[i] != NULL) {
            jnet_node_stream_free(gw.incoming[i]->stream);
            free(gw.incoming[i]);
        }
    }
    for (i = 0; i < AT_MAX_BRIDGES; ++i) {
        jnet_attach_bridge_destroy(gw.bridges[i]);
    }
    jnet_attach_destroy(gw.attach);
    if (gw.conn != NULL) {
        jnet_tcp_conn_destroy(gw.conn);
    }
    if (gw.listener != NULL) {
        jnet_tcp_listener_destroy(gw.listener);
    }
    jnet_node_destroy(gw.node);
    jnet_io_destroy(gw.io);
    jnet_reactor_destroy(gw.reactor);
    jnet_identity_clear(&gw.attach_id);
    jnet_identity_clear(&mesh_id);
    for (i = 0; i < peer_count; ++i) {
        free(peer_hosts[i]);
    }
    jnet_net_cleanup();
    return rc;
}
