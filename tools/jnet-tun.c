/*
 * jnet-tun: portable layer-3 tunnel over jnet.
 *
 * Reads IPv6 packets from a TUN device and sends them to the jnet node whose
 * overlay IPv6 address matches the packet destination; decrypted packets from
 * peers are written back to the TUN device. Reliability is intentionally left
 * to the transport above the tunnel (normally host TCP), matching the
 * Yggdrasil/Ironwood packet-overlay model.
 */

#include <jnet/jnet.h>
#include <jnet/tun.h>
#include <jnet/address.h>
#include <jnet/api.h>
#include <jnet/session.h>
#include <jnet/identity_file.h>
#include <jnet/profile.h>
#include <jnet/trace.h>

#include "jnet_config.h"
#include <jnet/json.h>

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "cli_parse.h"
#include "jnet_tun_plane.h"

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/wait.h>
#include <unistd.h>
#endif

#define TUN_MAX_PEERS 16

static volatile sig_atomic_t g_tun_stop;

static void tun_stop_signal(int sig)
{
    (void)sig;
    g_tun_stop = 1;
}

#ifndef _WIN32
static int install_tun_routes(const char *name, const char *self_ipv6,
                              const char *prefix)
{
    uint8_t addr[16];
    const uint8_t *addr_ptr = NULL;
    jnet_status status;

    if (self_ipv6 != NULL && self_ipv6[0] != '\0' &&
        jnet_address_ipv6_parse(self_ipv6, addr) == JNET_OK) {
        addr_ptr = addr;
    }
    status = jnet_route_os_install(name, addr_ptr, prefix);
    if (status != JNET_OK) {
        fprintf(stderr,
                "warning: cannot install route %s on %s (needs root/CAP_NET_ADMIN)\n",
                prefix, name);
        return -1;
    }
    printf("route=%s dev %s\n", prefix, name);
    return 0;
}

static void remove_tun_routes(const char *name, const char *self_ipv6,
                              const char *prefix)
{
    uint8_t addr[16];
    const uint8_t *addr_ptr = NULL;

    if (self_ipv6 != NULL && self_ipv6[0] != '\0' &&
        jnet_address_ipv6_parse(self_ipv6, addr) == JNET_OK) {
        addr_ptr = addr;
    }
    (void)jnet_route_os_remove(name, addr_ptr, prefix);
}
#endif

static void format_prefix(const uint8_t prefix[16], uint8_t bits,
                          char *out, size_t cap)
{
    if (jnet_route_os_format_prefix(prefix, bits, out, cap) != JNET_OK) {
        snprintf(out, cap, "600::/7");
    }
}

typedef struct tun_state {
    jnet_reactor *reactor;
    jnet_io *io;
    jnet_node *node;
    jnet_node_id self;
    uint8_t self_ipv6[16];
    jnet_tun *tun;
    jnet_tun_plane *plane;
    jnet_tun_plane_cfg plane_cfg;
} tun_state;

static jnet_time_ms tun_now_ms(void)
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

static void print_id(const jnet_node_id *id, char out[65])
{
    static const char hex[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        out[i * 2u] = hex[id->bytes[i] >> 4];
        out[i * 2u + 1u] = hex[id->bytes[i] & 0x0fu];
    }
    out[JNET_NODE_ID_SIZE * 2u] = '\0';
}

static void format_ipv6(const uint8_t addr[16], char out[64])
{
    (void)jnet_address_ipv6_format(addr, out, 64);
}

static void on_peer(void *ctx, const jnet_node_id *peer, int up)
{
    tun_state *st = (tun_state *)ctx;

    if (st->plane != NULL) {
        jnet_tun_plane_on_peer(st->plane, peer, up);
    }
}

static void on_session_message(void *ctx, const jnet_node_id *peer,
                               const uint8_t *data, size_t len)
{
    tun_state *st = (tun_state *)ctx;

    if (st->plane != NULL) {
        jnet_tun_plane_on_message(st->plane, peer, data, len);
    }
}

static void tun_on_discovered(void *ctx, const jnet_discovery_peer *peer)
{
    tun_state *st = (tun_state *)ctx;
    size_t count;
    size_t i;

    if (peer == NULL || peer->type != JNET_DISCOVERY_TYPE_FULL ||
        peer->port == 0) {
        return;
    }
    count = jnet_node_peer_stats_count(st->node);
    for (i = 0; i < count; ++i) {
        jnet_node_peer_stats stats;

        if (jnet_node_peer_stats_get(st->node, i, &stats) == JNET_OK &&
            memcmp(stats.id.bytes, peer->id.bytes, JNET_NODE_ID_SIZE) == 0) {
            return;
        }
    }
    if (jnet_node_connect(st->node, peer->ip, peer->port) == JNET_OK) {
        printf("discovered peer %s:%u\n", peer->ip, (unsigned)peer->port);
        fflush(stdout);
    }
}

static int identity_file_exists(const char *path)
{
    FILE *fp;

    if (path == NULL) {
        return 0;
    }
    fp = fopen(path, "rb");
    if (fp == NULL) {
        return 0;
    }
    fclose(fp);
    return 1;
}

static void usage(const char *prog)
{
    fprintf(stderr,
        "usage: %s [--listen PORT] [--connect HOST:PORT ...]\n"        "          [--tun NAME] [--mtu N] [--seconds N]\n"
        "          [--map IPV6=NODE_ID ...] [--map4 A.B.C.D=NODE_ID ...]\n"
        "          [--exit NODE_ID] [--exit-secret SECRET]\n"
        "          [--exit-allow NODE_ID ...] [--exit-deny NODE_ID ...]\n"
        "          [--id PATH]\n"
        "          [--install-routes]\n"
        "          [--config PATH] [--api-http HOST:PORT] [--api-unix PATH]\n"
        "          [--api-token TOKEN]\n"
        "          [--cover-ms N] [--cover-size N]\n"
        "          [--path-delay-ms N]\n"
        "          [--transport tcp|udp|quic|tls] [--routing ironwood|tree_dht|tree_flood]\n"
        "          [--blocklist PATH] [--auto-punch]\n"
        "          [--discover|--no-discover]\n"
        "          [--stun-server HOST:PORT]\n"
        "  Example:\n"
        "    %s --listen 7500 --tun jnet0\n"
        "  IPv4 internet exit:\n"
        "    client: %s --connect HOST:PORT --tun jnet0 --exit <id> "
        "--exit-secret s\n"
        "    exit:   %s --listen 7500 --tun jnet0 --exit-secret s "
        "--exit-allow <id>\n",
        prog, prog, prog, prog);
}

int main(int argc, char **argv)
{
    static tun_state st;
    jnet_identity identity;
    jnet_identity_config idcfg;
    jnet_identity_file_config fcfg;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_node_config ncfg;
    jnet_node_peer_config peers[TUN_MAX_PEERS];
    size_t peer_count = 0;
    jnet_tun_config tcfg;
    jnet_tool_config file_cfg;
    const char *config_path = NULL;
    uint16_t listen_port = 0;
    int seconds = 0;
    const char *id_path = NULL;
    const char *passphrase;
    uint16_t mtu = 1280;
#ifdef _WIN32
    const char *tun_name = "jnet";
#else
    const char *tun_name = "jnet%d";
#endif
    char api_http_host[256] = "";
    uint16_t api_http_port = 0;
    char api_unix[512] = "";
    char api_token[512] = "";
    uint32_t cover_interval_ms = 0;
    uint16_t cover_size = 512;
    uint32_t path_delay_max_ms = 0;
    jnet_transport_kind transport = JNET_TRANSPORT_TCP;
    jnet_node_routing routing = JNET_NODE_ROUTING_IRONWOOD;
    int have_transport = 0;
    int have_routing = 0;
    char blocklist[512] = "";
    int have_blocklist = 0;
    int auto_punch_flag = -1;
    char stun_host[256] = "";
    uint16_t stun_port = 0;
    int have_stun = 0;
    int install_routes = 0;
    jnet_api *api = NULL;
    jnet_discovery_config dcfg;
    jnet_discovery *disc = NULL;
    uint16_t listen_bound = 0;
    int discover = 0;
    jnet_time_ms start;
    jnet_time_ms now;
    int i;
    char idtext[65];
    char ipv6text[64];
    char tun_actual[32] = "";
    char route_prefix[80] = "600::/7";
    int have_ipv6 = 0;

    memset(&st, 0, sizeof(st));
    memset(&tcfg, 0, sizeof(tcfg));
    memset(peers, 0, sizeof(peers));
    jnet_tool_config_init(&file_cfg);
    jnet_tun_plane_cfg_init(&st.plane_cfg);

    /* Load JSON first, then let explicit CLI flags override it. */
    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
            config_path = argv[++i];
        }
    }
    if (config_path != NULL) {
        char err[160];

        if (!jnet_tool_config_load(config_path, &file_cfg, err, sizeof(err))) {
            fprintf(stderr, "config: %s\n", err);
            return 2;
        }
        if (file_cfg.have_listen) {
            listen_port = file_cfg.listen_port;
        }
        if (file_cfg.have_seconds) {
            seconds = file_cfg.seconds;
        }
        if (file_cfg.have_discovery) {
            discover = file_cfg.discovery;
        }
        if (file_cfg.have_identity) {
            id_path = file_cfg.identity;
        }
        if (file_cfg.have_mtu) {
            mtu = file_cfg.mtu;
        }
        if (file_cfg.have_tun_name) {
            tun_name = file_cfg.tun_name;
        }
        if (file_cfg.have_install_routes) {
            install_routes = file_cfg.install_routes;
        }
        if (file_cfg.have_exit) {
            if (!jnet_tun_plane_cfg_set_exit(&st.plane_cfg,
                                             file_cfg.exit_id)) {
                fprintf(stderr, "config: bad tun.exit\n");
                return 2;
            }
        }
        if (file_cfg.have_exit_secret && file_cfg.exit_secret[0] != '\0') {
            if (!jnet_tun_plane_cfg_set_exit_secret(&st.plane_cfg,
                                                    file_cfg.exit_secret)) {
                fprintf(stderr, "config: bad tun.exit_secret\n");
                return 2;
            }
        }
        for (i = 0; i < (int)file_cfg.exit_allow_count; ++i) {
            if (!jnet_tun_plane_cfg_add_exit_rule(&st.plane_cfg,
                                                  file_cfg.exit_allow[i], 0)) {
                fprintf(stderr, "config: bad tun.exit_allow\n");
                return 2;
            }
        }
        for (i = 0; i < (int)file_cfg.exit_deny_count; ++i) {
            if (!jnet_tun_plane_cfg_add_exit_rule(&st.plane_cfg,
                                                  file_cfg.exit_deny[i], 1)) {
                fprintf(stderr, "config: bad tun.exit_deny\n");
                return 2;
            }
        }
        for (i = 0; i < (int)file_cfg.peer_count; ++i) {
            if (peer_count >= TUN_MAX_PEERS) {
                fprintf(stderr, "config: too many peers\n");
                return 2;
            }
            peers[peer_count].host = file_cfg.peers[i].host;
            peers[peer_count].port = file_cfg.peers[i].port;
            ++peer_count;
        }
        for (i = 0; i < (int)file_cfg.map_count; ++i) {
            if (!jnet_tun_plane_cfg_add_map(&st.plane_cfg,
                                            file_cfg.maps[i], 6)) {
                fprintf(stderr, "config: bad map entry\n");
                return 2;
            }
        }
        for (i = 0; i < (int)file_cfg.map4_count; ++i) {
            if (!jnet_tun_plane_cfg_add_map(&st.plane_cfg,
                                            file_cfg.maps4[i], 4)) {
                fprintf(stderr, "config: bad map4 entry\n");
                return 2;
            }
        }
        if (file_cfg.have_api_http) {
            snprintf(api_http_host, sizeof(api_http_host), "%s",
                     file_cfg.api_http_host);
            api_http_port = file_cfg.api_http_port;
        }
        if (file_cfg.have_api_unix) {
            snprintf(api_unix, sizeof(api_unix), "%s", file_cfg.api_unix);
        }
        if (file_cfg.api_token[0] != '\0') {
            snprintf(api_token, sizeof(api_token), "%s", file_cfg.api_token);
        }
        if (file_cfg.have_cover) {
            cover_interval_ms = file_cfg.cover_interval_ms;
            if (file_cfg.cover_size != 0) {
                cover_size = file_cfg.cover_size;
            }
        }
        if (file_cfg.have_path_delay) {
            path_delay_max_ms = file_cfg.path_delay_max_ms;
        }
        if (file_cfg.have_address_prefix) {
            format_prefix(file_cfg.address_prefix,
                          file_cfg.address_prefix_bits, route_prefix,
                          sizeof(route_prefix));
        }
    }

    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--listen") == 0 && i + 1 < argc) {
            listen_port = cli_u16("--listen", argv[++i], 0, 65535);
        } else if (strcmp(argv[i], "--connect") == 0 && i + 1 < argc) {
            char *arg = argv[++i];
            char *colon = strrchr(arg, ':');

            if (colon == NULL || peer_count >= TUN_MAX_PEERS) {
                fprintf(stderr, "bad --connect\n");
                return 2;
            }
            *colon = '\0';
            peers[peer_count].host = arg;
            peers[peer_count].port =
                cli_u16("--connect port", colon + 1, 1, 65535);
            ++peer_count;
        } else if (strcmp(argv[i], "--tun") == 0 && i + 1 < argc) {
            tun_name = argv[++i];
        } else if (strcmp(argv[i], "--mtu") == 0 && i + 1 < argc) {
            mtu = cli_u16("--mtu", argv[++i], 1, 65535);
        } else if (strcmp(argv[i], "--seconds") == 0 && i + 1 < argc) {
            seconds = cli_int("--seconds", argv[++i], 0, 31536000);
        } else if (strcmp(argv[i], "--id") == 0 && i + 1 < argc) {
            id_path = argv[++i];
        } else if (strcmp(argv[i], "--install-routes") == 0) {
            install_routes = 1;
        } else if (strcmp(argv[i], "--map") == 0 && i + 1 < argc) {
            const char *arg = argv[++i];

            if (strchr(arg, '=') == NULL ||
                !jnet_tun_plane_cfg_add_map(&st.plane_cfg, arg, 6)) {
                fprintf(stderr, "bad --map (want IPV6=NODE_ID)\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--map4") == 0 && i + 1 < argc) {
            const char *arg = argv[++i];

            if (strchr(arg, '=') == NULL ||
                !jnet_tun_plane_cfg_add_map(&st.plane_cfg, arg, 4)) {
                fprintf(stderr, "bad --map4 (want A.B.C.D=NODE_ID)\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--exit") == 0 && i + 1 < argc) {
            if (!jnet_tun_plane_cfg_set_exit(&st.plane_cfg, argv[++i])) {
                fprintf(stderr, "bad --exit node id\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--exit-secret") == 0 && i + 1 < argc) {
            if (!jnet_tun_plane_cfg_set_exit_secret(&st.plane_cfg,
                                                    argv[++i])) {
                fprintf(stderr, "bad --exit-secret\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--exit-allow") == 0 && i + 1 < argc) {
            if (!jnet_tun_plane_cfg_add_exit_rule(&st.plane_cfg, argv[++i],
                                                  0)) {
                fprintf(stderr, "bad --exit-allow node id\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--exit-deny") == 0 && i + 1 < argc) {
            if (!jnet_tun_plane_cfg_add_exit_rule(&st.plane_cfg, argv[++i],
                                                  1)) {
                fprintf(stderr, "bad --exit-deny node id\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
            ++i; /* already loaded in the pre-scan */
        } else if (strcmp(argv[i], "--api-http") == 0 && i + 1 < argc) {
            char host[256];
            uint16_t port;

            if (!jnet_json_parse_endpoint(argv[++i], host, sizeof(host),
                                          &port)) {
                fprintf(stderr, "bad --api-http (want HOST:PORT)\n");
                return 2;
            }
            snprintf(api_http_host, sizeof(api_http_host), "%s", host);
            api_http_port = port;
        } else if (strcmp(argv[i], "--api-unix") == 0 && i + 1 < argc) {
            snprintf(api_unix, sizeof(api_unix), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--api-token") == 0 && i + 1 < argc) {
            snprintf(api_token, sizeof(api_token), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--cover-ms") == 0 && i + 1 < argc) {
            cover_interval_ms =
                cli_u32("--cover-ms", argv[++i], 0, UINT32_MAX);
        } else if (strcmp(argv[i], "--cover-size") == 0 && i + 1 < argc) {
            cover_size = cli_u16("--cover-size", argv[++i], 0, 65535);
        } else if (strcmp(argv[i], "--path-delay-ms") == 0 && i + 1 < argc) {
            path_delay_max_ms =
                cli_u32("--path-delay-ms", argv[++i], 0, UINT32_MAX);
        } else if (strcmp(argv[i], "--transport") == 0 && i + 1 < argc) {
            const char *value = argv[++i];

            if (strcmp(value, "tcp") == 0) {
                transport = JNET_TRANSPORT_TCP;
            } else if (strcmp(value, "udp") == 0) {
                transport = JNET_TRANSPORT_UDP;
            } else if (strcmp(value, "quic") == 0 && jnet_transport_has_quic()) {
                transport = JNET_TRANSPORT_QUIC;
            } else if (strcmp(value, "tls") == 0 && jnet_transport_has_tls()) {
                transport = JNET_TRANSPORT_TLS;
            } else {
                fprintf(stderr, "bad --transport\n");
                return 2;
            }
            have_transport = 1;
        } else if (strcmp(argv[i], "--routing") == 0 && i + 1 < argc) {
            const char *value = argv[++i];

            if (strcmp(value, "ironwood") == 0) {
                routing = JNET_NODE_ROUTING_IRONWOOD;
            } else if (strcmp(value, "tree_dht") == 0) {
                routing = JNET_NODE_ROUTING_TREE_DHT;
            } else if (strcmp(value, "tree_flood") == 0) {
                routing = JNET_NODE_ROUTING_TREE_FLOOD;
            } else {
                fprintf(stderr, "bad --routing\n");
                return 2;
            }
            have_routing = 1;
        } else if (strcmp(argv[i], "--blocklist") == 0 && i + 1 < argc) {
            snprintf(blocklist, sizeof(blocklist), "%s", argv[++i]);
            have_blocklist = 1;
        } else if (strcmp(argv[i], "--auto-punch") == 0) {
            auto_punch_flag = 1;
        } else if (strcmp(argv[i], "--discover") == 0) {
            discover = 1;
        } else if (strcmp(argv[i], "--no-discover") == 0) {
            discover = 0;
        } else if (strcmp(argv[i], "--stun-server") == 0 && i + 1 < argc) {
            if (!jnet_json_parse_endpoint(argv[++i], stun_host,
                                          sizeof(stun_host), &stun_port)) {
                fprintf(stderr, "bad --stun-server (want HOST:PORT)\n");
                return 2;
            }
            have_stun = 1;
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (listen_port == 0 && peer_count == 0 && !discover) {
        usage(argv[0]);
        return 2;
    }
    if (mtu < 1280 || mtu > JNET_SESSION_MAX_PAYLOAD) {
        fprintf(stderr, "mtu must be 1280..%u\n",
                (unsigned)JNET_SESSION_MAX_PAYLOAD);
        return 2;
    }

    jnet_tool_config_apply_env(&file_cfg);
    if (jnet_net_init() != JNET_OK || jnet_crypto_init() != JNET_OK) {
        fprintf(stderr, "init failed\n");
        return 1;
    }
    passphrase = getenv("JNET_PASSPHRASE");
    if (passphrase == NULL) {
        passphrase = "jnet-tun";
    }
    idcfg = jnet_identity_config_default();
    fcfg = jnet_identity_file_config_default();
    if (id_path != NULL && identity_file_exists(id_path)) {
        if (jnet_identity_load(id_path, passphrase, &identity) != JNET_OK) {
            fprintf(stderr,
                    "identity: cannot load %s (wrong passphrase or bad file)\n",
                    id_path);
            return 1;
        }
    } else {
        if (jnet_identity_generate(&identity, &idcfg) != JNET_OK) {
            if (!jnet_crypto_supports(JNET_ALG_SIG_MLDSA65)) {
                fprintf(stderr,
                        "identity: ML-DSA-65 unavailable; use OpenSSL 3.5+, liboqs, or JNET_CRYPTO=classic\n");
            }
            fprintf(stderr, "identity failed\n");
            return 1;
        }
        if (id_path != NULL &&
            jnet_identity_save(id_path, &identity, passphrase, &fcfg) !=
                JNET_OK) {
            fprintf(stderr, "identity: cannot save %s\n", id_path);
            return 1;
        }
    }
    st.self = identity.id;
    print_id(&st.self, idtext);
    printf("node=%s\n", idtext);

    if (jnet_reactor_create(&rcfg, &st.reactor) != JNET_OK) {
        fprintf(stderr, "reactor failed\n");
        return 1;
    }
    if (jnet_io_create("iocp", &st.io) != JNET_OK) {
        st.io = NULL;
    }
    ncfg = jnet_node_config_default(&identity);
    ncfg.reactor = st.reactor;
    /*
     * Windows IOCP is a real completion backend; on POSIX the poll
     * "completion" backend is one timer-driven read per millisecond, which
     * caps a link at a few MB/s. Use the reactor readiness path there.
     */
    if (st.io != NULL) {
        ncfg.io = st.io;
    } else {
        ncfg.use_readiness = 1;
    }
    ncfg.bind_any = 1;
    ncfg.disable_route_ack = 1;
    ncfg.initial_peers = peers;
    ncfg.initial_peer_count = peer_count;
    ncfg.cover_interval_ms = cover_interval_ms;
    ncfg.cover_size = cover_size;
    ncfg.path_delay_max_ms = path_delay_max_ms;
    jnet_tool_config_apply_node(&file_cfg, &ncfg);
    if (have_transport) {
        ncfg.transport = transport;
    }
    if (have_routing) {
        ncfg.routing = routing;
    }
    if (have_blocklist) {
        snprintf(ncfg.blocklist_file, sizeof(ncfg.blocklist_file), "%s",
                 blocklist);
    }
    if (auto_punch_flag >= 0) {
        ncfg.auto_punch = (uint8_t)auto_punch_flag;
    }
    ncfg.on_session_message = on_session_message;
    ncfg.on_peer = on_peer;
    ncfg.ctx = &st;
    if (jnet_node_create(&ncfg, &st.node) != JNET_OK) {
        fprintf(stderr, "node create failed\n");
        return 1;
    }
    if (jnet_node_ipv6(st.node, st.self_ipv6) == JNET_OK) {
        have_ipv6 = 1;
        format_ipv6(st.self_ipv6, ipv6text);
        printf("ipv6=%s\n", ipv6text);
    }
    if (listen_port != 0) {
        uint16_t bound = 0;

        if (jnet_node_listen(st.node, listen_port, &bound) != JNET_OK) {
            fprintf(stderr, "listen failed\n");
            return 1;
        }
        listen_bound = bound;
        printf("listen=%u\n", (unsigned)bound);
    }
    if (discover) {
        dcfg = jnet_discovery_config_default(jnet_node_local_id(st.node),
                                             listen_bound);
        dcfg.type = JNET_DISCOVERY_TYPE_FULL;
        dcfg.on_peer = tun_on_discovered;
        dcfg.ctx = &st;
        if (jnet_discovery_create(&dcfg, &disc) != JNET_OK) {
            fprintf(stderr, "discovery init failed\n");
            return 1;
        }
        printf("discovery=on udp=%u\n", (unsigned)JNET_DISCOVERY_PORT);
    }
    if (have_stun) {
        char external[64];
        uint16_t external_port = 0;
        jnet_status stun_status = jnet_node_stun(
            st.node, stun_host, stun_port, 3000, external, sizeof(external),
            &external_port);

        if (stun_status == JNET_OK) {
            printf("external=%s:%u\n", external, (unsigned)external_port);
        } else {
            fprintf(stderr,
                    "stun: mapping unavailable (need a UDP listener)\n");
        }
    }

    tcfg.name = tun_name;
    tcfg.mtu = mtu;
    if (jnet_tun_open(&tcfg, &st.tun) != JNET_OK) {
        fprintf(stderr, "tun open failed (needs CAP_NET_ADMIN)\n");
        return 1;
    }
    {
        char name[32];

        if (jnet_tun_name(st.tun, name, sizeof(name)) == JNET_OK) {
            printf("tun=%s mtu=%u\n", name, (unsigned)jnet_tun_mtu(st.tun));
            snprintf(tun_actual, sizeof(tun_actual), "%s", name);
        }
    }
#ifndef _WIN32
    if (install_routes && tun_actual[0] != '\0') {
        (void)install_tun_routes(tun_actual, ipv6text, route_prefix);
    }
#else
    (void)install_routes;
#endif
    st.plane_cfg.reactor = st.reactor;
    st.plane_cfg.node = st.node;
    st.plane_cfg.tun = st.tun;
    st.plane_cfg.trace = 1;
    st.plane_cfg.verbose = 1;
    {
        char plane_err[128];

        st.plane = jnet_tun_plane_create(&st.plane_cfg, &st.self,
                                         st.self_ipv6, have_ipv6,
                                         plane_err, sizeof(plane_err));
        if (st.plane == NULL) {
            fprintf(stderr, "tun plane init failed: %s\n", plane_err);
            return 1;
        }
    }
    fflush(stdout);

    if (api_http_port != 0 || api_unix[0] != '\0') {
        jnet_api_config acfg;
        uint16_t bound = 0;

        if (api_token[0] == '\0') {
            fprintf(stderr, "api requires --api-token / api.token\n");
            return 1;
        }
        memset(&acfg, 0, sizeof(acfg));
        acfg.reactor = st.reactor;
        acfg.node = st.node;
        acfg.self = &st.self;
        acfg.role = "tun";
        acfg.http_host = api_http_host;
        acfg.http_port = api_http_port;
        acfg.unix_path = api_unix[0] != '\0' ? api_unix : NULL;
        acfg.token = api_token[0] != '\0' ? api_token : NULL;
        if (jnet_api_create(&acfg, &api, &bound) != JNET_OK) {
            fprintf(stderr, "api listen failed\n");
            return 1;
        }
        if (api_http_port != 0) {
            printf("api=http=%s:%u\n",
                   api_http_host[0] != '\0' ? api_http_host : "127.0.0.1",
                   (unsigned)bound);
        }
#ifndef _WIN32
        if (api_unix[0] != '\0') {
            printf("api=unix=%s\n", api_unix);
        }
#endif
        fflush(stdout);
    }

    g_tun_stop = 0;
    (void)signal(SIGINT, tun_stop_signal);
    (void)signal(SIGTERM, tun_stop_signal);
    start = tun_now_ms();
    jnet_tun_plane_refresh_maps(st.plane);
    while (!g_tun_stop) {
        static jnet_time_ms last_stats;
        static jnet_time_ms last_maps;
        static jnet_time_ms last_prof;
        uint64_t tr0 = JNET_PROF_T0();
        jnet_status rc;
        int tun_polled = jnet_tun_fd(st.tun) < 0;

        now = tun_now_ms();
        if (seconds > 0 &&
            now - start >= (jnet_time_ms)seconds * 1000u) {
            break;
        }
        JNET_PROF_ADD(JNET_PROF_LOOP, 1, 0);
        (void)jnet_node_tick(st.node, now);
        if (disc != NULL) {
            jnet_discovery_tick(disc, now);
        }
        rc = jnet_reactor_run_once(st.reactor, tun_polled ? 1 : 5);
        JNET_PROF_TIME(JNET_PROF_REACTOR, tr0);
        (void)rc;
        jnet_tun_plane_poll(st.plane);
        if (last_maps == 0 || now - last_maps >= 100u) {
            last_maps = now;
            jnet_tun_plane_refresh_maps(st.plane);
        }
        if (jnet_profile_flag &&
            (last_prof == 0 || now - last_prof >= 5000u)) {
            last_prof = now;
            jnet_profile_dump("jnet-tun");
        }
        if (last_stats == 0) {
            last_stats = now;
        } else if (now - last_stats >= 5000u) {
            jnet_tun_plane_stats pstats = jnet_tun_plane_get_stats(st.plane);

            last_stats = now;
            printf("stats rx=%llu tx=%llu unmapped=%llu full=%llu "
                   "oversize=%llu exit_acl=%llu maps=%zu\n",
                   (unsigned long long)pstats.rx,
                   (unsigned long long)pstats.tx,
                   (unsigned long long)pstats.drop_unmapped,
                   (unsigned long long)pstats.drop_full,
                   (unsigned long long)pstats.drop_oversize,
                   (unsigned long long)pstats.drop_exit_acl,
                   jnet_tun_plane_map_count(st.plane));
            fflush(stdout);
        }
    }

    if (jnet_profile_flag) {
        jnet_profile_dump("jnet-tun final");
    }
#ifndef _WIN32
    if (install_routes && tun_actual[0] != '\0') {
        remove_tun_routes(tun_actual, ipv6text, route_prefix);
    }
#endif
    jnet_api_destroy(api);
    jnet_tun_plane_destroy(st.plane);
    jnet_tun_destroy(st.tun);
    jnet_discovery_destroy(disc);
    jnet_node_destroy(st.node);
    jnet_io_destroy(st.io);
    jnet_reactor_destroy(st.reactor);
    jnet_identity_clear(&identity);
    return 0;
}
