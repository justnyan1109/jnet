/*
 * jnet-stack: userspace IPv6 TCP/IP stack over jnet (the yggstack analog).
 * No TUN and no root: lwIP terminates TCP in userspace and the netif sends IP
 * packets through jnet_node_send.
 */

#include <jnet/jnet.h>
#include <jnet/address.h>
#include <jnet/api.h>
#include <jnet/identity_file.h>
#include <jnet/profile.h>

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "cli_parse.h"

#ifdef _WIN32
#include <windows.h>
#endif

static volatile sig_atomic_t g_stack_stop;

static void stack_stop_signal(int sig)
{
    (void)sig;
    g_stack_stop = 1;
}

#include "jnet_config.h"
#include <jnet/json.h>
#include "netstack.h"
#include "socks.h"

#define STACK_MAX_PEERS 16

typedef struct stack_state {
    jnet_reactor *reactor;
    jnet_io *io;
    jnet_node *node;
    jnet_node_id self;
    uint8_t self_ipv6[16];
    jnet_netstack *ns;
    jnet_socks *socks;
} stack_state;

static jnet_time_ms stack_now_ms(void)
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

static void stack_print_id(const jnet_node_id *id, char out[65])
{
    static const char hex[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        out[i * 2u] = hex[id->bytes[i] >> 4];
        out[i * 2u + 1u] = hex[id->bytes[i] & 0x0fu];
    }
    out[JNET_NODE_ID_SIZE * 2u] = '\0';
}

static void stack_on_peer(void *ctx, const jnet_node_id *peer, int up)
{
    stack_state *st = (stack_state *)ctx;
    uint8_t ipv6[16];
    char text[64];

    if (!up || peer == NULL || st->ns == NULL) {
        return;
    }
    if (jnet_address_ipv6(peer, ipv6) != JNET_OK) {
        return;
    }
    if (jnet_netstack_map(st->ns, ipv6, peer) == JNET_OK) {
        (void)jnet_address_ipv6_format(ipv6, text, sizeof(text));
        printf("map %s peer\n", text);
        fflush(stdout);
    }
}

static void stack_on_message(void *ctx, const jnet_node_id *peer,
                             const uint8_t *data, size_t len)
{
    stack_state *st = (stack_state *)ctx;

    jnet_netstack_input(st->ns, data, len, peer);
}

static void stack_refresh_maps(stack_state *st)
{
    jnet_node_id ids[JNET_NODE_MAX_LINKS];
    size_t n = jnet_node_known_ids(st->node, ids,
                                   sizeof(ids) / sizeof(ids[0]));
    size_t i;

    for (i = 0; i < n; ++i) {
        uint8_t ipv6[16];

        if (jnet_address_ipv6(&ids[i], ipv6) == JNET_OK) {
            (void)jnet_netstack_map(st->ns, ipv6, &ids[i]);
        }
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

static void stack_on_discovered(void *ctx, const jnet_discovery_peer *peer)
{
    stack_state *st = (stack_state *)ctx;
    size_t count;
    size_t i;

    if (peer->type != JNET_DISCOVERY_TYPE_FULL || peer->port == 0) {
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

static void usage(const char *prog)
{
    fprintf(stderr,
        "usage: %s --listen PORT | --connect HOST:PORT ...\n"
        "          [--socks HOST:PORT] [--seconds N] [--id PATH]\n"
        "          [--config PATH] [--api-http HOST:PORT] [--api-unix PATH]\n"
        "          [--api-token TOKEN]\n"
        "          [--cover-ms N] [--cover-size N]\n"
        "          [--path-delay-ms N]\n"
        "          [--transport tcp|udp|quic|tls] [--routing ironwood|tree_dht|tree_flood]\n"
        "          [--blocklist PATH] [--auto-punch]\n"
        "          [--discover|--no-discover]\n"
        "          [--stun-server HOST:PORT]\n",
        prog);
}

int main(int argc, char **argv)
{
    static stack_state st;
    jnet_identity identity;
    jnet_identity_config idcfg;
    jnet_identity_file_config fcfg;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_node_config ncfg;
    jnet_node_peer_config peers[STACK_MAX_PEERS];
    jnet_tool_config file_cfg;
    const char *config_path = NULL;
    size_t peer_count = 0;
    uint16_t listen_port = 0;
    int seconds = 0;
    const char *id_path = NULL;
    char *socks_host = NULL;
    uint16_t socks_port = 0;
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
    jnet_api *api = NULL;
    jnet_discovery_config dcfg;
    jnet_discovery *disc = NULL;
    uint16_t listen_bound = 0;
    int discover = 0;
    const char *passphrase;
    jnet_time_ms start;
    jnet_time_ms now;
    int i;
    char idtext[65];
    char ipv6text[64];

    memset(&st, 0, sizeof(st));
    memset(peers, 0, sizeof(peers));
    jnet_tool_config_init(&file_cfg);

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
        for (i = 0; i < (int)file_cfg.peer_count; ++i) {
            if (peer_count >= STACK_MAX_PEERS) {
                fprintf(stderr, "config: too many peers\n");
                return 2;
            }
            peers[peer_count].host = file_cfg.peers[i].host;
            peers[peer_count].port = file_cfg.peers[i].port;
            ++peer_count;
        }
        if (file_cfg.have_socks) {
            socks_host = file_cfg.socks_host;
            socks_port = file_cfg.socks_port;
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
    }

    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--listen") == 0 && i + 1 < argc) {
            listen_port = cli_u16("--listen", argv[++i], 0, 65535);
        } else if (strcmp(argv[i], "--connect") == 0 && i + 1 < argc) {
            char *arg = argv[++i];
            char *colon = strrchr(arg, ':');

            if (colon == NULL || peer_count >= STACK_MAX_PEERS) {
                fprintf(stderr, "bad --connect\n");
                return 2;
            }
            *colon = '\0';
            peers[peer_count].host = arg;
            peers[peer_count].port =
                cli_u16("--connect port", colon + 1, 1, 65535);
            ++peer_count;
        } else if (strcmp(argv[i], "--seconds") == 0 && i + 1 < argc) {
            seconds = cli_int("--seconds", argv[++i], 0, 31536000);
        } else if (strcmp(argv[i], "--id") == 0 && i + 1 < argc) {
            id_path = argv[++i];
        } else if (strcmp(argv[i], "--socks") == 0 && i + 1 < argc) {
            char *arg = argv[++i];
            char *colon = strrchr(arg, ':');

            if (colon == NULL) {
                fprintf(stderr, "bad --socks (want HOST:PORT)\n");
                return 2;
            }
            *colon = '\0';
            socks_host = arg;
            socks_port = cli_u16("--socks port", colon + 1, 1, 65535);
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

    jnet_tool_config_apply_env(&file_cfg);
    if (jnet_net_init() != JNET_OK || jnet_crypto_init() != JNET_OK) {
        fprintf(stderr, "init failed\n");
        return 1;
    }
    passphrase = getenv("JNET_PASSPHRASE");
    if (passphrase == NULL) {
        passphrase = "jnet-stack";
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
    stack_print_id(&st.self, idtext);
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
    /* Windows IOCP is a real completion backend; on POSIX use the reactor
     * readiness path (the poll completion backend is timer-driven). */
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
    ncfg.on_session_message = stack_on_message;
    ncfg.on_peer = stack_on_peer;
    ncfg.ctx = &st;
    if (jnet_node_create(&ncfg, &st.node) != JNET_OK) {
        fprintf(stderr, "node create failed\n");
        return 1;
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
        dcfg.on_peer = stack_on_discovered;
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

    if (jnet_node_ipv6(st.node, st.self_ipv6) != JNET_OK) {
        fprintf(stderr, "no ipv6 address\n");
        return 1;
    }
    (void)jnet_address_ipv6_format(st.self_ipv6, ipv6text, sizeof(ipv6text));
    printf("ipv6=%s\n", ipv6text);
    st.ns = jnet_netstack_create(st.node, st.self_ipv6);
    if (st.ns == NULL) {
        fprintf(stderr, "netstack create failed\n");
        return 1;
    }
    if (socks_host != NULL) {
        st.socks = jnet_socks_create(st.ns, socks_host, socks_port);
        if (st.socks == NULL) {
            fprintf(stderr, "socks listen failed\n");
            return 1;
        }
        printf("socks=%s:%u\n", socks_host, (unsigned)socks_port);
    }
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
        acfg.role = "stack";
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
    stack_refresh_maps(&st);

    g_stack_stop = 0;
    (void)signal(SIGINT, stack_stop_signal);
    (void)signal(SIGTERM, stack_stop_signal);
    start = stack_now_ms();
    while (!g_stack_stop) {
        static jnet_time_ms last_maps;
        static jnet_time_ms last_prof;
        uint64_t tr0 = JNET_PROF_T0();
        jnet_status rc;

        now = stack_now_ms();
        if (seconds > 0 &&
            now - start >= (jnet_time_ms)seconds * 1000u) {
            break;
        }
        JNET_PROF_ADD(JNET_PROF_LOOP, 1, 0);
        (void)jnet_node_tick(st.node, now);
        if (disc != NULL) {
            jnet_discovery_tick(disc, now);
        }
        rc = jnet_reactor_run_once(st.reactor, 5);
        JNET_PROF_TIME(JNET_PROF_REACTOR, tr0);
        (void)rc;
        jnet_netstack_poll(st.ns);
        if (st.socks != NULL) {
            jnet_socks_poll(st.socks);
        }
        if (last_maps == 0 || now - last_maps >= 100u) {
            last_maps = now;
            stack_refresh_maps(&st);
        }
        if (jnet_profile_flag &&
            (last_prof == 0 || now - last_prof >= 5000u)) {
            last_prof = now;
            jnet_profile_dump("jnet-stack");
        }
    }

    if (jnet_profile_flag) {
        jnet_profile_dump("jnet-stack final");
    }
    jnet_discovery_destroy(disc);
    jnet_api_destroy(api);
    jnet_socks_destroy(st.socks);
    jnet_netstack_destroy(st.ns);
    jnet_node_destroy(st.node);
    jnet_io_destroy(st.io);
    jnet_reactor_destroy(st.reactor);
    jnet_identity_clear(&identity);
    return 0;
}
