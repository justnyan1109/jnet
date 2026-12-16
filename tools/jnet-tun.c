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

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/wait.h>
#include <unistd.h>
#endif

#define TUN_MAX_MAPS 64
#define TUN_MAX_PEERS 16
#define TUN_MAX_EXIT_RULES 64
#define TUN_MAX_EXIT_AUTH 64
#define TUN_EXIT_AUTH_TTL_MS 300000u
#define TUN_EXIT_REAUTH_MS 60000u
#define TUN_EXIT_HASH_SIZE 32u
#define TUN_PACKET_MAX 65536
#define TUN_WRITE_QUEUE 16u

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

typedef struct tun_exit_auth {
    jnet_node_id id;
    int authorized;
    jnet_time_ms last_ms;
} tun_exit_auth;

typedef struct tun_map {
    uint8_t family; /* 4 or 6 */
    uint8_t addr[16];
    jnet_node_id id;
} tun_map;

typedef struct tun_state {
    jnet_reactor *reactor;
    jnet_io *io;
    jnet_node *node;
    jnet_node_id self;
    uint8_t self_ipv6[16];
    jnet_tun *tun;
    jnet_reactor_handle tun_handle;
    tun_map maps[TUN_MAX_MAPS];
    size_t map_count;
    int have_exit;
    jnet_node_id exit_id;
    char exit_secret[256];
    int have_exit_secret;
    jnet_node_id exit_allow[TUN_MAX_EXIT_RULES];
    size_t exit_allow_count;
    jnet_node_id exit_deny[TUN_MAX_EXIT_RULES];
    size_t exit_deny_count;
    tun_exit_auth exit_auth[TUN_MAX_EXIT_AUTH];
    int exit_authorized;
    jnet_time_ms exit_auth_last_ms;
    uint64_t tun_rx;
    uint64_t tun_tx;
    uint64_t drop_unmapped;
    uint64_t drop_full;
    uint64_t drop_oversize;
    uint64_t drop_exit_acl;
    int trace_tx;
    int trace_rx;
    uint8_t *writeq_data[TUN_WRITE_QUEUE];
    size_t writeq_len[TUN_WRITE_QUEUE];
    size_t writeq_head;
    size_t writeq_tail;
    size_t writeq_count;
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

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_id(const char *text, jnet_node_id *id)
{
    size_t i;

    if (text == NULL || strlen(text) != JNET_NODE_ID_SIZE * 2u) {
        return 0;
    }
    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        int hi = hexval(text[i * 2u]);
        int lo = hexval(text[i * 2u + 1u]);

        if (hi < 0 || lo < 0) {
            return 0;
        }
        id->bytes[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static int parse_ipv4(const char *text, uint8_t out[4])
{
    unsigned a;
    unsigned b;
    unsigned c;
    unsigned d;
    char tail;

    if (text == NULL ||
        sscanf(text, "%u.%u.%u.%u%c", &a, &b, &c, &d, &tail) != 4) {
        return 0;
    }
    if (a > 255u || b > 255u || c > 255u || d > 255u) {
        return 0;
    }
    out[0] = (uint8_t)a;
    out[1] = (uint8_t)b;
    out[2] = (uint8_t)c;
    out[3] = (uint8_t)d;
    return 1;
}

static int id_in_list(const jnet_node_id *list, size_t count,
                      const jnet_node_id *id)
{
    size_t i;

    for (i = 0; i < count; ++i) {
        if (jnet_node_id_equal(&list[i], id)) {
            return 1;
        }
    }
    return 0;
}

static int exit_peer_allowed(const tun_state *st, const jnet_node_id *peer)
{
    if (id_in_list(st->exit_deny, st->exit_deny_count, peer)) {
        return 0;
    }
    if (st->exit_allow_count != 0 &&
        !id_in_list(st->exit_allow, st->exit_allow_count, peer)) {
        return 0;
    }
    return 1;
}

static int ct_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0;
    size_t i;

    for (i = 0; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static int exit_proof(const char *secret, const jnet_node_id *peer,
                      uint8_t out[TUN_EXIT_HASH_SIZE])
{
    static const char domain[] = "jnet-exit-v1";
    uint8_t input[sizeof(domain) + 256u + JNET_NODE_ID_SIZE];
    size_t secret_len = strlen(secret);
    size_t pos = 0;
    size_t out_len = TUN_EXIT_HASH_SIZE;

    if (secret_len > 256u) {
        return 0;
    }
    memcpy(input, domain, sizeof(domain) - 1u);
    pos += sizeof(domain) - 1u;
    memcpy(input + pos, secret, secret_len);
    pos += secret_len;
    memcpy(input + pos, peer->bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    return jnet_crypto_hash(JNET_ALG_HASH_SHA256, input, pos, out,
                            &out_len) == JNET_OK &&
           out_len == TUN_EXIT_HASH_SIZE;
}

static void exit_auth_mark(tun_state *st, const jnet_node_id *peer,
                           jnet_time_ms now)
{
    size_t i;
    size_t oldest = 0;

    for (i = 0; i < TUN_MAX_EXIT_AUTH; ++i) {
        if (st->exit_auth[i].last_ms == 0) {
            oldest = i;
            break;
        }
        if (st->exit_auth[i].last_ms < st->exit_auth[oldest].last_ms) {
            oldest = i;
        }
        if (jnet_node_id_equal(&st->exit_auth[i].id, peer)) {
            oldest = i;
            break;
        }
    }
    st->exit_auth[oldest].id = *peer;
    st->exit_auth[oldest].authorized = 1;
    st->exit_auth[oldest].last_ms = now;
}

static int exit_peer_authorized(const tun_state *st, const jnet_node_id *peer,
                                jnet_time_ms now)
{
    size_t i;

    if (!st->have_exit_secret) {
        return 1;
    }
    for (i = 0; i < TUN_MAX_EXIT_AUTH; ++i) {
        if (st->exit_auth[i].last_ms != 0 &&
            jnet_node_id_equal(&st->exit_auth[i].id, peer)) {
            return st->exit_auth[i].authorized &&
                   now - st->exit_auth[i].last_ms <= TUN_EXIT_AUTH_TTL_MS;
        }
    }
    return 0;
}

static void exit_send_ack(tun_state *st, const jnet_node_id *peer)
{
    static const uint8_t ack[4] = { 'J', 'E', 'X', '2' };

    (void)jnet_node_send(st->node, peer, ack, sizeof(ack));
}

static int exit_handle_control(tun_state *st, const jnet_node_id *peer,
                               const uint8_t *data, size_t len,
                               jnet_time_ms now)
{
    if (len == 4u && memcmp(data, "JEX2", 4u) == 0) {
        if (st->have_exit && jnet_node_id_equal(peer, &st->exit_id)) {
            st->exit_authorized = 1;
        }
        return 1;
    }
    if (len == 4u + TUN_EXIT_HASH_SIZE && memcmp(data, "JEX1", 4u) == 0) {
        if (!exit_peer_allowed(st, peer)) {
            ++st->drop_exit_acl;
            return 1;
        }
        if (st->have_exit_secret) {
            uint8_t expected[TUN_EXIT_HASH_SIZE];

            if (!exit_proof(st->exit_secret, peer, expected) ||
                !ct_equal(expected, data + 4, TUN_EXIT_HASH_SIZE)) {
                ++st->drop_exit_acl;
                return 1;
            }
            exit_auth_mark(st, peer, now);
        }
        exit_send_ack(st, peer);
        return 1;
    }
    return 0;
}

static void exit_send_auth(tun_state *st, jnet_time_ms now)
{
    uint8_t packet[4u + TUN_EXIT_HASH_SIZE];
    jnet_time_ms interval;

    if (!st->have_exit || !st->have_exit_secret) {
        return;
    }
    interval = st->exit_authorized ? TUN_EXIT_REAUTH_MS : 1000u;
    if (st->exit_auth_last_ms != 0 &&
        now - st->exit_auth_last_ms < interval) {
        return;
    }
    memcpy(packet, "JEX1", 4u);
    if (!exit_proof(st->exit_secret, &st->self, packet + 4)) {
        return;
    }
    (void)jnet_node_send(st->node, &st->exit_id, packet, sizeof(packet));
    st->exit_auth_last_ms = now;
}

static int map_add(tun_state *st, uint8_t family, const uint8_t addr[16],
                   const jnet_node_id *id)
{
    size_t alen = family == 4 ? 4u : 16u;
    size_t i;

    for (i = 0; i < st->map_count; ++i) {
        if (st->maps[i].family == family &&
            memcmp(st->maps[i].addr, addr, alen) == 0) {
            st->maps[i].id = *id;
            return 1;
        }
    }
    if (st->map_count >= TUN_MAX_MAPS) {
        return 0;
    }
    st->maps[st->map_count].family = family;
    memset(st->maps[st->map_count].addr, 0,
           sizeof(st->maps[st->map_count].addr));
    memcpy(st->maps[st->map_count].addr, addr, alen);
    st->maps[st->map_count].id = *id;
    ++st->map_count;
    JNET_TRACE_ID_AT(tun_now_ms(), "map", id);
    return 1;
}

static const jnet_node_id *map_find(tun_state *st, uint8_t family,
                                    const uint8_t addr[16])
{
    size_t alen = family == 4 ? 4u : 16u;
    size_t i;

    for (i = 0; i < st->map_count; ++i) {
        if (st->maps[i].family == family &&
            memcmp(st->maps[i].addr, addr, alen) == 0) {
            return &st->maps[i].id;
        }
    }
    return NULL;
}

static int map_add_spec(tun_state *st, const char *spec, int family)
{
    char buf[128];
    char *eq;
    uint8_t addr[16];
    jnet_node_id id;

    if (spec == NULL || strlen(spec) >= sizeof(buf)) {
        return 0;
    }
    snprintf(buf, sizeof(buf), "%s", spec);
    eq = strchr(buf, '=');
    if (eq == NULL) {
        return 0;
    }
    *eq = '\0';
    if (!parse_id(eq + 1, &id)) {
        return 0;
    }
    if (family == 6) {
        if (jnet_address_ipv6_parse(buf, addr) != JNET_OK) {
            return 0;
        }
    } else {
        memset(addr, 0, sizeof(addr));
        if (!parse_ipv4(buf, addr)) {
            return 0;
        }
    }
    return map_add(st, (uint8_t)family, addr, &id);
}

static int exit_rule_add(jnet_node_id *list, size_t *count, size_t max,
                         const char *text)
{
    jnet_node_id id;

    if (*count >= max || !parse_id(text, &id)) {
        return 0;
    }
    list[(*count)++] = id;
    return 1;
}

static void format_ipv6(const uint8_t addr[16], char out[64])
{
    (void)jnet_address_ipv6_format(addr, out, 64);
}

static void on_peer(void *ctx, const jnet_node_id *peer, int up)
{
    tun_state *st = (tun_state *)ctx;
    uint8_t ipv6[16];
    char text[64];

    if (!up || peer == NULL) {
        return;
    }
    if (jnet_address_ipv6(peer, ipv6) != JNET_OK) {
        return;
    }
    if (map_add(st, 6, ipv6, peer)) {
        format_ipv6(ipv6, text);
        printf("map %s peer\n", text);
        fflush(stdout);
    }
}

static void refresh_maps(tun_state *st)
{
    jnet_node_id ids[JNET_NODE_MAX_LINKS];
    size_t n = jnet_node_known_ids(st->node, ids,
                                   sizeof(ids) / sizeof(ids[0]));
    size_t i;

    for (i = 0; i < n; ++i) {
        uint8_t ipv6[16];

        if (jnet_address_ipv6(&ids[i], ipv6) == JNET_OK) {
            (void)map_add(st, 6, ipv6, &ids[i]);
        }
    }
}

static void tun_flush_writeq(tun_state *st)
{
    while (st->writeq_count != 0) {
        size_t idx = st->writeq_head;
        jnet_status status = jnet_tun_write(st->tun, st->writeq_data[idx],
                                            st->writeq_len[idx]);

        if (status == JNET_ERR_AGAIN) {
            break;
        }
        free(st->writeq_data[idx]);
        st->writeq_data[idx] = NULL;
        st->writeq_len[idx] = 0;
        st->writeq_head = (idx + 1u) % TUN_WRITE_QUEUE;
        --st->writeq_count;
    }
}

static int tun_queue_write(tun_state *st, const uint8_t *data, size_t len)
{
    uint8_t *copy;
    size_t tail;

    if (st->writeq_count >= TUN_WRITE_QUEUE) {
        return 0;
    }
    copy = (uint8_t *)malloc(len != 0 ? len : 1u);
    if (copy == NULL) {
        return 0;
    }
    if (len != 0) {
        memcpy(copy, data, len);
    }
    tail = st->writeq_tail;
    st->writeq_data[tail] = copy;
    st->writeq_len[tail] = len;
    st->writeq_tail = (tail + 1u) % TUN_WRITE_QUEUE;
    ++st->writeq_count;
    return 1;
}

static void tun_free_writeq(tun_state *st)
{
    size_t i;

    for (i = 0; i < TUN_WRITE_QUEUE; ++i) {
        free(st->writeq_data[i]);
        st->writeq_data[i] = NULL;
        st->writeq_len[i] = 0;
    }
    st->writeq_head = 0;
    st->writeq_tail = 0;
    st->writeq_count = 0;
}

static void on_session_message(void *ctx, const jnet_node_id *peer,
                               const uint8_t *data, size_t len)
{
    tun_state *st = (tun_state *)ctx;
    jnet_time_ms now;

    if (data == NULL || len == 0 || peer == NULL) {
        return;
    }
    now = tun_now_ms();
    if (exit_handle_control(st, peer, data, len, now)) {
        return;
    }
    /*
     * ACLs apply on the exit side. A client has have_exit=1 and receives
     * ordinary return traffic without an exit-authentication step.
     */
    if (!st->have_exit &&
        (!exit_peer_allowed(st, peer) ||
         !exit_peer_authorized(st, peer, now))) {
        ++st->drop_exit_acl;
        return;
    }
    if (!st->trace_rx) {
        st->trace_rx = 1;
        JNET_TRACE_AT(now, "tun_rx", "first");
    }
    /*
     * Learn the peer's overlay IP from the packet source. This is what lets an
     * exit gateway route the internet response back to the right jnet node.
     */
    if (len >= 20u && (data[0] >> 4) == 4u) {
        uint8_t src[16];

        memset(src, 0, sizeof(src));
        memcpy(src, data + 12, 4);
        (void)map_add(st, 4, src, peer);
    } else if (len >= 40u && (data[0] >> 4) == 6u) {
        uint8_t src[16];

        memcpy(src, data + 8, 16);
        (void)map_add(st, 6, src, peer);
    }
    tun_flush_writeq(st);
    if (st->writeq_count == 0) {
        uint64_t t0 = JNET_PROF_T0();
        jnet_status status = jnet_tun_write(st->tun, data, len);

        JNET_PROF_TIME(JNET_PROF_TUN_IO, t0);
        JNET_PROF_ADD(JNET_PROF_TUN_IO, 1, len);
        if (status == JNET_OK) {
            ++st->tun_tx;
            return;
        }
        if (status != JNET_ERR_AGAIN) {
            return;
        }
    }
    if (!tun_queue_write(st, data, len)) {
        ++st->drop_full;
    }
}

static void drain_tun(tun_state *st)
{
    uint8_t packet[TUN_PACKET_MAX];
    size_t len;
    unsigned budget = 64;
    jnet_time_ms now = tun_now_ms();

    while (budget-- != 0) {
        const jnet_node_id *dst;
        jnet_status status;
        uint64_t tr0 = JNET_PROF_T0();

        status = jnet_tun_read(st->tun, packet, sizeof(packet), &len);
        JNET_PROF_TIME(JNET_PROF_TUN_IO, tr0);
        if (status != JNET_OK) {
            break;
        }
        JNET_PROF_ADD(JNET_PROF_TUN_IO, 1, len);
        ++st->tun_rx;
        if (len < 20u) {
            continue;
        }
        {
            unsigned version = packet[0] >> 4;

            if (version == 4u) {
                dst = map_find(st, 4, packet + 16);
                if (dst == NULL && st->have_exit) {
                    dst = &st->exit_id;
                }
            } else if (version == 6u) {
                if (len < 40u) {
                    continue;
                }
                dst = map_find(st, 6, packet + 24);
            } else {
                continue;
            }
        }
        if (len > JNET_SESSION_MAX_PAYLOAD) {
            ++st->drop_oversize;
            continue;
        }
        if (dst == NULL || jnet_node_id_equal(dst, &st->self)) {
            ++st->drop_unmapped;
            continue;
        }
        if (st->have_exit && jnet_node_id_equal(dst, &st->exit_id)) {
            exit_send_auth(st, now);
        }
        status = jnet_node_send(st->node, dst, packet, len);
        if (status == JNET_ERR_FULL || status == JNET_ERR_AGAIN) {
            ++st->drop_full; /* datagram semantics: TCP will retransmit */
        } else if (status == JNET_OK && !st->trace_tx) {
            st->trace_tx = 1;
            JNET_TRACE_AT(tun_now_ms(), "tun_tx", "first");
        }
    }
}

static void tun_readable(void *ctx, jnet_reactor_handle handle, int events)
{
    tun_state *st = (tun_state *)ctx;

    (void)handle;
    if (events & JNET_REACTOR_READ) {
        tun_flush_writeq(st);
        drain_tun(st);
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

static void tun_on_discovered(void *ctx, const jnet_discovery_peer *peer)
{
    tun_state *st = (tun_state *)ctx;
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
        "          [--transport tcp|udp|quic] [--routing ironwood|tree_dht|tree_flood]\n"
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

    memset(&st, 0, sizeof(st));
    memset(&tcfg, 0, sizeof(tcfg));
    memset(peers, 0, sizeof(peers));
    jnet_tool_config_init(&file_cfg);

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
            if (!parse_id(file_cfg.exit_id, &st.exit_id)) {
                fprintf(stderr, "config: bad tun.exit\n");
                return 2;
            }
            st.have_exit = 1;
        }
        if (file_cfg.have_exit_secret && file_cfg.exit_secret[0] != '\0') {
            snprintf(st.exit_secret, sizeof(st.exit_secret), "%s",
                     file_cfg.exit_secret);
            st.have_exit_secret = 1;
        }
        for (i = 0; i < (int)file_cfg.exit_allow_count; ++i) {
            if (!exit_rule_add(st.exit_allow, &st.exit_allow_count,
                               TUN_MAX_EXIT_RULES, file_cfg.exit_allow[i])) {
                fprintf(stderr, "config: bad tun.exit_allow\n");
                return 2;
            }
        }
        for (i = 0; i < (int)file_cfg.exit_deny_count; ++i) {
            if (!exit_rule_add(st.exit_deny, &st.exit_deny_count,
                               TUN_MAX_EXIT_RULES, file_cfg.exit_deny[i])) {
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
            if (!map_add_spec(&st, file_cfg.maps[i], 6)) {
                fprintf(stderr, "config: bad map entry\n");
                return 2;
            }
        }
        for (i = 0; i < (int)file_cfg.map4_count; ++i) {
            if (!map_add_spec(&st, file_cfg.maps4[i], 4)) {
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
            char *arg = argv[++i];
            char *eq = strchr(arg, '=');
            uint8_t ipv6[16];
            jnet_node_id id;

            if (eq == NULL) {
                fprintf(stderr, "bad --map (want IPV6=NODE_ID)\n");
                return 2;
            }
            *eq = '\0';
            if (jnet_address_ipv6_parse(arg, ipv6) != JNET_OK ||
                !parse_id(eq + 1, &id)) {
                fprintf(stderr, "bad --map value\n");
                return 2;
            }
            if (!map_add(&st, 6, ipv6, &id)) {
                fprintf(stderr, "map table full\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--map4") == 0 && i + 1 < argc) {
            char *arg = argv[++i];
            char *eq = strchr(arg, '=');
            uint8_t ipv4[16];
            jnet_node_id id;

            if (eq == NULL) {
                fprintf(stderr, "bad --map4 (want A.B.C.D=NODE_ID)\n");
                return 2;
            }
            *eq = '\0';
            memset(ipv4, 0, sizeof(ipv4));
            if (!parse_ipv4(arg, ipv4) || !parse_id(eq + 1, &id)) {
                fprintf(stderr, "bad --map4 value\n");
                return 2;
            }
            if (!map_add(&st, 4, ipv4, &id)) {
                fprintf(stderr, "map table full\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--exit") == 0 && i + 1 < argc) {
            if (!parse_id(argv[++i], &st.exit_id)) {
                fprintf(stderr, "bad --exit node id\n");
                return 2;
            }
            st.have_exit = 1;
        } else if (strcmp(argv[i], "--exit-secret") == 0 && i + 1 < argc) {
            const char *secret = argv[++i];

            if (secret[0] == '\0' || strlen(secret) >= sizeof(st.exit_secret)) {
                fprintf(stderr, "bad --exit-secret\n");
                return 2;
            }
            snprintf(st.exit_secret, sizeof(st.exit_secret), "%s", secret);
            st.have_exit_secret = 1;
        } else if (strcmp(argv[i], "--exit-allow") == 0 && i + 1 < argc) {
            if (!exit_rule_add(st.exit_allow, &st.exit_allow_count,
                               TUN_MAX_EXIT_RULES, argv[++i])) {
                fprintf(stderr, "bad --exit-allow node id\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--exit-deny") == 0 && i + 1 < argc) {
            if (!exit_rule_add(st.exit_deny, &st.exit_deny_count,
                               TUN_MAX_EXIT_RULES, argv[++i])) {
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
    /*
     * Register the TUN fd with the reactor where the platform exposes one
     * (Linux). Otherwise drain_tun only runs after reactor_run_once() returns,
     * so a TUN packet can wait up to the reactor timeout (~5 ms) on each side.
     */
    {
        int tfd = jnet_tun_fd(st.tun);

        if (tfd >= 0) {
            (void)jnet_reactor_add(st.reactor, (jnet_socket)tfd,
                                   JNET_REACTOR_READ, tun_readable, &st,
                                   &st.tun_handle);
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
    refresh_maps(&st);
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
        tun_flush_writeq(&st);
        if (tun_polled) {
            drain_tun(&st);
        }
        if (last_maps == 0 || now - last_maps >= 100u) {
            last_maps = now;
            refresh_maps(&st);
        }
        if (jnet_profile_flag &&
            (last_prof == 0 || now - last_prof >= 5000u)) {
            last_prof = now;
            jnet_profile_dump("jnet-tun");
        }
        if (last_stats == 0) {
            last_stats = now;
        } else if (now - last_stats >= 5000u) {
            last_stats = now;
            printf("stats rx=%llu tx=%llu unmapped=%llu full=%llu "
                   "oversize=%llu exit_acl=%llu maps=%zu\n",
                   (unsigned long long)st.tun_rx,
                   (unsigned long long)st.tun_tx,
                   (unsigned long long)st.drop_unmapped,
                   (unsigned long long)st.drop_full,
                   (unsigned long long)st.drop_oversize,
                   (unsigned long long)st.drop_exit_acl,
                   st.map_count);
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
    tun_free_writeq(&st);
    jnet_tun_destroy(st.tun);
    jnet_discovery_destroy(disc);
    jnet_node_destroy(st.node);
    jnet_io_destroy(st.io);
    jnet_reactor_destroy(st.reactor);
    jnet_identity_clear(&identity);
    return 0;
}
