/*
 * TUN data plane for `jnet -c` instances.
 *
 * Mirrors the layer-3 behaviour of jnet-tun: packets read from the TUN device
 * are mapped to a destination node id (overlay IPv6 or learned IPv4) and sent
 * through jnet_node_send(); packets received from peers are written back to
 * the TUN device. IPv4 exit auth/ACL support matches jnet-tun.
 */

#include "jnet_scenario_tun.h"

#include <jnet/address.h>
#include <jnet/crypto.h>
#include <jnet/route_os.h>
#include <jnet/tun.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#endif

#define SC_TUN_MAX_MAPS 64
#define SC_TUN_MAX_EXIT_RULES 64
#define SC_TUN_MAX_EXIT_AUTH 64
#define SC_TUN_EXIT_AUTH_TTL_MS 300000u
#define SC_TUN_EXIT_REAUTH_MS 60000u
#define SC_TUN_EXIT_HASH_SIZE 32u
#define SC_TUN_PACKET_MAX 65536
#define SC_TUN_WRITE_QUEUE 16u

typedef struct sc_tun_exit_auth {
    jnet_node_id id;
    int authorized;
    jnet_time_ms last_ms;
} sc_tun_exit_auth;

typedef struct sc_tun_map {
    uint8_t family; /* 4 or 6 */
    uint8_t addr[16];
    jnet_node_id id;
} sc_tun_map;

struct scenario_tun {
    jnet_reactor *reactor;
    jnet_node *node;
    jnet_node_id self;
    uint8_t self_ipv6[16];
    int have_ipv6;
    jnet_tun *dev;
    jnet_reactor_handle handle;
    char tun_name[32];
    char label[64];
    char route_prefix[80];
    int install_routes;
    int routes_installed;
    sc_tun_map maps[SC_TUN_MAX_MAPS];
    size_t map_count;
    int have_exit;
    jnet_node_id exit_id;
    char exit_secret[256];
    int have_exit_secret;
    jnet_node_id exit_allow[SC_TUN_MAX_EXIT_RULES];
    size_t exit_allow_count;
    jnet_node_id exit_deny[SC_TUN_MAX_EXIT_RULES];
    size_t exit_deny_count;
    sc_tun_exit_auth exit_auth[SC_TUN_MAX_EXIT_AUTH];
    int exit_authorized;
    jnet_time_ms exit_auth_last_ms;
    uint8_t *writeq_data[SC_TUN_WRITE_QUEUE];
    size_t writeq_len[SC_TUN_WRITE_QUEUE];
    size_t writeq_head;
    size_t writeq_tail;
    size_t writeq_count;
};

static jnet_time_ms sc_tun_now_ms(void)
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

static int sc_hexval(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int sc_parse_id(const char *text, jnet_node_id *id)
{
    size_t i;

    if (text == NULL || strlen(text) != JNET_NODE_ID_SIZE * 2u) {
        return 0;
    }
    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        int hi = sc_hexval(text[i * 2u]);
        int lo = sc_hexval(text[i * 2u + 1u]);

        if (hi < 0 || lo < 0) {
            return 0;
        }
        id->bytes[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static int sc_parse_ipv4(const char *text, uint8_t out[4])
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

static int sc_id_in_list(const jnet_node_id *list, size_t count,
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

static int sc_map_add(scenario_tun *t, uint8_t family,
                      const uint8_t addr[16], const jnet_node_id *id)
{
    size_t alen = family == 4 ? 4u : 16u;
    size_t i;

    for (i = 0; i < t->map_count; ++i) {
        if (t->maps[i].family == family &&
            memcmp(t->maps[i].addr, addr, alen) == 0) {
            t->maps[i].id = *id;
            return 1;
        }
    }
    if (t->map_count >= SC_TUN_MAX_MAPS) {
        return 0;
    }
    memset(&t->maps[t->map_count], 0, sizeof(t->maps[t->map_count]));
    t->maps[t->map_count].family = family;
    memcpy(t->maps[t->map_count].addr, addr, alen);
    t->maps[t->map_count].id = *id;
    ++t->map_count;
    return 1;
}

static const jnet_node_id *sc_map_find(const scenario_tun *t, uint8_t family,
                                       const uint8_t addr[16])
{
    size_t alen = family == 4 ? 4u : 16u;
    size_t i;

    for (i = 0; i < t->map_count; ++i) {
        if (t->maps[i].family == family &&
            memcmp(t->maps[i].addr, addr, alen) == 0) {
            return &t->maps[i].id;
        }
    }
    return NULL;
}

static int sc_map_add_spec(scenario_tun *t, const char *spec, int family)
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
    if (!sc_parse_id(eq + 1, &id)) {
        return 0;
    }
    if (family == 6) {
        if (jnet_address_ipv6_parse(buf, addr) != JNET_OK) {
            return 0;
        }
    } else {
        memset(addr, 0, sizeof(addr));
        if (!sc_parse_ipv4(buf, addr)) {
            return 0;
        }
    }
    return sc_map_add(t, (uint8_t)family, addr, &id);
}

static int sc_exit_peer_allowed(const scenario_tun *t,
                                const jnet_node_id *peer)
{
    if (sc_id_in_list(t->exit_deny, t->exit_deny_count, peer)) {
        return 0;
    }
    if (t->exit_allow_count != 0 &&
        !sc_id_in_list(t->exit_allow, t->exit_allow_count, peer)) {
        return 0;
    }
    return 1;
}

static int sc_ct_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0;
    size_t i;

    for (i = 0; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static int sc_exit_proof(const char *secret, const jnet_node_id *peer,
                         uint8_t out[SC_TUN_EXIT_HASH_SIZE])
{
    static const char domain[] = "jnet-exit-v1";
    uint8_t input[sizeof(domain) + 256u + JNET_NODE_ID_SIZE];
    size_t secret_len = strlen(secret);
    size_t pos = 0;
    size_t out_len = SC_TUN_EXIT_HASH_SIZE;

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
           out_len == SC_TUN_EXIT_HASH_SIZE;
}

static void sc_exit_auth_mark(scenario_tun *t, const jnet_node_id *peer,
                              jnet_time_ms now)
{
    size_t i;
    size_t slot = 0;

    for (i = 0; i < SC_TUN_MAX_EXIT_AUTH; ++i) {
        if (t->exit_auth[i].last_ms == 0) {
            slot = i;
            break;
        }
        if (t->exit_auth[i].last_ms < t->exit_auth[slot].last_ms) {
            slot = i;
        }
        if (jnet_node_id_equal(&t->exit_auth[i].id, peer)) {
            slot = i;
            break;
        }
    }
    t->exit_auth[slot].id = *peer;
    t->exit_auth[slot].authorized = 1;
    t->exit_auth[slot].last_ms = now;
}

static int sc_exit_peer_authorized(const scenario_tun *t,
                                   const jnet_node_id *peer,
                                   jnet_time_ms now)
{
    size_t i;

    if (!t->have_exit_secret) {
        return 1;
    }
    for (i = 0; i < SC_TUN_MAX_EXIT_AUTH; ++i) {
        if (t->exit_auth[i].last_ms != 0 &&
            jnet_node_id_equal(&t->exit_auth[i].id, peer)) {
            return t->exit_auth[i].authorized &&
                   now - t->exit_auth[i].last_ms <= SC_TUN_EXIT_AUTH_TTL_MS;
        }
    }
    return 0;
}

static void sc_exit_send_ack(scenario_tun *t, const jnet_node_id *peer)
{
    static const uint8_t ack[4] = { 'J', 'E', 'X', '2' };

    (void)jnet_node_send(t->node, peer, ack, sizeof(ack));
}

static int sc_exit_handle_control(scenario_tun *t, const jnet_node_id *peer,
                                  const uint8_t *data, size_t len,
                                  jnet_time_ms now)
{
    if (len == 4u && memcmp(data, "JEX2", 4u) == 0) {
        if (t->have_exit && jnet_node_id_equal(peer, &t->exit_id)) {
            t->exit_authorized = 1;
        }
        return 1;
    }
    if (len == 4u + SC_TUN_EXIT_HASH_SIZE && memcmp(data, "JEX1", 4u) == 0) {
        if (!sc_exit_peer_allowed(t, peer)) {
            return 1;
        }
        if (t->have_exit_secret) {
            uint8_t expected[SC_TUN_EXIT_HASH_SIZE];

            if (!sc_exit_proof(t->exit_secret, peer, expected) ||
                !sc_ct_equal(expected, data + 4, SC_TUN_EXIT_HASH_SIZE)) {
                return 1;
            }
            sc_exit_auth_mark(t, peer, now);
        }
        sc_exit_send_ack(t, peer);
        return 1;
    }
    return 0;
}

static void sc_exit_send_auth(scenario_tun *t, jnet_time_ms now)
{
    uint8_t packet[4u + SC_TUN_EXIT_HASH_SIZE];
    jnet_time_ms interval;

    if (!t->have_exit || !t->have_exit_secret) {
        return;
    }
    interval = t->exit_authorized ? SC_TUN_EXIT_REAUTH_MS : 1000u;
    if (t->exit_auth_last_ms != 0 &&
        now - t->exit_auth_last_ms < interval) {
        return;
    }
    memcpy(packet, "JEX1", 4u);
    if (!sc_exit_proof(t->exit_secret, &t->self, packet + 4)) {
        return;
    }
    (void)jnet_node_send(t->node, &t->exit_id, packet, sizeof(packet));
    t->exit_auth_last_ms = now;
}

static void sc_flush_writeq(scenario_tun *t);
static void sc_drain_tun(scenario_tun *t);

static void sc_tun_readable(void *ctx, jnet_reactor_handle handle,
                            int events)
{
    scenario_tun *t = (scenario_tun *)ctx;

    (void)handle;
    if (events & JNET_REACTOR_READ) {
        sc_flush_writeq(t);
        sc_drain_tun(t);
    }
}

static void sc_drain_tun(scenario_tun *t)
{
    uint8_t packet[SC_TUN_PACKET_MAX];
    size_t len;
    unsigned budget = 64;
    jnet_time_ms now = sc_tun_now_ms();

    while (budget-- != 0) {
        const jnet_node_id *dst = NULL;
        jnet_status status;

        status = jnet_tun_read(t->dev, packet, sizeof(packet), &len);
        if (status != JNET_OK) {
            break;
        }
        if (len < 20u) {
            continue;
        }
        {
            unsigned version = packet[0] >> 4;

            if (version == 4u) {
                dst = sc_map_find(t, 4, packet + 16);
                if (dst == NULL && t->have_exit) {
                    dst = &t->exit_id;
                }
            } else if (version == 6u) {
                if (len < 40u) {
                    continue;
                }
                dst = sc_map_find(t, 6, packet + 24);
            } else {
                continue;
            }
        }
        if (len > JNET_SESSION_MAX_PAYLOAD) {
            continue;
        }
        if (dst == NULL || jnet_node_id_equal(dst, &t->self)) {
            continue;
        }
        if (t->have_exit && jnet_node_id_equal(dst, &t->exit_id)) {
            sc_exit_send_auth(t, now);
        }
        (void)jnet_node_send(t->node, dst, packet, len);
    }
}

static void sc_flush_writeq(scenario_tun *t)
{
    while (t->writeq_count != 0) {
        size_t idx = t->writeq_head;
        jnet_status status = jnet_tun_write(t->dev, t->writeq_data[idx],
                                            t->writeq_len[idx]);

        if (status == JNET_ERR_AGAIN) {
            break;
        }
        free(t->writeq_data[idx]);
        t->writeq_data[idx] = NULL;
        t->writeq_len[idx] = 0;
        t->writeq_head = (idx + 1u) % SC_TUN_WRITE_QUEUE;
        --t->writeq_count;
    }
}

static int sc_queue_write(scenario_tun *t, const uint8_t *data, size_t len)
{
    uint8_t *copy;
    size_t tail;

    if (t->writeq_count >= SC_TUN_WRITE_QUEUE) {
        return 0;
    }
    copy = (uint8_t *)malloc(len != 0 ? len : 1u);
    if (copy == NULL) {
        return 0;
    }
    if (len != 0) {
        memcpy(copy, data, len);
    }
    tail = t->writeq_tail;
    t->writeq_data[tail] = copy;
    t->writeq_len[tail] = len;
    t->writeq_tail = (tail + 1u) % SC_TUN_WRITE_QUEUE;
    ++t->writeq_count;
    return 1;
}

void scenario_tun_poll(scenario_tun *t)
{
    if (t == NULL || t->dev == NULL) {
        return;
    }
    sc_flush_writeq(t);
    /* On platforms with a pollable TUN fd the reactor read callback drains
     * packets; only timer-polled backends need the explicit drain here. */
    if (jnet_tun_fd(t->dev) < 0) {
        sc_drain_tun(t);
    }
}

void scenario_tun_on_message(scenario_tun *t, const jnet_node_id *src,
                             const uint8_t *data, size_t len)
{
    jnet_time_ms now;

    if (t == NULL || data == NULL || len == 0 || src == NULL) {
        return;
    }
    now = sc_tun_now_ms();
    if (sc_exit_handle_control(t, src, data, len, now)) {
        return;
    }
    if (!t->have_exit &&
        (!sc_exit_peer_allowed(t, src) ||
         !sc_exit_peer_authorized(t, src, now))) {
        return;
    }
    if (len >= 20u && (data[0] >> 4) == 4u) {
        uint8_t ip[16];

        memset(ip, 0, sizeof(ip));
        memcpy(ip, data + 12, 4);
        (void)sc_map_add(t, 4, ip, src);
    } else if (len >= 40u && (data[0] >> 4) == 6u) {
        uint8_t ip[16];

        memcpy(ip, data + 8, 16);
        (void)sc_map_add(t, 6, ip, src);
    }
    sc_flush_writeq(t);
    if (t->writeq_count != 0 ||
        jnet_tun_write(t->dev, data, len) == JNET_ERR_AGAIN) {
        (void)sc_queue_write(t, data, len);
    }
}

void scenario_tun_on_peer(scenario_tun *t, const jnet_node_id *peer, int up)
{
    uint8_t ipv6[16];

    if (t == NULL || peer == NULL || !up) {
        return;
    }
    if (jnet_address_ipv6(peer, ipv6) == JNET_OK) {
        (void)sc_map_add(t, 6, ipv6, peer);
    }
}

void scenario_tun_refresh_maps(scenario_tun *t)
{
    jnet_node_id ids[JNET_NODE_MAX_LINKS];
    size_t n;
    size_t i;

    if (t == NULL || t->node == NULL) {
        return;
    }
    n = jnet_node_known_ids(t->node, ids, sizeof(ids) / sizeof(ids[0]));
    for (i = 0; i < n; ++i) {
        uint8_t ipv6[16];

        if (jnet_address_ipv6(&ids[i], ipv6) == JNET_OK) {
            (void)sc_map_add(t, 6, ipv6, &ids[i]);
        }
    }
}

static void sc_remove_routes(scenario_tun *t)
{
#if !defined(_WIN32)
    if (t->routes_installed && t->tun_name[0] != '\0') {
        (void)jnet_route_os_remove(t->tun_name,
                                   t->have_ipv6 ? t->self_ipv6 : NULL,
                                   t->route_prefix);
        t->routes_installed = 0;
    }
#else
    (void)t;
#endif
}

void scenario_tun_destroy(scenario_tun *t)
{
    size_t i;

    if (t == NULL) {
        return;
    }
    if (t->handle != 0 && t->reactor != NULL) {
        (void)jnet_reactor_remove(t->reactor, t->handle);
        t->handle = 0;
    }
    sc_remove_routes(t);
    for (i = 0; i < SC_TUN_WRITE_QUEUE; ++i) {
        free(t->writeq_data[i]);
    }
    jnet_tun_destroy(t->dev);
    free(t);
}

int scenario_tun_configured(const jnet_tool_config *cfg)
{
    if (cfg == NULL) {
        return 0;
    }
    if (cfg->have_tun_enabled) {
        return cfg->tun_enabled;
    }
    /* Generated configs carry a default tun block with install_routes=false;
     * do not open TUN for those unless the script actually asks for it. */
    return (cfg->have_install_routes && cfg->install_routes) ||
           cfg->have_exit || cfg->have_exit_secret ||
           cfg->exit_allow_count != 0 || cfg->exit_deny_count != 0 ||
           cfg->map_count != 0 || cfg->map4_count != 0;
}

scenario_tun *scenario_tun_start(jnet_reactor *reactor, jnet_node *node,
                                 const jnet_tool_config *cfg,
                                 const jnet_node_id *self,
                                 const uint8_t self_ipv6[16], int have_ipv6,
                                 const char *label, char *err, size_t err_cap)
{
    scenario_tun *t;
    jnet_tun_config tcfg;
    const char *tun_name;
    uint16_t mtu;
    size_t i;

    if (cfg == NULL || node == NULL || self == NULL) {
        snprintf(err, err_cap, "bad TUN configuration");
        return NULL;
    }
    t = (scenario_tun *)calloc(1, sizeof(*t));
    if (t == NULL) {
        snprintf(err, err_cap, "out of memory");
        return NULL;
    }
    t->reactor = reactor;
    t->node = node;
    t->self = *self;
    if (self_ipv6 != NULL && have_ipv6) {
        memcpy(t->self_ipv6, self_ipv6, sizeof(t->self_ipv6));
        t->have_ipv6 = 1;
    }
    snprintf(t->label, sizeof(t->label), "%s",
             label != NULL ? label : "inst");
    snprintf(t->route_prefix, sizeof(t->route_prefix), "600::/7");
    if (cfg->have_address_prefix &&
        jnet_route_os_format_prefix(cfg->address_prefix,
                                    cfg->address_prefix_bits, t->route_prefix,
                                    sizeof(t->route_prefix)) != JNET_OK) {
        snprintf(t->route_prefix, sizeof(t->route_prefix), "600::/7");
    }
    if (cfg->have_exit) {
        if (!sc_parse_id(cfg->exit_id, &t->exit_id)) {
            snprintf(err, err_cap, "bad tun.exit");
            goto fail;
        }
        t->have_exit = 1;
    }
    if (cfg->have_exit_secret) {
        snprintf(t->exit_secret, sizeof(t->exit_secret), "%s",
                 cfg->exit_secret);
        t->have_exit_secret = 1;
    }
    for (i = 0;
         i < cfg->exit_allow_count && i < (size_t)SC_TUN_MAX_EXIT_RULES;
         ++i) {
        if (!sc_parse_id(cfg->exit_allow[i],
                         &t->exit_allow[t->exit_allow_count])) {
            snprintf(err, err_cap, "bad tun.exit_allow");
            goto fail;
        }
        ++t->exit_allow_count;
    }
    for (i = 0;
         i < cfg->exit_deny_count && i < (size_t)SC_TUN_MAX_EXIT_RULES;
         ++i) {
        if (!sc_parse_id(cfg->exit_deny[i],
                         &t->exit_deny[t->exit_deny_count])) {
            snprintf(err, err_cap, "bad tun.exit_deny");
            goto fail;
        }
        ++t->exit_deny_count;
    }
    for (i = 0; i < cfg->map_count && i < (size_t)SC_TUN_MAX_MAPS; ++i) {
        if (!sc_map_add_spec(t, cfg->maps[i], 6)) {
            snprintf(err, err_cap, "bad map entry");
            goto fail;
        }
    }
    for (i = 0; i < cfg->map4_count && i < (size_t)SC_TUN_MAX_MAPS; ++i) {
        if (!sc_map_add_spec(t, cfg->maps4[i], 4)) {
            snprintf(err, err_cap, "bad map4 entry");
            goto fail;
        }
    }

    tun_name = cfg->have_tun_name ? cfg->tun_name : NULL;
    mtu = cfg->have_mtu ? cfg->mtu : 1280u;
    memset(&tcfg, 0, sizeof(tcfg));
    tcfg.name = tun_name;
    tcfg.mtu = mtu;
    if (jnet_tun_open(&tcfg, &t->dev) != JNET_OK) {
        snprintf(err, err_cap, "tun open failed (needs root/CAP_NET_ADMIN)");
        goto fail;
    }
    if (jnet_tun_name(t->dev, t->tun_name, sizeof(t->tun_name)) != JNET_OK) {
        snprintf(t->tun_name, sizeof(t->tun_name), "%.*s",
                 (int)sizeof(t->tun_name) - 1,
                 tun_name != NULL ? tun_name : "jnet");
    }
    printf("[%s] tun=%s mtu=%u\n", t->label, t->tun_name,
           (unsigned)jnet_tun_mtu(t->dev));
#if !defined(_WIN32)
    if (cfg->install_routes && t->tun_name[0] != '\0') {
        t->install_routes = 1;
        if (jnet_route_os_install(t->tun_name,
                                  t->have_ipv6 ? t->self_ipv6 : NULL,
                                  t->route_prefix) == JNET_OK) {
            t->routes_installed = 1;
            printf("[%s] route=%s dev %s\n", t->label, t->route_prefix,
                   t->tun_name);
        } else {
            fprintf(stderr,
                    "[%s] warning: cannot install route %s on %s "
                    "(needs root/CAP_NET_ADMIN)\n",
                    t->label, t->route_prefix, t->tun_name);
        }
    }
#else
    (void)cfg->install_routes;
#endif
    {
        int fd = jnet_tun_fd(t->dev);

        if (fd >= 0 && t->reactor != NULL) {
            (void)jnet_reactor_add(t->reactor, (jnet_socket)fd,
                                   JNET_REACTOR_READ, sc_tun_readable, t,
                                   &t->handle);
        }
    }
    scenario_tun_refresh_maps(t);
    fflush(stdout);
    return t;

fail:
    scenario_tun_destroy(t);
    return NULL;
}
