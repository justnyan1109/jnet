/*
 * Shared TUN data plane for jnet-tun and `jnet -c` scenarios.
 *
 * Maps overlay destinations to node ids, forwards packets to/from a TUN
 * device, learns peer addresses, and handles IPv4 exit authentication/ACL.
 */

#include "jnet_tun_plane.h"

#include <jnet/address.h>
#include <jnet/crypto.h>
#include <jnet/profile.h>
#include <jnet/trace.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#endif

#define PLANE_EXIT_AUTH_TTL_MS 300000u
#define PLANE_EXIT_REAUTH_MS 60000u
#define PLANE_EXIT_HASH_SIZE 32u
#define PLANE_MAX_EXIT_AUTH 64u
#define PLANE_PACKET_MAX 65536u
#define PLANE_WRITE_QUEUE 16u

typedef struct plane_exit_auth {
    jnet_node_id id;
    int authorized;
    jnet_time_ms last_ms;
} plane_exit_auth;

struct jnet_tun_plane {
    jnet_tun_plane_cfg cfg;
    jnet_node_id self;
    uint8_t self_ipv6[16];
    int have_ipv6;
    jnet_reactor_handle tun_handle;
    int exit_authorized;
    jnet_time_ms exit_auth_last_ms;
    plane_exit_auth exit_auth[PLANE_MAX_EXIT_AUTH];
    jnet_tun_plane_stats stats;
    int trace_tx;
    int trace_rx;
    uint8_t *writeq_data[PLANE_WRITE_QUEUE];
    size_t writeq_len[PLANE_WRITE_QUEUE];
    size_t writeq_head;
    size_t writeq_tail;
    size_t writeq_count;
};

static jnet_time_ms plane_now_ms(void)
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

static int plane_hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int plane_parse_id(const char *text, jnet_node_id *id)
{
    size_t i;

    if (text == NULL || strlen(text) != JNET_NODE_ID_SIZE * 2u) {
        return 0;
    }
    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        int hi = plane_hexval(text[i * 2u]);
        int lo = plane_hexval(text[i * 2u + 1u]);

        if (hi < 0 || lo < 0) {
            return 0;
        }
        id->bytes[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static int plane_parse_ipv4(const char *text, uint8_t out[4])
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

void jnet_tun_plane_cfg_init(jnet_tun_plane_cfg *cfg)
{
    if (cfg != NULL) {
        memset(cfg, 0, sizeof(*cfg));
    }
}

int jnet_tun_plane_cfg_set_exit(jnet_tun_plane_cfg *cfg, const char *text)
{
    jnet_node_id id;

    if (cfg == NULL || !plane_parse_id(text, &id)) {
        return 0;
    }
    cfg->exit_id = id;
    cfg->have_exit = 1;
    return 1;
}

int jnet_tun_plane_cfg_set_exit_secret(jnet_tun_plane_cfg *cfg,
                                        const char *secret)
{
    if (cfg == NULL || secret == NULL || secret[0] == '\0' ||
        strlen(secret) >= sizeof(cfg->exit_secret)) {
        return 0;
    }
    snprintf(cfg->exit_secret, sizeof(cfg->exit_secret), "%s", secret);
    cfg->have_exit_secret = 1;
    return 1;
}

int jnet_tun_plane_cfg_add_exit_rule(jnet_tun_plane_cfg *cfg,
                                      const char *text, int deny)
{
    jnet_node_id id;

    if (cfg == NULL || !plane_parse_id(text, &id)) {
        return 0;
    }
    if (deny) {
        if (cfg->exit_deny_count >= JNET_TUN_PLANE_MAX_EXIT_RULES) {
            return 0;
        }
        cfg->exit_deny[cfg->exit_deny_count++] = id;
    } else {
        if (cfg->exit_allow_count >= JNET_TUN_PLANE_MAX_EXIT_RULES) {
            return 0;
        }
        cfg->exit_allow[cfg->exit_allow_count++] = id;
    }
    return 1;
}

static int plane_cfg_map_add(jnet_tun_plane_cfg *cfg, uint8_t family,
                             const uint8_t addr[16],
                             const jnet_node_id *id)
{
    size_t alen = family == 4u ? 4u : 16u;
    size_t i;

    for (i = 0; i < cfg->map_count; ++i) {
        if (cfg->maps[i].family == family &&
            memcmp(cfg->maps[i].addr, addr, alen) == 0) {
            cfg->maps[i].id = *id;
            return 1;
        }
    }
    if (cfg->map_count >= JNET_TUN_PLANE_MAX_MAPS) {
        return 0;
    }
    memset(&cfg->maps[cfg->map_count], 0, sizeof(cfg->maps[cfg->map_count]));
    cfg->maps[cfg->map_count].family = family;
    memcpy(cfg->maps[cfg->map_count].addr, addr, alen);
    cfg->maps[cfg->map_count].id = *id;
    ++cfg->map_count;
    return 1;
}

int jnet_tun_plane_cfg_add_map(jnet_tun_plane_cfg *cfg, const char *spec,
                                int family)
{
    char buf[128];
    char *eq;
    uint8_t addr[16];
    jnet_node_id id;

    if (cfg == NULL || spec == NULL || strlen(spec) >= sizeof(buf)) {
        return 0;
    }
    snprintf(buf, sizeof(buf), "%s", spec);
    eq = strchr(buf, '=');
    if (eq == NULL) {
        return 0;
    }
    *eq = '\0';
    if (!plane_parse_id(eq + 1, &id)) {
        return 0;
    }
    if (family == 6) {
        if (jnet_address_ipv6_parse(buf, addr) != JNET_OK) {
            return 0;
        }
    } else {
        memset(addr, 0, sizeof(addr));
        if (!plane_parse_ipv4(buf, addr)) {
            return 0;
        }
    }
    return plane_cfg_map_add(cfg, (uint8_t)family, addr, &id);
}

static int plane_id_in_list(const jnet_node_id *list, size_t count,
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

static int plane_map_add(jnet_tun_plane *plane, uint8_t family,
                         const uint8_t addr[16], const jnet_node_id *id)
{
    if (!plane_cfg_map_add(&plane->cfg, family, addr, id)) {
        return 0;
    }
    if (plane->cfg.trace) {
        JNET_TRACE_ID_AT(plane_now_ms(), "map", id);
    }
    return 1;
}

static const jnet_node_id *plane_map_find(const jnet_tun_plane *plane,
                                          uint8_t family,
                                          const uint8_t addr[16])
{
    size_t alen = family == 4u ? 4u : 16u;
    size_t i;

    for (i = 0; i < plane->cfg.map_count; ++i) {
        if (plane->cfg.maps[i].family == family &&
            memcmp(plane->cfg.maps[i].addr, addr, alen) == 0) {
            return &plane->cfg.maps[i].id;
        }
    }
    return NULL;
}

static int plane_exit_peer_allowed(const jnet_tun_plane *plane,
                                   const jnet_node_id *peer)
{
    if (plane_id_in_list(plane->cfg.exit_deny, plane->cfg.exit_deny_count,
                         peer)) {
        return 0;
    }
    if (plane->cfg.exit_allow_count != 0 &&
        !plane_id_in_list(plane->cfg.exit_allow, plane->cfg.exit_allow_count,
                          peer)) {
        return 0;
    }
    return 1;
}

static int plane_ct_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0;
    size_t i;

    for (i = 0; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static int plane_exit_proof(const char *secret, const jnet_node_id *peer,
                            uint8_t out[PLANE_EXIT_HASH_SIZE])
{
    static const char domain[] = "jnet-exit-v1";
    uint8_t input[sizeof(domain) + 256u + JNET_NODE_ID_SIZE];
    size_t secret_len = strlen(secret);
    size_t pos = 0;
    size_t out_len = PLANE_EXIT_HASH_SIZE;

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
           out_len == PLANE_EXIT_HASH_SIZE;
}

static void plane_exit_auth_mark(jnet_tun_plane *plane,
                                 const jnet_node_id *peer, jnet_time_ms now)
{
    size_t i;
    size_t slot = 0;

    for (i = 0; i < PLANE_MAX_EXIT_AUTH; ++i) {
        if (plane->exit_auth[i].last_ms == 0) {
            slot = i;
            break;
        }
        if (plane->exit_auth[i].last_ms < plane->exit_auth[slot].last_ms) {
            slot = i;
        }
        if (jnet_node_id_equal(&plane->exit_auth[i].id, peer)) {
            slot = i;
            break;
        }
    }
    plane->exit_auth[slot].id = *peer;
    plane->exit_auth[slot].authorized = 1;
    plane->exit_auth[slot].last_ms = now;
}

static int plane_exit_peer_authorized(const jnet_tun_plane *plane,
                                      const jnet_node_id *peer,
                                      jnet_time_ms now)
{
    size_t i;

    if (!plane->cfg.have_exit_secret) {
        return 1;
    }
    for (i = 0; i < PLANE_MAX_EXIT_AUTH; ++i) {
        if (plane->exit_auth[i].last_ms != 0 &&
            jnet_node_id_equal(&plane->exit_auth[i].id, peer)) {
            return plane->exit_auth[i].authorized &&
                   now - plane->exit_auth[i].last_ms <= PLANE_EXIT_AUTH_TTL_MS;
        }
    }
    return 0;
}

static void plane_exit_send_ack(jnet_tun_plane *plane,
                                const jnet_node_id *peer)
{
    static const uint8_t ack[4] = { 'J', 'E', 'X', '2' };

    (void)jnet_node_send(plane->cfg.node, peer, ack, sizeof(ack));
}

static int plane_exit_handle_control(jnet_tun_plane *plane,
                                     const jnet_node_id *peer,
                                     const uint8_t *data, size_t len,
                                     jnet_time_ms now)
{
    if (len == 4u && memcmp(data, "JEX2", 4u) == 0) {
        if (plane->cfg.have_exit &&
            jnet_node_id_equal(peer, &plane->cfg.exit_id)) {
            plane->exit_authorized = 1;
        }
        return 1;
    }
    if (len == 4u + PLANE_EXIT_HASH_SIZE && memcmp(data, "JEX1", 4u) == 0) {
        if (!plane_exit_peer_allowed(plane, peer)) {
            ++plane->stats.drop_exit_acl;
            return 1;
        }
        if (plane->cfg.have_exit_secret) {
            uint8_t expected[PLANE_EXIT_HASH_SIZE];

            if (!plane_exit_proof(plane->cfg.exit_secret, peer, expected) ||
                !plane_ct_equal(expected, data + 4, PLANE_EXIT_HASH_SIZE)) {
                ++plane->stats.drop_exit_acl;
                return 1;
            }
            plane_exit_auth_mark(plane, peer, now);
        }
        plane_exit_send_ack(plane, peer);
        return 1;
    }
    return 0;
}

static void plane_exit_send_auth(jnet_tun_plane *plane, jnet_time_ms now)
{
    uint8_t packet[4u + PLANE_EXIT_HASH_SIZE];
    jnet_time_ms interval;

    if (!plane->cfg.have_exit || !plane->cfg.have_exit_secret) {
        return;
    }
    interval = plane->exit_authorized ? PLANE_EXIT_REAUTH_MS : 1000u;
    if (plane->exit_auth_last_ms != 0 &&
        now - plane->exit_auth_last_ms < interval) {
        return;
    }
    memcpy(packet, "JEX1", 4u);
    if (!plane_exit_proof(plane->cfg.exit_secret, &plane->self, packet + 4)) {
        return;
    }
    (void)jnet_node_send(plane->cfg.node, &plane->cfg.exit_id, packet,
                         sizeof(packet));
    plane->exit_auth_last_ms = now;
}

static void plane_flush_writeq(jnet_tun_plane *plane)
{
    while (plane->writeq_count != 0) {
        size_t idx = plane->writeq_head;
        jnet_status status = jnet_tun_write(plane->cfg.tun,
                                            plane->writeq_data[idx],
                                            plane->writeq_len[idx]);

        if (status == JNET_ERR_AGAIN) {
            break;
        }
        free(plane->writeq_data[idx]);
        plane->writeq_data[idx] = NULL;
        plane->writeq_len[idx] = 0;
        plane->writeq_head = (idx + 1u) % PLANE_WRITE_QUEUE;
        --plane->writeq_count;
    }
}

static int plane_queue_write(jnet_tun_plane *plane, const uint8_t *data,
                             size_t len)
{
    uint8_t *copy;
    size_t tail;

    if (plane->writeq_count >= PLANE_WRITE_QUEUE) {
        return 0;
    }
    copy = (uint8_t *)malloc(len != 0 ? len : 1u);
    if (copy == NULL) {
        return 0;
    }
    if (len != 0) {
        memcpy(copy, data, len);
    }
    tail = plane->writeq_tail;
    plane->writeq_data[tail] = copy;
    plane->writeq_len[tail] = len;
    plane->writeq_tail = (tail + 1u) % PLANE_WRITE_QUEUE;
    ++plane->writeq_count;
    return 1;
}

static void plane_drain_tun(jnet_tun_plane *plane)
{
    uint8_t packet[PLANE_PACKET_MAX];
    size_t len;
    unsigned budget = 64;
    jnet_time_ms now = plane_now_ms();

    while (budget-- != 0) {
        const jnet_node_id *dst = NULL;
        jnet_status status;
        uint64_t tr0 = JNET_PROF_T0();

        status = jnet_tun_read(plane->cfg.tun, packet, sizeof(packet), &len);
        JNET_PROF_TIME(JNET_PROF_TUN_IO, tr0);
        if (status != JNET_OK) {
            break;
        }
        JNET_PROF_ADD(JNET_PROF_TUN_IO, 1, len);
        ++plane->stats.rx;
        if (len < 20u) {
            continue;
        }
        {
            unsigned version = packet[0] >> 4;

            if (version == 4u) {
                dst = plane_map_find(plane, 4, packet + 16);
                if (dst == NULL && plane->cfg.have_exit) {
                    dst = &plane->cfg.exit_id;
                }
            } else if (version == 6u) {
                if (len < 40u) {
                    continue;
                }
                dst = plane_map_find(plane, 6, packet + 24);
            } else {
                continue;
            }
        }
        if (len > JNET_SESSION_MAX_PAYLOAD) {
            ++plane->stats.drop_oversize;
            continue;
        }
        if (dst == NULL || jnet_node_id_equal(dst, &plane->self)) {
            ++plane->stats.drop_unmapped;
            continue;
        }
        if (plane->cfg.have_exit &&
            jnet_node_id_equal(dst, &plane->cfg.exit_id)) {
            plane_exit_send_auth(plane, now);
        }
        status = jnet_node_send(plane->cfg.node, dst, packet, len);
        if (status == JNET_ERR_FULL || status == JNET_ERR_AGAIN) {
            ++plane->stats.drop_full;
        } else if (status == JNET_OK && plane->cfg.trace &&
                   !plane->trace_tx) {
            plane->trace_tx = 1;
            JNET_TRACE_AT(plane_now_ms(), "tun_tx", "first");
        }
    }
}

static void plane_tun_readable(void *ctx, jnet_reactor_handle handle,
                               int events)
{
    jnet_tun_plane *plane = (jnet_tun_plane *)ctx;

    (void)handle;
    if (events & JNET_REACTOR_READ) {
        plane_flush_writeq(plane);
        plane_drain_tun(plane);
    }
}

jnet_tun_plane *jnet_tun_plane_create(const jnet_tun_plane_cfg *cfg,
                                      const jnet_node_id *self,
                                      const uint8_t self_ipv6[16],
                                      int have_ipv6,
                                      char *err, size_t err_cap)
{
    jnet_tun_plane *plane;

    if (cfg == NULL || self == NULL || cfg->reactor == NULL ||
        cfg->node == NULL || cfg->tun == NULL) {
        if (err != NULL && err_cap != 0) {
            snprintf(err, err_cap, "bad TUN plane configuration");
        }
        return NULL;
    }
    plane = (jnet_tun_plane *)calloc(1, sizeof(*plane));
    if (plane == NULL) {
        if (err != NULL && err_cap != 0) {
            snprintf(err, err_cap, "out of memory");
        }
        return NULL;
    }
    plane->cfg = *cfg;
    plane->self = *self;
    if (self_ipv6 != NULL && have_ipv6) {
        memcpy(plane->self_ipv6, self_ipv6, sizeof(plane->self_ipv6));
        plane->have_ipv6 = 1;
    }
    {
        int fd = jnet_tun_fd(plane->cfg.tun);

        if (fd >= 0) {
            (void)jnet_reactor_add(plane->cfg.reactor, (jnet_socket)fd,
                                   JNET_REACTOR_READ, plane_tun_readable,
                                   plane, &plane->tun_handle);
        }
    }
    return plane;
}

void jnet_tun_plane_destroy(jnet_tun_plane *plane)
{
    size_t i;

    if (plane == NULL) {
        return;
    }
    if (plane->tun_handle != 0) {
        (void)jnet_reactor_remove(plane->cfg.reactor, plane->tun_handle);
        plane->tun_handle = 0;
    }
    for (i = 0; i < PLANE_WRITE_QUEUE; ++i) {
        free(plane->writeq_data[i]);
    }
    free(plane);
}

void jnet_tun_plane_poll(jnet_tun_plane *plane)
{
    if (plane == NULL) {
        return;
    }
    plane_flush_writeq(plane);
    if (jnet_tun_fd(plane->cfg.tun) < 0) {
        plane_drain_tun(plane);
    }
}

void jnet_tun_plane_on_message(jnet_tun_plane *plane,
                               const jnet_node_id *src,
                               const uint8_t *data, size_t len)
{
    jnet_time_ms now;

    if (plane == NULL || data == NULL || len == 0 || src == NULL) {
        return;
    }
    now = plane_now_ms();
    if (plane_exit_handle_control(plane, src, data, len, now)) {
        return;
    }
    if (!plane->cfg.have_exit &&
        (!plane_exit_peer_allowed(plane, src) ||
         !plane_exit_peer_authorized(plane, src, now))) {
        ++plane->stats.drop_exit_acl;
        return;
    }
    if (plane->cfg.trace && !plane->trace_rx) {
        plane->trace_rx = 1;
        JNET_TRACE_AT(now, "tun_rx", "first");
    }
    if (len >= 20u && (data[0] >> 4) == 4u) {
        uint8_t ip[16];

        memset(ip, 0, sizeof(ip));
        memcpy(ip, data + 12, 4);
        (void)plane_map_add(plane, 4, ip, src);
    } else if (len >= 40u && (data[0] >> 4) == 6u) {
        uint8_t ip[16];

        memcpy(ip, data + 8, 16);
        (void)plane_map_add(plane, 6, ip, src);
    }
    plane_flush_writeq(plane);
    if (plane->writeq_count == 0) {
        uint64_t t0 = JNET_PROF_T0();
        jnet_status status = jnet_tun_write(plane->cfg.tun, data, len);

        JNET_PROF_TIME(JNET_PROF_TUN_IO, t0);
        JNET_PROF_ADD(JNET_PROF_TUN_IO, 1, len);
        if (status == JNET_OK) {
            ++plane->stats.tx;
            return;
        }
        if (status != JNET_ERR_AGAIN) {
            return;
        }
    }
    if (!plane_queue_write(plane, data, len)) {
        ++plane->stats.drop_full;
    }
}

void jnet_tun_plane_on_peer(jnet_tun_plane *plane,
                            const jnet_node_id *peer, int up)
{
    uint8_t ipv6[16];

    if (plane == NULL || peer == NULL || !up) {
        return;
    }
    if (jnet_address_ipv6(peer, ipv6) == JNET_OK &&
        plane_map_add(plane, 6, ipv6, peer) && plane->cfg.verbose) {
        char text[64];

        (void)jnet_address_ipv6_format(ipv6, text, sizeof(text));
        printf("map %s peer\n", text);
        fflush(stdout);
    }
}

void jnet_tun_plane_refresh_maps(jnet_tun_plane *plane)
{
    jnet_node_id ids[JNET_NODE_MAX_LINKS];
    size_t n;
    size_t i;

    if (plane == NULL || plane->cfg.node == NULL) {
        return;
    }
    n = jnet_node_known_ids(plane->cfg.node, ids,
                            sizeof(ids) / sizeof(ids[0]));
    for (i = 0; i < n; ++i) {
        uint8_t ipv6[16];

        if (jnet_address_ipv6(&ids[i], ipv6) == JNET_OK) {
            (void)plane_map_add(plane, 6, ipv6, &ids[i]);
        }
    }
}

jnet_tun_plane_stats jnet_tun_plane_get_stats(const jnet_tun_plane *plane)
{
    jnet_tun_plane_stats stats;

    memset(&stats, 0, sizeof(stats));
    if (plane != NULL) {
        stats = plane->stats;
    }
    return stats;
}

size_t jnet_tun_plane_map_count(const jnet_tun_plane *plane)
{
    return plane != NULL ? plane->cfg.map_count : 0;
}
