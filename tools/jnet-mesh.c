/*
 * Multi-peer mesh probe.
 *
 * Unlike the two-process jnet-node demo, this tool listens, dials several
 * peers, exchanges neighbour directories, and sends periodic route payloads to
 * every discovered node. It is meant for real-machine tests:
 *
 *   hub:    jnet-mesh --listen 7100 --bind-any --expect-peers 2 --seconds 60
 *   leaf A: jnet-mesh --connect <hub>:7100 --require-nonpeer --seconds 60
 *   leaf B: jnet-mesh --connect <hub>:7100 --require-nonpeer --seconds 60
 *
 * With two leaves, each leaf discovers the other through the hub directory and
 * pings it. --require-nonpeer then proves that a payload traversed at least
 * one intermediate node, not just the direct link.
 */

#include <jnet/jnet.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "cli_parse.h"

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#endif

#define MESH_MAX_PEERS   32u
#define MESH_MAX_TARGETS 64u
#define MESH_DIR_PREFIX  "JNETDIR1 "
#define MESH_PING_PREFIX "JNETPING1 "

typedef struct mesh {
    jnet_reactor *reactor;
    jnet_io *io;
    jnet_node *node;
    jnet_node_id self;

    jnet_node_id direct[MESH_MAX_PEERS];
    int direct_up[MESH_MAX_PEERS];
    size_t direct_count;
    size_t direct_peak;

    jnet_node_id targets[MESH_MAX_TARGETS];
    size_t target_count;
    int explicit_targets;

    jnet_node_id ctl_target;
    int ctl_set;
    int ctl_done;
    jnet_node_id key_target;
    int key_set;
    int key_done;
    jnet_node_id blocked_target;
    int blocked_set;
    int blocked_done;
    const char *ctl_token;
    int e2e;
    int raw;
    int revoke_self;
    int revoked_done;

    unsigned seq;
    unsigned sent;
    unsigned recv;
    unsigned recv_nonpeer;

    int expect_recv;
    int expect_peers;
    int require_nonpeer;

    jnet_time_ms next_dir_ms;
    jnet_time_ms next_ping_ms;
} mesh;

static jnet_time_ms mesh_now_ms(void)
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

static int hex_value(char c)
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

static int parse_id(const char *hex, jnet_node_id *id)
{
    size_t i;

    if (hex == NULL || id == NULL ||
        strlen(hex) != JNET_NODE_ID_SIZE * 2u) {
        return 0;
    }
    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        int hi = hex_value(hex[i * 2u]);
        int lo = hex_value(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            return 0;
        }
        id->bytes[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static void id_to_hex(const jnet_node_id *id, char out[JNET_NODE_ID_SIZE * 2u + 1u])
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        out[i * 2u] = digits[id->bytes[i] >> 4];
        out[i * 2u + 1u] = digits[id->bytes[i] & 0x0Fu];
    }
    out[JNET_NODE_ID_SIZE * 2u] = '\0';
}

static void print_id(const jnet_node_id *id)
{
    char hex[JNET_NODE_ID_SIZE * 2u + 1u];

    id_to_hex(id, hex);
    printf("%s", hex);
}

static int has_prefix(const uint8_t *data, size_t len, const char *prefix)
{
    size_t n = strlen(prefix);

    return len >= n && memcmp(data, prefix, n) == 0;
}

static int direct_has(const mesh *m, const jnet_node_id *id)
{
    size_t i;

    for (i = 0; i < m->direct_count; ++i) {
        if (m->direct_up[i] && jnet_node_id_equal(&m->direct[i], id)) {
            return 1;
        }
    }
    return 0;
}

static void direct_add(mesh *m, const jnet_node_id *id)
{
    size_t i;

    if (jnet_node_id_equal(id, &m->self)) {
        return;
    }
    for (i = 0; i < m->direct_count; ++i) {
        if (jnet_node_id_equal(&m->direct[i], id)) {
            m->direct_up[i] = 1;
            return;
        }
    }
    if (m->direct_count >= MESH_MAX_PEERS) {
        return;
    }
    m->direct[m->direct_count] = *id;
    m->direct_up[m->direct_count] = 1;
    ++m->direct_count;
    if (m->direct_count > m->direct_peak) {
        m->direct_peak = m->direct_count;
    }
}

static void direct_remove(mesh *m, const jnet_node_id *id)
{
    size_t i;

    for (i = 0; i < m->direct_count; ++i) {
        if (jnet_node_id_equal(&m->direct[i], id)) {
            m->direct_up[i] = 0;
            return;
        }
    }
}

static void target_add(mesh *m, const jnet_node_id *id, int from_cli)
{
    size_t i;

    if (jnet_node_id_equal(id, &m->self)) {
        return;
    }
    if (!from_cli && m->explicit_targets) {
        return;
    }
    for (i = 0; i < m->target_count; ++i) {
        if (jnet_node_id_equal(&m->targets[i], id)) {
            return;
        }
    }
    if (m->target_count >= MESH_MAX_TARGETS) {
        return;
    }
    m->targets[m->target_count++] = *id;
    printf("target_add ");
    print_id(id);
    printf("\n");
}

static void mesh_handle_payload(mesh *m, const jnet_node_id *src,
                                const jnet_node_id *dst, const uint8_t *data,
                                size_t len)
{
    const char *self = NULL;

    if (has_prefix(data, len, "JCTL") && len >= 6u && data[4] == 1u &&
        data[5] == 0x81u) {
        printf("ctl src=");
        print_id(src);
        printf("\n");
        if (len > 6u) {
            fwrite(data + 6u, 1, len - 6u, stdout);
            if (data[len - 1u] != '\n') {
                printf("\n");
            }
        }
        m->ctl_done = 1;
        return;
    }
    if (has_prefix(data, len, MESH_DIR_PREFIX)) {
        char hex[JNET_NODE_ID_SIZE * 2u + 1u];
        jnet_node_id id;
        size_t n = strlen(MESH_DIR_PREFIX);

        if (len - n == JNET_NODE_ID_SIZE * 2u) {
            memcpy(hex, data + n, JNET_NODE_ID_SIZE * 2u);
            hex[JNET_NODE_ID_SIZE * 2u] = '\0';
            if (parse_id(hex, &id)) {
                target_add(m, &id, 0);
                return;
            }
        }
        return;
    }
    if (has_prefix(data, len, MESH_PING_PREFIX)) {
        ++m->recv;
        if (!direct_has(m, src)) {
            ++m->recv_nonpeer;
            self = " nonpeer=1";
        }
        printf("recv src=");
        print_id(src);
        printf(" dst=");
        print_id(dst);
        printf(" seq=%.*s%s\n",
               (int)(len - strlen(MESH_PING_PREFIX)),
               (const char *)data + strlen(MESH_PING_PREFIX),
               self != NULL ? self : "");
        return;
    }
    printf("data src=");
    print_id(src);
    printf(" len=%zu text=%.*s\n", len, (int)len, (const char *)data);
}

static void on_message(void *ctx, const jnet_node_id *src,
                       const jnet_node_id *dst, const uint8_t *data,
                       size_t len)
{
    mesh_handle_payload((mesh *)ctx, src, dst, data, len);
}

static void on_session_message(void *ctx, const jnet_node_id *peer,
                               const uint8_t *data, size_t len)
{
    mesh *m = (mesh *)ctx;

    mesh_handle_payload(m, peer, &m->self, data, len);
}

static void on_peer(void *ctx, const jnet_node_id *peer, int up)
{
    mesh *m = (mesh *)ctx;

    if (up) {
        direct_add(m, peer);
        printf("peer_up ");
        print_id(peer);
        printf("\n");
        target_add(m, peer, 0);
    } else {
        direct_remove(m, peer);
        printf("peer_down ");
        print_id(peer);
        printf("\n");
    }
}

static void send_directories(mesh *m)
{
    size_t i;
    size_t j;

    for (i = 0; i < m->direct_count; ++i) {
        if (!m->direct_up[i]) {
            continue;
        }
        for (j = 0; j < m->direct_count; ++j) {
            char msg[sizeof(MESH_DIR_PREFIX) + JNET_NODE_ID_SIZE * 2u];
            int n;

            if (i == j || !m->direct_up[j]) {
                continue;
            }
            n = snprintf(msg, sizeof(msg), "%s", MESH_DIR_PREFIX);
            if (n < 0 || (size_t)n >= sizeof(msg)) {
                continue;
            }
            id_to_hex(&m->direct[j], msg + n);
            (void)jnet_node_send(m->node, &m->direct[i],
                                 (const uint8_t *)msg,
                                 n + JNET_NODE_ID_SIZE * 2u);
        }
    }
}

static void send_pings(mesh *m)
{
    uint8_t ctl_req[7u + 255u];
    char msg[64];
    int n;
    size_t i;

    if (m->ctl_set) {
        if (!m->ctl_done && m->ctl_token != NULL) {
            size_t token_len = strlen(m->ctl_token);

            if (token_len != 0 && token_len <= 255u) {
                memcpy(ctl_req, "JCTL", 4);
                ctl_req[4] = 1u;
                ctl_req[5] = 1u;
                ctl_req[6] = (uint8_t)token_len;
                memcpy(ctl_req + 7u, m->ctl_token, token_len);
                (void)jnet_node_send(m->node, &m->ctl_target, ctl_req,
                                     7u + token_len);
            }
        }
        return;
    }
    n = snprintf(msg, sizeof(msg), "%s%u", MESH_PING_PREFIX, ++m->seq);
    if (n < 0 || (size_t)n >= sizeof(msg)) {
        return;
    }
    for (i = 0; i < m->target_count; ++i) {
        if (jnet_node_id_equal(&m->targets[i], &m->self)) {
            continue;
        }
        if (jnet_node_send(m->node, &m->targets[i],
                           (const uint8_t *)msg, (size_t)n) == JNET_OK) {
            ++m->sent;
        }
    }
}

static jnet_status identity_setup(const char *path, const char *passphrase,
                                  jnet_identity *identity)
{
    jnet_status status;

    if (path == NULL) {
        jnet_identity_config cfg = jnet_identity_config_default();
        return jnet_identity_generate(identity, &cfg);
    }
    status = jnet_identity_load(path, passphrase, identity);
    if (status == JNET_ERR_NOT_FOUND) {
        jnet_identity_config cfg = jnet_identity_config_default();
        jnet_identity_file_config fcfg = jnet_identity_file_config_default();

        status = jnet_identity_generate(identity, &cfg);
        if (status != JNET_OK) {
            return status;
        }
        status = jnet_identity_save(path, identity, passphrase, &fcfg);
        if (status != JNET_OK) {
            jnet_identity_clear(identity);
        }
    }
    return status;
}

static void usage(const char *argv0)
{
    fprintf(stderr, "usage: %s [options]\n", argv0);
    fprintf(stderr, "  --listen PORT        listen for peers\n");
    fprintf(stderr, "  --bind-any           bind 0.0.0.0 instead of loopback\n");
    fprintf(stderr, "  --connect HOST:PORT  add an outbound peer (repeatable)\n");
    fprintf(stderr, "  --target HEX64       ping only this node (repeatable)\n");
    fprintf(stderr, "  --ctl HEX64          request stats from this node and exit\n");
    fprintf(stderr, "  --ctl-token TOKEN    shared secret for the JCTL stats channel\n");
    fprintf(stderr, "  --key HEX64          wait for this node's keys and exit\n");
    fprintf(stderr, "  --expect-blocked HEX64  require this node id to be blocked\n");
    fprintf(stderr, "  --id FILE            persistent identity file\n");
    fprintf(stderr, "  --seconds N          run time, default 30\n");
    fprintf(stderr, "  --expect N           require N received pings\n");
    fprintf(stderr, "  --expect-peers N     require N simultaneous direct peers\n");
    fprintf(stderr, "  --require-nonpeer    require a ping from a non-direct node\n");
    fprintf(stderr, "  --e2e                send through E2E sessions (default)\n");
    fprintf(stderr, "  --raw                opt out of E2E, send raw payloads\n");
    fprintf(stderr, "  --revoke-self        gossip a signed revocation for this node\n");
    fprintf(stderr, "  env: JNET_CRYPTO=classic|composed, JNET_PASSPHRASE\n");
}

int main(int argc, char **argv)
{
    mesh m;
    jnet_identity identity;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_reactor *reactor = NULL;
    jnet_node_config ncfg;
    jnet_node_peer_config peers[MESH_MAX_PEERS];
    char *peer_hosts[MESH_MAX_PEERS];
    size_t peer_count = 0;
    uint16_t listen_port = 0;
    int bind_any = 0;
    int seconds = 30;
    const char *id_path = NULL;
    const char *passphrase;
    jnet_time_ms start;
    jnet_time_ms now;
    size_t i;
    int pass;

    setvbuf(stdout, NULL, _IONBF, 0);
    memset(&m, 0, sizeof(m));
    memset(peers, 0, sizeof(peers));
    memset(peer_hosts, 0, sizeof(peer_hosts));

    for (i = 1; i < (size_t)argc; ++i) {
        if (strcmp(argv[i], "--listen") == 0 && i + 1 < (size_t)argc) {
            listen_port = cli_u16("--listen", argv[++i], 0, 65535);
        } else if (strcmp(argv[i], "--bind-any") == 0) {
            bind_any = 1;
        } else if (strcmp(argv[i], "--connect") == 0 &&
                   i + 1 < (size_t)argc) {
            char *arg = argv[++i];
            char *colon = strrchr(arg, ':');
            if (colon == NULL || peer_count >= MESH_MAX_PEERS) {
                usage(argv[0]);
                return 2;
            }
            *colon = '\0';
            peer_hosts[peer_count] = (char *)malloc(strlen(arg) + 1u);
            if (peer_hosts[peer_count] == NULL) {
                return 1;
            }
            strcpy(peer_hosts[peer_count], arg);
            peers[peer_count].host = peer_hosts[peer_count];
            peers[peer_count].port =
                cli_u16("--connect port", colon + 1, 1, 65535);
            ++peer_count;
        } else if (strcmp(argv[i], "--target") == 0 &&
                   i + 1 < (size_t)argc) {
            jnet_node_id id;
            if (!parse_id(argv[++i], &id)) {
                fprintf(stderr, "bad target id\n");
                return 2;
            }
            m.explicit_targets = 1;
            target_add(&m, &id, 1);
        } else if (strcmp(argv[i], "--ctl") == 0 &&
                   i + 1 < (size_t)argc) {
            jnet_node_id id;
            if (!parse_id(argv[++i], &id)) {
                fprintf(stderr, "bad ctl id\n");
                return 2;
            }
            m.ctl_target = id;
            m.ctl_set = 1;
            m.explicit_targets = 1;
            target_add(&m, &id, 1);
        } else if (strcmp(argv[i], "--id") == 0 &&
                   i + 1 < (size_t)argc) {
            id_path = argv[++i];
        } else if (strcmp(argv[i], "--seconds") == 0 &&
                   i + 1 < (size_t)argc) {
            seconds = cli_int("--seconds", argv[++i], 0, 31536000);
        } else if (strcmp(argv[i], "--expect") == 0 &&
                   i + 1 < (size_t)argc) {
            m.expect_recv = cli_int("--expect", argv[++i], 0, 1000000);
        } else if (strcmp(argv[i], "--expect-peers") == 0 &&
                   i + 1 < (size_t)argc) {
            m.expect_peers = cli_int("--expect-peers", argv[++i], 0, 1000000);
        } else if (strcmp(argv[i], "--require-nonpeer") == 0) {
            m.require_nonpeer = 1;
        } else if (strcmp(argv[i], "--key") == 0 &&
                   i + 1 < (size_t)argc) {
            if (!parse_id(argv[++i], &m.key_target)) {
                fprintf(stderr, "bad key id\n");
                return 2;
            }
            m.key_set = 1;
            m.explicit_targets = 1;
            target_add(&m, &m.key_target, 1);
        } else if (strcmp(argv[i], "--expect-blocked") == 0 &&
                   i + 1 < (size_t)argc) {
            if (!parse_id(argv[++i], &m.blocked_target)) {
                fprintf(stderr, "bad blocked id\n");
                return 2;
            }
            m.blocked_set = 1;
        } else if (strcmp(argv[i], "--ctl-token") == 0 &&
                   i + 1 < (size_t)argc) {
            m.ctl_token = argv[++i];
        } else if (strcmp(argv[i], "--e2e") == 0) {
            m.e2e = 1; /* default, kept for explicit scripts */
        } else if (strcmp(argv[i], "--raw") == 0) {
            m.raw = 1;
        } else if (strcmp(argv[i], "--revoke-self") == 0) {
            m.revoke_self = 1;
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (listen_port == 0 && peer_count == 0) {
        usage(argv[0]);
        return 2;
    }
    if (m.ctl_set && (m.ctl_token == NULL || m.ctl_token[0] == '\0')) {
        fprintf(stderr, "--ctl requires --ctl-token\n");
        return 2;
    }
    if (m.ctl_set && m.raw) {
        fprintf(stderr, "--ctl requires E2E; do not combine with --raw\n");
        return 2;
    }
    if (seconds <= 0) {
        seconds = 30;
    }

    if (jnet_net_init() != JNET_OK || jnet_crypto_init() != JNET_OK) {
        fprintf(stderr, "init failed\n");
        return 1;
    }
    passphrase = getenv("JNET_PASSPHRASE");
    if (passphrase == NULL) {
        passphrase = "jnet-mesh";
    }
    if (identity_setup(id_path, passphrase, &identity) != JNET_OK) {
        fprintf(stderr, "identity setup failed\n");
        jnet_net_cleanup();
        return 1;
    }
    m.self = identity.id;
    printf("node=");
    print_id(&m.self);
    printf("\n");

    if (jnet_reactor_create(&rcfg, &reactor) != JNET_OK) {
        fprintf(stderr, "reactor create failed\n");
        jnet_identity_clear(&identity);
        jnet_net_cleanup();
        return 1;
    }
    m.reactor = reactor;
    if (jnet_io_create("iocp", &m.io) != JNET_OK) {
        (void)jnet_io_create("poll", &m.io);
    }

    ncfg = jnet_node_config_default(&identity);
    ncfg.reactor = reactor;
    ncfg.io = m.io;
    ncfg.bind_any = (uint8_t)bind_any;
    ncfg.initial_peers = peers;
    ncfg.initial_peer_count = peer_count;
    ncfg.announce_interval_ms = 200;
    ncfg.on_message = on_message;
    ncfg.on_session_message = on_session_message;
    ncfg.on_peer = on_peer;
    ncfg.disable_e2e = (uint8_t)(m.raw ? 1 : 0);
    ncfg.control_token = m.ctl_token;
    ncfg.ctx = &m;
    if (jnet_node_create(&ncfg, &m.node) != JNET_OK) {
        fprintf(stderr, "node create failed\n");
        goto fail;
    }
    if (listen_port != 0) {
        uint16_t bound = 0;
        if (jnet_node_listen(m.node, listen_port, &bound) != JNET_OK) {
            fprintf(stderr, "listen failed\n");
            goto fail;
        }
        printf("listen=%u\n", (unsigned)bound);
    }
    if (peer_count != 0) {
        printf("peers=%zu\n", peer_count);
    }
    if (m.e2e) {
        printf("e2e=1\n");
    }

    start = mesh_now_ms();
    m.next_dir_ms = start;
    m.next_ping_ms = start + 1000;
    while (!m.ctl_done && !m.key_done &&
           (now = mesh_now_ms()) - start < (jnet_time_ms)seconds * 1000u) {
        (void)jnet_node_tick(m.node, now);
        if (jnet_reactor_run_once(reactor, 5) != JNET_OK) {
            break;
        }
        now = mesh_now_ms();
        if (m.revoke_self && !m.revoked_done &&
            now - start >= 3000u && jnet_node_peer_count(m.node) > 0) {
            if (jnet_node_revoke_self(m.node) == JNET_OK) {
                printf("revoked ");
                print_id(&m.self);
                printf("\n");
                m.revoked_done = 1;
            }
        }
        if (m.blocked_set && !m.blocked_done &&
            jnet_node_peer_blocked(m.node, &m.blocked_target)) {
            printf("blocked ");
            print_id(&m.blocked_target);
            printf("\n");
            m.blocked_done = 1;
        }
        if (m.key_set && !m.key_done) {
            uint8_t sig[JNET_SIG_MAX_PUBLIC_KEY];
            uint8_t pq[JNET_SIG_MAX_PUBLIC_KEY];
            size_t sig_len = sizeof(sig);
            size_t pq_len = sizeof(pq);

            if (jnet_node_key_lookup(m.node, &m.key_target, sig, &sig_len,
                                     pq, &pq_len) == JNET_OK) {
                printf("key ");
                print_id(&m.key_target);
                printf(" sig=%zu pq=%zu\n", sig_len, pq_len);
                m.key_done = 1;
            }
        }
        if (now >= m.next_dir_ms) {
            send_directories(&m);
            m.next_dir_ms = now + 1000;
        }
        if (now >= m.next_ping_ms) {
            send_pings(&m);
            m.next_ping_ms = now + 1000;
        }
    }

    {
        size_t n = jnet_node_peer_stats_count(m.node);
        size_t k;

        for (k = 0; k < n; ++k) {
            jnet_node_peer_stats st;
            char hex[JNET_NODE_ID_SIZE * 2u + 1u];

            if (jnet_node_peer_stats_get(m.node, k, &st) != JNET_OK) {
                continue;
            }
            id_to_hex(&st.id, hex);
            printf("peer %s up=%d rtt=%ums tx=%llu rx=%llu epoch=%u\n",
                   hex, st.up, (unsigned)st.rtt_ms,
                   (unsigned long long)st.bytes_sent,
                   (unsigned long long)st.bytes_received,
                   (unsigned)st.epoch);
        }
    }
    printf("summary peers=%zu peak=%zu targets=%zu sent=%u recv=%u nonpeer=%u\n",
           m.direct_count, m.direct_peak, m.target_count,
           m.sent, m.recv, m.recv_nonpeer);
    pass = 1;
    if (m.expect_recv > 0 && m.recv < (unsigned)m.expect_recv) {
        pass = 0;
    }
    if (m.expect_peers > 0 && m.direct_peak < (size_t)m.expect_peers) {
        pass = 0;
    }
    if (m.require_nonpeer && m.recv_nonpeer == 0) {
        pass = 0;
    }
    if (m.key_set && !m.key_done) {
        pass = 0;
    }
    if (m.ctl_set && !m.ctl_done) {
        pass = 0;
    }
    if (m.blocked_set && !m.blocked_done) {
        pass = 0;
    }
    printf("result=%s\n", pass ? "ok" : "fail");

    jnet_node_destroy(m.node);
    jnet_io_destroy(m.io);
    jnet_reactor_destroy(reactor);
    jnet_identity_clear(&identity);
    jnet_net_cleanup();
    for (i = 0; i < peer_count; ++i) {
        free(peer_hosts[i]);
    }
    return pass ? 0 : 1;

fail:
    jnet_node_destroy(m.node);
    jnet_io_destroy(m.io);
    jnet_reactor_destroy(reactor);
    jnet_identity_clear(&identity);
    jnet_net_cleanup();
    for (i = 0; i < peer_count; ++i) {
        free(peer_hosts[i]);
    }
    return 1;
}
