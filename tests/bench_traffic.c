#include <jnet/jnet.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#else
#include <time.h>
#endif

#define BENCH_CHANNEL 7u
#define BENCH_COUNT   100

typedef struct endpoint {
    int got;
} endpoint;

static void on_channel_message(void *ctx, const jnet_node_id *src,
                               jnet_channel channel, const uint8_t *data,
                               size_t len)
{
    endpoint *ep = (endpoint *)ctx;

    (void)src;
    (void)channel;
    (void)data;
    (void)len;
    ++ep->got;
}

static jnet_time_ms now_ms(void)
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

typedef struct pair {
    jnet_reactor *reactors[2];
    jnet_io *ios[2];
    jnet_node *nodes[2];
} pair;

static void pair_step(pair *p)
{
    jnet_time_ms now = now_ms();

    jnet_node_tick(p->nodes[0], now);
    jnet_node_tick(p->nodes[1], now);
    (void)jnet_reactor_run_once(p->reactors[0], 1);
    (void)jnet_reactor_run_once(p->reactors[1], 1);
}

static void pair_pump(pair *p, int ms)
{
    jnet_time_ms end = now_ms() + (jnet_time_ms)ms;

    while (now_ms() < end) {
        pair_step(p);
    }
}

static int run_case(jnet_transport_kind transport, size_t msg_len,
                    unsigned count, int no_route_ack, unsigned batch)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity id_a;
    jnet_identity id_b;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_node_config config;
    pair p;
    endpoint ep_a;
    endpoint ep_b;
    uint16_t port = 0;
    jnet_time_ms end;
    jnet_node_peer_stats before_a = {0};
    jnet_node_peer_stats before_b = {0};
    jnet_node_peer_stats after_a = {0};
    jnet_node_peer_stats after_b = {0};
    uint8_t *payload;
    unsigned i;
    uint64_t bytes = 0;
    uint64_t datagrams = 0;
    int ok = 0;

    memset(&p, 0, sizeof(p));
    memset(&ep_a, 0, sizeof(ep_a));
    memset(&ep_b, 0, sizeof(ep_b));
    payload = (uint8_t *)malloc(msg_len != 0 ? msg_len : 1u);
    if (payload == NULL) {
        return 0;
    }
    for (i = 0; i < msg_len; ++i) {
        payload[i] = (uint8_t)(i * 17u + 3u);
    }

    if (jnet_identity_generate(&id_a, &idcfg) != JNET_OK ||
        jnet_identity_generate(&id_b, &idcfg) != JNET_OK ||
        jnet_reactor_create(&rcfg, &p.reactors[0]) != JNET_OK ||
        jnet_reactor_create(&rcfg, &p.reactors[1]) != JNET_OK ||
        jnet_io_create("poll", &p.ios[0]) != JNET_OK ||
        jnet_io_create("poll", &p.ios[1]) != JNET_OK) {
        goto done;
    }

    config = jnet_node_config_default(&id_a);
    config.reactor = p.reactors[0];
    config.io = p.ios[0];
    config.transport = transport;
    config.rtt_interval_ms = 0;
    config.disable_route_ack = no_route_ack != 0 ? 1u : 0u;
    config.on_channel_message = on_channel_message;
    config.ctx = &ep_a;
    if (jnet_node_create(&config, &p.nodes[0]) != JNET_OK) {
        goto done;
    }

    config = jnet_node_config_default(&id_b);
    config.reactor = p.reactors[1];
    config.io = p.ios[1];
    config.transport = transport;
    config.rtt_interval_ms = 0;
    config.disable_route_ack = no_route_ack != 0 ? 1u : 0u;
    config.on_channel_message = on_channel_message;
    config.ctx = &ep_b;
    if (jnet_node_create(&config, &p.nodes[1]) != JNET_OK) {
        goto done;
    }

    if (jnet_node_listen(p.nodes[0], 0, &port) != JNET_OK ||
        jnet_node_connect(p.nodes[1], "127.0.0.1", port) != JNET_OK) {
        goto done;
    }
    end = now_ms() + 5000;
    while (now_ms() < end && jnet_node_peer_count(p.nodes[0]) != 1) {
        pair_step(&p);
    }
    if (jnet_node_peer_count(p.nodes[0]) != 1) {
        goto done;
    }

    if (jnet_node_session_open(p.nodes[0], jnet_node_local_id(p.nodes[1])) !=
        JNET_OK) {
        goto done;
    }
    end = now_ms() + 10000;
    while (now_ms() < end &&
           !jnet_node_session_is_established(p.nodes[0],
                                             jnet_node_local_id(p.nodes[1])) &&
           !jnet_node_session_is_established(p.nodes[1],
                                             jnet_node_local_id(p.nodes[0]))) {
        pair_step(&p);
    }
    if (!jnet_node_session_is_established(p.nodes[0],
                                          jnet_node_local_id(p.nodes[1]))) {
        goto done;
    }

    /* Let announcements settle, then measure only the message burst. */
    pair_pump(&p, 1000);
    if (jnet_node_peer_stats_get(p.nodes[0], 0, &before_a) != JNET_OK ||
        jnet_node_peer_stats_get(p.nodes[1], 0, &before_b) != JNET_OK) {
        goto done;
    }

    if (batch == 0) {
        for (i = 0; i < count; ++i) {
            if (jnet_node_send_channel(p.nodes[0],
                                       jnet_node_local_id(p.nodes[1]),
                                       BENCH_CHANNEL, payload, msg_len) !=
                JNET_OK) {
                goto done;
            }
        }
    } else {
        jnet_channel_msg msgs[64];

        i = 0;
        while (i < count) {
            unsigned n = 0;

            while (n < batch && i < count && n < 64u) {
                msgs[n].channel = BENCH_CHANNEL;
                msgs[n].data = payload;
                msgs[n].len = msg_len;
                ++n;
                ++i;
            }
            if (jnet_node_send_channel_batch(p.nodes[0],
                                             jnet_node_local_id(p.nodes[1]),
                                             msgs, n) != JNET_OK) {
                goto done;
            }
        }
    }
    end = now_ms() + 10000;
    while (now_ms() < end && ep_b.got < (int)count) {
        pair_step(&p);
    }
    if (ep_b.got != (int)count) {
        goto done;
    }

    if (jnet_node_peer_stats_get(p.nodes[0], 0, &after_a) != JNET_OK ||
        jnet_node_peer_stats_get(p.nodes[1], 0, &after_b) != JNET_OK) {
        goto done;
    }
    bytes = (after_a.bytes_sent - before_a.bytes_sent) +
            (after_b.bytes_sent - before_b.bytes_sent);
    datagrams = (after_a.transport_stats.datagrams_sent -
                 before_a.transport_stats.datagrams_sent) +
                (after_b.transport_stats.datagrams_sent -
                 before_b.transport_stats.datagrams_sent);
    printf("%s size=%zu count=%u ack=%d batch=%u link_bytes=%llu per_msg=%.1f "
           "datagrams=%llu per_msg_datagrams=%.2f\n",
           transport == JNET_TRANSPORT_UDP ? "udp" : "tcp", msg_len, count,
           no_route_ack == 0, batch,
           (unsigned long long)bytes,
           (double)bytes / (double)count,
           (unsigned long long)datagrams,
           (double)datagrams / (double)count);
    ok = 1;

done:
    if (p.nodes[1] != NULL) {
        jnet_node_destroy(p.nodes[1]);
    }
    if (p.nodes[0] != NULL) {
        jnet_node_destroy(p.nodes[0]);
    }
    if (p.ios[1] != NULL) {
        jnet_io_destroy(p.ios[1]);
    }
    if (p.ios[0] != NULL) {
        jnet_io_destroy(p.ios[0]);
    }
    if (p.reactors[1] != NULL) {
        jnet_reactor_destroy(p.reactors[1]);
    }
    if (p.reactors[0] != NULL) {
        jnet_reactor_destroy(p.reactors[0]);
    }
    jnet_identity_clear(&id_a);
    jnet_identity_clear(&id_b);
    free(payload);
    return ok;
}

int main(void)
{
    if (jnet_net_init() != JNET_OK || jnet_crypto_init() != JNET_OK) {
        return 1;
    }
    if (!run_case(JNET_TRANSPORT_TCP, 32, BENCH_COUNT, 0, 0) ||
        !run_case(JNET_TRANSPORT_TCP, 1200, BENCH_COUNT, 0, 0) ||
        !run_case(JNET_TRANSPORT_UDP, 32, BENCH_COUNT, 0, 0) ||
        !run_case(JNET_TRANSPORT_UDP, 1200, BENCH_COUNT, 0, 0) ||
        !run_case(JNET_TRANSPORT_TCP, 32, BENCH_COUNT, 1, 0) ||
        !run_case(JNET_TRANSPORT_UDP, 32, BENCH_COUNT, 1, 0) ||
        !run_case(JNET_TRANSPORT_TCP, 32, BENCH_COUNT, 0, 8) ||
        !run_case(JNET_TRANSPORT_UDP, 32, BENCH_COUNT, 0, 8)) {
        fprintf(stderr, "traffic benchmark failed\n");
        return 1;
    }
    return 0;
}
