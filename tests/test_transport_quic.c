#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            return 1;                                                        \
        }                                                                    \
    } while (0)

typedef struct endpoint {
    int channel_got;
    uint8_t data[2048];
    size_t len;
    uint32_t burst_mask;
    unsigned burst_count;
} endpoint;

static void on_channel_message(void *ctx, const jnet_node_id *src,
                               jnet_channel channel, const uint8_t *data,
                               size_t len)
{
    endpoint *ep = (endpoint *)ctx;

    (void)src;
    if (channel == 11u && len >= 1u && data[0] < 32u) {
        ep->burst_mask |= (uint32_t)1u << data[0];
        ++ep->burst_count;
        return;
    }
    if (len > sizeof(ep->data)) {
        return;
    }
    memcpy(ep->data, data, len);
    ep->len = len;
    ep->channel_got = 1;
}

static jnet_time_ms test_now_ms(void)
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
    jnet_node *nodes[2];
} pair;

static void pair_step(pair *p)
{
    jnet_time_ms now = test_now_ms();

    jnet_node_tick(p->nodes[0], now);
    jnet_node_tick(p->nodes[1], now);
    (void)jnet_reactor_run_once(p->reactors[0], 1);
    (void)jnet_reactor_run_once(p->reactors[1], 1);
}

int main(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity id_a;
    jnet_identity id_b;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_node_config config;
    jnet_reactor *reactor_a = NULL;
    jnet_reactor *reactor_b = NULL;
    jnet_node *node_a = NULL;
    jnet_node *node_b = NULL;
    pair p;
    endpoint ep_a;
    endpoint ep_b;
    uint16_t port = 0;
    jnet_time_ms end;

    if (!jnet_transport_has_quic()) {
        fprintf(stderr, "quic provider not built\n");
        return 77;
    }
    memset(&p, 0, sizeof(p));
    memset(&ep_a, 0, sizeof(ep_a));
    memset(&ep_b, 0, sizeof(ep_b));

    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&id_a, &idcfg) == JNET_OK);
    CHECK(jnet_identity_generate(&id_b, &idcfg) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor_a) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor_b) == JNET_OK);
    p.reactors[0] = reactor_a;
    p.reactors[1] = reactor_b;

    config = jnet_node_config_default(&id_a);
    config.reactor = reactor_a;
    config.transport = JNET_TRANSPORT_QUIC;
    config.on_channel_message = on_channel_message;
    config.ctx = &ep_a;
    CHECK(jnet_node_create(&config, &node_a) == JNET_OK);
    p.nodes[0] = node_a;

    config = jnet_node_config_default(&id_b);
    config.reactor = reactor_b;
    config.transport = JNET_TRANSPORT_QUIC;
    config.on_channel_message = on_channel_message;
    config.ctx = &ep_b;
    CHECK(jnet_node_create(&config, &node_b) == JNET_OK);
    p.nodes[1] = node_b;

    CHECK(jnet_node_listen(node_a, 0, &port) == JNET_OK);
    CHECK(port != 0);
    CHECK(jnet_node_connect(node_b, "127.0.0.1", port) == JNET_OK);

    end = test_now_ms() + 30000;
    while (test_now_ms() < end &&
           (jnet_node_peer_count(node_a) != 1 ||
            jnet_node_peer_count(node_b) != 1)) {
        pair_step(&p);
    }
    CHECK(jnet_node_peer_count(node_a) == 1);
    CHECK(jnet_node_peer_count(node_b) == 1);

    {
        jnet_node_peer_stats stats;

        CHECK(jnet_node_peer_stats_get(node_b, 0, &stats) == JNET_OK);
        CHECK(stats.transport == JNET_TRANSPORT_QUIC);
        CHECK(stats.transport_stats.datagrams_sent != 0);
        CHECK(stats.transport_stats.datagrams_received != 0);
    }
    {
        jnet_node_transport_summary summary =
            jnet_node_get_transport_summary(node_a);

        CHECK(summary.transport == JNET_TRANSPORT_QUIC);
        CHECK(summary.links == 1);
    }

    CHECK(jnet_node_send_channel(node_b, jnet_node_local_id(node_a), 7,
                                 (const uint8_t *)"quic hello", 10) == JNET_OK);
    end = test_now_ms() + 30000;
    while (test_now_ms() < end && !ep_a.channel_got) {
        pair_step(&p);
    }
    CHECK(ep_a.channel_got == 1);
    CHECK(ep_a.len == 10);
    CHECK(memcmp(ep_a.data, "quic hello", 10) == 0);

    {
        uint8_t payload[1500];
        size_t i;

        for (i = 0; i < sizeof(payload); ++i) {
            payload[i] = (uint8_t)(i * 31u + 7u);
        }
        CHECK(jnet_node_send_channel(node_a, jnet_node_local_id(node_b), 9,
                                     payload, sizeof(payload)) == JNET_OK);
        end = test_now_ms() + 30000;
        while (test_now_ms() < end && !ep_b.channel_got) {
            pair_step(&p);
        }
        CHECK(ep_b.channel_got == 1);
        CHECK(ep_b.len == sizeof(payload));
        CHECK(memcmp(ep_b.data, payload, sizeof(payload)) == 0);
    }

    /* Burst soak: QUIC must carry many channel messages without losing or
     * reordering them relative to the session stream. */
    {
        uint8_t payload[256];
        size_t i;

        for (i = 0; i < 32u; ++i) {
            memset(payload, (int)i, sizeof(payload));
            payload[0] = (uint8_t)i;
            CHECK(jnet_node_send_channel(node_a, jnet_node_local_id(node_b),
                                         11, payload, sizeof(payload)) ==
                  JNET_OK);
        }
        end = test_now_ms() + 30000;
        while (test_now_ms() < end && ep_b.burst_count < 32u) {
            pair_step(&p);
        }
        CHECK(ep_b.burst_count == 32u);
        CHECK(ep_b.burst_mask == 0xFFFFFFFFu);
    }

    jnet_node_destroy(node_a);
    jnet_node_destroy(node_b);
    jnet_reactor_destroy(reactor_a);
    jnet_reactor_destroy(reactor_b);
    jnet_identity_clear(&id_a);
    jnet_identity_clear(&id_b);
    printf("quic transport ok\n");
    return 0;
}
